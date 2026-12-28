<?php

namespace BWH\Auth\OAuth\Login;

use BWH\Auth\OAuth\Lifecycle\MergedIdentities;
use BWH\Auth\OAuth\OAuthIdentity;
use BWH\Auth\OAuth\PendingAccount;
use BWH\Auth\OAuth\Session\ProviderSession;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

/**
 * The local account an identity-provider sign-in reaches.
 *
 * The rules, which no application overrides:
 *
 *  - An account is found by (provider, subject) and nothing else. A matching address is never
 *    a reason to adopt an account: whoever controls an address at the provider would otherwise
 *    take over the local account that happens to share it.
 *  - A person whose accounts were merged at the provider reaches the account bound to their
 *    former subject, which the provider itself names, rather than a new empty one. With several
 *    such accounts and none bound to the current subject, the sign-in is refused.
 *  - Before any write sets an address, the row that already holds it is read under lock. If it
 *    is another account, the sign-in is refused rather than letting a unique index decide, or
 *    letting a case-insensitive collation quietly match a different person. An operator who
 *    knows the two are the same person links them with `oauth:bind-subject`.
 *  - A write that loses a race on a unique index adopts the row that won only when that row
 *    already carries the profile this sign-in asserts. Otherwise the two requests disagree
 *    about the account and neither wins silently.
 *  - An application that does not create accounts at sign-in refuses an unknown subject
 *    ({@see AccountNotProvisioned}) and never writes.
 *  - A placeholder that delegated provisioning committed for this subject after the first read
 *    ({@see PendingAccount}) is resolved once more through the same locked path, so it is
 *    filled in rather than refused.
 *
 * Row locks are taken in one order, the subject's row first and then the address holder's. That
 * does not rule out every cycle (two accounts whose addresses were swapped at the provider), so
 * a transaction the database aborts as a deadlock is retried a bounded number of times.
 */
final class SubjectBoundAccounts
{
    /** SQLSTATE classes a unique violation reports as: MySQL, MariaDB and SQLite; PostgreSQL. */
    private const UNIQUE_VIOLATION = ['23000', '23505'];

    /** Transaction attempts; the framework retries only on deadlocks and lock-wait timeouts. */
    private const ATTEMPTS = 3;

    public function resolve(OAuthIdentity $identity, RelyingPartyAccounts $accounts): Model
    {
        return $this->attempt($identity, $accounts, retryPending: true);
    }

    /**
     * Apply a profile the provider reported between sign-ins ({@see ProviderSession::refreshProfile()})
     * to the account bound to that subject, under the same rules as a returning sign-in: found by
     * (provider, subject) only, the application's {@see RelyingPartyAccounts::refreshedAttributes()},
     * and an address another account holds is refused ({@see AccountConflict}) rather than taken.
     *
     * Never creates an account. Returns null when no account is bound to the subject, and the
     * account unchanged, without a write, when it already carries this profile.
     */
    public function refresh(OAuthIdentity $identity, RelyingPartyAccounts $accounts): ?Model
    {
        try {
            return DB::connection($this->connection($accounts))->transaction(function () use ($identity, $accounts): ?Model {
                $account = $this->bound($identity, $accounts, lock: true);
                if ($account === null || $accounts->assertsSameProfile($account, $identity)) {
                    return $account;
                }

                $attributes = $accounts->refreshedAttributes($account, $identity);
                unset($attributes[$accounts->providerColumn()], $attributes[$accounts->subjectColumn()]);

                $holder = $this->addressHolder($accounts, $account, $attributes);
                if ($holder !== null) {
                    throw AccountConflict::emailHeldByAnotherAccount($identity->provider, $account->getKey(), $holder->getKey());
                }

                $account->forceFill($attributes)->save();

                return $account;
            }, self::ATTEMPTS);
        } catch (QueryException $exception) {
            if (! in_array($exception->errorInfo[0] ?? null, self::UNIQUE_VIOLATION, true)) {
                throw $exception;
            }

            // Another account took the address between the check and the write.
            $holder = $accounts->query()->where($accounts->emailColumn(), $identity->email)->first();
            if ($holder === null) {
                throw $exception;
            }

            throw AccountConflict::emailHeldByAnotherAccount($identity->provider, $this->bound($identity, $accounts, lock: false)?->getKey(), $holder->getKey());
        }
    }

    private function attempt(OAuthIdentity $identity, RelyingPartyAccounts $accounts, bool $retryPending): Model
    {
        try {
            // Two sign-ins can still deadlock: bound accounts whose provider addresses were
            // swapped each lock their own row, then wait on the other's as the address holder.
            // The database aborts one; rerunning it sees the committed swap and answers with a
            // conflict rather than a 500 after the authorization code is spent.
            return DB::connection($this->connection($accounts))->transaction(
                fn (): Model => $this->resolveLocked($identity, $accounts),
                self::ATTEMPTS,
            );
        } catch (QueryException $exception) {
            if (! in_array($exception->errorInfo[0] ?? null, self::UNIQUE_VIOLATION, true)) {
                throw $exception;
            }

            $account = $this->bound($identity, $accounts, lock: false);

            if ($retryPending && $account !== null
                && $account->getAttribute($accounts->emailColumn()) === PendingAccount::email($identity->provider, $identity->subject)) {
                return $this->attempt($identity, $accounts, retryPending: false);
            }

            if ($account !== null && $accounts->assertsSameProfile($account, $identity)) {
                return $account;
            }

            throw AccountConflict::concurrentSignInDisagrees($identity->provider, $account?->getKey());
        }
    }

    private function resolveLocked(OAuthIdentity $identity, RelyingPartyAccounts $accounts): Model
    {
        $account = $this->bound($identity, $accounts, lock: true) ?? $this->formerlyBound($identity, $accounts);

        if ($account === null && ! $accounts->provisionsNewAccounts()) {
            throw new AccountNotProvisioned($identity->provider);
        }

        $attributes = $account === null
            ? $accounts->newAccountAttributes($identity)
            : $accounts->refreshedAttributes($account, $identity);

        // The binding is this class's to write, never the application's.
        unset($attributes[$accounts->providerColumn()], $attributes[$accounts->subjectColumn()]);

        $holder = $this->addressHolder($accounts, $account, $attributes);

        if ($holder !== null) {
            // A concurrent first sign-in for this same identity committed between the subject
            // read and this one. Its row is the canonical one, under the same rule as a lost
            // insert race: adopted only if it already asserts this profile.
            if ($account === null && $this->boundTo($holder, $identity, $accounts)) {
                if ($accounts->assertsSameProfile($holder, $identity)) {
                    return $holder;
                }

                throw AccountConflict::concurrentSignInDisagrees($identity->provider, $holder->getKey());
            }

            throw AccountConflict::emailHeldByAnotherAccount($identity->provider, $account?->getKey(), $holder->getKey());
        }

        if ($account === null) {
            $class = $accounts->model();
            $account = new $class;
            $account->forceFill($attributes + [
                $accounts->providerColumn() => $identity->provider,
                $accounts->subjectColumn() => $identity->subject,
            ])->save();

            return $account;
        }

        // Only once nothing above can refuse the sign-in: a listener may act on the move.
        if (! $this->boundTo($account, $identity, $accounts)) {
            MergedIdentities::rebind($accounts, $account, $identity->provider, $identity->subject);
        }

        $account->forceFill($attributes)->save();

        return $account;
    }

    /**
     * The other account, read under lock, that already holds the address about to be written.
     *
     * @param  array<string, mixed>  $attributes
     */
    private function addressHolder(RelyingPartyAccounts $accounts, ?Model $account, array $attributes): ?Model
    {
        $column = $accounts->emailColumn();
        if (! array_key_exists($column, $attributes) || $attributes[$column] === null) {
            return null;
        }

        // Unchanged addresses need no check: the row already holds it.
        if ($account !== null && $account->getAttribute($column) === $attributes[$column]) {
            return null;
        }

        $holder = $accounts->lockForUpdate($accounts->query()->where($column, $attributes[$column]))->first();

        return $holder !== null && ($account === null || $holder->getKey() !== $account->getKey()) ? $holder : null;
    }

    private function boundTo(Model $account, OAuthIdentity $identity, RelyingPartyAccounts $accounts): bool
    {
        return $account->getAttribute($accounts->providerColumn()) === $identity->provider
            && $account->getAttribute($accounts->subjectColumn()) === $identity->subject;
    }

    private function bound(OAuthIdentity $identity, RelyingPartyAccounts $accounts, bool $lock): ?Model
    {
        $query = $accounts->query()
            ->where($accounts->providerColumn(), $identity->provider)
            ->where($accounts->subjectColumn(), $identity->subject);

        return ($lock ? $accounts->lockForUpdate($query) : $query)->first();
    }

    /** The account of a subject merged into this one, looked for before a sign-in would create another. */
    private function formerlyBound(OAuthIdentity $identity, RelyingPartyAccounts $accounts): ?Model
    {
        if ($identity->formerSubjects === []) {
            return null;
        }
        $former = $accounts->lockForUpdate($accounts->query()
            ->where($accounts->providerColumn(), $identity->provider)
            ->whereIn($accounts->subjectColumn(), $identity->formerSubjects))->limit(2)->get();
        if ($former->count() > 1) {
            throw AccountConflict::severalFormerAccounts($identity->provider);
        }

        return $former->first();
    }

    private function connection(RelyingPartyAccounts $accounts): ?string
    {
        return $accounts->query()->getModel()->getConnectionName();
    }
}
