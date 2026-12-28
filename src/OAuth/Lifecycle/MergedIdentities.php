<?php

namespace BWH\Auth\OAuth\Lifecycle;

use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use RuntimeException;

/** Applies a merge the identity provider reported to this application's accounts. */
final readonly class MergedIdentities
{
    public function __construct(private Container $container) {}

    /**
     * Returning means it has committed. Safe to repeat.
     *
     * @throws IdentityMergeUnresolved both have an account here and it was not combined
     */
    public function apply(IdentityMerge $merge): void
    {
        $accounts = RelyingPartyAccounts::configured();
        DB::connection($accounts->query()->getModel()->getConnectionName())->transaction(function () use ($merge, $accounts): void {
            $former = $this->bound($accounts, $merge->provider, $merge->subject);
            if ($former === null) {
                return;
            }
            $kept = $this->bound($accounts, $merge->provider, $merge->intoSubject);
            if ($kept === null) {
                self::rebind($accounts, $former, $merge->provider, $merge->intoSubject);

                return;
            }
            if (! $this->container->bound(IdentityMergeHandler::class)) {
                throw new IdentityMergeUnresolved($former->getKey(), $kept->getKey(), 'Both accounts are used here and no identity merge handler is bound.');
            }
            $this->container->make(IdentityMergeHandler::class)->merge($former, $kept, $merge);
            if ($this->bound($accounts, $merge->provider, $merge->subject) !== null) {
                throw new IdentityMergeUnresolved($former->getKey(), $kept->getKey(), 'The identity merge handler left the former account bound.');
            }
        }, 3);
    }

    /** Point an account, locked by the caller's transaction, at the person's current subject. */
    public static function rebind(RelyingPartyAccounts $accounts, Model $account, string $provider, string $subject): void
    {
        $former = (string) $account->getAttribute($accounts->subjectColumn());
        $account->forceFill([$accounts->subjectColumn() => $subject]);
        // A model listener can cancel a save without throwing; the merge must then stay unconfirmed.
        if (! $account->save()) {
            throw new RuntimeException('The account could not be moved to its current subject.');
        }
        event(new IdentityRebound($account, $provider, $former, $subject));
    }

    private function bound(RelyingPartyAccounts $accounts, string $provider, string $subject): ?Model
    {
        return $accounts->lockForUpdate($accounts->query()
            ->where($accounts->providerColumn(), $provider)->where($accounts->subjectColumn(), $subject))->first();
    }
}
