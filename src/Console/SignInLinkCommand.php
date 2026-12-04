<?php

namespace BWH\Auth\Console;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\SignInLinkAuditLogger;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\SignInLinks\SignInLinks;
use Illuminate\Console\Command;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;

/**
 * Print a single-use, short-lived sign-in link for one named account: break-glass access for
 * an operator with shell access to the application host, while the identity provider is
 * unreachable or the account cannot otherwise sign in.
 *
 * Shell access is the factor. Whoever can run this already holds the database and the
 * application key; the command gives them a way in that needs no provider, password or
 * mailbox, and leaves a record of who issued it, for whom and why. The link's secret is
 * printed once and stored only as a SHA-256 hash; it is never logged.
 *
 * `--revoke` revokes the account's unused links instead, and works with the feature off.
 */
class SignInLinkCommand extends Command
{
    protected $signature = 'bherila-auth:sign-in-link
        {user : The account: its id, or its exact email address}
        {--reason= : Why the link is needed (required; recorded with the link and in the audit log)}
        {--ttl= : Minutes the link lives (default sign_in_links.ttl_minutes, at most sign_in_links.max_ttl_minutes)}
        {--revoke : Revoke the account\'s unused links instead of issuing one}';

    protected $description = 'Print a single-use break-glass sign-in link for an account.';

    public function handle(SignInLinks $links, AuthAuditLogger $auditLogger, AuthUserPolicy $policy): int
    {
        $user = $this->resolveAccount((string) $this->argument('user'));
        if ($user === null) {
            return self::FAILURE;
        }

        $operator = self::operator();

        if ((bool) $this->option('revoke')) {
            $count = $links->revoke($user);
            if ($auditLogger instanceof SignInLinkAuditLogger) {
                $auditLogger->signInLinksRevoked($user, $count, $operator);
            }
            Log::notice('Break-glass sign-in links revoked.', ['user_id' => (string) $user->getAuthIdentifier(), 'revoked' => $count, 'revoked_by' => $operator]);
            $this->components->info(sprintf('Revoked %d unused sign-in link(s) for account #%s.', $count, $user->getAuthIdentifier()));

            return self::SUCCESS;
        }

        if (! SignInLinks::enabled()) {
            $this->components->error('Sign-in links are disabled. Set BHERILA_AUTH_SIGN_IN_LINKS_ENABLED=true (bherila-auth.sign_in_links.enabled) first.');

            return self::FAILURE;
        }

        $reason = trim((string) $this->option('reason'));
        if ($reason === '') {
            $this->components->error('Give the reason for this sign-in with --reason="...". It is recorded with the link.');

            return self::FAILURE;
        }
        if (mb_strlen($reason) > 255) {
            $this->components->error('The reason must be at most 255 characters.');

            return self::FAILURE;
        }

        $ttl = $this->ttl();
        if ($ttl === null) {
            return self::FAILURE;
        }

        // The policy's contract takes the HTTP request, which does not exist yet; it is
        // checked, authoritatively, when the link is used. This is only an early warning.
        if (! $policy->canLogin($user, Request::create(rtrim((string) config('app.url'), '/').'/'))) {
            $this->components->warn('The account\'s sign-in policy refuses it now. The link is checked again when used and will be refused unless that changes.');
        }

        try {
            $issued = $links->issue($user, $reason, $ttl, $operator);
        } catch (InvalidArgumentException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }
        if ($auditLogger instanceof SignInLinkAuditLogger) {
            $auditLogger->signInLinkCreated($user, $issued->link);
        }
        Log::notice('Break-glass sign-in link created.', [
            'link_id' => $issued->link->getKey(),
            'user_id' => $issued->link->user_id,
            'created_by' => $operator,
            'expires_at' => $issued->link->expires_at->toIso8601String(),
        ]);

        $this->components->info(sprintf(
            'Sign-in link for account #%s, single use, expires %s (in %d minutes):',
            $user->getAuthIdentifier(),
            $issued->link->expires_at->toIso8601String(),
            $ttl,
        ));
        $this->line($issued->url());
        $this->newLine();
        $this->line('Open it in a private window. It is shown only once; revoke it with --revoke if it is not used.');

        return self::SUCCESS;
    }

    /**
     * The one account the argument names: its key, or its email address compared exactly.
     * Refuses an argument that matches no account, or more than one.
     */
    private function resolveAccount(string $value): ?Authenticatable
    {
        if ($value === '' || $value !== trim($value)) {
            $this->components->error('Name the account by its id or exact email address, without surrounding spaces.');

            return null;
        }

        $accounts = RelyingPartyAccounts::configured();
        $model = $accounts->query()->getModel();
        $emailColumn = $accounts->emailColumn();

        /** @var array<string, Model> $matches */
        $matches = [];

        // MySQL coerces a string to a number when comparing it with an integer key, so
        // `12oops` would match #12: an integer key is looked up only for a plain integer.
        $integerKey = in_array($model->getKeyType(), ['int', 'integer'], true);
        if (! $integerKey || preg_match('/^[1-9][0-9]*$/', $value) === 1) {
            foreach ($accounts->query()->whereKey($value)->limit(2)->get() as $account) {
                $matches[(string) $account->getKey()] = $account;
            }
        }

        if (str_contains($value, '@')) {
            // Exact: a case-insensitive collation can match `Admin@` for `admin@`; only the
            // address as stored counts.
            foreach ($accounts->query()->where($emailColumn, $value)->limit(10)->get() as $account) {
                if ($account->getAttribute($emailColumn) === $value) {
                    $matches[(string) $account->getKey()] = $account;
                }
            }
        }

        if ($matches === []) {
            $this->components->error('No account matches that id or email address exactly.');

            return null;
        }

        if (count($matches) > 1) {
            $this->components->error(sprintf('That matches more than one account (#%s). Name the account by its id.', implode(', #', array_keys($matches))));

            return null;
        }

        $account = array_values($matches)[0];
        if (! $account instanceof Authenticatable) {
            $this->components->error('The configured account model is not authenticatable.');

            return null;
        }

        return $account;
    }

    private function ttl(): ?int
    {
        $max = SignInLinks::maxTtl();
        $option = $this->option('ttl');

        if ($option === null || $option === '') {
            $ttl = SignInLinks::defaultTtl();
        } elseif (is_string($option) && preg_match('/^[1-9][0-9]{0,5}$/', $option) === 1) {
            $ttl = (int) $option;
        } else {
            $this->components->error('--ttl must be a whole number of minutes.');

            return null;
        }

        if ($ttl > $max) {
            $this->components->error(sprintf('--ttl may be at most %d minutes (sign_in_links.max_ttl_minutes).', $max));

            return null;
        }

        return $ttl;
    }

    /**
     * The operating-system account running the command, and the account that invoked sudo
     * when there is one. Null when neither can be read.
     */
    private static function operator(): ?string
    {
        $name = null;
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $entry = posix_getpwuid(posix_geteuid());
            $name = is_array($entry) && is_string($entry['name'] ?? null) ? $entry['name'] : null;
        }
        if ($name === null || $name === '') {
            $current = get_current_user();
            $name = $current !== '' ? $current : null;
        }

        $sudo = getenv('SUDO_USER');
        if (is_string($sudo) && $sudo !== '' && $sudo !== $name) {
            $name = ($name ?? 'unknown').' (sudo from '.$sudo.')';
        }

        return $name === null ? null : mb_substr($name, 0, 191);
    }
}
