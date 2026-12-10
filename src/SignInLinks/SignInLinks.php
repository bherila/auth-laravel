<?php

namespace BWH\Auth\SignInLinks;

use BWH\Auth\Models\SignInLink;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Break-glass sign-in links: single-use, short-lived URLs an operator with shell access to
 * the application host issues for one named account (`bherila-auth:sign-in-link`).
 *
 * Shell access is the factor. Anyone who can run artisan on the host already holds the
 * database and the application key, so the link adds no power they lack; what it adds is a
 * way in that needs neither the identity provider nor a local password, with a record of
 * who issued it and why. The secret is 32 random bytes, base64url-encoded, and only its
 * SHA-256 hash is stored.
 */
final class SignInLinks
{
    /** Random bytes in a link's secret. */
    public const int TOKEN_BYTES = 32;

    /** Length of the base64url secret (no padding) for {@see TOKEN_BYTES} bytes. */
    public const int TOKEN_LENGTH = 43;

    /** The route names of the confirmation page and the form that spends the link. */
    public const string ROUTE_SHOW = 'bherila-auth.sign-in-link.show';

    public const string ROUTE_CONSUME = 'bherila-auth.sign-in-link.consume';

    /** Path below `routes.prefix`, without the token. */
    public const string PATH = 'auth/sign-in-link';

    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.sign_in_links.enabled', false);
    }

    /** Minutes a link lives when the operator names none. */
    public static function defaultTtl(): int
    {
        return self::positiveInt('ttl_minutes', 10);
    }

    /** The most minutes an operator may ask a link to live. */
    public static function maxTtl(): int
    {
        return self::positiveInt('max_ttl_minutes', 30);
    }

    /**
     * The longest a session signed in with a link lasts, in minutes; null when the package
     * sets no limit of its own (the application's session lifetime still applies).
     */
    public static function sessionLifetime(): ?int
    {
        $minutes = config('bherila-auth.sign_in_links.session_lifetime_minutes', 60);
        if ($minutes === null || $minutes === '' || $minutes === false) {
            return null;
        }
        if (! is_numeric($minutes) || (int) $minutes != $minutes || (int) $minutes < 0) {
            throw new InvalidArgumentException('bherila-auth.sign_in_links.session_lifetime_minutes must be a whole number of minutes, or null.');
        }

        return (int) $minutes === 0 ? null : (int) $minutes;
    }

    public static function hash(string $token): string
    {
        return hash('sha256', $token);
    }

    /** Whether a value has the shape of a link secret, before it is looked up. */
    public static function wellFormed(mixed $token): bool
    {
        return is_string($token) && preg_match('/\A[A-Za-z0-9_-]{'.self::TOKEN_LENGTH.'}\z/', $token) === 1;
    }

    /**
     * The absolute URL of a link: `app.url`, the package route prefix, the path and the
     * secret. Built from configuration, not from a request, so it is the same from the console.
     */
    public static function url(#[\SensitiveParameter] string $token): string
    {
        $base = rtrim((string) config('app.url'), '/');
        if (preg_match('#\Ahttps?://[^/]+#i', $base) !== 1) {
            throw new InvalidArgumentException('app.url must be an absolute http(s) URL to build a sign-in link.');
        }

        $prefix = trim((string) config('bherila-auth.routes.prefix', 'api'), '/');

        return $base.'/'.($prefix === '' ? '' : $prefix.'/').self::PATH.'/'.$token;
    }

    /**
     * Create a link for the account and return it with its URL. The secret exists only in the
     * returned URL.
     *
     * Refused (403) to a request viewing as someone (docs/impersonation.md), for any account: a
     * link is a way in, and an application that offers issuing one from a page would otherwise
     * hand it to the actor.
     *
     * @throws HttpException (403)
     */
    public function issue(Authenticatable $user, string $reason, int $ttlMinutes, ?string $createdBy): IssuedSignInLink
    {
        ImpersonationContext::refuseCredentialIssuance();

        $token = rtrim(strtr(base64_encode(random_bytes(self::TOKEN_BYTES)), '+/', '-_'), '=');
        $url = self::url($token);

        $link = SignInLink::query()->create([
            'user_id' => (string) $user->getAuthIdentifier(),
            'token_hash' => self::hash($token),
            'reason' => $reason,
            'created_by' => $createdBy,
            'expires_at' => Carbon::now()->addMinutes($ttlMinutes),
        ]);

        return new IssuedSignInLink($link, $url);
    }

    /**
     * Revoke every link for the account that has not been used or revoked and has not
     * expired. How many were revoked.
     */
    public function revoke(Authenticatable $user): int
    {
        $now = Carbon::now();

        return SignInLink::query()
            ->where('user_id', (string) $user->getAuthIdentifier())
            ->whereNull('used_at')
            ->whereNull('revoked_at')
            ->where('expires_at', '>', $now)
            ->update(['revoked_at' => $now, 'updated_at' => $now]);
    }

    /** The link a secret names, whatever its state; null for an unknown or malformed secret. */
    public function find(#[\SensitiveParameter] mixed $token): ?SignInLink
    {
        if (! self::wellFormed($token)) {
            return null;
        }

        return SignInLink::query()->where('token_hash', self::hash($token))->first();
    }

    /**
     * Spend the link: one conditional update that only an unused, unrevoked, unexpired link
     * passes, so of two concurrent requests only one gets the link back. Null for every other
     * request; {@see find()} says why.
     */
    public function consume(#[\SensitiveParameter] mixed $token, Request $request): ?SignInLink
    {
        if (! self::wellFormed($token)) {
            return null;
        }

        $hash = self::hash($token);
        $now = Carbon::now();

        $won = SignInLink::query()
            ->where('token_hash', $hash)
            ->whereNull('used_at')
            ->whereNull('revoked_at')
            ->where('expires_at', '>', $now)
            ->update([
                'used_at' => $now,
                'used_ip' => self::ip($request),
                'updated_at' => $now,
            ]) === 1;

        return $won ? SignInLink::query()->where('token_hash', $hash)->first() : null;
    }

    private static function ip(Request $request): ?string
    {
        $ip = $request->ip();

        return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : null;
    }

    private static function positiveInt(string $key, int $default): int
    {
        $value = config("bherila-auth.sign_in_links.{$key}", $default);
        if (! is_numeric($value) || (int) $value != $value || (int) $value < 1) {
            throw new InvalidArgumentException("bherila-auth.sign_in_links.{$key} must be a positive whole number of minutes.");
        }

        return (int) $value;
    }
}
