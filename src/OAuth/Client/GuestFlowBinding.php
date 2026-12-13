<?php

namespace BWH\Auth\OAuth\Client;

use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use SensitiveParameter;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Throwable;

/**
 * What ties a signed-out browser to the named-server sign-in flows it started.
 *
 * A value is kept in the Laravel session, not recomputed from the session id on each use:
 * sign-in regenerates the id, while `regenerate()` keeps session data and `invalidate()`
 * flushes it. The value is created once, as an HMAC of the session id under the
 * application key, so that overlapping first starts in one session (two tabs at once,
 * each saving its own session snapshot) create the same value and whichever save lands
 * last cannot strand the other tab's flow. Without the application key, nobody can derive
 * it from a session id.
 * Only its SHA-256 digest leaves the session (into the pending flow and the quota key), so
 * the cache alone cannot complete a flow, and digests are compared in constant time.
 *
 * @internal
 */
final class GuestFlowBinding
{
    public const string SESSION_KEY = 'oauth.guest_flow_binding';

    private const string THROTTLE_PREFIX = 'bherila-auth:oauth-client:guest-flow-starts:';

    /** The digest for this browser's value, creating the value when the session has none. */
    public static function issue(Session $session): string
    {
        $value = $session->get(self::SESSION_KEY);
        if (! self::wellFormed($value)) {
            $value = self::initialValue($session);
            $session->put(self::SESSION_KEY, $value);
        }

        return self::digest($value);
    }

    /** Whether this session holds the value a pending flow's digest was made from. */
    public static function matches(Session $session, #[SensitiveParameter] string $digest): bool
    {
        $value = $session->get(self::SESSION_KEY);

        return self::wellFormed($value) && hash_equals($digest, self::digest($value));
    }

    public static function isDigest(mixed $digest): bool
    {
        return is_string($digest) && preg_match('/\A[0-9a-f]{64}\z/', $digest) === 1;
    }

    /**
     * Count one guest start against the caller's address; refuse past the configured rate.
     * A browser can discard its session to escape the per-browser quota, so this is the bound
     * on how fast one address fills the pending-flow cache or triggers metadata requests.
     */
    public static function throttle(Request $request): void
    {
        $limit = config('bherila-auth.oauth_client.guest_flow_starts_per_minute', 30);
        if (! is_int($limit) || $limit < 1) {
            self::unavailable();
        }
        $key = self::THROTTLE_PREFIX.hash('sha256', (string) $request->ip());

        try {
            $starts = RateLimiter::hit($key, 60);
            $retryAfter = $starts > $limit ? max(1, RateLimiter::availableIn($key)) : null;
        } catch (Throwable) {
            self::unavailable();
        }

        if ($retryAfter !== null) {
            throw new HttpException(429, 'Too many sign-in attempts. Wait before retrying.', null, [
                'Retry-After' => (string) $retryAfter, 'Cache-Control' => 'private, no-store',
            ]);
        }
    }

    /**
     * Deterministic for a session id, so concurrent first starts in one session agree. Falls
     * back to a random value only when the application has no key, which Laravel's own
     * encrypted cookies already refuse.
     */
    private static function initialValue(Session $session): string
    {
        $key = config('app.key');
        if (! is_string($key) || $key === '' || $session->getId() === '') {
            return Str::random(64);
        }

        return hash_hmac('sha256', 'bherila-auth:guest-flow-binding:v1:'.$session->getId(), $key);
    }

    private static function wellFormed(mixed $value): bool
    {
        return is_string($value) && preg_match('/\A[A-Za-z0-9]{64}\z/', $value) === 1;
    }

    private static function digest(#[SensitiveParameter] string $value): string
    {
        return hash('sha256', $value);
    }

    private static function unavailable(): never
    {
        throw new HttpException(503, 'Pending OAuth connection storage is unavailable. Please retry.', null, [
            'Retry-After' => '30', 'Cache-Control' => 'private, no-store',
        ]);
    }
}
