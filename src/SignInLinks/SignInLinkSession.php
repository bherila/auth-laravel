<?php

namespace BWH\Auth\SignInLinks;

use BWH\Auth\Http\Middleware\EndExpiredSignInLinkSessions;
use BWH\Auth\Http\Middleware\RequireActiveProviderSession;
use BWH\Auth\Models\SignInLink;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;

/**
 * The session marker a break-glass sign-in link leaves, and what it means.
 *
 * A successful sign-in through a link stores, under {@see SESSION_KEY}:
 *
 * ```php
 * [
 *     'link_id' => 42,                       // auth_sign_in_links.id
 *     'user' => '7',                         // the account's auth identifier, as a string
 *     'guard' => 'login_web_…',              // SessionGuard::getName() of the guard signed in
 *     'link_issued_at' => 1767225600,        // when the operator issued the link (Unix time)
 *     'signed_in_at' => 1767225660,          // when the link was used
 *     'expires_at' => 1767229260,            // signed_in_at + session_lifetime_minutes, or null
 * ]
 * ```
 *
 * Read it through {@see active()} rather than directly: a marker counts only while the
 * feature is enabled, for the account (and guard) it names, and until it expires. The
 * package's own provider-session gate ({@see RequireActiveProviderSession})
 * lets an active break-glass session through without asking the identity provider, which is
 * the point of it: it works while the provider is unreachable. An application's own gate
 * that requires a provider-bound session should do the same:
 *
 * ```php
 * if (SignInLinkSession::active($request, $user, $guard)) {
 *     return $next($request); // break-glass session: no provider session to check
 * }
 * ```
 *
 * Expiry is enforced by {@see EndExpiredSignInLinkSessions}, which
 * the package appends to the `web` middleware group. Any other sign-in on the same session
 * removes the marker, so it never carries over to a session that was not made by a link.
 */
final class SignInLinkSession
{
    public const string SESSION_KEY = 'bherila_auth.sign_in_link';

    /**
     * Mark the session the guard just signed in through a link. Call after the guard logged
     * the account in, on the session it now holds.
     */
    public static function mark(Request $request, Guard $guard, Authenticatable $user, SignInLink $link): void
    {
        $now = Carbon::now()->getTimestamp();
        $lifetime = SignInLinks::sessionLifetime();

        $request->session()->put(self::SESSION_KEY, [
            'link_id' => (int) $link->getKey(),
            'user' => (string) $user->getAuthIdentifier(),
            'guard' => $guard instanceof SessionGuard ? $guard->getName() : null,
            'link_issued_at' => $link->created_at?->getTimestamp(),
            'signed_in_at' => $now,
            'expires_at' => $lifetime === null ? null : $now + $lifetime * 60,
        ]);
    }

    /**
     * The marker, if the session carries a well-formed one, whatever its state.
     *
     * @return array{link_id: int, user: string, guard: string|null, link_issued_at: int|null, signed_in_at: int, expires_at: int|null}|null
     */
    public static function marker(Request $request): ?array
    {
        if (! $request->hasSession()) {
            return null;
        }

        return self::read($request->session());
    }

    /** Whether the session carries a marker at all, valid or not. */
    public static function present(Request $request): bool
    {
        return $request->hasSession() && $request->session()->has(self::SESSION_KEY);
    }

    /**
     * Whether this is a live break-glass session for the account: the feature is enabled,
     * the marker names this account (and, given a session guard, this guard), and it has not
     * expired. Pass the guard when the session can hold more than one.
     */
    public static function active(Request $request, ?Authenticatable $user = null, ?Guard $guard = null): bool
    {
        $marker = self::marker($request);
        if ($marker === null || ! SignInLinks::enabled() || self::expired($marker)) {
            return false;
        }

        $user ??= $guard?->user() ?? $request->user();
        if ($user === null || (string) $user->getAuthIdentifier() !== $marker['user']) {
            return false;
        }

        return ! $guard instanceof SessionGuard || $marker['guard'] === null || $marker['guard'] === $guard->getName();
    }

    /** Forget the marker; a session signed in any other way must not carry one. */
    public static function forget(Session $session): void
    {
        $session->forget(self::SESSION_KEY);
    }

    /**
     * Whether a marker has outlived its session: its own expiry, or the configured lifetime
     * counted from sign-in, whichever is sooner, so lowering the setting applies to sessions
     * that already exist.
     *
     * @param  array{signed_in_at: int, expires_at: int|null}  $marker
     */
    public static function expired(array $marker): bool
    {
        $now = Carbon::now()->getTimestamp();
        if ($marker['expires_at'] !== null && $now >= $marker['expires_at']) {
            return true;
        }

        $lifetime = SignInLinks::sessionLifetime();

        return $lifetime !== null && $now >= $marker['signed_in_at'] + $lifetime * 60;
    }

    /** @return array{link_id: int, user: string, guard: string|null, link_issued_at: int|null, signed_in_at: int, expires_at: int|null}|null */
    private static function read(Session $session): ?array
    {
        $marker = $session->get(self::SESSION_KEY);
        if (! is_array($marker)
            || ! is_int($marker['link_id'] ?? null)
            || ! is_string($marker['user'] ?? null) || $marker['user'] === ''
            || ! (is_string($marker['guard'] ?? null) || ($marker['guard'] ?? null) === null)
            || ! (is_int($marker['link_issued_at'] ?? null) || ($marker['link_issued_at'] ?? null) === null)
            || ! is_int($marker['signed_in_at'] ?? null)
            || ! (is_int($marker['expires_at'] ?? null) || ($marker['expires_at'] ?? null) === null)) {
            return null;
        }

        return [
            'link_id' => $marker['link_id'],
            'user' => $marker['user'],
            'guard' => $marker['guard'] ?? null,
            'link_issued_at' => $marker['link_issued_at'] ?? null,
            'signed_in_at' => $marker['signed_in_at'],
            'expires_at' => $marker['expires_at'] ?? null,
        ];
    }
}
