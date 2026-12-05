<?php

namespace BWH\Auth\OAuth\Session;

use Illuminate\Support\Carbon;

/**
 * Settings and shapes for refreshing a signed-in person's profile between sign-ins
 * (`bherila-auth.provider_identity.profile_refresh`, docs/provider-profile-refresh.md).
 *
 * Off by default. When on, the sign-in asks the provider for a credential bound to that sign-in,
 * {@see ProviderSession} keeps it encrypted with the session, and
 * {@see ProviderSession::refreshProfile()} reads the person's current name and email with it.
 */
final class ProviderProfileRefresh
{
    /** The longest credential this package will hold, matching the provider's own bound. */
    public const MAX_TOKEN_LENGTH = 256;

    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.provider_identity.profile_refresh.enabled', false);
    }

    /** Seconds between two refreshes of one session's profile; at least a minute. */
    public static function intervalSeconds(): int
    {
        return max(60, (int) config('bherila-auth.provider_identity.profile_refresh.interval_seconds', 900));
    }

    /**
     * The credential from a sign-in identity response's `profile_refresh` member, as
     * OAuthIdentity constructor arguments. A missing, malformed or already expired one is
     * ignored rather than failing the sign-in: the session simply cannot refresh.
     *
     * @return array{profileRefreshToken?: string, profileRefreshExpiresAt?: int}
     */
    public static function credentialFrom(mixed $member): array
    {
        if (! is_array($member)) {
            return [];
        }
        $token = $member['token'] ?? null;
        $expiresAt = $member['expires_at'] ?? null;
        if (! self::validToken($token) || ! is_int($expiresAt) || $expiresAt <= Carbon::now()->getTimestamp()) {
            return [];
        }

        return ['profileRefreshToken' => $token, 'profileRefreshExpiresAt' => $expiresAt];
    }

    /** @phpstan-assert-if-true string $token */
    public static function validToken(mixed $token): bool
    {
        return is_string($token) && strlen($token) <= self::MAX_TOKEN_LENGTH
            && preg_match('/^[A-Za-z0-9._-]+$/D', $token) === 1;
    }
}
