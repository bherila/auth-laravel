<?php

namespace BWH\Auth\OAuth\Api;

use RuntimeException;

/** Configuration of provider-issued API access tokens (`bherila-auth.provider_api`). */
final class ProviderApi
{
    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.provider_api.enabled', false);
    }

    /**
     * The exact issuer the tokens carry: `provider_api.issuer`, else the sign-in provider's
     * issuer, else its base URL, as sign-in itself resolves it.
     */
    public static function issuer(): string
    {
        $issuer = config('bherila-auth.provider_api.issuer')
            ?? config('bherila-auth.oauth_client.issuer')
            ?? config('bherila-auth.oauth_client.base_url');
        if (! is_string($issuer) || $issuer === '') {
            throw new RuntimeException('The provider API issuer is not configured.');
        }

        return $issuer;
    }

    /** The value a provider-bound account carries in its provider column. */
    public static function provider(): string
    {
        return (string) config('bherila-auth.oauth_client.provider');
    }

    /** Whether protected-resource metadata names the provider as the authorization server. */
    public static function advertised(): bool
    {
        return self::enabled() && (bool) config('bherila-auth.provider_api.advertise', false);
    }

    public static function keySet(): ApiKeySet
    {
        $revoked = config('bherila-auth.provider_api.revoked_kids', []);
        $revoked = is_string($revoked) ? explode(',', $revoked) : (array) $revoked;

        return new ApiKeySet(
            self::issuer(),
            config('bherila-auth.provider_api.pinned_jwks_file') ?: null,
            array_values(array_filter(array_map(trim(...), $revoked), static fn (string $kid): bool => $kid !== '')),
        );
    }

    public static function verifier(): ApiTokenVerifier
    {
        return new ApiTokenVerifier(self::keySet());
    }
}
