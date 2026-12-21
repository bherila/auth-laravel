<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\Credentials\ScopePresentation;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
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

    /** This API's introspection client, or null when no credential is configured. */
    public static function introspection(): ?ProviderTokenIntrospection
    {
        $id = config('bherila-auth.provider_api.introspection.client_id');
        $secret = config('bherila-auth.provider_api.introspection.client_secret');
        if (! is_string($id) || $id === '' || ! is_string($secret) || $secret === '') {
            return null;
        }
        $issuer = self::issuer();
        $endpoint = config('bherila-auth.provider_api.introspection.endpoint');

        return new ProviderTokenIntrospection(
            $issuer,
            is_string($endpoint) && $endpoint !== '' ? $endpoint : rtrim($issuer, '/').'/oauth/agents/introspect',
            $id,
            $secret,
        );
    }

    /**
     * Scopes whose operations check the token's current status: `provider_api.sensitive_scopes`
     * and every scope in a sensitive group of the application's ScopePresentation.
     *
     * @return list<string>
     */
    public static function sensitiveScopes(): array
    {
        $configured = config('bherila-auth.provider_api.sensitive_scopes', []);
        $scopes = is_string($configured) ? explode(',', $configured) : (array) $configured;
        foreach (app(ScopePresentation::class)->groups() as $group) {
            if ($group->sensitive) {
                $scopes = [...$scopes, ...$group->scopes];
            }
        }

        return array_values(array_unique(array_filter(array_map(trim(...), $scopes), static fn (string $scope): bool => $scope !== '')));
    }

    /**
     * Scopes that only a connection may carry, never a personal token.
     *
     * @return list<string>
     */
    public static function connectionScopes(): array
    {
        $configured = config('bherila-auth.provider_api.connection_scopes', ['mcp:use']);
        $scopes = is_string($configured) ? explode(',', $configured) : (array) $configured;

        return array_values(array_filter(array_map(trim(...), $scopes), static fn (string $scope): bool => $scope !== ''));
    }

    /**
     * A warning for the operator when personal tokens are accepted and the application binds an
     * {@see ApiEligibility} handler that nothing asks when such a token is used; null otherwise.
     * The catalog commands print it.
     */
    public static function eligibilityWarning(): ?string
    {
        if (! self::enabled() || ! config('bherila-auth.provider_api.personal_tokens.enabled', false)
            || config('bherila-auth.provider_api.check_eligibility', false) || ! app()->bound(ApiEligibility::class)) {
            return null;
        }

        return 'Personal tokens are accepted without asking the bound ApiEligibility handler: someone suspended only in this application '
            .'keeps access until the token expires. Set BHERILA_AUTH_PROVIDER_API_CHECK_ELIGIBILITY=true to ask it on every call.';
    }

    public static function verifier(): ApiTokenVerifier
    {
        return new ApiTokenVerifier(self::keySet());
    }
}
