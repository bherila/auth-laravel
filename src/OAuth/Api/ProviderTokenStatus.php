<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use Illuminate\Http\Request;
use RuntimeException;
use Throwable;

/**
 * The automatic current-status check for operations that require a sensitive scope
 * (`provider_api.sensitive_scopes` and the ScopePresentation's sensitive groups).
 *
 * A locally verified provider JWT is introspected (30-second cache, keyed by `jti`) and must
 * come back active, for the route's own resource. A personal token was introspected when the
 * guard accepted it. Session and Passport credentials are not provider tokens and pass. An
 * application's registry calls this for each operation; RequireScopes calls it for routes.
 *
 * With `provider_api.check_eligibility`, the application's own {@see ApiEligibility} is then asked
 * about the scopes the operation requires, for those operations and for every personal token.
 * Introspection never asks it, and a personal token has no refresh at which the provider would.
 */
final class ProviderTokenStatus
{
    /**
     * @param  list<string>  $scopes  the scopes the operation requires
     *
     * @throws ProviderApiUnavailable when the provider cannot answer or no credential is configured,
     *                                or the application's eligibility handler fails
     * @throws ApiAccountNotEligible|ApiAccountNotProvisioned when the application withholds a required scope
     */
    public static function allows(Request $request, ProviderAccessToken $token, array $scopes): bool
    {
        if (! $token->personal) {
            if (! array_intersect($scopes, ProviderApi::sensitiveScopes())) {
                return true;
            }
            $raw = $request->bearerToken();
            $introspection = ProviderApi::introspection() ?? throw new ProviderApiUnavailable;
            if (! is_string($raw) || ! $introspection->current($token, $raw, $token->audience())) {
                return false;
            }
        }
        if (config('bherila-auth.provider_api.check_eligibility', false)) {
            self::assertEligible($token, $scopes);
        }

        return true;
    }

    /** @param  list<string>  $scopes */
    private static function assertEligible(ProviderAccessToken $token, array $scopes): void
    {
        // An operation that requires no scope is still closed to someone who may use none of the token's.
        $asked = $scopes === [] ? $token->scopes() : $scopes;
        try {
            $api = config('bherila-auth.provider_api.catalog.api');
            if (! is_string($api) || $api === '' || ! app()->bound(ApiEligibility::class)) {
                throw new RuntimeException('provider_api.check_eligibility needs provider_api.catalog.api and a bound ApiEligibility.');
            }
            $answer = app(ApiEligibility::class)->answer($token->subject(), $api, $token->audience(), $asked)->within($asked);
        } catch (Throwable $failure) {
            report($failure);

            throw new ProviderApiUnavailable;
        }
        if ($answer['allowed_scopes'] === [] || ($scopes !== [] && $answer['reason'] !== null)) {
            throw $answer['reason'] === 'not_provisioned' ? new ApiAccountNotProvisioned : new ApiAccountNotEligible((string) $answer['reason']);
        }
    }
}
