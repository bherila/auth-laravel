<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Http\Request;

/**
 * The automatic current-status check for operations that require a sensitive scope
 * (`provider_api.sensitive_scopes` and the ScopePresentation's sensitive groups).
 *
 * A locally verified provider JWT is introspected (30-second cache, keyed by `jti`) and must
 * come back active, for the route's own resource. A personal token was introspected when the
 * guard accepted it. Session and Passport credentials are not provider tokens and pass. An
 * application's registry calls this for each operation; RequireScopes calls it for routes.
 */
final class ProviderTokenStatus
{
    /**
     * @param  list<string>  $scopes  the scopes the operation requires
     *
     * @throws ProviderApiUnavailable when the provider cannot answer or no credential is configured
     */
    public static function allows(Request $request, ProviderAccessToken $token, array $scopes): bool
    {
        if ($token->personal || ! array_intersect($scopes, ProviderApi::sensitiveScopes())) {
            return true;
        }
        $raw = $request->bearerToken();
        $introspection = ProviderApi::introspection() ?? throw new ProviderApiUnavailable;

        return is_string($raw) && $introspection->current($token, $raw, $token->audience());
    }
}
