<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Api\ProviderAccessToken;
use BWH\Auth\OAuth\Api\ProviderTokenStatus;
use BWH\Auth\OAuth\Server\OAuthProtectedResource;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Require every listed scope of the request's access token (`RequireScopes::class.':a,b'`).
 *
 * Reads the provider token the `provider-api` guard accepted, else the account's current
 * access token (Passport's, during dual-accept). No token is a 401 naming the route's
 * resource metadata; a missing scope is a 403 `insufficient_scope` naming the scopes the
 * route requires. Applications on Passport may keep its `CheckToken`: it reads the same
 * provider token through `withAccessToken()`, but only this middleware checks the current
 * status of a provider token required to carry a sensitive scope, and the account's own
 * eligibility ({@see ProviderTokenStatus}).
 */
final class RequireScopes
{
    public function handle(Request $request, Closure $next, string ...$scopes): Response
    {
        $token = ProviderAccessToken::fromRequest($request);
        $user = $request->user();
        if ($token === null && is_object($user) && method_exists($user, 'currentAccessToken')) {
            $token = $user->currentAccessToken();
        }
        if (! is_object($token) || ! method_exists($token, 'can')) {
            return OAuthProtectedResource::unauthorizedResponse('invalid_token', 'Authentication is required.');
        }
        foreach ($scopes as $scope) {
            if (! $token->can($scope)) {
                return OAuthProtectedResource::insufficientScopeResponse(array_values($scopes));
            }
        }
        if ($token instanceof ProviderAccessToken && ! ProviderTokenStatus::allows($request, $token, $scopes)) {
            return OAuthProtectedResource::unauthorizedResponse('invalid_token', 'The access token is no longer active.');
        }

        return $next($request);
    }
}
