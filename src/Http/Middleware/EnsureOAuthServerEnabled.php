<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Api\ProviderApi;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Make an application-owned OAuth route honor the package's opt-in switch. With the `provider-api`
 * parameter, the route also answers while the application accepts the provider's API tokens.
 */
final class EnsureOAuthServerEnabled
{
    public const PROVIDER_API = 'provider-api';

    public function handle(Request $request, Closure $next, string $or = ''): Response
    {
        if (! (bool) config('bherila-auth.oauth_server.enabled', false) && ! ($or === self::PROVIDER_API && ProviderApi::enabled())) {
            return new JsonResponse(['error' => 'not_found'], 404, [
                'Cache-Control' => 'no-store',
                'Pragma' => 'no-cache',
                'X-Content-Type-Options' => 'nosniff',
            ]);
        }

        return $next($request);
    }
}
