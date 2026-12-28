<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\Http\TrustedProxies;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Narrows the trusted proxies to those this request actually came through
 * ({@see TrustedProxies::forRequest()}). Global, and after Laravel's
 * `TrustProxies`, which sets the configured list first: the package adds it
 * when `bherila-auth.trusted_proxies.apply` is on.
 */
final class TrustConnectingEdge
{
    public function handle(Request $request, Closure $next): Response
    {
        $trusted = TrustedProxies::forRequest($request);

        if ($trusted !== null) {
            $request::setTrustedProxies($trusted, TrustedProxies::HEADERS);
        }

        return $next($request);
    }
}
