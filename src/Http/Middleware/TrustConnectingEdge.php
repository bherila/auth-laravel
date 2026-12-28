<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\Http\TrustedProxies;
use Closure;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Narrows the trusted proxies to those this request actually came through
 * ({@see TrustedProxies::forRequest()}). Global, and directly after Laravel's
 * `TrustProxies`, which sets the configured list first: the package places it
 * there when `bherila-auth.trusted_proxies.apply` is on. A request remembers the
 * client address it first worked out, so a middleware between the two that asked
 * for it would fix the answer under the wider list.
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

    /**
     * The global middleware with this one directly after `TrustProxies` (or an application's
     * subclass of it), or last when there is none.
     *
     * @param  array<int, mixed>  $global
     * @return list<mixed>
     */
    public static function placedIn(array $global): array
    {
        $global = array_values(array_filter($global, static fn (mixed $middleware): bool => $middleware !== self::class));
        $position = count($global);

        foreach ($global as $index => $middleware) {
            if (is_string($middleware) && is_a($middleware, TrustProxies::class, true)) {
                $position = $index + 1;
            }
        }

        array_splice($global, $position, 0, [self::class]);

        return $global;
    }
}
