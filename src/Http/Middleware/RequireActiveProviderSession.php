<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Session\ProviderBindingResolver;
use BWH\Auth\OAuth\Session\ProviderIdentityEnforcement;
use BWH\Auth\OAuth\Session\ProviderSession;
use BWH\Auth\OAuth\Session\ProviderSessionExpired;
use BWH\Auth\OAuth\Session\ProviderStatusUnavailable;
use BWH\Auth\SignInLinks\SignInLinkSession;
use Closure;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * End a browser session whose provider identity was disabled, deleted, reset or
 * ungranted since sign-in.
 *
 * Register it after authentication on every session-authenticated route, for
 * example by appending it to the `web` group or wrapping the `auth` alias:
 *
 * ```php
 * Route::middleware(['auth', RequireActiveProviderSession::class])->group(...);
 * ```
 *
 * Off unless `bherila-auth.provider_identity.enabled`, or the installation recorded its cutover
 * (see ProviderIdentityEnforcement). Only session (stateful)
 * guards are checked here; bearer credentials have their own enforcement. An
 * account the binding resolver reports as unbound is left to the application's
 * login policy. A live break-glass session signed in with a sign-in link (see
 * SignInLinkSession) is let through unchecked. Unsafe methods always check freshly. Application authorization
 * still runs afterwards: an active identity grants nothing by itself.
 *
 * Pass guard names as parameters when the route authenticates with a guard other
 * than the default (`RequireActiveProviderSession::class.':admin'`).
 */
final readonly class RequireActiveProviderSession
{
    public function __construct(
        private AuthFactory $auth,
        private ProviderSession $session,
        private ProviderBindingResolver $bindings,
        private ProviderIdentityEnforcement $enforcement,
    ) {}

    public function handle(Request $request, Closure $next, string ...$guards): Response
    {
        if (! $this->enforcement->enabled()) {
            return $next($request);
        }
        // Signing out must stay reachable while the provider or the shared store is down;
        // it only ends local access, so letting it through grants nothing.
        $except = config('bherila-auth.provider_identity.except_routes', ['logout']);
        if (is_array($except) && $except !== [] && $request->routeIs(...$except)) {
            return $next($request);
        }

        foreach ($guards === [] ? [null] : $guards as $name) {
            $guard = $this->auth->guard($name);
            $user = $guard->user();
            if (! $guard instanceof StatefulGuard || $user === null) {
                continue;
            }
            // A live break-glass session, signed in with an operator's sign-in link, never
            // involved the provider and must keep working while it is unreachable. Its lifetime
            // is bounded by EndExpiredSignInLinkSessions; once it expires it is checked here
            // like any other session, and having no provider baseline, ends.
            if (SignInLinkSession::active($request, $user, $guard)) {
                continue;
            }

            $started = hrtime(true);
            try {
                $binding = $this->bindings->binding($user);
                if ($binding === null) {
                    continue;
                }
                $this->session->assertActive($request, $binding->provider, $binding->subject,
                    fresh: ! $request->isMethodSafe());
            } catch (ProviderSessionExpired) {
                $guard->logout();
                $request->session()->invalidate();
                $request->session()->regenerateToken();

                return $this->expired($request);
            } catch (ProviderStatusUnavailable $exception) {
                Log::warning('Provider session verification unavailable.', [
                    'reason' => $exception->getPrevious() instanceof LockTimeoutException ? 'cache_lock_timeout' : $exception->reason,
                    'http_status' => $exception->httpStatus,
                    'attempts' => $exception->attempts,
                    'elapsed_ms' => (int) ((hrtime(true) - $started) / 1_000_000),
                    'method' => in_array($request->method(), ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], true) ? $request->method() : 'OTHER',
                ]);

                return $this->unavailable($request);
            }
        }

        return $next($request);
    }

    private function expired(Request $request): Response
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => __('Your sign-in has ended. Sign in again.')], 401)
                ->header('Cache-Control', 'private, no-store');
        }

        $route = config('bherila-auth.provider_identity.expired_redirect_route');
        $target = is_string($route) && $route !== '' ? route($route) : url('/');

        return redirect()->guest($target)->header('Cache-Control', 'private, no-store');
    }

    private function unavailable(Request $request): Response
    {
        $message = 'Sign-in verification is temporarily unavailable. Please retry.';
        $response = $request->expectsJson()
            ? response()->json(['message' => $message], 503)
            : response($message, 503);

        return $response->header('Retry-After', '30')->header('Cache-Control', 'private, no-store');
    }
}
