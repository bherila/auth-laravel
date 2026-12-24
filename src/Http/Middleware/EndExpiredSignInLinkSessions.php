<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\SignInLinks\SignInLinkSession;
use Closure;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * End a break-glass session once it may no longer last.
 *
 * A session signed in with a sign-in link carries a marker ({@see SignInLinkSession}). Once
 * the marker has expired (`sign_in_links.session_lifetime_minutes` after sign-in), or the
 * feature has been turned off, or the marker is malformed, the guard is logged out, the
 * session invalidated and the request answered like an ended provider session: JSON 401, or
 * a redirect to `provider_identity.expired_redirect_route` (else `/`). A session without a
 * marker passes untouched, so ordinary sessions are unaffected.
 *
 * The package appends this to the `sign_in_links.middleware_group` group (`web` by default).
 * An application that authenticates sessions on routes outside that group adds it there.
 * Pass a guard name when the link signs in to a guard other than the default.
 */
final readonly class EndExpiredSignInLinkSessions
{
    public function __construct(private AuthFactory $auth) {}

    public function handle(Request $request, Closure $next, ?string $guard = null): Response
    {
        if (! SignInLinkSession::present($request)) {
            return $next($request);
        }

        $guard = $this->auth->guard($guard ?? config('bherila-auth.sign_in_links.guard'));
        $user = $guard->user();
        $marker = SignInLinkSession::marker($request);

        if ($user === null || ($marker !== null && $marker['user'] !== (string) $user->getAuthIdentifier())) {
            // Not this guard's break-glass session (signed out, or another account): the
            // marker grants nothing to it, so it only goes.
            SignInLinkSession::forget($request->session());

            return $next($request);
        }

        if (SignInLinkSession::active($request, $user, $guard)) {
            return $next($request);
        }

        if (method_exists($guard, 'logout')) {
            $guard->logout();
        }
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return $this->ended($request);
    }

    private function ended(Request $request): Response
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => __('Your sign-in has ended. Sign in again.')], 401)
                ->header('Cache-Control', 'private, no-store');
        }

        $route = config('bherila-auth.provider_identity.expired_redirect_route');
        $target = is_string($route) && $route !== '' ? route($route) : url('/');

        return redirect()->guest($target)->header('Cache-Control', 'private, no-store');
    }
}
