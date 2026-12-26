<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\Http\Controllers\RelyingPartyLoginController;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\OAuth\Session\ProviderSessionExpired;
use BWH\Auth\OAuth\Session\ProviderStatusUnavailable;
use BWH\Auth\Support\ExternalRedirect;
use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Laravel\Passport\Passport;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

/**
 * Keep a provider-issued "view as" session within its bounds (docs/impersonation.md).
 *
 * A session without the marker passes untouched. One with it ends, here and at the provider,
 * once its deadline passes, the provider says it has ended (checked at most every
 * `impersonation.status_interval_seconds`), the feature is turned off, or the marker is
 * malformed. While `impersonation.read_only` is on, it also refuses every request that is not
 * a read, except signing out. Passport's transient API-token cookie is never handed out to it,
 * whatever it answers.
 *
 * The package appends this to `impersonation.middleware_group` (`web`) whether or not the
 * feature is on, so turning it off ends the sessions that already exist.
 */
final readonly class EnforceImpersonation
{
    public function __construct(
        private AuthFactory $auth,
        private ProviderIdentityStatusClient $status,
        private OAuthClient $oauth,
    ) {}

    public function handle(Request $request, Closure $next, ?string $guard = null): Response
    {
        if (! ImpersonationContext::present($request)) {
            $response = $next($request);

            // The sign-in that starts a view-as marks the session on its way through here: its
            // response leaves without a transient token too.
            return ImpersonationContext::present($request) ? $this->withoutTransientToken($response) : $response;
        }

        // A refusal from here is rendered here, as the router would, so that it too leaves
        // without a transient token: an outer CreateFreshApiToken would mint one on a 503 page.
        try {
            $response = $this->enforce($request, $next, $guard);
        } catch (HttpExceptionInterface $refused) {
            $handler = app(ExceptionHandler::class);
            $handler->report($refused);
            $response = $handler->render($request, $refused);
        }

        return $this->withoutTransientToken($response);
    }

    private function enforce(Request $request, Closure $next, ?string $guard): Response
    {
        $guard = $this->auth->guard($guard);
        $user = $guard->user();
        $context = ImpersonationContext::current($request);

        if ($user === null || ($context !== null && $context->user !== (string) $user->getAuthIdentifier())) {
            // Signed out, or another account: the marker describes nothing here any more.
            $request->session()->forget(ImpersonationContext::SESSION_KEY);

            return $next($request);
        }

        if ($context === null || ! ImpersonationContext::enabled() || $context->expired()) {
            return $this->end($request, $guard, $context);
        }

        $interval = max(15, (int) config('bherila-auth.impersonation.status_interval_seconds', 60));
        if ($context->checkedAt <= CarbonImmutable::now()->getTimestamp() - $interval) {
            try {
                $status = $this->status->impersonationStatus($context->subject, $context->id);
            } catch (ProviderSessionExpired) {
                $status = null;
            } catch (ProviderStatusUnavailable $unavailable) {
                // Ending local access needs no confirmation that it is still valid.
                if ($this->signsOut($request)) {
                    return $next($request);
                }
                Log::warning('Impersonated session could not be verified.', ['reason' => $unavailable->reason]);
                abort(503, __('Verification is unavailable. Please retry.'), ['Retry-After' => '30', 'Cache-Control' => 'private, no-store']);
            }
            if ($status === null || $status->actorSubject !== $context->actorSubject) {
                return $this->end($request, $guard, $context);
            }
            $context = $context->confirmed($request, $status->expiresAt);
            if ($context->expired()) {
                return $this->end($request, $guard, $context);
            }
        }

        if ((bool) config('bherila-auth.impersonation.read_only', true) && ! $this->reads($request) && ! $this->signsOut($request)) {
            if ($request->expectsJson()) {
                return response()->json([
                    'message' => __('Viewing as another person is read-only.'),
                    'code' => ImpersonationContext::READ_ONLY_CODE,
                ], 403)->header('Cache-Control', 'private, no-store');
            }
            abort(403, __('Viewing as another person is read-only.'));
        }

        return $next($request);
    }

    /**
     * Passport's `CreateFreshApiToken` gives a signed-in browser a cookie (`Passport::cookie()`)
     * that authenticates API requests as the account, outside the session and so outside this
     * middleware, `NotImpersonating` and read-only. Under a view-as none is handed out: one minted
     * by a middleware inside this one is removed, an outer one sees this expired cookie and mints
     * none (it skips a response that already carries the cookie), and one the browser already
     * holds is expired.
     */
    private function withoutTransientToken(Response $response): Response
    {
        if (! class_exists(Passport::class)) {
            return $response;
        }
        $path = (string) config('session.path', '/');
        $domain = config('session.domain');
        $domain = is_string($domain) && $domain !== '' ? $domain : null;
        foreach ($response->headers->getCookies() as $cookie) {
            if ($cookie->getName() === Passport::cookie()) {
                $response->headers->removeCookie($cookie->getName(), $cookie->getPath(), $cookie->getDomain());
            }
        }
        $response->headers->setCookie(Cookie::create(Passport::cookie(), '', 1, $path, $domain,
            config('session.secure'), true, false, config('session.same_site'), (bool) config('session.partitioned', false)));

        return $response;
    }

    private function reads(Request $request): bool
    {
        return in_array($request->getMethod(), ['GET', 'HEAD', 'OPTIONS'], true);
    }

    private function signsOut(Request $request): bool
    {
        $route = $request->route();
        if ($route === null || is_string($route)) {
            return false;
        }
        $names = (array) config('bherila-auth.impersonation.allowed_write_routes', ['logout']);
        if ($route->getName() !== null && in_array($route->getName(), $names, true)) {
            return true;
        }
        $controller = $route->getControllerClass();

        return $controller !== null && is_subclass_of($controller, RelyingPartyLoginController::class)
            && $route->getActionMethod() === 'logout';
    }

    /** End the session here, then send the browser to end the impersonation at the provider. */
    private function end(Request $request, Guard $guard, ?ImpersonationContext $context): Response
    {
        ImpersonationContext::endingInThisRequest($request);
        // This browser only: the target's own remembered logins elsewhere stay valid.
        if (method_exists($guard, 'logoutCurrentDevice')) {
            $guard->logoutCurrentDevice();
        } elseif (method_exists($guard, 'logout')) {
            $guard->logout();
        }
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $target = $context !== null && OAuthClient::isConfigured() ? $context->endSessionUrl($this->oauth) : url('/');

        if ($request->expectsJson()) {
            // A code and a destination, so a client navigates to the provider rather than
            // showing its own "session expired, sign in again", which would sign the actor in
            // as themselves.
            return response()->json([
                'message' => __('Viewing as another person has ended.'),
                'code' => ImpersonationContext::ENDED_CODE,
                'redirect' => $target,
            ], 401)->header('Cache-Control', 'private, no-store');
        }

        // An Inertia visit cannot follow a cross-origin redirect: it is told to navigate instead.
        $redirect = redirect()->away($target);
        $response = ExternalRedirect::respond($request, $redirect);
        if ($context !== null) {
            $response = ExternalRedirect::finishSignOut($request, $redirect, $response, impersonating: true);
        }
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}
