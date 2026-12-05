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
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Keep a provider-issued "view as" session within its bounds (docs/impersonation.md).
 *
 * A session without the marker passes untouched. One with it ends, here and at the provider,
 * once its deadline passes, the provider says it has ended (checked at most every
 * `impersonation.status_interval_seconds`), the feature is turned off, or the marker is
 * malformed. While `impersonation.read_only` is on, it also refuses every request that is not
 * a read, except signing out.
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
            return $next($request);
        }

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
                abort(503, 'Verification is unavailable. Please retry.', ['Retry-After' => '30', 'Cache-Control' => 'private, no-store']);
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
            abort(403, 'Viewing as another person is read-only.');
        }

        return $next($request);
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

        if ($request->expectsJson()) {
            return response()->json(['message' => 'Viewing as another person has ended.'], 401)
                ->header('Cache-Control', 'private, no-store');
        }

        $target = $context !== null && OAuthClient::isConfigured() ? $context->endSessionUrl($this->oauth) : url('/');

        // An Inertia visit cannot follow a cross-origin redirect: it is told to navigate instead.
        $response = ExternalRedirect::respond($request, redirect()->away($target));
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}
