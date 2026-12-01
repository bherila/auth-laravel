<?php

namespace BWH\Auth\OAuth\Login;

use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\ProviderApplications;
use BWH\Auth\OAuth\Session\ProviderBinding;
use BWH\Auth\OAuth\Session\ProviderBindingResolver;
use BWH\Auth\OAuth\Session\ProviderIdentityEnforcement;
use BWH\Auth\OAuth\Session\ProviderIdentityPolicy;
use BWH\Auth\OAuth\Session\ProviderSession;
use BWH\Auth\OAuth\Session\ProviderSessionExpired;
use BWH\Auth\Support\ExternalRedirect;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Explicit account-admission response, never a handler for arbitrary authorization failures. */
final readonly class ApplicationAccessDenied
{
    public function __construct(
        private OAuthClient $oauth,
        private ProviderIdentityPolicy $policy,
        private ProviderSession $sessions,
        private ProviderIdentityEnforcement $enforcement,
        private ProviderBindingResolver $bindings,
        private AuthFactory $auth,
    ) {}

    /** The binding must come from a validated identity or the application's account resolver. */
    public function respond(Request $request, string $message, ?ProviderBinding $binding = null): Response
    {
        if (! (bool) config('bherila-auth.oauth_login.redirect_denied_to_provider', false)) {
            abort(403, $message);
        }

        if ($request->hasSession()) {
            $request->session()->forget(ProviderApplications::SESSION_KEY);
        }
        $this->sessions->forget($request);
        $guard = $this->auth->guard();
        if ($guard instanceof StatefulGuard) {
            $guard->logout();
        }
        if ($request->hasSession()) {
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }

        if ($binding !== null && OAuthClient::isConfigured()
            && $binding->provider === config('bherila-auth.oauth_client.provider')
            && $this->enforcement->enabled()) {
            $this->policy->forget($binding->subject);
        }

        if ($request->expectsJson()) {
            return response()->json(['message' => $message], 403)->header('Cache-Control', 'private, no-store');
        }

        if (! OAuthClient::isConfigured()) {
            abort(403, $message);
        }

        $response = ExternalRedirect::respond($request,
            redirect()->away($this->oauth->applicationLauncherUrl().'?access_denied=1'));
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }

    /** Resolve only after opt-in, so existing applications keep their original denial. */
    public function forAccount(Request $request, string $message, Authenticatable $account): Response
    {
        $binding = null;
        if ((bool) config('bherila-auth.oauth_login.redirect_denied_to_provider', false)) {
            try {
                $binding = $this->bindings->binding($account);
            } catch (ProviderSessionExpired) {
                // A malformed local binding remains denied and cannot name a cache entry.
            }
        }

        return $this->respond($request, $message, $binding);
    }
}
