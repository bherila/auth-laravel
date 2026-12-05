<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Login\AccountConflict;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\Login\SubjectBoundAccounts;
use BWH\Auth\OAuth\Session\ProviderBindingResolver;
use BWH\Auth\OAuth\Session\ProviderProfileRefresh;
use BWH\Auth\OAuth\Session\ProviderSession;
use BWH\Auth\OAuth\Session\ProviderSessionExpired;
use BWH\Auth\SignInLinks\SignInLinkSession;
use Closure;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Bring a signed-in person's local name and email up to date with the provider between
 * sign-ins, at most once per `provider_identity.profile_refresh.interval_seconds` per session
 * (docs/provider-profile-refresh.md).
 *
 * Off unless `bherila-auth.provider_identity.profile_refresh.enabled`. Register it after
 * authentication, and after RequireActiveProviderSession where that runs, so an ended session is
 * never refreshed:
 *
 * ```php
 * Route::middleware(['auth', RequireActiveProviderSession::class, RefreshProviderProfile::class])->group(...);
 * ```
 *
 * Only session (stateful) guards are refreshed. The account is updated through
 * {@see SubjectBoundAccounts::refresh()} with the application's {@see RelyingPartyAccounts}, so the
 * columns a sign-in refreshes are the columns this refreshes. It never blocks the request: an
 * unavailable provider, a refused credential or an address another account holds leaves the
 * account as it is and the request proceeds. Nothing personal is logged.
 */
final readonly class RefreshProviderProfile
{
    public function __construct(
        private AuthFactory $auth,
        private ProviderSession $session,
        private ProviderBindingResolver $bindings,
    ) {}

    public function handle(Request $request, Closure $next, string ...$guards): Response
    {
        // A view-as session (docs/impersonation.md) changes nothing about the person, their
        // profile included.
        if (! ProviderProfileRefresh::enabled() || ImpersonationContext::present($request)) {
            return $next($request);
        }

        foreach ($guards === [] ? [null] : $guards as $name) {
            $guard = $this->auth->guard($name);
            $user = $guard->user();
            if (! $guard instanceof StatefulGuard || $user === null || SignInLinkSession::active($request, $user, $guard)) {
                continue;
            }

            try {
                $binding = $this->bindings->binding($user);
            } catch (ProviderSessionExpired) {
                // A broken binding is RequireActiveProviderSession's to end; nothing to refresh.
                continue;
            }
            if ($binding === null) {
                continue;
            }

            $identity = $this->session->refreshProfile($request, $binding->provider, $binding->subject);
            if ($identity === null) {
                continue;
            }

            try {
                $account = app(SubjectBoundAccounts::class)->refresh($identity, RelyingPartyAccounts::configured());
                // The rest of this request sees the row as it now is, not as the guard loaded it.
                if ($account !== null && $user instanceof Model && $account !== $user
                    && $account::class === $user::class && $account->getKey() === $user->getKey()) {
                    $user->setRawAttributes($account->getAttributes(), sync: true);
                }
            } catch (AccountConflict $conflict) {
                Log::warning('Provider profile refresh was not applied.', $conflict->context());
            }
        }

        return $next($request);
    }
}
