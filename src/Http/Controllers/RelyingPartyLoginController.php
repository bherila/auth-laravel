<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\Auth\Concerns\SignsOutThroughProvider;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\OAuth\Impersonation\ImpersonationCallback;
use BWH\Auth\OAuth\Impersonation\ImpersonationClaims;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Impersonation\ImpersonationLaunch;
use BWH\Auth\OAuth\Login\AccountConflict;
use BWH\Auth\OAuth\Login\AccountNotProvisioned;
use BWH\Auth\OAuth\Login\ApplicationAccessDenied;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\Login\SubjectBoundAccounts;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\OAuthIdentity;
use BWH\Auth\OAuth\ProviderApplications;
use BWH\Auth\OAuth\Session\AuthenticationContext;
use BWH\Auth\OAuth\Session\ProviderBinding;
use BWH\Auth\OAuth\Session\ProviderSession;
use BWH\Auth\OAuth\Session\ProviderStatusUnavailable;
use BWH\Auth\SignInLinks\SignInLinkSession;
use BWH\Auth\Support\ExternalRedirect;
use BWH\Auth\Support\IntendedUrl;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Sign-in and sign-out through the identity provider, for an application that relies on it.
 *
 * Extend it and route to it; the package registers no routes for it:
 *
 *     final class OAuthLoginController extends RelyingPartyLoginController {}
 *
 *     Route::get('/oauth/redirect', [OAuthLoginController::class, 'redirect'])->middleware('throttle:20,1,oauth-redirect');
 *     Route::get('/oauth/callback', [OAuthLoginController::class, 'callback'])->middleware('throttle:20,1,oauth-callback');
 *     Route::post('/logout', [OAuthLoginController::class, 'logout'])->name('logout');
 *
 * The callback, in order: exchange the code and fetch the identity; resolve the local account
 * ({@see SubjectBoundAccounts}, with the application's {@see RelyingPartyAccounts}); refuse an
 * account {@see AuthUserPolicy::canLogin()} rejects; log in on a new session; record the
 * provider session baseline ({@see ProviderSession}); remember the application list; run
 * {@see afterSignIn()}; audit; land on the intended page or {@see landingUrl()}.
 *
 * Nothing about the account is decided in a subclass. What a subclass decides is where the
 * person lands, what else happens once they are in, and, for an application with another way
 * to sign in, which sessions end only locally.
 *
 * Inertia requests get a 409 with `X-Inertia-Location` wherever a redirect leaves this origin:
 * an XHR cannot follow a cross-origin redirect, so without it the page would stay where it was.
 * Nothing here depends on Inertia; other requests get ordinary redirects.
 */
abstract class RelyingPartyLoginController extends Controller
{
    use LogsAuthEvents, SignsOutThroughProvider;

    /** Whether a successful sign-in also sets the remember-me cookie. */
    protected bool $remember = false;

    /** The query parameter a sign-in link may name its return page in; null accepts none. */
    protected ?string $returnParameter = 'redirect';

    /** Whether a view-as sign-in keeps the page this browser was going to land on. */
    protected bool $impersonationKeepsIntendedUrl = true;

    public function redirect(Request $request, OAuthClient $oauth): Response
    {
        // A provider-issued "view as" (docs/impersonation.md): always a new authorization, never
        // the session already here, and never a return page.
        if (ImpersonationLaunch::requested($request)) {
            return $this->away($request, ImpersonationLaunch::start($request, $oauth));
        }

        if ($this->returnParameter !== null) {
            IntendedUrl::remember($request, $this->returnParameter);
        }

        $account = $this->sessionGuard()->user();
        if ((bool) config('bherila-auth.oauth_login.reuse_existing_session', false)
            && $account !== null && ! $request->session()->has(AuthenticationContext::PENDING_KEY)
            && app(AuthUserPolicy::class)->canLogin($account, $request)) {
            return redirect(IntendedUrl::consume($request, absolute: false, rejectEncodedUnsafe: true)
                ?? $this->landingUrl($request, $account));
        }

        return $this->away($request, $oauth->redirect($request, AuthenticationContext::pullNext($request)));
    }

    public function callback(Request $request, OAuthClient $oauth): Response
    {
        // Read before the callback consumes its state.
        $launched = ImpersonationLaunch::pull($request);
        $identity = $oauth->identityFromCallback($request);
        $impersonation = $this->admitImpersonation($request, $launched, $identity);
        if ($impersonation instanceof Response) {
            return $impersonation;
        }

        // Before anything is created, linked or updated from an address the provider itself
        // says it has not verified. An identity without the claim is unaffected unless the
        // application requires proof, when only an explicit true passes.
        if ($identity->emailVerified === false && (bool) config('bherila-auth.oauth_login.refuse_unverified_email', true)) {
            $this->auditLoginFailed($request, null, null, 'Identity email not verified by provider', 'oauth');

            return $this->unverifiedEmailResponse($request, $identity);
        }

        // Strict proof takes only the JSON boolean true: a string "true" is a provider's loose
        // spelling, accepted above for compatibility but never as proof.
        if (! $identity->emailVerifiedNative && (bool) config('bherila-auth.oauth_login.require_verified_email', false)) {
            $this->auditLoginFailed($request, null, null, 'Identity email not proven by provider', 'oauth');

            return $this->unverifiedEmailResponse($request, $identity);
        }

        try {
            $account = app(SubjectBoundAccounts::class)->resolve($identity, $this->accounts());
        } catch (AccountConflict $conflict) {
            Log::warning('OAuth sign-in could not be given an account.', $conflict->context());
            $this->auditLoginFailed($request, null, null, 'Identity could not be linked: '.$conflict->reason, 'oauth');

            throw $conflict;
        } catch (AccountNotProvisioned) {
            $this->auditLoginFailed($request, null, null, 'No local account for provider subject', 'oauth');

            return $this->unknownIdentityResponse($request, $identity);
        }

        if (! $account instanceof Authenticatable) {
            throw new \LogicException('The OAuth account model must be Authenticatable.');
        }

        if (! app(AuthUserPolicy::class)->canLogin($account, $request)) {
            $this->auditLoginFailed($request, $account, null, 'Account disabled', 'oauth');

            return $this->disabledAccountResponse($request, $account);
        }

        $guard = $this->sessionGuard();
        // Never remembered while viewing as someone: it ends with the browser, if not before.
        $remember = $this->remember && $impersonation === null;
        if ($remember) {
            // Before login sets the cookie: a remember token shared with a cookie issued under
            // an earlier login generation is replaced, so only this login's baseline is
            // recorded for it (ProviderSession::prepareRememberedLogin()).
            app(ProviderSession::class)->prepareRememberedLogin($request, $guard, $account,
                $identity->provider, $identity->subject, $identity->credentialVersion, $identity->recoveryEpoch);
        }
        if ($impersonation !== null) {
            $this->startImpersonatedSession($request, $account, $identity, $impersonation);
        }
        $guard->login($account, $remember);
        $request->session()->regenerate();

        // The provider credential generation this login was made under, the baseline every
        // later check of this session compares against. Recorded while enforcement is off
        // too, so turning it on does not end every session at once. With enforcement on, a
        // login that cannot be verified has already been undone here; the person retries.
        try {
            app(ProviderSession::class)->establish($request, $identity, $guard);
        } catch (ProviderStatusUnavailable) {
            $this->auditLoginFailed($request, $account, null, 'Provider session unverified', 'oauth');
            abort(503, __('Sign-in verification is unavailable. Please retry.'), [
                'Retry-After' => '30',
                'Cache-Control' => 'private, no-store',
            ]);
        }

        // Only once the application has admitted the person: a refused sign-in leaves
        // nothing behind in the visitor's session.
        ProviderApplications::remember($request, $identity->apps);
        if ($impersonation === null) {
            AuthenticationContext::remember($request, $identity, $account);
        } else {
            // How the actor authenticated is not the account's: no recent-authentication gate
            // passes on it. The marker set before login says who is really here instead.
            $this->logImpersonatedSignIn($identity, $impersonation);
        }

        $this->afterSignIn($request, $account, $identity);

        $this->auditLoginSucceeded($request, $account, $impersonation === null ? 'oauth' : 'impersonation');

        return redirect()->intended($this->landingUrl($request, $account));
    }

    /**
     * Left outside `auth` middleware on purpose: a page left open past its session still
     * shows the menu, and clicking it must still end the provider session rather than send
     * the person to sign in again.
     */
    public function logout(Request $request, OAuthClient $oauth): Response
    {
        $user = $this->sessionGuard()->user();

        // "Stop viewing as": end the session here, then the impersonation at the provider, which
        // leaves the actor's own provider session alone and returns them to its directory.
        $impersonation = ImpersonationContext::current($request);
        if ($impersonation !== null) {
            $impersonation->end($request, $this->sessionGuard());
            // Written after the session is gone; it still names the actor.
            $this->afterLocalSignOut($request, $user);

            $redirect = redirect()->away($impersonation->exitUrl($this->afterSignOutUrl($request)));

            return ExternalRedirect::finishSignOut($request, $redirect, $this->logoutResponse($request, $redirect), impersonating: true);
        }

        if ($this->signsOutLocallyOnly($request, $user)) {
            $this->sessionGuard()->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();
            $this->afterLocalSignOut($request, $user);

            return $this->logoutResponse($request, redirect($this->afterSignOutUrl($request)));
        }

        $redirect = $this->signOutThroughProvider($request, $oauth, $this->afterSignOutUrl($request));

        return ExternalRedirect::finishSignOut($request, $redirect, $this->logoutResponse($request, $redirect));
    }

    /** The application's account rules; `bherila-auth.oauth_login.accounts` by default. */
    protected function accounts(): RelyingPartyAccounts
    {
        return RelyingPartyAccounts::configured();
    }

    /** Where a sign-in lands when no page asked to be returned to. */
    protected function landingUrl(Request $request, Authenticatable $account): string
    {
        return '/';
    }

    /**
     * Runs once the person is signed in and verified, before the sign-in is audited.
     *
     * A sign-in undone earlier (refused, or unverifiable with enforcement on) never gets
     * here, so whatever this applies is applied only to a session that exists.
     */
    protected function afterSignIn(Request $request, Authenticatable $account, OAuthIdentity $identity): void
    {
        //
    }

    /**
     * The answer to a sign-in for a subject with no local account, when the application does
     * not create accounts at sign-in. Nothing has been written and no session exists.
     */
    protected function unknownIdentityResponse(Request $request, OAuthIdentity $identity): Response
    {
        return app(ApplicationAccessDenied::class)->respond($request, __('This account is not set up for this application.'),
            new ProviderBinding($identity->provider, $identity->subject));
    }

    /**
     * The answer to a sign-in whose provider reports the address unverified
     * (`oauth_login.refuse_unverified_email`). Nothing has been written and no session exists.
     * Override to send the person to a page that explains how to verify it at the provider.
     */
    protected function unverifiedEmailResponse(Request $request, OAuthIdentity $identity): Response
    {
        return app(ApplicationAccessDenied::class)->respond($request,
            __('Your identity provider has not verified the email address on your account. Verify it with the provider, then sign in again.'),
            new ProviderBinding($identity->provider, $identity->subject));
    }

    /**
     * The answer to a view-as sign-in this application refused: not launched here, launched but
     * answered with an ordinary identity, already expired, or naming the actor as the person
     * viewed as. Nothing has been written and no session exists.
     */
    protected function impersonationRefusedResponse(Request $request, OAuthIdentity $identity): Response
    {
        abort(403, __('This view-as sign-in was refused.'));
    }

    /**
     * The view-as this callback carries, checked: the provider's claims to sign in under, null
     * for an ordinary sign-in, or the refusal response (already audited) to return as is.
     *
     * Call it right after {@see OAuthClient::identityFromCallback()}, with what
     * {@see ImpersonationLaunch::pull()} returned before it, and before anything is written. A
     * view-as identity is accepted only from the flow this application launched for one, and
     * that flow accepts nothing else. A subclass that replaces {@see callback()} calls it too,
     * so the rules stay in one place.
     */
    protected function admitImpersonation(Request $request, bool $launched, OAuthIdentity $identity): ImpersonationClaims|Response|null
    {
        $impersonation = app(ImpersonationCallback::class)->pull();
        if (! $launched && $impersonation === null) {
            return null;
        }

        $refusal = $this->impersonationRefusal($launched, $impersonation, $identity);
        if ($refusal !== null) {
            $this->auditLoginFailed($request, null, null, $refusal, 'impersonation');

            return $this->impersonationRefusedResponse($request, $identity);
        }

        return $impersonation;
    }

    /**
     * Begin the session a view-as signs in on. Call it before the guard's `login()`.
     *
     * The session starts from nothing: whatever this browser proved before (a password or
     * passkey confirmation, a provider authentication context, another login) must not pass any
     * gate as the person viewed as. Where to land survives unless {@see $impersonationKeepsIntendedUrl}
     * is false. The marker is set before `login()` so the `Login` event's listeners can tell a
     * view-as from the account holder's own sign-in ({@see ImpersonationContext::present()}).
     */
    protected function startImpersonatedSession(Request $request, Authenticatable $account, OAuthIdentity $identity, ImpersonationClaims $impersonation): void
    {
        $intended = $this->impersonationKeepsIntendedUrl ? $request->session()->get('url.intended') : null;
        $request->session()->invalidate();
        if (is_string($intended)) {
            $request->session()->put('url.intended', $intended);
        }
        ImpersonationContext::start($request, $account, $identity->subject, $impersonation);
    }

    /** Log a view-as sign-in once its session is established. */
    protected function logImpersonatedSignIn(OAuthIdentity $identity, ImpersonationClaims $impersonation): void
    {
        Log::notice('Signed in through a provider-issued impersonation.', [
            'impersonation' => $impersonation->id,
            'subject' => $identity->subject,
            'actor_subject' => $impersonation->actorSubject,
        ]);
    }

    /** Why a view-as sign-in is refused, or null to accept it. */
    private function impersonationRefusal(bool $launched, ?ImpersonationClaims $impersonation, OAuthIdentity $identity): ?string
    {
        return match (true) {
            ! ImpersonationContext::enabled() => 'Impersonation not enabled',
            ! $launched => 'Impersonation not launched by this application',
            $impersonation === null => 'Impersonation launched but not issued by provider',
            $impersonation->actorSubject === $identity->subject => 'Impersonation names the actor as target',
            $impersonation->expiresAt <= Carbon::now()->getTimestamp() => 'Impersonation expired',
            default => null,
        };
    }

    /**
     * The answer to a sign-in {@see AuthUserPolicy::canLogin()} refused. No session exists.
     * Override to send the person back to a page that explains, rather than an error page.
     */
    protected function disabledAccountResponse(Request $request, Authenticatable $account): Response
    {
        return app(ApplicationAccessDenied::class)->forAccount($request, __('This account is disabled.'), $account);
    }

    /**
     * Whether this session ends here only, without the provider's end-session hand-off.
     *
     * For an application with a sign-in that never involved the provider (Google, a local
     * break-glass password): ending the provider session for it would sign the person out
     * of every sibling application for no reason. A break-glass session signed in with a
     * sign-in link is one by default.
     */
    protected function signsOutLocallyOnly(Request $request, ?Authenticatable $user): bool
    {
        return SignInLinkSession::present($request);
    }

    /** Where to come back to after signing out; the provider validates it against its registered origins. */
    protected function afterSignOutUrl(Request $request): string
    {
        return url('/');
    }

    protected function afterLocalSignOut(Request $request, ?Authenticatable $user): void
    {
        $this->auditLoggedOut($request, $user);
    }

    /**
     * The default guard: {@see SignsOutThroughProvider} ends that one, so signing in on any
     * other would leave a session sign-out cannot reach.
     */
    protected function sessionGuard(): StatefulGuard
    {
        $guard = Auth::guard();
        if (! $guard instanceof StatefulGuard) {
            throw new \LogicException('OAuth sign-in needs a stateful guard.');
        }

        return $guard;
    }

    /**
     * The final response for a sign-out, provider or local-only. The default is
     * {@see away()}; override to answer a fetch client, e.g. JSON `{redirect}` when
     * `$request->expectsJson()`.
     */
    protected function logoutResponse(Request $request, RedirectResponse $redirect): Response
    {
        return $this->away($request, $redirect);
    }

    /** A redirect, or for an Inertia visit the external-location response it can follow. */
    protected function away(Request $request, RedirectResponse $redirect): Response
    {
        return ExternalRedirect::respond($request, $redirect);
    }
}
