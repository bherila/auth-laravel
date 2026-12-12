<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Events\PasskeyDeleted;
use BWH\Auth\Events\PasskeyLoginFailed;
use BWH\Auth\Events\PasskeyLoginSucceeded;
use BWH\Auth\Events\PasskeyRegistered;
use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\Services\WebAuthnService;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Auth;
use Throwable;

class PasskeyController extends Controller
{
    public function __construct(
        private readonly WebAuthnService $webAuthnService,
        private readonly AuthUserPolicy $userPolicy,
        private readonly AuthAuditLogger $auditLogger,
    ) {}

    public function index(): JsonResponse
    {
        $passkeys = PasskeyCredential::query()
            ->where('user_id', Auth::id())
            ->orderByDesc('created_at')
            ->get(['id', 'name', 'aaguid', 'created_at', 'updated_at', 'last_used_at']);

        return response()->json($passkeys);
    }

    public function registrationOptions(Request $request): JsonResponse
    {
        ImpersonationContext::refuseCredentialIssuance($request);
        $this->refuseUnlessLocalCredentialsAllowed($request);

        if (($refusal = $this->passwordConfirmationRefusal($request)) !== null) {
            return $refusal;
        }

        return response()->json($this->webAuthnService->generateRegistrationOptions($request->user(), $request));
    }

    public function register(Request $request): JsonResponse
    {
        // Before the catch-all below, which would answer 422.
        ImpersonationContext::refuseCredentialIssuance($request);
        $this->refuseUnlessLocalCredentialsAllowed($request);

        if (($refusal = $this->passwordConfirmationRefusal($request)) !== null) {
            return $refusal;
        }

        $validated = $request->validate([
            'credential' => ['required', 'array'],
            'name' => ['nullable', 'string', 'max:255'],
        ]);

        try {
            $credential = $this->webAuthnService->verifyRegistrationResponse(
                $request->user(),
                $request,
                $validated['credential'],
                $validated['name'] ?? 'Passkey',
            );

            $this->auditLogger->passkeyRegistered($request, $request->user(), $credential);
            event(new PasskeyRegistered($request->user(), $credential));

            return response()->json([
                'success' => true,
                'passkey' => [
                    'id' => $credential->id,
                    'name' => $credential->name,
                    'created_at' => $credential->created_at,
                ],
            ]);
        } catch (Throwable) {
            return response()->json(['error' => 'Registration failed.'], 422);
        }
    }

    public function destroy(Request $request, int $id): JsonResponse
    {
        // Removing a passkey changes the account's local credentials as adding one does:
        // an account that may not hold them manages its credentials at the provider.
        $this->refuseUnlessLocalCredentialsAllowed($request);

        if (($refusal = $this->passwordConfirmationRefusal($request)) !== null) {
            return $refusal;
        }

        $credential = PasskeyCredential::query()
            ->where('id', $id)
            ->where('user_id', Auth::id())
            ->firstOrFail();

        $credentialSnapshot = clone $credential;
        $credential->delete();

        $this->auditLogger->passkeyDeleted($request, $request->user(), $credentialSnapshot);
        event(new PasskeyDeleted($request->user(), $credentialSnapshot));

        return response()->json(['success' => true]);
    }

    public function authOptions(Request $request): JsonResponse
    {
        return response()->json($this->webAuthnService->generateAuthenticationOptions(null, $request));
    }

    public function authenticate(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'credential' => ['required', 'array'],
            'remember' => ['sometimes', 'boolean'],
        ]);
        $credentialId = $request->input('credential.id');

        try {
            [$user, $credential, $userVerified] = $this->webAuthnService->verifyAuthenticationResponse($request, $validated['credential']);

            if (! $this->userPolicy->canPasskeyLogin($user, $request)
                || ! app(LocalCredentialPolicy::class)->mayUseLocalCredentials($user, $request)) {
                throw new \RuntimeException('User is not allowed to log in.');
            }

            Auth::login($user, $request->boolean('remember'));
            $request->session()->regenerate();

            // A user-verified passkey sign-in is as fresh a proof as a password confirmation,
            // so the session can enroll another passkey without asking for a password a
            // passkey-only account may not know. Presence alone (no UV) does not count.
            if ($userVerified) {
                RequirePasswordConfirmation::recordPasskeyConfirmation($request, $user);
            }

            $this->auditLogger->passkeyLoginSucceeded($request, $user, $credential);
            event(new PasskeyLoginSucceeded($user, $credential, $userVerified));

            return response()->json([
                'success' => true,
                'redirect' => $this->userPolicy->redirectAfterLogin($user, $request),
            ]);
        } catch (Throwable $throwable) {
            $this->auditLogger->passkeyLoginFailed($request, null, is_string($credentialId) ? $credentialId : null, $throwable->getMessage());
            event(new PasskeyLoginFailed(is_string($credentialId) ? $credentialId : null, $throwable->getMessage()));

            return response()->json(['error' => 'Authentication failed.'], 422);
        }
    }

    /**
     * `POST {prefix}/passkeys/confirm/options`: a confirmation ceremony for the signed-in
     * account, restricted to its own passkeys and requiring user verification.
     */
    public function confirmationOptions(Request $request): JsonResponse
    {
        $this->refuseUnlessLocalCredentialsAllowed($request);

        return response()->json($this->webAuthnService->generateConfirmationOptions($request->user(), $request));
    }

    /**
     * `POST {prefix}/passkeys/confirm`: re-prove the signed-in account with one of its own
     * passkeys, which {@see RequirePasswordConfirmation} accepts like a password confirmation.
     * Signs nobody in; an assertion by another account's passkey, or without user
     * verification, is refused.
     */
    public function confirm(Request $request): JsonResponse
    {
        $this->refuseUnlessLocalCredentialsAllowed($request);

        $validated = $request->validate([
            'credential' => ['required', 'array'],
        ]);

        try {
            $this->webAuthnService->verifyConfirmationResponse($request->user(), $request, $validated['credential']);
        } catch (Throwable) {
            return response()->json(['success' => false, 'error' => 'Confirmation failed.'], 422);
        }

        RequirePasswordConfirmation::recordPasskeyConfirmation($request, $request->user());

        return response()->json([
            'success' => true,
            'message' => 'Identity confirmed.',
            'expires_in' => RequirePasswordConfirmation::timeout(),
        ]);
    }

    /**
     * A new passkey decides future logins, so a session must have confirmed its password
     * recently before it can add one: a stolen session alone cannot enroll the thief's
     * authenticator. Checked here, after the local-credential refusal, so an account that
     * may not hold a passkey hears that rather than being asked for a password it cannot use.
     */
    private function passwordConfirmationRefusal(Request $request): ?JsonResponse
    {
        if (! (bool) config('bherila-auth.passkeys.require_password_confirmation', true)) {
            return null;
        }

        return RequirePasswordConfirmation::refusal($request);
    }

    /**
     * A passkey is a local credential: an account that may not hold one cannot add or remove
     * one, or confirm with one. 403 with the message the other local-credential paths use.
     */
    private function refuseUnlessLocalCredentialsAllowed(Request $request): void
    {
        $user = $request->user();

        abort_if(
            $user instanceof Authenticatable
                && ! app(LocalCredentialPolicy::class)->mayUseLocalCredentials($user, $request),
            403,
            __('This account signs in through single sign-on.'),
        );
    }
}
