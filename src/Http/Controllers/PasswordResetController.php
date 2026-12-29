<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Events\AuthMailSent;
use BWH\Auth\Mail\AuthMailer;
use BWH\Auth\Mail\PasswordResetConfirmationMail;
use BWH\Auth\Mail\PasswordResetNoticeMail;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\Services\PasskeyOffer;
use BWH\Auth\Services\UserSessions;
use BWH\Auth\Support\PasswordChangeSessions;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\PasswordResetLinkSent;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Str;
use Illuminate\Validation\Rules\Password as PasswordRule;

class PasswordResetController extends Controller
{
    public function __construct(
        private readonly AuthAuditLogger $auditLogger,
        private readonly AuthUserPolicy $userPolicy,
    ) {}

    public function sendResetLink(Request $request): JsonResponse
    {
        // A reset token sets a password: none is issued, and none is spent, from a browser
        // viewing as someone (docs/impersonation.md), whatever account it names.
        ImpersonationContext::refuseCredentialIssuance($request);

        $validated = $request->validate([
            'email' => ['required', 'email'],
        ]);

        // Go through the broker rather than looking the user up and calling createToken()
        // directly. The broker wraps the whole operation in a timebox and refuses to issue
        // a token when one was created too recently, so this endpoint keeps the framework's
        // reset throttling and constant-time behaviour instead of bypassing both.
        Password::broker()->sendResetLink($this->brokerCredentials($validated), function ($user, string $token) use ($request): void {
            // Nothing is sent to an account that may not hold a local password, and the
            // response below stays the same, so this does not reveal which accounts those are.
            if ($user instanceof Authenticatable && ! app(LocalCredentialPolicy::class)->mayUseLocalCredentials($user, $request)) {
                return;
            }

            $emailAttribute = config('bherila-auth.users.email_attribute', 'email');
            $email = data_get($user, $emailAttribute);
            $resetUrl = $this->resetUrl($token, (string) $email);

            AuthMailer::send(AuthMailSent::PASSWORD_RESET_LINK, $email, new PasswordResetConfirmationMail($user, $resetUrl, config('app.name', 'Application')), $user);

            if ($user instanceof Authenticatable) {
                $this->auditLogger->passwordResetRequested($request, $user);
            }

            // The broker only dispatches this itself when it sends the notification,
            // which a custom callback replaces.
            event(new PasswordResetLinkSent($user));
        });

        // Deliberately the same response for a sent link, an unknown address, and a
        // throttled request, so the endpoint cannot be used to enumerate accounts.
        return response()->json([
            'success' => true,
            'message' => __('If an account exists with this email, a password reset link has been sent.'),
        ]);
    }

    public function reset(Request $request): JsonResponse
    {
        ImpersonationContext::refuseCredentialIssuance($request);

        $validated = $request->validate([
            'token' => ['required', 'string'],
            'email' => ['required', 'email'],
            'password' => ['required', 'confirmed', PasswordRule::defaults()],
        ]);

        $resetUser = null;
        $refused = false;
        $newPassword = $validated['password'];
        $signIn = (bool) config('bherila-auth.password_resets.sign_in_after_reset', true);
        $status = Password::broker()->reset($this->brokerCredentials($validated), function ($user, string $password) use (&$resetUser, &$refused, $request, $signIn): void {
            // A token issued before the account was bound to the provider (or before the
            // application started refusing local credentials) must not set a password now.
            if ($user instanceof Authenticatable && ! app(LocalCredentialPolicy::class)->mayUseLocalCredentials($user, $request)) {
                $refused = true;

                return;
            }

            $attributes = [
                'password' => Hash::make($password),
                'remember_token' => Str::random(60),
            ];

            $forceChangeAttribute = config('bherila-auth.users.force_change_password_attribute');
            if (is_string($forceChangeAttribute) && $forceChangeAttribute !== '' && $this->modelHasColumn($user, $forceChangeAttribute)) {
                $attributes[$forceChangeAttribute] = false;
            }

            if ((bool) config('bherila-auth.password_resets.verify_email_on_reset', false)
                && $user instanceof MustVerifyEmail
                && ! $user->hasVerifiedEmail()
                && $this->modelHasColumn($user, 'email_verified_at')) {
                $attributes['email_verified_at'] = now();
            }

            $user->forceFill($attributes)->save();

            // Straight after the save, which also rotated the remember token: the mail, audit,
            // event and sign-in below can all throw, and the password has already changed.
            // This device signs in afterwards, so its cookie is reissued then.
            if ($user instanceof Authenticatable && $signIn) {
                PasswordChangeSessions::endOtherDatabaseSessions($request, $user);
            } elseif ($user instanceof Authenticatable && PasswordChangeSessions::enabled()) {
                // Nobody is signed in by this reset, so no session is kept: this device is
                // signed out too if it was signed in as the account.
                try {
                    app(UserSessions::class)->endAll($user);
                } catch (QueryException $exception) {
                    // As endOtherDatabaseSessions(): the password has already changed.
                    report($exception);
                }
            }

            $resetUser = $user;
        });

        if ($refused) {
            return response()->json([
                'success' => false,
                'message' => __('This account signs in through single sign-on.'),
            ], 422);
        }

        if ($status !== Password::PASSWORD_RESET) {
            return response()->json([
                'success' => false,
                'message' => __(Password::INVALID_TOKEN),
            ], 422);
        }

        $redirect = config('bherila-auth.password_resets.redirect_after_reset', '/');
        $signedIn = false;

        if ($resetUser instanceof Authenticatable) {
            $appName = config('app.name', 'Application');
            $emailAttribute = config('bherila-auth.users.email_attribute', 'email');

            AuthMailer::send(AuthMailSent::PASSWORD_RESET_NOTICE, data_get($resetUser, $emailAttribute), new PasswordResetNoticeMail($resetUser, $appName), $resetUser);
            $this->auditLogger->passwordResetCompleted($request, $resetUser);
            event(new PasswordReset($resetUser));
            app(PasskeyOffer::class)->passwordWasReset($request, $resetUser);

            // The reset itself is allowed to finish — a disabled account should still be
            // able to take its password back — but completing one is not a way around
            // canLogin(), which gates every login this package performs. With
            // sign_in_after_reset off it is not a login at all: an application whose sign-in
            // asks for a second factor must not let a reset link skip it.
            if ($signIn && $this->userPolicy->canLogin($resetUser, $request)) {
                Auth::login($resetUser);
                $request->session()->regenerate();
                $signedIn = true;

                // The other sessions ended at the save; this device keeps a remember-me
                // cookie it already held, now carrying the rotated token.
                PasswordChangeSessions::reissueRememberCookie($request, $resetUser, $newPassword);
                $redirect = app(PasskeyOffer::class)->afterSignIn($request, $resetUser, (string) $redirect);
            } else {
                $redirect = config('bherila-auth.two_factor.login_url', '/login');
            }
        }

        return response()->json([
            'success' => true,
            'message' => __($status),
            'redirect' => $redirect,
            'signed_in' => $signedIn,
        ]);
    }

    /**
     * Re-key the request's `email` field to the column the application actually stores
     * addresses in.
     *
     * The broker hands its credentials straight to the user provider's
     * retrieveByCredentials(), which reads them as column names. It knows nothing about
     * `users.email_attribute`, so an application that configured `email_address` or
     * `login_email` would be looked up by a column it does not use and every reset would
     * fail to find its user. The HTTP field stays `email` either way; only the column
     * the broker is asked about changes.
     *
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function brokerCredentials(array $validated): array
    {
        $attribute = config('bherila-auth.users.email_attribute', 'email');

        if (! is_string($attribute) || $attribute === '' || $attribute === 'email') {
            return $validated;
        }

        $credentials = $validated;
        $credentials[$attribute] = $credentials['email'];
        unset($credentials['email']);

        return $credentials;
    }

    private function resetUrl(string $token, string $email): string
    {
        return strtr(config('bherila-auth.password_resets.reset_url'), [
            '{token}' => rawurlencode($token),
            '{email}' => rawurlencode($email),
        ]);
    }

    private function modelHasColumn(mixed $user, string $column): bool
    {
        return $user instanceof Model
            && $user->getConnection()->getSchemaBuilder()->hasColumn($user->getTable(), $column);
    }
}
