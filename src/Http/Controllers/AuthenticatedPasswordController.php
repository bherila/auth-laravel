<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Events\AuthMailSent;
use BWH\Auth\Mail\AuthMailer;
use BWH\Auth\Mail\PasswordResetNoticeMail;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\Support\PasswordChangeSessions;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password as PasswordRule;

class AuthenticatedPasswordController extends Controller
{
    public function __construct(private readonly AuthAuditLogger $auditLogger) {}

    public function update(Request $request): JsonResponse
    {
        // A new password is a way back in as the person: never set from a view-as.
        ImpersonationContext::refuseCredentialIssuance($request);

        $validated = $request->validate([
            'current_password' => ['required', 'string'],
            'password' => ['required', 'confirmed', PasswordRule::defaults()],
        ]);

        $user = $request->user();

        if (! $user instanceof Authenticatable) {
            return response()->json(['message' => 'Unauthenticated.'], 401);
        }

        if (! app(LocalCredentialPolicy::class)->mayUseLocalCredentials($user, $request)) {
            return response()->json(['message' => __('This account signs in through single sign-on.')], 403);
        }

        if (! Hash::check($validated['current_password'], $user->getAuthPassword())) {
            return response()->json([
                'message' => __('The current password is incorrect.'),
                'errors' => [
                    'current_password' => [__('The current password is incorrect.')],
                ],
            ], 422);
        }

        // Retire remember-me cookies issued under the old password, wherever they are.
        $attributes = [
            'password' => Hash::make($validated['password']),
            ...PasswordChangeSessions::rotatedRememberToken($user),
        ];

        $forceChangeAttribute = config('bherila-auth.users.force_change_password_attribute');
        if (is_string($forceChangeAttribute) && $forceChangeAttribute !== '' && $this->modelHasColumn($user, $forceChangeAttribute)) {
            $attributes[$forceChangeAttribute] = false;
        }

        $user->forceFill($attributes)->save();

        // This session continues; the account's other sessions end (see PasswordChangeSessions).
        // Straight after the save, before the mail and audit below, which can throw.
        PasswordChangeSessions::endOthers($request, $user, $validated['password']);

        $appName = config('app.name', 'Application');
        $emailAttribute = config('bherila-auth.users.email_attribute', 'email');
        $email = data_get($user, $emailAttribute);

        if ($email) {
            AuthMailer::send(AuthMailSent::PASSWORD_CHANGED_NOTICE, $email, new PasswordResetNoticeMail($user, $appName), $user);
        }

        $this->auditLogger->passwordChanged($request, $user);

        return response()->json([
            'success' => true,
            'message' => __('Password changed successfully.'),
        ]);
    }

    private function modelHasColumn(Authenticatable $user, string $column): bool
    {
        return $user instanceof Model
            && $user->getConnection()->getSchemaBuilder()->hasColumn($user->getTable(), $column);
    }
}
