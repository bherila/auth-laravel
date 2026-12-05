<?php

namespace BWH\Auth\OAuth\Session;

use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * Reads one person's current name and email from the provider between sign-ins
 * (`POST /api/reconciliation/identity-profile`).
 *
 * The request carries this application's client credential and the profile refresh credential
 * that person's own sign-in returned; neither alone discloses anything. The provider never
 * answers with a generation other than that sign-in's.
 */
final readonly class ProviderProfileClient
{
    private ReconciliationTransport $transport;

    public function __construct(Factory $http)
    {
        $this->transport = new ReconciliationTransport($http);
    }

    /**
     * The profile, or null when the provider refuses the credential (expired, revoked, reset,
     * ungranted, or for someone else): stop using it. Throws ProviderStatusUnavailable when the
     * provider cannot answer or answers something invalid; nothing is adopted then.
     */
    public function profile(string $subject, #[SensitiveParameter] string $credential): ?ProviderProfile
    {
        if ($subject === '' || strlen($subject) > 191 || ! ProviderProfileRefresh::validToken($credential)) {
            return null;
        }

        try {
            $data = $this->transport->send('POST', '/api/reconciliation/identity-profile', [],
                ['subject' => $subject, 'profile_refresh_token' => $credential], 16_384, 5);
        } catch (ReconciliationFailure $failure) {
            throw new ProviderStatusUnavailable('The provider profile is unavailable.',
                reason: $failure->diagnostic ?? $failure->reason, httpStatus: $failure->status);
        }

        if (($data['contract_version'] ?? null) !== 1 || ! is_bool($data['available'] ?? null)) {
            throw $this->invalid();
        }
        if (! $data['available']) {
            return null;
        }

        $epoch = $data['recovery_epoch'] ?? null;
        $name = $data['name'] ?? null;
        $email = $data['email'] ?? null;
        $verified = $data['email_verified'] ?? null;
        if (($data['subject'] ?? null) !== $subject
            || ! is_int($data['credential_version'] ?? null) || $data['credential_version'] < 0
            || ($epoch !== null && (! is_int($epoch) || $epoch < 1))
            || ! is_string($name) || trim($name) === '' || strlen($name) > 255
            || ! is_string($email) || strlen($email) > 255 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw $this->invalid();
        }

        return new ProviderProfile(
            subject: $subject,
            credentialVersion: $data['credential_version'],
            recoveryEpoch: $epoch,
            name: trim($name),
            email: Str::lower($email),
            // Read as the sign-in identity reads it (OAuthClient): absent is null.
            emailVerified: array_key_exists('email_verified', $data)
                ? ($verified === true || (is_string($verified) && strtolower(trim($verified)) === 'true'))
                : null,
            emailVerifiedNative: $verified === true,
        );
    }

    private function invalid(): ProviderStatusUnavailable
    {
        return new ProviderStatusUnavailable('The provider profile response is invalid.', reason: 'invalid_response', httpStatus: 200);
    }
}
