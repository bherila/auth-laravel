<?php

namespace BWH\Auth\Services;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\Support\ClientIp;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * Persists every auth event as a row in the {@see AuthAuditLog} table.
 *
 * Bound as the default {@see AuthAuditLogger} when
 * `bherila-auth.audit.driver` is 'database'. The loosely-typed credential /
 * attempt objects are read defensively so the logger is not coupled to the
 * package's Eloquent models.
 */
class DatabaseAuthAuditLogger extends AbstractAuthAuditLogger
{
    /**
     * Characters kept of a credential id presented in a failed passkey sign-in. The caller chose
     * it and nothing has verified it. WebAuthn ids are at most 1023 bytes, 1364 characters in
     * base64url, so a genuine one is always logged whole.
     */
    private const int MAX_PRESENTED_CREDENTIAL_ID_LENGTH = 1364;

    public function loginSucceeded(Request $request, Authenticatable $user, ?string $method = 'password'): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED,
            'auth_method' => $method,
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
        ]);
    }

    public function loginFailed(Request $request, ?Authenticatable $user, ?string $email, string $reason, ?string $method = 'password'): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_LOGIN_FAILED,
            'auth_method' => $method,
            'succeeded' => false,
            'user_id' => $this->userId($user),
            'email' => $email ?? $this->userEmail($user),
            'reason' => $reason,
        ]);
    }

    public function loggedOut(Request $request, ?Authenticatable $user): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_LOGGED_OUT,
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
        ]);
    }

    public function passkeyRegistered(Request $request, Authenticatable $user, object $credential): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSKEY_REGISTERED,
            'auth_method' => 'passkey',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->credentialMeta($credential),
        ]);
    }

    public function passkeyDeleted(Request $request, Authenticatable $user, object $credential): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSKEY_DELETED,
            'auth_method' => 'passkey',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->credentialMeta($credential),
        ]);
    }

    public function passkeyLoginSucceeded(Request $request, Authenticatable $user, object $credential): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSKEY_LOGIN_SUCCEEDED,
            'auth_method' => 'passkey',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->credentialMeta($credential),
        ]);
    }

    public function passkeyLoginFailed(Request $request, ?Authenticatable $user, ?string $credentialId, string $reason): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSKEY_LOGIN_FAILED,
            'auth_method' => 'passkey',
            'succeeded' => false,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'reason' => $reason,
            'metadata' => $credentialId !== null ? ['credential_id' => mb_substr($credentialId, 0, self::MAX_PRESENTED_CREDENTIAL_ID_LENGTH)] : null,
        ]);
    }

    public function twoFactorChallengeCreated(Request $request, Authenticatable $user, object $attempt): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_TWO_FACTOR_CHALLENGE_CREATED,
            'auth_method' => 'two_factor',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->attemptMeta($attempt),
        ]);
    }

    public function twoFactorLoginSucceeded(Request $request, Authenticatable $user, object $attempt): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_TWO_FACTOR_SUCCEEDED,
            'auth_method' => 'two_factor',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->attemptMeta($attempt),
        ]);
    }

    public function twoFactorLoginFailed(Request $request, ?Authenticatable $user, ?object $attempt, string $reason): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_TWO_FACTOR_FAILED,
            'auth_method' => 'two_factor',
            'succeeded' => false,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'reason' => $reason,
            'metadata' => $attempt !== null ? $this->attemptMeta($attempt) : null,
        ]);
    }

    public function twoFactorReportedSuspicious(Request $request, Authenticatable $user, object $attempt): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_TWO_FACTOR_REPORTED_SUSPICIOUS,
            'auth_method' => 'two_factor',
            'succeeded' => false,
            'is_suspicious' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->attemptMeta($attempt),
        ]);
    }

    public function passwordResetRequested(Request $request, Authenticatable $user): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSWORD_RESET_REQUESTED,
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
        ]);
    }

    public function passwordResetCompleted(Request $request, Authenticatable $user): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSWORD_RESET_COMPLETED,
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
        ]);
    }

    public function passwordChanged(Request $request, Authenticatable $user): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_PASSWORD_CHANGED,
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
        ]);
    }

    public function signInLinkCreated(Authenticatable $user, object $link): void
    {
        $this->recordWithoutRequest([
            'event' => AuthAuditLog::EVENT_SIGN_IN_LINK_CREATED,
            'auth_method' => 'sign_in_link',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            // The operator's stated reason for issuing the link.
            'reason' => data_get($link, 'reason'),
            'metadata' => $this->signInLinkMeta($link),
        ]);
    }

    public function signInLinksRevoked(Authenticatable $user, int $count, ?string $revokedBy): void
    {
        $this->recordWithoutRequest([
            'event' => AuthAuditLog::EVENT_SIGN_IN_LINKS_REVOKED,
            'auth_method' => 'sign_in_link',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => array_filter(['revoked' => $count, 'revoked_by' => $revokedBy], static fn ($value): bool => $value !== null),
        ]);
    }

    public function signInLinkUsed(Request $request, Authenticatable $user, object $link): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_SIGN_IN_LINK_USED,
            'auth_method' => 'sign_in_link',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => $this->signInLinkMeta($link),
        ]);
    }

    public function signInLinkRejected(Request $request, ?Authenticatable $user, ?object $link, string $reason): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED,
            'auth_method' => 'sign_in_link',
            'succeeded' => false,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'reason' => $reason,
            'metadata' => $link !== null ? $this->signInLinkMeta($link) : null,
        ]);
    }

    public function clientMetadataDocumentRejected(Request $request, string $clientId, string $reason): void
    {
        // The document is resolved before the session starts (and often before anyone signs
        // in), so the signed-in person is recorded only when there already is one to read.
        $user = $request->hasSession() && $request->session()->isStarted() ? $request->user() : null;
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_OAUTH_CLIENT_METADATA_REJECTED,
            'auth_method' => 'oauth',
            'succeeded' => false,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'reason' => $reason,
            'metadata' => $this->clientMetadataMeta($clientId),
        ]);
    }

    public function clientMetadataDocumentAuthorized(Request $request, ?Authenticatable $user, string $clientId, array $scopes, bool $trusted): void
    {
        $this->record($request, [
            'event' => AuthAuditLog::EVENT_OAUTH_CLIENT_METADATA_AUTHORIZED,
            'auth_method' => 'oauth',
            'succeeded' => true,
            'user_id' => $this->userId($user),
            'email' => $this->userEmail($user),
            'metadata' => [...$this->clientMetadataMeta($clientId), 'scopes' => array_values($scopes), 'trusted' => $trusted],
        ]);
    }

    /**
     * Persist one audit row. String fields backed by length-limited columns are
     * clamped so that auditing an event (e.g. a failed login whose reason is a
     * raw exception message) can never throw and escalate the request to a 500.
     *
     * A row written while the session runs under a provider-issued "view as" names who was
     * really acting ({@see self::attributeActor()}).
     *
     * @param  array<string, mixed>  $attributes
     */
    protected function record(Request $request, array $attributes): void
    {
        foreach (['reason' => 255, 'email' => 255] as $key => $limit) {
            if (isset($attributes[$key]) && is_string($attributes[$key])) {
                $attributes[$key] = mb_substr($attributes[$key], 0, $limit);
            }
        }

        AuthAuditLog::create(array_merge([
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
        ], $this->attributeActor(ImpersonationContext::actor($request), $attributes)));
    }

    /**
     * Persist one audit row for an event with no HTTP request of its own (an operator at the
     * console): no address, user agent or session. Called while serving a request that views as
     * someone (an application issuing or revoking from a page), the row still names the actor.
     *
     * @param  array<string, mixed>  $attributes
     */
    protected function recordWithoutRequest(array $attributes): void
    {
        foreach (['reason' => 255, 'email' => 255] as $key => $limit) {
            if (isset($attributes[$key]) && is_string($attributes[$key])) {
                $attributes[$key] = mb_substr($attributes[$key], 0, $limit);
            }
        }

        $attributes = $this->attributeActor(ImpersonationContext::actor(), $attributes);

        AuthAuditLog::create(array_merge([
            'ip_address' => null,
            'user_agent' => null,
            'session_id' => null,
        ], $attributes));
    }

    /**
     * Name who was really acting on a row written under a provider-issued "view as": the actor's
     * provider subject in `acting_subject` (once the column exists) and the actor, with the
     * impersonation id, under `metadata.impersonation`, beside any metadata the row already has.
     * `user_id` stays the person viewed as; `acting_user_id`, a local account, is left alone.
     *
     * @param  array{actor_subject: string, actor_name: string, impersonation_id: string}|null  $actor
     * @param  array<string, mixed>  $attributes
     * @return array<string, mixed>
     */
    protected function attributeActor(?array $actor, array $attributes): array
    {
        if ($actor === null) {
            return $attributes;
        }

        $metadata = $attributes['metadata'] ?? null;
        $attributes['metadata'] = [...(is_array($metadata) ? $metadata : []), 'impersonation' => $actor];
        // Never cut short: a truncated subject could name someone else. One that does not fit
        // stays in the metadata.
        if (mb_strlen($actor['actor_subject']) <= 191 && (new AuthAuditLog)->hasActingSubjectColumn()) {
            $attributes['acting_subject'] = $actor['actor_subject'];
        }

        return $attributes;
    }

    protected function userId(?Authenticatable $user): int|string|null
    {
        return $user?->getAuthIdentifier();
    }

    protected function userEmail(?Authenticatable $user): ?string
    {
        if ($user === null) {
            return null;
        }

        $email = data_get($user, config('bherila-auth.users.email_attribute', 'email'));

        return is_string($email) ? $email : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    protected function credentialMeta(object $credential): ?array
    {
        $meta = array_filter([
            'credential_pk' => data_get($credential, 'id'),
            'credential_id' => data_get($credential, 'credential_id'),
            'aaguid' => data_get($credential, 'aaguid'),
            'name' => data_get($credential, 'name'),
        ], static fn ($value): bool => $value !== null && $value !== '');

        return $meta === [] ? null : $meta;
    }

    /**
     * What identifies a sign-in link in the audit log. Never its secret or the secret's hash.
     *
     * @return array<string, mixed>|null
     */
    protected function signInLinkMeta(object $link): ?array
    {
        $expiresAt = data_get($link, 'expires_at');

        $meta = array_filter([
            'link_id' => data_get($link, 'id'),
            'created_by' => data_get($link, 'created_by'),
            'expires_at' => $expiresAt instanceof \DateTimeInterface ? $expiresAt->format(DATE_ATOM) : $expiresAt,
        ], static fn ($value): bool => $value !== null && $value !== '');

        return $meta === [] ? null : $meta;
    }

    /**
     * The client ID URL (bounded; a client ID is at most 2048 bytes) and its host.
     *
     * @return array<string, string>
     */
    protected function clientMetadataMeta(string $clientId): array
    {
        $host = parse_url($clientId, PHP_URL_HOST);

        return array_filter([
            'client_id' => mb_substr($clientId, 0, 2048),
            'client_host' => is_string($host) ? mb_substr($host, 0, 255) : null,
        ], static fn (?string $value): bool => $value !== null);
    }

    /**
     * @return array<string, mixed>|null
     */
    protected function attemptMeta(object $attempt): ?array
    {
        $meta = array_filter([
            'attempt_id' => data_get($attempt, 'id'),
            'attempt_suspicious' => data_get($attempt, 'is_suspicious'),
        ], static fn ($value): bool => $value !== null);

        return $meta === [] ? null : $meta;
    }
}
