<?php

namespace BWH\Auth\OAuth\Impersonation;

use BWH\Auth\OAuth\OAuthClient;
use Carbon\CarbonImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * The provider-issued "view as" this session runs under, if any (docs/impersonation.md).
 *
 * The signed-in account is the person viewed as; this says who is really at the keyboard, why,
 * and until when. Use {@see current()} for a banner, and the `NotImpersonating` middleware for
 * routes that must never run as someone else. `EnforceImpersonation` ends the session at its
 * deadline, when the provider says it has ended, or when the feature is turned off.
 */
final readonly class ImpersonationContext
{
    public const SESSION_KEY = 'bherila_auth.impersonation';

    public function __construct(
        /** The local account signed in: the person viewed as. */
        public string $user,
        /** Their provider subject. */
        public string $subject,
        public string $actorSubject,
        public string $actorName,
        /** The provider's opaque impersonation id. */
        public string $id,
        /** The deadline, Unix seconds. */
        public int $expiresAt,
        public string $reason,
        /** When the provider last confirmed it, Unix seconds. */
        public int $checkedAt,
    ) {}

    /** Whether this application accepts a provider-issued "view as" (`bherila-auth.impersonation.enabled`). */
    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.impersonation.enabled', false);
    }

    /** The impersonation of this request's session, or null for an ordinary session. */
    public static function current(Request $request): ?self
    {
        if (! $request->hasSession()) {
            return null;
        }

        return self::fromArray($request->session()->get(self::SESSION_KEY));
    }

    /** Whether the session carries an impersonation marker at all, well formed or not. */
    public static function present(Request $request): bool
    {
        return $request->hasSession() && $request->session()->has(self::SESSION_KEY);
    }

    /** Mark the session just signed in as `$account` as running under `$claims`. */
    public static function start(Request $request, Authenticatable $account, string $subject, ImpersonationClaims $claims): self
    {
        $context = new self(
            user: (string) $account->getAuthIdentifier(),
            subject: $subject,
            actorSubject: $claims->actorSubject,
            actorName: $claims->actorName,
            id: $claims->id,
            expiresAt: $claims->expiresAt,
            reason: $claims->reason,
            checkedAt: CarbonImmutable::now()->getTimestamp(),
        );
        $request->session()->put(self::SESSION_KEY, $context->toSession());

        return $context;
    }

    /** The same impersonation, confirmed by the provider now, with its deadline as it reported it. */
    public function confirmed(Request $request, int $expiresAt): self
    {
        $context = new self($this->user, $this->subject, $this->actorSubject, $this->actorName, $this->id,
            min($this->expiresAt, $expiresAt), $this->reason, CarbonImmutable::now()->getTimestamp());
        $request->session()->put(self::SESSION_KEY, $context->toSession());

        return $context;
    }

    public function expired(?int $now = null): bool
    {
        return $this->expiresAt <= ($now ?? CarbonImmutable::now()->getTimestamp());
    }

    /**
     * Where "Stop viewing as" goes once the session here has ended: the provider's end-session
     * endpoint, which ends the impersonation without signing the actor out of the provider and
     * returns them to the directory.
     */
    public function endSessionUrl(OAuthClient $oauth): string
    {
        $url = $oauth->endSessionUrl(url('/'));
        $base = strtok($url, '?');
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        unset($query['post_logout_redirect_uri']);

        return $base.'?'.http_build_query([...$query, ImpersonationLaunch::PARAMETER => $this->id]);
    }

    /**
     * For a banner: who is viewing, why, and until when (RFC 3339 UTC).
     *
     * @return array{actor_name: string, reason: string, expires_at: string}
     */
    public function toArray(): array
    {
        return [
            'actor_name' => $this->actorName,
            'reason' => $this->reason,
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', $this->expiresAt),
        ];
    }

    /** @return array<string, string|int> */
    private function toSession(): array
    {
        return [
            'user' => $this->user,
            'subject' => $this->subject,
            'actor_subject' => $this->actorSubject,
            'actor_name' => $this->actorName,
            'id' => $this->id,
            'expires_at' => $this->expiresAt,
            'reason' => $this->reason,
            'checked_at' => $this->checkedAt,
        ];
    }

    private static function fromArray(mixed $data): ?self
    {
        if (! is_array($data)) {
            return null;
        }
        foreach (['user', 'subject', 'actor_subject', 'actor_name', 'id', 'reason'] as $key) {
            if (! is_string($data[$key] ?? null)) {
                return null;
            }
        }
        if (! is_int($data['expires_at'] ?? null) || ! is_int($data['checked_at'] ?? null)) {
            return null;
        }

        return new self($data['user'], $data['subject'], $data['actor_subject'], $data['actor_name'], $data['id'],
            $data['expires_at'], $data['reason'], $data['checked_at']);
    }
}
