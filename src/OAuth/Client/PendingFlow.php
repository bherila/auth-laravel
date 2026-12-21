<?php

namespace BWH\Auth\OAuth\Client;

use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\IdentityNamespace;
use Illuminate\Contracts\Session\Session;
use Illuminate\Support\Carbon;

/**
 * An authorization request that has not yet been answered.
 *
 * It records the server and exact issuer, callback, resource, PKCE verifier, required `iss`,
 * the OpenID Connect `nonce` (for a server whose identity is an `id_token`), signed-in person (and, for a guest sign-in or a re-authentication, the starting browser),
 * start time and requested scope. Named-server flows live in the configured
 * cache independently of session saves, and are consumed under a cache lock before any check
 * or token exchange. Sign-in flows retain their legacy session keys and behavior.
 *
 * @internal
 */
final readonly class PendingFlow
{
    public const string LEGACY_STATE_KEY = 'oauth.login.state';

    public const string LEGACY_VERIFIER_KEY = 'oauth.login.code_verifier';

    public const string LEGACY_BINDING_KEY = 'oauth.login.binding';

    public function __construct(
        public string $server,
        public string $issuer,
        public string $callback,
        public ?string $resource,
        public string $verifier,
        public bool $issuerRequired,
        public bool $userBound,
        public ?string $user,
        public ?int $startedAt,
        public ?string $scope = null,
        public ?AuthenticationRequirement $requirement = null,
        public ?string $identityNamespace = null,
        /** The digest of the starting browser's {@see GuestFlowBinding}, for a browser-bound flow only. */
        public ?string $guest = null,
        /** A signed-in person signing in again through the server: browser-bound and person-bound. */
        public bool $reauthentication = false,
        /** The `nonce` sent, which the `id_token` must carry; null for a server without one. */
        public ?string $nonce = null,
        /** A forced sign-in at a server that may not report `auth_time` ({@see ForcedSignIn}). */
        public bool $authTimeOptional = false,
    ) {}

    public function store(Session $session, string $state): void
    {
        if ($this->server === AuthorizationServer::DEFAULT) {
            $session->put([
                self::LEGACY_STATE_KEY => $state,
                self::LEGACY_VERIFIER_KEY => $this->verifier,
                self::LEGACY_BINDING_KEY => $this->binding(),
            ]);

            return;
        }

        PendingFlowCache::store($state, $this->binding() + [
            'verifier' => $this->verifier,
            'identity_namespace' => $this->identityNamespace,
            // Only browser-bound flows carry these keys, so a connect flow's entry is unchanged.
            ...($this->guest === null ? [] : ['guest' => $this->guest]),
            ...($this->reauthentication ? ['reauthentication' => true] : []),
        ], self::ttl($this->guest !== null));
    }

    /**
     * Consume a named-server cache entry, or the sign-in provider's legacy session flow.
     *
     * For the sign-in provider, a session holding only the legacy state and verifier (one
     * started before this binding existed, or seeded by an application's test) yields a
     * flow with no user or start time recorded; `$unbound` supplies the rest from the
     * current configuration.
     *
     * @param  callable(string $verifier): self  $unbound
     */
    public static function pull(Session $session, string $server, mixed $state, callable $unbound): ?self
    {
        if ($server === AuthorizationServer::DEFAULT) {
            $expected = $session->pull(self::LEGACY_STATE_KEY);
            $verifier = $session->pull(self::LEGACY_VERIFIER_KEY);
            $binding = $session->pull(self::LEGACY_BINDING_KEY);

            if (! is_string($expected) || ! is_string($state) || ! hash_equals($expected, $state)
                || ! is_string($verifier) || $verifier === '') {
                return null;
            }

            return $binding === null ? $unbound($verifier) : self::fromBinding($binding, $verifier);
        }

        if (! is_string($state) || $state === '') {
            return null;
        }

        $binding = PendingFlowCache::pull($state);

        return is_array($binding) ? self::fromBinding($binding, $binding['verifier'] ?? null) : null;
    }

    public function isExpired(): bool
    {
        return $this->startedAt !== null
            && Carbon::now()->getTimestamp() - $this->startedAt > self::ttl($this->guest !== null);
    }

    /** @return array<string, mixed> */
    private function binding(): array
    {
        return [
            'server' => $this->server,
            'issuer' => $this->issuer,
            'callback' => $this->callback,
            'resource' => $this->resource,
            'issuer_required' => $this->issuerRequired,
            'user' => $this->user,
            'started_at' => $this->startedAt,
            'scope' => $this->scope,
            'requirement' => $this->requirement?->toArray(),
            // Only OpenID Connect flows carry these keys, so every other entry is unchanged.
            ...($this->nonce === null ? [] : ['nonce' => $this->nonce]),
            ...($this->authTimeOptional ? ['auth_time_optional' => true] : []),
        ];
    }

    private static function fromBinding(mixed $binding, mixed $verifier): ?self
    {
        if (! is_array($binding)
            || ! is_string($binding['server'] ?? null)
            || ! is_string($binding['issuer'] ?? null)
            || ! is_string($binding['callback'] ?? null)
            || ! (is_string($binding['resource'] ?? null) || ($binding['resource'] ?? null) === null)
            || ! is_bool($binding['issuer_required'] ?? null)
            || ! (is_string($binding['user'] ?? null) || ($binding['user'] ?? null) === null)
            || ! is_int($binding['started_at'] ?? null)
            || ! (is_string($binding['scope'] ?? null) || ($binding['scope'] ?? null) === null)
            || ! is_string($verifier) || $verifier === '') {
            return null;
        }

        // A guest sign-in has a browser digest and no person; a re-authentication has both, and
        // the person's realm. Anything else is not a flow.
        $guest = $binding['guest'] ?? null;
        $reauthentication = $binding['reauthentication'] ?? false;
        if (! is_bool($reauthentication)
            || ($reauthentication && ($guest === null || $binding['user'] === null || $binding['user'] === ''
                || ! IdentityNamespace::valid($binding['identity_namespace'] ?? null)))) {
            return null;
        }
        if ($guest !== null && (! GuestFlowBinding::isDigest($guest) || ($binding['user'] !== null) !== $reauthentication)) {
            return null;
        }

        $nonce = $binding['nonce'] ?? null;
        $authTimeOptional = $binding['auth_time_optional'] ?? false;
        if (($nonce !== null && (! is_string($nonce) || $nonce === '')) || ! is_bool($authTimeOptional)) {
            return null;
        }

        // A requirement that can't be read must not turn into no requirement.
        $requirement = AuthenticationRequirement::fromArray($binding['requirement'] ?? null);
        if (($binding['requirement'] ?? null) !== null && $requirement === null) {
            return null;
        }

        return new self(
            server: $binding['server'],
            issuer: $binding['issuer'],
            callback: $binding['callback'],
            resource: $binding['resource'],
            verifier: $verifier,
            issuerRequired: $binding['issuer_required'],
            userBound: true,
            user: $binding['user'],
            startedAt: $binding['started_at'],
            scope: $binding['scope'] ?? null,
            requirement: $requirement,
            identityNamespace: $binding['identity_namespace'] ?? IdentityNamespace::LEGACY,
            guest: $guest,
            reauthentication: $reauthentication,
            nonce: $nonce,
            authTimeOptional: $authTimeOptional,
        );
    }

    /** Seconds a flow may wait: `guest_flow_ttl` for a guest sign-in, else `pending_flow_ttl`. */
    private static function ttl(bool $guest = false): int
    {
        [$key, $default] = $guest ? ['guest_flow_ttl', 600] : ['pending_flow_ttl', 1800];
        $ttl = config('bherila-auth.oauth_client.'.$key, $default);

        return is_int($ttl) && $ttl > 0 ? $ttl : $default;
    }
}
