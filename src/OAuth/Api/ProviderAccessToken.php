<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Http\Request;
use Laravel\Passport\Contracts\ScopeAuthorizable;

/**
 * A verified provider-issued API access token, as the `provider-api` guard accepted it.
 *
 * It answers `can()` and `cant()` the way Passport's access token does, so Passport's
 * `CheckToken` middleware and `$user->tokenCan()` read it unchanged when the guard
 * attaches it to the account. It is not a local credential: it has no row, cannot be
 * revoked here, and its `id()` is the provider's `jti`, never a local token key.
 */
readonly class ProviderAccessToken
{
    private const ATTRIBUTE = 'bherila_auth.provider_api_token';

    /**
     * @param  array<string, mixed>  $claims  the verified claims ({@see ApiTokenVerifier}), or a personal
     *                                        token's introspection answer
     */
    final protected function __construct(public array $claims, public bool $personal = false) {}

    /** @param  array<string, mixed>  $claims */
    public static function fromClaims(array $claims, bool $personal = false): self
    {
        return interface_exists(ScopeAuthorizable::class)
            ? new PassportProviderAccessToken($claims, $personal)
            : new self($claims, $personal);
    }

    /** The token the guard accepted for this request, if it accepted one. */
    public static function fromRequest(Request $request): ?self
    {
        $token = $request->attributes->get(self::ATTRIBUTE);

        return $token instanceof self ? $token : null;
    }

    public function attachTo(Request $request): void
    {
        $request->attributes->set(self::ATTRIBUTE, $this);
    }

    public function can(string $scope): bool
    {
        return in_array($scope, $this->scopes(), true);
    }

    public function cant(string $scope): bool
    {
        return ! $this->can($scope);
    }

    /** @return list<string> */
    public function scopes(): array
    {
        return explode(' ', $this->claims['scope']);
    }

    public function id(): string
    {
        return $this->claims['jti'];
    }

    public function subject(): string
    {
        return $this->claims['sub'];
    }

    /** The connected client; null for a personal token, which has none. */
    public function clientId(): ?string
    {
        return is_string($this->claims['client_id'] ?? null) ? $this->claims['client_id'] : null;
    }

    public function audience(): string
    {
        return $this->claims['aud'];
    }

    public function expiresAt(): int
    {
        return $this->claims['exp'];
    }

    public function credentialVersion(): int
    {
        return $this->claims['credential_version'];
    }

    public function authTime(): ?int
    {
        return is_int($this->claims['auth_time'] ?? null) ? $this->claims['auth_time'] : null;
    }

    /** @return list<string> */
    public function amr(): array
    {
        $amr = $this->claims['amr'] ?? [];

        return is_array($amr) && array_is_list($amr) ? array_values(array_filter($amr, 'is_string')) : [];
    }

    public function acr(): ?string
    {
        return is_string($this->claims['acr'] ?? null) ? $this->claims['acr'] : null;
    }
}
