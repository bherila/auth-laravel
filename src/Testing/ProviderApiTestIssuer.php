<?php

namespace BWH\Auth\Testing;

use BWH\Auth\OAuth\Api\ApiKeySet;
use BWH\Auth\OAuth\Api\ProviderApi;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use Firebase\JWT\JWT;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use LogicException;
use OpenSSLAsymmetricKey;

/**
 * A local issuer of provider API access tokens, for an application's tests and quick local
 * runs that should not need a running provider.
 *
 *     $issuer = ProviderApiTestIssuer::install();
 *     $this->withToken($issuer->tokenFor($user, 'mcp', 'mcp:use'))->postJson('/api/v1/mcp', ...);
 *
 * It enables `provider_api`, pins its own key set in a file (`provider_api.pinned_jwks_file`), so
 * the guard never fetches one, and mints RFC 9068 tokens with the audience, scopes and
 * authentication context a test chooses. It refuses to run outside the `testing` and `local`
 * environments: a deployment that loaded it would accept tokens anyone holding the key could mint.
 */
final class ProviderApiTestIssuer
{
    public const DEFAULT_ISSUER = 'https://provider.example.test';

    /** One key per process: generating a 3072-bit key takes most of a second. */
    private static ?OpenSSLAsymmetricKey $privateKey = null;

    /** @var array<string, string> */
    private readonly array $jwk;

    private function __construct(public readonly string $issuer, public readonly string $keySetFile)
    {
        self::$privateKey ??= openssl_pkey_new(['private_key_bits' => 3072, 'private_key_type' => OPENSSL_KEYTYPE_RSA])
            ?: throw new LogicException('The test issuer could not generate a key.');
        $this->jwk = ApiKeySet::publicJwk(self::$privateKey);
        file_put_contents($keySetFile, json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
    }

    /**
     * Enable provider API tokens against this issuer. Keeps a configured `provider_api.issuer`,
     * else uses {@see DEFAULT_ISSUER}. The key set is written to `$keySetFile`, or a new temporary file.
     */
    public static function install(?string $keySetFile = null): self
    {
        if (! app()->environment(['testing', 'local'])) {
            throw new LogicException('The provider API test issuer runs only in the testing and local environments.');
        }
        $issuer = config('bherila-auth.provider_api.issuer');
        $issuer = is_string($issuer) && $issuer !== '' ? $issuer : self::DEFAULT_ISSUER;
        $keySetFile ??= tempnam(sys_get_temp_dir(), 'provider-api-jwks-') ?: throw new LogicException('No temporary file for the key set.');

        $installed = new self($issuer, $keySetFile);
        config([
            'bherila-auth.provider_api.enabled' => true,
            'bherila-auth.provider_api.issuer' => $issuer,
            'bherila-auth.provider_api.pinned_jwks_file' => $keySetFile,
        ]);

        return $installed;
    }

    /** The public key ID the tokens name. */
    public function keyId(): string
    {
        return $this->jwk['kid'];
    }

    /**
     * A token for the account bound to `$user` at sign-in.
     *
     * @param  list<string>|string  $scopes
     * @param  array<string, mixed>  $claims  overrides, e.g. `auth_time`, `amr`, `acr`, `exp`
     */
    public function tokenFor(Model $user, string $resource, array|string $scopes, array $claims = []): string
    {
        $accounts = RelyingPartyAccounts::configured();
        $subject = $user->getAttribute($accounts->subjectColumn());
        if ($user->getAttribute($accounts->providerColumn()) !== ProviderApi::provider() || ! is_string($subject) || $subject === '') {
            // The guard resolves (provider, subject), so another provider's subject would reach
            // another account or none. Use token() to mint for an arbitrary subject.
            throw new LogicException('The account is not bound to a subject at the configured provider.');
        }

        return $this->token($subject, $resource, $scopes, $claims);
    }

    /**
     * A token for a provider subject. `$resource` is a configured resource's name or identifier.
     *
     * @param  list<string>|string  $scopes
     * @param  array<string, mixed>  $claims  overrides; a null value removes the claim
     * @param  array<string, string>  $headers  header overrides, e.g. `['typ' => 'JWT']`
     */
    public function token(string $subject, string $resource, array|string $scopes, array $claims = [], array $headers = []): string
    {
        $audience = array_key_exists($resource, OAuthResourceIndicator::resources())
            ? OAuthResourceIndicator::resource($resource)
            : $resource;
        $now = now()->timestamp;
        $payload = array_filter([
            'iss' => $this->issuer,
            'sub' => $subject,
            'aud' => $audience,
            'client_id' => 'test-client',
            'scope' => is_array($scopes) ? implode(' ', $scopes) : $scopes,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + 300,
            'jti' => (string) Str::uuid(),
            'auth_time' => $now,
            'amr' => ['pwd'],
            'credential_version' => 0,
            ...$claims,
        ], static fn (mixed $value): bool => $value !== null);

        return JWT::encode($payload, self::$privateKey, 'RS256', $this->keyId(), ['typ' => 'at+jwt', ...$headers]);
    }
}
