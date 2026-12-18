<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\DelegatedAccess\TrustedUrl;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use SensitiveParameter;
use Throwable;

/** Verify provider-issued RFC 9068 access tokens independently of the application's web guard. */
final readonly class ApiTokenVerifier
{
    public function __construct(private ApiKeySet $keys) {}

    /**
     * @param  list<string>  $ceiling
     * @param  list<string>  $required
     *
     * @throws ApiKeysUnavailable
     */
    public function verify(#[SensitiveParameter] string $token, string $audience, array $ceiling, array $required): ?array
    {
        TrustedUrl::validate($audience);
        if (strlen($token) > 16384 || preg_match('/\A([\w-]+)\.([\w-]+)\.([\w-]+)\z/', $token, $parts) !== 1) {
            return null;
        }
        try {
            $encoder = new JoseEncoder;
            $headers = $encoder->jsonDecode($encoder->base64UrlDecode($parts[1]));
            if (array_diff(array_keys($headers), ['alg', 'typ', 'kid']) || ($headers['alg'] ?? null) !== 'RS256'
                || ! is_string($headers['typ'] ?? null) || ! in_array(strtolower($headers['typ']), ['at+jwt', 'application/at+jwt'], true)
                || ! is_string($headers['kid'] ?? null) || ! preg_match('/\A[\w-]{43}\z/', $headers['kid'])) {
                return null;
            }
            $pem = $this->keys->key($headers['kid']);
            if (! $pem || ! (new Sha256)->verify($encoder->base64UrlDecode($parts[3]), $parts[1].'.'.$parts[2], InMemory::plainText($pem))) {
                return null;
            }

            // Read the signed wire claims. Normalizing the audience to a list would
            // lose the distinction between an API identifier and a Passport client.
            $claims = $encoder->jsonDecode($encoder->base64UrlDecode($parts[2]));
            $now = now()->timestamp;
            if (($claims['iss'] ?? null) !== $this->keys->issuer || ($claims['aud'] ?? null) !== $audience
                || ! is_int($claims['iat'] ?? null) || ! is_int($claims['nbf'] ?? null) || ! is_int($claims['exp'] ?? null)
                || $claims['iat'] > $now || $claims['nbf'] > $now || $claims['exp'] <= $now
                || $claims['exp'] <= $claims['iat'] || $claims['exp'] - $claims['iat'] > 900
                || ! is_int($claims['credential_version'] ?? null) || $claims['credential_version'] < 0) {
                return null;
            }
            foreach (['sub', 'client_id', 'scope', 'jti'] as $field) {
                if (! is_string($claims[$field] ?? null) || trim($claims[$field]) === '') {
                    return null;
                }
            }
            $scopes = explode(' ', $claims['scope']);
            if (array_diff($scopes, $ceiling) || array_diff($required, $scopes)
                || array_intersect($scopes, ['identity:read', 'invitations:admit'])) {
                return null;
            }

            return $claims;
        } catch (ApiKeysUnavailable $error) {
            throw $error;
        } catch (Throwable) {
            return null;
        }
    }
}
