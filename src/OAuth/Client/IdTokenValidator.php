<?php

namespace BWH\Auth\OAuth\Client;

use JsonException;
use SensitiveParameter;

/**
 * OpenID Connect Core §3.1.3.7 `id_token` validation for an authorization-code response.
 *
 * The signature is checked with a key from the server's pinned JWK Set under an algorithm the
 * server is configured to allow: never `none`, never an HMAC, never a key the token names
 * (`jku`, `jwk`, `x5u` and `x5c` are not read). Then `iss` must be the pinned issuer exactly,
 * `aud` exactly this client (alone), `azp` this client when present, `exp`, `iat` and `nbf`
 * within the leeway, and `nonce` the one the flow sent.
 *
 * Pure apart from the key lookup it is given, so a refusal is a value (null) and never a
 * network call of its own.
 *
 * @internal
 */
final class IdTokenValidator
{
    /** Larger than any provider's id_token; bounds the work done on a hostile one. */
    private const int MAX_BYTES = 16384;

    /**
     * @param  non-empty-list<string>  $algorithms  the `alg` values allowed for this server
     * @param  callable(bool $refresh): (list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null)  $keys
     *                                                                                                                                             the server's keys; with `true`, refetched once for a key ID it does not hold, or null when no refetch is allowed now
     * @return array<string, mixed>|null the token's claims, or null when it is refused
     */
    public static function validate(
        #[SensitiveParameter] mixed $token,
        string $issuer,
        string $clientId,
        #[SensitiveParameter] string $nonce,
        array $algorithms,
        int $leeway,
        int $now,
        callable $keys,
    ): ?array {
        if (! is_string($token) || strlen($token) > self::MAX_BYTES
            || preg_match('/\A([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\z/', $token, $parts) !== 1) {
            return null;
        }

        $header = self::object($parts[1]);
        $claims = self::object($parts[2]);
        $signature = JsonWebKeys::base64UrlDecode($parts[3]);
        if ($header === null || $claims === null || $signature === null || $signature === '') {
            return null;
        }

        $alg = $header['alg'] ?? null;
        $kid = $header['kid'] ?? null;
        $typ = $header['typ'] ?? null;
        if (! is_string($alg) || ! in_array($alg, $algorithms, true)
            || ! in_array($alg, AuthorizationServer::SUPPORTED_ID_TOKEN_ALGORITHMS, true)
            // An extension this client does not understand must not be ignored (RFC 7515 §4.1.11).
            || array_key_exists('crit', $header)
            || ($kid !== null && (! is_string($kid) || $kid === ''))
            || ($typ !== null && (! is_string($typ) || ! in_array(strtolower($typ), ['jwt', 'application/jwt'], true)))) {
            return null;
        }

        $candidates = self::candidates($keys(false), $kid, $alg);
        if ($candidates === [] && $kid !== null) {
            // A key ID the cached set does not hold may be a rotation: look once more.
            $candidates = self::candidates($keys(true), $kid, $alg);
        }
        // Without a key ID, only an unambiguous key is used.
        if ($candidates === [] || ($kid === null && count($candidates) !== 1)) {
            return null;
        }

        $input = $parts[1].'.'.$parts[2];
        $verified = false;
        foreach ($candidates as $key) {
            if (JsonWebKeys::verify($alg, $input, $signature, $key['pem'])) {
                $verified = true;
                break;
            }
        }

        return $verified && self::claimsValid($claims, $issuer, $clientId, $nonce, $leeway, $now) ? $claims : null;
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private static function claimsValid(array $claims, string $issuer, string $clientId, #[SensitiveParameter] string $nonce, int $leeway, int $now): bool
    {
        $audience = $claims['aud'] ?? null;
        $audiences = is_string($audience) ? [$audience] : $audience;
        $authorizedParty = $claims['azp'] ?? null;
        $expires = $claims['exp'] ?? null;
        $issuedAt = $claims['iat'] ?? null;
        $notBefore = $claims['nbf'] ?? null;
        $tokenNonce = $claims['nonce'] ?? null;
        $subject = $claims['sub'] ?? null;

        return ($claims['iss'] ?? null) === $issuer
            // This client alone: an audience it does not know is one it cannot trust (§3.1.3.7 item 3).
            && is_array($audiences) && $audiences !== [] && array_is_list($audiences)
            && array_filter($audiences, static fn (mixed $value): bool => $value !== $clientId) === []
            && ($authorizedParty === null || $authorizedParty === $clientId)
            && is_int($expires) && $expires > $now - $leeway
            && is_int($issuedAt) && $issuedAt <= $now + $leeway
            && ($notBefore === null || (is_int($notBefore) && $notBefore <= $now + $leeway))
            && is_string($tokenNonce) && $nonce !== '' && hash_equals($nonce, $tokenNonce)
            && is_string($subject) && $subject !== '' && strlen($subject) <= 255;
    }

    /**
     * @param  list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null  $keys
     * @return list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>
     */
    private static function candidates(?array $keys, ?string $kid, string $alg): array
    {
        return array_values(array_filter(
            $keys ?? [],
            static fn (array $key): bool => ($kid === null || $key['kid'] === $kid) && JsonWebKeys::compatible($key, $alg),
        ));
    }

    /** @return array<string, mixed>|null a JSON object, decoded */
    private static function object(string $segment): ?array
    {
        $json = JsonWebKeys::base64UrlDecode($segment);
        if ($json === null || ! str_starts_with(ltrim($json), '{')) {
            return null;
        }

        try {
            $decoded = json_decode($json, true, 16, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (JsonException) {
            return null;
        }

        return is_array($decoded) ? $decoded : null;
    }
}
