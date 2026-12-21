<?php

namespace BWH\Auth\Tests;

use BWH\Auth\OAuth\Client\IdTokenValidator;
use BWH\Auth\OAuth\Client\JsonWebKeys;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\TestCase;

/** JWK parsing and `id_token` signature and claim checks, on generated keys only. */
final class IdTokenValidatorTest extends TestCase
{
    private const string ISSUER = 'https://openid.example.test';

    private const string CLIENT = 'client-1';

    private const string NONCE = 'nonce-1';

    private const int NOW = 1_800_000_000;

    public function test_only_public_signing_keys_this_client_can_use_are_read(): void
    {
        $rsa = self::key(OPENSSL_KEYTYPE_RSA);
        $weak = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->assertInstanceOf(OpenSSLAsymmetricKey::class, $weak);

        $keys = JsonWebKeys::parseSet(['keys' => [
            self::jwk($rsa, 'usable'),
            ['use' => 'enc'] + self::jwk($rsa, 'encryption'),
            ['d' => 'private'] + self::jwk($rsa, 'private'),
            ['alg' => 'HS256'] + self::jwk($rsa, 'hmac'),
            self::jwk($weak, 'weak'),
            ['kty' => 'oct', 'kid' => 'secret', 'k' => 'c2VjcmV0'],
            ['kty' => 'EC', 'kid' => 'off-curve', 'crv' => 'P-256', 'x' => str_repeat('A', 43), 'y' => str_repeat('A', 43)],
        ]]);

        $this->assertSame(['usable'], array_column($keys ?? [], 'kid'));
        $this->assertNull(JsonWebKeys::parseSet(['keys' => 'not-a-list']));
        $this->assertNull(JsonWebKeys::parseSet(['keys' => array_fill(0, JsonWebKeys::MAX_KEYS + 1, self::jwk($rsa, 'many'))]));
    }

    public function test_rsa_and_ec_signatures_verify_under_their_own_algorithm_only(): void
    {
        $rsa = self::key(OPENSSL_KEYTYPE_RSA);
        $p256 = self::key(OPENSSL_KEYTYPE_EC, 'prime256v1');
        $p384 = self::key(OPENSSL_KEYTYPE_EC, 'secp384r1');
        $keys = JsonWebKeys::parseSet(['keys' => [self::jwk($rsa, 'rsa'), self::jwk($p256, 'p256'), self::jwk($p384, 'p384')]]);
        $allowed = ['RS256', 'ES256', 'ES384'];

        $this->assertNotNull($this->validate(self::sign($rsa, 'RS256', 'rsa'), $keys, $allowed));
        $this->assertNotNull($this->validate(self::sign($p256, 'ES256', 'p256'), $keys, $allowed));
        $this->assertNotNull($this->validate(self::sign($p384, 'ES384', 'p384'), $keys, $allowed));

        // Not allowed for this server, or claimed for a key of another kind.
        $this->assertNull($this->validate(self::sign($p256, 'ES256', 'p256'), $keys, ['RS256']));
        $this->assertNull($this->validate(self::sign($p256, 'ES256', 'rsa'), $keys, $allowed));
        $this->assertNull($this->validate(self::sign($p384, 'ES384', 'p256'), $keys, $allowed));
    }

    public function test_a_token_without_a_key_id_needs_exactly_one_fitting_key(): void
    {
        $first = self::key(OPENSSL_KEYTYPE_RSA);
        $second = self::key(OPENSSL_KEYTYPE_RSA);
        $token = self::sign($first, 'RS256', null);

        $this->assertNotNull($this->validate($token, JsonWebKeys::parseSet(['keys' => [self::jwk($first, 'a')]])));
        $this->assertNull($this->validate($token, JsonWebKeys::parseSet(['keys' => [self::jwk($first, 'a'), self::jwk($second, 'b')]])));
    }

    public function test_an_unknown_key_id_asks_for_one_refetch_and_never_more(): void
    {
        $old = self::key(OPENSSL_KEYTYPE_RSA);
        $new = self::key(OPENSSL_KEYTYPE_RSA);
        $requests = [];
        $keys = function (bool $refresh) use (&$requests, $old, $new): ?array {
            $requests[] = $refresh;

            return JsonWebKeys::parseSet(['keys' => [self::jwk($refresh ? $new : $old, $refresh ? 'new' : 'old')]]);
        };

        $this->assertNotNull(IdTokenValidator::validate(self::sign($new, 'RS256', 'new'), self::ISSUER, self::CLIENT, self::NONCE, ['RS256'], 60, self::NOW, $keys));
        $this->assertSame([false, true], $requests);

        $requests = [];
        $this->assertNull(IdTokenValidator::validate(self::sign($new, 'RS256', 'missing'), self::ISSUER, self::CLIENT, self::NONCE, ['RS256'], 60, self::NOW, $keys));
        $this->assertSame([false, true], $requests);
    }

    public function test_malformed_tokens_and_headers_are_refused(): void
    {
        $rsa = self::key(OPENSSL_KEYTYPE_RSA);
        $keys = JsonWebKeys::parseSet(['keys' => [self::jwk($rsa, 'rsa')]]);

        foreach ([
            null,
            '',
            'a.b',
            self::sign($rsa, 'RS256', 'rsa').'.extra',
            self::sign($rsa, 'RS256', 'rsa', headers: ['crit' => ['exp']]),
            self::sign($rsa, 'RS256', 'rsa', headers: ['typ' => 'at+jwt']),
            self::sign($rsa, 'RS256', 'rsa', headers: ['kid' => 7]),
            str_repeat('a', 20000),
        ] as $token) {
            $this->assertNull($this->validate($token, $keys));
        }
    }

    /**
     * @param  list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null  $keys
     * @param  non-empty-list<string>  $algorithms
     * @return array<string, mixed>|null
     */
    private function validate(mixed $token, ?array $keys, array $algorithms = ['RS256']): ?array
    {
        return IdTokenValidator::validate($token, self::ISSUER, self::CLIENT, self::NONCE, $algorithms, 60, self::NOW, static fn (): ?array => $keys);
    }

    private static function key(int $type, ?string $curve = null): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new($curve === null
            ? ['private_key_bits' => 2048, 'private_key_type' => $type]
            : ['private_key_type' => $type, 'curve_name' => $curve]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);

        return $key;
    }

    /** @return array<string, string> */
    private static function jwk(OpenSSLAsymmetricKey $key, string $kid): array
    {
        $details = openssl_pkey_get_details($key);
        if (isset($details['rsa'])) {
            return ['kty' => 'RSA', 'kid' => $kid, 'n' => self::encode($details['rsa']['n']), 'e' => self::encode($details['rsa']['e'])];
        }

        // OpenSSL drops a coordinate's leading zero bytes; a JWK keeps its full length (RFC 7518 §6.2.1.2).
        $size = intdiv($details['bits'], 8);

        return [
            'kty' => 'EC',
            'kid' => $kid,
            'crv' => $details['bits'] === 256 ? 'P-256' : 'P-384',
            'x' => self::encode(str_pad($details['ec']['x'], $size, "\0", STR_PAD_LEFT)),
            'y' => self::encode(str_pad($details['ec']['y'], $size, "\0", STR_PAD_LEFT)),
        ];
    }

    /** @param  array<string, mixed>  $headers */
    private static function sign(OpenSSLAsymmetricKey $key, string $alg, ?string $kid, array $headers = []): string
    {
        $header = array_filter(['alg' => $alg, 'typ' => 'JWT', 'kid' => $kid, ...$headers], static fn (mixed $value): bool => $value !== null);
        $claims = ['iss' => self::ISSUER, 'aud' => self::CLIENT, 'sub' => 'subject-1', 'iat' => self::NOW, 'exp' => self::NOW + 300, 'nonce' => self::NONCE];
        $input = self::encode(json_encode($header)).'.'.self::encode(json_encode($claims));
        $digest = ['RS256' => OPENSSL_ALGO_SHA256, 'ES256' => OPENSSL_ALGO_SHA256, 'ES384' => OPENSSL_ALGO_SHA384][$alg];
        openssl_sign($input, $signature, $key, $digest);

        if ($alg !== 'RS256') {
            $signature = self::rawSignature($signature, $alg === 'ES256' ? 32 : 48);
        }

        return $input.'.'.self::encode($signature);
    }

    /** A DER ECDSA signature as JWS R || S (RFC 7518 §3.4). */
    private static function rawSignature(string $der, int $size): string
    {
        $offset = ord($der[1]) & 0x80 ? 2 + (ord($der[1]) & 0x7F) : 2;
        $parts = [];
        for ($i = 0; $i < 2; $i++) {
            $length = ord($der[$offset + 1]);
            $parts[] = str_pad(ltrim(substr($der, $offset + 2, $length), "\0"), $size, "\0", STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return implode('', $parts);
    }

    private static function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
