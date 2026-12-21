<?php

namespace BWH\Auth\OAuth\Client;

use OpenSSLAsymmetricKey;

/**
 * JSON Web Key (RFC 7517) parsing and JWS signature checks for `id_token` validation, on
 * PHP's openssl extension alone.
 *
 * Only public signing keys are read: RSA of at least 2048 bits, and EC on P-256 or P-384.
 * A key meant for encryption, or one this client cannot use, is skipped rather than failing
 * the whole set, because providers publish both kinds side by side.
 *
 * @internal
 */
final class JsonWebKeys
{
    /** The most keys a set may hold; a provider's set has a handful during a rotation. */
    public const int MAX_KEYS = 64;

    /** DER AlgorithmIdentifier for rsaEncryption (1.2.840.113549.1.1.1) with NULL parameters. */
    private const string RSA_ALGORITHM = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    /** DER AlgorithmIdentifier for id-ecPublicKey with each named curve. */
    private const array EC_ALGORITHMS = [
        'P-256' => "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07",
        'P-384' => "\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22",
    ];

    /** Coordinate size in bytes for each curve. */
    private const array EC_SIZES = ['P-256' => 32, 'P-384' => 48];

    /** The curve each EC algorithm signs on. */
    private const array EC_CURVES = ['ES256' => 'P-256', 'ES384' => 'P-384'];

    private const array DIGESTS = [
        'RS256' => OPENSSL_ALGO_SHA256,
        'RS384' => OPENSSL_ALGO_SHA384,
        'RS512' => OPENSSL_ALGO_SHA512,
        'ES256' => OPENSSL_ALGO_SHA256,
        'ES384' => OPENSSL_ALGO_SHA384,
    ];

    /**
     * The usable signing keys of a JWK Set document, or null for a document that is not one.
     *
     * @param  array<array-key, mixed>  $document
     * @return list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null
     */
    public static function parseSet(array $document): ?array
    {
        $keys = $document['keys'] ?? null;
        if (! is_array($keys) || ! array_is_list($keys) || count($keys) > self::MAX_KEYS) {
            return null;
        }

        $parsed = [];
        foreach ($keys as $jwk) {
            $key = is_array($jwk) ? self::parseKey($jwk) : null;
            if ($key !== null) {
                $parsed[] = $key;
            }
        }

        return $parsed;
    }

    /**
     * @param  array<array-key, mixed>  $jwk
     * @return array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}|null
     */
    private static function parseKey(array $jwk): ?array
    {
        $kid = $jwk['kid'] ?? null;
        $alg = $jwk['alg'] ?? null;
        $use = $jwk['use'] ?? null;
        $operations = $jwk['key_ops'] ?? null;
        if (($kid !== null && (! is_string($kid) || $kid === '' || strlen($kid) > 256))
            || ($alg !== null && ! in_array($alg, AuthorizationServer::SUPPORTED_ID_TOKEN_ALGORITHMS, true))
            || ($use !== null && $use !== 'sig')
            || ($operations !== null && (! is_array($operations) || ! in_array('verify', $operations, true)))
            // A private key in a published set is a provider's mistake; never use it.
            || array_key_exists('d', $jwk)) {
            return null;
        }

        $pem = match ($jwk['kty'] ?? null) {
            'RSA' => self::rsaPem($jwk),
            'EC' => self::ecPem($jwk),
            default => null,
        };

        return $pem === null ? null : [
            'kid' => $kid,
            'kty' => $jwk['kty'],
            'crv' => $jwk['kty'] === 'EC' ? $jwk['crv'] : null,
            'alg' => $alg,
            'pem' => $pem,
        ];
    }

    /**
     * Whether a parsed key can check a signature made with `$alg`.
     *
     * @param  array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}  $key
     */
    public static function compatible(array $key, string $alg): bool
    {
        if ($key['alg'] !== null && $key['alg'] !== $alg) {
            return false;
        }

        return str_starts_with($alg, 'RS')
            ? $key['kty'] === 'RSA'
            : $key['kty'] === 'EC' && $key['crv'] === (self::EC_CURVES[$alg] ?? null);
    }

    /** Whether `$signature` over `$input` verifies with the PEM public key under `$alg`. */
    public static function verify(string $alg, string $input, string $signature, string $pem): bool
    {
        $digest = self::DIGESTS[$alg] ?? null;
        if ($digest === null) {
            return false;
        }

        if (isset(self::EC_CURVES[$alg])) {
            // JWS carries an EC signature as R || S of fixed size (RFC 7518 §3.4); openssl wants DER.
            $signature = self::derSignature($signature, self::EC_SIZES[self::EC_CURVES[$alg]]);
            if ($signature === null) {
                return false;
            }
        }

        $key = openssl_pkey_get_public($pem);

        return $key instanceof OpenSSLAsymmetricKey && openssl_verify($input, $signature, $key, $digest) === 1;
    }

    /** RFC 7515 base64url, unpadded, strictly: null for anything else. */
    public static function base64UrlDecode(string $value): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]*\z/', $value) !== 1 || strlen($value) % 4 === 1) {
            return null;
        }
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }

    /** @param  array<array-key, mixed>  $jwk */
    private static function rsaPem(array $jwk): ?string
    {
        $modulus = is_string($jwk['n'] ?? null) ? self::base64UrlDecode($jwk['n']) : null;
        $exponent = is_string($jwk['e'] ?? null) ? self::base64UrlDecode($jwk['e']) : null;
        if ($modulus === null || $exponent === null || ltrim($modulus, "\0") === '' || ltrim($exponent, "\0") === ''
            || strlen($exponent) > 8) {
            return null;
        }

        $publicKey = self::der("\x30", self::derInteger($modulus).self::derInteger($exponent));
        $pem = self::pem(self::RSA_ALGORITHM, $publicKey);
        $details = self::details($pem);

        return $details !== null && isset($details['rsa']) && $details['bits'] >= 2048 ? $pem : null;
    }

    /** @param  array<array-key, mixed>  $jwk */
    private static function ecPem(array $jwk): ?string
    {
        $curve = $jwk['crv'] ?? null;
        if (! is_string($curve) || ! isset(self::EC_ALGORITHMS[$curve])) {
            return null;
        }
        $x = is_string($jwk['x'] ?? null) ? self::base64UrlDecode($jwk['x']) : null;
        $y = is_string($jwk['y'] ?? null) ? self::base64UrlDecode($jwk['y']) : null;
        $size = self::EC_SIZES[$curve];
        if ($x === null || $y === null || strlen($x) !== $size || strlen($y) !== $size) {
            return null;
        }

        // An uncompressed point; openssl refuses one that is not on the curve.
        $pem = self::pem(self::EC_ALGORITHMS[$curve], "\x04".$x.$y);
        $details = self::details($pem);

        return $details !== null && isset($details['ec']) ? $pem : null;
    }

    /** A SubjectPublicKeyInfo PEM for an algorithm identifier and the key's bit string contents. */
    private static function pem(string $algorithm, string $publicKey): string
    {
        $info = self::der("\x30", $algorithm.self::der("\x03", "\x00".$publicKey));

        return "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($info), 64, "\n")."-----END PUBLIC KEY-----\n";
    }

    /** @return array<string, mixed>|null */
    private static function details(string $pem): ?array
    {
        $key = openssl_pkey_get_public($pem);
        if (! $key instanceof OpenSSLAsymmetricKey) {
            return null;
        }
        $details = openssl_pkey_get_details($key);

        return is_array($details) ? $details : null;
    }

    /** An R || S signature as a DER SEQUENCE of two INTEGERs, or null when it has the wrong size. */
    private static function derSignature(string $signature, int $size): ?string
    {
        if (strlen($signature) !== 2 * $size) {
            return null;
        }

        return self::der("\x30", self::derInteger(substr($signature, 0, $size)).self::derInteger(substr($signature, $size)));
    }

    /** A positive big-endian integer as DER: leading zeros dropped, one added when the top bit is set. */
    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\0");
        if ($bytes === '' || ord($bytes[0]) > 0x7F) {
            $bytes = "\0".$bytes;
        }

        return self::der("\x02", $bytes);
    }

    private static function der(string $tag, string $contents): string
    {
        $length = strlen($contents);
        if ($length < 0x80) {
            return $tag.chr($length).$contents;
        }
        $encoded = ltrim(pack('N', $length), "\0");

        return $tag.chr(0x80 | strlen($encoded)).$encoded.$contents;
    }
}
