<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\DelegatedAccess\TrustedUrl;
use Firebase\JWT\JWK;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Lcobucci\JWT\Encoding\JoseEncoder;
use OpenSSLAsymmetricKey;
use Throwable;

final readonly class ApiKeySet
{
    private const STALE_SECONDS = 21600;

    private const MAX_BYTES = 65536;

    /** @param list<string> $revoked */
    public function __construct(
        public string $issuer,
        private ?string $pinnedFile = null,
        private array $revoked = [],
    ) {
        TrustedUrl::validate($issuer, issuer: true);
    }

    /** RFC 7638 hashes exactly the required RSA members in lexical order. */
    public static function publicJwk(OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details($key);
        if (! isset($details['rsa']) || $details['bits'] !== 3072) {
            throw new ApiKeysUnavailable;
        }
        $encoder = new JoseEncoder;
        $members = [
            'e' => $encoder->base64UrlEncode($details['rsa']['e']),
            'kty' => 'RSA',
            'n' => $encoder->base64UrlEncode($details['rsa']['n']),
        ];
        $kid = $encoder->base64UrlEncode(hash('sha256', json_encode($members, JSON_THROW_ON_ERROR), true));

        return [...$members, 'kid' => $kid, 'alg' => 'RS256', 'use' => 'sig'];
    }

    public function key(string $kid): ?string
    {
        if (in_array($kid, $this->revoked, true)) {
            return null;
        }
        if ($this->pinnedFile !== null) {
            if (! str_starts_with($this->pinnedFile, '/') || ! is_file($this->pinnedFile)) {
                throw new ApiKeysUnavailable;
            }

            return self::parse((string) @file_get_contents($this->pinnedFile, length: self::MAX_BYTES + 1))[$kid] ?? null;
        }

        // Never follow a key locator in a bearer or use a cache entry from another issuer.
        $cache = 'provider-api:jwks:'.hash('sha256', $this->issuer);
        $last = Cache::get($cache);
        $now = now()->timestamp;
        if (isset($last['keys'][$kid]) && $last['fresh'] > $now) {
            return $last['keys'][$kid];
        }

        $missing = $last && ! isset($last['keys'][$kid]);
        if ($missing && ! Cache::add($cache.':unknown', true, 60)) {
            return null;
        }
        if (Cache::add($cache.':fetch', true, 5)) {
            try {
                $response = Http::acceptJson()->withoutRedirecting()->connectTimeout(2)->timeout(5)
                    ->withOptions(['stream' => true])->get(rtrim($this->issuer, '/').'/.well-known/jwks.json');
                if ($response->ok()) {
                    $keys = self::parse(stream_get_contents($response->resource(), self::MAX_BYTES + 1));
                    $control = (string) $response->header('Cache-Control');
                    $ttl = preg_match('/(?:^|,)\s*max-age="?(\d+)/i', $control, $match) ? min(600, (int) $match[1]) : 600;
                    if (preg_match('/\b(no-store|no-cache)\b/i', $control)) {
                        Cache::forget($cache);
                    } else {
                        Cache::put($cache, ['keys' => $keys, 'fresh' => $now + $ttl], self::STALE_SECONDS);
                    }
                    Cache::forget($cache.':fetch');

                    return $keys[$kid] ?? null;
                }
            } catch (Throwable) {
                // Only a previously validated set can cover a temporary outage.
            }
        }

        if (! $last) {
            throw new ApiKeysUnavailable;
        }

        return $last['keys'][$kid] ?? null;
    }

    /** @return array<string,string> Validated public PEM keys. Never merge sets across rotations. */
    public static function parse(string $json): array
    {
        try {
            if (strlen($json) > self::MAX_BYTES) {
                throw new ApiKeysUnavailable;
            }
            $document = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
            $keys = $document['keys'] ?? null;
            if (! is_array($keys) || ! array_is_list($keys) || count($keys) > 32) {
                throw new ApiKeysUnavailable;
            }
            $verified = [];
            foreach ($keys as $jwk) {
                if (! is_array($jwk) || ($jwk['kty'] ?? null) !== 'RSA' || ($jwk['alg'] ?? null) !== 'RS256'
                    || ($jwk['use'] ?? null) !== 'sig' || ! is_string($jwk['kid'] ?? null)
                    || ! is_string($jwk['n'] ?? null) || strlen($jwk['n']) !== 512
                    || ($jwk['e'] ?? null) !== 'AQAB' || isset($verified[$jwk['kid']])) {
                    throw new ApiKeysUnavailable;
                }
                $key = JWK::parseKey($jwk)->getKeyMaterial();
                $canonical = self::publicJwk($key);
                if (count($jwk) !== count($canonical) || array_diff_assoc($canonical, $jwk)) {
                    throw new ApiKeysUnavailable;
                }
                $verified[$jwk['kid']] = openssl_pkey_get_details($key)['key'];
            }

            return $verified;
        } catch (Throwable) {
            throw new ApiKeysUnavailable;
        }
    }
}
