<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\DelegatedAccess\TrustedUrl;
use Firebase\JWT\JWK;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Lcobucci\JWT\Encoding\JoseEncoder;
use OpenSSLAsymmetricKey;
use Throwable;

final readonly class ApiKeySet
{
    private const STALE_SECONDS = 21600;

    private const MAX_BYTES = 65536;

    /**
     * @param  list<string>  $revoked
     * @param  string|null  $cacheStore  Null uses `bherila-auth.provider_api.cache_store`, then the default store.
     */
    public function __construct(
        public string $issuer,
        private ?string $pinnedFile = null,
        private array $revoked = [],
        private ?string $cacheStore = null,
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
        try {
            // Resolving the store is part of the read: a driver that cannot start is an outage too.
            $store = Cache::store($this->cacheStore ?? config('bherila-auth.provider_api.cache_store'));
            $last = $store->get($cache);
        } catch (Throwable) {
            // The cache holds nothing that cannot be refetched: an outage costs a fetch per check.
            self::reportUncached();
            $fetched = $this->fetch() ?? throw new ApiKeysUnavailable;

            return $fetched['keys'][$kid] ?? null;
        }
        $now = now()->timestamp;
        if (isset($last['keys'][$kid]) && $last['fresh'] > $now) {
            return $last['keys'][$kid];
        }

        try {
            $missing = $last && ! isset($last['keys'][$kid]);
            if ($missing && ! $store->add($cache.':unknown', true, 60)) {
                return null;
            }
            $fetching = $store->add($cache.':fetch', true, 5);
        } catch (Throwable) {
            self::reportUncached();
            $fetching = true;
        }
        if ($fetching && ($fetched = $this->fetch()) !== null) {
            try {
                if ($fetched['cacheable']) {
                    $store->put($cache, ['keys' => $fetched['keys'], 'fresh' => $now + $fetched['ttl']], self::STALE_SECONDS);
                } else {
                    $store->forget($cache);
                }
                $store->forget($cache.':fetch');
            } catch (Throwable) {
                self::reportUncached();
            }

            return $fetched['keys'][$kid] ?? null;
        }

        if (! $last) {
            throw new ApiKeysUnavailable;
        }

        return $last['keys'][$kid] ?? null;
    }

    /**
     * One request for the issuer's key set. Null for any failure, including a malformed set,
     * so only a previously validated set can cover a temporary outage.
     *
     * @return array{keys: array<string,string>, ttl: int, cacheable: bool}|null
     */
    private function fetch(): ?array
    {
        try {
            $response = Http::acceptJson()->withoutRedirecting()->connectTimeout(2)->timeout(5)
                ->withOptions(['stream' => true])->get(rtrim($this->issuer, '/').'/.well-known/jwks.json');
            if (! $response->ok()) {
                return null;
            }
            $keys = self::parse(stream_get_contents($response->resource(), self::MAX_BYTES + 1));
            $control = (string) $response->header('Cache-Control');

            return [
                'keys' => $keys,
                'ttl' => preg_match('/(?:^|,)\s*max-age="?(\d+)/i', $control, $match) ? min(600, (int) $match[1]) : 600,
                'cacheable' => ! preg_match('/\b(no-store|no-cache)\b/i', $control),
            ];
        } catch (Throwable) {
            return null;
        }
    }

    /** A degradation, not an outage: every check still reaches its source. */
    private static function reportUncached(): void
    {
        Log::warning('Provider API cache store unavailable; the key set is fetched without caching.');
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
