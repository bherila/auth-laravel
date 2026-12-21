<?php

namespace BWH\Auth\OAuth\Client;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Throwable;

/**
 * One authorization server's pinned JWK Set, fetched from its configured `jwks_path` and
 * cached for `oauth_client.jwks_cache_seconds` (3600).
 *
 * A key ID the cached set does not hold gets one refetch, at most once a minute per set,
 * whoever asks: a token naming random key IDs costs the provider one request a minute, not
 * one per sign-in. A refetched set replaces the cached one; sets are never merged. A caller
 * that finds another request has already refetched reads the set that one stored.
 *
 * A set that cannot be read, or holds no key this client can use, is a 503 and is never
 * cached: there is nothing to check a signature with, and the person is told to try again
 * rather than that they were refused.
 *
 * @internal
 */
final class JsonWebKeySet
{
    private const string CACHE_PREFIX = 'bherila-auth:oauth-client:jwks:';

    /** Seconds between refetches of one set for an unknown key ID. */
    private const int REFETCH_INTERVAL = 60;

    private const int MAX_BYTES = 65536;

    /** Whether this instance has fetched the set itself, so a refetch would learn nothing new. */
    private bool $fetched = false;

    public function __construct(
        private readonly string $uri,
        private readonly ?OAuthHttpTransport $transport = null,
    ) {}

    /**
     * The set's usable keys. With `$refresh`, a refetch for an unknown key ID; when one is not
     * allowed now, the cached set again, which another request may have replaced since it was
     * first read. Null when there is nothing newer to look at.
     *
     * @return list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null
     */
    public function keys(bool $refresh = false): ?array
    {
        $cacheKey = self::CACHE_PREFIX.hash('sha256', $this->uri);

        if ($refresh) {
            if ($this->fetched) {
                return null;
            }

            return Cache::add($cacheKey.':refetch', true, self::REFETCH_INTERVAL)
                ? $this->fetchAndRemember($cacheKey)
                : self::cached($cacheKey);
        }

        return self::cached($cacheKey) ?? $this->fetchAndRemember($cacheKey);
    }

    /** @return list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null */
    private static function cached(string $cacheKey): ?array
    {
        $cached = Cache::get($cacheKey);

        return is_array($cached) && $cached !== [] && array_is_list($cached) ? $cached : null;
    }

    /** @return list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}> */
    private function fetchAndRemember(string $cacheKey): array
    {
        $keys = $this->fetch();
        abort_if($keys === null || $keys === [], 503, "The identity provider's signing keys could not be read.");
        $this->fetched = true;
        Cache::put($cacheKey, $keys, self::ttl());

        return $keys;
    }

    /** @return list<array{kid: string|null, kty: string, crv: string|null, alg: string|null, pem: string}>|null */
    private function fetch(): ?array
    {
        try {
            $request = Http::acceptJson()->withoutRedirecting()->connectTimeout(5)->timeout(5)->withOptions(['stream' => true]);
            $request = $this->transport?->prepare($request, $this->uri) ?? $request;
            $response = $request->get($this->uri);
            if ($response->status() !== 200) {
                return null;
            }
            $body = stream_get_contents($response->resource(), self::MAX_BYTES + 1);
            if (! is_string($body) || strlen($body) > self::MAX_BYTES) {
                return null;
            }
            $document = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        }

        return is_array($document) ? JsonWebKeys::parseSet($document) : null;
    }

    private static function ttl(): int
    {
        $ttl = config('bherila-auth.oauth_client.jwks_cache_seconds', 3600);

        return is_int($ttl) && $ttl > 0 ? $ttl : 3600;
    }
}
