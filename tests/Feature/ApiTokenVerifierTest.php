<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Api\ApiKeySet;
use BWH\Auth\OAuth\Api\ApiKeysUnavailable;
use BWH\Auth\OAuth\Api\ApiTokenVerifier;
use BWH\Auth\OAuth\Api\CacheOutageWarning;
use BWH\Auth\Tests\TestCase;
use Firebase\JWT\JWT;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use OpenSSLAsymmetricKey;
use ReflectionClass;
use RuntimeException;

final class ApiTokenVerifierTest extends TestCase
{
    private const ISSUER = 'https://login.example.test/auth';

    private const KEYS = self::ISSUER.'/.well-known/jwks.json';

    private const MCP = 'https://app.example.test/api/mcp';

    private static OpenSSLAsymmetricKey $private;

    private array $jwk;

    protected function setUp(): void
    {
        parent::setUp();
        self::$private ??= openssl_pkey_new(['private_key_bits' => 3072]);
        $this->jwk = ApiKeySet::publicJwk(self::$private);
        // The outage warning is throttled across requests; each test starts unwarned.
        CacheOutageWarning::forget();
    }

    private function token(array $claims = [], array $headers = []): string
    {
        $now = now()->timestamp;

        return JWT::encode([
            'iss' => self::ISSUER, 'sub' => 'person', 'aud' => self::MCP, 'client_id' => 'app',
            'iat' => $now, 'nbf' => $now, 'exp' => $now + 300, 'scope' => 'mcp:use',
            'credential_version' => 4, 'jti' => 'unique', ...$claims,
        ], self::$private, 'RS256', $this->jwk['kid'], ['typ' => 'at+jwt', ...$headers]);
    }

    private function verify(string $token, ?ApiKeySet $keys = null): ?array
    {
        return (new ApiTokenVerifier($keys ?? new ApiKeySet(self::ISSUER)))->verify($token, self::MCP, ['mcp:use', 'read'], ['mcp:use']);
    }

    public function test_only_a_signed_access_token_for_the_expected_route_and_scopes_is_accepted(): void
    {
        Http::fake([self::KEYS => Http::response(['keys' => [$this->jwk]])]);
        $token = $this->token();
        $this->assertSame('person', $this->verify($token)['sub']);
        $this->assertSame(4, $this->verify($this->token(headers: ['typ' => 'Application/AT+JWT']))['credential_version']);
        $this->assertNull($this->verify($this->token(headers: ['typ' => 'JWT'])));
        $this->assertNull($this->verify($this->token(headers: ['jku' => 'https://other.example.test/'])));
        $this->assertNull($this->verify(substr($token, 0, -4).'AAAA'));
        foreach ([
            ['iss' => self::ISSUER.'/'], ['aud' => [self::MCP]], ['aud' => self::MCP.'/other'],
            ['scope' => 'read'], ['scope' => 'mcp:use admin'], ['client_id' => null], ['sub' => null],
            ['nbf' => now()->timestamp + 80], ['exp' => now()->timestamp + 1200], ['credential_version' => null],
        ] as $changes) {
            $this->assertNull($this->verify($this->token($changes)));
        }
        $this->travel(6)->minutes();
        $this->assertNull($this->verify($token));
        Http::assertSentCount(1);
    }

    public function test_only_the_latest_successful_fetch_survives_a_temporary_outage(): void
    {
        Http::fake([self::KEYS => Http::sequence()
            ->push(['keys' => [$this->jwk]], 200, ['Cache-Control' => 'max-age=30'])
            ->pushStatus(503)->push(['keys' => []])->pushStatus(503)]);
        $token = $this->token();
        $this->assertNotNull($this->verify($token));
        $this->travel(31)->seconds();
        $this->assertNotNull($this->verify($token));
        $this->assertNull($this->verify($token, new ApiKeySet(self::ISSUER, revoked: [$this->jwk['kid']])));
        $this->travel(10)->seconds();
        $this->assertNull($this->verify($token));
        $this->assertNull($this->verify($token));
        $this->assertNull($this->verify($token));
        Http::assertSentCount(4);
    }

    public function test_malformed_key_set_never_primes_the_cache_or_extends_the_outage_window(): void
    {
        Http::fake([self::KEYS => Http::sequence()
            ->push(['keys' => [$this->jwk]], 200, ['Cache-Control' => 'max-age=7200'])
            ->push(['keys' => [$this->jwk, $this->jwk]])->pushStatus(503)]);
        $this->assertNotNull($this->verify($this->token()));
        $this->travel(11)->minutes();
        $this->assertNotNull($this->verify($this->token()));
        Http::assertSentCount(2);
        $this->travel(6)->hours();
        $this->expectException(ApiKeysUnavailable::class);
        $this->verify($this->token());
    }

    public function test_pinned_set_checks_key_thumbprints_without_network(): void
    {
        Http::preventStrayRequests();
        $path = tempnam(sys_get_temp_dir(), 'provider-test');
        try {
            file_put_contents($path, json_encode(['keys' => [$this->jwk]]));
            $source = new ApiKeySet(self::ISSUER, $path);
            $this->assertNotNull($this->verify($this->token(), $source));
            file_put_contents($path, json_encode(['keys' => [[...$this->jwk, 'kid' => 'different']]]));
            $this->expectException(ApiKeysUnavailable::class);
            $this->verify($this->token(), $source);
        } finally {
            unlink($path);
        }
    }

    public function test_the_key_set_is_cached_in_the_configured_store_only(): void
    {
        config(['cache.stores.provider_api' => ['driver' => 'array'], 'bherila-auth.provider_api.cache_store' => 'provider_api']);
        Http::fake([self::KEYS => Http::response(['keys' => [$this->jwk]])]);
        $this->assertNotNull($this->verify($this->token()));
        $this->assertNotNull($this->verify($this->token()));
        Http::assertSentCount(1);
        $key = 'provider-api:jwks:'.hash('sha256', self::ISSUER);
        $this->assertNotNull(Cache::store('provider_api')->get($key));
        $this->assertNull(Cache::store()->get($key));
    }

    public function test_an_unavailable_cache_store_is_a_miss_that_never_refuses_a_valid_token(): void
    {
        Cache::extend('unavailable', fn () => Cache::repository(new class implements Store
        {
            public function get($key): mixed
            {
                throw new RuntimeException('synthetic outage');
            }

            public function many(array $keys): array
            {
                throw new RuntimeException('synthetic outage');
            }

            public function put($key, $value, $seconds): bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function putMany(array $values, $seconds): bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function increment($key, $value = 1): int|bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function decrement($key, $value = 1): int|bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function forever($key, $value): bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function forget($key): bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function flush(): bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function touch($key, $seconds): bool
            {
                throw new RuntimeException('synthetic outage');
            }

            public function getPrefix(): string
            {
                return '';
            }
        }));
        config(['cache.stores.down' => ['driver' => 'unavailable']]);
        Log::spy();
        Http::fake([self::KEYS => Http::sequence()->push(['keys' => [$this->jwk]])->push(['keys' => [$this->jwk]])->pushStatus(503)]);
        $keys = new ApiKeySet(self::ISSUER, cacheStore: 'down');
        $this->assertSame('person', $this->verify($this->token(), $keys)['sub']);
        $this->assertNull($this->verify($this->token(['scope' => 'admin']), $keys));
        Http::assertSentCount(2);
        // Two uncached checks, one warning: the outage is reported at most once a minute.
        Log::shouldHaveReceived('warning')->once();
        $this->expectException(ApiKeysUnavailable::class);
        $this->verify($this->token(), $keys);
    }

    public function test_a_cache_driver_that_cannot_start_is_a_miss_too(): void
    {
        Cache::extend('unstartable', fn () => throw new RuntimeException('synthetic outage'));
        config(['cache.stores.unstartable' => ['driver' => 'unstartable'], 'bherila-auth.provider_api.cache_store' => 'unstartable']);
        Log::spy();
        Http::fake([self::KEYS => fn () => Http::response(['keys' => [$this->jwk]])]);
        $this->assertSame('person', $this->verify($this->token())['sub']);
        $this->assertSame('person', $this->verify($this->token(), new ApiKeySet(self::ISSUER, cacheStore: 'missing'))['sub']);
        Http::assertSentCount(2);
        Log::shouldHaveReceived('warning')->once();
        $this->travel(61)->seconds();
        $this->verify($this->token());
        Log::shouldHaveReceived('warning')->twice();
    }

    public function test_the_outage_throttle_is_kept_on_disk_for_the_next_request(): void
    {
        Log::spy();
        CacheOutageWarning::report();
        // PHP-FPM drops static state between requests, so the throttle must hold none.
        $this->assertSame([], (new ReflectionClass(CacheOutageWarning::class))->getStaticProperties());
        $this->assertSame((string) now()->timestamp, file_get_contents(storage_path('framework/bherila-auth-provider-api-cache-outage')));
        CacheOutageWarning::report();
        Log::shouldHaveReceived('warning')->once();
    }

    public function test_a_worker_that_finds_the_throttle_locked_leaves_the_warning_to_the_holder(): void
    {
        Log::spy();
        $held = fopen(storage_path('framework/bherila-auth-provider-api-cache-outage'), 'c+');
        $this->assertTrue(flock($held, LOCK_EX));
        try {
            CacheOutageWarning::report();
            Log::shouldNotHaveReceived('warning');
        } finally {
            fclose($held);
        }
        CacheOutageWarning::report();
        Log::shouldHaveReceived('warning')->once();
    }

    public function test_a_throttle_file_that_cannot_be_written_still_warns_and_never_fails_the_check(): void
    {
        stream_wrapper_register('fullstorage', FullStorageStream::class);
        try {
            $this->app->useStoragePath('fullstorage://storage');
            Log::spy();
            CacheOutageWarning::report();
            FullStorageStream::$throwOnWrite = true;
            CacheOutageWarning::report();
            // Nothing could be recorded, so both checks warn rather than either failing.
            Log::shouldHaveReceived('warning')->twice();
        } finally {
            FullStorageStream::$throwOnWrite = false;
            stream_wrapper_unregister('fullstorage');
        }
    }
}

/** A storage stream whose writes fail, as on a full disk or an exhausted quota. */
final class FullStorageStream
{
    public static bool $throwOnWrite = false;

    /** @var resource|null */
    public $context;

    public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
    {
        return true;
    }

    public function stream_lock(int $operation): bool
    {
        return true;
    }

    public function stream_read(int $count): string
    {
        return '';
    }

    /** @return array<string, int> */
    public function stream_stat(): array
    {
        return [];
    }

    public function stream_eof(): bool
    {
        return true;
    }

    public function stream_seek(int $offset, int $whence): bool
    {
        return true;
    }

    public function stream_tell(): int
    {
        return 0;
    }

    public function stream_truncate(int $size): bool
    {
        return true;
    }

    public function stream_write(string $data): int
    {
        if (self::$throwOnWrite) {
            throw new RuntimeException('No space left on device');
        }
        trigger_error('fwrite(): Write failed: No space left on device', E_USER_WARNING);

        return 0;
    }

    public function stream_flush(): bool
    {
        return false;
    }

    public function stream_close(): void {}
}
