<?php

namespace BWH\Auth\Testing;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\Auth\OAuth\DelegatedAccess\NonceStore;
use DateTimeImmutable;
use Illuminate\Foundation\Testing\TestCase;
use Illuminate\Testing\TestResponse;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use Symfony\Component\HttpFoundation\Response;

/**
 * Drives the real delegated access endpoint with a signing key of the test's own.
 *
 * @internal Used by the conformance traits, which may both be used by one test class.
 *
 * @mixin TestCase
 */
trait SendsDelegatedAccessRequests
{
    /**
     * POST a version 3 request to the real endpoint as `$actor`, signed with a key this configures.
     *
     * @param  array<string, mixed>  $input  `operation` plus its fields
     * @param  string|null  $nonce  the assertion's `jti`; a fresh one unless given
     * @return TestResponse<Response>
     */
    protected function delegatedAccessEndpoint(string $actor, array $input, ?string $nonce = null): TestResponse
    {
        $this->assertTrue(app('router')->has('bherila-auth.delegated-access'), 'Bind ApplicationAccessAdapter or ApiEligibility in a service provider\'s register() so the endpoint route exists');
        $key = $this->delegatedAccessEndpointKey();
        $application = (string) config('bherila-auth.delegated_access.application');
        $body = (string) json_encode(['contract_version' => DelegatedContract::VERSION_3, 'application' => $application, ...$input], JSON_UNESCAPED_SLASHES);
        $now = new DateTimeImmutable('@'.time());
        $assertion = Builder::new(new JoseEncoder, ChainedFormatter::withUnixTimestampDates())
            ->withHeader('typ', 'application-access+jwt')
            ->withHeader('kid', 'conformance')
            ->issuedBy((string) config('bherila-auth.delegated_access.issuer'))
            ->relatedTo($actor)
            ->permittedFor((string) config('bherila-auth.delegated_access.endpoint'))
            ->issuedAt($now)->expiresAt($now->modify('+60 seconds'))
            ->identifiedBy($nonce ?? bin2hex(random_bytes(32)))
            ->withClaim('application', $application)
            ->withClaim('method', 'POST')
            ->withClaim('body_sha256', hash('sha256', $body))
            ->getToken(new Sha256, InMemory::plainText($key))
            ->toString();

        return $this->call('POST', (string) config('bherila-auth.delegated_access.path', '/application-access'), [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_AUTHORIZATION' => 'Bearer '.$assertion,
        ], $body);
    }

    /**
     * Configure the endpoint to trust a key generated for this test, and return its private half.
     *
     * Keeps the application's `oauth_client.provider`, which its adapter resolves bindings under. The
     * nonce store is replaced with an in-memory one, since the database store rightly refuses a
     * test transaction; the receipt store is the real one.
     */
    private function delegatedAccessEndpointKey(): string
    {
        $configured = app()->bound('bherila-auth.testing.delegated-signing-key') ? app('bherila-auth.testing.delegated-signing-key') : null;
        if (is_string($configured)) {
            return $configured;
        }

        $pair = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->assertNotFalse($pair, 'Generate a signing key');
        openssl_pkey_export($pair, $private);
        $path = (string) tempnam(sys_get_temp_dir(), 'delegated-conformance-');
        file_put_contents($path, openssl_pkey_get_details($pair)['key'] ?? '');
        $this->beforeApplicationDestroyed(static function () use ($path): void {
            @unlink($path);
        });

        $issuer = rtrim((string) config('bherila-auth.oauth_client.base_url'), '/');
        if (! str_starts_with($issuer, 'https://')) {
            $issuer = 'https://identity.example.test';
            config(['bherila-auth.oauth_client.base_url' => $issuer]);
        }
        config([
            'bherila-auth.delegated_access.enabled' => true,
            'bherila-auth.delegated_access.writes_enabled' => true,
            'bherila-auth.delegated_access.issuer' => $issuer,
            'bherila-auth.delegated_access.endpoint' => 'https://application.example.test/application-access',
            'bherila-auth.delegated_access.application' => (string) config('bherila-auth.delegated_access.application') ?: 'application',
            'bherila-auth.delegated_access.public_keys' => 'conformance|'.$path,
            'bherila-auth.delegated_access.oauth_provider' => (string) config('bherila-auth.oauth_client.provider'),
            'bherila-auth.delegated_access.per_minute' => 100000,
            'bherila-auth.delegated_access.eligibility_per_minute' => 100000,
        ]);
        app()->instance(NonceStore::class, new class implements NonceStore
        {
            /** @var array<string, true> */
            private array $seen = [];

            public function consume(string $key, int $seconds): bool
            {
                if (isset($this->seen[$key])) {
                    return false;
                }

                return $this->seen[$key] = true;
            }
        });
        app()->instance('bherila-auth.testing.delegated-signing-key', (string) $private);

        return (string) $private;
    }
}
