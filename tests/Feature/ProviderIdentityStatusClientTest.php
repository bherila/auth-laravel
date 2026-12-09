<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\OAuth\Session\ProviderStatusUnavailable;
use BWH\Auth\Tests\TestCase;
use GuzzleHttp\Psr7\Exception\TimeoutException;
use GuzzleHttp\Psr7\StreamDecoratorTrait;
use GuzzleHttp\Psr7\Utils;
use GuzzleHttp\TransferStats;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\StreamInterface;

/**
 * Pins the status client's request and its failure messages, which applications may
 * surface or match on, across the extraction of the shared reconciliation transport.
 */
class ProviderIdentityStatusClientTest extends TestCase
{
    #[DataProvider('transientFailures')]
    public function test_one_transient_status_failure_retries_without_exposing_transport_details(string $kind, string $reason): void
    {
        Log::spy();
        $attempts = 0;
        $optionsSeen = [];
        Http::fake(function (Request $request, array $options) use ($kind, &$attempts, &$optionsSeen) {
            $optionsSeen[] = $options;
            if (++$attempts === 1) {
                usleep(20_000);
                if ($kind === 'connect_timeout') {
                    if (isset($options['on_stats'])) {
                        $options['on_stats'](new TransferStats(new \GuzzleHttp\Psr7\Request('POST', 'https://identity.example.test'), null, 0.02, 28));
                    }

                    throw new ConnectionException('example-secret must not be logged');
                }

                return match ($kind) {
                    'http' => Http::response('example-secret must not be logged', 503),
                    'empty' => Http::response(''),
                    'connection' => throw new ConnectionException('example-secret must not be logged'),
                    'timeout' => Http::response($this->timedOutStream()),
                    'typed_timeout' => Http::response($this->timedOutStream(true)),
                };
            }

            return Http::response(['contract_version' => 1, 'active' => true, 'subject' => '42', 'credential_version' => 3]);
        });

        $status = app(ProviderIdentityStatusClient::class)->status('42');

        $this->assertSame(3, $status->credentialVersion);
        $this->assertSame(2, $attempts);
        $this->assertLessThanOrEqual(5, $optionsSeen[0]['timeout']);
        $this->assertLessThan($optionsSeen[0]['timeout'], $optionsSeen[1]['timeout'], 'The retry must use the remaining original deadline, not another full timeout.');
        Log::shouldHaveReceived('notice')->once()->withArgs(function (string $message, array $context) use ($reason): bool {
            $this->assertSame('Provider identity status check retrying.', $message);
            $this->assertSame($reason, $context['reason']);
            $this->assertSame(1, $context['attempt']);
            $encoded = json_encode($context, JSON_THROW_ON_ERROR);
            foreach (['example-secret', 'Authorization', 'identity.example.test', 'subject'] as $private) {
                $this->assertStringNotContainsString($private, $encoded);
            }

            return true;
        });
    }

    public static function transientFailures(): array
    {
        return [
            'temporary HTTP failure' => ['http', 'http_error'],
            'empty 200 body' => ['empty', 'empty_body'],
            'connection failure' => ['connection', 'connection_error'],
            'read timeout after 200 headers' => ['timeout', 'timeout'],
            'typed stream timeout' => ['typed_timeout', 'timeout'],
            'curl timeout before headers' => ['connect_timeout', 'timeout'],
        ];
    }

    private function timedOutStream(bool $typed = false): StreamInterface
    {
        $stream = new class(Utils::streamFor('unread')) implements StreamInterface
        {
            use StreamDecoratorTrait;

            public bool $throwTyped = false;

            public function read(int $length): string
            {
                if ($this->throwTyped && class_exists(TimeoutException::class)) {
                    throw new TimeoutException('example-secret timed out');
                }

                return '';
            }

            public function getMetadata(?string $key = null)
            {
                return $key === 'timed_out' ? ! ($this->throwTyped && class_exists(TimeoutException::class)) : $this->stream->getMetadata($key);
            }
        };
        $stream->throwTyped = $typed;

        return $stream;
    }

    public function test_two_failures_stop_after_one_retry_and_keep_the_public_error_generic(): void
    {
        $attempts = 0;
        Http::fake(function () use (&$attempts) {
            $attempts++;

            return $attempts > 2
                ? Http::response(['contract_version' => 1, 'active' => true, 'subject' => '42', 'credential_version' => 3])
                : Http::response('example-secret', 503);
        });
        try {
            app(ProviderIdentityStatusClient::class)->status('42');
            $this->fail('Two unavailable checks must never authorize.');
        } catch (ProviderStatusUnavailable $exception) {
            $this->assertSame(2, $attempts);
            $this->assertSame('Provider session verification is unavailable.', $exception->getMessage());
            $this->assertNull($exception->getPrevious());
        }
    }

    public function test_a_retry_that_finds_an_inactive_identity_does_not_authorize(): void
    {
        Http::fake(['*' => Http::sequence()->pushStatus(503)->push(['contract_version' => 1, 'active' => false])]);

        $this->assertNull(app(ProviderIdentityStatusClient::class)->status('42'));
        Http::assertSentCount(2);
    }

    #[DataProvider('terminalFailures')]
    public function test_terminal_status_failures_are_not_retried(int $status, string $body, array $headers, string $reason): void
    {
        $attempts = 0;
        Http::fake(function () use ($status, $body, $headers, &$attempts) {
            $attempts++;

            return Http::response($body, $status, $headers);
        });
        try {
            app(ProviderIdentityStatusClient::class)->status('42');
            $this->fail('An unverified status must remain unavailable.');
        } catch (ProviderStatusUnavailable $exception) {
            $this->assertSame(1, $attempts);
            $this->assertArrayHasKey('reason', get_object_vars($exception), 'The failure must carry only the safe diagnostic metadata.');
            $this->assertSame($reason, $exception->reason);
            $this->assertSame($status, $exception->httpStatus);
            $this->assertSame(1, $exception->attempts);
            $this->assertNull($exception->getPrevious());
        }
    }

    public static function terminalFailures(): array
    {
        return [
            'bad credentials' => [401, 'example-secret', [], 'http_error'],
            'forbidden' => [403, 'example-secret', [], 'http_error'],
            'bad endpoint' => [404, 'example-secret', [], 'http_error'],
            'throttled' => [429, 'example-secret', ['Retry-After' => '30'], 'http_error'],
            'long requested wait' => [503, 'example-secret', ['Retry-After' => '30'], 'http_error'],
            'invalid JSON' => [200, '<html>example-secret</html>', [], 'invalid_json'],
            'oversized JSON' => [200, str_repeat('x', 16_385), [], 'oversized_body'],
            'wrong subject' => [200, '{"contract_version":1,"active":true,"subject":"other","credential_version":3}', [], 'invalid_response'],
        ];
    }

    public function test_the_first_attempt_cannot_spend_the_budget_and_then_start_another_request(): void
    {
        $attempts = 0;
        Http::fake(function () use (&$attempts) {
            $attempts++;
            usleep(5_010_000);

            return Http::response('', 503);
        });
        try {
            app(ProviderIdentityStatusClient::class)->status('42');
            $this->fail('A spent status-check deadline must not authorize.');
        } catch (ProviderStatusUnavailable $exception) {
            $this->assertSame(1, $attempts, 'No retry may start after the shared original deadline.');
            $this->assertSame(1, $exception->attempts);
        }
    }

    public function test_a_tls_failure_is_classified_without_retrying_or_exposing_its_details(): void
    {
        $attempts = 0;
        Http::fake(function (Request $request, array $options) use (&$attempts) {
            $attempts++;
            if (isset($options['on_stats'])) {
                $options['on_stats'](new TransferStats(new \GuzzleHttp\Psr7\Request('POST', 'https://identity.example.test'), null, 0.01, 60));
            }

            throw new ConnectionException('example-secret certificate failure');
        });
        try {
            app(ProviderIdentityStatusClient::class)->status('42');
            $this->fail('Untrusted TLS must not authorize.');
        } catch (ProviderStatusUnavailable $exception) {
            $this->assertSame(1, $attempts);
            $this->assertArrayHasKey('reason', get_object_vars($exception));
            $this->assertSame('tls_error', $exception->reason);
            $this->assertNull($exception->getPrevious());
            $this->assertStringNotContainsString('example-secret', $exception->getMessage());
        }
    }

    protected function setUp(): void
    {
        parent::setUp();
        config(['app.env' => 'testing']);
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example-provider',
            'base_url' => 'https://identity.example.test/',
            'client_id' => 'example-client',
            'client_secret' => 'example-secret',
        ]]);
        Http::preventStrayRequests();
    }

    public function test_the_request_is_one_basic_authenticated_json_post_beneath_the_base_url(): void
    {
        $sent = [];
        Http::fake(function (Request $request, array $options) use (&$sent) {
            $sent[] = [$request, $options];

            return Http::response(['contract_version' => 1, 'active' => true, 'subject' => '42', 'credential_version' => 3]);
        });

        $status = app(ProviderIdentityStatusClient::class)->status('42');

        $this->assertSame(3, $status->credentialVersion);
        $this->assertCount(1, $sent);
        [$request, $options] = $sent[0];
        $this->assertSame('POST', $request->method());
        $this->assertSame('https://identity.example.test/api/reconciliation/identity-status', $request->url());
        $this->assertSame(['Basic '.base64_encode('example-client:example-secret')], $request->header('Authorization'));
        $this->assertTrue($request->isJson());
        $this->assertSame(['subject' => '42'], $request->data());
        $this->assertFalse($options['allow_redirects']);
        $this->assertGreaterThan(0, $options['timeout']);
        $this->assertLessThanOrEqual(5, $options['timeout']);
        $this->assertSame([3, true], [$options['connect_timeout'], $options['stream']]);
        $this->assertSame($options['timeout'], $options['read_timeout'], 'Waiting for the answer is bounded by the budget, not by a packet gap.');
    }

    #[DataProvider('failures')]
    public function test_failure_messages_are_unchanged(\Closure $arrange, string $message): void
    {
        $arrange();

        try {
            app(ProviderIdentityStatusClient::class)->status('42');
            $this->fail('The status check must fail.');
        } catch (ProviderStatusUnavailable $exception) {
            $this->assertSame($message, $exception->getMessage());
            $this->assertNull($exception->getPrevious());
        }
    }

    public static function failures(): array
    {
        return [
            'missing secret' => [fn () => config(['bherila-auth.oauth_client.client_secret' => '']), 'Provider session verification is not configured.'],
            'missing provider' => [fn () => config(['bherila-auth.oauth_client.provider' => null]), 'Provider session verification is not configured.'],
            'plain http' => [fn () => config(['bherila-auth.oauth_client.base_url' => 'http://identity.example.test']), 'Provider status requires a trusted HTTPS base URL.'],
            'server error' => [fn () => Http::fake(['*' => Http::response('', 500)]), 'Provider session verification is unavailable.'],
            'throttled' => [fn () => Http::fake(['*' => Http::response('', 429, ['Retry-After' => '30'])]), 'Provider session verification is unavailable.'],
            'not json' => [fn () => Http::fake(['*' => Http::response('<html>')]), 'The provider status response is invalid.'],
            'wrong version' => [fn () => Http::fake(['*' => Http::response(['contract_version' => 2, 'active' => false])]), 'The provider status response is invalid.'],
        ];
    }

    public function test_context_still_identifies_the_configured_provider_and_client(): void
    {
        $this->assertSame(
            hash('sha256', json_encode(['https://identity.example.test', 'example-provider', 'example-client'])),
            app(ProviderIdentityStatusClient::class)->context(),
        );
    }
}
