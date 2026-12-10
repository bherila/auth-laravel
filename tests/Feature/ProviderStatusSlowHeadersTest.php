<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\Tests\Fixtures\ServesLocalProvider;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Log;

/**
 * A provider that takes longer than a packet gap to start its answer, but answers within
 * the status budget, is a working provider. Runs the real HTTP stack (Guzzle's stream
 * handler, as `stream => true` selects) against a local server, because a faked client
 * never exercises how the handler turns the idle timeout into a header deadline: under
 * the old one-second idle timeout every such answer failed as a connection error.
 */
class ProviderStatusSlowHeadersTest extends TestCase
{
    use ServesLocalProvider;

    public function test_an_answer_whose_headers_arrive_after_a_second_still_counts(): void
    {
        Log::spy();
        $base = $this->serve(<<<'PHP'
            <?php
            usleep(1_600_000);
            header('Content-Type: application/json');
            echo json_encode(['contract_version' => 1, 'active' => true, 'subject' => '42', 'credential_version' => 7]);
            PHP);
        config([
            'app.env' => 'testing',
            'bherila-auth.oauth_client' => [
                'provider' => 'example-provider',
                'client_id' => 'client-example',
                'client_secret' => 'secret-example',
                'base_url' => $base,
            ],
        ]);

        $started = hrtime(true);
        $status = app(ProviderIdentityStatusClient::class)->status('42');
        $elapsedMs = (hrtime(true) - $started) / 1_000_000;

        $this->assertNotNull($status);
        $this->assertSame(7, $status->credentialVersion);
        // One attempt, not a failed first attempt rescued by the retry.
        $this->assertLessThan(3_000, $elapsedMs);
        Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message, array $context): bool => $message === 'Provider identity status check slow.'
            && $context['attempts'] === 1 && $context['elapsed_ms'] > ProviderIdentityStatusClient::SLOW_MS);
    }
}
