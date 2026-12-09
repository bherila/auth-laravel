<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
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
    /** @var resource|null */
    private $server = null;

    private string $routerDir = '';

    protected function tearDown(): void
    {
        if (is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
        }
        if ($this->routerDir !== '') {
            @unlink($this->routerDir.'/router.php');
            @rmdir($this->routerDir);
        }
        parent::tearDown();
    }

    public function test_an_answer_whose_headers_arrive_after_a_second_still_counts(): void
    {
        Log::spy();
        $base = $this->serve(1_600_000);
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

    /** Start a local provider that waits $delayUs before sending anything, and return its base URL. */
    private function serve(int $delayUs): string
    {
        $this->routerDir = sys_get_temp_dir().'/bherila-auth-slow-'.bin2hex(random_bytes(4));
        mkdir($this->routerDir);
        file_put_contents($this->routerDir.'/router.php', <<<PHP
            <?php
            usleep({$delayUs});
            header('Content-Type: application/json');
            echo json_encode(['contract_version' => 1, 'active' => true, 'subject' => '42', 'credential_version' => 7]);
            PHP);

        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $this->assertIsResource($socket);
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
        fclose($socket);

        $this->server = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $this->routerDir.'/router.php'],
            [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
        $this->assertIsResource($this->server);

        $deadline = microtime(true) + 5;
        while (microtime(true) < $deadline) {
            $probe = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.1);
            if ($probe !== false) {
                fclose($probe);

                return "http://127.0.0.1:{$port}";
            }
            usleep(20_000);
        }
        $this->fail('The local provider did not start.');
    }
}
