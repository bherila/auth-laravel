<?php

namespace BWH\Auth\Tests\Fixtures;

use PHPUnit\Framework\Attributes\After;

/**
 * A local provider served by PHP's built-in web server, for tests that must run the real HTTP
 * stack (Guzzle's stream handler, as `stream => true` selects): a faked client never exercises
 * how the handler waits for headers or reads a streamed body.
 */
trait ServesLocalProvider
{
    /** @var resource|null */
    private $localProvider = null;

    private string $localProviderDir = '';

    #[After]
    protected function stopLocalProvider(): void
    {
        if (is_resource($this->localProvider)) {
            proc_terminate($this->localProvider);
            proc_close($this->localProvider);
            $this->localProvider = null;
        }
        if ($this->localProviderDir !== '') {
            @unlink($this->localProviderDir.'/router.php');
            @rmdir($this->localProviderDir);
            $this->localProviderDir = '';
        }
    }

    /** Start a local provider that answers every request with the PHP $router script, and return its base URL. */
    protected function serve(string $router): string
    {
        $this->localProviderDir = sys_get_temp_dir().'/bherila-auth-provider-'.bin2hex(random_bytes(4));
        mkdir($this->localProviderDir);
        file_put_contents($this->localProviderDir.'/router.php', $router);

        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $this->assertIsResource($socket);
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
        fclose($socket);

        $this->localProvider = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $this->localProviderDir.'/router.php'],
            [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
        $this->assertIsResource($this->localProvider);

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
