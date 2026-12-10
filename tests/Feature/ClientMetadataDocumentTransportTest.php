<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentRefused;
use BWH\Auth\OAuth\Server\ClientMetadata\CurlClientMetadataDocumentTransport;
use BWH\Auth\OAuth\Server\ClientMetadata\FetchedClientMetadataDocument;
use BWH\Auth\Tests\TestCase;

/**
 * The real curl transport against a local PHP server: the connection is pinned to the given
 * address (the host name in the URL resolves nowhere), redirects are returned rather than
 * followed, and one deadline bounds slow headers and a trickled body alike, as does the size
 * limit with and without a declared length. Only the package's tests may use plain HTTP.
 */
final class ClientMetadataDocumentTransportTest extends TestCase
{
    /** A name that exists nowhere: only the pinned address can make the request succeed. */
    private const HOST = 'cimd-pinned.invalid';

    /** @var resource|null */
    private $server = null;

    private string $routerDir = '';

    private int $port = 0;

    protected function setUp(): void
    {
        parent::setUp();
        if (! function_exists('curl_init')) {
            $this->markTestSkipped('The curl extension is required.');
        }
        $this->serve();
    }

    protected function tearDown(): void
    {
        if (is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
        }
        if ($this->routerDir !== '') {
            @unlink($this->routerDir.'/router.php');
            @unlink($this->routerDir.'/requests.log');
            @rmdir($this->routerDir);
        }
        parent::tearDown();
    }

    public function test_the_connection_is_pinned_to_the_vetted_address(): void
    {
        $response = $this->fetch('/document');

        $this->assertSame(200, $response->status);
        $this->assertSame('application/json', $response->contentType);
        $this->assertSame('max-age=600', $response->cacheControl);
        $this->assertSame(['client_id' => 'example'], json_decode($response->body, true));
        $this->assertStringContainsString('Host: '.self::HOST, $this->requests());
        $this->assertStringContainsString('Accept-Encoding: identity', $this->requests());
        $this->assertStringNotContainsString('Cookie:', $this->requests());
        $this->assertStringNotContainsString('Authorization:', $this->requests());
    }

    public function test_an_address_that_does_not_answer_is_a_connection_failure(): void
    {
        // Pinned to an address where nothing listens: the request cannot reach the server.
        $this->assertRefused(ClientMetadataDocumentRefused::CONNECT_FAILED, fn () => $this->fetch('/document', addresses: ['127.0.0.2']));
        $this->assertSame('', $this->requests());
    }

    /**
     * Should curl ever connect anywhere but a vetted address (here: a URL whose host the pin
     * does not cover, so curl resolves `localhost` itself), the pre-request check stops it before
     * a byte of the request is sent.
     */
    public function test_a_connection_to_an_unvetted_address_sends_nothing(): void
    {
        $this->assertRefused(ClientMetadataDocumentRefused::FORBIDDEN_ADDRESS, fn () => (new CurlClientMetadataDocumentTransport(plainHttpForTesting: true))->fetchUrl(
            'http://localhost:'.$this->port.'/document', self::HOST, $this->port, ['127.0.0.2'], hrtime(true) + 3_000_000_000, 500, 5_120,
        ));
        $this->assertSame('', $this->requests());
    }

    public function test_a_redirect_is_returned_and_never_followed(): void
    {
        $response = $this->fetch('/redirect');

        $this->assertSame(302, $response->status);
        $this->assertStringNotContainsString('GET /document', $this->requests());
    }

    public function test_slow_headers_end_at_the_deadline(): void
    {
        $started = hrtime(true);
        $this->assertRefused(ClientMetadataDocumentRefused::TIMEOUT, fn () => $this->fetch('/slow-headers', deadlineMs: 700));
        $this->assertLessThan(2_000, (hrtime(true) - $started) / 1_000_000);
    }

    /** Each byte arrives well within any idle timeout; only a total deadline ends it. */
    public function test_a_trickled_body_ends_at_the_deadline(): void
    {
        $started = hrtime(true);
        $this->assertRefused(ClientMetadataDocumentRefused::TIMEOUT, fn () => $this->fetch('/trickle', deadlineMs: 1_000));
        $this->assertLessThan(2_500, (hrtime(true) - $started) / 1_000_000);
    }

    public function test_an_oversized_body_is_abandoned_with_or_without_a_declared_length(): void
    {
        $this->assertRefused(ClientMetadataDocumentRefused::OVERSIZED, fn () => $this->fetch('/large-declared'));
        $this->assertRefused(ClientMetadataDocumentRefused::OVERSIZED, fn () => $this->fetch('/large-streamed'));
        $this->assertSame(5_120, strlen($this->fetch('/exact')->body));
    }

    public function test_plain_http_is_refused_outside_the_tests(): void
    {
        $transport = new CurlClientMetadataDocumentTransport;

        $this->assertRefused(ClientMetadataDocumentRefused::MALFORMED_CLIENT_ID, fn () => $transport->fetchUrl(
            'http://'.self::HOST.':'.$this->port.'/document', self::HOST, $this->port, ['127.0.0.1'], hrtime(true) + 2_000_000_000, 1_000, 5_120,
        ));
        $this->assertSame('', $this->requests());
    }

    /**
     * @param  list<string>  $addresses
     */
    private function fetch(string $path, array $addresses = ['127.0.0.1'], int $deadlineMs = 3_000): FetchedClientMetadataDocument
    {
        return (new CurlClientMetadataDocumentTransport(plainHttpForTesting: true))->fetchUrl(
            'http://'.self::HOST.':'.$this->port.$path,
            self::HOST,
            $this->port,
            $addresses,
            hrtime(true) + $deadlineMs * 1_000_000,
            500,
            5_120,
        );
    }

    private function assertRefused(string $reason, \Closure $fetch): void
    {
        try {
            $fetch();
            $this->fail('The fetch was not refused.');
        } catch (ClientMetadataDocumentRefused $refused) {
            $this->assertSame($reason, $refused->reason);
        }
    }

    private function requests(): string
    {
        return (string) @file_get_contents($this->routerDir.'/requests.log');
    }

    private function serve(): void
    {
        $this->routerDir = sys_get_temp_dir().'/bherila-auth-cimd-'.bin2hex(random_bytes(4));
        mkdir($this->routerDir);
        file_put_contents($this->routerDir.'/router.php', <<<'PHP'
            <?php
            $log = '';
            foreach (getallheaders() as $name => $value) {
                $log .= $name.': '.$value."\n";
            }
            file_put_contents(__DIR__.'/requests.log', $_SERVER['REQUEST_METHOD'].' '.$_SERVER['REQUEST_URI']."\n".$log, FILE_APPEND);
            while (ob_get_level() > 0) {
                ob_end_flush();
            }
            switch (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
                case '/document':
                    header('Content-Type: application/json');
                    header('Cache-Control: max-age=600');
                    header('Set-Cookie: tracking=1');
                    echo '{"client_id":"example"}';
                    break;
                case '/redirect':
                    header('Location: /document', true, 302);
                    break;
                case '/slow-headers':
                    sleep(3);
                    header('Content-Type: application/json');
                    echo '{}';
                    break;
                case '/trickle':
                    header('Content-Type: application/json');
                    for ($i = 0; $i < 40; $i++) {
                        echo ' ';
                        flush();
                        usleep(100000);
                    }
                    echo '{}';
                    break;
                case '/large-declared':
                    header('Content-Type: application/json');
                    header('Content-Length: 100000');
                    echo str_repeat(' ', 100000);
                    break;
                case '/large-streamed':
                    header('Content-Type: application/json');
                    for ($i = 0; $i < 100; $i++) {
                        echo str_repeat(' ', 1000);
                        flush();
                    }
                    break;
                case '/exact':
                    header('Content-Type: application/json');
                    echo str_repeat(' ', 5120);
                    break;
                default:
                    http_response_code(404);
            }
            PHP);

        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $this->assertIsResource($socket);
        $this->port = (int) substr((string) strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
        fclose($socket);

        $this->server = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$this->port}", $this->routerDir.'/router.php'],
            [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes, null, ['PHP_CLI_SERVER_WORKERS' => '2']);
        $this->assertIsResource($this->server);

        $deadline = microtime(true) + 5;
        while (microtime(true) < $deadline) {
            $probe = @fsockopen('127.0.0.1', $this->port, $errno, $errstr, 0.1);
            if ($probe !== false) {
                fclose($probe);
                // The probe itself is no request worth recording.
                @unlink($this->routerDir.'/requests.log');

                return;
            }
            usleep(20_000);
        }
        $this->fail('The local document server did not start.');
    }
}
