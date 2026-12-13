<?php

namespace BWH\Auth\OAuth\Reconciliation;

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\ConnectTimeoutException;
use GuzzleHttp\Exception\NetworkTimeoutException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Exception\ResponseTimeoutException;
use GuzzleHttp\Psr7\Exception\TimeoutException;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Stream;
use GuzzleHttp\TransferStats;
use Illuminate\Http\Client\Factory;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;

/**
 * Bounded requests to the configured identity provider. Reconciliation requests use
 * this application's static OAuth credential. Public icon downloads omit it.
 *
 * Shared by every client of that API so they cannot drift apart on the parts that
 * protect the credential: the endpoint is fixed beneath a trusted HTTPS base URL
 * (loopback HTTP only in local/testing), redirects are never followed, connect and
 * total time are bounded, the body is streamed and abandoned past a size limit or the
 * deadline, and no failure carries transport details. Callers own the shape of what
 * they accept.
 *
 * @internal
 */
final readonly class ReconciliationTransport
{
    public function __construct(private Factory $http) {}

    /**
     * Send one request and return its decoded JSON value, unvalidated beyond being an array.
     *
     * Settings are read in a fixed order (base URL, client id, client secret, provider) so a
     * misconfiguration always reports the same failure, and before anything is sent.
     *
     * @param  'GET'|'POST'|'PUT'  $method
     * @param  string  $path  a fixed path beneath the base URL, beginning with `/`
     * @param  array<string, scalar>  $query
     * @param  array<string, mixed>|null  $json  a JSON body, or null to send none
     * @return array<mixed>
     *
     * @throws ReconciliationFailure
     */
    public function send(string $method, string $path, array $query, ?array $json, int $maxBytes, int $timeoutSeconds, ?int $deadlineNs = null): array
    {
        return $this->decode($this->exchange($method, $path, $query, $json, $maxBytes, $timeoutSeconds, $deadlineNs));
    }

    public function publishIcon(string $png): string
    {
        $data = $this->decode($this->exchange('POST', '/api/reconciliation/application-icon', [], $png, 4096, 10));
        $digest = $data['digest'] ?? null;
        if (! is_string($digest) || ! preg_match('/^[a-f0-9]{64}$/D', $digest)) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID);
        }

        return $digest;
    }

    public function publicIcon(string $digest): string
    {
        if (! preg_match('/^[a-f0-9]{64}$/D', $digest)) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID);
        }
        [$status, $bytes, $type] = $this->exchange('GET', '/api/application-icons/'.$digest.'.png', [], null, 262144, 3, publicImage: true);
        if ($status !== 200 || strtolower(trim(explode(';', $type)[0])) !== 'image/png'
            || ! str_starts_with($bytes, "\x89PNG\r\n\x1a\n") || hash('sha256', $bytes) !== $digest) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID);
        }

        return $bytes;
    }

    /** @param  array{int, string, string}  $response */
    private function decode(array $response): array
    {
        [$status, $bytes] = $response;
        $data = json_decode($bytes, true, 16, JSON_BIGINT_AS_STRING);
        if (! is_array($data)) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: ReconciliationFailure::INVALID_JSON);
        }

        return $data;
    }

    /** @return array{int, string, string} */
    private function exchange(string $method, string $path, array $query, array|string|null $payload, int $maxBytes, int $timeoutSeconds, ?int $deadlineNs = null, bool $publicImage = false): array
    {
        $base = $this->baseUrl();
        if (! $publicImage) {
            $client = $this->setting('client_id');
            $secret = $this->setting('client_secret');
            $this->setting('provider');
        }
        $deadline = $deadlineNs ?? hrtime(true) + $timeoutSeconds * 1_000_000_000;
        $timeout = $deadlineNs === null ? $timeoutSeconds : min($timeoutSeconds, ($deadline - hrtime(true)) / 1_000_000_000);
        if ($timeout <= 0) {
            throw new ReconciliationFailure(ReconciliationFailure::UNAVAILABLE, diagnostic: ReconciliationFailure::TIMEOUT);
        }

        $options = [];
        if (is_array($payload)) {
            $options['json'] = $payload;
        } elseif ($query !== []) {
            $options['query'] = $query;
        }

        $curlError = null;
        $bodies = self::transportRecorder();
        try {
            $pending = $publicImage
                ? $this->http->accept('image/png')
                : $this->http->acceptJson()->withBasicAuth($client, $secret);
            if (is_string($payload)) {
                $pending->withBody($payload, 'image/png');
            }
            $pending->withoutRedirecting()->connectTimeout(min(3, $timeout))->timeout($timeout)
                ->withOptions([
                    'stream' => true,
                    // Under Guzzle's stream handler this idle timeout also bounds the wait for
                    // the response headers: the provider's whole processing time, not a gap
                    // between packets. At one second it failed a provider that usually answers
                    // in half that whenever it was briefly slower, and with it every browser
                    // session check. The request's own remaining budget is the bound instead;
                    // callers that care how close it came time the call themselves.
                    'read_timeout' => $timeout,
                    // The same idle timeout then arms each body read, so a body that stalls
                    // after late headers could hold the worker for the whole budget again.
                    // Guzzle 8 builds the body through this factory, which keeps the
                    // transport so readBounded() can wait only for what remains.
                    'stream_factory' => $bodies,
                    'on_stats' => static function (TransferStats $stats) use (&$curlError): void {
                        $error = $stats->getHandlerErrorData();
                        $curlError = is_int($error) ? $error : null;
                    },
                ]);
            $response = (is_array($payload) ? $pending->asJson() : $pending)->send($method, $base.$path, $options);
        } catch (\Throwable $exception) {
            // Transport exceptions may contain credentials or response bodies.
            throw new ReconciliationFailure(ReconciliationFailure::UNAVAILABLE, diagnostic: self::transportDiagnostic($exception, $curlError));
        }

        if (! $response->successful()) {
            $status = $response->status();
            $retryAfter = self::retryAfter($response->header('Retry-After'));
            $response->close();
            throw new ReconciliationFailure(ReconciliationFailure::UNAVAILABLE, $status, $retryAfter, ReconciliationFailure::HTTP_ERROR);
        }

        $body = $response->toPsrResponse()->getBody();
        $transport = $bodies->transport;
        if ($transport === null && $body instanceof Stream && $body->getMetadata('wrapper_type') === 'http') {
            // Guzzle 7 builds the body without the factory, as a plain stream over the transport.
            $transport = $body->detach();
            $body = new Stream($transport);
        }
        $bytes = self::readBounded($body, $transport, $maxBytes, $deadline, $response->status());

        return [$response->status(), $bytes, $response->header('Content-Type')];
    }

    /**
     * The configured provider base URL without a trailing slash, its scheme lower-cased.
     *
     * @throws ReconciliationFailure
     */
    public function baseUrl(): string
    {
        $url = rtrim($this->setting('base_url'), '/');
        $parts = parse_url($url);
        $scheme = strtolower($parts['scheme'] ?? '');
        $local = is_array($parts) && $scheme === 'http'
            && in_array(config('app.env'), ['local', 'testing'], true)
            && in_array(strtolower($parts['host'] ?? ''), ['localhost', '127.0.0.1', '[::1]'], true);
        if (filter_var($url, FILTER_VALIDATE_URL) === false || ! is_array($parts)
            || (! $local && $scheme !== 'https')
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])) {
            throw new ReconciliationFailure(ReconciliationFailure::UNTRUSTED_URL);
        }

        return $scheme.substr($url, strlen($parts['scheme']));
    }

    /**
     * A non-empty `bherila-auth.oauth_client.*` string.
     *
     * @throws ReconciliationFailure
     */
    public function setting(string $key): string
    {
        $value = config('bherila-auth.oauth_client.'.$key);
        if (! is_string($value) || trim($value) === '') {
            throw new ReconciliationFailure(ReconciliationFailure::NOT_CONFIGURED);
        }

        return $value;
    }

    /**
     * A digest of the configured provider and client, for pinning state (cached checks,
     * stored cursors) to the credential that produced it.
     *
     * @throws ReconciliationFailure
     */
    public function context(): string
    {
        return hash('sha256', json_encode([
            $this->baseUrl(), $this->setting('provider'), $this->setting('client_id'),
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * Read at most one byte past the limit, and never past the deadline, so neither an
     * oversized nor a trickling body is ever materialized. The stream is always closed.
     *
     * With the transport resource, each read waits at most for the time remaining, so a
     * body that stalls is abandoned at the deadline. Without it (a body the handler did not
     * stream from an HTTP transport), reads keep the handler's own idle timeout.
     *
     * @param  resource|null  $transport
     */
    private static function readBounded(StreamInterface $stream, $transport, int $maxBytes, int $deadline, int $status): string
    {
        try {
            $bytes = '';
            while (! $stream->eof() && strlen($bytes) <= $maxBytes) {
                $remaining = $deadline - hrtime(true);
                if ($remaining <= 0) {
                    throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: ReconciliationFailure::TIMEOUT);
                }
                if (is_resource($transport)) {
                    stream_set_timeout($transport, intdiv($remaining, 1_000_000_000), intdiv($remaining % 1_000_000_000, 1_000));
                }
                $chunk = $stream->read(min(4096, $maxBytes + 1 - strlen($bytes)));
                if ($chunk === '' && ! $stream->eof()) {
                    throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: self::streamTimedOut($stream) ? ReconciliationFailure::TIMEOUT : ReconciliationFailure::INCOMPLETE_BODY);
                }
                $bytes .= $chunk;
            }
            if (hrtime(true) >= $deadline) {
                throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: ReconciliationFailure::TIMEOUT);
            }
            if (strlen($bytes) > $maxBytes) {
                throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: ReconciliationFailure::OVERSIZED_BODY);
            }
            if ($bytes === '') {
                throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: ReconciliationFailure::EMPTY_BODY);
            }
        } catch (ReconciliationFailure $failure) {
            throw $failure;
        } catch (\Throwable $exception) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID, $status, diagnostic: $exception instanceof TimeoutException || self::streamTimedOut($stream) ? ReconciliationFailure::TIMEOUT : ReconciliationFailure::READ_ERROR);
        } finally {
            $stream->close();
        }

        return $bytes;
    }

    /**
     * The default PSR-17 stream factory, remembering the last HTTP transport resource it wraps:
     * the response body's, as Guzzle's stream handler builds it.
     *
     * @return StreamFactoryInterface&object{transport: resource|null}
     */
    private static function transportRecorder(): StreamFactoryInterface
    {
        return new class implements StreamFactoryInterface
        {
            /** @var resource|null */
            public $transport = null;

            private HttpFactory $streams;

            public function __construct()
            {
                $this->streams = new HttpFactory;
            }

            public function createStream(string $content = ''): StreamInterface
            {
                return $this->streams->createStream($content);
            }

            public function createStreamFromFile(string $filename, string $mode = 'r'): StreamInterface
            {
                return $this->streams->createStreamFromFile($filename, $mode);
            }

            public function createStreamFromResource($resource): StreamInterface
            {
                if (is_resource($resource) && (stream_get_meta_data($resource)['wrapper_type'] ?? null) === 'http') {
                    $this->transport = $resource;
                }

                return $this->streams->createStreamFromResource($resource);
            }
        };
    }

    private static function streamTimedOut(StreamInterface $stream): bool
    {
        try {
            return $stream->getMetadata('timed_out') === true;
        } catch (\Throwable) {
            return false;
        }
    }

    private static function transportDiagnostic(\Throwable $exception, ?int $curlError): string
    {
        // Inspect only curl's numeric context, never its credential-bearing message.
        if ($curlError === 28) {
            return ReconciliationFailure::TIMEOUT;
        }
        if (in_array($curlError, [35, 51, 58, 60, 77, 83, 90, 91], true)) {
            return ReconciliationFailure::TLS_ERROR;
        }
        for ($depth = 0; $exception !== null && $depth < 4; $depth++, $exception = $exception->getPrevious()) {
            if ($exception instanceof ConnectTimeoutException
                || $exception instanceof NetworkTimeoutException
                || $exception instanceof ResponseTimeoutException) {
                return ReconciliationFailure::TIMEOUT;
            }
            // Older Guzzle carries curl context on the exception; newer versions
            // expose numeric handler data through on_stats instead.
            if (($exception instanceof ConnectException || $exception instanceof RequestException)
                && method_exists($exception, 'getHandlerContext')) {
                $errno = $exception->getHandlerContext()['errno'] ?? null;
                if ($errno === 28) {
                    return ReconciliationFailure::TIMEOUT;
                }
                if (in_array($errno, [35, 51, 58, 60, 77, 83, 90, 91], true)) {
                    return ReconciliationFailure::TLS_ERROR;
                }
            }
        }

        return ReconciliationFailure::CONNECTION_ERROR;
    }

    /** Delay-seconds only; an HTTP date or anything unreasonable is ignored. */
    private static function retryAfter(string $value): ?int
    {
        $value = trim($value);

        return $value !== '' && strlen($value) <= 5 && ctype_digit($value) ? (int) $value : null;
    }
}
