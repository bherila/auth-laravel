<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

use CurlHandle;

/**
 * Fetches a client metadata document with PHP's curl extension, pinned to vetted addresses.
 *
 * - `CURLOPT_RESOLVE` places the vetted addresses in the handle's DNS cache, so curl never
 *   looks the host up itself; a pre-request callback then checks that the connected peer is
 *   one of them before a byte of the request is sent.
 * - HTTPS only (as a protocol restriction, not only a URL check), certificate and host name
 *   verified, TLS 1.2 or later; no proxy, even one set in the environment, because a proxy
 *   would resolve the host itself.
 * - No redirects, cookies, `.netrc` or authentication; no content decoding, so a compressed
 *   body cannot expand past the limit.
 * - One deadline covers connecting, TLS, headers and body (`CURLOPT_TIMEOUT_MS`, checked again
 *   on every chunk), so a peer that trickles bytes cannot hold the request open; the body is
 *   abandoned one byte past the limit, and a declared length over it stops the transfer at the
 *   headers.
 *
 * Only reason codes leave this class, never curl's messages.
 */
final class CurlClientMetadataDocumentTransport implements ClientMetadataDocumentTransport
{
    private const int MAX_HEADER_BYTES = 16_384;

    /** curl error numbers that mean the TLS handshake or certificate failed. */
    private const array TLS_ERRORS = [35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91];

    /**
     * @param  bool  $plainHttpForTesting  allow `http://` as well: only for the package's own tests,
     *                                     which serve documents from a local PHP server
     */
    public function __construct(
        private readonly string $userAgent = 'bherila-auth-client-metadata/1',
        private readonly bool $plainHttpForTesting = false,
    ) {}

    public function fetch(ClientMetadataDocumentUrl $url, array $addresses, int $deadlineNs, int $connectTimeoutMs, int $maxBytes): FetchedClientMetadataDocument
    {
        return $this->fetchUrl($url->url, $url->host, $url->port, $addresses, $deadlineNs, $connectTimeoutMs, $maxBytes);
    }

    /**
     * @internal the URL must already be vetted; public so the package's tests can drive the
     *           real transport against a local server
     *
     * @param  non-empty-list<string>  $addresses
     *
     * @throws ClientMetadataDocumentRefused
     */
    public function fetchUrl(string $url, string $host, int $port, array $addresses, int $deadlineNs, int $connectTimeoutMs, int $maxBytes): FetchedClientMetadataDocument
    {
        if (! function_exists('curl_init') || ! defined('CURLOPT_PREREQFUNCTION') || ! defined('CURLOPT_PROTOCOLS_STR')) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::UNAVAILABLE);
        }
        $allowed = [];
        foreach ($addresses as $address) {
            $normalized = IpAddressPolicy::normalize($address);
            if ($normalized === null) {
                throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::FORBIDDEN_ADDRESS);
            }
            $allowed[$normalized] = str_contains($normalized, ':') ? '['.$normalized.']' : $normalized;
        }
        if ($allowed === []) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::DNS_FAILURE);
        }
        $remainingMs = intdiv($deadlineNs - hrtime(true), 1_000_000);
        if ($remainingMs <= 0) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::TIMEOUT);
        }

        $body = '';
        $headers = [];
        $headerBytes = 0;
        $failure = null;
        $protocols = $this->plainHttpForTesting ? 'http,https' : 'https';

        $handle = curl_init();
        curl_setopt_array($handle, [
            CURLOPT_URL => $url,
            CURLOPT_RESOLVE => [$host.':'.$port.':'.implode(',', array_values($allowed))],
            CURLOPT_PROTOCOLS_STR => $protocols,
            CURLOPT_REDIR_PROTOCOLS_STR => $protocols,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_HTTPGET => true,
            CURLOPT_HTTPHEADER => ['Accept: application/json', 'Accept-Encoding: identity'],
            CURLOPT_USERAGENT => $this->userAgent,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_NETRC => CURL_NETRC_IGNORED,
            CURLOPT_UNRESTRICTED_AUTH => false,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_FORBID_REUSE => true,
            CURLOPT_CONNECTTIMEOUT_MS => max(1, min($connectTimeoutMs, $remainingMs)),
            CURLOPT_TIMEOUT_MS => $remainingMs,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_PREREQFUNCTION => static function (CurlHandle $handle, string $peer, string $local, int $peerPort) use ($allowed, $port, &$failure): int {
                $peer = IpAddressPolicy::normalize($peer);
                if ($peer === null || ! isset($allowed[$peer]) || $peerPort !== $port) {
                    $failure = ClientMetadataDocumentRefused::FORBIDDEN_ADDRESS;

                    return CURL_PREREQFUNC_ABORT;
                }

                return CURL_PREREQFUNC_OK;
            },
            CURLOPT_HEADERFUNCTION => static function (CurlHandle $handle, string $line) use (&$headers, &$headerBytes, &$failure, $maxBytes): int {
                $headerBytes += strlen($line);
                if ($headerBytes > self::MAX_HEADER_BYTES) {
                    $failure = ClientMetadataDocumentRefused::OVERSIZED;

                    return -1;
                }
                if (preg_match('~^HTTP/~i', $line) === 1) {
                    // A new status line (after an interim 1xx answer) starts a new header block.
                    $headers = [];
                } elseif (str_contains($line, ':')) {
                    [$name, $value] = explode(':', $line, 2);
                    $headers[strtolower(trim($name))] = trim($value);
                    if (strtolower(trim($name)) === 'content-length' && ctype_digit(trim($value)) && (int) trim($value) > $maxBytes) {
                        $failure = ClientMetadataDocumentRefused::OVERSIZED;

                        return -1;
                    }
                }

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function (CurlHandle $handle, string $chunk) use (&$body, &$failure, $maxBytes, $deadlineNs): int {
                if (hrtime(true) >= $deadlineNs) {
                    $failure = ClientMetadataDocumentRefused::TIMEOUT;

                    return -1;
                }
                if (strlen($body) + strlen($chunk) > $maxBytes) {
                    $failure = ClientMetadataDocumentRefused::OVERSIZED;

                    return -1;
                }
                $body .= $chunk;

                return strlen($chunk);
            },
        ]);

        curl_exec($handle);
        $errno = curl_errno($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $peer = curl_getinfo($handle, CURLINFO_PRIMARY_IP);

        if ($failure !== null) {
            throw new ClientMetadataDocumentRefused($failure);
        }
        if ($errno !== 0) {
            throw new ClientMetadataDocumentRefused(match (true) {
                $errno === 28 => ClientMetadataDocumentRefused::TIMEOUT,
                in_array($errno, self::TLS_ERRORS, true) => ClientMetadataDocumentRefused::TLS_ERROR,
                $errno === 1 => ClientMetadataDocumentRefused::MALFORMED_CLIENT_ID,
                default => ClientMetadataDocumentRefused::CONNECT_FAILED,
            });
        }
        // The pre-request check already held the peer to the vetted addresses; this is the same
        // check on what curl reports it used, in case a future curl skips the callback.
        $peer = is_string($peer) ? IpAddressPolicy::normalize($peer) : null;
        if ($peer === null || ! isset($allowed[$peer])) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::FORBIDDEN_ADDRESS);
        }
        if (hrtime(true) >= $deadlineNs) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::TIMEOUT);
        }

        return new FetchedClientMetadataDocument(
            $status,
            $headers['content-type'] ?? null,
            $headers['cache-control'] ?? null,
            $body,
        );
    }
}
