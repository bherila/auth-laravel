<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * Sends the one GET request for a client metadata document.
 *
 * The caller has already vetted the URL and every address in `$addresses`; an implementation
 * must connect only to one of those addresses (never resolve the host again), present the host
 * name for TLS, follow no redirect, send no cookie or credential, stop reading at `$maxBytes`
 * and give up at `$deadlineNs` (an hrtime() value covering connection, headers and body
 * together). Failures are thrown as {@see ClientMetadataDocumentRefused}, never with transport
 * messages. A non-200 answer is returned, not thrown: the caller decides what it means.
 */
interface ClientMetadataDocumentTransport
{
    /**
     * @param  non-empty-list<string>  $addresses
     *
     * @throws ClientMetadataDocumentRefused
     */
    public function fetch(ClientMetadataDocumentUrl $url, array $addresses, int $deadlineNs, int $connectTimeoutMs, int $maxBytes): FetchedClientMetadataDocument;
}
