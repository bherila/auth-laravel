<?php

namespace BWH\Auth\Tests\Fixtures;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentRefused;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentTransport;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentUrl;
use BWH\Auth\OAuth\Server\ClientMetadata\FetchedClientMetadataDocument;

/** Serves documents from a table keyed by URL and records every fetch with the addresses it was pinned to. */
final class FakeClientMetadataDocumentTransport implements ClientMetadataDocumentTransport
{
    /** @var list<array{url: string, addresses: list<string>, max_bytes: int}> */
    public array $fetches = [];

    /** @var array<string, FetchedClientMetadataDocument|ClientMetadataDocumentRefused> */
    public array $responses = [];

    /** @param array<string, mixed> $document */
    public function serve(string $url, array $document, ?string $cacheControl = null, string $contentType = 'application/json'): void
    {
        $this->responses[$url] = new FetchedClientMetadataDocument(200, $contentType, $cacheControl, json_encode($document, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }

    public function fetch(ClientMetadataDocumentUrl $url, array $addresses, int $deadlineNs, int $connectTimeoutMs, int $maxBytes): FetchedClientMetadataDocument
    {
        $this->fetches[] = ['url' => $url->url, 'addresses' => $addresses, 'max_bytes' => $maxBytes];
        $response = $this->responses[$url->url] ?? new FetchedClientMetadataDocument(404, 'text/plain', null, 'not found');
        if ($response instanceof ClientMetadataDocumentRefused) {
            throw $response;
        }

        return $response;
    }
}
