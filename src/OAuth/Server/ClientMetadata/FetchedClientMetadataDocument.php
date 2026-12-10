<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/** One response from a client metadata document host, read within the size and time limits. */
final readonly class FetchedClientMetadataDocument
{
    public function __construct(
        public int $status,
        public ?string $contentType,
        public ?string $cacheControl,
        public string $body,
    ) {}
}
