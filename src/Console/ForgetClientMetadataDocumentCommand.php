<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentResolver;
use Illuminate\Console\Command;

/**
 * Drop the cached answer for one URL client ID, good or bad, so the next authorization fetches
 * its metadata document again: after the client fixed a broken document, or changed its redirect
 * URIs and cannot wait for the cache lifetime. To block a client instead, revoke its Passport
 * client or narrow `client_metadata_documents.allowed`.
 */
class ForgetClientMetadataDocumentCommand extends Command
{
    protected $signature = 'bherila-auth:forget-client-metadata-document {client_id : The URL client ID, exactly as the client sends it}';

    protected $description = 'Forget the cached metadata document (or cached failure) of one URL OAuth client ID.';

    public function handle(ClientMetadataDocumentResolver $resolver): int
    {
        $resolver->forget((string) $this->argument('client_id'));
        $this->info('Forgot the cached metadata document; the next authorization fetches it again.');

        return self::SUCCESS;
    }
}
