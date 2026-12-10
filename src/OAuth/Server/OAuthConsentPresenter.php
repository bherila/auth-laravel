<?php

namespace BWH\Auth\OAuth\Server;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocument;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentClients;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentPolicy;
use Illuminate\Http\Request;

final class OAuthConsentPresenter
{
    /**
     * The validated metadata document behind a client identified by a URL client ID, or null for
     * every other client (and whenever the feature is off).
     */
    public function metadataDocument(object $client): ?ClientMetadataDocument
    {
        if (! app(ClientMetadataDocumentPolicy::class)->enabled()) {
            return null;
        }

        return app(ClientMetadataDocumentClients::class)->documentFor($client);
    }

    /** Whether the operator lists this client as recognized (`client_metadata_documents.trusted`). */
    public function trustedMetadataDocument(ClientMetadataDocument $document): bool
    {
        return app(ClientMetadataDocumentClients::class)->trusted($document->clientId);
    }

    /**
     * The name to show for a metadata-document client. An unverified client's own name is
     * followed by the host that published it, so a document cannot pass itself off as another
     * application by name alone.
     */
    public function metadataDocumentName(ClientMetadataDocument $document): string
    {
        if ($document->clientName === null || $this->trustedMetadataDocument($document)) {
            return $document->name();
        }

        return $document->clientName.' ('.$document->host.')';
    }

    /** The document's logo, when logos are shown; the validator kept it only on the client's own origin. */
    public function metadataDocumentLogo(ClientMetadataDocument $document): ?string
    {
        return app(ClientMetadataDocumentPolicy::class)->showLogos() ? $document->logoUri : null;
    }

    public function isDynamicClient(object $client): bool
    {
        $column = config(
            'bherila-auth.oauth_server.dynamic_clients.registered_at_column',
            'dynamically_registered_at',
        );
        if (! is_string($column) || $column === '') {
            return false;
        }

        $value = method_exists($client, 'getAttribute')
            ? $client->getAttribute($column)
            : ($client->{$column} ?? null);

        return $value !== null;
    }

    public function redirectUri(Request $request, object $client): ?string
    {
        $requested = $request->query('redirect_uri');
        if (is_string($requested) && $requested !== '') {
            return $requested;
        }

        $redirectUris = method_exists($client, 'getAttribute')
            ? $client->getAttribute('redirect_uris')
            : ($client->redirect_uris ?? null);
        if (! is_array($redirectUris)) {
            return null;
        }

        $registered = array_values(array_filter(
            $redirectUris,
            static fn (mixed $uri): bool => is_string($uri) && $uri !== '',
        ));

        return count($registered) === 1 ? $registered[0] : null;
    }
}
