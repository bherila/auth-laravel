<?php

namespace BWH\Auth\Contracts;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentRefused;
use BWH\Auth\Services\AbstractAuthAuditLogger;
use BWH\Auth\Services\DatabaseAuthAuditLogger;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * Audit events for OAuth clients identified by a Client ID Metadata Document (a URL client ID).
 *
 * A separate contract so that adding it changes nothing for an application's own
 * {@see AuthAuditLogger}: the package records these events only through a bound logger that also
 * implements this interface. Loggers extending {@see AbstractAuthAuditLogger} implement it with
 * no-op bodies, and {@see DatabaseAuthAuditLogger} persists them.
 */
interface OAuthClientMetadataAuditLogger
{
    /**
     * Fetching or validating a client's metadata document failed. Recorded once per attempt that
     * reached the network or the document, not for malformed or disallowed client IDs, cached
     * failures or rate-limited requests. `$reason` is a {@see ClientMetadataDocumentRefused}
     * detail such as `forbidden_address`, `timeout` or `invalid_metadata:redirect_uris`.
     */
    public function clientMetadataDocumentRejected(Request $request, string $clientId, string $reason): void;

    /**
     * A person authorized such a client: an authorization code was issued to it, after the
     * consent screen or because the person had already granted these scopes.
     *
     * @param  list<string>  $scopes
     */
    public function clientMetadataDocumentAuthorized(Request $request, ?Authenticatable $user, string $clientId, array $scopes, bool $trusted): void;
}
