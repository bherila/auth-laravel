<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

use RuntimeException;

/**
 * A URL-form client ID that cannot be used. The reason is a fixed code, never a transport
 * message, a response body or anything else the remote host chose: it is safe to store in the
 * audit log and to cache, and nothing of it is shown to the person or the client.
 */
final class ClientMetadataDocumentRefused extends RuntimeException
{
    /** The feature is off. */
    public const string DISABLED = 'disabled';

    /** The feature is on but its migration or required client columns are missing, or curl is unavailable. */
    public const string UNAVAILABLE = 'unavailable';

    /** The client ID is not an acceptable HTTPS URL. */
    public const string MALFORMED_CLIENT_ID = 'malformed_client_id';

    /** The client ID is outside the configured allowlist. */
    public const string NOT_ALLOWED = 'not_allowed';

    /** The per-host or global fetch budget is spent. */
    public const string RATE_LIMITED = 'rate_limited';

    /** The host did not resolve. */
    public const string DNS_FAILURE = 'dns_failure';

    /** The host resolved to, or the connection reached, an address that is not public. */
    public const string FORBIDDEN_ADDRESS = 'forbidden_address';

    public const string CONNECT_FAILED = 'connect_failed';

    public const string TLS_ERROR = 'tls_error';

    /** The fetch did not finish within its deadline. */
    public const string TIMEOUT = 'timeout';

    /** The document answered with a redirect; redirects are never followed. */
    public const string REDIRECT = 'redirect';

    /** The document answered with a status other than 200. */
    public const string HTTP_STATUS = 'http_status';

    public const string CONTENT_TYPE = 'content_type';

    public const string OVERSIZED = 'oversized';

    /** The body is not a JSON object. */
    public const string INVALID_JSON = 'invalid_json';

    /** The document's `client_id` is not exactly the URL it was fetched from. */
    public const string CLIENT_ID_MISMATCH = 'client_id_mismatch';

    /** A field is missing, malformed or unsafe; the field is named in the reason. */
    public const string INVALID_METADATA = 'invalid_metadata';

    /** The document asks for a token endpoint authentication method other than `none`. */
    public const string UNSUPPORTED_AUTH_METHOD = 'unsupported_auth_method';

    /** The Passport client this URL maps to was revoked by an operator. */
    public const string REVOKED = 'revoked';

    /** Reasons that may pass with time rather than needing the document or configuration to change. */
    private const array TRANSIENT = [
        self::UNAVAILABLE, self::RATE_LIMITED, self::DNS_FAILURE, self::CONNECT_FAILED,
        self::TLS_ERROR, self::TIMEOUT, self::HTTP_STATUS,
    ];

    public function __construct(public readonly string $reason, public readonly ?string $field = null)
    {
        parent::__construct('The client metadata document could not be used ('.$this->detail().').');
    }

    /** The reason, with the offending field for invalid metadata (`invalid_metadata:redirect_uris`). */
    public function detail(): string
    {
        return $this->field === null ? $this->reason : $this->reason.':'.$this->field;
    }

    public function transient(): bool
    {
        return in_array($this->reason, self::TRANSIENT, true);
    }
}
