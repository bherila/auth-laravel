<?php

namespace BWH\Auth\OAuth\Reconciliation;

/**
 * Why a reconciliation request failed, without the transport's own details.
 *
 * Callers translate this into their public exception. It never carries a previous
 * exception, a response body or a credential: transport errors can echo all three.
 *
 * @internal
 */
final class ReconciliationFailure extends \RuntimeException
{
    /** A required oauth_client setting is missing or empty. */
    public const NOT_CONFIGURED = 'not_configured';

    /** The base URL is not HTTPS (or loopback HTTP in local/testing), or carries credentials, a query or a fragment. */
    public const UNTRUSTED_URL = 'untrusted_url';

    /** The request failed in transport or the provider answered with a non-2xx status. */
    public const UNAVAILABLE = 'unavailable';

    /** The body was incomplete, too large, too slow or not a JSON object. */
    public const INVALID = 'invalid';

    public const TIMEOUT = 'timeout';

    public const CONNECTION_ERROR = 'connection_error';

    public const TLS_ERROR = 'tls_error';

    public const HTTP_ERROR = 'http_error';

    public const EMPTY_BODY = 'empty_body';

    public const INCOMPLETE_BODY = 'incomplete_body';

    public const READ_ERROR = 'read_error';

    public const OVERSIZED_BODY = 'oversized_body';

    public const INVALID_JSON = 'invalid_json';

    /**
     * @param  int|null  $status  the provider's HTTP status, when headers were received
     * @param  int|null  $retryAfter  a valid Retry-After delay in seconds, when it sent one
     */
    public function __construct(
        public readonly string $reason,
        public readonly ?int $status = null,
        public readonly ?int $retryAfter = null,
        public readonly ?string $diagnostic = null,
    ) {
        parent::__construct('Provider reconciliation request failed: '.$reason.'.');
    }
}
