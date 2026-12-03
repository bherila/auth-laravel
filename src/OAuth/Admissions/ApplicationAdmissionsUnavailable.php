<?php

namespace BWH\Auth\OAuth\Admissions;

/**
 * The provider's admissions could not be read. Never carries a credential, a response body or
 * the transport's exception.
 */
final class ApplicationAdmissionsUnavailable extends \RuntimeException
{
    public const NOT_CONFIGURED = 'not_configured';

    public const UNTRUSTED_URL = 'untrusted_url';

    public const UNAVAILABLE = 'unavailable';

    /** HTTP 429; {@see $retryAfter} carries the provider's delay when it sent one. */
    public const THROTTLED = 'throttled';

    /** HTTP 404: the provider keeps no admissions for this application because its access list is not active. */
    public const NO_ACCESS_LIST = 'no_access_list';

    public const INVALID = 'invalid';

    public function __construct(
        public readonly string $reason,
        string $message,
        public readonly ?int $retryAfter = null,
    ) {
        parent::__construct($message);
    }
}
