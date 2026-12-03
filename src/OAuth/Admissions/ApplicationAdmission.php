<?php

namespace BWH\Auth\OAuth\Admissions;

use DateTimeImmutable;

/**
 * How a person first gained access to this application, as the identity provider recorded it
 * once and never changes: by the provider's opaque subjects, never by email address.
 */
final readonly class ApplicationAdmission
{
    /**
     * @param  int  $id  the provider's admission id, increasing; page with it
     * @param  string  $subject  the admitted person's OAuth `sub`
     * @param  string  $source  how: a person entry's source (`invitation`, `registration`, `administrator`, `import`,
     *                          `test_login`, `migration`, later `code`) or the principal that admitted them (`group`,
     *                          `administrators`, `all_users`, `everyone`)
     * @param  string|null  $invitedBy  the inviter's OAuth `sub`, for an invitation or code
     * @param  DateTimeImmutable  $admittedAt  when (UTC)
     */
    public function __construct(
        public int $id,
        public string $subject,
        public string $source,
        public ?string $invitedBy,
        public DateTimeImmutable $admittedAt,
    ) {}
}
