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
     * @param  string  $source  how: a person entry's source (`invitation`, `code`, `registration`, `administrator`,
     *                          `import`, `test_login`, `migration`) or the principal that admitted them (`group`,
     *                          `administrators`, `all_users`, `everyone`)
     * @param  string|null  $invitedBy  the inviter's OAuth `sub`, for an invitation or an invite code's owner
     * @param  DateTimeImmutable  $admittedAt  when (UTC)
     * @param  array<string, mixed>|null  $payload  what this application stored on the invite code that admitted them
     */
    public function __construct(
        public int $id,
        public string $subject,
        public string $source,
        public ?string $invitedBy,
        public DateTimeImmutable $admittedAt,
        public ?array $payload = null,
    ) {}
}
