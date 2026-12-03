<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/** How many invitations one person has left for this application, and until when. */
final readonly class InviteAllowance
{
    public function __construct(
        public string $subject,
        public int $remaining,
        public ?DateTimeImmutable $expiresAt,
        public bool $expired,
    ) {}
}
