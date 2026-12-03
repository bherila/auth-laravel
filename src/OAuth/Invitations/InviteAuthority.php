<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/**
 * Whether the provider lets one person invite to this application now, and how many invitations
 * they have left.
 *
 * `inForce` false means the provider's access list for this application sets no invite rules:
 * the application keeps deciding who may invite, as before. `remaining` null means no limit.
 */
final readonly class InviteAuthority
{
    public function __construct(
        public bool $inForce,
        public bool $allowed,
        public ?ApplicationInvitationError $refusal = null,
        public ?int $remaining = null,
        public ?DateTimeImmutable $expiresAt = null,
    ) {}

    /** The answer when the provider sets no invite rules. */
    public static function notInForce(): self
    {
        return new self(false, true);
    }
}
