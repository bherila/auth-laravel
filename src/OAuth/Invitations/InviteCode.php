<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/**
 * One of this application's invite codes, without its text. `hint` is its first characters.
 * `status` is `active`, `revoked`, `expired` or `used_up`. `uses` counts the people who redeemed it.
 */
final readonly class InviteCode
{
    public const STATUSES = ['active', 'revoked', 'expired', 'used_up'];

    /** @param array<string, mixed>|null $payload */
    public function __construct(
        public int $id,
        public string $hint,
        public ?string $label,
        public int $maxUses,
        public int $uses,
        public ?DateTimeImmutable $expiresAt,
        public ?DateTimeImmutable $revokedAt,
        public string $status,
        public ?array $payload,
        public ?DateTimeImmutable $createdAt,
    ) {}
}
