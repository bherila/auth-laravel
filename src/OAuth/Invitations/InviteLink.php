<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/** A link someone made to invite one person, without its address. */
final readonly class InviteLink
{
    public const STATUSES = ['active', 'used', 'revoked', 'expired'];

    /** @param array<string, mixed>|null $payload */
    public function __construct(
        public int $id,
        public string $status,
        public DateTimeImmutable $expiresAt,
        public DateTimeImmutable $createdAt,
        public ?array $payload,
    ) {}
}
