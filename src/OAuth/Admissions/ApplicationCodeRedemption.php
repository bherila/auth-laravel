<?php

namespace BWH\Auth\OAuth\Admissions;

use DateTimeImmutable;

/**
 * One person's redemption of one of this application's invite codes, with the code's payload: the
 * data this application stored on the code (a season, say), or null.
 */
final readonly class ApplicationCodeRedemption
{
    /** @param array<string, mixed>|null $payload */
    public function __construct(
        public int $id,
        public string $subject,
        public int $codeId,
        public DateTimeImmutable $redeemedAt,
        public ?array $payload,
    ) {}
}
