<?php

namespace BWH\Auth\OAuth\Invitations;

/**
 * A code redeemed for one person. `admitted`: it admitted them to this application now.
 * `redeemed`: it gave them something new; false when they had redeemed it before, or it only
 * admits and they were already admitted. `payload` is the code's, every time.
 */
final readonly class CodeRedemption
{
    /** @param array<string, mixed>|null $payload */
    public function __construct(
        public int $codeId,
        public bool $admitted,
        public bool $redeemed,
        public ?array $payload,
    ) {}
}
