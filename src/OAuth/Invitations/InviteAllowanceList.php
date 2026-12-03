<?php

namespace BWH\Auth\OAuth\Invitations;

/**
 * The application's invite rules at the provider: whether they are in force, the allowance a
 * person gets at their first invitation (null for none), and everyone with an allowance.
 */
final readonly class InviteAllowanceList
{
    /** @param list<InviteAllowance> $allowances */
    public function __construct(
        public bool $inForce,
        public ?int $defaultAllowance,
        public array $allowances,
    ) {}
}
