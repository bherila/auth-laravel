<?php

namespace BWH\Auth\OAuth\Lifecycle;

use Illuminate\Database\Eloquent\Model;

/**
 * A local account now answers to another subject of the same person, after their accounts at the
 * provider were merged. Dispatched inside the transaction that moved it, so a synchronous
 * listener can update any other column that holds the subject, or throw to undo the move.
 */
final readonly class IdentityRebound
{
    public function __construct(
        public Model $account,
        public string $provider,
        public string $formerSubject,
        public string $subject,
    ) {}
}
