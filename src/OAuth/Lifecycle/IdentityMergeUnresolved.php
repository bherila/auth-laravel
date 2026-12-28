<?php

namespace BWH\Auth\OAuth\Lifecycle;

use RuntimeException;

/** Both people have an account here and nothing says how to combine them. Names rows, never subjects. */
final class IdentityMergeUnresolved extends RuntimeException
{
    public function __construct(public readonly int|string $former, public readonly int|string $kept, string $reason)
    {
        parent::__construct($reason);
    }
}
