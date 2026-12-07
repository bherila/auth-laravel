<?php

namespace BWH\Auth\Events;

use BWH\Auth\Models\SignInLink;
use BWH\Auth\SignInLinks\SignInLinkSession;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * A break-glass sign-in link signed the account in. Dispatched after the session is marked
 * (see {@see SignInLinkSession}), so a listener can alert on it.
 */
class SignInLinkUsed
{
    public function __construct(
        public readonly Authenticatable $user,
        public readonly SignInLink $link,
    ) {}
}
