<?php

namespace BWH\Auth\OAuth\Invitations;

use SensitiveParameter;

/** A code just created, with its text: the only time the provider returns it. */
final readonly class CreatedInviteCode
{
    public function __construct(
        public InviteCode $code,
        #[SensitiveParameter] public string $plaintext,
    ) {}
}
