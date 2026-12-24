<?php

namespace BWH\Auth\OAuth\Invitations;

use SensitiveParameter;

/**
 * A link just made, with its address: the only time the provider returns it. `url` is the
 * provider's page; `code` is what a page of the application's own passes on to it.
 */
final readonly class CreatedInviteLink
{
    public function __construct(
        public InviteLink $link,
        #[SensitiveParameter] public string $code,
        #[SensitiveParameter] public string $url,
    ) {}
}
