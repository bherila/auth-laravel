<?php

namespace BWH\Auth\Invitations;

use BWH\Auth\OAuth\Invitations\StoredInviteLinks;

/** An application's own record of a personal invite link, as {@see StoredInviteLinks} needs it. */
interface StoredInviteLink
{
    /** The id the identity provider knows the link by. */
    public function inviteLinkId(): int;

    /** `active`, `used`, `revoked` or `expired`: what the provider last said, or that its time is up. */
    public function inviteLinkStatus(): string;

    /** Record what the provider says now. True when that ended a link that was still active here. */
    public function recordInviteLinkStatus(string $status): bool;
}
