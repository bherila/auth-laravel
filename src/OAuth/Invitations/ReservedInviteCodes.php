<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeInterface;

/** Administrative group links backed by the sender's invitation allowance. */
interface ReservedInviteCodes extends ApplicationInviteCodes
{
    /** Reserve one invitation per spot. The provider returns unused spots on revocation or expiry. */
    public function reserveCode(string $actorSubject, int $maxUses, string $label, DateTimeInterface $expiresAt): CreatedInviteCode;

    /** @return list<InviteCode> Only reserved links, newest first, without their plaintext. */
    public function reservedCodes(string $actorSubject): array;
}
