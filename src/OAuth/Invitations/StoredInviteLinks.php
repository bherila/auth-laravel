<?php

namespace BWH\Auth\OAuth\Invitations;

use BWH\Auth\Invitations\HasInviteLink;
use BWH\Auth\Invitations\StoredInviteLink;

/**
 * Keeps an application's records of personal invite links ({@see HasInviteLink}) in step with the
 * provider, which decides whether a link still works. The provider answers only the person who
 * made a link, so both calls name them, whoever is asking here.
 */
final class StoredInviteLinks
{
    public function __construct(private readonly ApplicationInviteLinks $provider) {}

    /**
     * Cancel a link and record how it stands: `revoked`, or `used` when someone joined with it
     * first. One the provider does not have cannot be used by anyone, so it counts as revoked.
     *
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when the subject is out of range
     */
    public function cancel(StoredInviteLink $record, string $ownerSubject): string
    {
        try {
            $status = $this->provider->revokeLink($ownerSubject, $record->inviteLinkId())->status;
        } catch (ApplicationInvitationNotFound $gone) {
            if ($gone->error !== ApplicationInvitationError::CodeNotFound) {
                throw $gone;
            }
            $status = 'revoked';
        }
        $record->recordInviteLinkStatus($status);

        return $record->inviteLinkStatus();
    }

    /**
     * Ask how one person's links stand and record it. Pass records read before this call: a link
     * made while the provider answers is then left for the next time.
     *
     * @param  iterable<StoredInviteLink>  $records
     * @return int how many turned out to be over
     *
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when the subject is out of range
     */
    public function refresh(string $ownerSubject, iterable $records): int
    {
        $answers = [];
        foreach ($this->provider->links($ownerSubject) as $link) {
            $answers[$link->id] = $link->status;
        }
        $over = 0;
        foreach ($records as $record) {
            // The provider lists the newest 500; an older one keeps what is known here.
            $over += (int) $record->recordInviteLinkStatus($answers[$record->inviteLinkId()] ?? $record->inviteLinkStatus());
        }

        return $over;
    }
}
