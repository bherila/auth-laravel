<?php

namespace BWH\Auth\OAuth\Invitations;

use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Support\Facades\Log;

/**
 * Ends a personal link at the provider when what it was for is gone here, and with it the
 * application's record. Without this the link would still let someone sign up.
 */
final class RevokeInviteLink implements ShouldQueueAfterCommit
{
    use InteractsWithQueue;

    public int $tries = 4;

    /** @param  string  $ownerSubject  the person who made the link */
    public function __construct(public readonly int $linkId, public readonly string $ownerSubject) {}

    public function handle(ApplicationInviteLinks $provider): void
    {
        try {
            $provider->revokeLink($this->ownerSubject, $this->linkId);
        } catch (ApplicationInvitationException $failure) {
            if ($failure->error === ApplicationInvitationError::CodeNotFound) {
                return; // Nobody can use a link the provider does not have.
            }
            $delay = AddressInvitations::retryDelay($failure, $this->attempts());
            if ($delay !== null && $this->attempts() < $this->tries) {
                $this->release($delay);

                return;
            }
            Log::warning('A personal invite link was not revoked at the identity provider.', ['link_id' => $this->linkId, 'error' => $failure->error->value]);
        }
    }
}
