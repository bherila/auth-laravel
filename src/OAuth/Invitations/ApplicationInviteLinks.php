<?php

namespace BWH\Auth\OAuth\Invitations;

use BWH\Auth\Testing\FakeApplicationInviteLinks;

/**
 * Links a person here makes to invite one other to this application, through the identity
 * provider. Whoever opens the link first and finishes joining uses it, and the person who made it
 * is recorded as their inviter. To invite one address only, use {@see ApplicationInvitations}.
 *
 * Making a link needs what an email invitation needs, and spends the same allowance. The actor
 * sees and revokes only their own. The provider returns a link's address only from
 * {@see createLink()}: an application that shows it again keeps its own encrypted copy.
 *
 * Resolve this interface from the container. {@see ApplicationInvitationClient} calls the
 * provider; {@see FakeApplicationInviteLinks} stands in for it in tests. A provider that predates
 * links answers {@see ApplicationInvitationUnavailable} with status 404.
 */
interface ApplicationInviteLinks
{
    /**
     * Make a link. `$payload` is this application's own reference, returned with the link and with
     * the redemption and admission it makes.
     *
     * @param  array<string, mixed>|null  $payload
     *
     * @throws ApplicationInvitationNotPermitted when the actor may not invite or has no invitations left
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when an argument is out of range
     */
    public function createLink(string $actorSubject, ?array $payload = null): CreatedInviteLink;

    /**
     * The actor's own links, newest first, at most 500.
     *
     * @return list<InviteLink>
     *
     * @throws ApplicationInvitationException
     */
    public function links(string $actorSubject): array;

    /**
     * Revoke one of the actor's own links, giving back the invitation it spent. Revoking it again
     * answers the same, and one already used stays `used`.
     *
     * @throws ApplicationInvitationNotFound for anyone else's
     * @throws ApplicationInvitationException
     */
    public function revokeLink(string $actorSubject, int $linkId): InviteLink;
}
