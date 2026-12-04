<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/**
 * One of this application's invitations as the provider holds it now. It carries no link: only a
 * create or resend returns one.
 *
 * `delivery` is null when the provider recorded no email for the invitation.
 */
final readonly class InvitationStatus
{
    public const STATUSES = ['pending', 'expired', 'revoked', 'accepted'];

    /**
     * @param  'pending'|'expired'|'revoked'|'accepted'  $status  a superseded invitation is `revoked`
     * @param  DateTimeImmutable  $expiresAt  in UTC, as the last create or resend set it
     */
    public function __construct(
        public int $id,
        public string $status,
        public DateTimeImmutable $expiresAt,
        public ?InvitationDelivery $delivery = null,
    ) {}
}
