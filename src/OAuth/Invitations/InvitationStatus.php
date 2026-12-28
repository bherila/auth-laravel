<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/**
 * One of this application's invitations as the provider holds it now. It carries no link: only a
 * create or resend returns one.
 *
 * `delivery` is null when the provider recorded no email for the invitation. `acceptedBy` is the
 * provider subject of the account that accepted it, to compare exactly with the subject a person
 * signed in with. It is null unless `status` is `accepted`, and also when that account is deleted
 * or the provider is too old to say: treat null on an accepted invitation as not known, and never
 * fall back to the invited address.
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
        public ?string $acceptedBy = null,
    ) {}
}
