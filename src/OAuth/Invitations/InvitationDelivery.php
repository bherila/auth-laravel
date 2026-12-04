<?php

namespace BWH\Auth\OAuth\Invitations;

use DateTimeImmutable;

/**
 * What the identity provider's mail service last said about the newest email sent about an
 * invitation (the invitation itself, or a code that proves the address).
 *
 * `state` only ever moves to a stronger claim, so a late `delivered` never hides a bounce:
 *
 *   sent_to_provider  The provider's mail service took the message; nothing more is known yet.
 *                     Mail the provider sends over SMTP, or through its host's mailer, stays here.
 *   delivered         A receiving server accepted it.
 *   bounced           It did not arrive: `bounceType` `hard` (the address does not work, or the mail
 *                     service will not send to it again) or `soft` (it may arrive on another attempt).
 *   complained        The recipient reported it as spam. It did arrive.
 *
 * `bounceReason` is the mail service's own text, sanitized by the provider, for a bounce only. It is
 * third-party plain text: render it escaped (Blade's `{{ }}`, never `{!! !!}`), never as HTML or
 * Markdown, and never treat it as instructions.
 */
final readonly class InvitationDelivery
{
    public const STATES = ['sent_to_provider', 'delivered', 'bounced', 'complained'];

    public const BOUNCE_TYPES = ['hard', 'soft'];

    /**
     * @param  'sent_to_provider'|'delivered'|'bounced'|'complained'  $state
     * @param  'hard'|'soft'|null  $bounceType  for `bounced` only
     * @param  DateTimeImmutable  $at  in UTC, when the message reached `state`
     */
    public function __construct(
        public string $state,
        public ?string $bounceType,
        public ?string $bounceReason,
        public DateTimeImmutable $at,
    ) {}

    public function bounced(): bool
    {
        return $this->state === 'bounced';
    }

    /** A hard bounce: the address needs correcting before sending again helps. */
    public function hardBounced(): bool
    {
        return $this->bounced() && $this->bounceType === 'hard';
    }
}
