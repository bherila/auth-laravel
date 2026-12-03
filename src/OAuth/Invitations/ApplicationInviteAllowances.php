<?php

namespace BWH\Auth\OAuth\Invitations;

use BWH\Auth\Testing\FakeApplicationInviteCodes;
use DateTimeInterface;

/**
 * How many invitations each person may send to this application, kept by the identity provider
 * once its access list for this application has invite rules. Invitations spend them
 * ({@see ApplicationInvitations::authority()}).
 *
 * Resolve this interface from the container. {@see ApplicationInvitationClient} calls the
 * provider; {@see FakeApplicationInviteCodes} stands in for it in tests. Every call needs the
 * provider to let this application manage its allowances, and the application decides beforehand
 * that the actor may. People are named by provider subject.
 */
interface ApplicationInviteAllowances
{
    /** The most invitations one allowance can hold. */
    public const MAX_ALLOWANCE = 10000;

    /**
     * The application's invite rules, default allowance, and everyone with an allowance (at most 500).
     *
     * @throws ApplicationInvitationException
     */
    public function allowances(string $actorSubject): InviteAllowanceList;

    /**
     * Set one person's allowance, or with `$add`, add to what they have left (nothing of a lapsed
     * allowance; the application's default for someone who never had one). `$expiresAt`, or null
     * for none, applies to the whole balance.
     *
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when an argument is out of range
     */
    public function setAllowance(string $actorSubject, string $subject, int $remaining, ?DateTimeInterface $expiresAt = null, bool $add = false): InviteAllowance;

    /**
     * Take away one person's allowance. False when they had none.
     *
     * @throws ApplicationInvitationException
     */
    public function removeAllowance(string $actorSubject, string $subject): bool;
}
