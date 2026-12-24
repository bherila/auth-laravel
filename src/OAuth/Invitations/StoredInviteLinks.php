<?php

namespace BWH\Auth\OAuth\Invitations;

use BWH\Auth\Invitations\HasInviteLink;
use BWH\Auth\Invitations\StoredInviteLink;
use BWH\Auth\OAuth\Admissions\ApplicationAdmissionsClient;
use BWH\Auth\OAuth\Admissions\ApplicationAdmissionsUnavailable;
use Closure;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Support\Facades\Cache;
use Throwable;

/**
 * Keeps an application's records of personal invite links ({@see HasInviteLink}) in step with the
 * provider, which decides whether a link still works. The provider answers only the person who
 * made a link, so {@see cancel()} and {@see refresh()} name them, whoever is asking here.
 *
 * An application where a link also gives something of its own, a place on a trip say, has two ways
 * to hand that over. Someone new signs up through the link at the provider, and {@see usedBy()}
 * says so when they first sign in. Someone with an account accepts on the application's own page,
 * which must {@see cancel()} the link first, so nobody else can use it. Do either inside
 * {@see exclusively()}.
 */
final class StoredInviteLinks
{
    /**
     * Longer than the longest cancel: a request, a new token and the request again, each up to the
     * 30 seconds the configuration allows. A worker that dies frees the link then.
     */
    public const LOCK_SECONDS = 120;

    public function __construct(
        private readonly ApplicationInviteLinks $provider,
        private readonly ApplicationAdmissionsClient $admissions,
    ) {}

    /**
     * Run `$work` while nobody else accepts or cancels this link. Read the record again inside it.
     *
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     *
     * @throws LockTimeoutException when someone else kept the link for longer than the wait
     * @throws Throwable whatever `$work` throws
     */
    public function exclusively(StoredInviteLink $record, Closure $work, int $waitSeconds = 10): mixed
    {
        return Cache::lock('provider-invite-link:'.$record->inviteLinkId(), self::LOCK_SECONDS)->block($waitSeconds, $work);
    }

    /**
     * The provider's ids of the links this person used, to find the records they belong to. It
     * includes invite codes, which have ids of the same kind. Only a link made with a payload
     * counts for someone who already had access.
     *
     * @return list<int>
     *
     * @throws ApplicationAdmissionsUnavailable
     */
    public function usedBy(string $subject): array
    {
        return array_values(array_unique(array_map(static fn ($use): int => $use->codeId, $this->admissions->redemptionsFor($subject))));
    }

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
