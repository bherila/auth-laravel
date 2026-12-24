<?php

namespace BWH\Auth\OAuth\Invitations;

use Closure;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Support\Facades\Cache;
use SensitiveParameter;
use Throwable;

/**
 * Email invitations for an application where several things can wait on one address: two trips
 * shared with the same person, say. The provider keeps one pending invitation for each address, so
 * they share it. The application stores its id with whatever is waiting, and uses this to send it
 * again rather than replace it, and to revoke it only when nothing waits any more.
 *
 * Do both inside {@see exclusively()}, from reading what waits to writing the result. Otherwise a
 * revoke that found nothing waiting can land just after another send of the same invitation.
 *
 * Not final: a test can extend it to act as another worker that holds the address.
 */
class AddressInvitations
{
    /** Longer than the longest conversation, three provider calls. A worker that dies frees it then. */
    public const LOCK_SECONDS = 120;

    /** Seconds before each further attempt of a queued job. */
    public const RETRY_DELAYS = [60, 300, 900];

    public function __construct(private readonly ApplicationInvitations $provider, private readonly int $waitSeconds = 15) {}

    /**
     * Run `$work` while no other worker deals with this address.
     *
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     *
     * @throws LockTimeoutException when another worker kept the address for longer than the wait
     * @throws Throwable whatever `$work` throws
     */
    public function exclusively(#[SensitiveParameter] string $email, #[SensitiveParameter] Closure $work): mixed
    {
        // A hash, so the cache never holds an address.
        return Cache::lock('provider-invitation:'.hash('sha256', mb_strtolower($email)), self::LOCK_SECONDS)
            ->block($this->waitSeconds, $work);
    }

    /**
     * Send the address's invitation again, or a new one when there is none (`$previousId` null) or
     * the provider no longer has it pending. The newest id stored for the address is the only one
     * that can still be pending.
     *
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when an argument is out of range
     */
    public function send(string $actorSubject, #[SensitiveParameter] string $email, ?int $previousId = null): IssuedInvitation
    {
        if ($previousId !== null) {
            try {
                return $this->provider->resend($actorSubject, $previousId);
            } catch (ApplicationInvitationNotFound|ApplicationInvitationConflict $gone) {
                self::unlessBusy($gone);
            }
        }

        return $this->provider->create($actorSubject, $email);
    }

    /**
     * Revoke an invitation. False when it was already over: accepted, or unknown to the provider.
     *
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when an argument is out of range
     */
    public function revoke(string $actorSubject, int $invitationId): bool
    {
        try {
            $this->provider->revoke($actorSubject, $invitationId);

            return true;
        } catch (ApplicationInvitationNotFound|ApplicationInvitationConflict $gone) {
            self::unlessBusy($gone);

            return false;
        }
    }

    /**
     * How long a queued job should wait before trying again after `$failure`, or null when trying
     * again would not help. `$attempt` counts from 1 and is the one that failed.
     */
    public static function retryDelay(Throwable $failure, int $attempt): ?int
    {
        $busy = $failure instanceof LockTimeoutException
            || $failure instanceof ApplicationInvitationUnavailable
            || $failure instanceof ApplicationInvitationRateLimited
            || ($failure instanceof ApplicationInvitationConflict && $failure->error === ApplicationInvitationError::ConcurrentInvitation);
        if (! $busy) {
            return null;
        }

        return ($failure instanceof ApplicationInvitationException ? $failure->retryAfter : null)
            ?? self::RETRY_DELAYS[min(max($attempt, 1), count(self::RETRY_DELAYS)) - 1];
    }

    /** Another invitation being made at the same moment does not mean this one is gone. */
    private static function unlessBusy(ApplicationInvitationNotFound|ApplicationInvitationConflict $refused): void
    {
        if ($refused->error === ApplicationInvitationError::ConcurrentInvitation) {
            throw $refused;
        }
    }
}
