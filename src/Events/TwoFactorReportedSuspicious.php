<?php

namespace BWH\Auth\Events;

use BWH\Auth\Models\TwoFactorAttempt;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * The account's holder reported an emailed sign-in code as not theirs, from the link in that
 * email. The attempt is already spent. Whoever started it passed the password step, so a
 * listener may treat the password as known to someone else (end sessions, notify the holder).
 *
 * Dispatched once per attempt, and only for a report made with the email's link secret: a
 * withdrawal with the attempt token alone is no signal about the account.
 */
class TwoFactorReportedSuspicious
{
    public function __construct(
        public readonly Authenticatable $user,
        public readonly TwoFactorAttempt $attempt,
    ) {}
}
