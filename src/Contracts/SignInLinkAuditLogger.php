<?php

namespace BWH\Auth\Contracts;

use BWH\Auth\Models\SignInLink;
use BWH\Auth\Services\AbstractAuthAuditLogger;
use BWH\Auth\Services\DatabaseAuthAuditLogger;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * Audit events for break-glass sign-in links.
 *
 * A separate contract so that adding it changes nothing for an application's own
 * {@see AuthAuditLogger}: the package records these events only through a bound logger that
 * also implements this interface. Loggers extending
 * {@see AbstractAuthAuditLogger} implement it with no-op bodies, and
 * {@see DatabaseAuthAuditLogger} persists them.
 *
 * `$link` is the {@see SignInLink} row. No method receives the link's
 * secret; an implementation must never try to reconstruct or record it.
 */
interface SignInLinkAuditLogger
{
    /** An operator issued a link from the console. There is no HTTP request. */
    public function signInLinkCreated(Authenticatable $user, object $link): void;

    /** An operator revoked the account's unused links from the console. */
    public function signInLinksRevoked(Authenticatable $user, int $count, ?string $revokedBy): void;

    /** A link signed the account in. */
    public function signInLinkUsed(Request $request, Authenticatable $user, object $link): void;

    /**
     * A submitted link signed nobody in. `$reason` is one of `unknown`, `expired`, `used`,
     * `revoked`, `refused` (the account's sign-in policy refused it) or `missing_account`.
     */
    public function signInLinkRejected(Request $request, ?Authenticatable $user, ?object $link, string $reason): void;
}
