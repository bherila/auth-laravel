<?php

namespace BWH\Auth\Events;

/**
 * A refresh token that a rotation had already consumed was presented again, so its whole
 * family was revoked and the request refused (RFC 9700 section 4.14). Either the client
 * or someone holding a copy of its token presented it; the server cannot tell which.
 *
 * Dispatched after the revocation is committed. A listener that throws is reported and
 * changes nothing. Carries identifiers only, never a token.
 */
class OAuthRefreshTokenReused
{
    public function __construct(
        /** The grant: the code exchange and every rotation descended from it. */
        public readonly string $familyId,
        public readonly ?string $clientId,
        /** The owner's identifier as Passport stores it; null for a token without one. */
        public readonly ?string $userId,
        /** The consumed refresh token's database identifier (not the token the client holds). */
        public readonly string $refreshTokenId,
        /** Presented while its own rotation was still in flight, rather than replayed later. */
        public readonly bool $concurrent,
        /** False when the family had already been revoked by an earlier detection. */
        public readonly bool $familyRevoked,
    ) {}
}
