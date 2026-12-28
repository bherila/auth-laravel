<?php

namespace BWH\Auth\OAuth\Lifecycle;

use DateTimeImmutable;

/**
 * Two accounts at the identity provider that turned out to be one person. `subject` no longer
 * signs in; this application's records for it belong to `intoSubject` from now on. Nobody was
 * deleted: that is an {@see IdentityTombstone}.
 */
final readonly class IdentityMerge
{
    /**
     * @param  string  $id  the merge's identifier, used to acknowledge it
     * @param  string  $provider  the configured `bherila-auth.oauth_client.provider`
     * @param  string  $subject  the exact OAuth `sub` that was merged away; opaque and case-sensitive
     * @param  string  $intoSubject  the exact OAuth `sub` the person signs in with now
     */
    public function __construct(
        public string $id,
        public string $provider,
        public string $subject,
        public string $intoSubject,
        public DateTimeImmutable $mergedAt,
    ) {}
}
