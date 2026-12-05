<?php

namespace BWH\Auth\OAuth\Impersonation;

/**
 * An active answer to a status check made for an impersonated session: the person viewed as is
 * active and granted, and the impersonation may still be used by this application's client.
 */
final readonly class ImpersonationStatus
{
    public function __construct(
        public string $subject,
        public int $credentialVersion,
        public string $id,
        public int $expiresAt,
        public string $actorSubject,
        public int $actorCredentialVersion,
        public ?int $recoveryEpoch = null,
    ) {}
}
