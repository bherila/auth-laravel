<?php

namespace BWH\Auth\OAuth\Session;

/** One person's current profile as the provider answered a profile refresh. */
final readonly class ProviderProfile
{
    public function __construct(
        public string $subject,
        public int $credentialVersion,
        public ?int $recoveryEpoch,
        public string $name,
        public string $email,
        public ?bool $emailVerified,
        public bool $emailVerifiedNative,
    ) {}
}
