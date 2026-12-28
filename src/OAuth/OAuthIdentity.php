<?php

namespace BWH\Auth\OAuth;

final readonly class OAuthIdentity
{
    /**
     * @param  list<array{key: string, name: string, url: string}>  $apps
     *                                                                     Applications this person can move between, as the provider reports them. Empty when
     *                                                                     the provider does not send a list, so an application built against an older provider
     *                                                                     simply has nothing to offer rather than failing.
     * @param  list<string>  $amr  how the person authenticated (RFC 8176), when the provider reports it
     * @param  bool|null  $emailVerified  the provider's `email_verified` claim: true when it sent
     *                                    true (or the string "true"), false when it sent anything else, null when it sent nothing.
     *                                    An application decides what an absent claim means; the package's sign-in refuses only false
     *                                    (`oauth_login.refuse_unverified_email`).
     * @param  bool  $emailVerifiedNative  true only when the claim was the JSON boolean `true`. The
     *                                     lenient `$emailVerified` also reads the string "true"; strict proof
     *                                     (`oauth_login.require_verified_email`) accepts only the native boolean.
     * @param  int|null  $recoveryEpoch  the provider's recovery epoch at sign-in, when it reports
     *                                   one. A provider raises it whenever it is restored from a backup; a session or credential
     *                                   captured under another epoch is treated as ended. Null from a provider that sends none.
     * @param  string|null  $profileRefreshToken  the credential the provider bound to this sign-in
     *                                            for reading this person's current profile before their next sign-in, when the application
     *                                            asked for one (`provider_identity.profile_refresh.enabled`). A secret: kept out of dumps
     *                                            and stored encrypted by {@see Session\ProviderSession}.
     * @param  int|null  $profileRefreshExpiresAt  when that credential stops working, a Unix time.
     * @param  array<string, mixed>  $idTokenClaims  every claim of the validated `id_token` of an
     *                                               OpenID Connect server, for provider-specific checks (a tenant or hosted domain, say).
     *                                               Only what that token signed: nothing `merge_userinfo` added. Their types are the
     *                                               provider's, so check each one. Empty for a server whose identity comes from an
     *                                               identity endpoint, and never stored by {@see Session\ProviderSession}.
     * @param  list<string>  $formerSubjects  subjects of this person's accounts that were merged into
     *                                        this one at the identity provider. An account still bound to one of them is theirs.
     */
    public function __construct(
        public string $provider,
        public string $subject,
        public string $name,
        public string $email,
        public array $apps = [],
        public ?int $credentialVersion = null,
        public ?int $authTime = null,
        public array $amr = [],
        public ?string $acr = null,
        public ?bool $emailVerified = null,
        public bool $emailVerifiedNative = false,
        public ?int $recoveryEpoch = null,
        #[\SensitiveParameter] public ?string $profileRefreshToken = null,
        public ?int $profileRefreshExpiresAt = null,
        public array $idTokenClaims = [],
        public array $formerSubjects = [],
    ) {}

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        $properties = get_object_vars($this);
        if ($this->profileRefreshToken !== null) {
            $properties['profileRefreshToken'] = '[redacted]';
        }
        // Provider-specific identifiers: which claims arrived, not what they say. PHP's own dumps
        // read this; Symfony's dump() and dd(), JSON and serialization do not.
        $properties['idTokenClaims'] = array_keys($this->idTokenClaims);

        return $properties;
    }
}
