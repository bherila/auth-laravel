<?php

namespace BWH\Auth\OAuth\Credentials;

/**
 * A named set of scopes shown together in a credential UI and on the consent
 * screen. A grant always stores explicit scopes, so the grouping itself is
 * presentation only.
 *
 * `$sensitive` is more than presentation where the application accepts provider
 * tokens (`provider_api.enabled`): an operation that requires a scope of a
 * sensitive group asks the provider for the token's current status first
 * ({@see \BWH\Auth\OAuth\Api\ProviderTokenStatus}). That needs
 * `provider_api.introspection`; without the credential the operation answers 503.
 */
final readonly class ScopeGroup
{
    /** @param list<string> $scopes declared order is display order */
    public function __construct(
        public string $id,
        public string $label,
        public array $scopes,
        public bool $sensitive = false,
        public ?string $description = null,
    ) {}
}
