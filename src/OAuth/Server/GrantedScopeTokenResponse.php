<?php

namespace BWH\Auth\OAuth\Server;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;

/**
 * A token response that states the granted scopes. RFC 6749 section 5.1 requires it when they differ
 * from what the client asked for, which a consent choice can cause.
 */
class GrantedScopeTokenResponse extends BearerTokenResponse
{
    /** @return array<array-key, mixed> */
    protected function getExtraParams(AccessTokenEntityInterface $accessToken): array
    {
        return ['scope' => implode(' ', OAuthResourceIndicator::scopeIdentifiers($accessToken->getScopes()))];
    }
}
