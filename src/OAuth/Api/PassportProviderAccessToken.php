<?php

namespace BWH\Auth\OAuth\Api;

use Laravel\Passport\Contracts\ScopeAuthorizable;

/**
 * The provider token where Passport is installed, so `withAccessToken()` accepts it.
 * Only {@see ProviderAccessToken::fromClaims()} names this class, after checking that
 * the interface exists.
 */
final readonly class PassportProviderAccessToken extends ProviderAccessToken implements ScopeAuthorizable {}
