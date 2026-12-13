<?php

namespace BWH\Auth\OAuth;

/**
 * The verified answer of a guest sign-in through a named authorization server
 * ({@see OAuthClient::signInFromCallback()}).
 *
 * The exact `$issuer` together with `$identity->subject` is the upstream account's stable
 * key; the name and email are that server's current profile, not an identifier. `$tokens` is
 * null unless the caller asked for the upstream tokens: a sign-in needs none after the
 * identity has been read, and nothing here is stored by the package.
 */
final readonly class FederatedIdentity
{
    public function __construct(
        public string $server,
        public string $issuer,
        public OAuthIdentity $identity,
        public ?OAuthTokens $tokens = null,
    ) {}
}
