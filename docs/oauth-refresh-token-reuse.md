# Refresh-token reuse detection

RFC 9700 (OAuth 2.0 Security BCP) section 4.14: when a refresh token that rotation has
already consumed is presented again, either the client or someone holding a copy of it
is presenting it, and the server cannot tell which. The package then revokes the whole
grant, so a stolen token that was refreshed first does not leave its holder with a live
descendant.

## Behavior

A **family** is one grant: the access and refresh tokens a code exchange issued and every
rotation descended from them. A separate authorization (a second consent of the same person
to the same client) is a separate family and is never affected.

- **Rotation consumes exactly once.** Passport's refresh grant revokes the presented refresh
  token before it issues the new pair. `ResourceRefreshTokenRepository::revokeRefreshToken()`
  does that with one conditional update (`revoked = true where revoked = false`), so of two
  requests presenting the same token only one consumes it. The consumption is recorded
  (`consumed_at`) in the same transaction.
- **Presenting a consumed token is reuse.** Whether it comes later (`isRefreshTokenRevoked()`)
  or while the rotation that consumed it is still in flight (the request that lost the
  conditional update), the family is revoked: every live refresh and access token in it,
  and it accepts no new token. The request is refused with `invalid_grant`. A rotation in
  flight when its family is revoked persists nothing: access and refresh tokens join their
  family under the family's row lock and are refused once it is revoked.
- **The losing concurrent request counts as reuse.** Two requests with one token are either a
  client racing itself or a client and someone with a copy; the server cannot tell them
  apart, so both end the grant. A client that retries a refresh whose response it never
  received also presents a consumed token and has to authorize again.
- **Other revocations are only refused.** A refresh token revoked for any other reason
  (disconnecting the client, signing out, a disabled account, a family revocation) is
  refused as before and does not revoke anything further.
- **Purged rows.** The records live outside Passport's tables, so `passport:purge` removing a
  consumed token's row does not hide its reuse.
- **Durable revocation.** With [durable credential revocation](oauth-credential-revocation.md)
  enabled, reuse also revokes the token's lineage under the owner guard, as
  `revokingConnection()` does.

## Event

`BWH\Auth\Events\OAuthRefreshTokenReused` is dispatched after the revocation is committed,
on every detection. It carries `familyId`, `clientId`, `userId` (as Passport stores it),
`refreshTokenId` (the consumed token's database identifier, not the token the client holds),
`concurrent` (presented while its rotation was in flight) and `familyRevoked` (false when an
earlier detection already revoked the family). Each access token newly revoked is also
announced with Passport's `AccessTokenRevoked`. A listener that throws is passed to
`report()` and changes neither the revocation nor the refusal.

```php
Event::listen(OAuthRefreshTokenReused::class, function (OAuthRefreshTokenReused $event): void {
    Log::warning('OAuth refresh token reused; grant revoked', (array) $event);
});
```

## Enabling

`oauth_server.refresh_token_reuse.enabled` (`OAUTH_REFRESH_TOKEN_REUSE_DETECTION`) is on in
the agent preset (`AgentOAuthServer::config()`) and off by default otherwise. It is active
once the migration has run; until then rotation behaves as before. The one-time-use check
of a rotation (one of two concurrent requests is refused) applies whenever the package's
refresh-token repository is in use, with or without the migration.

### Upgrade

1. Publish the package migrations (`php artisan vendor:publish --tag=bherila-auth-migrations`)
   or copy `2026_12_07_000000_create_oauth_refresh_token_families.php`, and let the reviewed
   deployment run it. It creates `oauth_refresh_token_families` and
   `oauth_refresh_token_family_members` on `passport.connection`, and nothing when Passport's
   tables are absent.
2. Schedule pruning: `Schedule::command('bherila-auth:prune-refresh-token-families')->daily();`
3. In a feature test, `assertRefreshTokenReuseRevokesGrant($user, 'your:scope', 'GET', '/api/v1/some-route')`
   from `AssertsAgentOAuthContract` checks the behavior end to end, including through
   application subclasses of the token repositories.

No drain or cutover is needed. A refresh token issued before the migration has no family;
the first rotation adopts it into a new family of its own (it cannot have been consumed yet),
so it is protected from then on. Application subclasses of `ResourceRefreshTokenRepository` and
`ResourceAccessTokenRepository` keep their `persistResource*` and `isApplication*Revoked` hooks;
`revokeRefreshToken()` is now final.

To turn detection off, set `OAUTH_REFRESH_TOKEN_REUSE_DETECTION=false`, or override
`'refresh_token_reuse' => ['enabled' => false]` in the preset. Rolling the migration back drops
the tables, which also turns it off.

## Records and retention

| Table | Columns |
| --- | --- |
| `oauth_refresh_token_families` | `id` (UUID), `client_id`, `user_id`, `created_at`, `expires_at` (latest refresh-token expiry), `revoked_at` |
| `oauth_refresh_token_family_members` | `kind` (`access` or `refresh`) and `token_id` (primary key), `family_id`, `consumed_at`, `expires_at` (the token's own expiry) |

They hold token identifiers, the owner and the client, never a bearer token or an encrypted
refresh token, and have no foreign keys to Passport's purgeable rows. A member record is kept
until its own token expires: an expired refresh token is refused before its record is read,
so a consumed token's record outlives every chance to present it. `bherila-auth:prune-refresh-token-families`
deletes members past that expiry and families with no member left.
