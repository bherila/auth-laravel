# Changelog

Notable changes per release. Versions follow the tags published to
[Packagist](https://packagist.org/packages/bherila/auth-laravel); anything older than
the first entry here is in the git history.

## v0.35.7 - 2026-12-30

- Inject `ReservedInviteCodes` to reserve one personal invitation per group link place,
  list group links and revoke them. Enable administration and invite rules at a provider
  supporting `reserve_invites` before use. Never retry a failed reservation as an ordinary
  application code. Existing code and personal link interfaces are unchanged. No migration.

- With `passkeys.offer_after_password_reset` on (off by default), someone who has just replaced a
  forgotten password and has no passkey is offered one before going on. Where the reset signs nobody
  in, the offer follows the emailed second factor instead. The reset page must open the answer's
  `redirect` with a full page load. No migration is needed. See "Offering a passkey after a reset" in
  the README.

## v0.35.6 - 2026-12-28

When an administrator merges two accounts of one person at the identity provider, applications keep
that person's account and data. An application can also see which account accepted one of its
invitations; this needs an identity provider that reports it. No migration or configuration change is
needed; schedule one command to follow merged accounts fully.

- `InvitationStatus::$acceptedBy` is the provider subject of the account that accepted an invitation,
  so an application can give something to exactly the person who accepted, without matching email
  addresses. It is null from an identity provider that does not report it yet: upgrade the provider
  first to use it. `FakeApplicationInvitations::accept()` takes the subject in tests. No migration.
- Accounts merged at the identity provider are followed. Sign-in reaches the account a person had under
  a former subject instead of creating an empty one, and `bherila-auth:consume-identity-merges` moves the
  rest. Where a person used both accounts, bind an `IdentityMergeHandler`; until then nothing changes.
  Schedule the command to adopt it; a provider that does not report merges is not an error. Upgrade every
  application a person uses before merging their accounts. See [merged identities](docs/identity-merges.md).

## v0.35.5 - 2026-12-28

A person can grant an application less than it asked for (off by default). Confirmations belong to
the account that made them, emailed codes are counted before they are read, and the client address
behind Cloudflare is the one its edge appended. No migration or configuration change is needed.

- With `oauth_server.consent.choose_access` on, the consent page offers the bound scope presets the
  request covers, then everything it asked for, with nothing selected. The code, the tokens and every
  refresh carry only the choice, and the token response states it. An application that sets its own
  token response type has to add `scope` to it.
- Where there is a choice, the person makes it each time an application connects: an earlier approval
  is not reused, and `prompt=none` answers `consent_required`. Clients that Passport is told to approve
  without asking (`skipsAuthorization`) still skip it.
- A sign-in (`openid`), device approval and the implicit grant are never narrowed.
- An application with its own consent view must post the choice before turning this on. See "Choosing
  access at consent" in the README.
- With `TRUSTED_PROXIES=cloudflare` (alone or in a list), the client address is always the one the
  connecting Cloudflare edge appended. Cloudflare's ranges now decide only which peer may be an edge:
  per request the package trusts that one edge and your other listed proxies, not every address in
  the ranges, so an appended address that is itself Cloudflare's (a request made from Cloudflare's
  network) is the client and nothing written further left in `X-Forwarded-For` is read. Explicit
  lists, `*`, an empty setting, `X-Forwarded-Proto` handling and the drift check are unchanged, and
  rate limits and audit rows keep using the same resolved address. No configuration change is
  needed; applications that opted in get a global middleware, `TrustConnectingEdge`, directly after
  Laravel's `TrustProxies`. See "Trusted proxies" in the README.
- A password or passkey confirmation belongs to the account that made it. The session records which
  account its confirmations are for; when a different account signs in to the same session (passkey,
  emailed code, password reset, provider callback, or the application's own `Auth::login`), they are
  dropped, Laravel's `auth.password_confirmed_at` included, and `RequirePasswordConfirmation` refuses
  one recorded for another account. Signing in again as the same account keeps them, and an
  application's `passwordConfirmed()` or Fortify confirmation works as before. Sessions open at the
  upgrade keep the confirmation they hold until it expires or the session's next sign-in, which
  asks for it once more. No migration or configuration change. See "Password confirmation" in the README.
- Pending passkey ceremony options are kept in the session as the WebAuthn serializer's JSON and
  restored only as the options class the ceremony expects. A ceremony whose options were issued by
  an earlier release answers the usual `422`; the person's next attempt, which asks for options
  again, works. Finish a rolling deploy before expecting passkey prompts opened across it to complete.
- At most `two_factor.max_wrong_codes` codes are compared for one emailed challenge, however the
  tries arrive: each try is counted before its code is read. The right code still signs in on the
  last try. Responses and messages are unchanged.

## v0.35.4 - 2026-12-28

- Browser sign-out now uses the same uncached page when XHTML is preferred and
  HTML is explicitly accepted. Clients that refuse HTML keep the redirect.
  No migration or configuration change is needed.

## v0.35.3 - 2026-12-26

Browser sign-out now reaches the identity provider under a same-origin form policy.
Emails, pages and messages are available in Spanish, French, Simplified Chinese and
Traditional Chinese. No migration or configuration change is needed.

- When an HTML form posts to `RelyingPartyLoginController` to sign out, the browser
  receives a private, uncached page (HTTP 200) that opens the provider in a fresh GET.
  A link works when automatic navigation is disabled. This keeps `form-action 'self'`
  in place. Ending an impersonation uses its own exit URL and leaves the actor signed in.
- Browser tests that expected a redirect for provider sign-out should check the new page
  and destination. Local-only sessions, Inertia and JSON clients keep their existing
  responses. See [Sign-out](docs/relying-party-login.md).
- The package's emails, pages, "viewing as" banner and refusals follow the application's locale. An
  application's own translation of a sentence wins. See [Languages](docs/localization.md).
- Emails are in the account's language when the user model implements `HasLocalePreference`.
- The messages the two-factor and passkey controllers put in their JSON, and the audit log, stay in
  English. Refusals by the package's middleware are translated: a client goes by the status and
  the `error` or `code` field, not by the message.
- The consent page names its language in `<html lang>`, the sign-in pages fit a phone's screen, and
  their buttons use the page's font size.
- Published views stay as they are, in English. See [Languages](docs/localization.md#changing-or-adding-a-translation)
  for bringing them up to date.

## v0.35.2 - 2026-12-24

Personal invite links, shared handling of email invitations, and a fix to audit log
anonymization. Nothing to do before upgrading, and no migration to run: an application that
keeps its own copy of links adds a table for them. Personal links need an identity provider
that has them.

- `OAuth\Invitations\ApplicationInviteLinks` makes, lists and revokes personal invite links: a
  person shares the link themselves, and it admits whoever joins with it first. It needs an
  identity provider with `/api/application-invite-links`, and the same configuration as email
  invitations. `Testing\FakeApplicationInviteLinks` stands in for it in tests. See
  [Personal links](docs/application-invitations.md#personal-links).
- `Invitations\HasInviteLink` and `OAuth\Invitations\StoredInviteLinks` keep an application's own
  encrypted copy of a personal link, find it by its code, cancel it, and keep its status in step
  with the provider. They also say which links a person used, for links that stand for something
  in the application, and `RevokeInviteLink` ends a link whose record was deleted. The application
  adds the columns in its own migration.
- `OAuth\Invitations\AddressInvitations` is for applications where several things wait on one
  invited address: it sends the address's invitation again or makes a new one, revokes it, keeps
  two workers off the same address, and says how long a queued job should wait before it tries
  again. See [Several things waiting on one address](docs/application-invitations.md#several-things-waiting-on-one-address).
- `bherila-auth:anonymize-audit-log` handles an application's own `anonymize_metadata_keys`
  correctly. The default key was not affected. Keys with a number (`contacts.0.email`) now match
  rows that have no other personal detail, a top-level key listed after a nested one is always
  removed, empty JSON objects elsewhere in the metadata stay objects, overlapping runs with
  different keys do not undo each other, and the printed count includes rows where only the
  metadata changed.

## v0.35.1 - 2026-12-23

Clear personal details from the auth audit log. Nothing to do before upgrading, and no
migration.

- Audit log anonymization, off by default. `BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS` and the
  daily `bherila-auth:anonymize-audit-log` command strip email, IP address, browser and session
  ID from older rows and keep the events. See [Anonymization](README.md#anonymization).
- `Services\AuthAuditErasure` clears a deleted person's email, IP address, browser and session ID
  from the auth audit log and keeps the rows. Applications call it where they permanently delete
  an account. See [Deleting an account](README.md#deleting-an-account).

## v0.35.0 - 2026-12-22

Provider personal tokens, live status checks for sensitive scopes, and eligibility
questions. No migration.

- **Before upgrading:** an application that has `provider_api.enabled` on, uses
  `RequireScopes`, and binds a `ScopePresentation` with a sensitive group must first
  set up its introspection credential. Get it from the provider
  (`auth-manager:apis:introspection-credential`; the provider must already run a
  release that has this command, so upgrade it first) and set
  `BHERILA_AUTH_PROVIDER_API_INTROSPECTION_CLIENT_ID` and
  `BHERILA_AUTH_PROVIDER_API_INTROSPECTION_CLIENT_SECRET`. Without it, routes that
  require a scope of a sensitive group start answering 503 to provider tokens after
  the upgrade. `ScopeGroup`'s `sensitive` flag was presentation only until now.
  Sessions and Passport tokens are not affected, nor are applications with
  `provider_api.enabled` off.
- Operations that require a sensitive scope (`provider_api.sensitive_scopes`,
  or a sensitive group of the bound `ScopePresentation`) check a provider
  token's current status: `RequireScopes` introspects it with the API's
  `provider_api.introspection` credential, caches the answer for 30 seconds by
  `jti`, and refuses it with 401 `invalid_token` unless the provider answers
  active for the same token, subject, client and resource. A provider that
  cannot answer, or a missing credential, is a 503. Registries call
  `ProviderTokenStatus::allows()`.
- Provider personal tokens (`amp_`), behind `provider_api.personal_tokens.enabled`:
  the `provider-api` guard introspects them (60 seconds cached when active, 10
  when not), refuses connection scopes and resources that admit one, compares
  `aud` and `resource` with the route's resource, and limits unknown tokens per
  client address before they reach the provider. An address past that limit gets
  429 `rate_limited` with `Retry-After`, not a 401: the token has not been checked.
- The `provider-api` guard repeats a 503 or 429 when its user is read again in the
  same request. The second read used to answer "no user", which became a 401.
- The `provider-api` guard keeps a user set with `setUser()` across requests, so
  `actingAs()` and `Passport::actingAs()` work in tests. A user resolved from a
  token is still dropped when the request changes, now in the fallback guard too.
- Protected-resource metadata no longer needs the local authorization server: it
  answers when `oauth_server.enabled` or `provider_api.enabled` is on.
  `AgentOAuthServer::protectedResourceRoutes()` registers only those documents, for
  an application that takes only provider tokens. The authorization-server
  metadata, registration and token routes still need `oauth_server.enabled`.
- `ProviderAccessToken::clientId()` returns null for a personal token, which
  has `personal` set.
- `bherila-auth:api-catalog` writes the application's provider API catalog
  fragment from `oauth_server.resources` and `oauth_server.scopes`, with a
  documented canonical digest; `--check` fails CI on a stale fragment, and
  `bherila-auth:api-catalog:verify` compares it with the provider's published
  catalog.
- The delegated access endpoint answers the provider's `eligibility` question
  ("may this person use this API with these scopes?") through a new interface the
  application binds, `ApiEligibility`, with `ApiEligibilityAnswer::all()`,
  `some()` or `none()`. Only the provider itself, as the assertion's subject, may
  ask it, and it may ask nothing else (`not_authorized`, 403). The endpoint's
  route now exists when either this or `ApplicationAccessAdapter` is bound; an
  operation without its handler is `invalid_request` (422). So is a question about
  an API other than `provider_api.catalog.api` or a resource not in
  `oauth_server.resources`, where those are set. Questions have their own rate
  limit, `delegated_access.eligibility_per_minute` (600).
- `provider_api.check_eligibility` (`BHERILA_AUTH_PROVIDER_API_CHECK_ELIGIBILITY`,
  off) asks the same handler on every personal-token call and on operations
  requiring a sensitive scope, in `ProviderTokenStatus::allows()` and so in
  `RequireScopes`. A withheld scope is a 403 `account_not_eligible`, or
  `account_not_provisioned`; a check that cannot be made is a 503. While it is off,
  someone suspended only in the application keeps using a personal token until it
  expires, even with a handler bound. `bherila-auth:api-catalog --check` and
  `bherila-auth:api-catalog:verify` warn about that combination without failing.
- `BWH\Auth\Testing\AssertsApiEligibility` checks an application's handler through
  the real endpoint.
- Applications that publish `config/bherila-auth.php` add
  `provider_api.introspection`, `sensitive_scopes`, `connection_scopes`,
  `personal_tokens`, `catalog` and `check_eligibility`, and
  `delegated_access.eligibility_per_minute`.
- Passkey sign-in (`POST /api/passkeys/auth/options` and `POST /api/passkeys/auth`) has its
  own named limiter, `bherila-auth.passkey-sign-in`: 120 requests a minute per IP for the two
  routes together, which is 60 sign-ins. The 429 is JSON whether or not the request asks for
  JSON.
  - It is on by default and reaches an application that published its config earlier. Tune it
    under `rate_limits.passkey_sign_in.ip`; raise it where more people sign in from one
    address, and `null` removes it. An application that already throttles these routes itself
    can drop its own.
- The database audit logger keeps at most 1364 characters of the credential id presented in a
  failed passkey sign-in, the longest a WebAuthn credential id can be in base64url. The id
  used to find the passkey is not cut.
- `AgentOAuthServer::routes()` limits client registration in a bucket of its own by default
  (`throttle:10,60,agent-register`). The limit is still ten an hour per caller, but other
  unprefixed throttles in the application no longer count toward it, or it toward them. An
  application that passes its own throttle is unaffected; give that one a prefix too.
- The documented relying-party sign-in and token introspection routes name a throttle prefix.
  Copy it into routes made from the earlier examples.

## v0.34.11 - 2026-12-21

- Named authorization servers can be OpenID Connect providers, opt-in per server
  (`claims_source: id_token`). Their requests carry a `nonce` bound to the pending
  flow, and the token response's `id_token` is validated before the identity is
  read: signature against the provider's JWK Set (RS256/384/512, ES256/384; never
  `none` or HMAC), `iss` against the pinned issuer, `aud`/`azp` against the client,
  `exp`/`iat`/`nbf` within a small leeway, and the `nonce`. A refusal is
  `OAuthCallbackRejected` with the new `id_token_invalid` reason. The key set is
  cached (`oauth_client.jwks_cache_seconds`), with one refetch, at most once a minute,
  for an unknown `kid`; a set that is unreadable or has no usable key is a 503 and is
  not cached. See
  [OpenID Connect providers](docs/oauth-authorization-servers.md#openid-connect-providers).
- `OpenIdDiscovery::discover()` reads a provider's discovery document once, when the
  provider is saved, and returns settings to pin; flows never read discovery again. A
  provider whose listed token endpoint authentication methods leave out
  `client_secret_post` is refused there.
- Endpoint settings (`authorize_path`, `token_path`, `identity_path`,
  `end_session_path`, `jwks_path`) may be absolute `https` URLs. Paths on `base_url`
  work as before.
- `merge_userinfo` completes `id_token` claims from userinfo; it never overrides `sub`.
- `OAuthIdentity::$idTokenClaims` holds every claim the validated `id_token` signed, so an
  application can check provider-specific ones such as a tenant or hosted domain. Claims
  filled from userinfo are not in it, and it is never stored in the session.
- `name` is optional in an identity: the email's local part stands in for a missing
  or blank one, for every server. An identity without a valid email is still a 502.
- `forced_sign_in` sets, per server, the `prompt` value a forced sign-in sends,
  whether `max_age=0` is sent, and whether `auth_time` must come back. The default
  is unchanged (`prompt=login`, `auth_time` required).
- `BWH\Auth\Testing\OpenIdTestIssuer` is a local provider that signs `id_token`s,
  for tests without the network. It refuses to run outside `testing` and `local`.
- No configuration change is needed: a server without these settings behaves as
  before.
- `RequireRecentAuthentication` accepts provider API tokens: it checks the
  token's own `auth_time`, `acr` and `amr` claims and answers an unsatisfied
  one with the RFC 9470 401 `insufficient_user_authentication`, carrying
  `max_age` and `acr_values` in the challenge
  (`OAuthProtectedResource::insufficientUserAuthenticationResponse()`). A
  bearer request with no provider token and no session gets the same challenge
  instead of failing on the missing session. Session behaviour is unchanged.
- Fix: a blank or `0` `BHERILA_AUTH_AUDIT_RETENTION_DAYS` no longer deletes the whole
  sign-in log. Only a whole number of days from 1 through 36500 turns pruning on;
  anything else keeps every row, and `bherila-auth:prune-audit-log` prints a warning.
  On earlier versions, leave the variable out of `.env`.

## v0.34.10 - 2026-12-20

- Provider-issued API token verification caches the issuer's key set in
  `bherila-auth.provider_api.cache_store` (`BHERILA_AUTH_PROVIDER_API_CACHE_STORE`),
  or in the store named by `ApiKeySet`'s new `cacheStore` argument. Unset keeps
  the default store, so nothing changes until a store is named.
- An unavailable cache store is now a cache miss: the key set is fetched
  directly and a warning is logged (at most once a minute per server),
  instead of the check failing.
- A `provider-api` guard driver accepts provider-issued API tokens for the
  route's own resource (`ExpectOAuthResource`), within its scope ceiling. It
  resolves the subject to the account bound to it at sign-in and refuses an
  unknown subject with 403 `account_not_provisioned`. Any other token goes to an
  optional `fallback` guard, for dual-accept. Off until
  `BHERILA_AUTH_PROVIDER_API_ENABLED` is set.
- The accepted token is attached to the account through Passport's
  `withAccessToken()`, so `tokenCan()` and `CheckToken` work unchanged. New
  `RequireScopes` middleware does the same without Passport.
- `provider_api.advertise` (`BHERILA_AUTH_PROVIDER_API_ADVERTISE`) makes
  protected-resource metadata name the provider as the authorization server.
- `OAuthCredentialOwners::refusesOwner()` checks an account already loaded.
- `BWH\Auth\Testing\ProviderApiTestIssuer` mints provider API tokens with a
  local key set for tests and local runs, with the audience, scopes and
  authentication context a test chooses. It refuses to run outside the
  `testing` and `local` environments.

## v0.34.9 - 2026-12-20

- The Blade view-as banner speaks to the viewer ("You're viewing as …"), says
  when the session is read-only, and counts down to the deadline in the
  viewer's own time. It turns red in the last two minutes and says when the
  view has ended. It has a dark theme, a focus ring and an optional `sticky`
  mode. The countdown script uses the page's CSP nonce (`cspNonce`, or Vite's).
  See [the banner](docs/impersonation.md#the-banner).
- `ImpersonationContext::banner()` adds `read_only`.
- A JSON request refused while viewing as someone gets
  `code: view_as_read_only`. A JSON request after a view-as has ended gets
  `code: view_as_ended` and a `redirect` to the provider's end-session URL.
  The status codes and messages are unchanged.
- No migration or configuration change. An application that published the
  banner view keeps its copy until it publishes again.

## v0.34.8 - 2026-12-19

- Add optional [admission review and referral helpers](docs/application-invitations.md#browser-review).
  Existing clients need no configuration or schema changes.

## v0.34.7 - 2026-12-19

- Add `WorkspaceRoleSync` for applications that reconcile workspace roles
  through a delegated access adapter. It previews changes by default.
  See [Workspace role synchronization](README.md#workspace-role-synchronization)
  for the roster and transaction requirements.

## v0.34.6 - 2026-12-18

- Add provider API token verification and issuer-specific signing key lookup.
  No routes or guards change when the package is installed.

## v0.34.5 - 2026-12-18

- A view-as sign-in now marks the session before the guard logs in, so `Login`
  listeners see `ImpersonationContext::present()` and can leave the account
  holder's last sign-in and sign-in locations alone. See
  [`Login` listeners](docs/impersonation.md#login-listeners).
- Add `ImpersonationContext::end()` and `exitUrl()` for anything that ends a
  view-as besides "Stop viewing as", such as an idle timeout.
- Add `admitImpersonation()`, `startImpersonatedSession()` and
  `logImpersonatedSignIn()` to `RelyingPartyLoginController`, for a subclass
  that replaces `callback()`. Set `$impersonationKeepsIntendedUrl = false` to
  drop the remembered landing page as well.
- No migration or configuration change.

## v0.34.4 - 2026-12-16

- Add optional protected storage for email challenges from #209. It stays off
  by default. See the README for the schema prerequisite before opting in.
- Require webauthn-lib 5.3.19 or later in the 5.x series and lcobucci/jwt
  5.7 or later in the 5.x series. Update Pint to 1.33 for development.
  Existing Illuminate and Symfony support ranges are unchanged.

## v0.34.3 - 2026-12-13

- Added opt-in re-authentication through a named authorization server.
  Start with `OAuthClient::redirectForReauthentication()` and complete with
  `reauthenticateFromCallback()` in the same browser, signed in as the same
  local user in the same identity namespace. The flow shares the guest sign-in
  lifetime and limits.
- Pass `new AuthenticationRequirement(forceLogin: true)` to require a fresh
  sign-in. Before accepting the result, compare the returned issuer and subject
  with the signed-in user's linked account. See
  [re-authentication through a named server](docs/oauth-authorization-servers.md#re-authentication-through-a-named-server).
- No migration is required. Upgrade all workers before enabling the new flow
  so every worker can complete it.

## v0.34.2 - 2026-12-13

- Added an opt-in guest sign-in through a named authorization server (federated sign-in):
  `OAuthClient::redirectForSignIn($request)` starts it for a signed-out visitor and
  `signInFromCallback($request)` returns a `FederatedIdentity` (server, exact issuer and the
  `OAuthIdentity` from the server's `identity_path`), without the upstream tokens unless
  `withTokens: true`. The pending flow stays in the named-flow cache and is bound to a value
  in the browser's session (an HMAC of the session id when first created, so tabs that start
  at once agree), which survives `session()->regenerate()` and ends with
  `invalidate()`. A guest flow completes only for a guest in the browser that started it
  (`browser_mismatch`, a new `OAuthCallbackFailure` case, otherwise), never through
  `tokensFromCallback()` or `identityFromCallback()`, and a connect flow never completes as a
  sign-in. Single-use `state`, expiry, per-server callbacks and RFC 9207 `iss` apply as before.
- New optional settings under `oauth_client`: `guest_flow_ttl` (600 seconds),
  `guest_flow_max_active` (10 per browser, across servers) and `guest_flow_starts_per_minute`
  (30 per client address). A missing key uses its default.
- An authorization response that carries `iss` more than once is now refused as
  `issuer_mismatch` before the code is exchanged, for every flow. Previously the last value
  was the one checked.
- Existing connect and sign-in flows, their cache entries and their quotas are otherwise unchanged. No
  migration. Deploy every worker before routing guest sign-in: an older worker refuses a guest
  flow. See [guest sign-in through a named server](docs/oauth-authorization-servers.md#guest-sign-in-through-a-named-server).

## v0.34.1 - 2026-12-13

- Added `bherila-auth:publish-icon` to send a public PNG to the configured identity
  provider and optional `ApplicationArtwork` helpers for signed-in switcher metadata
  and same-origin images. Applications choose when to publish and register their
  own routes. No migration or change to the existing sign-in flow.

## v0.34.0 - 2026-12-12

- Added `ProviderApplications::switcher($request)` for a signed-in header. It exposes
  provider navigation settings and the current session's application list without a
  network request. No new migration.
- Before upgrading, use direct HTTPS URLs for OAuth endpoints, configure all additional
  passkey origins explicitly and handle recent confirmation for passkey removal.
  Local and test loopback HTTP remains available.
- Credential issuance and use check current account eligibility. The default policy
  recognizes `is_disabled`. Applications with other account rules should bind their own
  policy.
- When login throttling is enabled, use a shared cache with atomic locks across all
  workers. Inspect once per attempt and record the outcome before returning. Keep
  the login request timeout below the 120-second reservation lifetime.
- Release automation verifies signed tags and ancestry on the main branch.

## v0.33.3 - 2026-12-12

- Reporting an emailed sign-in code as not yours ("Report Suspicious Activity", with the email's link secret)
  now dispatches `BWH\Auth\Events\TwoFactorReportedSuspicious` (user, attempt) once per attempt, after the
  audit row. An application can listen for it to end the account's sessions and tell its holder. Withdrawing
  an attempt with the attempt token alone dispatches nothing. No migration.

## v0.33.2 - 2026-12-11

"View as" hardening, continued (#173). New migration; nothing changes while `impersonation.enabled` is off.

- A browser viewing as someone now also gets no password reset (`POST /api/auth/forgot-password` and
  `/api/auth/reset-password`, for any address), no break-glass sign-in link (`SignInLinks::issue()`, for
  any account; the console command is unaffected) and no Passport transient API-token cookie
  (`CreateFreshApiToken`): `EnforceImpersonation` removes or pre-empts it and expires any the browser holds,
  on the sign-in callback that starts the view-as too.
  The emailed two-factor link that finishes a sign-in (`/api/auth/two-factor/confirm/{token}`) carries
  `NotImpersonating`.
- Audit rows written during a view-as name the actor's provider subject in a new `acting_subject` column, as
  well as under `metadata.impersonation`, including rows written without a request of their own (sign-in
  link issue and revocation). The administrator listing filters on it (`?acting_subject=`), and also finds rows
  that carry the actor in their metadata only (written before the migration, or a subject too long for the column).
- New migration: `2026_12_10_000000_add_acting_subject_to_auth_audit_log` adds the nullable column and an
  `(acting_subject, created_at)` index on `audit.table`. Publish it (`--tag=bherila-auth-migrations`) and let the
  deployment run it. Expand-only: the previous release ignores it, and until it runs the actor is recorded in
  the metadata only.
- `ImpersonationContext::banner()` adds `user_name`, the person viewed as. A Blade banner,
  `@include('bherila-auth::view-as-banner')`, shows who is viewing as whom, why and until when, with a
  **Stop viewing as** button that posts to the sign-out route.

See [provider-issued "view as"](docs/impersonation.md).

- A status check (and every other reconciliation request) now bounds the streamed response body by
  the request's remaining deadline, not only the wait for its headers. Since v0.33.1 the idle timeout
  (`read_timeout`) is the whole budget, and it also armed each blocking body read, so a provider that
  sent its headers late and then stalled or trickled the body could hold a web worker for up to the
  budget again (about nine seconds against five). Each read now waits only for what remains, and the
  request fails at the deadline with the `timeout` reason, which a status check reports as
  unavailable, as before. The body-size limit is unchanged. This change needs no migration.

OAuth Client ID Metadata Documents for the Passport authorization server. Off by default; new migration.

- A client may use the HTTPS URL of a JSON document describing it as its `client_id`
  (draft-ietf-oauth-client-id-metadata-document, preferred by the MCP authorization specification).
  Enable `oauth_server.client_metadata_documents.enabled` (or `OAUTH_CLIENT_METADATA_DOCUMENTS_ENABLED`)
  after running the migration; the server metadata then advertises
  `client_id_metadata_document_supported`. Dynamic client registration is unchanged. See
  [Client ID Metadata Documents](docs/client-id-metadata-documents.md).
- Hardened retrieval: canonical HTTPS client IDs only (DNS host name, path, no query, fragment,
  credentials or port unless allowed); every DNS answer must be a public unicast address (private,
  loopback, link-local, CGNAT, multicast, reserved, IPv4-mapped and similar ranges refused) and the
  connection is pinned to the vetted addresses; no redirects, proxies, cookies or credentials; one
  deadline covers DNS, connection and a trickled body; responses are capped at 5 KB and must be
  `application/json` objects.
- Validation: the document's `client_id` must equal its URL exactly; public clients (`none`) only,
  and documents with a client secret or another authentication method are refused; redirect URIs
  follow the dynamic registration rule and are matched exactly; scopes are limited to the
  application's catalog.
- Validated documents are cached within `Cache-Control` bounds (5 minutes to a day), failures for a
  minute, and fetches are rate limited per host and in total. `bherila-auth:forget-client-metadata-document`
  drops one URL's cached answer.
- Each URL maps to a public, third-party, consent-gated Passport client held to its scope ceiling,
  like a dynamically registered one. The token endpoint never fetches, and refuses secrets and HTTP
  Basic credentials for these clients. Turning the feature off or narrowing `allowed` also stops
  refresh for clients already authorized.
- The consent screen labels these clients **Unverified application** (unless listed in `trusted`), shows
  the publishing host, the client ID and the return URI, and shows a logo or `client_uri` only from
  the client ID's own origin.
- Audit events `oauth_client_metadata_rejected` and `oauth_client_metadata_authorized`, through the new
  `BWH\Auth\Contracts\OAuthClientMetadataAuditLogger` contract (implemented by every logger extending
  `AbstractAuthAuditLogger`).
- New migration: `2026_12_10_000001_create_oauth_client_metadata_documents` creates
  `oauth_client_metadata_documents` on `passport.connection`. It only adds a table, so it is safe to run
  before deploying. The default transport needs PHP's curl extension (libcurl 7.85 or later); without
  it the feature fails closed.
- `DynamicClientRegistrationValidator::acceptableRedirectUri()` is now public, so both paths share one
  redirect URI rule.

## v0.33.1 - 2026-12-09

Browser session verification no longer fails a slow but working provider. Patch; no migration.

- The provider status request waited at most one second for the provider's answer: under Guzzle's
  stream handler the one-second idle timeout (`read_timeout`) also bounds the wait for response
  headers. A provider that usually answers in about half a second therefore failed whenever it was
  briefly slower, and `RequireActiveProviderSession` answered every signed-in page load in that
  moment with a 503. The wait is now bounded by the request's own remaining budget (five seconds
  for a status check, its retry included).
- A status check that answers in more than `ProviderIdentityStatusClient::SLOW_MS` (1000 ms) logs
  the warning `Provider identity status check slow.` with `elapsed_ms` and `attempts`.
- `bherila-auth:provider-status-check` is a deployment gate: it makes `--attempts` status checks
  (default 5) past the session cache and exits non-zero when any fails or the slowest exceeds
  `--max-ms` (default 1000). Run it from the release being deployed, before it goes live. See
  [provider browser-session verification](docs/provider-session-verification.md#timing-and-deployment-gate).

## v0.33.0 - 2026-12-07

Refresh-token reuse detection (RFC 9700 section 4.14). New migration; on in the agent preset once it has run.

- Presenting a refresh token that rotation already consumed revokes its whole grant: every live refresh
  and access token descended from the same code exchange, and the request is refused with `invalid_grant`.
  Before, the replay was refused but the newer refresh and access tokens stayed valid, so whoever
  refreshed a stolen token first kept a live grant. A separate authorization of the same person and
  client is a separate grant and is not touched. A token revoked for any other reason is refused as before.
- Rotation now consumes a refresh token exactly once (`ResourceRefreshTokenRepository::revokeRefreshToken()`,
  now final, is a conditional update): of two concurrent refreshes with one token, the second is refused
  and, with detection on, counts as reuse. This applies whenever the package's refresh-token repository
  is in use.
- `BWH\Auth\Events\OAuthRefreshTokenReused` is dispatched after the revocation (family, client, owner,
  consumed token id, whether it raced its rotation). A listener that throws is reported and changes nothing.
- New migration: `2026_12_07_000000_create_oauth_refresh_token_families` creates
  `oauth_refresh_token_families` and `oauth_refresh_token_family_members` on `passport.connection`. Publish
  it (`--tag=bherila-auth-migrations`) and let the deployment run it; until then rotation behaves as before.
  No drain or cutover: a refresh token issued earlier joins a family of its own at its first rotation.
- `oauth_server.refresh_token_reuse.enabled` (`OAUTH_REFRESH_TOKEN_REUSE_DETECTION`): on in
  `AgentOAuthServer::config()`, off otherwise.
- `bherila-auth:prune-refresh-token-families` deletes records whose token has expired; schedule it daily.
- `AssertsAgentOAuthContract::assertRefreshTokenReuseRevokesGrant()` checks it in an application's tests,
  including through its own repository subclasses, whose `persistResource*` and `isApplication*Revoked`
  hooks are unchanged.
- With durable revocation (`oauth_server.revocation.enabled`), reuse also revokes the token's lineage
  (`CredentialLineages::revokingLineageOf()`).

See [refresh-token reuse detection](docs/oauth-refresh-token-reuse.md).

## v0.32.10 - 2026-12-06

Sent-mail reporting (#177). Additive; no migration. Nothing changes without a listener.

- `BWH\Auth\Events\AuthMailSent` is dispatched after each message the package sends: the email second
  factor (`sign_in_code`), the password reset link (`password_reset_link`) and the reset and change notices
  (`password_reset_notice`, `password_changed_notice`). It carries the kind, the account's
  `getAuthIdentifier()`, its provider subject when the record has one, and the transport's message id
  (`SentMessage::getMessageId()`) without angle brackets. No address, code, link or token.
- `AuthMailSent::normalizeMessageId()` gives delivery feedback ids the same spelling. An API transport such as
  Brevo's reports the provider's own id; Laravel's SES transports report the generated `Message-ID` header,
  not Amazon's id.
- A listener that throws is reported with `report()` and does not fail the sign-in, reset or password change.
  Nothing is dispatched when no message reached a transport (`Mail::fake()`, for example).

See [sent-mail reporting](docs/sent-mail.md).

## v0.32.9 - 2026-12-05

Package columns on Passport's connection (#150). Run the new migration.

- `2026_09_02_000000_add_oauth_server_metadata`, `2026_10_11_000000_add_provider_identity_to_oauth_credentials`
  and `2026_11_24_000000_add_provider_epoch_columns` now alter Passport's tables on its configured
  connection (`passport.connection`), where Passport reads them. `provider_remembered_logins.epoch` stays on
  the application connection. Up to v0.32.x they altered the application connection only, so in an
  application with a separate Passport connection the tables Passport reads had no client registration
  metadata, resource binding, provider identity stamp or recovery epoch columns, and credentials were
  issued without them.
- New migration: `2026_12_05_000000_add_bherila_auth_columns_on_passport_connection` repairs an
  application that already ran those migrations: they are recorded as run, so correcting them cannot reach
  it. It adds only absent columns, with the same definitions and the same default
  `oauth_refresh_tokens_provider_user_id_index` index, so it is a no-op elsewhere. Legacy rows keep null
  values: credentials without a stamp are treated as before (retired once provider identity enforcement
  is on), and those without an epoch are not compared. Rollback is a no-op and keeps captured values.
  Unused columns the earlier copies added on the application connection are left in place.

Provider-issued "view as" (bherila/auth-manager#174). Additive and off by default; no migration. Needs an
identity provider that offers it.

- `impersonation.enabled` (`BHERILA_AUTH_IMPERSONATION_ENABLED`): `RelyingPartyLoginController::redirect()`
  forwards a launch URL's `impersonation` handle on a new authorization flow, and the callback accepts an
  identity carrying `act` and `impersonation` only from that flow. The session is marked
  (`ImpersonationContext::current()`), never remembered, and carries no recent-authentication proof.
- `EnforceImpersonation`, appended to the `web` group whether or not the feature is on, ends a view-as
  session at its deadline, when the provider says it has ended (`ProviderIdentityStatusClient::impersonationStatus()`,
  checked every `impersonation.status_interval_seconds`), or when the feature is turned off, and keeps it
  read-only (`impersonation.read_only`, default on).
- `NotImpersonating` middleware refuses a route to a view-as session.
- Signing out of a view-as session ends it at the provider (`end-session?impersonation=<id>`) without
  signing the actor out there.
- With the feature off, `OAuthClient::identityFromCallback()` refuses any identity carrying `act`.

See [provider-issued "view as"](docs/impersonation.md).

"View as" hardening (#173). Additive; no migration. Only a session under a view-as changes behaviour.

- The package's own credential and history routes carry `NotImpersonating`, reads included: passkey
  management and confirmation, change and confirm password, the sign-in history (audit) routes, sign-in
  link pages and every API credential route. So do Passport's session routes that authorize a client or
  list, mint or manage a person's tokens and clients (denying an authorization stays open).
- No credential is minted as the person viewed as, even with `impersonation.read_only` off:
  `ImpersonationContext::refuseCredentialIssuance()` (403) runs in `ApiCredentialService::issueToken()` and
  `registerApp()`, in `ResourceAccessTokenRepository::getNewToken()` for any token with a user (personal
  tokens included), in `ResourceAuthCodeRepository::persistNewAuthCode()`, in passkey registration
  (`WebAuthnService` and `PasskeyController`) and in `AuthenticatedPasswordController::update()`.
- `impersonation.denied_abilities` (default `[]`): a `Gate::before` hook denies the listed abilities while
  viewing as someone.
- Audit rows written during a view-as carry `metadata.impersonation` (`actor_subject`, `actor_name`,
  `impersonation_id`); `ImpersonationContext::actor()` returns the same for an application's own audit rows.
- `ImpersonationContext::banner($request, $signOutUrl = null)` returns what a "Viewing as" banner needs,
  with the sign-out URL (the `logout` route by default) and method.
- `RefreshProviderProfile` leaves the account alone during a view-as.

Provider profile refresh between sign-ins (bherila/auth-manager#46). Additive and off by default; no
migration. Needs an identity provider that offers `POST /api/reconciliation/identity-profile`.

- `provider_identity.profile_refresh.enabled` (`BHERILA_AUTH_PROVIDER_PROFILE_REFRESH_ENABLED`) makes the
  sign-in ask the provider for a credential bound to that sign-in (`GET {identity_path}?profile_refresh=1`).
  `OAuthIdentity` gains `profileRefreshToken` (redacted from dumps) and `profileRefreshExpiresAt`;
  `ProviderSession::remember()` keeps the credential encrypted in the session.
- `ProviderSession::refreshProfile($request, $provider, $subject, force: false)` reads the person's
  current name and email with it, at most once per `profile_refresh.interval_seconds` (900), and adopts
  an answer only for the session's subject, generation and recovery epoch. A refused or expired
  credential is forgotten; an outage changes nothing.
- `RefreshProviderProfile` middleware applies the answer to the bound account through the new
  `SubjectBoundAccounts::refresh()`, with the application's `RelyingPartyAccounts::refreshedAttributes()`,
  never by email and never creating an account; an address another account holds is refused.

To adopt: set the variable, then add `RefreshProviderProfile` after `RequireActiveProviderSession`, or
call `refreshProfile()` yourself. See [provider profile refresh](docs/provider-profile-refresh.md).

## v0.32.8 - 2026-12-04

Break-glass sign-in over SSH. Additive and off by default; one new migration.

- `php artisan bherila-auth:sign-in-link {user} --reason=... [--ttl=]` prints a single-use,
  short-lived sign-in link for the account named by id or exact email address, so an operator with
  shell access to the application host can sign in without the identity provider, a password or an
  email, including during a provider outage. `--revoke` revokes the account's unused links. It
  refuses while `sign_in_links.enabled` (`BHERILA_AUTH_SIGN_IN_LINKS_ENABLED`) is off, for an
  unknown or ambiguous account, without a reason, and for a `--ttl` above `max_ttl_minutes`.
  The secret is 32 random bytes and stored only as a SHA-256 hash in the new `auth_sign_in_links`
  table, with the reason and the OS user that ran the command.
- `GET|POST {prefix}/auth/sign-in-link/{token}`, registered only when enabled, with their own
  `bherila-auth.sign-in-link` limiter (`rate_limits.sign_in_link`). The page never spends the
  link; the form spends it with one conditional update, rechecks `canLogin()`, starts a fresh
  session without remember-me and marks it (`SignInLinkSession::SESSION_KEY`). Every unusable link
  gets one generic page.
- The session lasts `sign_in_links.session_lifetime_minutes` (60). `EndExpiredSignInLinkSessions`
  enforces it and is appended to the `web` group (`sign_in_links.middleware_group`); it also ends
  such sessions once the feature is turned off. Sessions without the marker are unaffected.
- `RequireActiveProviderSession` lets a live break-glass session through without asking the
  provider, and `RelyingPartyLoginController::signsOutLocallyOnly()` returns `true` for one.
  Application gates that require a provider session should allow `SignInLinkSession::active()`.
- Audit events `sign_in_link_created`, `sign_in_links_revoked`, `sign_in_link_used` and
  `sign_in_link_rejected` (reason `unknown`, `expired`, `used`, `revoked`, `refused` or
  `missing_account`), through the new `SignInLinkAuditLogger` contract, which
  `AbstractAuthAuditLogger` implements and `DatabaseAuthAuditLogger` persists. A logger that
  implements `AuthAuditLogger` directly is unchanged and records none of them. The
  `SignInLinkUsed` event is dispatched on success.

To adopt: publish the migrations (`--tag=bherila-auth-migrations`) and let the deployment run
`2026_12_04_000000_create_auth_sign_in_links_table`, set `APP_URL` to the public origin, enable the
feature, and allow `SignInLinkSession::active()` in any provider-session gate of your own. See
[break-glass sign-in over SSH](README.md#break-glass-sign-in-over-ssh).

Also in this release (once listed under v0.32.7 by mistake; v0.32.7 does not have it), invitation
status with email delivery. Additive, with one change for custom implementations:
`ApplicationInvitations` gains `status()`, so a class of your own that implements it must add the
method (the bundled client and `FakeApplicationInvitations` have it).

- `ApplicationInvitations::status($actorSubject, $invitationId)` reads one of this application's
  invitations (`InvitationStatus`: `id`, `status` of `pending`, `expired`, `revoked` or `accepted`,
  `expiresAt`) and what the provider's mail service last said about its newest email
  (`delivery`, an `InvitationDelivery` with `state` `sent_to_provider`, `delivered`, `bounced` or
  `complained`, `bounceType` `hard` or `soft`, and `at`; null when no email was
  recorded or the provider does not report it). The mail service's bounce text is not returned. Another
  application's invitation is `ApplicationInvitationNotFound`.
- `FakeApplicationInvitations` answers `status()`, `withDelivery()` sets an invitation's delivery,
  and `respondNext()` and `refuseNext()` accept `status`.

Needs an auth-manager release with `POST /api/application-invitations/{id}/status`; an older
provider answers `status()` with `ApplicationInvitationUnavailable` (404). Nothing else changes. No
migrations.

## v0.32.7 - 2026-12-04

Additive, with one tightening: passkey deletion now answers to `LocalCredentialPolicy`, as registration
already did. The reset response gains `signed_in`.

- The 2FA "attempt reported" page leaves out **Reset Password** and its advice when
  `password_resets.request_url` is empty, instead of linking to the current address.
- `UserSessions::endAll($user)` signs an account out everywhere: it deletes all of the
  account's `database` session rows (returning the count; `0` with other drivers), rotates its
  remember token and signs out the current device when it is signed in as the account.
  `deleteDatabaseSessions()` is the row deletion alone, now also behind the password change and
  reset. See [ending all of an account's sessions](README.md#ending-all-of-an-accounts-sessions).
- `password_resets.sign_in_after_reset` (`BHERILA_AUTH_PASSWORD_RESET_SIGN_IN`, default `true`).
  Set to `false`, a successful reset signs nobody in, ends the account's sessions (this device's
  included, while `sessions.end_other_sessions_on_password_change` is on) and answers with
  `redirect` set to `two_factor.login_url`, so a reset link cannot bypass a second factor at
  sign-in. Every successful reset response now carries `signed_in`. See
  [resetting without signing in](README.md#resetting-without-signing-in).
- `DELETE /api/passkeys/{id}` answers to `LocalCredentialPolicy` as registration already did: an
  account that may not hold local credentials gets the same `403` ("This account signs in
  through single sign-on.") and its passkey is kept. Nothing changes under the default `allow`.

## v0.32.6 - 2026-12-03

Application admissions, provider invite rules, and invite codes and allowances. Additive, with one
change for custom implementations: `ApplicationInvitations` gains `authority()`, so a class of your
own that implements it must add the method (the bundled client and `FakeApplicationInvitations` have it).

- `ApplicationAdmissionsClient` reads, with the application's OAuth client credential, how each person
  first gained access and who invited them (`page()`, `forSubject()`), including the `payload` of the
  invite code that admitted them. Failures surface as `ApplicationAdmissionsUnavailable` reasons. See
  [application admissions](docs/application-admissions.md).
- `ApplicationInvitations::authority()` answers whether the actor may invite now under the provider's
  access list, and how many invitations they have left. The refusals `invite_not_permitted`,
  `invite_allowance_spent` and `invite_allowance_expired` surface as `ApplicationInvitationNotPermitted`.
  `FakeApplicationInvitations::withAuthority()` sets and enforces rules in tests.
- Invite codes and allowances for the application itself, through the invitation client's key and actor
  assertion: `ApplicationInviteCodes` (create, list, revoke, redeem) and `ApplicationInviteAllowances`
  (list, set or add, remove), with `FakeApplicationInviteCodes` for tests. Redeeming a code with a payload
  records the person once and returns the payload every time; `ApplicationAdmissionsClient::redemptions()`
  and `redemptionsFor()` read every redemption with its payload, wherever it happened. New refusals:
  `invalid_code` (`ApplicationInviteCodeInvalid`), `administration_not_enabled` and
  `access_list_inactive` (misconfigured), `code_not_found` and `subject_not_found` (not found). See
  [invite codes and allowances](docs/application-invitations.md#invite-codes-and-allowances).

Needs auth-manager v0.1.24 or later, with application administration enabled for the client for codes
and allowances. No migrations.

## v0.32.5 - 2026-12-01

Retry transient identity-status reads once within their existing total deadline, without replaying reconciliation writes or weakening verification before protected work. Browser 503 refusals and retry attempts now carry privacy-safe structured reasons, HTTP status and bounded attempt metadata. Inactive identities, changed generations and invalid responses remain refused; sessions survive provider outages. Public error responses and existing enforcement/freshness policy are unchanged. See [identity-status outages](docs/provider-status-outages.md) for the retry and diagnostic contract.

## v0.32.4 - 2026-12-01

Opt-in relying-party launcher navigation for account-admission denials and reuse of an
already admitted application session. Explicit reauthentication and protocol failures retain
their existing behavior. Inertia admission denials use the shared external-location response;
JSON denials remain 403. Denials clear the affected provider/client/subject observation and
the current browser's cached application list and verification baseline. Provider status
observations and browser verification are now fresh for strictly less than 60 seconds.

## v0.32.3 - 2026-11-30

Test helper fix. `AssertsAgentOAuthContract` no longer probes protected endpoints with a bare
`[]` body, which `mcp-laravel-bridge` 0.7 (`mcp/sdk` 0.10) refuses as a JSON-RPC batch with 400
before authentication runs. Endpoints with an `mcp` path segment get a valid single
`initialize` request and other routes get an empty object, so `assertProtectedResourceChallenge`
sees the 401 challenge on current and older bridges. Applications can drop any test-class
override of `json()` made to work around this. No application change is required.

## v0.32.2 - 2026-11-27

Optional assertion-only WebAuthn Related Origin Requests: `passkeys.related_origins`
maps an existing RP ID to exact HTTPS calling origins. Authentication and confirmation
options accept `rp_id` only for a configured pair; registration keeps its normal RP.
The original RP must also publish the browser's `/.well-known/webauthn` authorization.
Verification uses the server-issued challenge's RP and current configuration, never an
override from the verification request. A credential's recorded RP cannot change; a
historical null RP is filled only after a valid signed assertion. No new migration is
needed beyond the existing required `rp_id` column. Defaults and existing integrations
remain unchanged. See the README's passkey configuration for deployment prerequisites.

## v0.32.1 - 2026-11-27

Additive email-destination evidence for two-factor challenges. After publishing and applying
`2026_11_27_000000_add_recipient_hash_to_two_factor_attempts.php`, a challenge sent by
`TwoFactorService` records a hidden hash of the exact mail recipient. A successful-code
consumer can call `wasMailedTo($currentEmail)` before recording address verification.
Issuance and delivery share one captured address, including when model hooks change the
account during issuance. This metadata never verifies an address by itself.

Old attempts and installations without the new column continue accepting their codes and
report no destination proof. Existing consumers need no policy change to upgrade.

## v0.32.0 - 2026-11-27

Minor release. Additive. Nothing changes until the identity provider sends a recovery epoch or
an opaque subject.

### Added: a provider recovery epoch ends what a restore would revive

- A provider restored from a backup reports its old credential generations again, so a
  session or token captured before a password reset could match once more. Providers now
  report a `recovery_epoch` (a whole number they raise on every restore) in the sign-in
  identity and identity-status responses. The field is additive within contract version 1.
- The epoch is captured at sign-in with the generation. Captures include the browser
  session baseline, remembered logins (`provider_remembered_logins.epoch`), and authorization
  codes and access and refresh tokens (`provider_epoch`). A code or refresh token passes its
  epoch on to the token minted from it.
- A captured epoch must equal the provider's current one. A raised epoch, or a provider that
  stops reporting one, ends the session (signed out), the token (401) and its renewal
  (`invalid_grant`), at the check that already compares generations, so it costs no extra
  request.
- Anything captured before the provider reported an epoch has none and is not compared, so
  it keeps working until it ends on its own.
- A remembered login under a new epoch replaces the account's remember token, as a new
  generation already does.
- New migration: `2026_11_24_000000_add_provider_epoch_columns` (nullable columns, adds only
  absent ones). Until it runs, credentials and remembered logins are recorded without an epoch.
- `ProviderSession::prepareRememberedLogin()` takes the epoch as an optional last argument.
  Pass `$observation->epoch` when preparing a sign-in observed through another method.
  `ProviderObservation::$epoch` and `ProviderSession::epoch()` are new.
- Observations cached by an earlier release carry no epoch. They are treated as absent and
  asked again, never as "no epoch".

### Changed: provider subjects may be opaque

- `InvitationArguments` accepts any provider subject of 1 to 64 ASCII letters and digits, not
  only a decimal id. Providers keep existing accounts' numeric subjects and may give new
  accounts a random ULID. Bindings already store subjects as strings.

## v0.31.0 - 2026-11-23

Minor release. It requires PHP 8.5, and a remembered sign-in through
`RelyingPartyLoginController` can now replace the account's remember token (below). Everything
else is additive.

### Changed: PHP 8.5 is the floor

- `composer.json` requires PHP `^8.5`; PHP 8.4 is no longer supported or tested. CI runs PHP 8.5
  with the current and the lowest dependency versions. An application whose `config.platform.php`
  pins 8.4 must raise it to 8.5 before updating.

### Added: remembered sessions stay under provider lifecycle enforcement

- A session restored from a remember-me cookie held no provider baseline, so with enforcement on
  it was signed out on its first protected request: in practice remember-me stopped working. The
  baseline of the login that set the cookie is now recorded per guard and account (new migration:
  `provider_remembered_logins`, the token stored only as a SHA-256 hash), and a restored session
  adopts it through a `Login` listener the package registers. The restored session is then checked
  freshly, so a reset, disable or ungrant since that login still ends it.
- Laravel shares one remember token among an account's devices.
  `ProviderSession::prepareRememberedLogin()`, called before `$guard->login($user, true)`, replaces
  the token unless it is already recorded under exactly the new login's baseline, so no cookie
  issued under an earlier generation comes back under a newer one. `RelyingPartyLoginController`
  calls it when `$remember` is on. **Behaviour change:** the first remembered sign-in of each
  account after upgrading replaces its token, so its remember-me cookies on other devices stop
  working once, whether or not enforcement is on. A remembered login made without
  `prepareRememberedLogin()` records nothing, and its restored sessions are asked to sign in again
  while enforcement is on.
- Publish and run the new migration with `vendor:publish --tag=bherila-auth-migrations`. Until it
  runs nothing is recorded and remembered sessions behave as before. Delete an account's rows with
  `RememberedProviderLogins::forgetUser()` when deleting the account.

### Added: sign-ins through another method can be baselined

- `ProviderSession::observe($binding)` asks the provider now for a bound account signing in
  through another method (a social login, say). With enforcement on, an ended identity throws
  `ProviderSessionExpired` (refuse the sign-in) and an unavailable provider throws
  `ProviderStatusUnavailable`. With it off both return null. `establishObserved()` then records
  the current generation as the session's baseline, so the session is checked like a provider
  sign-in. `ProviderIdentityPolicy::current()` is the fresh lookup underneath.
- See [Remember-me and other sign-in methods](docs/provider-session-verification.md#remember-me-and-other-sign-in-methods).

## v0.30.3 - 2026-11-22

Patch release: one migration fix.

### Fixed: the cutover migration stores its times as DATETIME

- `2026_11_18_000000_create_provider_identity_cutover_table` declared `recorded_at` as a
  required `TIMESTAMP`. On MySQL or MariaDB with `explicit_defaults_for_timestamp` off, the
  server makes a table's first required `TIMESTAMP` column `ON UPDATE CURRENT_TIMESTAMP`, so
  `bherila-auth:provider-identity-cutover withdraw` (an `UPDATE`) overwrote when the cutover was
  recorded. Both `recorded_at` and `withdrawn_at` are now `DATETIME`. SQLite and PostgreSQL were
  not affected.
- If you published and ran the v0.30.2 migration on MySQL or MariaDB, check the column with
  `SHOW CREATE TABLE provider_identity_cutover`. If `recorded_at` shows
  `ON UPDATE current_timestamp()`, change both columns to `DATETIME` in a migration of your own.
  The migration file name is unchanged, so publishing again does not replace a copy you already
  ran.

## v0.30.2 - 2026-11-18

Patch release: additive only. Nothing changes until an application adopts it.

### Added: a recorded cutover keeps provider identity enforcement on

- `bherila-auth:provider-identity-cutover record` records the installation's cutover in its
  database (new migration: `provider_identity_cutover`). While recorded, provider lifecycle
  enforcement stays on even if `bherila-auth.provider_identity.enabled` is false, so a
  configuration rollback or a redeploy of an older environment file cannot quietly let ended
  sessions and tokens keep working. `status`, `check` (for deploys: fails when the setting or the
  provider client disagrees with a recorded cutover) and a confirmed `withdraw` complete it.
- `ProviderIdentityEnforcement` is now the one place that decides whether enforcement is on;
  `RequireActiveProviderSession`, `ProviderSession::establish()` and `ProviderIdentityTokens`
  ask it. Nothing changes for an installation that has not recorded a cutover. Publish the new
  migration with `vendor:publish --tag=bherila-auth-migrations`. See
  [provider identity cutover](docs/provider-identity-cutover.md).

### Added: opt-in proof of the provider address

- `oauth_login.require_verified_email` (`BHERILA_AUTH_OAUTH_REQUIRE_VERIFIED_EMAIL`, off by
  default) refuses a provider sign-in unless its `email_verified` claim is the JSON boolean
  `true`, so an absent claim is refused as well as `false`, null, the string `"true"` or a
  malformed value. `OAuthIdentity::$emailVerifiedNative` (new, default `false`) says whether the
  claim was the native boolean. The refusal happens before
  any account is created, linked or updated, is audited as `Identity email not proven by
  provider`, and is answered by `unverifiedEmailResponse()`. Nothing changes until an
  application turns it on. See
  [requiring proof](docs/relying-party-login.md#requiring-proof).

## v0.30.1 - 2026-11-18

Patch release: additive only. Nothing changes until an application adopts it.

### Added: invitation secrets and lifecycle

- `BWH\Auth\Invitations\InvitationSecret` issues 256-bit link secrets as 64 hex characters.
  Only their SHA-256 is stored, as hex or raw bytes (`InvitationDigest`). The plaintext is
  redacted from dumps and marked `#[\SensitiveParameter]`.
- `InvitationState` derives pending, accepted, declined, revoked or expired from timestamps
  and the clock, with a fixed precedence: accepted, then revoked, then declined, then expired.
  A null expiry never lapses.
- Model traits `HasInvitationSecret` (issue a secret; the `whereInvitationSecret` scope) and
  `HasInvitationLifecycle` (`invitationState()`, `isOpenInvitation()`; the `openInvitations`
  scope) with overridable column names and digest encoding, so an existing table adopts them
  without a migration and its links already sent keep working.
- See [invitation secrets and lifecycle](docs/invitations.md).

## v0.30.0 - 2026-11-15

Minor release: new defaults change what existing routes answer, and email 2FA
links require the migration described below.

### Security: the emailed 2FA confirm link no longer completes sign-in with the public token

- **Affected:** every release with email two-factor confirm links, v0.1.0 through v0.29.0. The
  confirm and report links were built from the attempt token alone, and the same token is handed
  to the browser that passed the password step: an application's login response returns it as
  `attempt_token`, `POST /auth/two-factor/resend` returns the new one, and the confirm page's JSON
  returns it. `POST /auth/two-factor/confirm/{token}` then completed the sign-in, so knowing the
  password was enough to skip the emailed factor.
- **Fix:** each attempt gets a distinct 64-character link secret, stored only as its SHA-256 in
  the new nullable `link_secret_hash` column and never returned in a JSON response. Only the
  emailed confirm and report URLs carry it (`?secret=`). The confirm page, confirm submit and the
  report page compare it with `hash_equals` and refuse a missing or wrong one like an expired
  attempt. The confirm `GET` is still side-effect-free. The pages put the secret on their form
  action, so published `two-factor-confirm`/`two-factor-report` views keep working. Code and
  link completion both spend the attempt with the one conditional update, so only one wins.
- **Report:** with the secret, a report flags the attempt suspicious, spends it and audits the
  report, as before. With the token alone (`TwoFactorForm`'s "This was not me" button) it only
  withdraws the attempt, audited as a failed sign-in (`Login attempt withdrawn.`) and answering
  "This login attempt has been cancelled.", so the person who typed the password cannot write a
  suspicious report into the account's history. Reporting is now a conditional update too, so it
  cannot race a completing sign-in. `GET .../report/{token}` answers `can_report: false` and shows
  no form without the secret.
- **API:** `TwoFactorAttempt::createForUser()` returns the only instance holding the secret
  (`linkSecret()`; `matchesLinkSecret()`, `hashLinkSecret()`). `TwoFactorLoginMail::$confirmUrl`
  and `$reportUrl` are now nullable: they are null, and the email has no buttons, when the
  attempt has no secret.
- **Adoption (required):** publish and run the migration
  `2026_11_15_000000_add_link_secret_hash_to_two_factor_attempts`
  (`php artisan vendor:publish --tag=bherila-auth-migrations`, then let the reviewed deployment
  run it). Until it runs, challenges work by code only and the email carries no links; links in
  emails sent before the upgrade stop working, and their codes still do.
  - Tests or clients that post to the confirm link with the token alone must send the emailed
    `secret`. A harness confirming with `$new->token` only must read the secret from the sent
    `TwoFactorLoginMail`.
  - An application that emails its own challenge builds the links from `linkSecret()`. One that
    overrode the `two-factor-login` mail view should guard the buttons on a null URL.
  - Login responses that return `attempt_token` need no change: the token is safe to return now.

### Protections on the package's own routes, on by default

- **Named rate limiters** (`BWH\Auth\Support\RateLimits`, tuned under `rate_limits`) on every
  package route that sends mail or checks a credential: 2FA verify (60/min per IP, 10/min per
  hashed challenge token), 2FA resend (6/min per IP, 3 per 15 min per account), forgot-password
  (5/min per IP, 5/hour per case-folded hashed address), reset-password (10/min per IP, 10 per
  15 min per address), change-password and the new confirm-password (30/min per IP, 6/min per
  account). Issuing API tokens and OAuth apps drops the unprefixed `throttle:10,1`, which shared
  one bucket with every other unprefixed throttle in the application, for its own
  `bherila-auth.credentials` limiter (10/min per account). Each dimension is `[max, minutes]` or
  `null`; an unreadable value fails loudly. An application limiter of the same name wins.
- **2FA wrong-code cap:** a challenge is spent after `two_factor.max_wrong_codes` (5) wrong
  codes. It is counted in `TwoFactorController::verify`, so it also holds on application routes
  that verify through the package controller, such as an emergency sign-in. Challenges are now
  consumed with one conditional update, so two concurrent submissions cannot both sign in.
- **Passkey enrollment needs a recent password confirmation**
  (`passkeys.require_password_confirmation`). Without one, `POST /api/passkeys/register/options`
  and `/register` answer JSON 423 `password_confirmation_required`. The new
  `POST /api/auth/confirm-password` (`routes.confirm_password`) records Laravel's standard
  `auth.password_confirmed_at`, and `RequirePasswordConfirmation` checks it for
  `password_confirmation.timeout` seconds, or `auth.password_timeout` when that is null. A
  provider authentication of the same account within the window also counts. So does a
  user-verified assertion of one of the account's own passkeys, so an account that only uses
  passkeys (random or unknown local password) is not locked out of adding a second one: the new
  `POST /api/passkeys/confirm/options` and `/passkeys/confirm` (behind `auth`,
  `RequireActiveUser` and the confirm-password limiter) run an assertion restricted to the
  account's passkeys with user verification required, and sign nobody in; a passkey sign-in
  that reported user verification counts too. It is recorded under
  `RequirePasswordConfirmation::PASSKEY_SESSION_KEY`, bound to the account, and Laravel's
  `password.confirm` does not read it. The middleware can guard application routes too.
- **Password change and reset end other sessions** (`sessions.end_other_sessions_on_password_change`):
  change now rotates the remember token, as reset already did, and reissues the changing
  device's cookie. Both delete the account's other rows with the `database` session driver,
  straight after the new password is saved and before the notice mail, audit, `PasswordReset`
  event and post-reset sign-in, so an exception in any of those cannot leave the old sessions
  alive. The device's cookie is reissued afterwards (for a reset, once it is signed in); change
  deletes the sessions before that reissue, whose `OtherDeviceLogout` listeners can throw.
  `PasswordChangeSessions::endOtherDatabaseSessions()` and `reissueRememberCookie()` are public
  for application flows that need the same split. Other drivers need Laravel's
  `authenticateSessions()`, which is now documented as required.
- **`OAuthIdentity::$emailVerified`**: a new optional trailing constructor argument (default
  `null`), parsed from the identity response's `email_verified` claim. `true` or `"true"` means
  true, any other present value means false, and an absent claim means null.
  `RelyingPartyLoginController` refuses `false` before any account is created, linked or
  updated (`oauth_login.refuse_unverified_email`, default on), via the new overridable
  `unverifiedEmailResponse()` (403).
- **Minor adoption:**
  - Handle the passkey 423 in the enrollment UI: confirm with the password or with an existing
    passkey (`/passkeys/confirm/options`, then `/passkeys/confirm`), then retry. Or set
    `BHERILA_AUTH_PASSKEYS_REQUIRE_PASSWORD_CONFIRMATION=false`.
  - Review the limits against shared-NAT traffic, and use a limiter cache store shared by every
    worker.
  - Enable `authenticateSessions()`.
  - Identity providers that send `email_verified: false` now have those sign-ins refused. Opt
    out with `BHERILA_AUTH_OAUTH_REFUSE_UNVERIFIED_EMAIL=false`.
  - An application route at the same `POST {prefix}/auth/confirm-password` path takes
    precedence; set `routes.confirm_password` false to keep only the application's route.
  - Applications that added the same middleware from outside can remove it. The only migration
    is the 2FA link secret above. Republished configs keep the new defaults through the
    recursive merge.

## v0.29.0 - 2026-11-12

### Named OAuth admission and explicit identity realms

- Named connect flows admit at most ten active flows by default per identity realm,
  raw local user ID and named server across sessions/workers. Atomic owner-bound cache
  reservations refuse new starts with 429 instead of evicting valid flows. The finite
  limit is configurable; storage/configuration outages fail closed with fixed 503s.
- `oauth_client.identity_namespace` declares the realm, default `legacy` for one
  globally unique local-ID realm. Hosts with overlapping guard/tenant IDs bind the
  `IdentityNamespaceResolver` interface from trusted context at start and callback.
  Raw user keys and all existing OAuth bindings remain intact. Recent-authentication
  context uses the same realm, so equal IDs cannot reuse another realm's step-up.
- **Minor adoption/migration:** the quota is per identity/server across sessions,
  intentionally stricter than the old session-local count. Drain old workers and
  pending flows before relying on it or changing realms, stores, TTL or lowering the
  limit. Legacy cached flows are not retroactively counted and remain compatible only
  in `legacy`; nonlegacy adoption requires restarting them and fresh authentication.
  Use a shared lock-capable cache with owner inspection. Database cache state/lock
  connections must be outside application transactions (or use separate autocommit
  connections), so rollback cannot revive consumed state. No database migration is
  required; ordinary default sign-in keeps its existing session/admission behavior.
  See [the namespace, admission and drain contract](docs/oauth-authorization-servers.md#named-flow-admission-029-minor-adoption).

## v0.28.7 - 2026-11-11

### Explicit embedded issuers for delegated access

- Delegated actor assertion verification accepts an explicitly configured HTTPS
  issuer mount path, such as `/auth` or `/tenant/auth`, with canonical unreserved
  ASCII segments. Dot segments, empty segments, percent escapes and backslashes
  fail closed; credentials, query strings and fragments remain forbidden.
- The full issuer path still matches the signed claim and sign-in provider base
  URL exactly, and remains part of the replay namespace. Audience, application,
  signing-key and request-body checks are unchanged. No keys or URLs are discovered.
- **Adoption:** no migration is required. Embedded consumers can pin the same full
  HTTPS issuer in delegated-access and sign-in configuration. Existing root issuers
  retain their behavior, including the configured trailing-slash normalization.

## v0.28.6 - 2026-11-06

### Namespaced two-factor routes and OAuth response validation

- Two-factor confirmation/report routes and their generated mail/form links use
  the configurable `two_factor.route_name_prefix`. The default remains
  `bherila-auth.two-factor.`; a mounted provider can choose a distinct prefix so
  its routes coexist with the host, including when routes are cached. HTTP
  paths, authentication guards and factor requirements are unchanged.
- OAuth token responses reject an explicit JSON `null` refresh token rather than
  treating it as an omitted value. A refresh response that omits the member still
  retains the submitted refresh token when the server does not rotate it.
- OAuth resource identifiers accept an absolute URI with an empty path, such as
  `foo:`, and an uppercase IPvFuture version flag. Issuer and endpoint validation
  retain their existing restrictions.
- **Adoption:** no migration is required. Hosts and mounted providers sharing a
  route collection should configure distinct two-factor name prefixes, with each
  request using the prefix under which its routes were registered. Existing
  standalone installations keep their current names without configuration.

## v0.28.5 - 2026-11-06

### Shared password preflight and intended destinations

- `PasswordCredentials::verify()` validates credentials with the active session
  guard, applies `AuthUserPolicy::canLogin()`, and rehashes accepted passwords
  when configured. Its typed result distinguishes invalid credentials, a
  disabled account, and verified credentials. Callers retain MFA, login/session
  completion, throttling, and audit responsibilities. The result is server-side
  only: its attempted user can contain stored credential material.
- `IntendedUrl::sameSite()` and `consume()` share same-origin validation for
  caller-supplied and stored destinations. They reject userinfo and unsafe URL
  shapes, normalize origin case/default ports, and optionally return a relative
  path or apply stricter checks after one URL decode. The default policy now
  validates and consumes a stored destination when no model redirect overrides it.
- **Adoption:** optional. Custom password flows can replace credential/policy
  duplication with preflight while retaining their existing completion and MFA
  rules. Custom redirect policies can opt into the shared intended-URL helper.
  Encoded OAuth query values remain supported by default. No migration is needed.

## v0.28.4 - 2026-11-05

### Passkey persistence and mounted-provider invitations

- Passkey authentication accepts an optional boolean `remember` field and passes
  it to the active Laravel guard. Omitted or false values retain session-only
  login; true issues the guard's existing persistent-login cookie. The browser
  must send its current choice with the final credential request.
- Signed application-invitation requests accept an HTTPS issuer with a mount
  path, so an embedded identity provider can use its exact configured issuer.
  Issuer validation and assertion binding remain required.
- **Adoption:** none required. Existing passkey callers remain session-only.
  Update the browser helper to send `remember` when persistent passkey login is
  desired. Remembered login does not constitute fresh credential verification.
  No new migration is required by this release.

## v0.28.3 - 2026-11-02

### Forced fresh sign-in

- `OAuthClient::redirect($request, $requirement)` takes an optional `AuthenticationRequirement` and sends `prompt`,
  `max_age` and `acr_values`. `identityFromCallback` checks the returned `auth_time`, `amr` and `acr` against it and
  refuses a response that misses it with `OAuthCallbackRejected` (`AuthenticationRequirementUnmet`), so a provider
  that ignored the request is still refused.
- `OAuthIdentity` adds `authTime`, `amr` and `acr`, null or empty when the provider doesn't report them. Malformed
  values answer 502.
- `RelyingPartyLoginController` records them in the session as `AuthenticationContext`, replacing any earlier values.
- `RequireRecentAuthentication` takes seconds, `acr=` and `amr=`, for example `:900,amr=otp|hwk|swk`. A session with no
  recorded values satisfies nothing, so a remembered login has to authenticate again. A browser goes to the new
  `recent_authentication.redirect_to` setting, and a JSON client gets a 403 with `insufficient_user_authentication`.
- `TwoFactorLoginSucceeded` fires when an emailed code signs someone in. An authorization server can set
  `oauth_server.authentication_context` to advertise `acr_values_supported` and `prompt_values_supported`.
- Passkeys record the WebAuthn backup-eligible flag at enrolment, and an assertion whose flag differs is refused. A
  passkey enrolled earlier takes the flag from its next verified assertion. `PasskeyLoginSucceeded` adds `userVerified`.
- **Adoption:** none required. With no requirement passed, requests and responses are unchanged. To record the passkey
  flag, publish the migration with `php artisan vendor:publish --tag=bherila-auth-migrations` and let the deployment
  run it. Without the column, passkeys work as before and the flag isn't checked. Set `redirect_to` before using the
  middleware, to the route for `RelyingPartyLoginController::redirect`. The provider must send these claims, or
  any request for them is refused.

## v0.28.2 - 2026-11-01

### Declared scope implications and a logout response hook

- `DeclaresScopeImplications` (`implications(): array<string, list<string>>`) is an optional interface a
  `ScopePresentation` may also implement, so a credential picker can tick `billing:read` along with `billing:write`.
- `ScopePresentationValidator` throws a `LogicException` naming the scope for an unknown key or requirement, a scope
  requiring itself, a cycle, a routine scope requiring a sensitive-group scope, and a preset not closed under the
  implications.
- `ApiCredentialService::scopeImplications()` resolves them per surface as the transitive closure, in catalog order,
  limited to offered scopes (empty entries dropped). The credentials index adds `scope_implications`, and
  `token_scope_implications` beside `token_scopes`, only when the presentation implements the interface and the
  result is non-empty.
- Presentation only: store endpoints neither add implied scopes nor reject a set missing a requirement, and
  authorization never infers one scope from another, so no existing grant widens.
- `RelyingPartyLoginController::logoutResponse($request, $redirect)` is the final response of both the provider
  sign-out and the local-only sign-out. The default is the previous `away()` behaviour; override it to answer a fetch
  client with JSON, for example `{redirect}` when `$request->expectsJson()`.
- **Adoption:** none required. With nothing bound or overridden, every payload and response is unchanged. Additive, so
  a patch release.

## v0.28.1 - 2026-10-31

### Optional scope groups, sensitive groups and presets

- `ScopePresentation` (`groups()`, `presets()`) with `ScopeGroup` and `ScopePreset` value objects lets an
  application group its scopes, mark a group sensitive and offer one-click presets. The default
  `UngroupedScopePresentation` (bound with `bindIf`) declares none.
- `ScopePresentationValidator` throws a `LogicException` naming the id or scope for an unknown scope, a scope in two
  groups, a duplicate or malformed id, an empty preset, or a preset containing a sensitive-group scope.
- `ApiCredentialService::scopeGroups()` and `scopePresets()` resolve them per surface; a preset is offered only where
  all its scopes are, and ungrouped offered scopes collect in a final `other` group.
- The credentials index adds `scope_groups` and `scope_presets` (and `token_scope_groups` and
  `token_scope_presets` next to `token_scopes`) only when the application binds groups or presets.
- The consent screen renders `<section class="scope-group">` sections (with `sensitive` and a warning) when groups are
  bound. New `consent.ungrouped_label` and `consent.sensitive_notice` config keys.
- Presentation only: grants store explicit scopes, no endpoint accepts a group or preset id, and scope validation is
  unchanged.
- **Adoption:** none required. With nothing bound, every payload and the consent markup are byte-for-byte unchanged.
  Additive, so a patch release.

## v0.28.0 - 2026-10-31

### Shared identity-provider sign-in

- `RelyingPartyLoginController` provides `redirect`, `callback` and `logout` for applications
  that sign in through the identity provider. It replaces the per-application
  `OAuthLoginController` copies.
  - The callback resolves the account through `SubjectBoundAccounts`, gates it on
    `AuthUserPolicy::canLogin()`, records the provider-session baseline (503 with
    `Retry-After` when enforcement cannot verify it), remembers the application list,
    audits, and lands on the intended page.
  - Hooks: `landingUrl`, `afterSignIn`, `signsOutLocallyOnly`, `afterSignOutUrl`,
    `unknownIdentityResponse`, `disabledAccountResponse`, `$remember` and `$returnParameter`.
  - Inertia visits get `X-Inertia-Location`.
- `SubjectBoundAccounts` holds the account rules:
  - Resolve on (provider, subject) only.
  - Lock and check the holder of an address before writing it, and refuse with a 409.
  - Adopt a concurrent winner only when its profile matches.
  - Fill in a delegated-access placeholder committed mid-sign-in.
  - Conflicts are logged by row id only.
- `RelyingPartyAccounts` (`oauth_login.accounts`) is the per-application model, lock, and
  new-account / refresh / adoption attributes. `provisionsNewAccounts()` returning false refuses an
  unknown subject (`AccountNotProvisioned`) instead of creating an account.
- `oauth:bind-subject {user} {subject} {--provider=}` links an existing account to its
  subject. It never re-points an account, never gives a subject to a second account, and
  refuses a non-canonical integer id.
- `LocalCredentialPolicy` (`local_credentials.provider_bound`, default `allow`): with
  `refuse`, provider-bound accounts cannot use the package's password-reset, change-password,
  passkey or two-factor paths. Unbound accounts are unaffected.
- `OAuthIdentityColumns` and the publishable `bherila-auth-oauth-identity-migration` add the
  binding columns if missing, and make them compare exactly (`VARBINARY` on MySQL/MariaDB).
- `BWH\Auth\Support\IntendedUrl` keeps only same-site return destinations.
- **Adoption:** optional, and nothing changes until an application opts in. See
  [docs/relying-party-login.md](docs/relying-party-login.md). An application that overrode
  `canLogin()` to mean "not provider-bound" must move that rule to
  `local_credentials.provider_bound = refuse` before routing to the shared callback.

### List and disconnect connected OAuth clients

- `ApiCredentialService::connectedClients($user)` lists every OAuth client holding the
  person's unrevoked, unexpired access or refresh tokens, including dynamically registered
  (MCP) clients that were never listed before. Each entry carries `id`, `name`, `kind`
  (`dynamic`, `user_registered` or `first_party`, also `ApiCredentialService::KIND_*`),
  `scopes`, `redirect_uris`, `created_at` and `last_issued_at`. No secret is returned.
  Personal-access and revoked clients are left out.
- `ApiCredentialService::disconnectClient($user, $clientId)` revokes that person's
  authorization codes, access tokens and refresh tokens for the client, including refresh
  tokens whose access row was purged. Other people's grants and the client registration
  are untouched; it is idempotent and returns the number of access tokens revoked. With
  durable revocation enabled it raises the owner/client barrier.
- New session routes under `credentials.prefix`: `GET /connections`
  (`bherila-auth.credentials.connections.index`) and `DELETE /connections/{client}`
  (`bherila-auth.credentials.connections.destroy`). The existing index payload is unchanged.
- `last_issued_at` is the latest token issuance (authorization or refresh) for the person
  and client. No per-request use tracking is added.
- **Adoption:** none. No migration and no configuration change; routes appear where the
  credential routes are already enabled. See
  [connected clients](README.md#connected-clients-agents).

## v0.27.0 - 2026-10-20

### Opt-in durable OAuth credential revocation

- Database-backed connection lineages and owner/client revocation sequences guard
  authorization-code, access-token and refresh-token persistence in the same
  transaction as the write. Previously validated grants cannot outwait revocation;
  no cache TTL or token decryption is needed.
- `CredentialLineages::revokingOwner()` and `revokingConnection()` wrap application
  row revocation and audit selection. Connection revocation follows every tracked
  rotation while preserving same-client sibling connections. Existing
  `OAuthCredentialOwners` revocation methods adopt the owner barrier automatically.
- Fresh authorization after broad revocation remains possible. Legacy grants are
  registered once by the migration at sequence zero, including attributable
  refresh tokens whose access row was purged. Later unregistered writes and unknown
  owner/client grants fail closed rather than being adopted into fresh lineages.
- **Adoption:** migrate Passport's connection, enable
  `oauth_server.revocation.enabled`, use the guarded revocation operations, and wrap
  custom issuance decisions in `duringIssue()`. The default remains off. Guard data
  survives Passport purge and migration rollback. Coordinate rollout with issuance
  paused so old processes cannot bypass the new repository guards. See
  [durable credential revocation](docs/oauth-credential-revocation.md).

## v0.26.3 - 2026-10-20

### Optional opaque token-response context

- `OAuthClient::forServerSettings($name, $settings, $transport, tokenResponseContext: [...])`
  accepts an immutable opt-in allow-list of up to 16 distinct top-level response field names.
  Names use `[A-Za-z][A-Za-z0-9_]{0,63}`; OAuth token, error and credential fields are reserved.
  Default clients and clients without an allow-list continue to ignore extra response fields.
- After standard token validation, opted-in fields enter `OAuthTokens::$context` on code
  exchange and refresh. Values must be null or strings of 0–2048 printable ASCII bytes
  (space through `~`). Malformed opted-in values throw `OAuthTokenRequestFailed` with
  `definitive: false`, because the code or rotating refresh token may already have been used.
- Missing fields stay absent, including on refresh: previous context is never carried forward.
  Null and an empty string remain distinct from absence. Context is omitted from diagnostic
  dumps and its constructor parameter is sensitive. Applications remain responsible for its
  meaning, identifier validation, authorization and encrypted persistence.
- **Adoption:** none for existing clients or `OAuthTokens` constructors, which default to an
  empty context. Global settings, scopes, pending-flow storage and binding checks are unchanged.
  No migration. See
  [the explicit-settings guide](docs/oauth-authorization-servers.md#explicit-settings-and-per-client-http-policy).

## v0.26.2 - 2026-10-20

### Explicit named-server settings and optional per-client HTTP policy

- `OAuthClient::forServerSettings($name, $settings, $transport)` creates an isolated named
  client with an immutable settings snapshot, without changing global configuration or other
  clients. Recreate it from the same trusted stored settings for redirect, callback and refresh;
  never take those settings from callback query parameters. Client diagnostics redact explicit
  credentials.
- The optional `BWH\Auth\OAuth\Client\OAuthHttpTransport::prepare(PendingRequest $request,
  string $url): PendingRequest` hook receives the exact destination after protocol headers and
  request defaults are set, immediately before metadata, code-exchange, refresh and identity
  requests. Implementations must preserve the supplied protocol headers and body handling.
  A refusal never falls back to an unrestricted transport.
- The calling application owns its destination and SSRF policy, including address validation,
  DNS pinning, redirect refusal, timeouts and response-size limits. The hook supplies an extension
  point; it does not make arbitrary instance URLs safe or let discovery replace configured
  endpoints. Metadata must still name the exact issuer.
- Default sign-in, configured `forServer()` clients, validation, PKCE, issuer checks and
  pending-flow binding, expiry and single-use consumption retain their existing behavior. The
  transport and client secret are not stored in pending flows.
- **Adoption:** none for existing clients. Applications opting in own encrypted credential
  storage and access control. No migration. See
  [the explicit-settings guide](docs/oauth-authorization-servers.md#explicit-settings-and-per-client-http-policy).

## v0.26.1 - 2026-10-20

### Prevent session-save races in named-server OAuth flows

- Pending named-server flows now live in cache independently of session saves. An overlapping
  request saving an older session snapshot can no longer erase a pending flow or restore one
  already consumed. A same-store atomic lock protects consumption before binding checks or
  token exchange, preventing concurrent callbacks from exchanging the same flow twice.
- Named connect redirects and callbacks require a nonempty authenticated user identifier,
  including `Stringable` identifiers. Existing server, issuer, callback, resource, PKCE and
  user bindings remain enforced. Default sign-in retains its legacy session behavior.
- **Upgrade:** use a persistent cache store shared by every process serving connect callbacks,
  with atomic lock support. Named flows use Laravel's default cache store unless
  `oauth_client.pending_flow_cache_store` (`BHERILA_AUTH_OAUTH_PENDING_FLOW_CACHE_STORE`)
  selects another. Cache expiry, eviction or flushing refuses the callback. Restart named
  flows already pending in session when deploying this release. No migration.
- Throttle named connect routes: the TTL bounds retention, not the number of entries. User
  identifiers must be globally unique across identity realms sharing the named-server/cache
  namespace; isolate cache namespaces when identifiers can overlap. Package-level admission
  limits and configurable identity namespaces remain tracked in
  [#111](https://github.com/bherila/auth-laravel/issues/111). See
  [the integration guide](docs/oauth-authorization-servers.md) for configuration details.

## v0.26.0 - 2026-10-19

### Several authorization servers for the OAuth client, with bound flows and RFC 9207 `iss`

- `OAuthClient::forServer($name)` is a client of an entry of the new `oauth_client.servers`
  setting: an authorization server whose API the application calls for a person. Each entry has
  its exact `issuer`, client credentials, `scope`, optional RFC 8707 `resource` (any absolute
  URI without a fragment, URNs included, checked by component: brackets only around an IP
  literal host) and its own
  static `redirect_uri` (two servers, or a server and the sign-in provider, sharing one is a
  503). The top-level `oauth_client` settings remain the sign-in provider, named `default`.
- Every pending flow is bound to the session and signed-in person that started it, the server
  and exact issuer it went to, the callback, the resource and the PKCE verifier. A response is
  refused before its code is exchanged unless all of them match: the flow is found by `state`
  and spent on first use, is no older than `oauth_client.pending_flow_ttl` (1800 seconds), was
  started for this server with its current settings, arrives at that server's callback path,
  and the same person is signed in. Several flows can be pending in one session (at most ten).
- RFC 9207: a present `iss` must equal the configured issuer byte for byte, read from the raw
  query string, on error responses too. A missing `iss` is refused when the server is configured
  `authorization_response_iss: required`, or `advertised` (the default for named servers) and the
  RFC 8414 metadata at the configured issuer advertises
  `authorization_response_iss_parameter_supported`. Only that flag is read from metadata (cached
  for `metadata_cache_seconds`); every endpoint comes from configuration. Unreadable metadata,
  or metadata naming another issuer, is a 503 before the person is redirected.
- `tokensFromCallback()` returns `OAuthTokens` (server, issuer, resource, access and refresh
  tokens, expiry, scopes; token values redacted from dumps). `refreshTokens($refreshToken,
  $grantedScopes)` sends a refresh grant with the configured client and resource. A refresh
  response without `scope` reports the granted scopes passed in, or null, never the configured
  request; one without `refresh_token` (the server does not rotate) carries the submitted
  refresh token, which stays valid. A submitted refresh token that is not a non-empty
  `1*VSCHAR` value, or malformed granted scopes, is an `InvalidArgumentException` before
  anything is sent. A code exchange response without `scope` reports the scope
  the pending flow requested, not the setting at callback time. Access and refresh tokens must
  be `1*VSCHAR` (RFC 6749 Appendix A). `identityFromCallback()` also works for a named server
  that configures `identity_path`.
- Refusals throw `OAuthCallbackRejected` (403) with an `OAuthCallbackFailure` reason and, for an
  OAuth `error` response, its code when it fits RFC 6749's error grammar (printable ASCII other
  than `"` and `\`, at most 64 characters, nothing after it; read from the raw query string). Token request failures throw
  `OAuthTokenRequestFailed` (502) with the OAuth error code and `definitive`, which is false when
  the server gave no usable answer (a 5xx, a dropped connection, or a malformed success) and a
  code or rotating refresh token may already have been used. The token request parameters
  (client secret, code, verifier, refresh token) are `#[\SensitiveParameter]`, so they never
  appear in exception traces.
- `SameSubject::matches()` and `SameSubject::matchesUser()` confirm that the account another
  application reports for a token is the local owner: both must name the trusted provider and
  the same non-empty subject. An unbound owner never matches.
- `OAuthClient::isConfigured($name)`, `serverName()` and `issuer()` are new.
- The sign-in flow keeps the `oauth.login.state` and `oauth.login.code_verifier` session keys and
  sends the same authorization and token requests. It now also refuses a present `iss` that is
  not `oauth_client.issuer` (`OAUTH_PROVIDER_ISSUER`, default `base_url`), and a flow it started
  that is older than `pending_flow_ttl` or completed by a different signed-in person. An
  unreachable token endpoint is a 502 instead of an uncaught connection error. Its 403 and 502
  responses keep their status and message. A session seeded with only the legacy keys still
  completes.
- **Adoption:** none for sign-in. Once the identity provider sends RFC 9207 `iss`, set
  `OAUTH_AUTHORIZATION_RESPONSE_ISS=required` (or `advertised`). To connect to another
  server, add its entry and routes; see
  [docs/oauth-authorization-servers.md](docs/oauth-authorization-servers.md). No migration.

## v0.25.0 - 2026-10-12

### Application-requested admission invitations

- `BWH\Auth\OAuth\Invitations\ApplicationInvitations` asks the identity provider to create,
  resend or revoke an admission invitation to this application's own sign-in client, with no
  roles, on behalf of a person the application has already authorized. The container binds it to
  `ApplicationInvitationClient`, which authenticates with a client credentials token for
  `bherila-auth.oauth_client` carrying exactly `invitations:admit` (cached encrypted until shortly
  before expiry) and an RS256 actor assertion over the exact URL and body bytes sent.
- Results are `IssuedInvitation` (`id`, `status`, `expiresAt`, `emailSent`, and `link()`, which
  is kept outside the object's state so no serialization or dump discloses it) and
  `RevokedInvitation`. Every failure is a typed `ApplicationInvitationException` subclass carrying
  an `ApplicationInvitationError` code: one per provider error, plus `not_configured`,
  `token_refused`, `unavailable` and `invalid_response`. No failure's message or stack trace
  carries a credential, the address, the link or a provider body.
- `BWH\Auth\Testing\FakeApplicationInvitations::swap()` replaces the client in application tests
  with an in-memory provider that records calls and takes scripted responses and refusals.
- New settings under `bherila-auth.application_invitations`: `issuer`, `key_id`,
  `private_key_path` or `private_key`, `private_key_passphrase`, `timeout_seconds` and
  `token_cache_store`. Nothing is called until an application calls the client. See
  [docs/application-invitations.md](docs/application-invitations.md).
- **Adoption:** the provider must be upgraded first and must enable the application (its key id
  and public key, the client credentials grant on the sign-in client, and the application listed
  for invitations). Generate a key pair used for nothing else. No migration.

## v0.24.4 - 2026-10-12

- Dynamic client registration accepts `token_endpoint_auth_method` values of
  `client_secret_post` and `client_secret_basic`, which the agent preset's metadata already
  advertised. The client is still registered public with no secret, and the response states
  `none` (RFC 7591 §3.2.1). Clients built on the MCP SDKs, including Claude's hosted
  connectors, request `client_secret_post` by default and were refused with
  `invalid_client_metadata`; they now register and complete the PKCE flow. Any other method
  is still refused.
- A registration refusal's `error_description` names the metadata fields at fault, for
  example `Client metadata is invalid: token_endpoint_auth_method.`, without echoing their
  values. No adoption step is needed.

## v0.24.3 - 2026-10-12

- Provider identity enforcement no longer refuses with `temporarily_unavailable` when its
  cache store reports an identical rewrite as a failed write. The database cache store does
  this on MySQL and MariaDB, where an upsert that changes nothing affects no rows. Two fresh
  checks in one request within the same second hit it, which is what an OAuth consent does:
  the session middleware checks, then token issuance checks again. A `false` from the store
  now refuses only when reading the key back does not return the observation just written.
  No adoption step is needed. An application that moved its identity cache to another store
  as a workaround can keep it.

## v0.24.2 - 2026-10-12

- The delegated nonce migration checks for and creates its table on
  `bherila-auth.delegated_access.nonce_connection`, matching the nonce store. An existing
  table on the default connection no longer prevents creation on the configured connection.
- **Upgrade note:** an application using a non-default nonce connection should copy the
  corrected `2026_09_07_000000_create_delegated_access_nonces.php` migration, or republish it
  with `php artisan vendor:publish --tag=bherila-auth-delegated-access-migrations --force`.
  If the original migration has already been recorded as run, add a new application migration
  that performs the same idempotent creation on the configured connection. Let the
  application's reviewed deployment run that migration; updating the package alone does not
  create the missing table. Moving active nonce storage also requires carrying unexpired
  nonce records forward or waiting for the replay window to expire.
- All shipped migration directories pass Pint with the default Laravel preset. The
  development dependency and `composer lint:migrations` CI check keep future migrations
  clean when an application copies or publishes them. Formatting changes have no database
  effect and do not require rerunning a migration.
- `RELEASING.md` documents version choice, migration adoption, providers-first contract
  upgrades with confirmation UI verification, cascade revision changes, signed tags,
  changelog release notes, and Packagist confirmation. The automated release workflow
  now uses the same version-specific CHANGELOG notes.

## v0.24.1 - 2026-10-11

- Refresh tokens retain their validated OAuth client id, so deleting an app revokes its refresh
  credentials even after expired access-token rows have been purged. Publish and run
  `2026_10_11_120000_add_client_id_to_oauth_refresh_tokens` before purging more access-token rows.
  It backfills linked records on the Passport connection and preserves application-owned columns;
  already orphaned records without a client association cannot be recovered and must be revoked
  separately. Unmigrated schemas and nullable legacy associations keep linked-access revocation.

## v0.24.0 - 2026-10-11

### Removal effects in the delegated access contract

- A reported editable membership may carry `removal_effects` (`{kind, label, count}`, up to 8) and a
  provisioned state's `access` may carry `removal_notice`, so a provider can show what a removal or a
  dropped membership also takes before the actor confirms. Additive: contract version 3 is unchanged,
  and applications that send neither are unaffected.
- The revision must cover what the effects stand for, read from one snapshot with the cascade rules'
  version in it. `assertDelegatedRemovalEffectsAreInTheRevision($actor, $target, $swap, $disclosed)`
  checks stale removal and membership-drop refusals; its unreleased `$remaining` parameter is removed.
  `assertDelegatedWriteTakesExactlyWhatItDisclosed($actor, $target, $write, $disclosed, $expected)`
  checks the exact records after one fresh `remove`, `drop` or `role` write per separately seeded
  target. A role change leaves dependent records unchanged. Each helper needs only one disclosing
  membership.
- One state carries at most 100 effect entries (`MAX_REMOVAL_EFFECTS_PER_STATE`), so every valid state
  fits `MAX_RESPONSE_BYTES`. Labels and the notice must contain something visible beyond
  default-ignorable characters and bare combining marks.
- A provider shows effects per membership and never sums them; role changes and clearing the
  administrator flag cascade nothing through this contract; a stored receipt is an outcome, never a
  new confirmation.
- **The revision now covers the actor's reach, not only the subject's records**: a workspace the actor
  gains or loses, or whether it may change the administrator flag, changes it. This applies to every
  workspace adapter, disclosing or not. `assertDelegatedRevisionCoversTheActorsReach($actor, $target, $widen)`
  checks it; an adapter whose revision hashes only the subject's rows fails it.
- **Upgrade order:** providers before applications. An older provider refuses a state carrying either
  field (`invalid_response`), so it never shows a confirmation without the disclosure. An application
  emits them only once the provider's confirmations show them, and changes its cascade-rules version
  in that deploy.

## v0.23.2 - 2026-10-10

- `OAuthCredentialOwners::revokeAllForOwnerId($id)` revokes an account's codes, access and refresh
  tokens by id, for an owner the application can no longer load (removed, or hidden from the default
  query by a soft delete done outside the model). Such an owner is already refused at every use when a
  `CredentialOwnerPolicy` is bound; revoking makes it durable if the row comes back. `revokeAll($owner)`
  is unchanged and now delegates to it.
- `AssertsAgentOAuthContract::assertOmittedResourceConnection()`, named in the v0.23.1 upgrade note,
  ships in this release.

## v0.23.1 - 2026-10-10

### A client that omits `resource` gets the endpoint its scopes belong to

- With several resources and `assume_omitted_resource`, an authorization request without `resource` was
  always bound to the assumed default, so a connector that never sends RFC 8707 parameters but asks for
  an MCP connection scope was refused (`invalid_scope`). It is now bound to the default when its scopes
  fit, otherwise to the first configured resource whose ceiling admits them (list a canonical endpoint
  before its aliases).
- Under the same assumption, an exchange or refresh that omits `resource` is for the resource its grant
  was made for, instead of the default. Strict mode (no assumption) still requires the parameter.
- **Upgrade note:** an application whose own code or refresh-token repositories check the requested
  resource must call `OAuthResourceIndicator::exchangeResource($request, $storedResource)` instead of
  `requestResource($request)`; otherwise the authorization binds to the right resource but the exchange
  fails with `invalid_grant`. `AssertsAgentOAuthContract::assertOmittedResourceConnection()` tests the
  whole flow.

## v0.23.0 - 2026-10-10

### Upgrade notes for 0.23.0

- **No configuration change, no behaviour change for resources.** Without `oauth_server.resources`,
  `oauth_server.resource` is the single protected resource as before; existing tokens keep their
  binding and keep working, including MCP connectors using REST-bound tokens.
- **Adopting per-endpoint resources** (`oauth_server.resources`, `ExpectOAuthResource:<name>`):
  existing tokens are bound to the old single resource, which becomes the `rest` resource if it keeps
  its URL. MCP connectors must authorize again once to get MCP-bound tokens. Tell users of connectors
  before switching.
- **Provider identity enforcement** stays off until `BHERILA_AUTH_PROVIDER_IDENTITY_ENABLED=true`.
  Before enabling it: publish and run the package migrations (stamp columns on the Passport tables),
  call `ProviderSession::establish()` in the login callback, add `RequireActiveProviderSession`, and
  use a lock-capable shared cache store. Credentials issued before enforcement are refused once it is
  on: connectors authorize again once.
- **The agent profile now ignores Passport's transient-token cookie** (`laravel_token`) and refuses
  `POST /oauth/token/refresh`. Applications that relied on that cookie for first-party API calls must
  use the session or a bearer token instead.

### Several protected resources, each its own audience

- `oauth_server.resources` declares several protected resources (for example REST at `/api/v1` and MCP
  at `/api/v1/mcp`, plus aliases), each with its own RFC 9728 document at its path-inserted URL naming
  exactly that resource, and its own scope ceiling. A scope may be listed under several resources.
- `assume_omitted_resource` may name the resource an omitted `resource` binds to.
- A request naming several resources is refused (`invalid_target`).
- `ExpectOAuthResource:<name>` sets a route's audience; an endpoint and its alias are separate audiences.
- `OAuthProtectedResource::unauthenticated($request)` builds a route's 401 challenge from configuration,
  and `AssertsAgentOAuthContract::assertProtectedResourceChallenge()` follows it as a strict client does.
- The consent step no longer assumes the default resource for a code requested for another one.

### Credential-owner policy (opt-in)

- `CredentialOwnerPolicy::mayHoldCredentials()`, bound by the application, is consulted when every
  authorization code, access token and refresh token is issued, exchanged, refreshed and used. A
  refused refresh does not consume the refresh token; issuance to a refused account answers 403
  `access_denied`.
- `OAuthCredentialOwners::revokeAll($owner)` revokes an account's codes, access and refresh tokens, for
  a durable boundary when the application disables it.
- Requires the package migration `add_provider_identity_to_oauth_credentials` (refresh-token owner
  column) before binding the policy.

### CORS for OAuth machine endpoints

- `oauth_server.cors.allowed_origins` gives listed browser origins CORS (with preflights) on discovery,
  registration and the token endpoint; other origins get no CORS headers. Off when the list is empty.

### Provider identity enforcement for browser sessions (opt-in)

- New `provider_identity` configuration section, off by default
  (`BHERILA_AUTH_PROVIDER_IDENTITY_ENABLED`).
- `ProviderIdentityPolicy` decides whether a provider identity may still act through a credential
  established at a given generation, independent of the credential type. Every credential of one
  person shares one status observation per freshness window (a configurable cache store), and a
  credential keeps the observation's time rather than "now", so sharing never extends freshness.
  A newer generation still ends an older credential; it is never adopted.
- `ProviderSession::establish()` wraps `remember()` for the login callback: with enforcement on, a
  login whose generation cannot be remembered is undone and reported as unavailable; with it off,
  the baseline is still remembered when available, so enabling enforcement later does not end
  every session at once.
- `RequireActiveProviderSession` middleware ends a browser session whose identity was disabled,
  deleted, reset or ungranted: log out, invalidate, new CSRF token, then a redirect
  (`expired_redirect_route`) or a JSON 401. An unavailable provider answers a retryable 503 and
  keeps the session. Unsafe methods always check freshly. Only stateful guards are checked.
- `ProviderBindingResolver` (default `ColumnProviderBindingResolver`, columns from configuration)
  says where an account's provider binding lives. Unbound accounts are left to the application's
  login policy; an incomplete binding or one naming another provider is refused, never treated as
  unbound.
- `ProviderSession::assertActive()` now goes through the shared policy; its behaviour for a single
  session is unchanged.

### Provider identity enforcement for OAuth credentials (opt-in, same switch)

- Authorization codes and access tokens record the provider subject and generation they were
  authorized under (new nullable columns, migration `add_provider_identity_to_oauth_credentials`);
  exchanged and refreshed tokens inherit the stamp instead of fetching a new generation.
- Bearer use is refused when the identity ended (401) and answers a retryable 503 when the provider
  is unavailable; refresh checks freshly and never consumes the refresh token during an outage.
- Credentials issued before enforcement have no stamp and are refused once it is enabled: connectors
  authorize again once.
- `ProviderIdentityTokens::verifyUser()` for a fresh check before privileged operations.
- `ProviderSessionExpired` and `ProviderStatusUnavailable` render as 401 and 503 when uncaught.
- The agent profile refuses Passport's transient-token cookie route.

### Identity tombstone consumer (opt-in)

- New `bherila-auth:consume-identity-tombstones {--limit=} {--max-pages=4}` reads the identity
  provider's pending deletion tombstone feed with the `oauth_client` credential, hands each
  tombstone to the application's `BWH\Auth\OAuth\Lifecycle\IdentityTombstoneHandler`, and
  acknowledges it only after the handler returns (its local deletion has committed). A handler
  failure leaves that tombstone unacknowledged and records it in a retry table, so it is retried
  first on every later run; the run continues, and the command exits non-zero.
  The cursor advances only after a whole page is recorded and is kept per provider/client; a lease
  in the cursor table (`lease_seconds`, default 900) keeps runs from overlapping, renewed before
  each handler call so that at least `handler_budget_seconds` (default 300) remain. Output and
  logs carry counts and tombstone ids, never subjects. See [docs/identity-tombstones.md](docs/identity-tombstones.md).
- Requests are paced to `requests_per_minute` (default 30) so a run leaves half of the provider's
  shared 60-a-minute reconciliation allowance to session status checks; pages default to 25.
- New `identity_tombstones` config section (`connection`, `table`, `retry_table`, `lease_seconds`,
  `handler_budget_seconds`, `page_limit`, `requests_per_minute`) and
  a separately published migration group, `bherila-auth-identity-tombstone-migrations`, for the
  cursor and retry tables.
- **Nothing changes until an application binds the handler**, publishes the migration and
  schedules the command.

### Shared reconciliation transport

- `ProviderIdentityStatusClient` now sends through an internal transport shared with the tombstone
  client. Its constructor, request, validation and exception messages are unchanged.

## v0.22.1 - 2026-10-10

### Personal API tokens may carry MCP connection scopes (opt-in)

- New `oauth_server.credentials.personal_token_connection_scopes` (default `[]`, off) names the
  connection scopes (`resource_required_scopes` entries, such as `mcp:use`) a personal API token
  may carry, for agent clients that reach an MCP endpoint only with a static bearer key. A listed
  scope is offered only if it is also in the scope catalog and not in `credentials.excluded_scopes`,
  and only to personal tokens, never to OAuth apps.
- New `oauth_server.credentials.personal_token_connection_max_lifetime` (default `P30D`) caps the
  lifetime of any token carrying a connection scope once the opt-in is on; a longer offered lifetime
  is refused with 422, and an invalid value offers no connection scope.
- Such a token is resource-bound like every personal token and accepted only on routes marked with
  `ExpectOAuthResource`. When opted in, the credentials index adds `token_connection_scopes`,
  `connection_token_lifetimes` and a per-token `connection` flag. `ApiCredentialService` gains
  `connectionScopes()`, `connectionScopesEnabled()`, `connectionLifetimes()`, `tokenScopes()` and
  `carriesConnectionScope()`; `ConfiguredGrantableScopes` gains static `catalog()` and
  `excludedScopes()`.
- **Tradeoff:** a long-lived static key with connection rights and no per-client consent screen.
  Removing a scope from the list stops new tokens, not issued ones. See the README.
- **With the default configuration nothing changes:** the same index, the same refusals and the
  same issued tokens.

## v0.22.0 - 2026-10-10

### Delegated access contract versions 1 and 2 removed (breaking)

- `DelegatedContract` speaks contract version 3 only. `DelegatedContract::VERSION_1` and
  `VERSION_2` are removed, with every version 1 and 2 request field, capability, state and access
  validator. `request()` and `response()` now default to `VERSION_3`; any other version is
  `unsupported_contract_version` (500).
- **Applications already on version 3 need no change.** The endpoint, the adapter interface and
  `AssertsDelegatedAccessAdapter` are unchanged. The provider drops its version 1 and 2 path:
  every call passing `VERSION_1` or `VERSION_2`, or relying on the old `VERSION_1` default, must
  pass `VERSION_3` or nothing.

### Receipts migration uses the receipt connection

- The receipts migration now checks for and creates its table on
  `bherila-auth.delegated_access.receipt_connection` rather than the default connection, which is
  where `DatabaseReceiptStore` reads and writes it. Applications that already copied this fix into
  their published migration need nothing; others with a separate receipt connection should create
  the table there.

## v0.21.0 - 2026-10-10

### Delegated access contract version 3 (breaking)

**The endpoint now serves contract version 3 only.** A request in version 1 or 2 is refused with
`invalid_request` (422), and adapter answers are validated as version 3. This is a coordinated
upgrade: every application serving the endpoint upgrades and implements the additions below in one
release, then the provider switches that application to version 3. A provider still on version 2
can no longer reach an upgraded application.

- **Search.** `subjects` and `workspaces` take an optional `query` (2 to 100 characters), matched
  case-insensitively on the label and email within the actor's scope, with the same cursor
  pagination. `DelegatedCursor::encode()` takes the query as a fourth argument and `after()` refuses
  a cursor from another search with `invalid_cursor`, now also `DelegatedRefusal::INVALID_CURSOR`.
- **Removal.** A new `remove` operation (`subject`, `expected_revision`, `operation_id`) strips the
  actor's whole projection, the application administrator flag included, keeps the account, its
  history and memberships outside the actor's view, refuses rather than removes part of it, and
  keeps the revision when there is nothing to remove. The endpoint refuses to send a removal answer
  that leaves anything in the projection. It is a write: `DELEGATED_ACCESS_WRITES_ENABLED` gates it.
- **`allowed_edits.remove`** (required boolean in every version 3 state): whether a removal by this
  actor would succeed now, a no-op included. False for an unprovisioned subject and whenever the
  removal would be refused; the contract refuses one offered over a protected membership or an
  administrator flag the actor may not change, and the conformance trait checks it both ways.
- **Metadata.** A state and each `subjects[]` listing entry may carry `provisioned_at`,
  `first_sign_in_at` and `last_seen_at` (ISO-8601 or null), and a workspace role a `description`.
- **Operation ids and receipts.** `update` and `remove` require an `operation_id` (32 to 64
  characters of `[A-Za-z0-9_-]`, case-sensitive, never the assertion `jti`). The endpoint claims each
  write in the new `bherila_auth_delegated_receipts` table (keyed by a digest of the id, so a
  case-insensitive collation cannot merge two ids) before the adapter runs, answers a repeat from the
  stored receipt without calling the adapter, refuses the same id on a different request with
  `invalid_request`, and answers a write still being decided with `operation_in_progress` (503). A
  claim left unfinished (a request that died mid-write) stops blocking after ten minutes
  (`DatabaseReceiptStore::PENDING_LEASE_SECONDS`): a repeat of the same request then claims it again
  and the adapter's revision check decides afresh. The
  new `receipt` operation returns the stored outcome or `unknown`. **Publish and run the
  `bherila-auth-delegated-access-migrations` again before upgrading**: writes are refused with
  `receipt_storage_unavailable` until the table exists. `DELEGATED_ACCESS_RECEIPT_CONNECTION`
  (defaulting to the nonce connection) chooses its connection.
- `bherila-auth:prune-delegated-nonces` also deletes receipts older than 30 days, when the receipts
  table is installed (it still succeeds without it); schedule it daily.
- `DelegatedRequestContext` carries the write's `operationId`.
- `ApplicationAccessAdapter::handle()` keeps its signature; it now receives `remove` and searches.
- `AssertsDelegatedAccessAdapter` drives version 3 and adds
  `assertDelegatedSearchStaysInScope()`, `assertDelegatedRemoveStripsOnlyTheManagedProjection()`,
  `assertDelegatedRemoveRefusedWithoutPartialChange()`, `assertDelegatedMetadataIsWellFormed()` and
  `assertDelegatedReceiptsReplayThroughTheEndpoint()`, which goes through the real route.

### Provider-side builders

- `DelegatedContract::VERSION_3`: `request()` and `response()` build and validate every version 3
  message, `receipt()` validates a receipt for the write it was asked about, and
  `operationId()`, `validOperationId()` and `validQuery()` are new.
- **Deprecated:** `DelegatedContract::VERSION_1` and `VERSION_2`, and the version 1 and 2 paths of
  `request()` and `response()`. They remain only so a provider can talk to applications that have
  not upgraded during the cutover, and are removed in the next release.
- `adapterAnswer()` now wraps and validates a version 3 answer.

## v0.20.0 - 2026-10-09

### Delegated access: account-only applications

- A version 2 `capabilities` response may advertise `workspace_roles: []`. The application is then
  account-only: accounts, the application administrator flag and provisioning, no workspaces. Every
  access value it sends or accepts carries `workspaces: []`. Workspace applications, their
  capabilities and their adapters are unchanged; a provider on an earlier release refuses the empty
  list as `invalid_response`. The README explains why the empty list, not a new flag, is the signal.
- `DelegatedContract::accountOnly()` says whether a capabilities response describes one, and
  `fitsCapabilities()` checks that an answer reports no memberships, offers no workspace edits and
  lists no workspaces for it.
- `DelegatedContract::rolesAreAdvertised()` now accepts an access value without memberships when no
  roles are advertised, and still refuses one whose capabilities carry no `workspace_roles` list.
- `AssertsDelegatedAccessAdapter` runs against an account-only adapter: the membership checks
  return rather than skip, any membership must be refused, and every answer must fit the
  capabilities. `assertDelegatedActorRefusedEverywhere()`'s workspace argument is optional for it.

## v0.19.0 - 2026-10-08

### Delegated access: issuer binding, request context, a write switch and normative update semantics

- The actor assertion's issuer must now be the sign-in provider (`oauth_client.base_url`, a
  trailing slash aside), or every request is refused with `invalid_verifier_configuration`. A
  subject is only meaningful in the namespace it was issued in. **Check `DELEGATED_ACCESS_ISSUER`
  against `oauth_client.base_url` before upgrading.**
- `DELEGATED_ACCESS_WRITES_ENABLED` (default `false`): until it is set, `update` is refused with
  `not_authorized` before the adapter. **Deployments accepting writes today must set it.**
- `DelegatedRequestContext` (issuer, subject, application, `jti`, operation) is bound in the
  container for the adapter's call, so application audit can correlate with the provider's.
- `DelegatedRefusal` names the refusal outcomes and their statuses, adding `protected_membership`
  and `role_not_grantable` (both 403).
- `DelegatedContract::adapterAnswer()` wraps and validates an adapter's version 2 answer exactly as
  the endpoint does (exact top-level and page-entry keys, then `response()`).
- The README states the update semantics every adapter owes, and
  `BWH\Auth\Testing\AssertsDelegatedAccessAdapter` checks them against an application's adapter.

## v0.18.0 - 2026-10-08

### Person-registered clients are held to their stored scope ceiling

- `EnforceOAuthResourceIndicator` now refuses an authorization request beyond a client's stored scopes
  (`invalid_scope`, before consent) for **any** client with a stored ceiling, not only
  self-registered ones. Apps that a person or the application registers with chosen permissions
  can no longer ask for more at the consent screen. Passport already dropped those scopes from
  the token, but the person was shown them and asked to approve them.
- Clients without stored scopes are unchanged. Self-registered clients without stored scopes
  still fail closed.

### Trusted proxies limited to Cloudflare's published ranges

- `BWH\Auth\Http\TrustedProxies` and the opt-in `bherila-auth.trusted_proxies` config
  (`BHERILA_AUTH_TRUSTED_PROXIES=true`, `TRUSTED_PROXIES`). When applied, X-Forwarded-For and its
  scheme are honoured only from the configured proxies, never the forwarded port or host:
  - `cloudflare` (the default), Cloudflare's published IPv4/IPv6 ranges;
  - an explicit list;
  - `*`, only where a firewall admits the proxy alone;
  - empty, to trust nothing.

  The client is the address the edge appended. A direct connection's forged headers are ignored.
  Off by default, so upgrading changes nothing.
- `bherila-auth:check-cloudflare-ranges` compares the trusted ranges with Cloudflare's published
  list and exits non-zero on drift. Run it from a scheduled CI job: a stale list fails quietly back
  into shared per-edge rate-limit budgets.

### Credential service: OAuth apps and personal API tokens

- `BWH\Auth\OAuth\Credentials\ApiCredentialService` and opt-in session routes
  (`oauth_server.credentials.enabled`, under `credentials.prefix`) for a person's own:
  - **personal API tokens:** chosen scopes, a lifetime from `credentials.token_lifetimes` (ISO-8601
    durations, so `PT4H` gives a short quick-setup token), and resource-bound;
  - **OAuth apps:** exact HTTPS or loopback redirects, public or confidential, created with their
    owner so they're never first-party, with a scope ceiling enforced at consent.
- **Secrets** are returned once in a no-store JSON body. Nothing is flashed or stored readable.
- **Issuance** answers to the OAuth server's kill switch; listing and revocation stay available.
- **Deleting an app** revokes its access and refresh tokens, on Passport's own connection.
- **Contracts the application can bind:**
  - `CredentialOwnerResolver`, the model that owns credentials (default: the user, or
    `credentials.owner_model`);
  - `GrantableScopes`, the scopes on offer (default: the catalog minus MCP-connection scopes and
    `credentials.excluded_scopes`). Bind your registry's REST scopes so no credential is offered a
    scope nothing uses.
- Personal tokens are told apart by owner and name, and a personal-access client is created only
  when none exists, so it never displaces another caller's.

### Operations tooling for the agent preset

- `bherila-auth:prune-dynamic-clients` (`--days`, `--pretend`) removes self-registered clients that
  are unused past `dynamic_clients.retention_days` (default 30), with their tokens and codes.
  - It keeps any client with a live access or refresh token.
  - It never touches person-registered clients.
  - It defers when a live refresh token can't be attributed to a client.
  - Schedule it daily.
- `BWH\Auth\Testing\AssertsAgentOAuthContract` lets an application check the agent-API OAuth
  contract against its own routes:
  - discovery;
  - a self-registered client completing PKCE with no `resource`;
  - tokens bound to the configured resource;
  - a protected route;
  - refresh.
- Keys and migrations: use Passport's `passport:keys`, and publish `bherila-auth-migrations` for the
  resource and registration columns.

### Agent API preset

- `BWH\Auth\OAuth\Server\AgentOAuthServer` gives the agent-API authorization-server profile in one
  call: `config()` for the `oauth_server` block, `passportMiddleware()`, and `routes()` for the
  discovery documents and self-registration.
- **What the profile sets:**
  - RFC 8707 binding to `APP_URL/api/v1`, with an omitted `resource` taken as that resource;
  - S256 PKCE for every client;
  - public-only self-registration;
  - `none`, `client_secret_basic` and `client_secret_post` advertised.
- Every URL comes from the application URL, so forks need no host-specific settings.

## v0.17.0 - 2026-10-08

### Opt in to binding credentials whose request omits `resource`

- `oauth_server.assume_omitted_resource` (`OAUTH_ASSUME_OMITTED_RESOURCE`, default `false`). When
  enabled, an authorization, token or refresh request that omits RFC 8707 `resource` is treated as
  naming the one configured resource, so its code, access token and refresh token are
  audience-bound to it. Generic OAuth clients that never send the parameter then receive
  credentials the application's `ExpectOAuthResource` routes accept, instead of an `invalid_target`
  refusal or an unbound token those routes reject. A different explicit resource is still
  refused at every boundary.
- With the option on, an unbound authorization code or refresh token issued before it was enabled
  can no longer be exchanged, because the request now names a resource the credential lacks; those
  clients authorize again.
- `OAuthResourceIndicator::assumesOmittedResource()` and `requestNamesResource()`;
  `requestResource()` returns the configured resource for an omitted parameter when the option is
  on.

## v0.16.0 - 2026-09-15

### Distinguish rejected tokens from introspection outages

- Active token contexts that are malformed, expired, not yet valid, or do not match the
  configured issuer/resource/audience now throw `OAuthTokenValidationException`. Resource
  servers can map that exception to 401 `invalid_token`, while mapping the parent
  `OAuthIntrospectionException` to a retryable 503 for configuration, transport, provider,
  and response-envelope failures.
- `OAuthTokenValidationException` extends `OAuthIntrospectionException`, preserving existing
  broad exception catches. Tokens reported `active: false` continue to return an inactive
  result without claims.

## v0.15.0 - 2026-09-14

### Serve the delegated access endpoint from the package

- `POST /application-access` (contract version 2) is served by `DelegatedAccessController` once an
  application binds `BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter`. The route is absent
  without a binding and answers 404 until `DELEGATED_ACCESS_ENABLED`. Body bound, bearer,
  verification, nonce consumption, version and application checks, and response validation are
  the package's; the adapter decides authorization and returns the operation's fields.
- `DelegatedAccessSettings` reads `bherila-auth.delegated_access` (`DELEGATED_ACCESS_*` and an
  explicit `OAUTH_PROVIDER`). `NonceStore` defaults to `DatabaseNonceStore` on the configured
  connection. Requests are limited to 120/min per IP once enabled (429 `rate_limited`); a
  disabled endpoint answers 404 without counting. Answers must carry exactly the operation's
  top-level fields and encode within `MAX_RESPONSE_BYTES`, or they are reported and never sent.
  The `Bearer` scheme is matched case-insensitively.
- `DelegatedCursor` (encrypted keyset cursors within the 512-byte bound), `PendingAccount`
  (placeholder contact details for provisioned accounts), and the
  `bherila-auth:prune-delegated-nonces` command.

## v0.14.0 - 2026-09-14

### Delegated access contract version 2

- `DelegatedContract::request()` and `response()` take the agreed contract version as an optional
  last argument; the default is version 1, validated exactly as before. Version 2 carries
  application-defined workspace roles (`capabilities.controls.workspace_roles`), per-membership
  `editable` flags, a `provision` allowed edit, and provisioning through an `update` whose
  `expected_revision` is `null`, optionally with a `display_name`. `advertisedRoleIds()` and
  `rolesAreAdvertised()` let a provider check an access value against the roles an application
  advertised. An unsupported version is refused as a configuration error. See the README (#42).
## v0.13.0 - 2026-09-08

### Verify provider browser sessions against credential generation

- Opt-in `ProviderSession` and `ProviderIdentityStatusClient` under `BWH\Auth\OAuth\Session`
  implement the consumer side of the Auth Manager identity-status contract (version 1).
  `OAuthIdentity` gains an optional `credentialVersion` preserved from the login identity
  response; `ProviderSession::remember()` binds it once per login and
  `ProviderSession::assertActive()` re-verifies liveness and generation against the
  provider's `POST /api/reconciliation/identity-status` with a strict five-minute freshness
  bound, always fresh for privileged writes. Inactive status, a changed generation, a changed
  binding or a changed provider/client context throws `ProviderSessionExpired`; transport,
  protocol and size/deadline failures throw `ProviderStatusUnavailable` and never authorize.
- The status endpoint is authenticated by the application's client credential, not by the
  person, so it carries no profile data. `status()` returns a `ProviderIdentityStatus`
  (subject and generation only) and `assertActive()` returns the login-time identity; a
  status response's `name`/`email` are never read. Refresh projections from the
  bearer-authenticated login response at sign-in.
  See `docs/provider-session-verification.md`.

### Extract delegated application access verification for consumers

- `BWH\Auth\OAuth\DelegatedAccess` adds the shared `DelegatedActorAssertionVerifier`,
  `DelegatedContract` validator, `DatabaseNonceStore` with its opt-in migration, and
  `DelegatedAccessException`, so consuming applications can host provider-driven access
  management without copying provider code. Verification pins RS256 keys, canonical issuer,
  exact endpoint audience, application, method, body digest and a short lifetime; nonces are
  consumed by atomic unique insert and expiry is re-checked after consumption. There is no
  cache-backed nonce store. The returned actor subject still requires consumer-owned
  authorization.

### Return inactive results for invalid introspected token contexts

- Remote introspection now returns an inactive result, rather than reporting the
  authorization server unavailable, for a well-formed active response whose issuer,
  resource or audience does not match, whose token is expired, or whose not-before lies in
  the future. Malformed responses, configuration, network and client-authentication failures
  still throw.

## v0.12.2 - 2026-09-05

### Accept fractional NumericDate timestamps during introspection

- Remote introspection now accepts fractional `exp`, `iat`, and `nbf` claims and
  floors them to whole seconds. RFC 7519 defines NumericDate as a JSON numeric
  value and states that non-integer values can be represented, so rejecting them
  made the resource server dependent on every authorization server it talks to
  emitting integers -- including v0.12.1's own producer fix. A resource server
  pointed at a stock Passport authorization server rejected every live token and
  reported the authorization server as unavailable.
- The direction of that rounding is a security property. `exp` and `iat` floor, so
  a token never outlives the instant it was given. `nbf` ceils: flooring an `nbf`
  of `time() + 0.75` yields exactly `time()`, and the not-before check rejects only
  `nbf > now`, so the token would have been honoured up to a second before it
  became valid.
- The introspection endpoint applies the same directions when publishing claims,
  so it never advertises a token as valid earlier than the instant it was issued
  for, and both sides derive the same whole second.
- Malformed, non-finite, and out-of-range values are still rejected, and the
  exclusive 64-bit bounds are unchanged. Values at or above 2 ** 53 are already
  integral in a double, so neither rounding direction can push an in-range value
  past those bounds.

## v0.12.1 - 2026-09-04

### OAuth introspection timestamp interoperability

- Normalized the introspection response's `exp`, `iat`, and `nbf` claims to integer
  NumericDate wire values. Passport emits fractional timestamps, which RFC 7662
  consumers that decode these claims as integers rejected outright.
- Remote introspection accepts integers and finite integral JSON floats, and rejects
  fractional, string, non-finite, and out-of-range values. Decoding uses
  `JSON_BIGINT_AS_STRING` so oversized integer literals cannot be silently accepted.
- Both magnitude bounds are exclusive on 64-bit builds: an out-of-range literal such
  as `-9223372036854775809.0` has no double representation and rounds onto exactly
  `PHP_INT_MIN`, which an inclusive lower bound would have accepted as a valid
  timestamp. A 32-bit integer range is represented exactly by a double, so those
  bounds remain inclusive.

## v0.12.0 - 2026-09-04

### Separate authorization and resource servers

- Added opt-in RFC 7662 introspection backed by Passport's signature, expiry,
  revocation, issuer, audience, and stored resource checks.
- Introspection requires HTTP Basic credentials for a confidential resource server,
  stores only a password hash server-side, and pins each configured credential to
  one exact resource.
- Added a remote introspection client that defensively validates active issuer,
  audience, resource, scope, and temporal claims without positively caching results.
- Made the three resource-aware Passport repository implementations extensible so
  authorization-server applications can compose additional account and grant policy
  without replacing RFC 8707 enforcement.

## v0.11.0 - 2026-09-04

### OAuth/MCP authorization-server foundation

- Added opt-in Passport repositories and a JWT access-token entity that carry one
  configured protected-resource URI from authorization request and consent state through
  authorization codes, access/refresh token exchange, and refresh rotation.
- Resource-bound access tokens carry the protected resource in `aud` and `resource`, and
  resource-server validation checks the stored binding, signed audience, configured issuer,
  route-declared expected resource, revocation state, and expiry before Passport
  authenticates the bearer. Bound tokens fail closed on unmarked Passport routes.
- Disabling new authorization/token issuance no longer removes audience enforcement from
  previously issued resource-bound access tokens; ordinary unbound Passport token behavior
  remains compatible on unmarked routes while the opt-in server is disabled. Unbound or
  incompletely bound tokens still fail closed wherever a route expects a resource.
- Added the reusable RFC 9728 protected-resource metadata/challenge helper, including
  `resource_metadata` and scope-bearing 401/403 `WWW-Authenticate` responses.
- Added opt-in RFC 9207 authorization-response issuer decoration; the metadata flag is
  emitted only when the corresponding middleware is enabled.
- DCR metadata is advertised only when an endpoint is configured. Public clients accept
  native or hosted/web authorization-code + refresh-token profiles with `none` token
  authentication, never receive a reusable secret, and retain explicit registered scope
  limits; loopback redirects remain native-only.
- Added a safe, idempotent Passport metadata/resource-column migration and documented
  consumer migration steps.
- Refresh tokens now persist their resource binding directly, so a valid longer-lived
  refresh token remains usable after Passport purges its expired access-token row.
- Metadata controller routes now fail closed with a non-cacheable 404 while the opt-in
  OAuth server is disabled, so accidentally routed discovery endpoints cannot advertise
  an inactive server.
- Added `EnsureOAuthServerEnabled` for application-owned Passport authorization/token
  routes, so disabling the opt-in server can stop new issuance and refresh processing
  instead of hiding only package metadata and registration routes.
- Resource URI identity now preserves a configured trailing slash, and the protected
  resource helper derives the RFC 9728 path-based well-known metadata URL when no override
  is configured.
- Dynamic registrations now persist the configured scope catalog when the request omits
  `scope`; legacy dynamic clients without a stored scope fail closed rather than becoming
  implicitly unrestricted.
- Dynamic registration validates the bounded raw JSON document so Laravel's global empty-
  string normalization cannot turn an explicitly empty `scope` into an omitted scope and
  accidentally register the server catalog instead.
- Enabling the resource-aware Passport binding requires legacy Passport bearer tokens to
  be reissued because they do not carry the package's issuer claim.
- Protected routes accepting bound credentials must put `ExpectOAuthResource` before
  Passport authentication (or set the same request expectation before direct validation).
- Authorization resource state requires Laravel's default cache to persist across
  requests and be shared by every authorization-server node; the request-local `array`
  store is unsupported for this flow and causes issuance to fail closed.
- Authorization and consent responses now carry `no-store`/`no-cache`; pre-validation
  errors redirect only to an active client's exact registered callback, including the
  sole registered callback when the optional `redirect_uri` is omitted.
- Registered scope ceilings accept supported array, JSON, and collection casts, and
  auth-code scope persistence avoids double-encoding cast model attributes. Access-token
  validation also normalizes collection-cast scopes before deciding whether a token must
  carry a protected-resource binding, including while new issuance is disabled.

### Deferred

- Client ID Metadata Documents are not advertised or fetched yet. URL-form client IDs
  require a Passport client-identity adapter and hardened SSRF-safe document retrieval;
  DCR remains available for compatibility. See [issue #30](https://github.com/bherila/auth-laravel/issues/30)
  for the focused follow-up design.

## v0.10.0 - 2026-09-04

Breaking: this release drops PHP 8.3 and Laravel 12. For a pre-1.0 package `^0.9`
resolves as `>=0.9.0 <0.10.0`, so shipping a platform drop as 0.9.x would upgrade
consumers into a package their runtime cannot load. Consumers move to `^0.10`
together with PHP 8.4+ and Laravel 13.

### Requirements

- **Requires PHP 8.4+ and Laravel 13.** Earlier releases advertised PHP 8.2 and
  Laravel 12 or 13, but `OAuthClient` used typed class constants (PHP 8.3+) and CI
  installed a single PHP 8.5 / Laravel 12 combination, so neither claim was true or
  tested. CI now runs the floor, the newest runtime, and `--prefer-lowest`.
- `web-auth/webauthn-lib` floor raised to `^5.3.5`, excluding the origin-validation
  advisory affecting 5.2.0–5.2.3 and the advisory fixed in 5.3.5. CI runs
  `composer audit`.

### Security

- `canLogin()` is rechecked immediately before `Auth::login()` on 2FA completion and
  before the post-reset auto-login, so an account disabled after a challenge was
  issued — or one that completes a password reset — no longer receives a session. The
  2FA attempt is consumed either way.
- `/api/change-password` and the authenticated passkey routes carry `RequireActiveUser`
  alongside `auth`.
- The fixed 2FA test code is off by default and now requires all three of: the setting,
  an allowed environment (`two_factor.test_code_environments`), and an `is_test`
  account. Previously either the setting or an `is_test` account sufficed, and the
  setting defaulted to on in every environment except `APP_ENV=production`.
- `POST /api/auth/forgot-password` goes through `PasswordBroker::sendResetLink()`,
  restoring the broker's recently-created-token throttle and timebox, which calling
  `createToken()` directly had bypassed.
- `POST /api/auth/two-factor/resend` refuses an expired attempt, which could previously
  mint a fresh code and expiry for itself indefinitely.
- `ClientIp::resolve()` returns null for an address that will not pack, instead of
  handing back a value that packs to null on write and reads as `ip_address IS NULL` in
  a throttle lookup — counting the failures of every request whose IP was unknown.

### Fixed

- Package config defaults are merged into a published `config/bherila-auth.php` key by
  key. A published config that predates a release no longer erases the nested defaults
  added since, which had left later keys reading as null.
- The `rp_id` migration targets `auth_passkeys` (it fell back to `webauthn_credentials`,
  a name nothing else uses) and skips cleanly when the table is missing or the column
  already exists.
- The package dispatches Laravel's `PasswordResetLinkSent` and `PasswordReset` events.
