# bherila/auth-laravel

Shared Laravel auth package for BWH applications.

Release procedure and upgrade requirements: [RELEASING.md](RELEASING.md).

The companion React components live in [`bherila/ui`](https://github.com/bherila/ui/tree/main/packages/auth).
Install and import them as `bwh-auth`.

Includes:

- OAuth 2.0 authorization-code client mechanics with PKCE and validated identity responses, for the
  sign-in provider and [further authorization servers](docs/oauth-authorization-servers.md), with
  per-server callbacks, bound pending flows and RFC 9207 `iss` checked before the code exchange
- [Shared identity-provider sign-in](docs/relying-party-login.md): the login controller, subject-bound account
  resolution, `oauth:bind-subject`, the binding-column migration and the opt-in local-credential policy
- Opt-in [provider browser-session generation verification](docs/provider-session-verification.md), with a
  [recorded cutover](docs/provider-identity-cutover.md) that keeps enforcement on whatever the configuration says,
  and [status-check retries and outage diagnostics](docs/provider-status-outages.md)
- Opt-in [provider profile refresh](docs/provider-profile-refresh.md): a central name or email change reaches a
  signed-in session before the next sign-in, read with a credential bound to that person's own sign-in
- [Merged identities](docs/identity-merges.md): keep a person's account when their two accounts at the identity
  provider become one, at sign-in and through a scheduled command
- Opt-in [identity tombstone consumption](docs/identity-tombstones.md): apply the identity provider's deletions
  through an application-bound handler and acknowledge each one after local deletion commits
- [Application admissions](docs/application-admissions.md): read how each person first gained access
  to this application, and who invited them, from the identity provider, by OAuth subject.
- [Application-requested admission invitations](docs/application-invitations.md): a client that asks the
  identity provider to invite someone to this application only, with typed results and failures, and an
  in-memory fake for application tests
- opt-in Passport authorization-server helpers for metadata, dynamic public-client registration,
  S256 PKCE, RFC 8707 resource binding, RFC 7662 backchannel introspection, and a shared consent experience
- WebAuthn/passkey registration and login
- email-code 2FA challenge service, API routes, mailables, [route-name namespaces](docs/two-factor-route-names.md) and [destination proof](docs/two-factor-destinations.md)
- password reset request/reset/change API routes and mailables
- emails, pages and messages in [English, Spanish, French and Chinese](docs/localization.md)
- [sent-mail reporting](docs/sent-mail.md): an `AuthMailSent` event with the kind, account and transport message id of each message the package sends, so an application can attach delivery feedback to it
- passkey and 2FA database tables
- login audit logging: an owned `auth_audit_log` table, a default database logger, binary IP storage, optional read endpoints, and opt-in retention (see "Login audit logging")
- [password credential preflight](docs/password-preflight.md) for applications that own their MFA and session flow
- [same-origin intended destinations](docs/intended-urls.md) with optional relative URLs and stricter decoded checks
- [invitation secrets and lifecycle](docs/invitations.md): hashed link secrets and derived invitation state for an application's own invitation models
- [break-glass sign-in over SSH](#break-glass-sign-in-over-ssh): an operator on the application host prints a single-use, short-lived sign-in link for a named account, which works while the identity provider is down
- Opt-in [provider-issued "view as"](docs/impersonation.md): accept a provider administrator's short, read-only
  sign-in as another person, with a "Viewing as" banner (payload and Blade partial), `NotImpersonating` for
  sensitive routes, no credential minted as the person, the actor on every audit row, deadline and
  provider-status enforcement, and "Stop viewing as" through the provider
- policy and audit contracts for app-specific behavior


## Upgrading to v0.12.0 (separate OAuth resource servers)

This release adds authenticated RFC 7662 token introspection for a protected resource
that is deployed separately from its Passport authorization server. It also makes the
three resource-aware Passport repositories extensible so an authorization-server app
can layer account, grant, or credential-version policy on top of the package checks
without replacing resource binding.

The authorization server owns the route and explicitly opts in. Pin each confidential
introspection client to one exact resource in server-side configuration; the request
cannot select or broaden that resource:

```php
use BWH\Auth\Http\Controllers\OAuthTokenIntrospectionController;

Route::post('/oauth/introspect', OAuthTokenIntrospectionController::class)
    ->middleware('throttle:60,1,oauth-introspect');

'oauth_server' => [
    // existing server configuration...
    'introspection' => [
        'enabled' => true,
        'clients' => [[
            'id' => env('OAUTH_INTROSPECTION_CLIENT_ID'),
            // Store only password_hash($secret, PASSWORD_DEFAULT) here.
            'secret_hash' => env('OAUTH_INTROSPECTION_CLIENT_SECRET_HASH'),
            'resource' => 'https://resource.example.test/mcp',
        ]],
    ],
],
```

The resource server configures the same confidential credential and its expected
issuer/resource, then resolves `OAuthTokenIntrospector`. The remote implementation does
not positively cache responses: revocation and authorization-server account policy are
therefore rechecked before every protected request.

```php
use BWH\Auth\OAuth\Introspection\OAuthTokenIntrospector;

$token = app(OAuthTokenIntrospector::class)->introspect($request->bearerToken() ?? '');
```

Set `OAUTH_INTROSPECTION_ENDPOINT`, `OAUTH_INTROSPECTION_CLIENT_ID`,
`OAUTH_INTROSPECTION_CLIENT_SECRET`, `OAUTH_RESOURCE_ISSUER`, and
`OAUTH_RESOURCE_URI`. A token the authorization server reports as inactive returns
`active=false` without claims. An `active: true` token with malformed claims, missing
binding, the wrong issuer/resource/audience, an expired `exp`, or a future `nbf` throws
`OAuthTokenValidationException`. Map either outcome to a 401 `invalid_token` response
with the appropriate `WWW-Authenticate` challenge so the client can reauthorize.
Configuration, connection, HTTP/client-authentication, and malformed response-envelope
failures throw `OAuthIntrospectionException`; map those to 503 because retrying may
succeed. Catch the validation subtype before its parent:

```php
use BWH\Auth\OAuth\Introspection\OAuthIntrospectionException;
use BWH\Auth\OAuth\Introspection\OAuthTokenValidationException;

try {
    $token = app(OAuthTokenIntrospector::class)->introspect($request->bearerToken() ?? '');
} catch (OAuthTokenValidationException) {
    // 401 invalid_token
} catch (OAuthIntrospectionException) {
    // 503 authorization server unavailable
}
```

`OAuthTokenValidationException` extends `OAuthIntrospectionException`, so existing broad
catches remain source-compatible while consumers adopt the more precise mapping.
The endpoint must use HTTPS (except loopback development) and the issuer's exact origin;
redirects are never followed, so neither the bearer token nor confidential-client
credential can be forwarded to another host.
The resource application must still map `sub` to a local account and enforce all local
authorization policy itself.

## Upgrading to v0.10.0 (breaking)

**Runtime floor.** This release requires **PHP 8.4+** and **Laravel 13**, dropping
PHP 8.3 and Laravel 12. Earlier releases advertised PHP 8.2 and Laravel 12 or 13, but
the code used typed class constants (PHP 8.3+) and CI only ever installed one
combination, so neither claim held. The supported set is now one line, and CI runs the
floor, the newest runtime, and `--prefer-lowest`.

Dropping a platform is a breaking change, so this ships as **v0.10.0**, not a 0.9.x
patch: for a pre-1.0 package `^0.9` means `>=0.9.0 <0.10.0`, which is exactly the
boundary that keeps a consumer still on PHP 8.3 from being upgraded into a package it
cannot run. Update the requirement deliberately, alongside the runtime:

```sh
composer require bherila/auth-laravel:^0.10
```

**Run the migrations.** Package migrations are published, not loaded, so
`composer update` alone does not apply them. Passkey registration writes `rp_id`,
which means an app that has not applied `2026_08_24_120000_add_rp_id_to_passkey_credentials`
fails when a user enrolls a passkey:

```sh
php artisan vendor:publish --tag=bherila-auth-migrations
php artisan migrate
```

**Republishing the config is optional now.** Package defaults are merged into the
published config key by key, so a `config/bherila-auth.php` that predates a release
no longer erases the nested defaults added since. Republish (`--tag=bherila-auth-config`,
`--force`) only if you want the new keys and comments in the file itself.

**Behaviour changes to check before deploying:**

- `two_factor.allow_test_code` now defaults to **false**, and even when true the fixed
  code is accepted only in the environments listed in `two_factor.test_code_environments`
  (`local`, `testing`) **and** only for accounts flagged `is_test`. Previously either the
  setting or an `is_test` account was enough, and the setting defaulted to on everywhere
  except `APP_ENV=production` — a staging deploy accepted `999999` for every account.
  All three conditions are required, so the environment variable alone is no longer
  enough outside `local` and `testing`: a staging deploy that genuinely needs the fixed
  code must set `BHERILA_AUTH_ALLOW_TEST_2FA_CODE=true`, add its environment to
  `two_factor.test_code_environments` in the published config, and flag the specific
  accounts `is_test`.
- `canLogin()` is now rechecked before the 2FA login completes and before the
  post-reset auto-login. A password reset still succeeds for a disallowed account, but
  it no longer hands out a session.
- `/api/change-password` and the authenticated passkey routes now carry
  `RequireActiveUser` in addition to `auth`, so they answer 403 for an account your
  policy will not log in.
- `POST /api/auth/forgot-password` goes through Laravel's password broker, so a second
  request within the broker's `throttle` window (`config/auth.php`, 60 seconds by
  default) sends no mail. The response is unchanged.
- `POST /api/auth/two-factor/resend` refuses an expired attempt instead of issuing a
  fresh code for it.
- The package dispatches Laravel's `PasswordResetLinkSent` and `PasswordReset` events.

OAuth/MCP authorization-server changes described below ship in `v0.11.0`. Consumers should not enable
`oauth_server.enabled` until they have run the OAuth metadata migration and added the
resource-aware Passport middleware/configuration.

## Upgrading to v0.11.0 (OAuth/MCP server)

This is an opt-in server capability. Existing OAuth clients and the identity-provider
role keep Passport's normal unbound-token behavior unless an application enables
`oauth_server.enabled` and routes the server helpers. When Passport is installed, the
package keeps validation of previously issued resource-bound tokens active even after
the issuance switch is disabled; it delegates unbound token issuance and persistence to
Passport while disabled. An application that currently owns custom resource-aware Passport
repositories should migrate to the package repositories only after verifying its
configured resource and applying the new migration; remove duplicate bindings so one
repository is responsible for the resource checks.

The configured resource must match what the MCP client sends and what the protected
endpoint represents. For example, if the endpoint is `/api/v1/mcp`, do not silently use
`/api/v1` unless that base URI is intentionally the resource covering all of those
endpoints. Update the protected-resource metadata URL and API `WWW-Authenticate`
challenge at the same time. If the metadata URL is omitted, the helper derives the
RFC 9728 path-based well-known URL from `resource`.

## Upgrading to v0.5.0 (breaking)

This release adds a required method to the `AuthUserPolicy` contract:

```php
public function canLogin(Authenticatable $user, Request $request): bool;
```

It is the single gate for account-state checks (active, approved, not disabled)
and is now enforced by the new `RequireActiveUser` middleware on the package's
audit routes, so a role-only admin gate can no longer let a pending or disabled
account through.

Because the contract gained a required method, this is a **breaking change** and
must be released as **v0.5.0** (not a 0.4.x patch) so consumers opt in. Consuming
apps that **implement `AuthUserPolicy` directly** must add `canLogin()` when they
upgrade — typically delegating to their model:

```php
public function canLogin(Authenticatable $user, Request $request): bool
{
    return $user instanceof User && $user->canLogin() && $user->hasVerifiedEmail();
}
```

Apps that extend `DefaultAuthUserPolicy` inherit a working `canLogin()` (it
duck-types `$user->canLogin()`, falls back to `is_disabled`, defaults to `true`)
and need no change.

## Install

```sh
composer require bherila/auth-laravel
php artisan vendor:publish --tag=bherila-auth-config
php artisan vendor:publish --tag=bherila-auth-migrations
php artisan migrate
```

Routes are auto-registered by `BWH\\Auth\\AuthServiceProvider`; consuming apps should not copy or publish package route files. Publishable assets are limited to config, migrations, and optional views.

Publish views only if the consuming app wants to customize the package email templates or its small server-rendered pages:

```sh
php artisan vendor:publish --tag=bherila-auth-views
```

Consumers install from Packagist and should not add a GitHub VCS repository entry.
For unreleased local package development only, use a Composer path repository:

```json
{
  "repositories": [
    {
      "type": "path",
      "url": "../auth-laravel",
      "options": { "symlink": true }
    }
  ]
}
```

Then run `composer require bherila/auth-laravel:@dev`. Composer reads the
repository-root `composer.json` and autoloads the package from `src`. Remove the
path override before validating a published release.

## Configuration

Published config lives at `config/bherila-auth.php`. Important settings:

- `routes.prefix`: defaults to `api`, so package endpoints are under `/api/...`.
- `routes.middleware`: defaults to `['web']` so session auth and CSRF work in Laravel/Vite apps.
- `routes.passkeys`, `routes.password_resets`, `routes.change_password`, `routes.confirm_password`, and `routes.two_factor`: enable or disable route families independently when an app owns one part of the auth surface locally.
- `rate_limits`: the named limiters on the package's own routes (see "Route rate limits"). On by default; `BHERILA_AUTH_RATE_LIMITS_ENABLED=false` turns them all off.
- `two_factor.max_wrong_codes`: wrong codes one emailed challenge absorbs before it is spent. Defaults to `5`; `0` disables the cap.
- `passkeys.require_password_confirmation`: passkey enrollment and removal need recent confirmation. Defaults to `true` (see "Password confirmation").
- `passkeys.offer_after_password_reset` (`BHERILA_AUTH_PASSKEYS_OFFER_AFTER_PASSWORD_RESET`): offer a first passkey to someone who has just replaced a forgotten password. Defaults to `false` (see "Offering a passkey after a reset").
- `password_confirmation.timeout`: seconds a confirmation lasts. Defaults to `null`, which uses `auth.password_timeout` (Laravel's default, three hours).
- `sessions.end_other_sessions_on_password_change`: the package's password change and reset end the account's other sessions. Defaults to `true` (see "Ending other sessions"). Enable Laravel's `authenticateSessions()` too.
- `oauth_login.refuse_unverified_email`: refuse a provider sign-in whose `email_verified` claim is present and not true. Defaults to `true` (see [relying-party login](docs/relying-party-login.md#unverified-provider-addresses)).
- `oauth_login.require_verified_email`: refuse a provider sign-in unless its `email_verified` claim is true, so an absent claim is refused too. Defaults to `false` (see [requiring proof](docs/relying-party-login.md#requiring-proof)).
- `password_resets.reset_url`: reset-page URL generated into password reset emails. Defaults to `{APP_URL}/reset-password/{token}?email={email}`.
- `password_resets.request_url` (`BHERILA_AUTH_PASSWORD_REQUEST_URL`): where the **Reset Password** button on the 2FA "attempt reported" page goes. Defaults to `/forgot-password`, which exists only if the app built that page. An app without local password reset points it at the provider's recovery or sets it empty to leave the button out (see "Email 2FA integration").
- `two_factor.login_url` (`BHERILA_AUTH_LOGIN_URL`): the "attempt reported" page's **Back to login** link. Defaults to `/login`.
- `password_resets.verify_email_on_reset`: optionally marks verified-email users verified after a successful reset.
- `password_resets.redirect_after_reset`: JSON redirect returned after a successful reset that signs the person in.
- `password_resets.sign_in_after_reset` (`BHERILA_AUTH_PASSWORD_RESET_SIGN_IN`): whether a successful reset signs the device in. Defaults to `true`. Set it to `false` when sign-in requires a second factor (see "Resetting without signing in").
- `BHERILA_AUTH_PASSWORD_RESET_MAIL_SUBJECT`: optional reset-link mailable subject override.
- `BHERILA_AUTH_PASSWORD_NOTICE_MAIL_SUBJECT`: optional password reset/change notice subject override.
- `two_factor.protected_storage` encrypts both challenge values with the application key and indexes the random token by SHA-256. Before enabling, add a nullable TEXT column named `challenge_ciphertext`, stop challenge traffic and clear or migrate previous attempts. Keep the key outside the database. For custom queries use `TwoFactorAttempt::tokenIndex($token)` against the token column and load the full model to read the values. Model JSON omits challenge values. Clear protected attempts before rolling back.
- `two_factor.expires_minutes`: 2FA code expiry. Defaults to 15 minutes.
- `two_factor.allow_test_code`: allows the configured test code. Defaults to `false`; when enabled it applies only in `two_factor.test_code_environments` and only to accounts flagged `is_test`.
- `two_factor.test_code_environments`: environments in which the test code may be honoured. Defaults to `['local', 'testing']`; an empty list means any environment.
- `BHERILA_AUTH_TWO_FACTOR_MAIL_SUBJECT`: optional email 2FA subject override.
- `sign_in_links.*` (`BHERILA_AUTH_SIGN_IN_LINKS_ENABLED`, off by default): break-glass sign-in links, their lifetimes and the session they make (see [break-glass sign-in over SSH](#break-glass-sign-in-over-ssh)).
- `passkeys.user_verification`: WebAuthn user verification requirement. Defaults to `preferred`; set to `required` for passkeys used as a stronger security factor.
- `passkeys.resident_key`: WebAuthn resident key requirement. Defaults to `preferred`.
- `passkeys.allowed_origins` (`WEBAUTHN_ALLOWED_ORIGINS`): exact additional origins,
  separated by commas. Ordinary passkey ceremonies trust the origin of `APP_URL`
  and these configured origins. List each additional host even when it shares an RP ID.
- `passkeys.related_origins`: optional map from an existing RP ID to exact HTTPS origins
  allowed to request assertions for it. Defaults to `[]`. This enables WebAuthn Related
  Origin Requests without changing the RP of existing credentials; registration always
  uses the normal configured RP. The original RP must separately serve a public
  `https://<rp-id>/.well-known/webauthn` JSON document with an `origins` array containing
  the new login origin. This browser authorization is necessary in addition to the server
  configuration, and the browser must support Related Origin Requests.

  For example, an operator can configure
  `['app.example.test' => ['https://id.example.test']]`, publish
  `{"origins":["https://id.example.test"]}` at the original RP, and request
  `POST /api/passkeys/auth/options` with `rp_id: "app.example.test"`. Confirmation options
  accept the same optional field. The verification request cannot change the RP: it is
  fixed by the session's issued challenge, checked against the current operator mapping,
  the exact calling origin, and the signed authenticator RP hash. A stored RP must match;
  a historical null RP is recorded only after a valid assertion. Copy credential IDs,
  public keys, counters, backup flags and original user handles exactly when migrating
  storage; never replace an old RP with the new registration RP. Keep password/recovery
  available for browsers without this feature. See the
  [WebAuthn specification](https://www.w3.org/TR/webauthn-3/#sctn-related-origins).
- `throttle.enabled`: enables audit-log-backed password-login lockout. Defaults to `false`.
- `throttle.max_attempts`: failed attempts allowed for the same key before lockout. Defaults to `5`.
- `throttle.decay_minutes`: lockout/window length. Defaults to `15`.
- `throttle.key`: how failed attempts are grouped — `email` (per account, across all IPs), `ip` (per source, across all accounts), or `email_ip` (per account+source pair). Defaults to `email_ip`; any unrecognized value falls back to `email_ip`.
- `users.force_change_password_attribute`: optional boolean column to clear after password reset/change, such as `force_change_pw`.
- `migrations.drop_tables_on_rollback`: defaults to `false` so package rollbacks do not drop existing app auth tables.

Enabling `throttle.enabled` only changes the package service behavior. Apps that use their own password-login controller must still call `ThrottlesLoginAttempts` or the `LoginThrottle` contract from that controller before attempting credentials. Publishing the config alone does not intercept custom `/login` routes.

The package migration uses `Schema::hasTable()` before creating its tables. This lets existing apps such as bwh-php keep an already-created passkey table without migration failure. It does not alter existing tables, so apps with older or different schemas should either point the package config at compatible tables or add an app-local migration for schema reconciliation. Rollback table drops are disabled by default to avoid deleting pre-existing auth data.

## API routes

With the default prefix, the package registers:

- `POST /api/auth/forgot-password`
- `POST /api/auth/reset-password`
- `POST /api/change-password`
- `POST /api/auth/confirm-password`
- `POST /api/auth/two-factor/verify`
- `POST /api/auth/two-factor/resend`
- `GET /api/auth/two-factor/confirm/{token}`
- `POST /api/auth/two-factor/confirm/{token}`
- `GET /api/auth/two-factor/report/{token}`
- `POST /api/auth/two-factor/report/{token}`
- `GET /api/passkeys`
- `POST /api/passkeys/register/options`
- `POST /api/passkeys/register`
- `POST /api/passkeys/confirm/options`
- `POST /api/passkeys/confirm`
- `DELETE /api/passkeys/{id}`
- `POST /api/passkeys/auth/options`
- `POST /api/passkeys/auth`

When `passkeys.offer_after_password_reset` is true (off by default), it also registers `GET /api/passkeys/offer`
and its script, `GET /api/passkeys/offer.js` (see [offering a passkey after a reset](#offering-a-passkey-after-a-reset)).

When `sign_in_links.enabled` is true (off by default), it also registers `GET /api/auth/sign-in-link/{token}`
and `POST /api/auth/sign-in-link/{token}` (see [break-glass sign-in over SSH](#break-glass-sign-in-over-ssh)).

When `audit.routes_enabled` is true (off by default), it also registers `GET /api/auth/audit-log`, `POST /api/auth/audit-log/{id}/suspicious`, and `GET /api/auth/audit-log/all`. See "Login audit logging".

## Route rate limits

Every package route that sends mail or checks a password, code, reset token or passkey carries a
named limiter (`BWH\Auth\Support\RateLimits`), registered with `RateLimiter::for()` when the
package boots. The emailed two-factor confirm and report links carry none: their secrets are 64
random characters.
Each limiter keys its own buckets, so these routes never share the one unprefixed
`throttle:N,M` counter the rest of an application uses. Within a limiter every dimension is a
separate bucket, and a request is refused with 429 when any one is exhausted:

| Limiter | Route | Default limits |
| --- | --- | --- |
| `bherila-auth.two-factor-verify` | `POST /api/auth/two-factor/verify` | 60/min per IP; 10/min per challenge token |
| `bherila-auth.two-factor-resend` | `POST /api/auth/two-factor/resend` | 6/min per IP; 3 per 15 min per account |
| `bherila-auth.forgot-password` | `POST /api/auth/forgot-password` | 5/min per IP; 5/hour per address |
| `bherila-auth.reset-password` | `POST /api/auth/reset-password` | 10/min per IP; 10 per 15 min per address |
| `bherila-auth.change-password` | `POST /api/change-password` | 30/min per IP; 6/min per account |
| `bherila-auth.confirm-password` | `POST /api/auth/confirm-password`, `POST /api/passkeys/confirm/options` and `POST /api/passkeys/confirm` | 30/min per IP; 6/min per account |
| `bherila-auth.passkey-sign-in` | `POST /api/passkeys/auth/options` and `POST /api/passkeys/auth` | 120/min per IP, both routes together |
| `bherila-auth.credentials` | issuing API tokens and OAuth apps (`oauth_server.credentials`) | 10/min per account |
| `bherila-auth.sign-in-link` | `GET` and `POST /api/auth/sign-in-link/{token}` (`sign_in_links`) | 10/min per IP; 5/min per link |

Tune them under `rate_limits` in the published config: each dimension is
`[max attempts, decay minutes]`, or `null` to leave that one dimension unlimited, and a value
that is neither fails loudly rather than open. `rate_limits.enabled = false` leaves every one
unlimited. To replace a limiter outright, define one of the same name in the application; the
package keeps it whether it is defined before or after the package boots. Addresses are
lower-cased and trimmed, and both addresses and challenge tokens are hashed before they become
cache keys. Counters use Laravel's limiter cache store (`cache.limiter`, else the default),
which must be shared by every web worker.

A passkey sign-in is two requests, so its default is 60 sign-ins a minute from one address, the
same as `two-factor-verify`. Everyone behind one office address shares it, and a sign-in page that
offers passkey autofill asks for options each time it opens: raise `rate_limits.passkey_sign_in.ip`
for a larger office. These two routes answer the 429 as JSON (`{"message": "Too Many Attempts."}`
with `Retry-After`) even to a request that does not ask for JSON.

The limiters bound request rates. Guessing a sign-in code is bounded separately, per
challenge (`two_factor.max_wrong_codes`, below), and the password broker keeps its own
recently-created-token throttle. Password login and registration are application routes:
limit them in the application.

## Ownership boundary

This package owns Laravel services, API routes, database migrations, controllers, and auth mailables. It intentionally does not ship application page Blade wrappers or Vite entrypoints. Each consuming app should create its own Blade pages and Vite entrypoints, then mount the shared `bwh-auth` React components where useful.

The package does include Markdown Blade templates for its mailables under `bherila-auth::emails.*`, and the few pages its own emailed or printed links open (`two-factor-confirm`, `two-factor-report`, `two-factor-reported`, `sign-in-link-confirm`, `sign-in-link-unavailable`), the optional passkey offer after a reset (`passkey-offer`), the OAuth consent screen (`oauth.authorize`) and the view-as banner partial (`view-as-banner`). Those are not page wrappers, and can be published/overridden with `php artisan vendor:publish --tag=bherila-auth-views`.

## Password reset integration

The package owns the JSON API endpoints and mailables. The consuming app owns the pages, including Blade wrappers and Vite entrypoints.

This is for an application whose people hold local passwords. An application that signs people
in through the identity provider leaves passwords, passkeys and recovery at the provider: it
builds no reset pages, either turns `routes.password_resets` off or, when it keeps a local
password only for a break-glass account, sets `local_credentials.provider_bound` to `refuse` so
provider-bound accounts can't use it ([local credentials](docs/relying-party-login.md#local-credentials-for-provider-bound-accounts)),
and points `password_resets.request_url` at the provider's recovery. A
[break-glass sign-in link](#break-glass-sign-in-over-ssh) replaces that local password and its
emailed code.

Create pages such as `/forgot-password` and `/reset-password/{token}` and mount
the password reset forms from `bwh-auth` as shown below.

```tsx
import { PasswordResetRequestForm, ResetPasswordForm } from 'bwh-auth';
import { getAuthComponents } from '@/lib/auth-components';

export function ForgotPasswordPage() {
  return <PasswordResetRequestForm components={getAuthComponents()} />;
}

export function ResetPasswordPage({ token, email }: { token: string; email: string }) {
  return <ResetPasswordForm components={getAuthComponents()} token={token} email={email} />;
}
```

The reset email uses `password_resets.reset_url`. Set `BHERILA_AUTH_PASSWORD_RESET_URL` when the app uses a different route shape.

A successful `POST /api/auth/reset-password` answers
`{"success": true, "message": "...", "redirect": "...", "signed_in": true|false}`. By default it
signs the device in (`signed_in: true`) and `redirect` is `password_resets.redirect_after_reset`.
An account `canLogin()` refuses still gets its new password but is not signed in
(`signed_in: false`, `redirect` is `two_factor.login_url`).

### Resetting without signing in

An application that asks for a second factor at sign-in must not let a reset link skip it: the
link proves only access to the mailbox. Set `password_resets.sign_in_after_reset` to `false`
(`BHERILA_AUTH_PASSWORD_RESET_SIGN_IN=false`) and a successful reset:

- saves the new password, sends the notice mail, records the audit entry and dispatches
  `PasswordReset` as before;
- does not call `Auth::login()` for anyone;
- answers the same success JSON with `signed_in: false` and `redirect` set to
  `two_factor.login_url`, the page where the person signs in again with the new password and
  their second factor;
- with `sessions.end_other_sessions_on_password_change` on (the default), ends every session of
  the account through `UserSessions::endAll()`, straight after the save: there is no device to
  keep signed in, so a device that was already signed in as the account is signed out too. A
  database failure there is reported, not returned: the password has already changed. With that
  setting off, sessions are left as they are; the remember token is rotated either way, as every
  reset does.

### Offering a passkey after a reset

A passkey saves someone who has just replaced a forgotten password from doing it again. Set
`passkeys.offer_after_password_reset` to `true` (`BHERILA_AUTH_PASSKEYS_OFFER_AFTER_PASSWORD_RESET=true`)
and an account without one is shown a page of the package, `GET /api/passkeys/offer`, between
signing in and where the sign-in leads. Skipping it is one click, and it is not shown again until the
next reset. The application needs `routes.passkeys` on, the passkey table migrated, and
`WEBAUTHN_RP_ID` set as for any passkey.

The page is reached through the `redirect` the package already answers with, so the application's
reset page must open that with a full page load, not a client-side router:

```tsx
<ResetPasswordForm token={token} email={email} onSuccess={({ redirect }) => window.location.assign(redirect ?? '/')} />
```

- With `sign_in_after_reset` on, the answer to `POST /api/auth/reset-password` leads to the offer.
- With it off, the reset signs nobody in and offers nothing. The offer follows the next sign-in in
  the same browser session, once `POST /api/auth/two-factor/verify` (or the emailed link) has
  accepted the second factor. An application that finishes sign-ins itself asks for the same after
  its last factor: `$redirect = app(PasskeyOffer::class)->afterSignIn($request, $user, $redirect);`
  (`BWH\Auth\Services\PasskeyOffer`). It returns `$redirect` unchanged when there is nothing to offer.
- The new password counts as the recent confirmation enrollment asks for, since this session has just
  chosen it; that is the same confirmation `password.confirm` reads. A reset older than
  `password_confirmation.timeout` offers nothing.
- Nothing is offered to an account that already has a passkey, or that `canPasskeyLogin()` or
  `LocalCredentialPolicy` refuses.
- Without JavaScript the page only confirms the reset and leads on, and a browser without passkeys
  goes on by itself. Under a Content-Security-Policy the page needs `script-src 'self'` (or Laravel's
  `Vite::useCspNonce()`), `connect-src 'self'` and, like the package's other pages, inline styles.

`PasskeyRegistered` is dispatched as for any new passkey. The package sends no email about it; an
application that wants to tell the account's owner listens for that event.

## Authenticated password change

The package registers `POST /api/change-password` behind `auth` middleware. It expects `current_password`, `password`, and `password_confirmation`, updates the authenticated user's password, sends `PasswordResetNoticeMail`, and returns JSON suitable for `bwh-auth`'s `ChangePasswordForm`.

The consuming app owns where this appears, such as an account settings page or dialog.

### Ending other sessions

With `sessions.end_other_sessions_on_password_change` on (the default), both the password
change and the password reset end the account's other sessions:

- The remember token is rotated (the reset always did this), so remember-me cookies issued under
  the old password stop working on every device. The device making the change keeps signing in:
  its cookie is reissued with the new token. An account with no token is not given one.
- With the `database` session driver, the account's other rows in the sessions table are deleted.
  This happens straight after the new password is saved, before the notice mail, audit,
  `PasswordReset` event and post-reset sign-in, so a failure in any of those cannot leave the old
  sessions alive. A flow of your own can do the same with
  `PasswordChangeSessions::endOtherDatabaseSessions()` after its save and
  `reissueRememberCookie()` once the device is signed in, or `endOthers()` for both at once.
- **Any other session driver cannot be enumerated.** Enable Laravel's session authentication so
  those sessions end at their next request:

  ```php
  // bootstrap/app.php
  ->withMiddleware(function (Middleware $middleware): void {
      $middleware->authenticateSessions();
  })
  ```

  Each session then stores the password hash it signed in with, and one holding the old hash is
  signed out. The session that made the change stores the new hash, so it stays signed in. Apps
  should enable it with the `database` driver too: it also covers passwords changed outside the
  package (an admin tool, a console command).

Turning the setting off restores the earlier behaviour: a change keeps the remember token and
every session, and a reset still rotates the token.

### Ending all of an account's sessions

`BWH\Auth\Services\UserSessions` signs an account out everywhere, for an application's own
"sign out of all devices" action or when it disables an account. Resolve it from the container:

```php
$deleted = app(UserSessions::class)->endAll($user);
```

`endAll()` does three things, and runs each even if an earlier one throws (the first failure is
then rethrown, a database failure as the `QueryException`):

1. With the `database` session driver, deletes every row in the sessions table whose `user_id`
   is the account's, this device's included. It returns the number deleted: always `0` with any
   other driver, or when the table has no `user_id` column.
2. Rotates the remember token, so every remember-me cookie stops working. An account with no
   token is not given one.
3. If the current request is signed in as the account on the default guard, signs it out
   (`logoutCurrentDevice()`, which forgets its remember-me cookie and announces
   `CurrentDeviceLogout`), invalidates the session and issues a new CSRF token.

It does not change the password and does not revoke OAuth credentials (see
`OAuthCredentialOwners::revokeAll()`). **With any other session driver, another device's session
cannot be found:** it ends only when it expires, or, if the password changes too, at its next
request through Laravel's `authenticateSessions()` middleware.

`deleteDatabaseSessions($user, $exceptSessionId = null)` is step 1 alone, optionally keeping
one session; the password change and reset use it to end every session but the device's own.

## Password confirmation

`BWH\Auth\Http\Middleware\RequirePasswordConfirmation` requires a recent password confirmation
and answers JSON `423` with `{"success": false, "error": "password_confirmation_required"}` when
it is missing or stale, whether or not the request asked for JSON. The client confirms with
`POST /api/auth/confirm-password` (`password`; behind `auth`, `RequireActiveUser` and the
`bherila-auth.confirm-password` limiter), which answers `{"success": true, "expires_in": <seconds>}`
or `422` for a wrong password, and then retries.

The confirmation is Laravel's standard `auth.password_confirmed_at`, so the package endpoint also
satisfies `password.confirm` on the application's own routes, and an application endpoint calling
`$request->session()->passwordConfirmed()` satisfies the package check. A provider authentication
of the same account within the window (`AuthenticationContext`, recorded by
[relying-party sign-in](docs/relying-party-login.md)) counts too: a provider-bound account holds
only a random local password nobody knows. An account that may not use local credentials
(`LocalCredentialPolicy`) is refused with `403` at the endpoint.

A confirmation belongs to the account that made it. The session records that account under
`RequirePasswordConfirmation::ACCOUNT_SESSION_KEY`, at every sign-in through a session guard
(Laravel's `Login` event) and whenever the package records a confirmation. When a different account
signs in to the same session, the confirmations it held are dropped, `auth.password_confirmed_at`
included, so neither this middleware nor `password.confirm` accepts them for the new account;
signing in again as the same account keeps them. The middleware also refuses a confirmation
recorded for another account. An application that confirms a password itself keeps calling
`$request->session()->passwordConfirmed()`, or `RequirePasswordConfirmation::recordPasswordConfirmation($request, $user)`
to record the account as well. A session that began before the account was recorded keeps the
confirmation it has until its next sign-in.

So does a user-verified assertion of one of the account's own passkeys, so an account that only
uses passkeys, whose local password is random or unknown, can still confirm:

- `POST /api/passkeys/confirm/options` then `POST /api/passkeys/confirm` (`credential`; behind
  `auth`, `RequireActiveUser` and the same limiter) run an assertion restricted to the signed-in
  account's passkeys with `userVerification: "required"`, whatever `passkeys.user_verification`
  says. The answer is `{"success": true, "expires_in": <seconds>}`, or `422` for an assertion
  without user verification, by another account's passkey, or against options from any other
  ceremony. It signs nobody in.
- A passkey sign-in (`POST /api/passkeys/auth`) whose authenticator reported user verification
  records the same confirmation. Presence alone does not.

The passkey confirmation is kept in the session under
`RequirePasswordConfirmation::PASSKEY_SESSION_KEY`, bound to the account. Laravel's
`password.confirm` does not read it. On a 423, an enrollment UI can offer whichever the person
can do: the password, or their existing passkey.

Passkey enrollment and removal (`POST /api/passkeys/register/options`,
`POST /api/passkeys/register` and `DELETE /api/passkeys/{id}`) require confirmation
by default (`passkeys.require_password_confirmation`). The window is `password_confirmation.timeout` seconds,
else `auth.password_timeout`. Use the middleware on application routes as well, optionally with
its own window: `RequirePasswordConfirmation::class.':900'`.

## OAuth provider transport

Use HTTPS for the provider base URL and named issuers. Only local and testing
environments accept HTTP for localhost, 127.0.0.1 or [::1]. Configure the final
token and identity endpoints directly because the client does not follow redirects.

## Email 2FA integration

The package intentionally does not own password credential login because each app has different user approval, lockout, and onboarding rules. After the consuming app verifies email/password and decides the user may proceed, start a package 2FA challenge instead of logging in immediately:

```php
use BWH\Auth\Services\TwoFactorService;

$attempt = app(TwoFactorService::class)->startChallenge(
    $user,
    $request,
    $request->boolean('remember'),
);

return response()->json([
    'success' => true,
    'requires_2fa' => true,
    'attempt_token' => $attempt->token,
    'message' => 'A verification code has been sent to your email address.',
]);
```

The consuming app also owns the 2FA page wrapper and Vite entrypoint, for example `/login/two-factor/{token}`:

```tsx
import { TwoFactorForm } from 'bwh-auth';
import { getAuthComponents } from '@/lib/auth-components';

export function TwoFactorPage({ token }: { token: string }) {
  return <TwoFactorForm components={getAuthComponents()} attemptToken={token} />;
}
```

`TwoFactorForm` posts to `/api/auth/two-factor/verify`, can resend via `/api/auth/two-factor/resend`, and can report suspicious attempts via `POST /api/auth/two-factor/report/{token}`.

Email confirmation and report links are side-effect-free `GET` pages. The user must submit a CSRF-protected `POST` to complete login or report suspicious activity, which prevents common email security scanners from consuming one-shot login links.

**The attempt token is not a credential.** It names the challenge, and the browser that passed
the password step holds it (`attempt_token` above, the resend response, the confirm page's JSON).
The emailed links also carry the attempt's link secret (`?secret=`): 64 random characters, stored
only as its SHA-256 (`link_secret_hash`), never returned in any JSON response, and different
from the token. Completing a sign-in from the link needs both:

- `GET` and `POST /api/auth/two-factor/confirm/{token}` refuse a missing or wrong `secret` (query
  string or body), as they refuse a used or expired attempt. The page puts the secret on its form
  action, so a published `two-factor-confirm` view keeps working.
- `POST /api/auth/two-factor/report/{token}` with the secret flags the attempt suspicious, spends
  it and audits the report. With the token alone, as `TwoFactorForm`'s "This was not me" button
  sends it, it only withdraws the attempt (spent, audited as a failed sign-in), so the person who
  typed the password cannot write a suspicious report into the account's history. The report page
  offers its form only with the secret.
- Code and link completion, and the report, each spend the attempt with one conditional update,
  so only one of them wins.

After a report from the email, the `two-factor-reported` page offers **Reset Password**, linked to
`password_resets.request_url` (default `/forgot-password`), and **Back to login**
(`two_factor.login_url`, default `/login`). An application with no local reset page must point
`BHERILA_AUTH_PASSWORD_REQUEST_URL` at the identity provider's recovery: its `/forgot-password`
where the provider allows self-service reset, otherwise its sign-in page. An empty or null value
leaves the button and its advice out, for an application whose only local password belongs to a
break-glass account recovered some other way.

The secret needs the `2026_11_15_000000_add_link_secret_hash_to_two_factor_attempts` migration
(`php artisan vendor:publish --tag=bherila-auth-migrations`, then your reviewed deployment runs
it). Until it has run, challenges still work by code and the email carries no links.
`TwoFactorAttempt::createForUser()` returns the only instance that knows the secret
(`linkSecret()`); an application that sends its own challenge email builds the links from it.

A challenge is spent after `two_factor.max_wrong_codes` wrong codes (default `5`): the fifth wrong
code answers `422` "Too many incorrect codes" and the person signs in again for a new code. The cap
is counted in `TwoFactorController::verify` itself, in Laravel's limiter cache store for the
challenge's remaining lifetime, so it also holds on an application route that verifies through the
package controller (an emergency sign-in, for example) without the package's route middleware.
Each try is counted before its code is read, so tries sent together cannot have more than the cap
compared; the right code still signs in on the last try, and a try past the cap is refused whatever
its code. Use a limiter cache store whose increment is atomic (Redis, Memcached, database).
A challenge is consumed with one conditional update, so two concurrent submissions of the same code
cannot both sign in.

## Mailables

Included mailables for password reset, password reset/change notices, and email 2FA:

- `BWH\Auth\Mail\TwoFactorLoginMail`
- `BWH\Auth\Mail\PasswordResetMail`
- `BWH\Auth\Mail\PasswordResetNoticeMail`

Views are loaded from the `bherila-auth::emails.*` namespace and can be overridden by publishing Laravel views if needed.

Each message the package sends is reported as `BWH\Auth\Events\AuthMailSent`, with its kind, the account and the transport's message id, but no address or secret. See [sent-mail reporting](docs/sent-mail.md).

## App Integration

### OAuth authorization-server integration

Applications exposing a Passport-protected API can reuse the package's server-side
protocol and consent UX without enabling any routes automatically. Configure
`bherila-auth.oauth_server`, then point application-owned routes and middleware at:

- `BWH\Auth\Http\Controllers\OAuthMetadataController`
- `BWH\Auth\Http\Controllers\OAuthDynamicClientRegistrationController`
- `BWH\Auth\Http\Middleware\EnsureOAuthServerEnabled`
- `BWH\Auth\Http\Middleware\EnforceOAuthPkce`
- `BWH\Auth\Http\Middleware\EnforceOAuthResourceIndicator`
- `BWH\Auth\Http\Middleware\ExpectOAuthResource`
- `BWH\Auth\Http\Middleware\AppendOAuthAuthorizationResponseIssuer` (only when RFC 9207 is enabled)
- `BWH\Auth\OAuth\Server\OAuthProtectedResource`
- `bherila-auth::oauth.authorize`

The smallest MCP server configuration is conceptually:

```php
'oauth_server' => [
    'enabled' => true,
    'issuer' => 'https://example.test',
    'resource' => 'https://example.test/mcp',
    'protected_resource_metadata_url' =>
        'https://example.test/.well-known/oauth-protected-resource/mcp',
    'scopes' => [
        'mcp:use' => 'Connect through MCP',
    ],
    'resource_required_scopes' => ['mcp:use'],
],
```

Register the same application-owned catalog with Passport during application
boot; package configuration defines policy but does not mutate Passport's global
scope registry:

```php
Passport::tokensCan(config('bherila-auth.oauth_server.scopes', []));
```

`resource` is the exact protected-resource identifier, not merely the authorization
server origin; its path and trailing slash are significant. The application declares which entries in its own scope catalog require
that resource. Set `protected_resource_scopes` when this protected resource should
advertise only a subset of the server catalog. The package carries the validated value through authorization state,
consent, the authorization-code record, token exchange, refresh-token exchange, the
signed JWT `aud` (and `resource`) claims, and the access- and refresh-token records. Its
Passport repository binding also checks the signed audience and issuer on every bearer
request, so a token issued for one configured resource cannot be replayed at another one.

Authorization resource state spans the authorization, login, and consent requests.
Configure Laravel's default cache repository as a persistent store shared by every
authorization-server node; the `array` store is request/process-local and is not
suitable. If that state is unavailable, the package fails closed rather than issuing
an unbound credential. Keep its TTL at least as long as the browser session lifetime
(the package defaults to that lifetime) and do not evict the configured
`authorization_state.cache_prefix` during an active authorization flow.

Add `EnsureOAuthServerEnabled` before the PKCE/resource middleware on every Passport
authorization and token route. The package's metadata and registration controllers
already honor the switch themselves, but Passport routes remain application-owned and
registered independently. Without this route middleware, changing
`oauth_server.enabled` to false does not by itself stop Passport from processing an
existing client or refresh grant. The switch hides issuance routes; revoke existing
credentials separately when an incident requires immediate credential invalidation.

When Passport is installed, the package keeps its resource-aware access-token repository
bound so outstanding bound credentials remain audience-restricted. Enabling
`oauth_server.enabled` additionally binds the resource-aware authorization-code and
refresh-token repositories and access-token entity. Routes are still application-owned.
A typical app exposes the two metadata controller methods and
uses Passport's routes with `EnsureOAuthServerEnabled`, `EnforceOAuthPkce`, and
`EnforceOAuthResourceIndicator`.
If the application has its own Passport client model, extend `ResourceClient` (or apply
the same dynamic-client `firstParty()`/`skipsAuthorization()` behavior) rather than
replacing that model with Passport's default; the package never overrides a custom model.
For an API challenge, return `OAuthProtectedResource::unauthorizedResponse()` (or
`insufficientScopeResponse([...])`) so `WWW-Authenticate` includes the configured
`resource_metadata` URI.

Put `ExpectOAuthResource` before `auth:api` (or call
`OAuthResourceIndicator::expectConfiguredFor($request)` before invoking Passport's
resource server directly) on every endpoint that accepts the bound credential.
Resource-bound tokens fail closed on Passport-protected routes that do not declare
the expected audience, preventing an MCP token from being replayed at a different
API in the same application.

The package migration `2026_09_02_000000_add_oauth_server_metadata` adds the reusable
Passport client registration fields and authorization-code, access-token, and refresh-token
resource-binding fields when they are absent, on Passport's configured connection
(`passport.connection`). An application with a separate Passport connection that ran it before
it followed that connection also needs `2026_12_05_000000_add_bherila_auth_columns_on_passport_connection`.
Refresh tokens retain their resource directly,
so Passport may purge an expired access-token row without invalidating a longer-lived refresh.
Publish and run migrations before enabling the server. If an application uses custom
column names or a custom Passport client model, configure `auth_code_resource_column`,
`resource_column`, and `refresh_token_resource_column`, and ensure the scopes attribute
is stored as an array/collection cast or JSON/string list the middleware can normalize.
Auth-code scope persistence likewise honors array, JSON, and collection casts rather than
double-encoding them. A missing resource column fails closed before a bound credential
can be issued. Enabling
the resource-aware Passport binding also switches new access tokens to the package
issuer/audience format; legacy Passport JWTs without the package `iss` claim are
rejected by the resource repository. Revoke or allow existing access tokens to expire,
then reauthorize clients after the migration rather than carrying old bearer tokens
across the cutover.

Dynamic registration is opt-in in metadata: configure a registration endpoint and keep
`dynamic_clients.enabled` true only when the application has routed the controller.
Unknown metadata is ignored as required by RFC 7591. The accepted profile is a public
authorization-code client: `authorization_code` + `refresh_token`, `code`, and `none`.
Native clients may use HTTPS or explicit loopback development redirect URIs; hosted/web
clients must use HTTPS redirect URIs. The response never contains a reusable client
secret. A supplied registration scope is an upper bound; an omitted scope explicitly
registers the configured server catalog as the upper bound, while an explicitly empty
scope registers no scopes. On authorization requests, an omitted scope uses the
Passport default scopes; an explicitly empty scope is rejected rather than silently
falling back to those defaults.
Registered-scope enforcement is always on for dynamic clients; the legacy
`enforce_registered_scopes` setting is retained only so published configs remain readable.
Dynamic registration does not grant consent or bypass the application policy.

Authorization and consent responses are non-cacheable. Package pre-validation redirects
errors only to an active client's exact registered callback; when `redirect_uri` is
omitted, the sole registered callback is used, while ambiguous, malformed, unknown, or
revoked-client destinations receive a local error instead.

RFC 9207 issuer identification is disabled by default. If enabled, install the issuer
middleware on every Passport authorization/consent route; otherwise leave the metadata
flag disabled.

Client ID Metadata Documents (a client using the HTTPS URL of a JSON document describing it as
its `client_id`, as MCP clients prefer) are supported but off by default: set
`oauth_server.client_metadata_documents.enabled` and run the
`2026_12_10_000001_create_oauth_client_metadata_documents` migration, and the metadata then
advertises `client_id_metadata_document_supported`. Documents are fetched over HTTPS only, from
public addresses only with the connection pinned to the vetted addresses, without redirects,
within one deadline and a 5 KB limit, cached within bounds and rate limited per host; only public
(`none`) clients are accepted, the document's `client_id` must equal its URL, its redirect URIs
are matched exactly, and its scopes never exceed the application's catalog. Each such client is
mapped to a consent-gated third-party Passport client and labelled unverified on the consent
screen unless the operator lists it as trusted. DCR keeps working alongside it. See
[Client ID Metadata Documents](docs/client-id-metadata-documents.md) for the settings, the
allowlist, the audit events and the threat model.

For a manual Codex smoke test, expose the protected-resource metadata and challenge
routes publicly, configure DCR, and run the client against the exact protected-resource
URL:

```sh
codex mcp add example --url https://example.test/mcp
codex mcp login example
```

The package test suite exercises the Passport lifecycle and registration fixtures; a
deployed application should still complete this browser/consent check in Codex (and,
when applicable, ChatGPT developer mode) before claiming client interoperability.

The shared consent view uses `oauth_server.consent` copy and labels so applications can
retain domain-specific language without copying security-sensitive forms or styling.
It warns when a client registered dynamically and shows the validated return URI,
and labels a Client ID Metadata Document client as unverified (unless trusted) with the host
that published its document.

### Provider-issued API access tokens

`BWH\Auth\OAuth\Api\ApiTokenVerifier` verifies a provider's short-lived
RS256 API token. Supply a trusted HTTPS issuer, the route's exact audience,
the complete set of allowed scopes and the scopes required on this route.
The caller must check local account eligibility and operation permissions.
Most applications use the `provider-api` guard below instead of calling it.

```php
$keys = new ApiKeySet($issuer, pinnedFile: $optionalPublicKeyFile, revoked: $revokedKeyIds);
$claims = (new ApiTokenVerifier($keys))->verify($bearer, $endpoint, $allowedScopes, ['mcp:use']);
```

A null result means the credential cannot authorize the request. Map
`ApiKeysUnavailable` to a temporary 503. Without a pinned file, the key set
comes from the configured issuer's `/.well-known/jwks.json`, including its mount
prefix. The cache retains only the last valid set for up to six hours during
a provider outage. Revoked key IDs apply even then. Every token still has to be current.

The set is cached in `bherila-auth.provider_api.cache_store`
(`BHERILA_AUTH_PROVIDER_API_CACHE_STORE`; null is the default store), or the
`cacheStore` argument. Every entry can be refetched, so point it at an evicting
store kept apart from queues and locks. If that store is unavailable, each check
fetches the key set directly and logs a warning, at most once a minute per server. A cache outage never refuses a
valid token. It becomes `ApiKeysUnavailable` only if the provider is unreachable too.
See the [provider rollout](https://github.com/bherila/auth-manager/blob/main/docs/api-authorization.md)
for the issuer requirements and migration sequence.

#### The `provider-api` guard

The guard accepts provider tokens on the routes that declare their resource, and
can hand every other bearer token to the application's existing guard, so both
are accepted while connections move over (dual-accept):

```php
// config/auth.php
'guards' => [
    'api' => ['driver' => 'passport', 'provider' => 'users'],
    'agent' => ['driver' => 'provider-api', 'fallback' => 'api'],
],

// routes
Route::middleware([ExpectOAuthResource::class.':mcp', 'auth:agent', RequireScopes::class.':mcp:use'])->group(...);
```

Set `BHERILA_AUTH_PROVIDER_API_ENABLED=true`. The issuer defaults to the sign-in
provider's (`BHERILA_AUTH_PROVIDER_API_ISSUER` overrides it). Resources, their
identifiers and scope ceilings are the `oauth_server.resources` the application
already declares.

- **Routing is by header.** A token whose `typ` is `at+jwt` and that names a
  `kid` is verified against the provider's keys only. Any other token goes to the
  `fallback` guard and is never checked against them. Without a `fallback`, only
  provider tokens are accepted.
- **One audience per route.** The token's `aud` must be the identifier of the
  resource the route names with `ExpectOAuthResource`. A route that names none
  accepts no provider token. Neither does a resource without a declared `scopes`
  ceiling, and a token carrying a scope outside the ceiling is refused.
- **Accounts.** The subject resolves to the account bound to it at sign-in, by
  provider and subject, never by address. An unknown subject gets 403
  `account_not_provisioned`: API calls never create accounts. An account the
  `CredentialOwnerPolicy` refuses (or `is_disabled`, by default) gets 401.
- **Scopes.** The verified `ProviderAccessToken` is attached to the request
  (`ProviderAccessToken::fromRequest()`) and, on a model with Passport's
  `HasApiTokens`, to the account. So `$user->tokenCan()` and Passport's
  `CheckToken` read it unchanged. `RequireScopes` does the same without Passport:
  401 with no token, 403 `insufficient_scope` naming the route's scopes.
- **Step-up.** `RequireRecentAuthentication` checks a provider token against its
  own `auth_time`, `acr` and `amr` claims, with the same rules as for a session
  (rungs only from `acr`, methods only from `amr`). An unsatisfied token gets the
  RFC 9470 401 `insufficient_user_authentication`, whose challenge carries
  `max_age` and `acr_values` for the client to send to the provider:

  ```php
  Route::middleware([ExpectOAuthResource::class.':mcp', 'auth:agent',
      RequireRecentAuthentication::class.':300,amr=otp|hwk|swk'])->post(...);
  // WWW-Authenticate: Bearer error="insufficient_user_authentication", ...,
  //   max_age="300", acr_values="urn:auth-manager:amr:otp urn:auth-manager:amr:hwk urn:auth-manager:amr:swk"
  ```

  A bearer request with no provider token and no session, such as a local
  Passport token, carries no authentication context. It gets the same challenge
  and never satisfies a step-up route.
- **Current status for sensitive scopes.** A provider token is valid for its
  five minutes without asking the provider, unless the operation requires a
  sensitive scope. Name those in `BHERILA_AUTH_PROVIDER_API_SENSITIVE_SCOPES`
  (comma-separated), or mark their group `sensitive` in the bound
  `ScopePresentation`; both count. `RequireScopes` then introspects the token
  with this API's credential (`BHERILA_AUTH_PROVIDER_API_INTROSPECTION_CLIENT_ID`
  and `_CLIENT_SECRET`, from the provider's `auth-manager:apis:introspection-credential`)
  and refuses it with 401 `invalid_token` unless the provider answers active for
  the same token, subject, client and route resource. Answers are cached for
  30 seconds by `jti`. An operation registry outside the routes calls
  `ProviderTokenStatus::allows($request, $token, $scopes)` itself. A provider
  that cannot answer (timeout, error, 429, or an active answer missing `iss`,
  `sub`, `aud`, `resource`, `jti`, `scope`, `client_id` or an integer `exp`), or
  a missing credential, is a 503 and is not cached: the check fails closed.

  **Before upgrading** from a release without this check: an application with
  `BHERILA_AUTH_PROVIDER_API_ENABLED=true` and a group already marked `sensitive`
  must configure the introspection credential first. Until it does, `RequireScopes`
  routes that require a scope of that group answer provider tokens with 503.
- **Personal tokens.** With `BHERILA_AUTH_PROVIDER_API_PERSONAL_TOKENS=true`, an
  `amp_` bearer token is introspected rather than handed to the fallback. It is
  accepted only for the route's resource (`aud` and `resource`), within its
  ceiling, and never with a connection scope (`provider_api.connection_scopes`,
  `mcp:use` by default) or on a resource whose ceiling holds one. Answers are
  cached by the token's SHA-256: 60 seconds when active, 10 when not. An active
  answer missing a field, or an integer `credential_version`, is a 503, uncached. Each client
  address may present 20 unknown personal tokens a minute
  (`BHERILA_AUTH_PROVIDER_API_PERSONAL_UNKNOWN_PER_MINUTE`). Each is counted before
  the provider is asked, so failed and parallel requests count, and given back when
  the answer is active. Beyond that, a token without a cached answer gets 429
  `rate_limited` with `Retry-After` and the provider is not asked: the token may be
  valid, so it is not a 401. The token on the request has
  `personal` set and no `clientId()`. Personal tokens cannot step up: they carry
  no authentication context. Introspection does not say whether the application
  still allows the person: the provider asks that when it creates the token, not
  when the token is used. Turn on the next check wherever personal tokens are on.
- **The application's own eligibility.** With
  `BHERILA_AUTH_PROVIDER_API_CHECK_ELIGIBILITY=true`, `ProviderTokenStatus::allows()`
  (so `RequireScopes` too) also asks the application's
  [`ApiEligibility` handler](#answering-api-eligibility) about the scopes the
  operation requires, on every personal-token call and on operations requiring a
  sensitive scope. A withheld scope is a 403 `account_not_eligible` with `reason`
  (`not_permitted` or `suspended`), or `account_not_provisioned`. The check fails
  closed: a handler that throws, no bound handler, or no `provider_api.catalog.api`
  is reported and answered 503. A route using neither `RequireScopes` nor
  `allows()` is not checked.

  This check is off by default, and binding the handler does not turn it on.
  Without it, someone suspended only in the application (not at the provider, and
  not refused by the `CredentialOwnerPolicy`) keeps using a personal token until
  it expires. `bherila-auth:api-catalog --check` and `:verify` warn when personal
  tokens are on and a handler is bound but this check is off.
- **Outages.** Keys that cannot be read, with none cached, answer 503 with
  `Retry-After`, so clients keep their tokens.
- **Challenges.** Render `OAuthProtectedResource::unauthenticated()` for
  `AuthenticationException`. The 401 names the route's own resource metadata.
- **Discovery.** `BHERILA_AUTH_PROVIDER_API_ADVERTISE=true` makes the
  protected-resource metadata name the provider as the authorization server.
  Leave it off during dual-accept, and turn it on when new connections should go
  to the provider. Existing local tokens keep working through the fallback.

  An application that takes only provider tokens, with `oauth_server.enabled` off,
  still serves those documents. Turn `provider_api.advertise` on and register them
  alone:

  ```php
  // routes/web.php
  AgentOAuthServer::protectedResourceRoutes();
  ```

  That adds one document per `oauth_server.resources` entry and nothing else: no
  authorization-server metadata, registration, token or consent route. An
  application that already calls `AgentOAuthServer::routes()` needs no change; its
  other routes keep answering 404 while the server is off. With the server off and
  `advertise` off, the documents name no authorization server.

#### The catalog fragment

The provider's API catalog takes each application's resources and scopes from a
fragment the application generates, so consent copy and the scope ceilings the
guard enforces come from one declaration. Name the API in
`provider_api.catalog` (`api`, `name`, and optionally `resources` and
`default_resource`), give every scope a description in `oauth_server.scopes`,
then:

```bash
php artisan bherila-auth:api-catalog --generated-from="records@$(git rev-parse --short HEAD)"
php artisan bherila-auth:api-catalog --check     # in CI: fails when the committed file is stale (digest, api or fragment_version)
php artisan bherila-auth:api-catalog:verify      # after each deploy and daily
```

The fragment (`provider-api-catalog.json` by default) lists every resource with a
scope ceiling, its identifier, its scopes, and `requires` for the connection
scopes it carries. Each scope has its description, plus `sensitive` and
`connection` where they apply. Its `sha256` is the digest of the canonical JSON
of `name`, `default_resource`, `resources` and `scopes`. In that canonical form:

- object keys and scope lists are sorted;
- `requires` appears only when non-empty, and `sensitive` and `connection` only
  when true;
- slashes and Unicode are left unescaped.

The instance catalog pins that digest. `verify` fetches the provider's
`/.well-known/api-catalog/{api}` and fails on any of these:

- a different digest, name, default resource, identifier, `requires`,
  description or flag;
- a scope the application requires but the provider lacks, on a resource or in
  its scope definitions.

It warns about a scope or resource the provider offers but this application
does not, and ignores the provider's alias resources. `verify` and `--check` also
warn, without failing, when personal tokens are accepted and the bound
`ApiEligibility` handler is not asked about them.

#### Testing with provider tokens

`BWH\Auth\Testing\ProviderApiTestIssuer` mints provider tokens locally, so an
application's tests need no running provider:

```php
$issuer = ProviderApiTestIssuer::install();
$this->withToken($issuer->tokenFor($user, 'mcp', ['mcp:use'], ['amr' => ['otp']]))
    ->postJson('/api/v1/mcp', $request)->assertOk();
```

`install()` turns `provider_api` on and pins its own key set in a file, so the
guard never fetches one. The tokens are real RFC 9068 tokens. The guard still
checks their audience, scopes, header and claims, so tests can also cover
refusals: another resource, a missing scope, an unbound subject, or a claim set
to `null` to drop it. It throws outside the `testing` and `local` environments.

### Agent API preset

Use this preset when the application itself issues tokens to MCP and REST clients.
It runs Passport in the application. Browser sign-in can independently use a
dedicated identity provider. Changing the sign-in provider leaves the agent
issuer and existing connections in place.

An application that [embeds Auth Manager](https://github.com/bherila/auth-manager/blob/main/docs/embedded-mode.md)
must leave Passport to the mounted provider. Passport configuration is process-wide.
Do not enable this preset in the host. The [provider API authorization plan](https://github.com/bherila/auth-manager/blob/main/docs/api-authorization.md)
describes the separate migration to shared issuance. Each application still serves
its own MCP tools and checks the exact audience, scopes and local permissions.

For an application running its own issuer, `AgentOAuthServer` derives URLs from
`APP_URL` and supplies the registration, consent and discovery defaults.

```php
// config/bherila-auth.php
use BWH\Auth\OAuth\Server\AgentOAuthServer;

'oauth_server' => AgentOAuthServer::config(App\Support\Scopes::descriptions(), [
    'resource_required_scopes' => ['mcp:use'],   // if an MCP connection scope must carry a resource
]),

// config/passport.php
'middleware' => AgentOAuthServer::passportMiddleware(),

// routes/web.php (outside the web group: machine endpoints)
AgentOAuthServer::routes();
```

| Setting | Value |
|---|---|
| Resource | `APP_URL/api/v1` (RFC 8707). An omitted `resource` is taken as this one; a different explicit resource is refused. |
| PKCE | S256 required for every client |
| Self-registration | `POST /oauth/register`, public clients only, ten registrations per hour per caller by default (`throttle:10,60,agent-register`). Pass another throttle as the second argument of `routes()` to change it, and keep the third part, which gives registration its own bucket. A request for `client_secret_post` or `client_secret_basic` is accepted and registered public; the response says `none`. A refusal's `error_description` names the fields at fault. |
| Token endpoint auth methods advertised | `none`, `client_secret_basic`, `client_secret_post`. Confidential clients are only ones a person registers. |
| Discovery routes | `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource/api/v1`. That's the only path whose `resource` matches, per RFC 9728. Point your MCP endpoint's `WWW-Authenticate resource_metadata` at it. A deployment mounted under a path must route the host-root well-known URL to the app. |
| Kill switch | `OAUTH_SERVER_ENABLED` |
| Passport side (applied by the package) | The scope catalog through `Passport::tokensCan()` (unless you register your own), the packaged consent view (unless you bind one), and the device-code grant off, because it would bypass the PKCE gate |

Overrides merge recursively, and a list replaces the preset's list outright.

#### Several protected resources (REST and MCP)

RFC 9728 requires a protected-resource document's `resource` to be identical to the identifier the client used, both at the path-inserted well-known URL and when reached from a `WWW-Authenticate` challenge. An MCP endpoint at `/api/v1/mcp` is therefore a resource of its own, not part of `/api/v1`. Declare each endpoint (and each alias, such as `/mcp`) as its own resource:

```php
'oauth_server' => AgentOAuthServer::config($scopes, [
    'resources' => [
        'rest' => ['path' => '/api/v1', 'scopes' => [...$moduleScopes]],
        'mcp' => ['path' => '/api/v1/mcp', 'scopes' => ['mcp:use', ...$moduleScopes]],
        'mcp_alias' => ['path' => '/mcp', 'scopes' => ['mcp:use', ...$moduleScopes]],
    ],
    'assume_omitted_resource' => 'rest',   // clients that send no `resource` get REST tokens
    'resource_required_scopes' => ['mcp:use'],
]),
```

```php
Route::middleware([ExpectOAuthResource::class.':rest', 'auth:api'])->group(...);       // /api/v1/...
Route::post('/api/v1/mcp', ...)->middleware([ExpectOAuthResource::class.':mcp', 'auth:api']);
Route::post('/mcp', ...)->middleware([ExpectOAuthResource::class.':mcp_alias', 'auth:api']);
```

- **Documents.** `AgentOAuthServer::routes()` serves one document per resource at its own path-inserted URL (`/.well-known/oauth-protected-resource/api/v1`, `.../api/v1/mcp`, `.../mcp`), each naming exactly that resource and its own `scopes_supported`.
- **Binding.** An authorization or token request must name one configured resource; naming several is refused (`invalid_target`). An omitted `resource` binds to `assume_omitted_resource`. A token is accepted only on routes expecting its resource: an endpoint and its alias are separate audiences, so a connector authorizes again if it moves between them.
- **Scope ceilings.** A resource admits only the scopes it lists. A scope may sit under several resources (module scopes on both REST and MCP); the ceiling keeps `mcp:use` off REST tokens and REST-only scopes off MCP tokens.
- **Challenges.** In the exception handler, `OAuthProtectedResource::unauthenticated($request)` returns a 401 whose `resource_metadata` names the route's own resource, from configuration rather than the request host. Test each endpoint with `assertProtectedResourceChallenge('POST', '/api/v1/mcp', $mcpResource)` from `AssertsAgentOAuthContract`, which follows the challenge as a strict client does.
- **Clients that never send `resource`** (common among chat-client connectors): with `assume_omitted_resource`, they get the default resource when their scopes fit it, otherwise the first configured resource whose ceiling admits them, and their exchanges and refreshes keep it. Custom code or refresh-token repositories must use `OAuthResourceIndicator::exchangeResource()`. Test it with `assertOmittedResourceConnection($user, 'mcp:use ...', 'POST', '/api/v1/mcp')`.
- **Personal tokens** bind to `credentials.resource` (a resource name), or the default resource.
- **Without `resources`**, `resource` is the single resource and nothing changes.

#### Browser-based agents (CORS)

`oauth_server.cors.allowed_origins` lists the origins (or `*`) allowed to call discovery, registration and the token endpoint from a browser. Listed origins get `Access-Control-Allow-Origin` (never credentials) and preflights; any other origin gets no CORS headers, and requests without an `Origin` are unaffected. An MCP endpoint's own origin policy remains the application's.

#### Accounts the application has disabled

The default credential check reloads user accounts through the bearer guard and refuses missing accounts and those marked `is_disabled`. This also applies to registering personal apps. Listing and revocation remain available. Hosts using other status fields should bind their own policy.

Publish and run the package migrations first (`2026_10_11_000000_add_provider_identity_to_oauth_credentials` adds the refresh-token owner column the policy needs), then bind a `BWH\Auth\OAuth\Credentials\CredentialOwnerPolicy` to refuse OAuth credentials for accounts your application considers unable to hold them (disabled, suspended, not approved). Every authorization code, access token (agent and personal) and refresh token is checked when issued, exchanged, refreshed and used; a refused refresh is refused without consuming the refresh token. When disabling an account, also call `app(OAuthCredentialOwners::class)->revokeAll($user)` so re-enabling it does not revive old credentials; for an account your application can no longer load (deleted, or hidden from the default query), call `revokeAllForOwnerId($id)`. It is separate from `AuthUserPolicy::canLogin()`, which answers whether someone may sign in interactively.

### Agent preset operations

- **Prune stale self-registrations daily:** `Schedule::command('bherila-auth:prune-dynamic-clients')->daily();`. The retention window is `oauth_server.dynamic_clients.retention_days`, and `last_used_at_column` must be set for recent use to count.
- **Refresh-token reuse detection** is on in the preset: presenting a rotated refresh token again revokes the whole grant (RFC 9700 section 4.14) and dispatches `OAuthRefreshTokenReused`. Publish and run `2026_12_07_000000_create_oauth_refresh_token_families` to activate it, and prune daily: `Schedule::command('bherila-auth:prune-refresh-token-families')->daily();`. See [refresh-token reuse detection](docs/oauth-refresh-token-reuse.md).
- **Client ID Metadata Documents** are off in the preset: pass `'client_metadata_documents' => ['enabled' => true]` among the overrides after running `2026_12_10_000001_create_oauth_client_metadata_documents`, and consider `allowed`/`trusted` lists. See [Client ID Metadata Documents](docs/client-id-metadata-documents.md).
- **Test your app's contract:** `use BWH\Auth\Testing\AssertsAgentOAuthContract;` in a feature test, then call `assertAgentOAuthDiscovery()`, `assertAgentOAuthLifecycle($user, 'your:scope', '/api/v1/some-protected-route')` and `assertRefreshTokenReuseRevokesGrant($user, 'your:scope', 'GET', '/api/v1/some-protected-route')`.
- **Keys:** `php artisan passport:keys`, kept out of version control, with the path set by `passport.key_path` or `PASSPORT_*_KEY`.

### API credentials (OAuth apps and personal API tokens)

Some agent connectors run the OAuth authorization-code flow; others ask for an API key. Enable the credential service to let a signed-in person create either kind for themselves:

```php
'oauth_server' => AgentOAuthServer::config($scopes, [
    'credentials' => [
        'enabled' => true,
        'token_lifetimes' => ['PT4H', 'P30D', 'P90D', 'P365D'],
    ],
]),
```

**Routes** (under `credentials.prefix`, session middleware `['web', 'auth']`):

| Method and path | Does |
|---|---|
| `GET /` | Scopes on offer, lifetimes, and the person's tokens and apps, with finished URLs |
| `POST /tokens` | Create an API token |
| `DELETE /tokens/{id}` | Revoke a token |
| `POST /apps` | Register an OAuth app |
| `DELETE /apps/{id}` | Delete an app |
| `GET /connections` | Every OAuth client holding the person's live grants, dynamic clients included |
| `DELETE /connections/{id}` | Disconnect a client: revoke only the person's grants to it |

All return JSON. Each new secret appears once, in a `201` no-store body. While the OAuth server is switched off, the two `POST` routes answer 404 and the index returns null issuance URLs.

Bind `GrantableScopes` to offer only the scopes your REST operations use. Bind `CredentialOwnerResolver`, or set `credentials.owner_model`, when your API guard loads a different model from the web guard.

#### Connected clients (agents)

`ApiCredentialService::connectedClients($user)` (and `GET /connections`) lists every OAuth client that holds an unrevoked, unexpired access or refresh token for the person, including clients that registered themselves dynamically, as MCP agents do. Each entry has `id`, `name`, `kind` (`dynamic`, `user_registered` or `first_party`; constants `ApiCredentialService::KIND_*`), `scopes` (the union over the person's live grants), `redirect_uris`, `created_at` (the client's registration), `last_issued_at` and, over HTTP, a finished `revoke_href`. No client secret is ever included. Personal-access clients are left out (personal tokens are listed and revoked individually under `/tokens`), as are revoked clients.

`last_issued_at` is when a token was last issued to this person for the client, by authorization or refresh. Passport does not record each bearer use, and the package does not add a write to every request to do so; for an agent that refreshes, the last issuance is within one access-token lifetime of its last activity. A client name chosen at dynamic registration is unverified: show `kind` and the redirect URIs next to it.

`ApiCredentialService::disconnectClient($user, $clientId)` (and `DELETE /connections/{id}`) revokes the person's authorization codes, access tokens and refresh tokens for that client, including refresh tokens whose access row was purged, and returns the number of live access tokens revoked. It never touches other people's grants to the same client or the client registration, so the person can connect it again. It is idempotent, and an unknown client is a no-op, so the answer does not reveal whether a client exists. With [durable revocation](docs/oauth-credential-revocation.md) enabled it runs under `CredentialLineages::revokingOwner($owner, $clientId, ...)`, so a grant already validated cannot be persisted afterwards. Like the other credential routes, both are session routes: an OAuth token cannot list or disconnect clients.

#### Scope groups and presets

Optional presentation for credential UIs and the consent screen. Bind `ScopePresentation` (default `UngroupedScopePresentation`: nothing changes):

```php
$this->app->bind(ScopePresentation::class, fn () => new class implements ScopePresentation {
    public function groups(): array
    {
        return [
            new ScopeGroup('time', 'Time', ['time:read', 'time:write']),
            new ScopeGroup('admin', 'Admin', ['billing:deliver'], sensitive: true, description: 'Send to clients, move money'),
        ];
    }

    public function presets(): array
    {
        return [new ScopePreset('time_logging', 'Time logging', 'Log your own time', ['identity:read', 'time:read', 'time:write'])];
    }
});
```

Validation (first use; `LogicException` naming the id or scope): every scope is in the scope catalog; a scope is in at most one group; group ids and preset ids are unique and match `[a-z0-9_]+`; a preset is not empty; a preset contains no scope from a sensitive group.

Per surface, groups keep only offered scopes in declared order, drop empty groups, and add a final `other` group (`consent.ungrouped_label`) for offered scopes in no group. A preset appears only where every one of its scopes is offered. The index adds `scope_groups` and `scope_presets`, plus `token_scope_groups` and `token_scope_presets` beside `token_scopes`, only when groups or presets are bound; `token_connection_scopes` stays ungrouped. A group is `{id, label, description, sensitive, scopes}`, a preset `{id, label, description, scopes}`; `scopes` are ids from the sibling list.

Grouping is presentation only: grants store explicit scopes, and `POST /tokens` and `POST /apps` still accept only offered scope ids (a group or preset id gets 422). When groups are bound, the consent screen lists requested scopes in `<section class="scope-group">` sections (`scope-group sensitive` with a `consent.sensitive_notice` warning), ungrouped ones under "Other permissions"; all text is escaped. Nothing is narrowed on consent unless the application turns on the choice below.

##### Choosing access at consent

By default a person approves everything an application asked for, or nothing. Set `oauth_server.consent.choose_access` to `true` to let them grant less. The consent page then offers, as radio buttons with none selected, each preset whose scopes were all requested, and last everything the application asked for (`consent.everything_label`, or the preset's own label when one covers the whole request). Each choice lists its permissions and carries the sensitive notice when it needs one.

- The code, the tokens and every refresh carry only the chosen scopes.
- Where there is a choice, the person always makes it. A new request shows the consent page even if the application already holds everything it asks for, and `prompt=none` answers `consent_required`. Clients that Passport is told to approve without asking (`skipsAuthorization`) still skip it.
- Every choice keeps the requested connection scopes (`resource_required_scopes`, such as `mcp:use`).
- There is no choice, and the page is as before, when no preset is narrower than the request or when the request includes `openid`: a sign-in is never narrowed.
- The token response states `scope`, which RFC 6749 section 5.1 requires when it differs from the request. An application that sets its own `Passport::useAuthorizationServerResponseType()` has to add it.
- A submission without one of the offered choices is refused (422) and leaves the request pending, and so is a choice that stopped being offered after the page was shown. An application with its own consent view must post the chosen `value` from `ConsentChoices::for()` as `access` before turning this on.

The choice is part of the authorization code flow only: device approval has its own page, and Passport's implicit grant, which can't state a narrower scope in its answer, is approved whole as before. An application with its own consent view should offer no choice when `response_type` is `token`.

Applications must cope with a narrower grant than they asked for. Those that don't read `scope` find out from the `insufficient_scope` challenge on the first refused call.

`sensitive` does more than mark the group where the application accepts provider tokens (`provider_api.enabled`): `RequireScopes` then checks a provider token's current status before any operation that requires one of the group's scopes. Set up the introspection credential first, or those operations answer 503 to provider tokens; see [the `provider-api` guard](#the-provider-api-guard).

##### Scope implications

A presentation may also implement `DeclaresScopeImplications` so a picker can tick requirements together:

```php
public function implications(): array
{
    return ['billing:write' => ['billing:read']];
}
```

Validation (`LogicException` naming the scope): every key and requirement is in the scope catalog; no scope requires itself; no cycles; a scope outside every sensitive group never requires one inside; each preset is closed under the implications (a preset with `billing:write` also has `billing:read`, transitively).

The index adds `scope_implications` (and `token_scope_implications` beside `token_scopes`) only when the interface is implemented and the result is non-empty. Each is `{scope id: [required ids]}`, already the transitive closure, in catalog order, limited to scopes that surface offers; an entry with nothing left is dropped. Ids are strings.

Implications are presentation, like groups: `POST /tokens` and `POST /apps` do not add an implied scope and do not reject a set missing one, and authorization never infers one scope from another, so no existing grant widens.

#### Refresh-token client ownership

Publish and run `2026_10_11_120000_add_client_id_to_oauth_refresh_tokens` before purging more expired access-token rows. It adds a nullable, indexed `client_id` to the refresh-token table on the Passport connection and backfills rows whose access token still exists. An existing application-owned column and its non-null values are preserved; rollback retains the column.

The resource repository records the client from the validated grant on issuance and rotation. Deleting an app then revokes its refresh credentials even after their access-token rows disappear, while leaving other clients' credentials alone. Linked-access revocation still works with unmigrated schemas and nullable legacy associations. Already orphaned rows without a stored client association cannot be recovered by this migration and must be revoked separately.

#### Personal API tokens that open an MCP connection (opt-in)

By default no credential the service issues carries an MCP connection scope (any `resource_required_scopes` entry, such as `mcp:use`): a pasted API token reaches REST and per-module endpoints, never an endpoint that requires the connection scope. Some agent clients connect to a remote MCP server only with a static bearer key and cannot run the authorization-code flow. To let personal API tokens serve them, name the connection scopes a token may carry:

```php
'credentials' => [
    'enabled' => true,
    'token_lifetimes' => ['PT4H', 'P30D', 'P90D', 'P365D'],
    'personal_token_connection_scopes' => ['mcp:use'],      // default []: off
    'personal_token_connection_max_lifetime' => 'P30D',     // the default
],
```

**The tradeoff.** Such a token is a long-lived static key with connection rights. Nobody sees a consent screen naming the client that uses it, it works from anywhere until it expires or is revoked, and anyone who copies it can connect as its owner. Prefer an OAuth app, or the dynamic-registration flow, for any client that can run OAuth; turn this on only for the ones that cannot.

What the opt-in does, and does not:

- **Offer.** Only listed scopes that are also `resource_required_scopes` entries, in the scope catalog, and not in `credentials.excluded_scopes`. They are offered to personal tokens only, never to OAuth apps (which reach a connection through consent). The index adds `token_connection_scopes`, `connection_token_lifetimes`, and a `connection` flag on each listed token; with the opt-in off the index is unchanged.
- **Cap.** A token carrying any connection scope may have only an offered lifetime no longer than `personal_token_connection_max_lifetime`; a longer request is refused (422). An invalid value offers no connection scope at all. Once opted in, the cap also covers a connection scope a custom `GrantableScopes` binding already offered.
- **Bind.** Like every personal token, it is bound to the configured protected resource (RFC 8707): the row's resource column, the JWT `aud` and `resource` claims. It is accepted only on routes marked with `ExpectOAuthResource` for that resource, and the route still checks scopes, so a token without the connection scope is refused at the connection endpoint.
- **Unchanged.** Issuance stays browser-only with the secret returned once (no-store); listing, revocation and expiry behave as for any personal token. Removing a scope from the list stops new tokens but does not revoke tokens already issued: revoke those from the listing (they are flagged `connection`), and keep the cap short so they age out.

### OAuth client integration

`BWH\Auth\OAuth\OAuthClient` owns state and PKCE generation, authorization redirects,
authorization-code exchange, and validation of the provider identity response. The consuming
application still owns local-user lookup/provisioning, account-state policy, login, auditing,
and the post-login destination.

Configure `OAUTH_PROVIDER`, `OAUTH_PROVIDER_URL`, `OAUTH_CLIENT_ID`,
`OAUTH_CLIENT_SECRET`, and `OAUTH_REDIRECT_URI`, then delegate from the app controller:

```php
public function redirect(Request $request, OAuthClient $oauth): RedirectResponse
{
    return $oauth->redirect($request);
}

public function callback(Request $request, OAuthClient $oauth): RedirectResponse
{
    $identity = $oauth->identityFromCallback($request);
    $user = $this->resolveLocalUser($identity);

    Auth::login($user);
    $request->session()->regenerate();

    return redirect()->intended('/');
}
```

The package deliberately does not match or bind users by email. That decision is
application-specific and must not silently replace a trusted provider-subject binding.

The identity carries the provider's `email_verified` claim as `$identity->emailVerified`: `true`
for `true` or `"true"`, `false` for any other value that is present, `null` when absent. The
package's `RelyingPartyLoginController` refuses `false` by default; a custom callback decides for
itself (see [relying-party login](docs/relying-party-login.md#unverified-provider-addresses)).

The callback refuses a response with `OAuthCallbackRejected` (403) unless its `state` names the
flow this session started (spent on first use, and no older than `oauth_client.pending_flow_ttl`),
the signed-in person is the one who started it, and any RFC 9207 `iss` is exactly
`oauth_client.issuer` (`OAUTH_PROVIDER_ISSUER`, default `base_url`). Set
`OAUTH_AUTHORIZATION_RESPONSE_ISS` to `required` (or `advertised`) once the provider sends `iss`,
so a response without it is refused too.

#### Several authorization servers

To call other applications' APIs for a person, configure each as an entry of
`oauth_client.servers` with its exact `issuer` and its own `redirect_uri`, and use
`$oauth->forServer('svc')->redirect($request)`, `->tokensFromCallback($request)` (an
`OAuthTokens`) and `->refreshTokens($refreshToken)`. Named connect flows require a signed-in
user at both redirect and callback; guest sign-in through the default provider is unchanged.
To sign a guest in through a named server (federated sign-in), opt in with
`->redirectForSignIn($request)` and `->signInFromCallback($request)`: the flow is bound to a
value held in the browser's session, limited per browser and per address, and returns the
upstream issuer and identity without its tokens. See
[guest sign-in through a named server](docs/oauth-authorization-servers.md#guest-sign-in-through-a-named-server).
A person already signed in can sign in there again without being signed out
(`->redirectForReauthentication()` and `->reauthenticateFromCallback()`), bound to both the
browser and that person: see
[re-authentication](docs/oauth-authorization-servers.md#re-authentication-through-a-named-server).
Named pending flows live in a shared cache,
independently of concurrent session saves, and are bound to their person, server, issuer,
callback, resource and verifier. They are consumed once under an atomic cache lock before any
check or exchange. `oauth_client.pending_flow_cache_store` selects a store, or null uses the
configured default; use a persistent shared store with atomic locks and owner inspection.
Named starts admit at most `oauth_client.pending_flow_max_active` (default ten) active
flows per identity realm, raw local user ID and server across sessions/workers. A full
quota refuses a new start with 429; it never evicts a valid flow. TTL still bounds retention.
Throttle connect routes separately. The explicit `oauth_client.identity_namespace` defaults
to `legacy`, declaring one realm with globally unique IDs; hosts with overlapping guard/tenant
IDs bind `IdentityNamespaceResolver` from trusted context at both start and callback.
The same realm binds remembered recent authentication. **The 0.29 minor changes admission
across sessions:** drain old workers and pending flows before relying on its bound, and
restart legacy flows/reauthenticate when adopting a nonlegacy realm. `iss` is checked before the code is
exchanged. `SameSubject::matchesUser($owner, $provider, $subject)` confirms that the account a
token belongs to is the local owner's. See
[docs/oauth-authorization-servers.md](docs/oauth-authorization-servers.md).

For per-connection settings and outbound request policy, use
`forServerSettings($name, $settings, $transport)`; it returns an isolated named client without
changing global configuration. The optional `OAuthHttpTransport` prepares metadata, token,
refresh and identity requests. See [explicit settings and HTTP policy](docs/oauth-authorization-servers.md#explicit-settings-and-per-client-http-policy).

#### Signing out, and the application list

Two things every relying party needs, and which four of them had drifted apart on before
they were lifted here.

`BWH\Auth\Concerns\SignsOutThroughProvider` ends the local session and then hands off to
the provider's end-session endpoint. Ending only the local session is not signing out: the
provider still recognises the person, so the next protected page sends them back for
authorization and is handed an identity with no prompt — a button that visibly does nothing.

```php
class OAuthLoginController extends Controller
{
    use SignsOutThroughProvider;

    public function logout(Request $request, OAuthClient $oauth): RedirectResponse
    {
        return $this->signOutThroughProvider($request, $oauth);
    }

    // Optional; a no-op unless the application keeps an audit trail.
    protected function afterLocalSignOut(Request $request, ?Authenticatable $user): void
    {
        $this->auditLoggedOut($request, $user);
    }
}
```

Pass a second argument to choose where the provider returns the person; it defaults to this
application's root and must be absolute, because the provider validates it against the
origins registered for this client. An address it does not recognise lands them on the
provider rather than being followed, so a misconfiguration degrades instead of becoming an
open redirect.

`BWH\Auth\OAuth\ProviderApplications` holds the sibling applications the provider reported,
so an app switcher can render without a second round trip. Store it in the callback once the
application has decided to admit the person, and read it where the page is composed:

```php
ProviderApplications::remember($request, $identity->apps);   // in callback()
ProviderApplications::forRequest($request);                  // in Blade, Inertia, a view composer
```

For signed-in navigation, share `ProviderApplications::switcher($request)` as a private
page prop or in the application's authenticated account response. It returns `null` for
guests, local-only accounts, view-as sessions and missing configuration. The payload
contains `providerUrl`, `launcherPath` and `applications`. It uses the configured sign-in
provider and `oauth_client.application_launcher_path` (default `/applications`). No
provider call is made. The account page is at `/settings` under the provider base.

The standard login controller already records the application list. A session without
a matching provider login baseline gets an empty list with the provider shortcuts.
The snapshot can change at the next sign-in. Use the provider launcher for up-to-date
access and let each destination perform its own admission checks.

Keeping it server-side is the point: the set of applications that exist is never compiled
into a JavaScript bundle, so downloading the front end tells an anonymous visitor nothing
about what else is deployed. Gate the injection on the person being signed in.

`OAuthClient::isConfigured()` answers whether a client has been issued for this application
without aborting, which the other methods cannot do — they 503 on a missing setting, the
right answer for a half-configured deploy and the wrong one for an app that is meant to run
without a provider at all. Use it to 404 the OAuth routes, or to fall back to a local
sign-in, in environments that have no client.

Bind `BWH\Auth\Contracts\AuthUserPolicy` when an app needs custom login gates or redirects.

Bind `BWH\Auth\Contracts\AuthAuditLogger` only when an app wants to override the built-in audit behavior (for example, to mirror events into its own broader audit table). Most apps should instead use the database driver described below.

#### Optional launcher icons

If the identity provider supports application artwork, the application can publish
its own public icon using its existing confidential sign-in client. Run the command
when the artwork changes. Choose a local square PNG, 16–512 pixels per side, up to
128 KiB. The command prints the digest of the provider's stored image.

```sh
php artisan bherila-auth:publish-icon public/icon.png
```

To display icons, register your own routes. Load the private switcher response
when the user opens the menu or after the page renders. Keep the login callback
and initial page on the standard local helper. For example, use a session route
for the menu and a stateless route for the public images.

```php
use BWH\Auth\OAuth\ApplicationArtwork;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/switcher', function (Request $request, ApplicationArtwork $icons) {
    return response()->json(['switcher' => $icons->switcher($request)])
        ->header('Cache-Control', 'private, no-store');
})->middleware(['web', 'auth']);

// In a stateless route file mounted at /api.
Route::get('/application-icons/{digest}.png', [ApplicationArtwork::class, 'icon'])
    ->where('digest', '[a-f0-9]{64}');
```

The optional `artwork` map is keyed by normalized launch URL. The helper requests
only the first 32 unique eligible HTTPS destinations in the signed-in snapshot.
It caches metadata for five minutes and keeps the links usable if artwork is
unavailable. If your routes have a different prefix, pass the root-relative image
directory as the second argument to `switcher()`, such as `'/identity/icons'`.

Only the upload and metadata requests send client credentials. The image route
fetches public PNGs from the configured provider, checks the size, content type
and SHA-256 digest, and serves immutable same-origin images. No package routes
are registered for this feature.

### canLogin() — the single gate for account state

`AuthUserPolicy::canLogin()` is the **single source of truth** for "is this account allowed to proceed through any login flow." The default implementation duck-types `$user->canLogin()` and falls back to checking `$user->is_disabled`. Apps with additional account-state columns (e.g. `approved_at`, `email_verified_at`, or a role whitelist) must bind a custom policy and encode **all** conditions in `canLogin()`. It gates the identity-provider callback too, so never use it to mean "not bound to the provider". That is [`LocalCredentialPolicy`](docs/relying-party-login.md#local-credentials-for-provider-bound-accounts):

```php
// app/Auth/AppUserPolicy.php
class AppUserPolicy extends DefaultAuthUserPolicy
{
    public function canLogin(Authenticatable $user, Request $request): bool
    {
        return $user->approved_at !== null
            && ! $user->is_disabled;
    }
}

// AppServiceProvider::register()
$this->app->bind(AuthUserPolicy::class, AppUserPolicy::class);
```

The package calls `canLogin()` automatically from:

- `RequireActiveUser` middleware, applied to the package's audit-log, password-change,
  password-confirmation and passkey-management routes
- `canPasskeyLogin()` in the default policy (passkey auth delegates here)
- The 2FA `completeLogin()` path, which refuses an account `canLogin()` rejects before signing it
  in, then uses `redirectAfterLogin()` for the destination
- The post-reset sign-in (the password still changes; no session is handed out), break-glass
  sign-in links and `RelyingPartyLoginController`'s callback

Apps must also call `canLogin()` from their own:

1. **Primary password-login controller** — before `Auth::attempt()` or after resolving the user.
2. **Email-verification callback** — after marking the email verified, call `canLogin()` and use
   `redirectAfterLogin()` (not a hardcoded path) so a just-verified but still-pending user goes to
   the pending page rather than into the app. Hardcoding `/pending` in the verification handler
   causes approved users who verified their email to be falsely shown the pending page.

### Protecting admin gates against pending/disabled accounts

When setting `audit.admin_ability`, the Gate ability definition must verify **both** admin role and active-account state. The package applies `RequireActiveUser` on top, but your Gate definition should be correct independently (it may be called from other locations):

```php
// AppServiceProvider::boot()
Gate::define('admin-only', function (User $user) {
    // WRONG: only checks role — a pending admin bypasses account-state checks
    // return $user->is_admin;

    // CORRECT: role AND account state
    return $user->is_admin
        && $user->approved_at !== null
        && ! $user->is_disabled;
});
```

### Backfilling approved_at after adding an approval column

If you add an `approved_at` (nullable, null = pending) column to your existing `users` table, every pre-existing row will be null after migration, instantly locking out all current users — including the primary admin. Before deploying the migration to production, add a backfill step in your migration (or a separate migration) to grandfather existing rows:

```php
// In your migration's up() method, after adding the column:
DB::table('users')
    ->whereNull('approved_at')
    ->update(['approved_at' => now()]);
```

Alternatively, make null mean "approved" and use a different sentinel (e.g. a `pending` boolean), but document the convention clearly.

## Break-glass sign-in over SSH

An application that signs everyone in through the identity provider still needs a way in when
the provider is down or an account is stuck. Instead of keeping a local password and an emailed
code for one emergency account, an operator with shell access to the application host prints a
single-use, short-lived sign-in link for a named account:

```sh
php artisan bherila-auth:sign-in-link admin@example.com --reason="Provider outage, incident 42"
```

Shell access is the factor: no password, no email, no remembered device. The provider runs on a
different host, so this works during a provider outage.

### Turning it on

Off by default. Publish and run the migration (it is in the `bherila-auth-migrations` set and
creates `auth_sign_in_links`), then:

```
BHERILA_AUTH_SIGN_IN_LINKS_ENABLED=true
```

| Setting (`sign_in_links.*`) | Env | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | `BHERILA_AUTH_SIGN_IN_LINKS_ENABLED` | `false` | Registers the routes and lets the command issue links. Turning it off also ends existing break-glass sessions at their next request. |
| `ttl_minutes` | `BHERILA_AUTH_SIGN_IN_LINK_TTL_MINUTES` | `10` | How long a link lives when the operator gives no `--ttl`. |
| `max_ttl_minutes` | `BHERILA_AUTH_SIGN_IN_LINK_MAX_TTL_MINUTES` | `30` | The longest `--ttl` the command accepts. |
| `session_lifetime_minutes` | `BHERILA_AUTH_SIGN_IN_LINK_SESSION_LIFETIME_MINUTES` | `60` | How long the signed-in session lasts, counted from sign-in. `null` or `0` leaves only the application's session lifetime. Lowering it also shortens sessions that already exist. |
| `redirect` | `BHERILA_AUTH_SIGN_IN_LINK_REDIRECT` | `null` | Where a successful sign-in lands. `null` uses `AuthUserPolicy::redirectAfterLogin()`. |
| `guard` | | `null` | The session guard the link signs in to. `null` is the default guard. |
| `middleware_group` | | `web` | The group the package appends `EndExpiredSignInLinkSessions` to. `null` to register it yourself. |

The routes also follow `routes.enabled`, `routes.prefix` and `routes.middleware`. `APP_URL` must
be the application's public origin: the command builds the link from it, `routes.prefix` and the
secret.

### Operator procedure

1. On the application host, run the command with the account's id or exact email address and the
   reason:

   ```sh
   php artisan bherila-auth:sign-in-link 7 --reason="Provider outage, incident 42" --ttl=5
   ```

   It refuses while the feature is off, for an argument that matches no account or more than one
   (ids and addresses are matched exactly), without a reason (at most 255 characters), and for a
   `--ttl` above `max_ttl_minutes`. It warns, without refusing, when the account's sign-in policy
   refuses it now; the policy is checked again, authoritatively, when the link is used.
2. It prints the URL once. Open it in a private window on the device that needs the session.
   The page names the account (masked) and asks for confirmation. Opening it spends nothing, so a
   chat previewer or link scanner that fetches it does no harm.
3. Press **Sign In**. The link is spent at that moment, whatever happens next.
4. When done, sign out. To withdraw links that were not used:

   ```sh
   php artisan bherila-auth:sign-in-link 7 --revoke
   ```

   This revokes every unused, unexpired link for the account, and works with the feature off.

### What happens on use

`GET {prefix}/auth/sign-in-link/{token}` shows the confirmation page for a usable link. An unknown,
malformed, expired, used or revoked link gets one generic `404` page, "This link can't be used.",
and nothing is spent or recorded. Both routes carry the `bherila-auth.sign-in-link` limiter and
answer with `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer`, because the URL
carries the secret.

`POST {prefix}/auth/sign-in-link/{token}`:

1. Spends the link with one conditional update (`WHERE token_hash = ? AND used_at IS NULL AND
   revoked_at IS NULL AND expires_at > now`), recording `used_at` and `used_ip`. Of two concurrent
   submissions only one passes; every other request gets the generic page.
2. Loads the account through the guard's user provider and asks `AuthUserPolicy::canLogin()`. A
   refusal shows the generic page, and the link stays spent.
3. Invalidates the session (nothing from an earlier sign-in in that browser carries over), signs
   the account in without remember-me, and marks the session.
4. Audits `sign_in_link_used`, writes an application log warning, dispatches
   `BWH\Auth\Events\SignInLinkUsed($user, $link)`, and redirects.

`LocalCredentialPolicy` is not consulted: the link is not a credential the person holds, so a
provider-bound account whose local credentials are refused can still be let in this way.

### The session marker

A session signed in with a link carries `SignInLinkSession::SESSION_KEY`
(`bherila_auth.sign_in_link`):

```php
['link_id' => 42, 'user' => '7', 'guard' => 'login_web_…', 'link_issued_at' => 1767225600,
 'signed_in_at' => 1767225660, 'expires_at' => 1767229260]
```

Read it with `BWH\Auth\SignInLinks\SignInLinkSession::active($request, $user, $guard)`, which is
true only while the feature is on, the marker names this account (and guard), and it has not
expired. Any other sign-in on the same session removes the marker.

- **The lifetime is enforced by the package.** `EndExpiredSignInLinkSessions` is appended to the
  `web` group. Once a marked session has expired, the feature is off or the marker is malformed, it
  logs the guard out, invalidates the session and answers like an ended provider session: JSON
  `401`, or a redirect to `provider_identity.expired_redirect_route` (else `/`). Sessions without
  a marker pass straight through. If you authenticate sessions on routes outside the `web` group,
  add the middleware there too (with the guard name as a parameter for a non-default guard).
- **The package's provider gate lets it through.** `RequireActiveProviderSession` skips the
  provider check for an active break-glass session, so it keeps working while the provider is
  unreachable. Once expired it is checked like any other session and, having no provider baseline,
  ends. Ordinary sessions are checked exactly as before.
- **Your own provider gates must do the same.** Any middleware of yours that requires a
  provider-bound session, or logs out sessions without provider tokens, should allow
  `SignInLinkSession::active($request, $user, $guard)` before it asks the provider or looks for
  tokens. Code that needs provider tokens (calling the provider's APIs on the person's behalf)
  has none in this session and should degrade rather than end the session.
- **Step-up still needs the provider.** `RequireRecentAuthentication` is never satisfied by a
  break-glass session: it has no provider authentication context.
- **Signing out stays local.** `RelyingPartyLoginController::signsOutLocallyOnly()` returns true
  for a marked session by default, so signing out does not hand off to a provider that may be
  down.

### What is audited

Through the bound `AuthAuditLogger` when it also implements
`BWH\Auth\Contracts\SignInLinkAuditLogger` (every logger extending `AbstractAuthAuditLogger` does;
`DatabaseAuthAuditLogger` persists them), all with `auth_method = sign_in_link`:

| Event | When | Detail |
| --- | --- | --- |
| `sign_in_link_created` | the command issued a link | `reason` is the operator's reason; `metadata` has `link_id`, `created_by`, `expires_at`; no address (console) |
| `sign_in_links_revoked` | `--revoke` | `metadata.revoked` (count), `metadata.revoked_by` |
| `sign_in_link_used` | a link signed in | the request's address, user agent and session, `metadata.link_id` |
| `sign_in_link_rejected` | a submitted link signed nobody in | `reason`: `unknown`, `expired`, `used`, `revoked`, `refused` (policy) or `missing_account` |

Creation, revocation, use and rejection are also written to the application log. The link row
itself keeps `reason`, `created_by` (the OS account running the command, with the `sudo` caller
when there is one), `expires_at`, `used_at`, `used_ip` and `revoked_at`, whatever the audit
driver. Neither the secret nor its hash is written to the audit log or the application log.

### Threat model

Whoever can run artisan on the application host already holds the database, the application key
and the session store, and could sign in as anyone without this command. The link gives them
nothing new except a recorded, bounded way in. It must give nothing to anyone else:

- **The secret.** 32 random bytes, base64url, printed once; only its SHA-256 hash is stored, so a
  read of the database yields no usable link. It never reaches a log, an audit row or the
  rate-limiter cache (which keys on its hash).
- **Interception.** A link is single-use and expires in minutes (at most `max_ttl_minutes`). The
  GET page does not spend it, so a previewer cannot burn it; signing in takes the POST, with the
  session's CSRF token. Move it only over a channel you trust; better, copy it from the terminal
  yourself.
- **Guessing.** 256-bit secrets, a named per-IP and per-link limiter, and one generic answer for
  every unusable link.
- **A long-lived back door.** The session lasts `session_lifetime_minutes` (60 by default), has no
  remember-me cookie, and ends when the feature is turned off.
- **Disabled accounts.** `canLogin()` is checked when the link is used, not only when it is issued.

## Login audit logging

The package can own a single append-only audit log for authentication events, so consuming apps no longer hand-roll their own login-audit table and writer.

### Enable it

```sh
php artisan vendor:publish --tag=bherila-auth-config
php artisan vendor:publish --tag=bherila-auth-migrations
php artisan migrate
```

Then set the driver in `.env`:

```
BHERILA_AUTH_AUDIT_DRIVER=database
```

The driver defaults to `null` (a no-op `NullAuthAuditLogger`), so an app that has not published/run the migration is unaffected and never hits a missing table. Setting it to `database` binds `DatabaseAuthAuditLogger`, which writes one row per event into the `bherila-auth.audit.table` table (default `auth_audit_log`).

### What gets recorded

The package's own controllers/services already report passkey, 2FA, and password reset/change events. For **primary password login and logout**, the package does not own the login controller, so the app calls the contract from its own login flow. Use the `LogsAuthEvents` trait:

```php
use BWH\Auth\Concerns\LogsAuthEvents;

class LoginController
{
    use LogsAuthEvents;

    public function login(Request $request)
    {
        // ... resolve $user, attempt credentials ...
        if (! $ok) {
            $this->auditLoginFailed($request, $user, $request->input('email'), 'Invalid credentials');
            // ...
        }

        $this->auditLoginSucceeded($request, $user); // method defaults to 'password'
    }

    public function logout(Request $request)
    {
        $this->auditLoggedOut($request, $request->user());
        // ...
    }
}
```

`auth_method` is a free-form string (e.g. `password`, `passkey`, `two_factor`, `dev`). Failed logins for unknown emails are recorded with a null `user_id` and the attempted `email`.

### Schema

`auth_audit_log` columns: `id`, `user_id` (nullable), `acting_user_id` (nullable), `acting_subject` (nullable; the [view-as](docs/impersonation.md) actor, added by `2026_12_10_000000_add_acting_subject_to_auth_audit_log`), `email`, `event`, `auth_method`, `succeeded`, `reason`, `ip_address` (`varbinary(16)` on MySQL / `blob` on SQLite, via `BWH\Auth\Casts\BinaryIpAddressCast`), `user_agent`, `session_id`, `is_suspicious`, `metadata` (json), timestamps. Event-name constants live on `BWH\Auth\Models\AuthAuditLog` (`EVENT_LOGIN_SUCCEEDED`, etc.). The client IP is resolved via `BWH\Auth\Support\ClientIp`, which uses Laravel's `Request::ip()` — so it only honours `X-Forwarded-*` headers from configured trusted proxies. **Apps behind Cloudflare or a load balancer must configure Laravel's TrustProxies** (in `bootstrap/app.php`) so the real client IP is recorded; otherwise forwarded headers are ignored to prevent audit-log IP spoofing.

### Read endpoints (optional)

Set `BHERILA_AUTH_AUDIT_ROUTES=true` to register read endpoints (the package ships no UI; render your own and call these or query `AuthAuditLog`):

- `GET /api/auth/audit-log` — the authenticated user's own history (paginated)
- `POST /api/auth/audit-log/{id}/suspicious` — flag/unflag one of the user's own entries
- `GET /api/auth/audit-log/all` — cross-user admin list, gated by the `bherila-auth.audit.admin_ability` Gate ability (route returns 403 unless that ability is configured and allowed)

### Retention

Retention is **off by default** (`bherila-auth.audit.retention_days = null`), so nothing is ever pruned. To enable pruning, set `BHERILA_AUTH_AUDIT_RETENTION_DAYS` and run the artisan command:

```bash
php artisan bherila-auth:prune-audit-log
```

The command deletes all rows older than `bherila-auth.audit.retention_days` and prints the count of removed rows. It is a no-op when `retention_days` is `null`. Only a whole number of days from 1 through 36500 turns pruning on: a blank value, `0` or anything else keeps every row, and the command prints a warning.

> **v0.34.10 and earlier:** a blank value or `0` deleted the whole log. Leave the variable out of `.env` on those versions.

To run it automatically, add it to your application's scheduler (optional):

```php
// bootstrap/app.php or a scheduler
$schedule->command('bherila-auth:prune-audit-log')->daily();
```

You can also continue to use Laravel's built-in prune infrastructure if you prefer:

```php
Schedule::command('model:prune', ['--model' => [\BWH\Auth\Models\AuthAuditLog::class]])->daily();
```

### Anonymization

Set `BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS` to strip personal details from older rows and keep the events. It is **off by default** and independent of retention:

```php
$schedule->command('bherila-auth:anonymize-audit-log')->daily();
```

The command clears `email`, `ip_address`, `user_agent` and `session_id`, and removes the metadata keys listed in `bherila-auth.audit.anonymize_metadata_keys` (dot notation; `impersonation.actor_name` by default). The row, its event, time, outcome, `user_id`, `acting_user_id`, `acting_subject`, `reason` and other metadata stay, so while the account exists the row still points to it. List any metadata keys of your own that hold personal details, and keep them out of `reason`. A number in a key is a list position or an object's key; a listed list item becomes `null`, so the others keep their places. Do not list `impersonation` or `impersonation.actor_subject`: on rows without `acting_subject` they are the only record of who was viewing as someone, and the actor filter would no longer find those rows.

Only a whole number of days from 1 through 36500 turns it on; anything else strips nothing, and the command prints a warning. Stripping cannot be undone. The login throttle counts recent rows by email and IP address, so keep the setting longer than `bherila-auth.throttle.decay_minutes`. An application that copies rows elsewhere first can call `(new AuthAuditLog)->anonymizeAll(beforeId: $id)` to leave the uncopied rows alone.

### Deleting an account

The table's foreign keys only unlink an account's rows: the email, IP address, browser and session ID stay in them. Clear those where the account is permanently deleted, in the same transaction and before the account row goes:

```php
app(\BWH\Auth\Services\AuthAuditErasure::class)
    ->erase($user->id, $user->email, $user->oauth_subject);
```

The last argument is the account's provider subject; read it from your own column if `provider_identity.binding.subject_column` names another one.

It clears the email, IP address, browser and session ID from rows about the person and from unlinked rows naming the same address, such as failed sign-ins. When an administrator acted on the account, only the email goes: the network details are the administrator's. Rows where the person acted on someone else's account lose the person's network details. `reason` and `metadata` stay, so keep personal details out of them. The login throttle no longer counts attempts cleared this way. Do not use it on rows sealed in a tamper-evident chain: changing one breaks the chain.

> **Since 0.4.2.** The `bherila-auth:prune-audit-log` artisan command was added in 0.4.2.

> **Since 0.2.0.** The audit-log table, default database logger, `BinaryIpAddressCast`, `ClientIp`, the `LogsAuthEvents` trait, read endpoints, retention, and the `loginSucceeded`/`loginFailed`/`loggedOut` contract methods were added in 0.2.0. The contract gained methods; implementations should extend `BWH\Auth\Services\AbstractAuthAuditLogger` (which provides no-op defaults) rather than implementing the interface directly.

## Trusted proxies

Every per-client limit, including login throttling, client registration, token exchange and your own API throttles, keys on `Request::ip()`. Behind a CDN that's the edge's address unless the edge is trusted, so every client behind one edge shares a budget. Trusting `*` is unsafe wherever the origin also answers direct connections, because anyone could forge their address.

Opt in to let the package configure Laravel's `TrustProxies` for you:

```dotenv
BHERILA_AUTH_TRUSTED_PROXIES=true
TRUSTED_PROXIES=cloudflare   # or a comma-separated list, or * behind a firewall, or empty
```

| `TRUSTED_PROXIES` | Trusts |
|---|---|
| `cloudflare` (default) | the one Cloudflare edge each request came through: a peer inside Cloudflare's published IPv4/IPv6 ranges, shipped with the package (`TrustedProxies::CLOUDFLARE`), or `bherila-auth.trusted_proxies.cloudflare` if you pin your own list |
| `10.0.0.1, 192.0.2.0/24` | exactly those addresses and ranges, each of them a proxy wherever it appears in the chain; `cloudflare` can appear in the list too, for a proxy of your own between Cloudflare and the application |
| `*` | every peer; only safe when a firewall admits nothing but the proxy |
| empty | nothing; right when no proxy is in front |

- **Headers honoured:** only `X-Forwarded-For` and `-Proto`. Never `X-Forwarded-Port` (Cloudflare passes a client-supplied one through) or `X-Forwarded-Host`.
- **The client address** is the rightmost one that isn't a trusted proxy, i.e. the address the edge appended. Anything the client wrote further left is ignored.
- **Cloudflare is one hop.** Its ranges decide which peer may be an edge; they do not make every address inside them a proxy. With `cloudflare` in the setting, the package trusts, per request, your other listed entries plus the single edge that connected (to the application, or to your listed proxies in front of it). The address that edge appended is the client even when it is itself a Cloudflare address, as it is for a request made from Cloudflare's own network (a Worker on another zone arrives as `2a06:98c0:3600::103`), so such requests share that address's limits. A global middleware (`TrustConnectingEdge`, placed directly after Laravel's `TrustProxies` when the setting is applied) does this; an application that replaces the HTTP kernel's global middleware keeps it directly after `TrustProxies`.
- **Authenticate the edge.** Any Cloudflare customer's traffic comes from the same ranges. Admit only your own zone at the origin (Authenticated Origin Pulls with your zone's certificate, or a tunnel), as Cloudflare's own guidance for address-based limits says.
- **Drift check:** run `php artisan bherila-auth:check-cloudflare-ranges` from a scheduled CI job. It exits `1` with an add/remove list when Cloudflare revises its ranges, and `2` if they can't be fetched.

## Login throttling

The package can also enforce a password-login lockout using the same append-only `auth_audit_log` table. It is **off by default** and has no effect until a consuming app enables it and calls the service from its own password-login controller:

```
BHERILA_AUTH_AUDIT_DRIVER=database
BHERILA_AUTH_THROTTLE_ENABLED=true
BHERILA_AUTH_THROTTLE_MAX_ATTEMPTS=5
BHERILA_AUTH_THROTTLE_DECAY_MINUTES=15
# email | ip | email_ip (default)
BHERILA_AUTH_THROTTLE_KEY=email_ip
```

This package does not wrap arbitrary app `/login` routes. If the app disables package auth routes or owns primary login locally, the local login controller is responsible for inspecting the throttle before `Auth::attempt()` and recording blocked attempts.

When enabled, inspect once per attempt using a shared cache with atomic locks across all workers.
An allowed inspection reserves the configured key until Laravel terminates the request. Record the
outcome synchronously before returning. A concurrent request gets a one-second retry delay. A crashed
worker's reservation expires after 120 seconds, so keep the login request timeout below this limit.

Use `BWH\Auth\Concerns\ThrottlesLoginAttempts` alongside `LogsAuthEvents`:

```php
use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\Auth\Concerns\ThrottlesLoginAttempts;

class LoginController
{
    use LogsAuthEvents;
    use ThrottlesLoginAttempts;

    public function login(Request $request)
    {
        $email = $request->input('email');
        $state = $this->inspectLoginThrottle($request, null, $email);

        if ($state->locked) {
            $this->auditLoginBlocked($request, null, $email, 'password', $state);

            return response()->json([
                'message' => 'Too many login attempts.',
                'retry_after' => $state->availableInSeconds(),
            ], 429);
        }

        // ... attempt credentials ...
        if (! $ok) {
            $this->auditLoginFailed($request, $user, $email, 'Invalid credentials');
            // ...
        }

        $this->auditLoginSucceeded($request, $user);
    }
}
```

The throttle counts recent `login_failed` rows matching the auth method and the configured `throttle.key`: the normalized email (`email`), the resolved client IP (`ip`), or both (`email_ip`, the default). Second-factor failures (`two_factor_failed`) are excluded by event, so a wrong 2FA code never counts toward credential lockout. A later `login_succeeded` row for the same key resets the count. Blocked requests can be recorded as `login_blocked` rows via `auditLoginBlocked()`, but those rows do not extend the lockout window.

Pick the key strategy to match your threat model: `email` mitigates per-account credential stuffing but lets an attacker lock a victim out by spamming failures for their address; `ip` bounds a single noisy source but can affect users behind a shared NAT/CGNAT egress; `email_ip` (default) is the most conservative and only locks a specific account+source pair.

Because throttling is audit-log-backed, apps must enable the database audit driver, run the package audit migration, record failed/successful primary login events, and configure Laravel trusted proxies correctly.

## Delegated application access verification

`BWH\Auth\OAuth\DelegatedAccess` provides consumer primitives for the
[delegated application access contract](https://github.com/bherila/auth-manager/issues/33).
It does not install a signing service or grant application access, and it exposes a route only
when an application binds an adapter ([Serving the endpoint](#serving-the-endpoint)).
`lcobucci/jwt` is an explicit runtime dependency; Passport
remains optional for consumers that do not run an authorization server.

Construct `ActorAssertionVerifier` from trusted local configuration: the exact
HTTPS issuer, the exact HTTPS adapter endpoint, the application registry key,
a `kid => RSA public key PEM` map, and a `NonceStore`. An explicitly configured issuer
may include a mount path such as `/auth` or `/tenant/auth`, using unreserved ASCII
path segments. Empty, dot and dot-dot segments, percent escapes and backslashes are
refused; the URL limit remains 2048 bytes. A trailing issuer slash is removed before
exact claim matching. The complete issuer path remains part of the identity and
nonce namespace and must match the sign-in provider's configured base URL.
URLs may not contain credentials, query strings, or fragments.
Keys and endpoint URLs are never discovered from assertion headers.

```php
use BWH\Auth\OAuth\DelegatedAccess\ActorAssertionVerifier;
use BWH\Auth\OAuth\DelegatedAccess\DatabaseNonceStore;

$verifier = new ActorAssertionVerifier(
    issuer: 'https://identity.example.test',
    endpoint: 'https://application.example.test/application-access',
    application: 'example-app',
    publicKeys: ['integration-v1' => $pinnedPublicKeyPem],
    nonces: new DatabaseNonceStore($dedicatedNonceDatabaseConnection),
);
$actorSubject = $verifier->verify($assertion, $request->method(), $request->getContent());
```

Verification requires RS256, the `application-access+jwt` type, an exact audience,
issuer, application and POST method, and the SHA-256 of the **original request
bytes**. Assertions last at most 60 seconds with five seconds of clock tolerance.
Successful verification atomically consumes the nonce through expiry plus that
tolerance. `DatabaseNonceStore` writes a dedicated `bherila_auth_delegated_nonces`
table, independently of application cache. Cache flushes and Redis evictions
cannot erase these records. Provision the table before enabling the adapter:

```sh
php artisan vendor:publish --tag=bherila-auth-delegated-access-migrations
```

Apply the published migration through the application's normal reviewed deployment
process, on the same connection passed to the store. It is not published with the
ordinary package migrations, and its rollback deliberately retains nonce records.
The store's database connection must be shared and durable across every adapter
worker and deployment, and must be outside any business transaction so a later
rollback cannot undo consumption. In-memory SQLite and active transactions are
rejected. Use the primary writable database connection; do not place this table in
an ephemeral database or restore it to an earlier snapshot while assertions remain
valid. Only a unique-key conflict is treated as replay; other database failures
become a 503 refusal. `pruneExpired()` may be scheduled for maintenance and deletes
only expired entries. There is no ordinary cache adapter or fallback.

Custom `NonceStore` implementations must provide equivalent durable atomic
first-use semantics through expiry, including restarts, maintenance, and failure
handling. Never catch a replay-storage failure and continue authentication.

The returned subject identifies the actor only. Resolve that actor using the
configured issuer and exact subject, then enforce current local eligibility and
access-administration authority **before** target discovery or mutation. Resolve
targets separately; verification does not authorize them, provision users, or
replace application-owned tenant, last-administrator, revision, or audit rules.
No ordinary OAuth-token fallback is permitted on the adapter endpoint.

`DelegatedContract::request()` validates operation input and builds its
envelope. `response()` validates an envelope; pass the expected target subject as
its fourth argument for `read`, `update` and `remove` to enforce exact subject echo.
Consumers must separately enforce `MAX_REQUEST_BYTES`/`MAX_RESPONSE_BYTES`, JSON
parsing, transport authentication, and operation authorization. The contract
bounds subjects to 191 bytes, revisions to 128 bytes, cursors to 512 bytes,
pages to 50 entries, and access updates to 100 unique workspace memberships.
An unprovisioned response carries null revision/access and no allowed edits.
`DelegatedAccessException` exposes a generic `outcome` and HTTP `status`; do not
log assertions or private key material when handling it.

### The contract

The contract has one version, 3 (`DelegatedContract::VERSION_3`, the default for `request()` and
`response()`). Versions 1 and 2 were removed in 0.22.0; the endpoint refuses a request in either as
`invalid_request` (422), and asking `DelegatedContract` for any version but 3 is a configuration
error (`unsupported_contract_version`, status 500), not a refusal of any request.

An application describes its own workspace roles, and a provider may provision an account for a
subject the application has not seen yet ([#42](https://github.com/bherila/auth-laravel/issues/42)).

- `capabilities.controls` is exactly `{application_admin, workspace_roles, provisioning}`.
  `workspace_roles` lists up to 16 `{id, label}` entries (each may add a `description`), ids up to
  64 bytes and labels up to 255, most senior first. An empty list makes the application
  account-only (below).
- `access.workspaces[]` is `{id, role}` in an update and `{id, role, editable}` in a read or
  update response. A membership reported `editable: false` must be sent back unchanged, and the
  application refuses an update that changes it. `rolesAreAdvertised($capabilities, $access)`
  checks an access value against the roles a capabilities response advertised;
  `advertisedRoleIds()` lists them.
- `allowed_edits` is exactly `{application_admin, workspaces, provision, remove}`. An unprovisioned
  response still carries null revision and access, no administrator or workspace edits and no
  removal, but may set `provision: true`. A provisioned response always sets it false.
- An `update` whose `expected_revision` is `null` provisions an unprovisioned subject, and only
  that update may carry `display_name` (up to 255 bytes): contact data for the new account, never
  an identity key. The application still binds the account to the verified issuer and the exact
  subject, and answers 409 when the subject is already provisioned.

#### Account-only applications

An application with accounts but no workspaces advertises `workspace_roles: []`. It is then
account-only: what can be managed is whether a person has an account, through provisioning, and
the application administrator flag.

- Every access value carries `workspaces: []`: an `update` and a provisioning `update` send it, and
  a `read`, `update` or `remove` state reports it. A state never offers `allowed_edits.workspaces`. The
  application answers `workspaces` with an empty page and refuses an update naming any membership
  (`invalid_request` or `role_not_grantable`).
- Provisioning sends `application_admin` as the actor chose it. A provider asks for that choice
  explicitly rather than defaulting it, and the application still decides whether this actor may
  create an administrator.
- `accountOnly($capabilities)` says whether a capabilities response describes one.
  `rolesAreAdvertised($capabilities, $access)` accepts only `workspaces: []` for it, as it accepts
  only advertised roles otherwise, so a provider's existing check covers outgoing access.
  `fitsCapabilities($capabilities, $response)` checks an answer the shape validators cannot: for an
  account-only application, no memberships and no workspace edits in a state and an empty
  `workspaces` page. It is always true for a workspace application.

The empty role list is the signal, rather than a separate flag such as `controls.workspaces: false`:

- **One spelling, no contradictions.** Roles are the only way a membership can be expressed, so an
  application with none can hold no memberships whatever a flag said. A flag would add two states to
  define and refuse (no workspaces with roles, workspaces without any) and say nothing new.
- **Workspace applications are untouched.** Their capabilities, adapters and providers keep exactly
  the shape they have; `controls` keeps its exact key set. A new key would be required of every
  application, or optional with two spellings of the same answer.
- **Older providers fail closed.** A provider on an earlier release refuses `workspace_roles: []` as
  `invalid_response`, as it would refuse an unknown key, so it shows an error rather than a
  workspace screen with no roles to choose.
- **A misconfigured workspace application cannot leak through.** One that advertises no roles by
  mistake is treated as account-only, and every state it reports with a membership fails
  `fitsCapabilities()`, which a provider checks before rendering it.

### Operations, search, removal, metadata and receipts

Everything above about roles, `editable`, `allowed_edits`, provisioning and account-only
applications applies to every operation.

| Operation | Request fields besides `operation` | Answer fields besides the envelope |
|---|---|---|
| `capabilities` | none | `controls` |
| `subjects` | `limit`, `cursor`, `query` (each optional) | `subjects` (entries may add metadata), `next_cursor` |
| `workspaces` | `limit`, `cursor`, `query` (each optional) | `workspaces`, `next_cursor` |
| `read` | `subject` | a state |
| `update` | `subject`, `expected_revision`, `access`, `display_name` (provisioning only), `operation_id` | a state |
| `remove` | `subject`, `expected_revision`, `operation_id` | a state |
| `receipt` | `operation_id` | `operation_id`, `status`, and when known `response_status`, `response` |
| `eligibility` | `subject`, `api`, `resource`, `scopes` | `subject`, `api`, `nonce`, `allowed_scopes`, `reason` ([below](#answering-api-eligibility)) |

A state is `subject`, `provisioned`, `revision`, `access`, `allowed_edits`, optionally with the
metadata below. `allowed_edits.remove` is a required boolean: whether a
`remove` by this actor would succeed now, a no-op included. It is false whenever the removal would
be refused (a protected membership, an administrator flag the actor may not change, the
last-administrator rule, no permission), and always false for an unprovisioned subject. The
contract refuses a state offering `remove` while it reports a membership `editable: false` or an
administrator flag the actor may not change; the other reasons only the application knows.

**Search.** `subjects` and `workspaces` take an optional `query`: 2 to 100 characters of valid
UTF-8 without control characters (an absent query, never `null`, means none). The application
matches it as a case-insensitive substring of the label and, where it stores one, the email. It is
always limited to what the actor may see, exactly like the unfiltered listing, with the same cursor
pagination and page bounds. A search must not reveal anything outside that scope, by an entry or
by a cursor: a search that matches only what the actor may not see answers an empty page with
`next_cursor: null`. `DelegatedCursor::encode($actor, $operation, $after, $query)` binds a cursor
to its search, and `after()` refuses it with another one (`invalid_cursor`, 422).

**Metadata.** Read-only observations, never authorization and never part of the revision:

- a state may carry `provisioned_at`, `first_sign_in_at` and `last_seen_at`, each an ISO-8601 date
  and time with seconds and an explicit offset (`2026-10-10T12:00:00Z`, `…+02:00`, fractions
  allowed) or `null`, where the application knows them. An unprovisioned state carries none, or
  only `null`s. Each `subjects[]` listing entry may carry the same three fields, held to the same
  shape, so a provider can show them in a list without reading every subject;
- each `capabilities.controls.workspace_roles[]` entry may carry a `description` (1 to 1024 bytes).
  Omit it rather than send `null`.

**Removal effects.** A removal can take more with it than the memberships themselves: removing a staff member
may also drop their project assignments. An application discloses that so the provider can show it
before the actor confirms:

```json
"access": { "application_admin": false, "workspaces": [
  { "id": "w2", "role": "member", "editable": true,
    "removal_effects": [ { "kind": "project_assignments", "label": "Project assignments", "count": 2 } ] } ],
  "removal_notice": "Client portal access is unchanged." }
```

- `removal_effects` is optional on a reported membership, and only on an editable one: what removing
  it, or an `update` dropping it, also removes. 1 to 8 entries of exactly `{kind, label, count}`: `kind`
  matches `[a-z][a-z0-9_]{0,63}` and is unique within the membership, `label` is 1 to 255 bytes of
  plain text, `count` an integer of at least 1. Nothing to disclose is the field omitted, never `[]`
  or a zero count. It is never sent back in an `update`.
- `count` is exact: the number of records the removal takes, in the unit the label names (assignment
  rows, say, not the distinct projects they point at), never an estimate. Omitting an effect means it
  does not happen, never that it could not be counted; a membership whose effects cannot be counted
  is not offered as editable.
- One state carries at most 100 effect entries across its memberships
  (`MAX_REMOVAL_EFFECTS_PER_STATE`), so every valid state fits `MAX_RESPONSE_BYTES` however its
  strings escape. A state that would need more is never truncated and never drops an effect to fit:
  the application offers fewer of those memberships as editable.
- `removal_notice` is optional in a provisioned state's `access` (`read`, `update`, `remove`): up to
  500 bytes of plain text giving context for the confirmation, such as what a removal leaves alone. It
  is never a disclosure: it cannot widen what a removal may take, which is only what the memberships
  disclose as `removal_effects`, so an application never announces a further deletion in it. An unprovisioned state has no `access` to carry it, and it is never sent back in an
  `update`.
- Plain text means valid UTF-8 with something visible in it (not only spaces, including no-break and
  zero-width ones, default-ignorable characters such as variation selectors, or combining marks with
  nothing to mark), without control characters, line or paragraph separators, or bidirectional
  overrides and isolates. Joiners and variation selectors inside visible text are fine. A provider
  escapes it, never renders it as markup, and isolates its direction (`<bdi dir="auto">` in HTML):
  text in one direction beside another can reorder without any control character.
- A `label` names a category on its own ("Project assignments"). A provider shows it beside its count
  (`Project assignments: 2`) and never inflects it into a sentence.
- **The revision covers what the effects stand for, not only their counts.** A confirmation shown
  against "2 project assignments" must fail with `revision_conflict` if either assignment changes
  before the write commits, even when the count is still 2. Read the effects and the revision from
  one snapshot (one transaction, or under the locks the write takes), and make every path that changes
  what an effect stands for (assigning, reassigning or deleting a project, not only the access screens)
  take part in the same locking or versioning. When what a removal takes changes with a deploy
  (cascading something new, or no longer), the revisions change with it: put a version of the cascade
  rules in them, so a confirmation made under the old rules is refused under the new ones.
  `assertDelegatedRemovalEffectsAreInTheRevision($actor, $target, $swap, $disclosed)`
  checks stale removal and membership-drop writes on a removable target with at least one disclosing
  membership; each refusal leaves access and the records read by `$disclosed` untouched.
  `assertDelegatedWriteTakesExactlyWhatItDisclosed($actor, $target, $write, $disclosed, $expected)`
  checks one fresh write per separately seeded target: `remove`, `drop` of the first disclosing
  membership, or `role` changing it to another advertised role the actor may grant. It compares the
  exact resulting records with `$expected`; a role change leaves them unchanged. One disclosing
  membership suffices for each helper. They run in one process, so they cannot race the
  database; an application's own adapter tests should also insert or reassign a dependent record
  concurrently with a removal.
- Effects are a disclosure, not a promise the provider enforces. The application performs and audits
  the cascade (see **Removal** below for what it may take); the revision is what keeps the
  confirmation honest.
- **Per membership, never summed.** A provider shows each membership's effects with that membership,
  for a `remove` and for an `update` dropping it alike. It does not add them up across memberships:
  a kind is unique only within one membership, and two memberships may count overlapping records or
  label the same kind differently. An effect that happens only when several memberships go together
  (the last of a person's assignments for one client, say) belongs to none of them, so the
  application does not offer those memberships as editable.
- **Only removal is described.** Changing a membership's role, or clearing the administrator flag,
  takes nothing else with it. An application where such a change would cascade refuses it through
  this contract (`invalid_request`), or does not offer the membership or the flag as editable.
- **A disclosure grants nothing.** The application authorizes the whole cascade for this actor, as it
  does the membership. Records the actor may not see one by one still count in an effect's total,
  under a label that names them generically; they are never left out. Where even a count would say
  too much, the membership is not offered as editable.
- **Upgrade order.** Both fields sit inside objects whose keys a provider on an earlier release checks
  exactly, so it refuses a state carrying either as `invalid_response` rather than dropping the
  disclosure: it fails closed. That protects only until the provider takes this release. Upgrading
  the provider means its confirmations show the effects, for a `remove` and for an `update` dropping
  a membership, not only that its validator accepts them; an application emits them only after that
  is deployed. The application changes its cascade-rules version in the same deploy that starts
  disclosing, so a confirmation shown before (in a page left open, say) is refused as a revision
  conflict rather than carried out under rules it never showed.

**Operation ids.** `update` and `remove` carry `operation_id`: 32 to 64 characters of
`[A-Za-z0-9_-]`, chosen by the provider once per user action and kept across every retry of it
(`DelegatedContract::operationId()` makes one). It is distinct from the assertion's `jti`, which
stays single-use per HTTP request; the endpoint refuses an `operation_id` equal to the `jti`.

**Removal.** `remove` takes away the subject's access to this application as far as the actor
manages it, together with whatever it disclosed as `removal_effects`, and nothing else:

1. It removes every membership in the actor's projection and the application administrator flag.
   Memberships in workspaces the actor cannot see are outside it and survive.
2. If any membership in the projection is protected (reported `editable: false`), the
   administrator flag is set and the actor may not change it, or removal would break the
   last-administrator rule, it is refused (`protected_membership`, `not_authorized` or
   `invalid_request`) and changes nothing. Never a partial removal.
3. The account and its history stay. The answer is the new state, with `provisioned: true`, no
   administrator flag, no memberships in the projection and `allowed_edits.remove: true` (removing
   again is a no-op); the endpoint refuses to send any other.
4. The revision is compared as for an update (`revision_conflict`, 409). Removing a subject with
   nothing to remove changes nothing and answers the same revision. An unprovisioned subject is
   refused as `not_provisioned` (404).
5. A removed membership may take records that exist only because of it (a staff member's project
   assignments in that workspace): exactly what the membership disclosed as `removal_effects`, never
   records it did not disclose, and the same whether the membership goes by `remove` or by an `update`
   dropping it. A membership that would take something with it and cannot say so (more than eight
   kinds, say) must not be offered as editable.
6. Suspending, revoking admission and deleting the account or data that outlives the membership are
   separate operations, not this one.

**Receipts.** The endpoint, not the adapter, keeps a receipt for every `update` and `remove`:

- The write is claimed before the adapter runs, keyed by application and a SHA-256 of
  `operation_id` (ids are case-sensitive, whatever the column collation), with a conflict-safe
  insert that never aborts a surrounding transaction (on SQL Server, an insert in a savepoint). A repeat
  of the same request (same actor, same canonical payload) is answered with the stored status and
  body, byte for byte, without calling the adapter. The same `operation_id` on a different request,
  or from another actor, is refused as `invalid_request` (422). One that is still being decided is
  answered `operation_in_progress` (503): its outcome is not known yet.
- A claim whose answer never arrives (the request died mid-write) blocks repeats for ten minutes
  (`DatabaseReceiptStore::PENDING_LEASE_SECONDS`), and `receipt` reports it `unknown`. After that a
  repeat of the same request (same actor and payload) claims it again and runs the adapter, whose
  revision check decides afresh whether the first attempt changed anything; its 30 days of
  retention start again then. A request that
  outlived its lease can no longer store or release over the claim that replaced it.
- A success and every refusal the adapter makes (4xx) are stored. A 5xx from the adapter, an
  exception, or an answer outside the contract stores nothing, since nothing vouches for what
  happened; a later attempt is decided afresh, against the revision.
- `receipt` answers `{operation_id, status: "known", response_status, response}`, where `response`
  is the stored body (a state on 200, `{error}` on a refusal), or `{operation_id, status: "unknown"}`
  for one never stored, still pending or abandoned, pruned, or another actor's. It never reaches the adapter and
  is answered whether or not writes are enabled.
- Receipts are kept for 30 days.
- A stored answer is what the write did then, not what a write would do now: its
  `removal_effects` may be stale. A provider shows it as an outcome and never fills a new
  confirmation from it; it reads afresh before confirming another write.

A provider that gets an uncertain answer to a write (a 5xx, a timeout or a transport error) asks
for the receipt once and shows the real outcome; if it is still unknown, it says so. It never
retries a write automatically.

#### Provider-side builders

The provider builds and checks every message with the same `DelegatedContract`:

```php
$contract = new DelegatedContract;
$operationId = DelegatedContract::operationId();           // once per user action

$write = $contract->request($application, [
    'operation' => 'remove', 'subject' => $subject,
    'expected_revision' => $revision, 'operation_id' => $operationId,
], DelegatedContract::VERSION_3);
$state = $contract->response($decoded, $application, 'remove', $subject, DelegatedContract::VERSION_3);

// After an uncertain write: ask once, then check the answer is about that write.
$ask = $contract->request($application, ['operation' => 'receipt', 'operation_id' => $operationId], DelegatedContract::VERSION_3);
$receipt = $contract->receipt($decodedReceipt, $application, $write);
```

`receipt()` checks the shape, the `operation_id` echo, and that a stored success is for the same
operation and subject. `response()` with `'receipt'` checks the shape alone. `validQuery()` and
`validOperationId()` check single values. `fitsCapabilities()` covers a `remove` answer as it does
`read` and `update`.

### Serving the endpoint

The package serves `POST /application-access` for contract version 3. The application supplies
only what is its own: an adapter deciding who may manage access and what they may see and change.

1. Implement `BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter` and bind it in a service
   provider's `register()`. Binding it is the opt-in: without a binding (of it or of
   [`ApiEligibility`](#answering-api-eligibility)) there is no route.

   ```php
   $this->app->bind(ApplicationAccessAdapter::class, MyApplicationAccessAdapter::class);
   ```

2. Publish and apply the delegated access migrations (`bherila-auth-delegated-access-migrations`,
   above): the nonce table and the operation receipts table (`bherila_auth_delegated_receipts`).
   A write is refused with `receipt_storage_unavailable` (503) until the receipts table exists.
   The receipts migration creates its table on `DELEGATED_ACCESS_RECEIPT_CONNECTION` (below), so
   set that before migrating.
3. Configure the deployment:

   | Variable | Meaning |
   |---|---|
   | `DELEGATED_ACCESS_ENABLED` | `true` to answer; the route answers 404 otherwise |
   | `DELEGATED_ACCESS_WRITES_ENABLED` | `true` to accept `update` and `remove`; default `false`, so a new deployment is read-only |
   | `DELEGATED_ACCESS_ISSUER` | the provider's exact HTTPS issuer; must be the sign-in provider (`oauth_client.base_url`) |
   | `DELEGATED_ACCESS_ENDPOINT` | this endpoint's exact HTTPS URL, as the provider is configured to call it |
   | `DELEGATED_ACCESS_APPLICATION` | this application's key in the provider's registry |
   | `DELEGATED_ACCESS_PUBLIC_KEYS` | the provider's integration public keys, `key-id\|/path/to/public.pem`, comma-separated |
   | `OAUTH_PROVIDER` | must be set explicitly; it names the issuer local identity bindings are stored under |
   | `DELEGATED_ACCESS_NONCE_CONNECTION` | optional; the nonce table's connection, default connection otherwise |
   | `DELEGATED_ACCESS_RECEIPT_CONNECTION` | optional; the receipts table's connection, the nonce connection otherwise. Durable and shared by every worker |

   `bherila-auth.delegated_access.path` (default `/application-access`) and `per_minute` (default
   120 per client IP; `eligibility_per_minute`, default 600, counts `eligibility` questions
   separately) are config-only. The limit is applied inside the controller after the enabled
   check, so a disabled endpoint answers 404 and never 429. If any listed key
   file is unreadable, `OAUTH_PROVIDER` is unset or disagrees with `oauth_client.provider`, or
   `DELEGATED_ACCESS_ISSUER` is not the sign-in provider's `oauth_client.base_url` (a trailing
   slash aside), every request is refused with `invalid_verifier_configuration`. That last check
   keeps a subject in the namespace it was issued in: the adapter resolves it under
   `bindingIssuer()`, which is only right if the provider asserting it is the one people sign in
   with. To rotate, list both public
   keys, switch the provider to the new key id, then remove the old one.

4. Schedule `bherila-auth:prune-delegated-nonces` daily. It deletes expired nonces only, and
   receipts older than 30 days when the receipts table is installed.

The controller refuses an oversize body (`MAX_REQUEST_BYTES`) and a missing bearer before
verification. It verifies the assertion and consumes its nonce before parsing the body, then
requires version 3 and this application's key. The adapter's `handle($actorSubject, $payload)`
receives `operation` plus that operation's fields, and returns that operation's response fields:
`capabilities`, `subjects`, `workspaces` (both with an optional `query`), `read`, `update` and
`remove`. The controller adds `contract_version`, `application` and `operation`, validates the whole
answer (including the subject echo for `read`, `update` and `remove`), and sends it with
`Cache-Control: no-store`. A `DelegatedAccessException` thrown by the adapter is sent as its
outcome and status. An answer outside the contract is reported and becomes `internal_error` (500),
never sent. Until `DELEGATED_ACCESS_WRITES_ENABLED` is set, `update` and `remove` are refused with
`not_authorized` (403) after verification and before the adapter, so an application can stop
accepting changes without touching the provider. Writes go through the receipts described under
[contract version 3](#operations-search-removal-metadata-and-receipts), so the adapter never sees the same `operation_id` twice;
`receipt` is answered by the package and never reaches the adapter.

While the adapter runs, the container holds a `DelegatedRequestContext` with the verified
`issuer`, `subject`, `application`, `jti`, `operation` and, for a write, `operationId`. Resolve it
(or inject it into an adapter bound with `bind()`) to record `jti` and `operationId` with the
application's own audit, correlating the provider's attempt and result records. `jti` is a
single-use nonce: never key a retry on it; `operationId` is the same on every attempt of one
action. The binding is removed when the call returns.

Laravel may read a JSON body in global middleware before any controller runs, so bound this
route's body to the same 64 KiB at the web server where you can. Nothing in front may rewrite the
body or strip `Authorization`: the assertion is bound to the exact bytes.

Helpers for adapters:

- `DelegatedAccessSettings::bindingIssuer()` is the provider name to resolve actors and targets
  under, the same one sign-in binds.
- `DelegatedCursor` encodes an encrypted keyset cursor bound to the actor, the operation and the
  search: `encode($actor, $operation, $lastKeyShown, $payload['query'] ?? null)`, and
  `after($actor, $operation, $payload)` returns 0 for a first page and refuses a foreign, tampered
  or other-search cursor with `invalid_cursor` (`DelegatedRefusal::INVALID_CURSOR`). It stays within
  the contract's 512-byte bound for any subject and query length.
- `BWH\Auth\OAuth\PendingAccount::email($provider, $subject)` and `name($label, $subject)` give a
  provisioned account's placeholder contact details until first sign-in. The address is under
  `.invalid` and is never a linking key.

An account-only adapter answers `capabilities` with `workspace_roles: []`, `workspaces` with
`{"workspaces": [], "next_cursor": null}` (searched or not), and every state with `workspaces: []`
in `access` and `workspaces: false` in `allowed_edits`. Its `remove` clears the administrator flag
and keeps the account, and `allowed_edits.remove` is false for the actor themselves and the last
administrator. It authorizes each of those operations exactly as a
workspace application does. The endpoint validates each answer on its own and cannot hold it to
the capabilities; the conformance assertions below do.

What remains the adapter's: match the verified actor to a local account through its binding and
refuse (`not_authorized`, 403) unless it is active and may manage access. Show only what that actor
may manage. Compare revisions under the same locks the changes take (`revision_conflict`, 409).
A revision is of the subject as this actor sees it. It changes when the subject's records change and
when the actor's reach over them does (a workspace it gains or loses, whether it may change the
administrator flag), so two actors may be given different revisions for one subject. Otherwise an
actor that gains a workspace after reading would remove a membership it never saw, or drop it by
omission when resubmitting the update it read.
Provision only an unbound subject, bound to `bindingIssuer()` and the exact subject, never by
adopting a row found by address. Keep the application's own last-administrator and audit rules.

#### Update semantics (normative)

The provider holds no authority of its own; whatever the adapter does not enforce is not enforced.

1. **Authorize every operation**, `capabilities` and the listings included. An actor who may not
   manage access learns nothing, not even the roles.
2. **An update replaces the actor's projection, never the subject's whole access.** Memberships in
   workspaces the actor cannot see are outside the request and survive it unchanged.
3. **`editable` and `allowed_edits` describe rules; they do not delegate them.** A membership
   reported as not editable is refused whether the update changes its role or omits it. A change to
   `application_admin` is refused unless both the capabilities and this read allow it.
4. **Roles are checked against what this actor may grant**, not only against what was advertised.
   Never infer a hierarchy from the order roles are advertised in.
5. **Change through the application's own domain service, under its locks, and compare the
   revision under those locks.** Validation, revision and every rule above are decided on the
   rows the change takes.
6. **A refusal changes nothing** and uses one of these outcomes (`BWH\Auth\OAuth\DelegatedAccess\DelegatedRefusal`):

   | Outcome | Status | When |
   |---|---|---|
   | `not_authorized` | 403 | the actor may not manage access, or may not see or change this target or workspace |
   | `protected_membership` | 403 | the update changes or omits a membership reported as not editable |
   | `role_not_grantable` | 403 | a role this actor may not grant, or one never advertised |
   | `not_provisioned` | 404 | a read of an unknown subject, when not reported as unprovisioned |
   | `revision_conflict` | 409 | a stale revision, or provisioning a subject already bound |
   | `invalid_request` | 422 | well formed, but not something this application can apply |

   A provider acts on the status when it does not know the outcome, so the newer outcomes reuse
   statuses it already handles. Never refuse with a 5xx: for a write the provider must then assume
   the change may have happened.
7. **An account-only application takes no memberships.** An update naming one is refused, and the
   application administrator flag is the whole of what an ordinary update changes. Its own rules,
   such as refusing self-demotion or demoting the last administrator, are reported as
   `allowed_edits.application_admin: false` for that target and still enforced.
8. **A search is the unfiltered listing, filtered.** It finds nothing the actor could not list, and
   says nothing about the rest: no entry, no cursor to a page that turns out empty.
9. **A removal is all of the actor's projection or nothing.** It follows
   [the removal rules](#operations-search-removal-metadata-and-receipts): unseen memberships and the account survive, anything
   protected refuses the whole removal, and removing nothing keeps the revision.

`BWH\Auth\Testing\AssertsDelegatedAccessAdapter` checks rules 1 to 9 against an application's real
adapter and tables, and the receipts through the real endpoint. Implement `delegatedAccessTruth($subject)` by reading the tables directly and
`delegatedAccessManager()`, seed a target with an editable membership, a protected one and one
outside the manager's view, then call:

```php
$this->assertDelegatedActorRefusedEverywhere($stranger, $target, $workspaceId);
$this->assertDelegatedProtectedMembershipsHold($manager, $target);
$this->assertDelegatedApplicationAdminFollowsAllowedEdits($manager, $target);
$this->assertDelegatedStaleRevisionRefused($manager, $target);
$this->assertDelegatedUnadvertisedRoleRefused($manager, $target);
$this->assertDelegatedUpdateKeepsUnseenMemberships($manager, $target);
```

Each refused attempt must leave `delegatedAccessTruth()` exactly as it was.

For version 3, also seed a subject and a workspace outside the manager's view whose labels match a
search, a target the manager may remove entirely (with a membership it cannot see), and known
metadata. For the revision's reach, seed a removable target with a membership in a workspace the
manager does not manage yet, and a `$widen` closure that grants the manager that workspace.
If the adapter discloses removal effects, also seed a removable `$effectsTarget` with one disclosing
membership, a `$swap` that replaces a dependent record without changing any count, and a
`$disclosedEffects` reader of its own records. Seed separate `$removeTarget`, `$dropTarget` and
`$roleTarget` for fresh writes, each with at least one disclosing membership. Their record readers
include records outside the actor's projection that must survive. `$afterRemove` and `$afterDrop`
are the exact expected records after those writes; `$beforeRole` is the unchanged record set, and
`$roleTarget` has another advertised role the actor may grant. Then:

```php
$this->assertDelegatedSearchStaysInScope($manager, 'subjects', 'Example', 'OnlyOutsideTheView');
$this->assertDelegatedSearchStaysInScope($manager, 'workspaces', 'Example', 'OnlyOutsideTheView');
$this->assertDelegatedRemoveRefusedWithoutPartialChange($manager, $target);   // has a protected membership
$this->assertDelegatedRemoveStripsOnlyTheManagedProjection($manager, $removable);
$this->assertDelegatedMetadataIsWellFormed($manager, $removable);
$this->assertDelegatedReceiptsReplayThroughTheEndpoint($manager, $target);
$this->assertDelegatedRevisionCoversTheActorsReach($manager, $colleague, $widen);   // widens the manager
// For adapters disclosing removal_effects:
$this->assertDelegatedRemovalEffectsAreInTheRevision($manager, $effectsTarget, $swap, $disclosedEffects);
$this->assertDelegatedWriteTakesExactlyWhatItDisclosed($manager, $removeTarget, 'remove', $disclosedRemove, $afterRemove);
$this->assertDelegatedWriteTakesExactlyWhatItDisclosed($manager, $dropTarget, 'drop', $disclosedDrop, $afterDrop);
$this->assertDelegatedWriteTakesExactlyWhatItDisclosed($manager, $roleTarget, 'role', $disclosedRole, $beforeRole);
```

`assertDelegatedReceiptsReplayThroughTheEndpoint()` posts signed requests to the real route. It
needs the adapter bound in a service provider (so the route exists) and the receipts migration in
the test database. It configures the endpoint for the test with a key of its own and an in-memory
nonce store, and keeps the application's `oauth_client.provider`, which the adapter resolves
bindings under. `delegatedAccessEndpoint($actor, $input)` sends any other request the same way.

For an account-only application, `delegatedAccessTruth()` returns `workspaces: []` and the same
calls apply. Omit the workspace argument to `assertDelegatedActorRefusedEverywhere()`. The
membership checks return without checking anything (they never skip, which would end the test
method), `assertDelegatedUnadvertisedRoleRefused()` checks that any membership is refused, and every
answer is checked with `fitsCapabilities()`. Exercise the administrator flag with a target the actor
may not change: the actor themselves where self-demotion is refused, or the last administrator.

```php
$this->assertDelegatedActorRefusedEverywhere($ordinaryAccount, $target);
$this->assertDelegatedApplicationAdminFollowsAllowedEdits($administrator, $administrator);
$this->assertDelegatedStaleRevisionRefused($administrator, $target);
$this->assertDelegatedUnadvertisedRoleRefused($administrator, $target);
$this->assertDelegatedUpdateKeepsUnseenMemberships($administrator, $target);
$this->assertDelegatedSearchStaysInScope($administrator, 'subjects', 'Example', 'OnlyOutsideTheView');
$this->assertDelegatedRemoveRefusedWithoutPartialChange($administrator, $administrator);
$this->assertDelegatedRemoveStripsOnlyTheManagedProjection($administrator, $anotherAdministrator);
$this->assertDelegatedReceiptsReplayThroughTheEndpoint($administrator, $target);
```

The workspaces search check only confirms an empty page for it.

#### Answering API eligibility

Before the provider issues, refreshes or creates a token for one of this application's APIs, it can
ask whether the person may still use it: the `eligibility` operation on the same endpoint. The
application answers through its own small interface, separate from the adapter:

```php
final class RecordsApiEligibility implements ApiEligibility
{
    public function answer(string $subject, string $api, string $resource, array $scopes): ApiEligibilityAnswer
    {
        $account = $this->accountFor($subject); // by provider and subject; never create one here

        return match (true) {
            $account === null => ApiEligibilityAnswer::none('not_provisioned'),
            $account->is_suspended => ApiEligibilityAnswer::none('suspended'),
            default => ApiEligibilityAnswer::some($account->apiScopes()), // the rest are `not_permitted`
        };
    }
}

$this->app->bind(ApiEligibility::class, RecordsApiEligibility::class); // in register()
```

- `all()`, `some($scopes, $reason)` and `none($reason)` are read against the scopes asked about, so
  `some()` may name everything a role permits: nothing wider is sent, and a reason goes with an
  answer only when a scope is withheld. Reasons are `not_provisioned`, `not_permitted` and `suspended`.
- **Only the provider asks.** The assertion's subject is the issuer itself and the person is the
  `subject` parameter. Anyone else asking, and the issuer attempting any other operation, is
  refused with `not_authorized` (403) before application code runs.
- **Asking changes nothing.** It never provisions an account, needs no `writes_enabled`, and keeps
  no receipt.
- The package adds `subject`, `api` and `nonce` (the assertion's `jti`), which tie the unsigned
  answer to its question. A handler that throws is reported and answered `internal_error` (500),
  which the provider treats as no answer, never as a refusal.
- **Only about this application's API.** A `resource` that is not the identifier of one of the
  `oauth_server.resources`, or an `api` that differs from `provider_api.catalog.api`, is
  `invalid_request` (422) before the handler runs. The provider treats that as no answer, so it
  denies nobody. Each check needs its setting. An application without them, because it verifies
  provider tokens itself, is asked about any; its handler should throw for one it does not serve.
- An operation whose handler is not bound is `invalid_request` (422): `eligibility` without an
  `ApiEligibility`, every other operation without an adapter. An application may bind either alone;
  it still needs the endpoint configuration and the nonce table above.

Binding the handler does not check tokens in use. That takes `provider_api.check_eligibility`, off by
default; turn it on if the application accepts personal tokens. See
[the `provider-api` guard](#the-provider-api-guard).

`BWH\Auth\Testing\AssertsApiEligibility` asks the application's handler through the real endpoint.
Implement `apiEligibilityRecord()` to read every account and identity binding from the
application's tables; each question is checked to leave it unchanged.

```php
$this->assertApiEligibilityAllows($editor, 'records', $resource, ['records:read', 'records:write']);
$this->assertApiEligibilityWithholds($viewer, 'records', $resource, ['records:read', 'records:write'], ['records:read'], 'not_permitted');
$this->assertApiEligibilityNeverProvisions('records', $resource, ['records:read']);
$this->assertApiEligibilityRefusesPeople($editor, 'records', $resource, ['records:read']);
```

## Workspace role synchronization

A trusted local worker can use `WorkspaceRoleSync` with an application's delegated
access adapter. Pin an authorized owner, a workspace and the lower roles eligible
for temporary elevation. Feed only an authenticated, complete roster for that
issuer and workspace. Exclude the sponsor. Process the union of desired subjects
and previously managed subjects. Never accept these inputs from a browser.

For each subject, lock the local membership and management record in one transaction.
Pass the stable membership identifier (null when absent) and any saved claim to
`reconcile`. The default previews the action. With apply enabled, store the returned
prior role and resulting membership identifier on grant, forget the claim on remove,
restore or detach, and leave it unchanged on keep. Commit together with the adapter's
changes. Never infer ownership from matching roles. Monitor failed runs and handle
any application-specific removal effects before enabling automatic removal.
