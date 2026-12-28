# Signing in through the identity provider

`BWH\Auth\Http\Controllers\RelyingPartyLoginController` is the sign-in, callback and sign-out
for an application that relies on the identity provider. It replaces the per-application
`OAuthLoginController` copies, and `oauth:bind-subject` replaces the copied
`BindOAuthSubjectCommand`.

## Adopting it

1. Give the account table its binding columns, if it does not have them, and make them
   compare exactly. Publish the migration, review it, and let the deployment run it:

   ```sh
   php artisan vendor:publish --tag=bherila-auth-oauth-identity-migration
   ```

   It calls `OAuthIdentityColumns::ensure('users')`. That adds nullable `oauth_provider` and
   `oauth_subject` columns with a composite unique index if they are missing. On MySQL and
   MariaDB it converts both to `VARBINARY`, so `Alice` and `alice` are different subjects. It
   is idempotent, refuses a table holding a value too long for the new width, and is safe
   against the previous release, so a code rollback needs no schema rollback. Column names
   come from `provider_identity.binding`.

2. Extend the controller and route to it. The package registers no routes for it:

   ```php
   final class OAuthLoginController extends RelyingPartyLoginController
   {
       protected function landingUrl(Request $request, Authenticatable $account): string
       {
           return route('dashboard');
       }
   }

   Route::get('/oauth/redirect', [OAuthLoginController::class, 'redirect'])->middleware('throttle:20,1,oauth-redirect');
   Route::get('/oauth/callback', [OAuthLoginController::class, 'callback'])->middleware('throttle:20,1,oauth-callback');
   // Outside `auth`: a page left open past its session must still be able to sign out.
   Route::post('/logout', [OAuthLoginController::class, 'logout'])->name('logout');
   ```

3. If the account table is not a stock `users` table, extend
   `BWH\Auth\OAuth\Login\RelyingPartyAccounts` and name it as `oauth_login.accounts`.

4. Delete the application's copied controller logic and `BindOAuthSubjectCommand`. The
   package registers `oauth:bind-subject`.

## What the callback does

In order:

1. Exchange the code and fetch the identity.
2. Refuse an identity whose provider says its address is unverified (below), with a 403.
3. Resolve the local account (below).
4. Refuse an account `AuthUserPolicy::canLogin()` rejects, with a 403.
5. Log in on a regenerated session.
6. Record the provider-session baseline (`ProviderSession::establish`). With
   [enforcement](provider-session-verification.md) on, a sign-in that cannot be verified is
   undone and answered 503 with `Retry-After: 30`.
7. Remember the provider's application list.
8. Run `afterSignIn()`.
9. Audit the sign-in, with method `oauth`.
10. Redirect to the intended page or to `landingUrl()`.

## Application launches and admission denials

A provider's app link must point to the application's GET sign-in entry route. That route
starts the normal app-owned OAuth state and S256 PKCE flow; a launcher never posts a token
or unsolicited authorization code to the application.

Hosts that use the standard controller without custom enrollment or confinement can opt in
to `oauth_login.reuse_existing_session=true`. An already authenticated account admitted by
`AuthUserPolicy::canLogin()` then opens its validated intended page or `landingUrl()` without
starting another OAuth flow. Guests, refused accounts, and a session carrying an explicit
`AuthenticationContext::PENDING_KEY` requirement still start the existing provider flow.
The option defaults off so host-owned reauthentication contracts do not change.

`oauth_login.redirect_denied_to_provider=true` makes the standard unknown-account,
unverified-email and disabled-account hooks send browser visitors to the provider's launcher.
JSON callers retain 403 responses, including when an Inertia header is present. Inertia HTML
visits receive 409 with `X-Inertia-Location` so the browser navigates instead of following a
cross-origin XHR. Both navigation responses are private and non-cacheable.
The provider needs a loop-free authenticated launcher
which ignores automatic default-application redirects. Its path is configured through
`oauth_client.application_launcher_path` (default `/applications`), beneath the trusted
default provider base URL, including an embedded provider prefix. It is a plain relative
path with letter, digit, underscore or hyphen segments. Named API authorization servers
cannot supply this destination. Missing provider configuration retains the original 403.

Custom account-admission hooks may call
`BWH\Auth\OAuth\Login\ApplicationAccessDenied::respond($request, $message, $binding)` with a
`ProviderBinding` from an already validated OAuth identity, or `forAccount()` with a trusted
local account. Never derive the binding or destination from request parameters. Throw an
`HttpResponseException` containing the response if the host must roll back an enclosing
transaction rather than commit a returned response.

The opted-in denial ends the current local session and remember-me credential, discards its
application list and verification baseline, and invalidates only the affected
provider/client/subject status observation while enforcement is enabled. It performs no reconciliation HTTP request. Disabled enforcement or
an unconfigured provider does not force status configuration merely to show a denial.
Enforced cache failures remain retryable 503s after local teardown. The provider session
remains signed in; no provider end-session endpoint is visited. This helper belongs only at
explicit admission decisions: do not catch arbitrary 403s, record-authorization denials, or callback state/protocol failures.

## Unverified provider addresses

`OAuthIdentity::$emailVerified` carries the identity response's `email_verified` claim: `true`
when the provider sent `true` or the string `"true"` (any case, surrounding space ignored),
`false` when it sent anything else (`false`, `"false"`, `"0"`, `null`, an unrecognised value),
and `null` when it sent no claim at all.

With `oauth_login.refuse_unverified_email` on (the default), a `false` claim is refused before
anything is created, linked or updated, and before any session exists: the sign-in is audited as
failed (`Identity email not verified by provider`) and answered by `unverifiedEmailResponse()`,
a 403 by default. Override it to send the person to a page that explains how to verify the
address at the provider. An identity without the claim is unaffected, so a provider that never
sends it is trusted as before. Set `BHERILA_AUTH_OAUTH_REFUSE_UNVERIFIED_EMAIL=false` to accept
unverified addresses; the claim is then still on the identity for `afterSignIn()` or a
`RelyingPartyAccounts` override to use, for example to store `email_verified_at = null`.

### Requiring proof

`oauth_login.require_verified_email` (`BHERILA_AUTH_OAUTH_REQUIRE_VERIFIED_EMAIL`, off by
default) goes further: only the JSON boolean `true` passes, so an absent claim is refused as well,
and so is the string `"true"` that the lenient reading accepts (`OAuthIdentity::$emailVerifiedNative`
says which was sent),
in the same place, audited as `Identity email not proven by provider` and answered by the same
`unverifiedEmailResponse()`. Turn it on when the application keys anything on the address
(provisioning, invitation acceptance, email-domain rules, notifications) and its provider sends
`email_verified: true` for every address it has proven. Auth Manager sends the claim only as
`true`, and omits it for an address it has not proven, so with this on its unproven accounts
are refused rather than trusted.

With either setting, the default `RelyingPartyAccounts` still records `email_verified_at` as
the sign-in time for an account it creates or refreshes. Under `require_verified_email` that
is true by construction; without it, a provider that omits the claim is trusted as before.

An application with its own callback reads `$identity->emailVerified` from
`OAuthClient::identityFromCallback()` and decides for itself.

## Which account a sign-in reaches

`SubjectBoundAccounts` holds the rules. They are not overridable:

- An account is found by (provider, subject) and nothing else. A matching address never
  adopts an account.
- Before any write sets an address, the account already holding it is read under lock. If
  that is another account, the sign-in is refused with a 409. The operator log carries the
  reason and the row ids, never the address or subject. If the two are the same person, an
  operator links them with `php artisan oauth:bind-subject <id> <subject>`.
- If a concurrent sign-in for the same identity wins the race, its row is adopted only if
  it already carries the profile this sign-in asserts. Otherwise the sign-in is a 409.
- Delegated provisioning can commit a `PendingAccount` placeholder after the first read. That
  placeholder is filled in, not refused.
- Locks are taken in one order: the subject's row, then the address holder.

`RelyingPartyAccounts` decides what differs per application:

| Method | Default | Override for |
| --- | --- | --- |
| `model()` | `bherila-auth.users.model` | another model |
| `lockForUpdate($query)` | `lockForUpdate()` | a lock-ordering helper |
| `newAccountAttributes($identity)` | name, email, `email_verified_at = now()`, random password | extra defaults (a role), other columns (`alias`), `email_verified_at = null` |
| `refreshedAttributes($account, $identity)` | name, email, `email_verified_at = now()` | keeping an address the person confirmed locally: leave the email out, and the collision check is skipped |
| `assertsSameProfile($account, $identity)` | same name and address (case-insensitive) | the columns the application refreshes |
| `provisionsNewAccounts()` | `true` | `false` for an application whose accounts are made only by an operator or by delegated provisioning: an unknown subject is refused before anything is written, and the controller answers with `unknownIdentityResponse()`. Accounts are linked with `oauth:bind-subject`. |

The binding columns are always written by the package and are dropped from any attribute
array the application returns, so they need not be fillable.

### Sign-up and existing accounts

An application that takes sign-ups collects no password: it links people to the provider's
sign-up page (`/sign-up/{application}` on Auth Manager), which proves the address and records
the admission, and the account is created here at first sign-in. To learn how someone came in,
or what an invite code entitled them to, read [admissions and code redemptions](application-admissions.md)
by subject. An existing local account that has never signed in through the provider is never
adopted by address: an operator links it with `oauth:bind-subject`, or the application binds it
from a subject it already recorded for that account.

## Controller hooks

| Hook | Default |
| --- | --- |
| `landingUrl($request, $account)` | `/` |
| `unknownIdentityResponse($request, $identity)` | 403. Only reached when `provisionsNewAccounts()` is false. |
| `unverifiedEmailResponse($request, $identity)` | 403 asking the person to verify the address at the provider. Reached only when `oauth_login.refuse_unverified_email` is on and the claim is `false`; nothing has been written. |
| `disabledAccountResponse($request, $account)` | 403 "This account is disabled." Override to send the person to a page that explains. |
| `afterSignIn($request, $account, $identity)` | nothing. Runs only for a sign-in that completed. |
| `impersonationRefusedResponse($request, $identity)` | 403. A [provider-issued "view as"](impersonation.md) sign-in this application refused; nothing has been written. |
| `signsOutLocallyOnly($request, $user)` | `true` for a session signed in with a [break-glass sign-in link](../README.md#break-glass-sign-in-over-ssh), otherwise `false`. Return `true` for a session that never involved the provider (Google, a break-glass password), so signing out does not end the person's sessions in every sibling application. |
| `afterSignOutUrl($request)` | `url('/')` |
| `logoutResponse($request, $redirect)` | `away()`: 409 with `X-Inertia-Location` for an Inertia visit, otherwise the redirect. For a provider sign-out from a browser form (HTML or XHTML preferred, HTML explicitly accepted with positive quality, no AJAX), returning the original redirect lets the controller finish the POST with a non-cacheable page. That page opens the provider with a fresh GET so an application can keep its `form-action 'self'` policy. It also offers a link if automatic navigation is disabled. Local-only sign-out keeps its redirect. Ending impersonation uses the same page with the dedicated exit URL, leaving the actor signed in. Override to answer a fetch client, e.g. `return $request->expectsJson() ? response()->json(['redirect' => $redirect->getTargetUrl()]) : parent::logoutResponse($request, $redirect);`. |
| `afterLocalSignOut($request, $user)` | audits the sign-out |
| `$remember` | `false` |
| `$returnParameter` | `'redirect'`. `?redirect=` on the redirect route names the page to return to. Only a path on this site, or an absolute URL on this origin, is kept (`BWH\Auth\Support\IntendedUrl`). Anything else is dropped. |

Inertia visits (`X-Inertia`) get a 409 with `X-Inertia-Location` wherever a redirect leaves
the origin. Nothing depends on Inertia.

## Requiring a recent sign-in

Protect a route with how recently, and how, the person must have authenticated at the provider:

```php
Route::middleware(['auth', RequireRecentAuthentication::class.':900'])->...;
Route::middleware(['auth', RequireRecentAuthentication::class.':3600,acr=urn:auth-manager:acr:phishing-resistant'])->...;
Route::middleware(['auth', RequireRecentAuthentication::class.':900,amr=otp|hwk|swk'])->...;
```

Set `recent_authentication.redirect_to` (`BHERILA_AUTH_RECENT_AUTHENTICATION_REDIRECT`) to the route for this controller's
`redirect` action. A browser that doesn't meet the requirement goes there, and that sign-in asks the provider for it. A JSON
client gets a 403 with `error: insufficient_user_authentication`, plus `max_age` and `acr_values`.

The check uses only what the provider returned at sign-in. Several `acr` or `amr` values mean any of them. Rungs are read only
from `acr` and methods only from `amr`. `urn:auth-manager:acr:single` is met by any rung. `urn:auth-manager:acr:mfa` is also met by a verified passkey, and
`urn:auth-manager:acr:phishing-resistant` only by itself, because an emailed code can still be phished.
A session with no recorded values, such as a remembered login, meets no requirement.

To ask outside the middleware, pass an `AuthenticationRequirement` to `OAuthClient::redirect`. `identityFromCallback` then
refuses a response that misses it.

## Local credentials for provider-bound accounts

`AuthUserPolicy::canLogin()` answers whether an account may sign in at all, by any method,
the provider included. `LocalCredentialPolicy::mayUseLocalCredentials()` answers whether it
may use a credential the application holds itself:
- a password
- a password reset
- a passkey
- the second factor of a password sign-in

Set `bherila-auth.local_credentials.provider_bound` (`BHERILA_AUTH_LOCAL_CREDENTIALS_PROVIDER_BOUND`)
to choose:

- `allow` (default). No change.
- `refuse`. An account the `ProviderBindingResolver` reports as bound, or whose binding is
  broken, cannot request or complete a password reset, change its password, add, remove or
  use a passkey, or finish a two-factor password sign-in. A reset request for it answers exactly
  like one for an unknown address; the signed-in passkey routes (register options, register,
  delete, confirm) answer `403`. Unbound accounts are unaffected.

Use `refuse` when every person signs in through the provider and local accounts exist only
for break-glass, or replace the break-glass password with
[sign-in links over SSH](../README.md#break-glass-sign-in-over-ssh), which need no local credential
at all. A local credential would otherwise outlive the provider disabling the
account, revoking its grant, or requiring a second factor. An application's own
password-login controller must call the policy too:

```php
if (! app(LocalCredentialPolicy::class)->mayUseLocalCredentials($user, $request)) {
    // 'This account signs in through single sign-on.'
}
```

Do not override `canLogin()` to mean "not bound": the callback calls it, so every bound
account would be refused at the provider too.

## Check browser sign-out

From the package root, with Composer dependencies installed and Node 24 available, run

```sh
npm ci --prefix tests/Browser --ignore-scripts
tests/Browser/node_modules/.bin/playwright-core install --only-shell chromium webkit
vendor/bin/phpunit tests/Browser/ProviderSignOut.php
```

The browser test replays the controller's HTML response against synthetic origins in
mobile Chromium and WebKit. It submits a form under `form-action 'self'` with JavaScript
disabled and checks both automatic navigation and the manual link. The provider must
receive one GET to the expected destination without a form body or referrer. Requests
are intercepted locally. Installed-app session sharing still needs a device test.
