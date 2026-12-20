# Provider-issued "view as"

An identity provider that offers it (bherila/auth-manager#174) lets a provider administrator open
this application signed in as another person, to see what they see. The provider decides who may
do it, records it, tells the person, and bounds it to a few minutes. This package starts the
sign-in, recognises it, marks the session, keeps it read-only and within its deadline, and ends it.

Use Laravel's session guard or a custom stateful guard that implements
`logoutCurrentDevice()`. Ending a view-as must leave the account holder's other devices signed in.

It is off by default. Turn it on only with a provider that supports it, and with provider identity
status access configured (the same client credential [provider session
verification](provider-session-verification.md) uses): a view-as session is checked with the
provider while it runs.

```dotenv
BHERILA_AUTH_IMPERSONATION_ENABLED=true
# BHERILA_AUTH_IMPERSONATION_READ_ONLY=true
# BHERILA_AUTH_IMPERSONATION_STATUS_INTERVAL=60
```

The provider operator also lists this application (`AUTH_MANAGER_IMPERSONATION_APPLICATIONS`) and
grants the administrator `impersonate:<application key>`. The application's registered
`launch_url` must be the route to `RelyingPartyLoginController::redirect` (`/oauth/redirect`).

## How a session starts

1. The provider opens `<launch_url>?impersonation=<handle>`.
2. `RelyingPartyLoginController::redirect()` sees the handle and starts a new authorization-code
   flow, never reusing the session already here and dropping any remembered return page. It
   forwards the handle as `impersonation=<handle>` on the authorization request and remembers the
   flow's `state`. With the feature off, or a malformed handle, it answers 403.
3. The provider signs the code for the person viewed as. Its identity response carries:

   ```json
   {
     "sub": "42",
     "act": {"sub": "17", "name": "Synthetic Support"},
     "impersonation": {"id": "<opaque id>", "expires_at": "2026-12-05T12:15:00Z", "reason": "Reproducing a reported display problem"}
   }
   ```

4. The callback accepts it only when all of these hold. Otherwise it answers 403
   (`impersonationRefusedResponse()`), audits a failed `impersonation` sign-in, and writes nothing:
   - the feature is on;
   - this callback belongs to the flow started in step 2;
   - the provider answered with `act`, not an ordinary identity;
   - the actor is not the person viewed as;
   - the deadline has not passed.

   A response with `act` or `impersonation` that is malformed is refused with 502. With the feature
   off, any response carrying them is refused inside `OAuthClient::identityFromCallback()`, whichever
   controller called it.
5. The person is signed in as the account bound to `sub`, as for any sign-in, except that:
   - the session is **never remembered**, whatever `$remember` says;
   - the actor's authentication context is **not** recorded for the account, so no
     recent-authentication gate passes on it;
   - the session is marked with `ImpersonationContext` **before** the guard logs in, so the
     `Login` event's listeners can tell a view-as from the account holder's own sign-in;
   - the audit records the sign-in with method `impersonation`.

`OAuthIdentity` is unchanged: an application reading it never sees `act`.

### A subclass that replaces `callback()`

A controller that extends `RelyingPartyLoginController` but writes its own `callback()` reuses the
package's steps rather than copying them, so the refusal rules and the session start stay in one
place:

```php
$launched = ImpersonationLaunch::pull($request);          // before the exchange consumes the state
$identity = $oauth->identityFromCallback($request);
$impersonation = $this->admitImpersonation($request, $launched, $identity);
if ($impersonation instanceof Response) {
    return $impersonation;                                // refused and audited; nothing written
}
// ... resolve $account; with a view-as, create, bind and refresh nothing ...
if ($impersonation !== null) {
    $this->startImpersonatedSession($request, $account, $identity, $impersonation);
}
Auth::login($account);                                    // never remembered under a view-as
// ... establish the provider session; skip AuthenticationContext::remember() under a view-as ...
if ($impersonation !== null) {
    $this->logImpersonatedSignIn($identity, $impersonation);
}
```

`startImpersonatedSession()` invalidates the session, keeping only `url.intended` (set
`protected bool $impersonationKeepsIntendedUrl = false` to drop that too), and sets the marker. A
controller that calls `identityFromCallback()` without extending `RelyingPartyLoginController` must
call `app(ImpersonationCallback::class)->pull()` and handle what it returns, or keep the feature off.

### `Login` listeners

A view-as fires Laravel's `Login` event like any sign-in. A listener that records the account
holder's own activity (a last sign-in time, a new-location alert) must skip it: the actor is at the
keyboard, on the actor's network.

```php
public function handle(Login $event): void
{
    if (ImpersonationContext::present(request())) {
        return;
    }
    // ...
}
```

## While it runs

```php
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;

$viewAs = ImpersonationContext::current($request); // null for an ordinary session
$viewAs?->toArray(); // ['actor_name' => ..., 'reason' => ..., 'expires_at' => '2026-12-05T12:15:00Z']
```

### The banner

Show a banner whenever the session runs under a view-as. `ImpersonationContext::banner()` returns what
it needs, or null for an ordinary session; share it with the page the way the application shares
anything else (a view composer, Inertia's shared props):

```php
// e.g. in HandleInertiaRequests::share()
'viewAs' => ImpersonationContext::banner($request),
```

```json
{
  "actor_name": "Synthetic Support",
  "reason": "Reproducing a reported display problem",
  "expires_at": "2026-12-05T12:15:00Z",
  "user_name": "Synthetic Member",
  "read_only": true,
  "sign_out_url": "/logout",
  "sign_out_method": "POST"
}
```

`user_name` is the person viewed as: the signed-in account's `users.name_attribute` (`name`), or null
when it has none. `read_only` is `impersonation.read_only`: say so in the banner only while it is true.
`sign_out_url` is the route named `logout` unless you pass another URL as the second
argument; with neither, `banner()` throws, so a misnamed route is found the first time the banner
renders. The **Stop viewing as** button submits an ordinary form (not `fetch`) with the CSRF token to
that URL, because the response leaves for the provider. bwh-auth's `ViewAsBanner` component renders it.

A Blade application includes the package's own banner at the top of its layout instead. It renders
nothing for an ordinary session, and escapes everything it shows:

```blade
@include('bherila-auth::view-as-banner')
{{-- or, with a sign-out route not named `logout`: --}}
@include('bherila-auth::view-as-banner', ['signOutUrl' => route('account.sign-out')])
{{-- kept in view below a sticky header: --}}
@include('bherila-auth::view-as-banner', ['sticky' => true])
```

It reads "**You're viewing as Synthetic Member.** Read-only: nothing you do here is saved or sent.",
then "Opened by Synthetic Support · Reason: …", the deadline, and a **Stop viewing as** button
posting to the sign-out URL. The read-only sentence appears only while `impersonation.read_only` is on.

- **Countdown.** A small inline script replaces "Ends at 2026-12-05 12:15 UTC" with "Ends in 12:40 ·
  1:15 PM", in the viewer's own time zone. It turns the banner red in the last two minutes, says so
  once to screen readers, and says when the view has ended. It carries the page's CSP nonce: pass
  `cspNonce`, or set one through Vite (`Vite::useCspNonce()`), which it reads. Where the script
  cannot run, the banner keeps the UTC deadline.
- **Sticky.** With `sticky`, it stays in view while the page scrolls. Set
  `--bherila-auth-view-as-top` (the height of a sticky header above it) and
  `--bherila-auth-view-as-z` (its stacking order, 30 by default) in the application's CSS.
- **Dark theme.** It follows a `dark` class or `data-theme="dark"` on an ancestor, as Tailwind's
  class strategy sets it. The button has a visible focus ring.

Its root carries `data-bherila-auth-view-as` and `role="region"`; publish the views
(`--tag=bherila-auth-views`) to restyle it.

`EnforceImpersonation` is appended to `impersonation.middleware_group` (`web`) whether the feature
is on or not. For a session with the marker it:

- ends the session when its deadline passes, when the feature is turned off, or when the marker is
  malformed;
- asks the provider about the person and the impersonation together at most every
  `status_interval_seconds` (60, at least 15) and ends the session when the provider says it has
  ended. That happens when the impersonation was ended, revoked or expired, either person was
  disabled or reset or lost the application, or the actor lost the permission. An earlier deadline
  from the provider is adopted. While the provider cannot be reached it answers 503 with
  `Retry-After` and keeps the session until its deadline;
- while `impersonation.read_only` is on (the default), refuses every request that is not `GET`,
  `HEAD` or `OPTIONS` with 403. Signing out through `RelyingPartyLoginController::logout()` and routes
  named in `impersonation.allowed_write_routes` (`logout`) are exempt. A JSON request gets
  `{"message": "Viewing as another person is read-only.", "code": "view_as_read_only"}`
  (`ImpersonationContext::READ_ONLY_CODE`), so a client can show one plain "not saved" notice
  instead of a generic error.

An ended browser session is sent to the provider's end-session endpoint with the impersonation id,
which returns the actor to the provider's directory. A JSON request gets 401 with
`{"message": "Viewing as another person has ended.", "code": "view_as_ended", "redirect": "<end-session URL>"}`
(`ImpersonationContext::ENDED_CODE`). A client that answers a 401 by sending the browser to sign in
again must check this code first and navigate to `redirect` instead: signing in again would sign the
actor in as themselves, on a page that looked like the person's.

For routes that must never be reached as someone else, even to read (payment details, credentials,
exports, anything sent in the person's name), add `NotImpersonating`:

```php
use BWH\Auth\Http\Middleware\NotImpersonating;

Route::get('/billing', BillingController::class)->middleware(['auth', NotImpersonating::class]);
```

### What the package refuses itself

Its own routes that read or manage the person's credentials or sign-in history carry
`NotImpersonating`, reads included:

- passkeys: the list, registration, removal and confirmation (`/api/passkeys/...`);
- `POST /api/change-password` and `POST /api/auth/confirm-password`;
- the sign-in history (`/api/auth/audit-log...`), when `audit.routes_enabled`;
- sign-in link pages (`/api/auth/sign-in-link/{token}`), when `sign_in_links.enabled`;
- the emailed two-factor link that finishes a sign-in (`/api/auth/two-factor/confirm/{token}`), page
  and form: a browser viewing as someone approves no sign-in;
- every API credential route (`oauth_server.credentials`): tokens, apps and connections;
- Passport's session routes that authorize a client or list, mint or manage tokens and clients
  (`passport.authorizations.authorize` and `.approve`, the device authorization routes,
  `passport.token.refresh`, and the JSON API routes when registered). Denying an authorization stays
  open.

`RefreshProviderProfile` leaves the account alone during a view-as: nothing about the person changes.

### No credential is minted as the person

Whatever `read_only` says, nothing that would let the actor back in as the person is created while
the session carries the marker, well formed or not. `ImpersonationContext::refuseCredentialIssuance()`
answers 403, and runs in the code paths themselves, not only behind route middleware, so an
application calling them from its own controller is covered:

- `ApiCredentialService::issueToken()` and `registerApp()`;
- `ResourceAccessTokenRepository::getNewToken()` for any token with a user, so a direct
  `$user->createToken()` is refused too;
- `ResourceAuthCodeRepository::persistNewAuthCode()` (bound with the OAuth server or credential
  lineages; Passport's own repository is covered by the route middleware above);
- passkey registration (`WebAuthnService::generateRegistrationOptions()` and
  `verifyRegistrationResponse()`, and `PasskeyController`);
- `AuthenticatedPasswordController::update()`;
- password resets: `PasswordResetController::sendResetLink()` and `reset()`, for any address;
- `SignInLinks::issue()`, for any account: an application that offers break-glass links from a page
  hands none to the actor. The console command, which has no session, is unaffected.

Passport's `CreateFreshApiToken` cookie (`Passport::cookie()`, `laravel_token`) authenticates API
requests as the account outside the session, so outside read-only and `NotImpersonating`.
`EnforceImpersonation` hands none to a view-as, on any response it lets through or refuses, the
sign-in callback that starts the view-as included: it removes
one minted by a middleware inside it, and sets an expired one, which makes an outer `CreateFreshApiToken`
mint nothing and expires any the browser holds.

Call it before anything of the application's own that mints a credential:

```php
ImpersonationContext::refuseCredentialIssuance($request);
```

### Owner-only abilities

List abilities only the person may exercise, and a `Gate::before` hook the package registers denies
them while viewing as, whatever the application's own gates and policies say. Opt-in: nothing is denied
until something is listed.

```php
// config/bherila-auth.php
'impersonation' => [
    'denied_abilities' => ['billing.update', 'account.delete', 'data.export'],
],
```

Names match exactly. The hook returns `false` for a listed ability and `null` otherwise, so it never
grants anything. Laravel stops at the first `before` hook that answers, and the package's is
registered when it boots: with package discovery, before the application's own providers, so an
application `Gate::before` that grants everything to an administrator does not override it. An
application that registers this provider by hand must list it before any provider that adds such a
hook.

### Audit attribution

Every row the package's audit logger writes during a view-as carries who was really acting: the actor's
provider subject in `acting_subject`, and beside any metadata the row already had:

```json
{"impersonation": {"actor_subject": "17", "actor_name": "Synthetic Support", "impersonation_id": "<opaque id>"}}
```

`user_id` stays the person viewed as; `acting_user_id` is left alone, because the actor is a provider
subject that need not have an account here. Rows written with no request of their own (sign-in link
issue and revocation) name the actor too when an application writes them while serving a view-as.

`acting_subject` is added by `2026_12_10_000000_add_acting_subject_to_auth_audit_log`: a nullable
column and an `(acting_subject, created_at)` index on `audit.table`. Publish it
(`--tag=bherila-auth-migrations`) and let the deployment run it. The release before it neither reads nor
writes the column; until it exists the package records the actor in the metadata only, and a process
running when it is added (a queue worker) starts writing it at its next restart. Rows written before
it carry the actor in the metadata only.

`GET /api/auth/audit-log/all?acting_subject=17` (the administrator listing, `audit.admin_ability`) lists
what one actor did while viewing as people: rows whose `acting_subject` matches, and rows without one
whose metadata names the actor (written before the migration, or with a subject too long for the
column).

Use `ImpersonationContext::actor()` for the application's own audit rows: the same array, or null for an
ordinary session. Store `actor_subject` beside the row's own user, as the package does:

```php
$actor = ImpersonationContext::actor($request); // or ImpersonationContext::actor() for the current request
```

`ProviderIdentityStatusClient::impersonationStatus($subject, $id)` is the check itself, for an
application that wants to make it before a sensitive read.

## Stop viewing as

`RelyingPartyLoginController::logout()` on a view-as session ends the session here, then redirects to:

```
<provider>/oauth/end-session?client_id=<client>&impersonation=<opaque id>
```

The provider ends the impersonation and revokes its token. It does **not** sign the actor out of the
provider, and returns them to the person's page in its directory. No `post_logout_redirect_uri` is
sent.

Anything else that ends a view-as in the application (an idle timeout, a forced sign-out) ends it the
same way, never with the guard's plain `logout()` or the provider's ordinary sign-out, which would end
the actor's own provider session:

```php
$viewAs = ImpersonationContext::current($request);
if ($viewAs !== null) {
    $viewAs->end($request, Auth::guard());       // this device only; the session is invalidated
    $audit->loggedOut($request, $user);          // still names the actor
    return redirect()->away($viewAs->exitUrl(route('login')));  // the provider's end-session URL, or the fallback without an OAuth client
}
```

## Design decisions

- The sign-in is accepted only from a flow this application launched for it, and that flow accepts
  nothing but one: a provider cannot turn an ordinary sign-in into a view-as, and a view-as cannot
  silently become an ordinary sign-in.
- Read-only by default, because the provider's token is `identity:read` only and the request was to
  *view*. Turning it off is a decision to protect each write route with `NotImpersonating`.
- Credentials are refused in the code that mints them, not only behind middleware: a route the
  application adds, or a cached route collection that the package's route changes cannot reach, still
  mints nothing as the person.
- The actor goes in its own `acting_subject` column and in the audit metadata, not `acting_user_id`:
  the actor is identified by the provider, and may have no account in this application. A subject too
  long for the column (191 characters) is kept in the metadata only, never cut short.
- The guards fail closed: `NotImpersonating`, the credential refusals and the `Gate::before` hook act on
  any marker in the session, well formed or not.
- Never remembered, and no recent-authentication proof carried over.
- An unavailable provider stops the session from being used but does not end it: the deadline still
  does.
- Turning the feature off ends running sessions at their next request.
