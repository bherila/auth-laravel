# Provider-issued "view as"

An identity provider that offers it (bherila/auth-manager#174) lets a provider administrator open
this application signed in as another person, to see what they see. The provider decides who may
do it, records it, tells the person, and bounds it to a few minutes. This package starts the
sign-in, recognises it, marks the session, keeps it read-only and within its deadline, and ends it.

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
   - the session is marked with `ImpersonationContext`;
   - the audit records the sign-in with method `impersonation`.

`OAuthIdentity` is unchanged: an application reading it never sees `act`. A custom controller that
calls `identityFromCallback()` itself must call `app(ImpersonationCallback::class)->pull()` and
handle what it returns, or keep the feature off.

## While it runs

```php
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;

$viewAs = ImpersonationContext::current($request); // null for an ordinary session
$viewAs?->toArray(); // ['actor_name' => ..., 'reason' => ..., 'expires_at' => '2026-12-05T12:15:00Z']
```

Show a banner whenever it is not null: who is viewing, why, until when, and a **Stop viewing as**
button that posts to the application's logout route.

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
  named in `impersonation.allowed_write_routes` (`logout`) are exempt.

An ended browser session is sent to the provider's end-session endpoint with the impersonation id,
which returns the actor to the provider's directory. A JSON request gets 401.

For routes that must never be reached as someone else, even to read (payment details, credentials,
exports, anything sent in the person's name), add `NotImpersonating`:

```php
use BWH\Auth\Http\Middleware\NotImpersonating;

Route::get('/billing', BillingController::class)->middleware(['auth', NotImpersonating::class]);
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

## Design decisions

- The sign-in is accepted only from a flow this application launched for it, and that flow accepts
  nothing but one: a provider cannot turn an ordinary sign-in into a view-as, and a view-as cannot
  silently become an ordinary sign-in.
- Read-only by default, because the provider's token is `identity:read` only and the request was to
  *view*. Turning it off is a decision to protect each write route with `NotImpersonating`.
- Never remembered, and no recent-authentication proof carried over.
- An unavailable provider stops the session from being used but does not end it: the deadline still
  does.
- Turning the feature off ends running sessions at their next request.
