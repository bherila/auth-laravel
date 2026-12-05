# Provider profile refresh between sign-ins

By default an application refreshes a person's name and email from the identity response at
each sign-in, so a change made centrally reaches it at that person's next sign-in. With profile
refresh on, it reaches a signed-in session within a configurable interval instead, without
letting this application's client credential alone, or a subject it chooses, read anyone's
profile. It needs an identity provider that offers the
[profile refresh contract](https://github.com/bherila/auth-manager/blob/main/docs/identity-profile-refresh.md).

Off by default. Independent of [provider session verification](provider-session-verification.md)
(`provider_identity.enabled`), but it uses the session baseline that `ProviderSession::establish()`
records at sign-in, so the login callback must call it (the package's
[`RelyingPartyLoginController`](relying-party-login.md) does).

## How it works

1. **At sign-in**, the identity request adds `profile_refresh=1`. The provider answers with a
   `profile_refresh` credential bound to this sign-in: to this person, this client, and the sign-in's
   credential generation, with a fixed expiry. `ProviderSession::remember()` keeps it in the session,
   encrypted with the application key, next to the subject and generation.
2. **Between sign-ins**, `ProviderSession::refreshProfile()` posts the subject and the credential to
   `POST /api/reconciliation/identity-profile` with this application's client credential (the same
   transport, HTTPS rules, bounds and timeouts as the status check). At most once per
   `interval_seconds` per session.
3. **An answer is adopted** only when it names this session's subject, the sign-in's generation and
   the session's recovery epoch. The generation and epoch never change: a refresh cannot carry a
   session past a credential reset or a provider restore. Liveness is still the status check's
   answer, not this one's.

The provider refuses the credential once the sign-in's token is revoked, the generation changes, the
person is disabled, deleted or ungranted, or it expires; the session then forgets it and keeps the
profile it has until the next sign-in. An unavailable provider or an invalid answer changes nothing
and is not retried until the next interval. Nothing is logged with the name, email or credential.

Why not the provider refresh token: the sign-in flow does not keep one, and a refresh token is a far
broader credential than an application needs for this. It mints access tokens, and the refresh grant
rotates and extends them.

## Turning it on

```env
BHERILA_AUTH_PROVIDER_PROFILE_REFRESH_ENABLED=true
# Seconds between two refreshes of one session's profile (default 900, at least 60).
BHERILA_AUTH_PROVIDER_PROFILE_REFRESH_INTERVAL=900
```

Sessions signed in before it was turned on have no credential and refresh at their next sign-in, as
before. So do sessions restored from a remember-me cookie, and sign-ins observed through another
method (`establishObserved()`).

Then either add the middleware, which also updates the local account:

```php
use BWH\Auth\Http\Middleware\RefreshProviderProfile;
use BWH\Auth\Http\Middleware\RequireActiveProviderSession;

Route::middleware(['auth', RequireActiveProviderSession::class, RefreshProviderProfile::class])->group(...);
```

or call it yourself where the application keeps its own projection:

```php
$identity = app(ProviderSession::class)->refreshProfile($request, $user->oauth_provider, $user->oauth_subject);
if ($identity !== null) {
    // $identity->name and $identity->email are the provider's current profile.
}
```

Pass binding values from the authenticated local user, never from request input. Pass `force: true`
to ignore the interval, for example on a profile page.

## What the middleware writes

`RefreshProviderProfile` runs after authentication and, where it runs, after
`RequireActiveProviderSession`, so an ended session is never refreshed. For each stateful guard
(the default one, or those named as parameters) it refreshes the session and applies the answer
through `SubjectBoundAccounts::refresh()`, under the same rules as a returning sign-in:

- the account is found by provider and subject, never by email, and none is ever created;
- the columns written are your `RelyingPartyAccounts::refreshedAttributes()` (`oauth_login.accounts`),
  so return without the email column to keep an address the application owns;
- an address another local account already holds is refused (`AccountConflict`, logged by row id
  only) and the account is left as it is;
- an account that already carries the profile is not written.

Email follows the sign-in rules: a changed address is not adopted when the provider reports it
unverified (`oauth_login.refuse_unverified_email`), or, with `oauth_login.require_verified_email`,
unless the provider reports it proven. The name is still adopted. Break-glass sessions
(`SignInLinkSession`) are skipped. The middleware never blocks a request.
