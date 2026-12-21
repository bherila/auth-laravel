# Several authorization servers

`BWH\Auth\OAuth\OAuthClient` signs people in through one provider, the top-level
`oauth_client` settings. An application can also be an OAuth client of other
authorization servers, for example to call a sibling application's API for the person who
connected it. Named servers can come from `oauth_client.servers` or an explicit per-client
settings snapshot.

Being a client of more than one server opens the issuer mix-up attack: a response, or a code,
from one server is presented as if it came from another, and the code (with the PKCE
verifier) is sent to the wrong token endpoint. The client defends against it in three
independent ways: each server has its own callback, each pending flow is bound to the server
it was sent to, and RFC 9207 `iss` is checked before any code is exchanged.

## Configure a server

```php
// config/bherila-auth.php
'oauth_client' => [
    // ... the sign-in provider, unchanged ...
    'servers' => [
        'svc' => [
            'issuer' => env('SVC_OAUTH_ISSUER'),          // exact, e.g. https://svc.example.com
            'client_id' => env('SVC_OAUTH_CLIENT_ID'),
            'client_secret' => env('SVC_OAUTH_CLIENT_SECRET'),
            'redirect_uri' => rtrim((string) env('APP_URL'), '/').'/connections/svc/callback',
            'scope' => 'finance:read identity:read',
            'resource' => env('SVC_OAUTH_RESOURCE'),       // RFC 8707, optional
            'authorization_response_iss' => 'advertised',  // the default for named servers
        ],
    ],
],
```

| Key | Default | Meaning |
|---|---|---|
| `issuer` | required | The server's exact issuer identifier (RFC 8414): `http(s)`, no query, fragment or credentials. Compared byte for byte with `iss`. |
| `client_id`, `client_secret`, `scope` | required | This application's confidential client at that server. |
| `redirect_uri` | required | This server's own callback. Two servers, or a server and the sign-in provider, sharing one is a 503. |
| `resource` | none | Sent as `resource` on the authorization request, the code exchange and every refresh. Any absolute URI without a fragment (RFC 8707), for example `https://svc.example.com/api/v1` or `urn:example:payments`. |
| `authorization_response_iss` | `advertised` | `required`: refuse a response without `iss`. `advertised`: require it when the metadata at the issuer advertises `authorization_response_iss_parameter_supported`. `when_present`: only check it when sent. A present `iss` is always checked. |
| `base_url` | `issuer` | Where the paths below are appended. |
| `authorize_path`, `token_path` | `/oauth/authorize`, `/oauth/token` | A path on `base_url`, or an absolute `https` URL of its own (no credentials, query or fragment). |
| `identity_path` | none | Only for `identityFromCallback()` on this server. |
| `provider` | the key | The provider name an `OAuthIdentity` from this server carries. |
| `claims_source`, `jwks_path`, `merge_userinfo`, `id_token_signing_alg_values`, `id_token_leeway`, `forced_sign_in` | | OpenID Connect providers only: see [OpenID Connect providers](#openid-connect-providers). |

`default` is the sign-in provider's name and cannot be used as a server key. Names are
letters, digits, `_` and `-`, up to 64 characters; an all-digit name such as `1` works too.

Every endpoint comes from application-supplied settings. With `advertised`, the RFC 8414 document at the
configured issuer (`/.well-known/oauth-authorization-server`, with the issuer's path appended
after it) is read when a flow starts, must name exactly that issuer, and only its
`authorization_response_iss_parameter_supported` flag is used; the answer is cached for
`oauth_client.metadata_cache_seconds` (3600). A document that cannot be read or names another
issuer is a 503 before the person is sent anywhere.

Shared settings: `oauth_client.pending_flow_ttl` (1800 seconds) is how long a flow may wait for
its response. Named pending flows are cached under a SHA-256 hash of their random state, using
`oauth_client.pending_flow_cache_store` (`BHERILA_AUTH_OAUTH_PENDING_FLOW_CACHE_STORE`), or
Laravel's configured default cache store when null. Use a persistent store shared by all
processes serving connect callbacks, with atomic locks and owner inspection. A callback consumes its entry
under a lock on the same store before checking bindings or exchanging a code. Cache expiry,
eviction or flushing refuses the flow; it never falls back to session attributes.

This prevents a stale session save from erasing a pending connect flow or reviving one already
consumed. Named connect routes require a signed-in user at both redirect and callback: anonymous
callers have no user key that could distinguish their cache bindings. The existing user binding
remains required, including refusal after signing out or
switching users. Signing a guest in through a named server is a separate, opt-in kind of flow
with its own binding: see [Guest sign-in through a named server](#guest-sign-in-through-a-named-server). Named flows are no longer tied to session attributes; the default sign-in
flow retains its legacy session keys. Named flows already pending in session at deployment
must be restarted.

### Named-flow admission (0.29 minor adoption)

`oauth_client.pending_flow_max_active` is a positive integer, default **10**. It limits
active, newly admitted named flows per **(identity namespace, raw local user ID, server
name)** across every session and worker using that cache. This is intentionally different
from the older session implementation's ten-per-session policy; opt into the 0.29 minor
after reviewing the shared per-identity limit. There is no zero/unlimited setting. Changing
issuer/settings under one server name does not create a second quota. Different users,
configured realms and named servers have independent quotas.

An admitted flow reserves one of a fixed number of owner-bound cache lock slots before
its state is published. Reservations and states expire conservatively at the original
flow deadline. There is no mutable global counter, LRU eviction or replacement of a valid
pending flow to make room. Consumption spends state first, then checks the existing
reservation's owner and releases it without reacquiring or refreshing an expired lease.
The subsequent binding checks and HTTP exchange happen outside cache locks. A well-formed
binding releases its reservation even when a later OAuth check rejects the callback.
Malformed bindings cannot authorize a callback; their orphaned reservation may last until TTL.

When all slots are held, a start returns **429** with a fixed message and a conservative
`Retry-After` equal to the flow TTL. The person may complete a pending flow or wait for
expiry. Invalid quota/realm configuration, cache errors, unsupported atomic locks or missing
ownership inspection return a fixed **503** without credentials, identifiers or cache
keys; storage outages use `Retry-After: 30`. These refusals are private/no-store. Failed
publication attempts retain their reservation until expiry, including write-then-false or
write-then-throw outcomes. They never delete a possibly pre-existing valid state to make
room. A missing,
expired or evicted reservation cannot authorize a callback even if its state entry survives.
Failure after confirmed state deletion cannot revive that state. If initial cache access
or deletion cannot be confirmed, no code is exchanged; physical deletion cannot be promised
during a complete storage outage.

Use Laravel's shared database/Redis or suitably shared file cache with its owner-aware
lock implementation. Custom stores must implement `LockProvider` and return Laravel
`Illuminate\Cache\Lock` instances supporting ownership inspection and owner-aware release;
unsupported stores fail clearly. An in-process array cache is suitable for isolated tests,
not multiple web workers. No reservation requires acquiring another reservation lock, and
callbacks acquire only their state-consumption lock; there is no opposing quota-lock order.
Database cache state and lock connections must be in autocommit mode: starts/callbacks
refuse 503 before mutation when either connection has an active application transaction.
Otherwise an application rollback can revive consumed state. Invoke the flow outside that
transaction or configure separate autocommit cache and lock connections; do not wrap the
cache claim or code exchange in a transaction that can roll those cache effects back.
These bounds limit pending flows, not the total number of application identities, rate of
start requests, or in-flight token HTTP requests. Keep route throttles and capacity planning
for the shared cache; expired physical entries follow the backend's own cleanup policy.

### Explicit identity realms

The existing user binding remains the string form of `getAuthIdentifier()`; it never uses
email or falls back to an owner. New named bindings also record an identity namespace.
`oauth_client.identity_namespace`, default **`legacy`**, explicitly declares one realm
whose local authentication IDs are globally unique within the application's cache namespace.
It does not discover or distinguish tenants/guards automatically. Overlapping IDs require
either an independently isolated cache namespace or a resolver that distinguishes every
trusted guard/provider/tenant realm before enabling named connect routes.

For one stable realm, configure a nonempty ASCII identifier of at most 128 bytes: letters,
digits and `._:/-`, beginning with a letter or digit. Matching is exact and case sensitive.
For dynamic trusted realms, bind the interface in the host's service provider:

```php
use BWH\Auth\OAuth\IdentityNamespaceResolver;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

$this->app->bind(IdentityNamespaceResolver::class, TrustedIdentityRealm::class);

final class TrustedIdentityRealm implements IdentityNamespaceResolver
{
    public function resolve(Request $request, Authenticatable $account): string
    {
        // Set by trusted authentication/tenant middleware on BOTH routes.
        // Never copy an OAuth query parameter, email or browser-supplied tenant hint.
        return $request->attributes->get('authenticated_identity_realm');
    }
}
```

The resolver must return the same realm for the same admitted identity at start and
callback, including after worker restarts, and a different realm for equal IDs from distinct
guards/providers/tenants. Invalid or unavailable resolver answers fail closed with 503.
Raw local IDs stay unchanged. `AuthenticationContext::remember()` and `::satisfies()` use
the same resolver, preventing a provider step-up remembered for local ID `7` in one realm
from satisfying recent authentication for local ID `7` in another. The ordinary default
sign-in state/verifier/session flow and its admission behavior remain unchanged.

### Upgrade and drain contract

Deploy every worker on the same release/configuration and drain old workers before
relying on the new quota. Cached 0.28 flows have no reservation or realm metadata: they
are **not retroactively counted**, and remain single-use compatible only in the explicit
`legacy` realm. Allow their original TTL to drain before treating the new count as the
complete pending-flow bound. Old workers cannot enforce the new policy.

Drain pending flows before changing cache store/prefix, namespace/resolver meaning, TTL,
server identity settings or lowering the quota. Do not reset live reservations to force
admission. A lower limit does not evict existing admitted flows; its full bound applies
after the older leases drain. Lost/changed storage or a nonlegacy realm refuses old pending
flows, so users restart the connection. Existing issuer/callback/resource/user/PKCE checks
still apply. Session-stored named flows from releases before 0.28 still require restart.

Remembered authentication without realm metadata remains compatible only in `legacy`.
Adopting a nonlegacy realm requires fresh provider authentication; an old raw ID alone
cannot satisfy it. A missing new config key safely defaults to `legacy`/10, including when
a host replaces the entire `oauth_client` configuration. Default sign-in remains available.
No database migration or new durable table is required. There is no automatic consumer
rollout: applications choose the 0.29 minor and review their realm and quota explicitly.

## Explicit settings and per-client HTTP policy

For an application's connect flow for a named authorization server, use a fresh client with
an immutable settings snapshot instead of temporarily changing global configuration:

```php
$client = $oauth->forServerSettings('records', [
    'issuer' => $connection->issuer,
    'client_id' => $connection->clientId,
    'client_secret' => $connection->clientSecret,
    'redirect_uri' => $callbackUrl,
    'scope' => 'records:read',
    'resource' => $connection->resource,
    'authorization_response_iss' => 'required',
], $transport); // optional OAuthHttpTransport; omit for the existing Laravel HTTP client
```

The settings use the same keys and validation as configured named servers. Reserved/invalid
names and callbacks shared with another configured server remain refused. The factory does
not register a global server, change `isConfigured()` or affect any existing client. Recreate
it from the same trusted connection settings for redirect, callback and refresh; never obtain
those settings from callback query parameters. The application owns encrypted credential
storage, access control and connection replacement. Do not serialize client objects or secrets.

Implement `BWH\Auth\OAuth\Client\OAuthHttpTransport` to apply a network policy to this client:

```php
public function prepare(
    Illuminate\Http\Client\PendingRequest $request,
    string $url,
): Illuminate\Http\Client\PendingRequest {
    // Check this exact destination and apply the application's network policy.
    return $this->outboundPolicy->prepare($request, $url);
}
```

The hook receives the exact URL and a request whose protocol headers and default options are
already set. It runs immediately before each outgoing metadata, code-exchange, refresh or
identity request; cached metadata needs no request. Preserve the supplied headers/body handling.
The returned request can enforce address checks/DNS pinning, redirect refusal, shorter timeouts
and bounded response reading. Throw to refuse a request; the package never falls back to an
unrestricted client. Metadata defaults still refuse redirects and use five-second timeouts;
a supplied transport may tighten those defaults. Code exchange and refresh retain form bodies,
and identity retains its bearer authorization header.

This extension provides the policy seam; it does not implement a host allow-list, discovery
endpoint selection or connection security policy for the application. Metadata still must name
the exact issuer and cannot replace configured endpoints. Pending-flow fields, PKCE, `iss`,
user binding, expiry and single-use consumption remain unchanged. The transport and client
secret are never added to a pending flow. Default sign-in and `forServer()` retain their
existing behavior and use Laravel's HTTP client.

To retain opaque token-response context, opt in explicitly with the fourth argument:
`forServerSettings('records', $settings, $transport, tokenResponseContext: ['patient', 'encounter'])`.
The immutable allow-list permits at most 16 distinct ASCII names matching
`[A-Za-z][A-Za-z0-9_]{0,63}`; OAuth token, error and credential field names are reserved
(case-insensitively). After ordinary token validation, only listed top-level fields enter
`OAuthTokens::$context`. Values must be null or strings of 0–2048 ASCII bytes from space
through `~`; controls, non-ASCII text, arrays and other types are refused as an uncertain
`OAuthTokenRequestFailed` (`definitive: false`), because the code or rotating refresh token
may already have been used. Unknown fields remain ignored, including for clients without an
allow-list. Missing fields stay absent on both exchange and refresh: never carry an old
selection forward when the server omits it. Null and an empty string remain distinct from
absence. Context is omitted from diagnostic dumps; it remains sensitive, untrusted server data
whose meaning, identifier validation, authorization and encrypted persistence belong to the
application. Existing constructors default to an empty context; no global settings, scopes,
pending-flow storage or binding checks change.

## Connect and complete

```php
public function connect(Request $request, OAuthClient $oauth): RedirectResponse
{
    return $oauth->forServer('svc')->redirect($request);
}

// Routed at exactly the path of servers.svc.redirect_uri.
public function callback(Request $request, OAuthClient $oauth): RedirectResponse
{
    try {
        $tokens = $oauth->forServer('svc')->tokensFromCallback($request);
    } catch (OAuthCallbackRejected $rejected) {
        // $rejected->reason is an OAuthCallbackFailure; $rejected->providerError is the
        // server's OAuth error code for AuthorizationDenied (for example access_denied).
        return redirect()->route('connections')->withErrors(['svc' => 'The connection was not completed.']);
    }

    // Before storing anything: confirm the token's owner is the person who connected.
    $reported = Http::withToken($tokens->accessToken)->get(/* the server's own "who am I" */)->json('provider_subject');
    abort_unless(SameSubject::matchesUser($request->user(), config('bherila-auth.oauth_client.provider'), $reported), 403);

    // Store $tokens->accessToken, ->refreshToken, ->expiresAt, ->scopes, ->resource encrypted.
}
```

`OAuthTokens` carries the server name, issuer, resource, access and refresh tokens, expiry and
granted scopes. When a code exchange's response omits `scope`, the scopes are the ones that
flow requested (RFC 6749 §5.1), recorded when it started, not the setting at callback time; for
a sign-in flow begun before that was recorded they are null. Access and refresh tokens must be
`1*VSCHAR` (printable ASCII and space, RFC 6749 Appendix A); anything else is refused as a
malformed response. Its token values are redacted from `var_dump`/`print_r`, and the token request's
parameters are `#[\SensitiveParameter]`, so the client secret, code, verifier and refresh token
never appear in an exception trace.

### What is checked, in order

The response is refused with `OAuthCallbackRejected` (a 403) before its code leaves the
application unless every check passes:

1. `state_mismatch`: the named-flow cache has a pending flow for the response's `state`. The
   flow is consumed now, whatever follows, so concurrent callbacks and restored session
   snapshots cannot replay it. An expired or evicted entry is missing and is refused here.
2. `expired`: the flow is younger than `pending_flow_ttl`.
3. `server_mismatch`: the flow was started for this server, and its issuer, callback and
   resource are still this server's settings.
4. `callback_mismatch`: the request arrived at the path of this server's `redirect_uri`.
5. `user_mismatch`: the signed-in person (or guest) is the one who started the flow. For a
   [guest sign-in](#guest-sign-in-through-a-named-server) this step is instead: the flow was
   started as a guest sign-in and nobody is signed in (`user_mismatch`), and this browser's
   session holds the value the flow was bound to (`browser_mismatch`).
6. `issuer_mismatch` / `issuer_missing`: RFC 9207. A present `iss` must equal the flow's
   issuer exactly, read from the raw query string; one sent more than once is refused
   whatever its values; a missing one is refused when expected.
   This applies to error responses too.
7. `authorization_denied`: the server answered with `error`. `providerError` is its value when
   it fits RFC 6749's grammar (printable ASCII other than `"` and `\`, at most 64
   characters), else null. It is still another server's text: escape it when displaying it.
8. `code_missing`.

The code is then exchanged at the configured token endpoint with the flow's verifier, callback
and resource. A refusal, or a response without a bearer `access_token`, is an
`OAuthTokenRequestFailed` (a 502). For an [OpenID Connect provider](#openid-connect-providers),
the token response's `id_token` is then validated, and a missing or refused one is
`id_token_invalid` (a 403), before any identity is read.

Several named flows (to different servers, or in several tabs) can be pending independently
until their cache TTL expires; session saves do not overwrite them.

## Guest sign-in through a named server

An identity provider can use a named server for federated sign-in: the person is a guest when
the flow starts and when it comes back. The connect methods above refuse that, so this is a
separate pair of methods and a separate kind of pending flow. Nothing changes for `redirect()`,
`tokensFromCallback()` and `identityFromCallback()`.

```php
// Guest route. Also needs servers.upstream.identity_path.
public function start(Request $request, OAuthClient $oauth): RedirectResponse
{
    return $oauth->forServer('upstream')->redirectForSignIn($request);
}

// Routed at exactly the path of servers.upstream.redirect_uri.
public function callback(Request $request, OAuthClient $oauth): RedirectResponse
{
    try {
        $signIn = $oauth->forServer('upstream')->signInFromCallback($request);
    } catch (OAuthCallbackRejected $rejected) {
        return redirect()->route('login')->withErrors(['upstream' => 'Sign-in was not completed.']);
    }

    // $signIn->issuer and $signIn->identity->subject are the upstream account's key.
    $account = $this->directory->accountFor($signIn->issuer, $signIn->identity);
    Auth::login($account);
    $request->session()->regenerate();

    return redirect()->intended('/');   // only a destination this application stored itself
}
```

`signInFromCallback()` returns a `BWH\Auth\OAuth\FederatedIdentity`: the server name, its exact
`issuer`, and the `OAuthIdentity` its identity endpoint reported (`subject`, `name`, `email`,
`emailVerified`, `authTime`, `amr`, `acr`), validated as for the sign-in provider. Key the
account on issuer and subject, never on the email. `tokens` is null: the access token is used
once to read the identity and then dropped. Pass `withTokens: true` only when the application
has a use for the upstream tokens and will store them encrypted. The package stores neither
and logs nothing from the flow. `redirectForSignIn()` accepts an `AuthenticationRequirement`
like `redirect()`.

### What binds a guest flow

A guest has no user key, so the flow is bound to the browser instead. The first start puts a
64-character value in the Laravel session (`oauth.guest_flow_binding`), and the cached flow
records its SHA-256 digest. The callback compares digests in constant time.

- The value is an HMAC of the session id at the time it is created, keyed with the application
  key. Two tabs that start their first flow at the same moment each save their own snapshot of
  the session, so a random value would leave one tab's flow bound to a value the other tab's
  save overwrote. Both compute the same value instead. Without the application key the value
  can't be derived from a session id.

- It is not the session id. `session()->regenerate()` at sign-in keeps the value, so a second
  tab's flow still completes; `session()->invalidate()` (sign-out) removes it, and flows
  started before that are refused.
- The cache holds only the digest. Someone who can read the cache cannot complete a flow
  without the browser's session, and a session holds no `state` or verifier.
- The flow still lives in the named-flow cache, is consumed on first use whatever the outcome,
  and passes every other check in the list above, including RFC 9207 `iss`.

| Started by | Completed with | By | Result |
|---|---|---|---|
| guest, `redirectForSignIn()` | `signInFromCallback()` | a guest in the same browser session | accepted |
| guest, `redirectForSignIn()` | `signInFromCallback()` | a guest in another browser, or after `invalidate()` | `browser_mismatch` |
| guest, `redirectForSignIn()` | `signInFromCallback()` | a signed-in person | `user_mismatch` |
| guest, `redirectForSignIn()` | `tokensFromCallback()` / `identityFromCallback()` | anyone | `user_mismatch` |
| person, `redirect()` | `signInFromCallback()` | anyone, that person included | `user_mismatch` |
| person, `redirect()` | `tokensFromCallback()` / `identityFromCallback()` | the same person / anyone else | accepted / `user_mismatch` (unchanged) |
| a signed-in person | `redirectForSignIn()` | | 403, nothing stored |
| a guest | `redirect()` | | 403, nothing stored (unchanged) |
| person, `redirectForReauthentication()` | `signInFromCallback()`, `tokensFromCallback()`, `identityFromCallback()` | anyone | `user_mismatch` |
| guest, `redirectForSignIn()` / person, `redirect()` | `reauthenticateFromCallback()` | anyone | `user_mismatch` |

To link an upstream account to someone already signed in, use the connect flow. To have them
sign in there again, use [re-authentication](#re-authentication-through-a-named-server).
`redirectForSignIn()` and `signInFromCallback()` throw `LogicException` on the sign-in
provider's own client, which keeps `redirect()` and `identityFromCallback()`.

### Re-authentication through a named server

A person already signed in here can be sent to the named server to sign in there again: an
identity provider that delegates sign-in asks for a fresh upstream sign-in before a sensitive
step (`prompt=login`, `max_age`), or an administrator tests a server before relying on it.
Neither should sign anyone out first, so this is a third kind of flow.

```php
public function start(Request $request, OAuthClient $oauth): RedirectResponse
{
    return $oauth->forServer('upstream')
        ->redirectForReauthentication($request, new AuthenticationRequirement(forceLogin: true));
}

public function callback(Request $request, OAuthClient $oauth): RedirectResponse
{
    $again = $oauth->forServer('upstream')->reauthenticateFromCallback($request);
    // Nobody was signed in or out. Is $again->issuer + subject this person's own link?
    abort_unless($this->links->belongsTo($request->user(), $again->issuer, $again->identity->subject), 403);
    ...
}
```

The flow is bound to the browser, with the same value as a guest flow, and to the signed-in
person's user key and identity namespace, as a connect flow is. It completes only through
`reauthenticateFromCallback()`, for the same person in the same realm and browser; any other callback method refuses it as `user_mismatch`, and
`reauthenticateFromCallback()` refuses a guest sign-in or a connect flow the same way. It
counts against the browser's guest quota and the address start limit, and expires after
`guest_flow_ttl`. A guest calling `redirectForReauthentication()` gets a 403 and nothing is
stored. With an `AuthenticationRequirement`, the callback refuses an identity that does not
meet it (`authentication_requirement_unmet`), as for the other flows: a server that ignores
`prompt=login` and reports an older `auth_time` is refused.

The returned identity is whoever signed in upstream, not necessarily the signed-in person.
Comparing it with the person's own link, and deciding what a match is worth, is the
application's job.

### Limits

| Key | Default | Meaning |
|---|---|---|
| `oauth_client.guest_flow_ttl` | 600 | Seconds a guest flow may wait. Shorter than `pending_flow_ttl`, so an abandoned attempt frees its slot sooner. |
| `oauth_client.guest_flow_max_active` | 10 | Active guest flows per browser, across all named servers. A full quota is a 429 with `Retry-After`; no pending flow is evicted. Completing or refusing a flow frees its slot. |
| `oauth_client.guest_flow_starts_per_minute` | 30 | Guest starts per client address (`$request->ip()`) in a fixed one-minute window, whatever the session. Over it is a 429 before any metadata request or pending-flow write. |

A browser can drop its cookie and get a new quota, so the address limit is the bound on how
fast one address fills the cache: at the defaults, about 300 pending flows. Behind a proxy,
configure trusted proxies or every visitor shares one address. The limit uses Laravel's rate
limiter (the `cache.limiter` store); if it cannot be reached the start is a 503. A missing key
uses its default. `guest_flow_max_active` and `guest_flow_starts_per_minute` must be positive
integers or the start is a 503. Guest flows do not count against a person's
`pending_flow_max_active`, and signed-in connect starts are not counted against the address
limit. The callback is not throttled here: keep a route throttle on it.

### What the application still owns

- Keep the session cookie `SameSite=Lax` (`Strict` withholds it on the upstream's redirect,
  and the callback is refused) and regenerate the session when signing the person in.
- Follow only a return destination the application stored server-side. Neither method reads a
  return parameter, and `redirectForSignIn()` forwards nothing from the request, so an outer
  authorization request's `state`, PKCE challenge and `nonce` stay out of the upstream request.
- Keep upstream artifacts (issuer, subject, code, tokens) out of anything sent to a downstream
  client.
- Decide whether the upstream identity may sign in: `emailVerified`, the allowed email
  domains and the account it maps to are application policy.
- Old workers refuse guest flows (`state_mismatch`). Deploy every worker before enabling the
  routes.

OIDC ID tokens are not validated here. The identity comes from the server's identity endpoint
over the configured HTTPS base URL, as for the sign-in provider.

## OpenID Connect providers

A named server can be a standard OpenID Connect provider rather than an Auth Manager: its
endpoints live on several hosts, and the identity is the signed `id_token` from its token
response. Everything here is opt-in per server. A server without `claims_source: id_token`
behaves exactly as before: no `nonce`, no key set, identity from `identity_path`.

### Save the provider: discovery, once

```php
use BWH\Auth\OAuth\OpenIdDiscovery;
use BWH\Auth\OAuth\OpenIdDiscoveryFailed;

try {
    $pinned = OpenIdDiscovery::discover($issuer, $transport); // optional OAuthHttpTransport
} catch (OpenIdDiscoveryFailed $failed) {
    return back()->withErrors(['issuer' => $failed->getMessage()]); // fixed, safe to show
}

$provider->settings = $pinned + [
    'client_id' => $clientId,
    'client_secret' => $clientSecret,           // store encrypted
    'redirect_uri' => route('sign-in.callback', $provider),
    'scope' => 'openid email profile',
];
```

`discover()` reads `{issuer}/.well-known/openid-configuration` and refuses a document that
does not name exactly that issuer, lacks the `code` response type, lists PKCE methods without
`S256`, lists token endpoint authentication methods without `client_secret_post` (the client
sends its secret in the request body), signs `id_token`s with no algorithm this client
verifies, or has an endpoint that is not an absolute `https` URL without a query. It returns the settings to store with the provider:

```php
[
    'issuer' => 'https://idp.example.com',
    'authorize_path' => 'https://login.idp.example.com/authorize',
    'token_path' => 'https://token.idp.example.com/token',
    'jwks_path' => 'https://keys.idp.example.com/jwks',
    'claims_source' => 'id_token',
    'id_token_signing_alg_values' => ['RS256'],
    'authorization_response_iss' => 'required',   // or 'when_present' when not advertised
    'identity_path' => 'https://idp.example.com/userinfo',     // when published
    'end_session_path' => 'https://idp.example.com/logout',    // when published
]
```

The answer is pinned: a flow never reads discovery again, so a provider that later stops
answering, or answers differently, cannot remove a check. Discover again only when an
administrator saves the provider again. Use the stored settings with
`forServerSettings($name, $settings)`, or put them under `oauth_client.servers.<name>`.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `claims_source` | `identity_path` | `identity_path`: today's identity endpoint. `id_token`: the validated `id_token`. Requires `openid` in `scope`. |
| `jwks_path` | required for `id_token` | The provider's JWK Set: an absolute URL, or a path on `base_url`. |
| `id_token_signing_alg_values` | `['RS256']` | Allowed `alg` values: `RS256`, `RS384`, `RS512`, `ES256`, `ES384`. `none` and HMAC are a 503. |
| `id_token_leeway` | `60` | Seconds of clock difference allowed for `exp`, `iat` and `nbf`, 0 to 300. |
| `merge_userinfo` | `false` | Also read `identity_path` (userinfo) with the access token, to fill claims the `id_token` left out. |
| `forced_sign_in` | `prompt=login`, `auth_time` required | How a forced sign-in is asked for; see below. Any server may set it. |

`oauth_client.jwks_cache_seconds` (3600) is how long a fetched key set is kept.

### What is checked

The authorization request carries a random `nonce`, recorded with the pending flow next to
`state` and the PKCE verifier. Every check in [What is checked, in order](#what-is-checked-in-order)
still runs first, RFC 9207 `iss` included, before the code is exchanged. A flow started while
the server was an OpenID Connect provider completes only while it still is one, and the other
way round (`server_mismatch`).

After the exchange, the token response's `id_token` must (OpenID Connect Core §3.1.3.7):

- be signed under an allowed algorithm by a key from the provider's key set, matched by `kid`
  (a token without `kid` only when exactly one key fits). Keys the token names (`jku`, `jwk`,
  `x5u`, `x5c`) are never used, and a `crit` header is refused;
- name the pinned issuer in `iss`, exactly;
- have `aud` equal to this client's `client_id` (alone, as a string or a one-entry list), and
  `azp`, when present, equal to it too;
- have `exp` after, and `iat` (and `nbf`, when present) not after, now within the leeway;
- carry the flow's `nonce`.

Anything else is `OAuthCallbackRejected` with `id_token_invalid`. The key set is cached; a
`kid` it does not hold gets one refetch, at most once a minute per key set however many
callbacks ask, and the replacement set is used alone. A key set that cannot be read, or has no
key this client can use, is a 503 rather than a refusal (with none cached, or on that refetch),
and is not cached.

### The identity

`sub`, `email` (required, valid), `name`, `email_verified`, `auth_time`, `amr` and `acr` are read
from the claims. The identity endpoint's Auth Manager extensions (`apps`, `credential_version`,
`recovery_epoch`, profile refresh) are not read from a token. With `merge_userinfo`, the userinfo
answer only fills claims the token left out, its `sub` must equal the token's (a 502 otherwise),
and its `email_verified` is used only together with the email it describes.

Every claim the validated token signed is in `$identity->idTokenClaims`, for checks that belong
to one provider: Google's `hd`, or Microsoft Entra's `tid` and `oid`. Check a claim's type as
well as its value. Nothing `merge_userinfo` added is in it, so an unsigned value can't pass for a
signed one. It is empty for a server whose identity comes from an identity endpoint, and the session
never stores it. `var_dump` and `print_r` show only the claim names, but `dd()`, `dump()`, JSON,
serialization and log context show the values, so don't log an identity or send one to a browser.

A valid `email` is required from every provider: without one the callback is a 502, before the
application sees any claim. Microsoft Entra leaves `email` out for an account with no mail address,
even with the `email` scope. `merge_userinfo` can fill it in only if userinfo has one, and no
other claim (`preferred_username`, `upn`) ever stands in for it.

`name` is optional for every server, an Auth Manager included: without one, or with a blank
one, the email's local part stands in. It is never an empty string.

### Forced sign-in

`AuthenticationRequirement(forceLogin: true)` is sent as `prompt=login` and needs a fresh
`auth_time` back. A provider that spells it differently, or never reports `auth_time`, declares
that per server:

```php
'forced_sign_in' => [
    'prompt' => 'login',          // or 'select_account', 'consent', a space-separated mix, or null to send none
    'max_age_zero' => true,       // also send max_age=0, after which OpenID Connect requires auth_time
    'require_auth_time' => true,  // false: accept a forced sign-in without auth_time
],
```

With `require_auth_time` false, only a bare forced sign-in may come back without `auth_time`:
a returned `auth_time` is still checked, and a requirement with `max_age` or `acr_values` still
needs one. The choice is recorded with the pending flow, so changing it later does not relax a
flow already started.

### Testing without the network

`BWH\Auth\Testing\OpenIdTestIssuer` is a local provider that signs `id_token`s. It answers its
discovery document, key set, token and userinfo endpoints through `Http::fake()`, each on a
host of its own, and refuses to run outside the `testing` and `local` environments.

```php
$issuer = OpenIdTestIssuer::fake();          // https://openid.example.test
config(['bherila-auth.oauth_client.servers.idp' => $issuer->serverSettings([
    'redirect_uri' => 'https://app.example.test/sign-in/idp/callback',
])]);

$location = $this->get('/sign-in/idp')->headers->get('Location');
$callback = $issuer->authorize($location, ['email' => 'person@example.test']);
$this->get('/sign-in/idp/callback?'.http_build_query($callback))->assertRedirect('/home');
```

`authorize()` takes claim and header overrides (a null value removes one), userinfo overrides,
and a `tamper` callback that replaces the signed token, for testing refusals. `rotateKey()`
publishes a new key under a new `kid`, and `keySetRequests()` counts key set fetches.

### Not covered

Client authentication is `client_secret` in the token request body; `private_key_jwt` is not
supported yet. Provider-specific rules (for example a multi-tenant issuer template) belong in
the application, which supplies the exact issuer to pin. An `id_token` in a refresh response is
not read.

## Refresh

```php
$tokens = $oauth->forServer('svc')->refreshTokens($stored->refreshToken, $stored->scopes);
```

Sends the refresh grant with the client credentials and configured resource. A server that does
not rotate refresh tokens omits `refresh_token`; the one you sent stays valid (RFC 6749 §6), and
`$tokens->refreshToken` is that token, so storing the result always keeps a usable refresh
token. Compare it with the stored one if you only want to write on rotation. A refresh token
that is empty or not `1*VSCHAR`, or granted scopes that are not a list of scope tokens, throw
`InvalidArgumentException` before anything is sent. A response that
omits `scope` leaves the grant unchanged (RFC 6749 §6): `$tokens->scopes` is then the granted
scopes you passed, or null if you passed none. It is never filled from the configured `scope`,
which may be broader than what was granted. A server that
rotates refresh tokens revokes the whole family when an old one is reused, so persist the new
token in the same transaction that read the old one (lock the row). On
`OAuthTokenRequestFailed`, `$definitive` false (a 5xx, a dropped connection, or a success
response without a usable bearer token) means the server may already have rotated: mark the
connection for reconnection rather than retrying with the old token. `$oauthError` carries the
error code (such as `invalid_grant`) when it fits RFC 6749's grammar.

## Same subject

`SameSubject::matches($trustedProvider, $boundProvider, $boundSubject, $reportedProvider,
$reportedSubject)` is true only when both providers are the trusted one and both subjects are
the same non-empty value, byte for byte (an integer is compared as its decimal string).
`SameSubject::matchesUser($user, $reportedProvider, $reportedSubject)` reads the user's binding
through the bound `ProviderBindingResolver` under `oauth_client.provider`; an unbound or broken
binding never matches, so an owner with no bound subject cannot connect.

The reported provider is the provider the other application says the subject belongs to. When
its API reports only a subject, pass the trusted provider name only if that application signs
people in through the same identity provider.

## The sign-in provider

The sign-in flow is unchanged in use. Its pending state and verifier stay under
`oauth.login.state` and `oauth.login.code_verifier`, so sessions seeded that way (in an
application's tests, or started before an upgrade) still complete. It now also:

- checks a present `iss` against `oauth_client.issuer` (`OAUTH_PROVIDER_ISSUER`), which
  defaults to `base_url`; set `authorization_response_iss` (`OAUTH_AUTHORIZATION_RESPONSE_ISS`)
  to `required` or `advertised` once the provider sends it;
- binds a newly started flow to the signed-in person (normally a guest) and refuses it after
  `pending_flow_ttl`;
- throws `OAuthCallbackRejected` and `OAuthTokenRequestFailed`, which are the same 403 and 502
  with the same messages as before; an unreachable token endpoint is now a 502 rather than an
  uncaught connection error.

Its callback route is not checked against `redirect_uri`, as before.
