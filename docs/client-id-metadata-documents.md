# Client ID Metadata Documents

An OAuth client may use the HTTPS URL of a JSON document that describes it as its `client_id`
([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)).
The MCP authorization specification prefers this over dynamic client registration: a client
publishes one document and uses it with every authorization server, and nothing is registered
ahead of time. This package resolves such client IDs on its Passport authorization server.

Off by default. Dynamic client registration is unchanged and keeps working alongside it.

## Turning it on

1. Run the migration `2026_12_10_000001_create_oauth_client_metadata_documents` (it creates
   `oauth_client_metadata_documents` on Passport's connection, `passport.connection`). It only adds
   a table, so it is safe to run while the previous release still serves requests. The dynamic
   client columns (`2026_09_02_000000_add_oauth_server_metadata`) are required too.
2. Keep `none` among `oauth_server.token_endpoint_auth_methods`: these clients are public.
3. Enable it:

   ```php
   'oauth_server' => AgentOAuthServer::config(AppScopes::descriptions(), [
       'client_metadata_documents' => ['enabled' => true],
   ]),
   ```

   or set `OAUTH_CLIENT_METADATA_DOCUMENTS_ENABLED=true` with the package's default config.
4. Use a cache store shared by every server node (`client_metadata_documents.cache.store`, or the
   default store), as the authorization state already requires.

The authorization server metadata then advertises `client_id_metadata_document_supported: true`.
It does so only while the feature is on and its table and columns exist, so a client is never
told to use a URL client ID this server would refuse.

The package installs `ResolveOAuthClientMetadataDocument` on Passport's
`passport.authorizations.authorize` and `passport.token` routes whenever the authorization server
is enabled: just before `EnforceOAuthPkce` and `EnforceOAuthResourceIndicator`, and so inside
`OAuthEndpointCors`, which then adds its headers to a refusal too. Nothing needs to be added to the
application's routes or `passport.middleware`.

Every setting, with its default:

```php
'client_metadata_documents' => [
    'enabled' => false,
    'allowed' => [],          // empty: any public HTTPS URL
    'trusted' => [],          // shown as recognized on the consent screen
    'allowed_ports' => [],    // explicit ports besides the implicit 443
    'max_bytes' => 5120,      // 512 to 65536
    'connect_timeout_ms' => 2000,
    'timeout_ms' => 5000,     // the whole fetch, DNS included; 250 to 10000
    'cache' => [
        'store' => null,
        'prefix' => 'oauth-client-metadata:',
        'min_ttl_seconds' => 300,
        'max_ttl_seconds' => 86400,
        'default_ttl_seconds' => 3600,
        'negative_ttl_seconds' => 60,
    ],
    'rate_limit' => ['per_host_per_minute' => 10, 'global_per_minute' => 60],
    'user_agent' => 'bherila-auth-client-metadata/1',
    'show_logos' => true,
],
```

Every limit is clamped to the range shown, so a mistyped value narrows the feature but cannot
open it wider than the package's ceilings.

## What a client publishes

```json
{
  "client_id": "https://agent.example.com/oauth/client.json",
  "client_name": "Example Agent",
  "client_uri": "https://agent.example.com/",
  "logo_uri": "https://agent.example.com/logo.png",
  "redirect_uris": ["https://agent.example.com/oauth/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none"
}
```

served from exactly that URL with `Content-Type: application/json` and status 200. The client
then runs an ordinary authorization-code flow with S256 PKCE, sending the URL as `client_id` to
both the authorization and the token endpoint.

## What is checked

### The client ID

- `https://` and a lower-case DNS host name; no IP literal (in any spelling), no single-label
  name, and no `localhost`, `.local`, `.internal`, `.arpa`, `.test` or similar local-only suffix.
- No port unless it is listed in `allowed_ports`.
- A path other than `/`, without dot segments (raw or percent-encoded), encoded slashes or
  backslashes, `//`, or malformed percent-escapes.
- No query, fragment or user information; printable ASCII only; at most 2048 bytes.
- When `allowed` is set, it must match an entry (see [Allowlist](#allowlist-and-trusted-clients)).

The URL is the client's identity: two spellings are two clients, and the shape is kept narrow so
that no spelling can point the fetch somewhere else.

### The fetch

1. The host is resolved once (A and AAAA). Every answer must be a public unicast address: one
   private, loopback, link-local, CGNAT, multicast, documentation, benchmarking, reserved,
   IPv4-mapped, IPv4-compatible, 6to4, Teredo or unique-local address refuses the host outright,
   and NAT64 addresses are judged by the IPv4 address they carry. Every cloud metadata address in
   common use falls in a refused range.
2. The connection is pinned to those vetted addresses (`CURLOPT_RESOLVE`), so curl never resolves
   the name again (no DNS rebinding between check and use), and a pre-request callback checks the
   connected peer is one of them before anything is sent.
3. HTTPS only, as a protocol restriction in curl as well as in the URL check; certificates and host
   names are verified; TLS 1.2 or later. Proxies are not used, even one set in the environment,
   because a proxy would resolve the host itself.
4. No redirects are followed: a 3xx answer refuses the document. No cookies, `.netrc` or
   credentials are sent, and no content decoding is requested.
5. One deadline (`timeout_ms`) covers DNS, connecting, TLS, headers and body, checked again on every
   chunk, so a host that trickles bytes cannot hold the request open; the connection attempt alone
   is bounded by `connect_timeout_ms`.
6. The body is abandoned one byte past `max_bytes` (5 KB by default, as the draft suggests), and a
   declared `Content-Length` above it stops the transfer at the headers.
7. The answer must be status 200 with `Content-Type: application/json` and a JSON object body.

### The document

- `client_id` must equal the URL it was fetched from, byte for byte.
- `redirect_uris` is required: 1 to 10 URIs, each HTTPS, or HTTP to a loopback host
  (`localhost`, `127.0.0.1`, `[::1]`) unless `application_type` is `web` - the rule dynamic
  registration uses. The request's `redirect_uri` must then match one of them exactly; as RFC 8252
  requires, the port of a `127.0.0.1` or `[::1]` redirect may vary.
- Public clients only: `token_endpoint_auth_method` must be `none` or absent, and a document with
  `client_secret` or `client_secret_expires_at` is refused. `private_key_jwt` is refused until
  key retrieval, assertion validation, replay protection and key rotation are implemented.
- `grant_types` within `authorization_code` and `refresh_token`, including the former;
  `response_types` only `code`; `application_type` `native` or `web` when present.
- `client_name` is optional (the host is shown without one): at most 100 characters, with no
  control or formatting characters, so a right-to-left override cannot disguise it.
- `scope` never widens anything: it is intersected with the application's scope catalog, which is
  the upper bound when it is absent. The document is not addressed to this server alone, so scope
  names this server does not know are dropped rather than refused.
- `client_uri` and `logo_uri` are kept only when they are HTTPS on the client ID's own origin;
  anything else is dropped and never shown.
- Other members are ignored, as RFC 7591 asks of unknown client metadata.

A document that fails any check ends the authorization request with a local JSON error
(`invalid_client`, or `temporarily_unavailable` with status 503 for failures that may pass, such
as a timeout or a 5xx answer). It is never redirected to the client: its redirect URIs are not
trusted until the document is.

## How the client is stored

Passport keys clients by UUID, and every code, token and grant refers to that key. Each URL client
ID therefore gets one ordinary Passport client row, found through `oauth_client_metadata_documents`
by the SHA-256 of the exact URL. The row is a public client (no secret) marked as self-registered
(`dynamic_clients.registered_at_column`), which keeps it third party and consent-gated, and held to
its stored scope ceiling (`dynamic_clients.scopes_column`) exactly as a dynamically registered
client is. It is never a first-party client.

Its name, redirect URIs, grant types and scope ceiling follow the document every time it is
resolved again. The authorization endpoint replaces the URL in `client_id` with the row's key
before PKCE, resource and scope enforcement run, so everything after it - including Passport and
League - sees an ordinary public client.

The token endpoint never fetches anything. It maps the URL to the row recorded when the code was
issued, and refuses a `client_secret` or HTTP Basic credentials for such a client: it
authenticates with PKCE alone.

`bherila-auth:prune-dynamic-clients` treats these rows like any other self-registered client and
removes the mapping with them; the next authorization creates a fresh row. A revoked row is the
exception: it is kept, with its mapping, so the revocation lasts.

## Caching and invalidation

- A validated document is reused for its `Cache-Control: max-age`, held between
  `min_ttl_seconds` (5 minutes) and `max_ttl_seconds` (a day); without one, for
  `default_ttl_seconds` (an hour). `no-store` and `no-cache` mean the minimum: every authorization
  request would otherwise make this server fetch again.
- A failure (an unreachable host, a refused address, an invalid document) is remembered for
  `negative_ttl_seconds` (a minute), so a failing URL is not fetched on every request.
- Entries are keyed by the SHA-256 of the exact client ID URL.
- The allowlist and the feature switch are checked before the cache, so narrowing them takes effect
  at once.
- `php artisan bherila-auth:forget-client-metadata-document <url>` drops one URL's cached answer,
  good or bad, so the next authorization fetches it again.

## Rate limits

Fetches are budgeted per host (`per_host_per_minute`, 10) and in total (`global_per_minute`, 60)
through Laravel's rate limiter. Only fetches that will actually be made count: a cached answer
or a client ID refused before the network costs nothing. Past either budget, a client ID with no
cached answer is refused with `temporarily_unavailable` until the minute passes.

## Allowlist and trusted clients

`allowed` restricts which client IDs are accepted; `trusted` marks client IDs the operator
recognizes. Both take the same entries:

- a bare host name, `agent.example.com`: that host only, not its subdomains, on port 443;
- an exact URL, `https://agent.example.com/oauth/client.json`;
- a prefix ending in `/`, `https://agent.example.com/oauth/`: every client ID under that path.

An empty `allowed` accepts any client ID that passes the checks above. A trusted client ID is also
accepted when `allowed` is set.

## The consent screen

A metadata-document client always gets a consent screen the first time (Passport may skip it later
when the person already granted the same scopes and holds a live token, as for any client):

- It is labelled **Unverified application** (`consent.client_metadata_unverified_label`), and its
  name is followed by the host that published the document, `Example Agent (agent.example.com)`,
  so a document cannot pass itself off as another application by name alone. A trusted client is
  labelled **Recognized application** and shown by its own name.
- The full client ID URL and the redirect URI the browser will return to are shown.
- The logo is shown only when it is on the client ID's own HTTPS origin (and `show_logos` is on),
  with `referrerpolicy="no-referrer"`; any other logo is never requested. `client_uri` is linked
  only on that origin, with `rel="noopener noreferrer nofollow"`.
- Every value is escaped.

The copy is configurable under `oauth_server.consent` (`client_metadata_warning`,
`client_metadata_trusted_notice` and the two labels; `:host`, `:app` and `:client` are replaced).
An application with its own consent view should show the same: `OAuthConsentPresenter` offers
`metadataDocument($client)` (null for every other client), `trustedMetadataDocument()`,
`metadataDocumentName()` and `metadataDocumentLogo()`.

## Turning it off, narrowing it, revoking a client

- Turning the feature off stops new authorizations and refuses the URL at the token endpoint, so
  refresh tokens issued to these clients stop working. A client that presents its Passport key
  instead of its URL is refused as well.
- Narrowing `allowed` likewise stops the clients it no longer covers, at both endpoints.
- Revoking a client's Passport row (`revoked`) blocks that URL for good, whatever its document
  says; pruning keeps a revoked row and its mapping. Revoke its tokens as for any client when access must end at once.

## Audit log

With a logger implementing `BWH\Auth\Contracts\OAuthClientMetadataAuditLogger` (every logger
extending `AbstractAuthAuditLogger` does; `DatabaseAuthAuditLogger` persists them):

- `oauth_client_metadata_rejected`: a fetch or document failed. `reason` is a fixed code
  (`forbidden_address`, `dns_failure`, `timeout`, `redirect`, `oversized`, `content_type`,
  `client_id_mismatch`, `invalid_metadata:redirect_uris`, ...), `metadata` the client ID and host.
  Recorded once per attempt that reached the network or the document - not for malformed or
  disallowed client IDs, cached failures or rate-limited requests, which an anonymous caller could
  otherwise repeat to flood the log.
- `oauth_client_metadata_authorized`: an authorization code was issued to such a client, after the
  consent screen or because the person had already granted these scopes. `metadata` holds the
  client ID, host, scopes and whether the client is trusted.

## Replacing the resolver or the transport

Bind `BWH\Auth\OAuth\Server\ClientMetadata\HostResolver` to resolve hosts another way (the default
reads A and AAAA records from the system's DNS configuration, not the hosts file), or
`ClientMetadataDocumentTransport` to fetch through an application-owned egress path. A replacement
transport must keep the contract: connect only to the vetted addresses it is given, follow no
redirect, send no credentials, and respect the deadline and the size limit. The default transport
needs PHP's curl extension with libcurl 7.85 or later; without it the feature fails closed.

## Threat model

| Threat | Mitigation |
| --- | --- |
| Server-side request forgery into private infrastructure or a cloud metadata service | HTTPS host names only; every DNS answer must be public unicast (IPv4 and IPv6 special-purpose ranges refused, IPv4-mapped/compatible refused, NAT64 judged by its IPv4 address); one bad answer refuses the host; connection pinned to the vetted addresses and the peer re-checked before the request is sent; no proxies; no explicit ports unless allowed. |
| DNS rebinding (a second lookup returns a private address) | The host is resolved once; curl uses only the pinned addresses and never resolves it itself. |
| Redirect to an internal URL | Redirects are never followed; a 3xx answer refuses the document. |
| Slowloris or trickled responses tying up workers | One deadline covers DNS, connect, TLS, headers and body; the connection attempt has its own shorter bound. |
| Oversized or compressed responses | 5 KB default limit enforced while reading, a declared length over it stops at the headers, and no content decoding is requested. |
| Fetch amplification (an anonymous caller making the server fetch repeatedly) | Positive and negative caching; per-host and global fetch budgets; the allowlist is checked before any network activity. |
| Impersonating another client's identity | The document's `client_id` must equal the fetched URL exactly; the URL is the only identity; redirect URIs come from that document and are matched exactly. |
| Phishing through the consent screen (a document naming itself after a well-known application) | Unverified clients are labelled and shown with the publishing host; the full client ID and return URI are shown; presentation URLs only on the client's own origin; everything escaped. |
| Tracking or referrer leaks through a logo | Logos only from the client ID's own origin, with no referrer; any other logo is never requested. |
| Scope escalation | The document's scope is intersected with the application catalog and stored as the client's ceiling, enforced at the authorization endpoint like a dynamic client's. |
| Confidential-client confusion | Public clients only; secrets in the document, a secret or Basic credentials at the token endpoint, and every authentication method but `none` are refused. |
| A client presenting its Passport key to bypass the switch or allowlist | The key is mapped back to its URL and held to the same switch and allowlist. |
| Log flooding | Rejections are audited only once per real fetch attempt, never for cached, malformed, disallowed or rate-limited requests. |

Residual risks:

- **Anonymous callers can make the server fetch public HTTPS URLs.** The authorization endpoint
  validates the client before the person signs in, as the draft expects, so anyone can trigger a
  bounded number of fetches to public addresses. The rate limits, caches and the allowlist bound
  this; set `allowed` when only known clients should be used.
- **DNS lookup time** is bounded by the system resolver's own timeouts rather than the fetch
  deadline (PHP offers no per-lookup timeout); a fetch whose lookup used up the deadline does not
  start.
- **A compromised client host** can change its document, including its redirect URIs, and the
  change applies once the cached copy expires. Approved grants keep working; Passport may also skip
  the consent screen for a person who already granted the same scopes, as for any client. Revoke the
  Passport row to block such a client.
- **Name spoofing within the publishing host's own reputation**: the label and host make clear who
  published the document, but a person may still approve an unfamiliar host. Use `trusted` for
  clients your users rely on, and `allowed` to accept only those.
- **Document changes are not pushed**: a client that fixes its document waits for the cache, or an
  operator runs `bherila-auth:forget-client-metadata-document`.
