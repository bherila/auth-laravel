<?php

use App\Models\User;

return [
    'routes' => [
        'enabled' => true,
        'prefix' => 'api',
        'middleware' => ['web'],
        'passkeys' => true,
        'password_resets' => true,
        'change_password' => true,
        // POST {prefix}/auth/confirm-password, the confirmation passkey enrollment requires.
        'confirm_password' => true,
        'two_factor' => true,
    ],

    // Named rate limiters on the package's routes (BWH\Auth\Support\RateLimits). Each limit
    // is [max attempts, decay minutes]; null leaves that one dimension unlimited. Every
    // dimension is its own bucket, so a request is refused when any one is exhausted.
    // Addresses and challenge tokens are hashed before they become cache keys. An
    // application that defines a limiter with the same name (for example
    // `bherila-auth.forgot-password`) keeps its own. Uses Laravel's limiter cache store
    // (`cache.limiter`, else the default), which must be shared by every web worker.
    'rate_limits' => [
        'enabled' => (bool) env('BHERILA_AUTH_RATE_LIMITS_ENABLED', true),
        // Bounds how fast one challenge is tried and how fast one source tries challenges.
        // The per-IP ceiling stays above a shared NAT signing many people in.
        'two_factor_verify' => ['ip' => [60, 1], 'attempt' => [10, 1]],
        // Each resend emails a new code to the account.
        'two_factor_resend' => ['ip' => [6, 1], 'account' => [3, 15]],
        // Each request can email a reset link; per address so one mailbox cannot be flooded
        // from many sources.
        'forgot_password' => ['ip' => [5, 1], 'email' => [5, 60]],
        'reset_password' => ['ip' => [10, 1], 'email' => [10, 15]],
        // Both check the account's current password.
        'change_password' => ['ip' => [30, 1], 'account' => [6, 1]],
        'confirm_password' => ['ip' => [30, 1], 'account' => [6, 1]],
        // Passkey sign-in: the options request and the assertion count in one bucket, so this is
        // 60 sign-ins a minute from one address, as two_factor_verify allows. An office behind
        // one address shares it, and a sign-in page offering passkey autofill asks for options
        // each time it opens, so raise it for a larger one.
        'passkey_sign_in' => ['ip' => [120, 1]],
        // Issuing personal API tokens and OAuth apps (oauth_server.credentials).
        'credentials' => ['account' => [10, 1]],
        // Break-glass sign-in links (sign_in_links), the page and the form alike. Per link, with
        // its secret hashed; a link is single-use, so a few tries cover a double-click.
        'sign_in_link' => ['ip' => [10, 1], 'link' => [5, 1]],
    ],

    // RequirePasswordConfirmation and POST {prefix}/auth/confirm-password. Seconds a
    // confirmation lasts; null uses auth.password_timeout (Laravel's default: 10800).
    'password_confirmation' => [
        'timeout' => env('BHERILA_AUTH_PASSWORD_CONFIRMATION_TIMEOUT'),
    ],

    // What the package's own password change and reset do to the account's other sessions.
    // When on, both rotate the remember token (remember-me cookies issued under the old
    // password stop working; the changing device's cookie is reissued) and, with the
    // `database` session driver, delete the account's other session rows. Other session
    // drivers cannot be enumerated: enable Laravel's `$middleware->authenticateSessions()`
    // so every other session holding the old password hash ends at its next request.
    'sessions' => [
        'end_other_sessions_on_password_change' => (bool) env('BHERILA_AUTH_END_OTHER_SESSIONS_ON_PASSWORD_CHANGE', true),
    ],

    // Which proxies may report the client's address (BWH\Auth\Http\TrustedProxies).
    // Off by default. When applied, `trusted` is `cloudflare` (the one edge in
    // Cloudflare's published ranges that each request came through), an explicit comma-separated list of addresses or CIDR
    // ranges, `*` only where a firewall admits the proxy alone, or empty to
    // trust nothing - right for a deployment with no proxy in front. Only
    // X-Forwarded-For and -Proto are honoured, never the forwarded port or host.
    'trusted_proxies' => [
        'apply' => (bool) env('BHERILA_AUTH_TRUSTED_PROXIES', false),
        'trusted' => env('TRUSTED_PROXIES', 'cloudflare'),
        // Null uses the ranges shipped with the package; set a list to pin your own.
        'cloudflare' => null,
    ],

    'oauth_client' => [
        // Shared OAuth authorization-code + PKCE client mechanics. Applications still
        // own local user provisioning and authorization policy after identity resolution.
        'provider' => env('OAUTH_PROVIDER', 'bherila'),
        'base_url' => env('OAUTH_PROVIDER_URL', 'https://bherila.net'),
        'client_id' => env('OAUTH_CLIENT_ID'),
        'client_secret' => env('OAUTH_CLIENT_SECRET'),
        'redirect_uri' => env('OAUTH_REDIRECT_URI', rtrim((string) env('APP_URL'), '/').'/oauth/callback'),
        'scope' => env('OAUTH_SCOPE', 'identity:read'),
        'authorize_path' => '/oauth/authorize',
        'token_path' => '/oauth/token',
        'identity_path' => '/api/oauth/user',
        // Relying-party initiated logout. Ending only the local session leaves the provider
        // still recognising the person, so the next sign-in returns them without a prompt.
        'end_session_path' => '/oauth/end-session',
        // A loop-free, logged-in provider home; never an OAuth callback or app URL.
        'application_launcher_path' => '/applications',
        // The provider's exact issuer identifier, compared byte for byte with an RFC 9207
        // `iss` on the authorization response. Null uses base_url.
        'issuer' => env('OAUTH_PROVIDER_ISSUER'),
        // RFC 9207 authorization response `iss`: 'when_present' checks it when sent (the
        // default here, unchanged for existing sign-in), 'required' refuses a response
        // without it, 'advertised' requires it when the issuer's RFC 8414 metadata says
        // `authorization_response_iss_parameter_supported`. A present `iss` is always checked.
        'authorization_response_iss' => env('OAUTH_AUTHORIZATION_RESPONSE_ISS', 'when_present'),
        // Seconds an authorization request may wait for its response before it is refused.
        'pending_flow_ttl' => 1800,
        // Named-server pending flows use this cache store (null: Laravel's default). It must
        // support atomic locks and be shared by every process serving connect callbacks.
        'pending_flow_cache_store' => env('BHERILA_AUTH_OAUTH_PENDING_FLOW_CACHE_STORE'),
        // Finite named connect flows per (identity namespace, local user ID, server),
        // across sessions/workers. Refuse a new start instead of evicting valid flows.
        'pending_flow_max_active' => 10,
        // Guest sign-in through a named server (OAuthClient::redirectForSignIn()). Such a
        // flow is bound to a random value in the browser's session rather than a person.
        // Seconds it may wait, active flows per browser (across servers; a full quota is a
        // 429, never an eviction), and starts per minute per client address.
        'guest_flow_ttl' => 600,
        'guest_flow_max_active' => 10,
        'guest_flow_starts_per_minute' => 30,
        // Explicit single-realm/global-ID compatibility. Hosts with overlapping IDs
        // bind IdentityNamespaceResolver from trusted guard/tenant context instead.
        // Namespace changes require pending-flow drain and recent authentication.
        'identity_namespace' => 'legacy',
        // How long an issuer's metadata answer is remembered ('advertised' only).
        'metadata_cache_seconds' => 3600,
        // How long an OpenID Connect server's JWK Set is kept (claims_source 'id_token').
        'jwks_cache_seconds' => 3600,
        // Further authorization servers this application calls APIs on for a person, by
        // name (not 'default', which is the sign-in provider above). Use
        // OAuthClient::forServer($name). Each needs its own redirect_uri, mounted at a
        // route that calls that server's client. Keys: issuer (required, exact), client_id,
        // client_secret, redirect_uri, scope, resource (RFC 8707, optional),
        // authorization_response_iss (default 'advertised'), provider (default: the name),
        // base_url (default: issuer), authorize_path, token_path (paths on base_url, or
        // absolute URLs), identity_path (only for identityFromCallback()). OpenID Connect
        // providers (opt-in): claims_source 'id_token', jwks_path, merge_userinfo,
        // id_token_signing_alg_values, id_token_leeway, forced_sign_in; OpenIdDiscovery
        // writes them. See docs/oauth-authorization-servers.md.
        'servers' => [],
    ],

    // Enforce the identity provider's account status on credentials this application
    // holds for a provider-bound account: browser sessions (RequireActiveProviderSession)
    // and, where wired, bearer tokens. Off by default; enable only after the login callback
    // calls ProviderSession::establish(). See docs/provider-session-verification.md.
    // Sign-in through the identity provider (BWH\Auth\Http\Controllers\RelyingPartyLoginController).
    'oauth_login' => [
        // Explicit app-admission denials only. Protocol errors and record authorization
        // retain their own responses; JSON callers continue to receive a 403.
        'redirect_denied_to_provider' => false,
        // Hosts with custom confinement/enrollment/reauth paths keep this off.
        'reuse_existing_session' => false,
        // A BWH\Auth\OAuth\Login\RelyingPartyAccounts subclass: the model, columns, new-account
        // and refresh attributes. Null uses the defaults for a stock `users` table.
        'accounts' => null,
        // Refuse a sign-in whose identity response carries `email_verified` as anything but
        // true (OAuthIdentity::$emailVerified === false), before any account is created,
        // linked or updated. An identity without the claim is unaffected.
        'refuse_unverified_email' => (bool) env('BHERILA_AUTH_OAUTH_REFUSE_UNVERIFIED_EMAIL', true),
        // Stricter: refuse unless the claim is true, so an absent claim is refused too. Turn it
        // on only once the provider sends `email_verified: true` for every address it has proven.
        // Off by default.
        'require_verified_email' => (bool) env('BHERILA_AUTH_OAUTH_REQUIRE_VERIFIED_EMAIL', false),
    ],

    // Local credentials: passwords, password resets, passkeys and two-factor password sign-in.
    'local_credentials' => [
        // 'allow' (default): an account bound to the identity provider keeps any local
        // credential path the application offers. 'refuse': a bound account signs in only
        // through the provider; unbound accounts (break-glass) are unaffected. See
        // BWH\Auth\Contracts\LocalCredentialPolicy.
        'provider_bound' => env('BHERILA_AUTH_LOCAL_CREDENTIALS_PROVIDER_BOUND', 'allow'),
    ],

    // Break-glass sign-in over SSH: `php artisan bherila-auth:sign-in-link <user> --reason=...`
    // prints a single-use, short-lived link that signs the named account in without the identity
    // provider, a password or an email. Shell access to the application host is the factor.
    // Off by default. See "Break-glass sign-in over SSH" in the README.
    'sign_in_links' => [
        // Registers GET|POST {prefix}/auth/sign-in-link/{token} and lets the command issue links.
        // Turning it off also ends break-glass sessions that already exist at their next request.
        'enabled' => (bool) env('BHERILA_AUTH_SIGN_IN_LINKS_ENABLED', false),
        // Minutes a link lives when the operator gives no --ttl, and the most it may ask for.
        'ttl_minutes' => (int) env('BHERILA_AUTH_SIGN_IN_LINK_TTL_MINUTES', 10),
        'max_ttl_minutes' => (int) env('BHERILA_AUTH_SIGN_IN_LINK_MAX_TTL_MINUTES', 30),
        // The longest a session signed in with a link lasts, counted from sign-in. Enforced by
        // EndExpiredSignInLinkSessions; null or 0 leaves only the application's session lifetime.
        'session_lifetime_minutes' => env('BHERILA_AUTH_SIGN_IN_LINK_SESSION_LIFETIME_MINUTES', 60),
        // Where a successful sign-in lands. Null uses AuthUserPolicy::redirectAfterLogin().
        'redirect' => env('BHERILA_AUTH_SIGN_IN_LINK_REDIRECT'),
        // The session guard the link signs in to. Null uses the default guard.
        'guard' => null,
        // The middleware group the package appends EndExpiredSignInLinkSessions to. Null to
        // register it yourself on every session-authenticated route.
        'middleware_group' => 'web',
    ],

    // Where RequireRecentAuthentication sends a browser. Must route to
    // RelyingPartyLoginController::redirect, which asks the provider for the requirement.
    'recent_authentication' => [
        'redirect_to' => env('BHERILA_AUTH_RECENT_AUTHENTICATION_REDIRECT', '/login'),
    ],

    'provider_identity' => [
        // Before cutover, the switch. Once `bherila-auth:provider-identity-cutover record` has run,
        // enforcement stays on whatever this says; see docs/provider-identity-cutover.md.
        'enabled' => (bool) env('BHERILA_AUTH_PROVIDER_IDENTITY_ENABLED', false),
        // The connection holding the cutover record. Null uses the default connection.
        'cutover_connection' => env('BHERILA_AUTH_PROVIDER_IDENTITY_CUTOVER_CONNECTION'),
        // One status observation per provider subject is shared by every credential of that
        // person. Null uses the default cache store; use a store shared by all web workers.
        'cache_store' => env('BHERILA_AUTH_PROVIDER_IDENTITY_CACHE_STORE'),
        // Columns the default ProviderBindingResolver reads. Bind your own resolver if the
        // binding lives elsewhere.
        'binding' => [
            'provider_column' => 'oauth_provider',
            'subject_column' => 'oauth_subject',
        ],
        // Where an ended browser session is sent (a route name). Null sends it to "/".
        'expired_redirect_route' => null,
        // Route names RequireActiveProviderSession lets through unchecked: sign-out routes, so a
        // person can always end their local session, even while the provider is unavailable.
        // Never list a route that does anything but end access.
        'except_routes' => ['logout'],
        // The guard that authenticates OAuth bearer tokens; its user provider resolves a
        // token's owner for the provider binding check.
        'bearer_guard' => 'api',
        // Refresh a signed-in person's name and email between sign-ins, with a credential bound to
        // their own sign-in (ProviderSession::refreshProfile(), RefreshProviderProfile). Off by
        // default; needs a provider that offers it. Independent of `enabled` above. See
        // docs/provider-profile-refresh.md.
        'profile_refresh' => [
            'enabled' => (bool) env('BHERILA_AUTH_PROVIDER_PROFILE_REFRESH_ENABLED', false),
            // Seconds between two refreshes of one session's profile (at least 60).
            'interval_seconds' => (int) env('BHERILA_AUTH_PROVIDER_PROFILE_REFRESH_INTERVAL', 900),
        ],
    ],

    // Provider-issued "view as" (docs/impersonation.md): a provider administrator opens this
    // application signed in as another person, read-only and for a few minutes. Off by default;
    // needs an identity provider that offers it and provider identity status access.
    'impersonation' => [
        'enabled' => (bool) env('BHERILA_AUTH_IMPERSONATION_ENABLED', false),
        // Refuse every request that is not a read, except signing out. Keep it on unless every
        // write route that must not run as someone else carries NotImpersonating.
        'read_only' => (bool) env('BHERILA_AUTH_IMPERSONATION_READ_ONLY', true),
        // Route names allowed to write while read-only: only ones that end access.
        'allowed_write_routes' => ['logout'],
        // Gate abilities denied while viewing as someone, whatever else would allow them
        // (registered as a Gate::before hook). For what only the person may do or see.
        'denied_abilities' => [],
        // Seconds between two provider checks of a view-as session (at least 15).
        'status_interval_seconds' => (int) env('BHERILA_AUTH_IMPERSONATION_STATUS_INTERVAL', 60),
        // The group EnforceImpersonation is appended to.
        'middleware_group' => 'web',
    ],

    // Optional OAuth authorization-server helpers for applications exposing an
    // MCP or other protected API through Laravel Passport. Routes remain owned
    // by the application so this package never enables an authorization server
    // merely by being installed.
    'oauth_server' => [
        'enabled' => false,
        // Opt in after migrating Passport's connection. Lineage records outlive token purge.
        'revocation' => ['enabled' => false],
        // RFC 9700 refresh-token reuse detection: presenting a rotated refresh token again
        // revokes its whole grant. Active once the oauth_refresh_token_families migration has
        // run on Passport's connection. The agent preset turns it on.
        'refresh_token_reuse' => ['enabled' => (bool) env('OAUTH_REFRESH_TOKEN_REUSE_DETECTION', false)],
        'issuer' => env('APP_URL', 'http://localhost'),
        'resource' => rtrim((string) env('APP_URL', 'http://localhost'), '/').'/api/v1',
        'authorization_endpoint' => rtrim((string) env('APP_URL', 'http://localhost'), '/').'/oauth/authorize',
        'token_endpoint' => rtrim((string) env('APP_URL', 'http://localhost'), '/').'/oauth/token',
        // This is intentionally null. Applications must expose and configure the
        // endpoint before it is advertised in authorization-server metadata.
        'registration_endpoint' => null,
        'scopes' => [],
        // Null means the protected-resource metadata helper uses the complete
        // application-owned scope catalog. Set a list when this resource exposes
        // only a subset of that catalog.
        'protected_resource_scopes' => null,
        'token_endpoint_auth_methods' => ['none'],
        // RFC 8707 has no discovery boolean. The resource parameter and the
        // protected-resource metadata document are the interoperable signals.
        'protected_resource_metadata_url' => null,
        'auth_code_resource_column' => 'resource_uri',
        'resource_column' => 'resource_uri',
        'refresh_token_resource_column' => 'resource_uri',
        // What the authorization endpoint enforces, advertised in the server metadata when set.
        'authentication_context' => [
            'acr_values_supported' => [],
            'prompt_values_supported' => [],
        ],
        'authorization_response_issuer' => [
            // RFC 9207 is opt-in because the authorization response middleware must
            // be installed on every authorization/consent route to make this true.
            'enabled' => false,
        ],
        // The application owns its scope policy. Keep the legacy scalar for
        // published-config compatibility, but do not assume a package scope.
        'resource_required_scope' => null,
        // Opt-in. When this authorization server protects exactly one resource,
        // bind a code or token whose request omits RFC 8707 `resource` to it,
        // so generic OAuth clients that never send the parameter still get an
        // audience-bound credential. A different explicit resource is refused.
        'assume_omitted_resource' => (bool) env('OAUTH_ASSUME_OMITTED_RESOURCE', false),
        'resource_required_scopes' => [],
        'dynamic_clients' => [
            'enabled' => true,
            'required_columns' => ['dynamically_registered_at', 'scopes'],
            'registered_at_column' => 'dynamically_registered_at',
            'last_used_at_column' => null,
            // bherila-auth:prune-dynamic-clients removes registrations unused this long.
            'retention_days' => (int) env('OAUTH_DYNAMIC_CLIENT_RETENTION_DAYS', 30),
            'scopes_column' => 'scopes',
            // Retained for published-config compatibility; registered scopes are
            // always enforced for dynamic clients in the resource middleware.
            'enforce_registered_scopes' => true,
        ],
        // OAuth Client ID Metadata Documents (docs/client-id-metadata-documents.md): a client
        // may use the HTTPS URL of a JSON document describing it as its client_id, and this
        // server fetches and validates that document instead of requiring registration. Off by
        // default. Needs the `2026_12_10_000001_create_oauth_client_metadata_documents`
        // migration, the dynamic client columns above, and `none` among
        // `token_endpoint_auth_methods`; then `client_id_metadata_document_supported` is
        // advertised. Public clients (`none`) only.
        'client_metadata_documents' => [
            'enabled' => (bool) env('OAUTH_CLIENT_METADATA_DOCUMENTS_ENABLED', false),
            // Restrict which client IDs are accepted: bare host names (that host only), exact
            // `https://` URLs, or `https://` prefixes ending in `/`. Empty accepts any public
            // HTTPS URL.
            'allowed' => [],
            // Client IDs (same forms) the operator recognizes: shown without the "unverified"
            // label on the consent screen. Also accepted when `allowed` is set.
            'trusted' => [],
            // Explicit ports a client ID may name besides the implicit 443. Empty: none.
            'allowed_ports' => [],
            // Response size limit in bytes (512 to 65536).
            'max_bytes' => 5120,
            // Connection limit and the whole fetch's deadline, DNS included, in milliseconds.
            'connect_timeout_ms' => 2000,
            'timeout_ms' => 5000,
            'cache' => [
                // Null: the default cache store. Use one shared by every server node.
                'store' => null,
                'prefix' => 'oauth-client-metadata:',
                // A document's Cache-Control max-age, held within these bounds; without one,
                // the default. `no-store`/`no-cache` mean the minimum.
                'min_ttl_seconds' => 300,
                'max_ttl_seconds' => 86400,
                'default_ttl_seconds' => 3600,
                // How long a failed fetch or invalid document is remembered.
                'negative_ttl_seconds' => 60,
            ],
            // Fetches allowed per minute, per host and in total, beyond which a client ID with
            // no cached answer is refused until the minute passes.
            'rate_limit' => [
                'per_host_per_minute' => 10,
                'global_per_minute' => 60,
            ],
            'user_agent' => 'bherila-auth-client-metadata/1',
            // Show the document's logo on the consent screen (only ever one on the client ID's
            // own HTTPS origin).
            'show_logos' => true,
        ],
        'authorization_state' => [
            // Uses Laravel's default cache repository. It must persist across
            // requests and be shared by every authorization-server node.
            'cache_prefix' => 'oauth-resource:',
            'ttl_seconds' => null,
        ],
        'consent' => [
            'app_name' => env('APP_NAME', 'Application'),
            'heading' => 'Connect :client to :app?',
            'intro' => 'This application is requesting access to your :app account.',
            'identity' => true,
            'trust_warning' => 'Only continue if you recognize and trust this application. You can disconnect it later.',
            'dynamic_client_warning' => 'This application registered automatically. After approval, your browser returns to:',
            // Client ID Metadata Documents (:host is the host that published the document).
            'client_metadata_unverified_label' => 'Unverified application',
            'client_metadata_trusted_label' => 'Recognized application',
            'client_metadata_warning' => 'This application describes itself in a document published by :host. :app has not verified who runs it. After approval, your browser returns to:',
            'client_metadata_trusted_notice' => 'This application describes itself in a document published by :host. After approval, your browser returns to:',
            'policy_notice' => 'Your current permissions still apply to every request.',
            'approve_label' => 'Authorize',
            'deny_label' => 'Cancel',
            // Opt-in: when the application binds a ScopePresentation with presets, the person chooses
            // between the presets the request covers and everything it asked for, and the grant
            // carries only that. See "Choosing access at consent" in the README.
            'choose_access' => false,
            'choose_access_heading' => 'What may :client do?',
            'everything_label' => 'Everything it asked for',
            // Only used when the application binds a ScopePresentation with groups.
            'ungrouped_label' => 'Other permissions',
            'sensitive_notice' => 'These permissions allow sensitive actions. Only approve them if you need them.',
        ],
        // A person's own API tokens and OAuth apps (OAuth\Credentials). Opt-in;
        // routes are session routes under `prefix` with `middleware`.
        'credentials' => [
            'enabled' => false,
            'prefix' => 'account/api-credentials',
            'middleware' => ['web', 'auth'],
            // ISO-8601 durations offered for personal API tokens, e.g. PT4H for a
            // short quick-setup token.
            'token_lifetimes' => ['P30D', 'P90D', 'P365D'],
            'token_name_prefix' => 'api-token: ',
            'personal_client_name' => 'Personal access tokens',
            // Null uses the api guard's provider.
            'provider' => null,
            // Null: the signed-in user owns credentials. Set a model class (over the
            // same table, using HasApiTokens) when the API guard loads another model.
            'owner_model' => null,
            // Scopes never offered to a credential, beyond the MCP-connection scopes.
            'excluded_scopes' => [],
            // Opt-in, off by default: the MCP-connection scopes (entries of
            // `resource_required_scopes`, such as `mcp:use`) a personal API token
            // may carry, for agent clients that reach an MCP endpoint only with a
            // static bearer key. Each must also be in the scope catalog and not in
            // `excluded_scopes`; OAuth apps are never offered one.
            //
            // The tradeoff: such a token is a long-lived static key with
            // connection rights. Nobody sees a consent screen naming the client
            // that uses it, it works from anywhere until it expires or is
            // revoked, and anyone who copies it can connect as its owner. It is
            // still bound to this server's one protected resource (RFC 8707), so
            // it is accepted only on routes marked with ExpectOAuthResource.
            // Removing a scope here stops new tokens, not tokens already issued.
            'personal_token_connection_scopes' => [],
            // The longest lifetime (ISO-8601) a token carrying a connection scope
            // may have once the opt-in is on; only offered lifetimes no longer
            // than this are accepted for one. An invalid value offers none.
            'personal_token_connection_max_lifetime' => 'P30D',
        ],
        'introspection' => [
            // RFC 7662 is application-routed and opt-in. Each confidential
            // resource-server credential is pinned to one exact resource so an
            // introspector can never choose a broader audience at request time.
            // Store only a password_hash() result in each `secret_hash` value.
            'enabled' => false,
            'clients' => [],
        ],
    ],

    'oauth_resource_server' => [
        // Backchannel validation for a separately deployed authorization server.
        // Active responses are still checked locally against the exact issuer,
        // resource, audience, and temporal claims before they are trusted.
        'introspection_endpoint' => env('OAUTH_INTROSPECTION_ENDPOINT'),
        'client_id' => env('OAUTH_INTROSPECTION_CLIENT_ID'),
        'client_secret' => env('OAUTH_INTROSPECTION_CLIENT_SECRET'),
        'issuer' => env('OAUTH_RESOURCE_ISSUER'),
        'resource' => env('OAUTH_RESOURCE_URI'),
        'timeout_seconds' => (int) env('OAUTH_INTROSPECTION_TIMEOUT_SECONDS', 5),
    ],

    'delegated_access' => [
        // The endpoint an identity provider calls to manage people's access in this application
        // (delegated access contract version 3), and to ask who may use its APIs. Its route exists only
        // when the application binds BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter or
        // ApiEligibility, and answers 404 until enabled.
        'enabled' => env('DELEGATED_ACCESS_ENABLED', false),
        // Whether delegated changes (`update`, `remove`) are accepted. Off by default, independent of the
        // provider's own switch, so this application decides when it accepts writes.
        'writes_enabled' => env('DELEGATED_ACCESS_WRITES_ENABLED', false),
        // The provider's exact HTTPS issuer. Must be the sign-in provider (oauth_client.base_url):
        // subjects it asserts are resolved in that provider's binding namespace.
        'issuer' => env('DELEGATED_ACCESS_ISSUER', ''),
        // This endpoint's exact HTTPS URL, as the provider is configured to call it.
        'endpoint' => env('DELEGATED_ACCESS_ENDPOINT', ''),
        // This application's key in the provider's application registry.
        'application' => env('DELEGATED_ACCESS_APPLICATION', ''),
        // The provider's integration public keys: `key-id|/path/to/public.pem`, comma-separated.
        'public_keys' => env('DELEGATED_ACCESS_PUBLIC_KEYS', ''),
        // Must be set and equal oauth_client.provider: bindings are stored under that name.
        'oauth_provider' => env('OAUTH_PROVIDER'),
        // The nonce table's connection; null for the default. Must be durable and shared by every worker.
        'nonce_connection' => env('DELEGATED_ACCESS_NONCE_CONNECTION'),
        // The operation receipts table's connection; the nonce connection unless set. Durable and
        // shared by every worker, like the nonces: a lost receipt lets a repeated write run again.
        'receipt_connection' => env('DELEGATED_ACCESS_RECEIPT_CONNECTION', env('DELEGATED_ACCESS_NONCE_CONNECTION')),
        'path' => '/application-access',
        // Requests per client address. `eligibility` questions have their own limit: the provider asks
        // at token refreshes, which must not use up what the administration screens need.
        'per_minute' => 120,
        'eligibility_per_minute' => 600,
    ],

    'application_invitations' => [
        // Admission invitations this application asks the identity provider for, to its own sign-in
        // client only (BWH\Auth\OAuth\Invitations\ApplicationInvitations). Uses the oauth_client
        // credential, which the provider must allow the client credentials grant. Nothing calls the
        // provider until the application does; see docs/application-invitations.md.
        // The provider's exact issuer (an https:// origin with no path); null for oauth_client.base_url.
        // Each assertion's audience is this value and the endpoint path, byte for byte.
        'issuer' => env('BHERILA_AUTH_INVITATION_ISSUER'),
        // The key id the provider has pinned this application's invitation public key under.
        'key_id' => env('BHERILA_AUTH_INVITATION_KEY_ID'),
        // The RS256 private key (at least 2048 bits) that signs actor assertions, separate from every
        // other key: set exactly one of a readable PEM file path or the PEM itself.
        'private_key_path' => env('BHERILA_AUTH_INVITATION_PRIVATE_KEY_PATH'),
        'private_key' => env('BHERILA_AUTH_INVITATION_PRIVATE_KEY'),
        'private_key_passphrase' => env('BHERILA_AUTH_INVITATION_PRIVATE_KEY_PASSPHRASE'),
        // Total time per provider request, 1 through 30 seconds (connect time is at most 3).
        'timeout_seconds' => (int) env('BHERILA_AUTH_INVITATION_TIMEOUT_SECONDS', 10),
        // The cache store that keeps the client credentials token (encrypted) between requests:
        // null for the default store, false to keep it only for the current process.
        'token_cache_store' => env('BHERILA_AUTH_INVITATION_TOKEN_CACHE_STORE'),
    ],

    'provider_api' => [
        // Short-lived caches for provider-issued API tokens (BWH\Auth\OAuth\Api): the issuer's key set
        // now, current-status and introspection results later. Every entry can be refetched, so use an
        // evicting store kept apart from queues and locks. An unavailable store costs a fetch per check
        // and logs a warning; it never refuses a token. Null uses the default store.
        'cache_store' => env('BHERILA_AUTH_PROVIDER_API_CACHE_STORE'),
        // The `provider-api` guard driver (BWH\Auth\OAuth\Api\ProviderApiGuard). Off: provider tokens are
        // refused and every other token goes to the guard's `fallback`. Resources, their identifiers and
        // scope ceilings come from `oauth_server.resources`; a route names its own with ExpectOAuthResource.
        'enabled' => (bool) env('BHERILA_AUTH_PROVIDER_API_ENABLED', false),
        // The exact `iss` of the tokens. Null uses oauth_client.issuer, then oauth_client.base_url.
        'issuer' => env('BHERILA_AUTH_PROVIDER_API_ISSUER'),
        // An absolute path to a deployed key set, for hosts that cannot fetch the provider's.
        'pinned_jwks_file' => env('BHERILA_AUTH_PROVIDER_API_PINNED_JWKS_FILE'),
        // Key IDs refused whatever the cache holds: an emergency rotation's compromised key.
        'revoked_kids' => env('BHERILA_AUTH_PROVIDER_API_REVOKED_KIDS', ''),
        // Discovery: protected-resource metadata names the provider as the authorization server.
        // Leave off during dual-accept; turn on when new connections should go to the provider.
        'advertise' => (bool) env('BHERILA_AUTH_PROVIDER_API_ADVERTISE', false),
        // This API's introspection credential at the provider (auth-manager:apis:introspection-credential).
        // Used for current-status checks and personal tokens; without it both are refused with 503.
        // The endpoint defaults to the issuer's /oauth/agents/introspect.
        'introspection' => [
            'client_id' => env('BHERILA_AUTH_PROVIDER_API_INTROSPECTION_CLIENT_ID'),
            'client_secret' => env('BHERILA_AUTH_PROVIDER_API_INTROSPECTION_CLIENT_SECRET'),
            'endpoint' => env('BHERILA_AUTH_PROVIDER_API_INTROSPECTION_ENDPOINT'),
        ],
        // Scopes whose operations check the token's current status first (30-second cache, fail
        // closed), beside every scope in a sensitive group of the bound ScopePresentation.
        'sensitive_scopes' => env('BHERILA_AUTH_PROVIDER_API_SENSITIVE_SCOPES', ''),
        // Also ask the application's own ApiEligibility handler on those operations and on every
        // personal-token call. Needs the handler bound and `catalog.api` set; without them, or when the
        // handler fails, such calls are refused with 503. Off, someone suspended only in this application
        // keeps using a personal token until it expires, even with the handler bound.
        'check_eligibility' => (bool) env('BHERILA_AUTH_PROVIDER_API_CHECK_ELIGIBILITY', false),
        // Scopes only a connection may carry: a personal token naming one, or presented to a
        // resource whose ceiling holds one, is refused.
        'connection_scopes' => ['mcp:use'],
        // This application's fragment of the provider's API catalog (`bherila-auth:api-catalog`,
        // `--check` in CI, `:verify` after deploys). Resources default to every configured
        // resource with a scope ceiling; descriptions come from oauth_server.scopes.
        'catalog' => [
            'api' => env('BHERILA_AUTH_PROVIDER_API_CATALOG_API'),
            'name' => env('BHERILA_AUTH_PROVIDER_API_CATALOG_NAME', env('APP_NAME')),
            'resources' => null,
            'default_resource' => null,
            'path' => 'provider-api-catalog.json',
        ],
        // Opaque `amp_` personal tokens, validated by introspection (60 seconds active, 10 inactive).
        // Unknown or inactive tokens are limited per client address before they reach the provider;
        // past the limit, a token without a cached answer is refused with 429 and `Retry-After`.
        'personal_tokens' => [
            'enabled' => (bool) env('BHERILA_AUTH_PROVIDER_API_PERSONAL_TOKENS', false),
            'unknown_per_minute' => (int) env('BHERILA_AUTH_PROVIDER_API_PERSONAL_UNKNOWN_PER_MINUTE', 20),
        ],
    ],

    'identity_tombstones' => [
        // Consuming the identity provider's deletion tombstone feed
        // (`bherila-auth:consume-identity-tombstones`). Off until the application binds
        // BWH\Auth\OAuth\Lifecycle\IdentityTombstoneHandler; uses the oauth_client credential.
        // The cursor table's connection; null for the default. Durable and shared by every server
        // that runs the command: it also holds the lease that keeps two runs from overlapping.
        'connection' => env('BHERILA_AUTH_IDENTITY_TOMBSTONE_CONNECTION'),
        'table' => 'bherila_auth_identity_tombstone_cursors',
        // Tombstones whose handler failed, retried first on each run rather than when the feed drains.
        'retry_table' => 'bherila_auth_identity_tombstone_retries',
        // How long a run holds its lease before another may take over (seconds, at least 60).
        'lease_seconds' => (int) env('BHERILA_AUTH_IDENTITY_TOMBSTONE_LEASE_SECONDS', 900),
        // The longest one handler call may take (seconds, at most lease_seconds). Before each call
        // the run makes sure this much lease remains, so a handler finishing within it never
        // overlaps another run. Nothing can renew the lease during the call itself.
        'handler_budget_seconds' => (int) env('BHERILA_AUTH_IDENTITY_TOMBSTONE_HANDLER_BUDGET_SECONDS', 300),
        // Tombstones per page, 1 through 100 (the provider's maximum).
        'page_limit' => (int) env('BHERILA_AUTH_IDENTITY_TOMBSTONE_PAGE_LIMIT', 25),
        // The most provider requests (reads and acknowledgements) one run sends per minute; 0 for
        // unpaced. The provider allows 60 a minute shared with session status checks, so the
        // default leaves half for those.
        'requests_per_minute' => (int) env('BHERILA_AUTH_IDENTITY_TOMBSTONE_REQUESTS_PER_MINUTE', 30),
    ],

    'migrations' => [
        'drop_tables_on_rollback' => false,
    ],

    'audit' => [
        // 'null' discards events (default); 'database' persists them to the audit table.
        'driver' => env('BHERILA_AUTH_AUDIT_DRIVER', 'null'),
        'table' => 'auth_audit_log',
        // Expose the package's read endpoints (own login history + admin list). Off by default.
        'routes_enabled' => env('BHERILA_AUTH_AUDIT_ROUTES', false),
        // null = retain forever (no pruning). A whole number of days from 1 through 36500 enables
        // `model:prune`; anything else, including a blank value or 0, also retains forever.
        'retention_days' => env('BHERILA_AUTH_AUDIT_RETENTION_DAYS'),
        // Strip email, IP address, browser and session ID from rows older than this and keep the
        // event (`bherila-auth:anonymize-audit-log`). null = off. Read as strictly as
        // retention_days. Set it below retention_days, or rows are deleted first.
        'anonymize_after_days' => env('BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS'),
        // Metadata removed with them, in dot notation. Add the application's own.
        'anonymize_metadata_keys' => ['impersonation.actor_name'],
        // Gate ability required for the cross-user admin endpoint; null disables that route.
        // IMPORTANT: the ability must verify that the user is active/approved AND is an admin.
        // The package enforces its own RequireActiveUser check on top of this gate, but the
        // gate should still verify account state independently so your Gate definition is
        // correct even when called from other locations. Example: check both ->is_admin and
        // ->approved_at, not just the role.
        'admin_ability' => env('BHERILA_AUTH_AUDIT_ADMIN_ABILITY'),
    ],

    'throttle' => [
        // Opt-in brute-force lockout backed by auth_audit_log rows. Disabled by default.
        'enabled' => env('BHERILA_AUTH_THROTTLE_ENABLED', false),
        'max_attempts' => env('BHERILA_AUTH_THROTTLE_MAX_ATTEMPTS', 5),
        'decay_minutes' => env('BHERILA_AUTH_THROTTLE_DECAY_MINUTES', 15),
        // How failed attempts are grouped into a lockout key:
        //   'email'    — per account: count an email's failures across all source IPs
        //   'ip'       — per source: count an IP's failures across all emails
        //   'email_ip' — per account+source pair (most conservative; default)
        // Any other value falls back to 'email_ip'.
        'key' => env('BHERILA_AUTH_THROTTLE_KEY', 'email_ip'),
        'record_blocked' => env('BHERILA_AUTH_THROTTLE_RECORD_BLOCKED', true),
    ],

    'password_resets' => [
        'reset_url' => env('BHERILA_AUTH_PASSWORD_RESET_URL', env('APP_URL', '').'/reset-password/{token}?email={email}'),
        'request_url' => env('BHERILA_AUTH_PASSWORD_REQUEST_URL', '/forgot-password'),
        'redirect_after_reset' => env('BHERILA_AUTH_PASSWORD_RESET_REDIRECT', '/'),
        // Whether a successful reset signs this device in. Off: nobody is signed in, the
        // account's sessions end (this device's too, while sessions.end_other_sessions_on_password_change
        // is on), and the JSON redirect is two_factor.login_url, so the person signs in again,
        // second factor included. Turn it off when sign-in requires a second factor a reset
        // link must not bypass.
        'sign_in_after_reset' => (bool) env('BHERILA_AUTH_PASSWORD_RESET_SIGN_IN', true),
        'mail_subject' => env('BHERILA_AUTH_PASSWORD_RESET_MAIL_SUBJECT', 'Reset your :app password'),
        'notice_subject' => env('BHERILA_AUTH_PASSWORD_NOTICE_MAIL_SUBJECT', 'Your :app password was changed'),
        'verify_email_on_reset' => false,
    ],

    'two_factor' => [
        'table' => 'auth_two_factor_attempts',
        // Add a nullable TEXT challenge_ciphertext column before enabling this.
        'protected_storage' => false,
        // Includes the separator before confirm/report and their .submit actions.
        'route_name_prefix' => 'bherila-auth.two-factor.',
        'expires_minutes' => 15,
        // Wrong codes one challenge absorbs before it is spent and the person signs in again
        // for a new code. Counted in Laravel's limiter cache store. 0 disables the cap.
        'max_wrong_codes' => 5,
        // Fixed-code bypass for automated tests and local development. Off by default,
        // and even when on it applies only to accounts explicitly flagged `is_test`
        // AND only in the environments listed below (an empty list means any).
        // All three conditions must hold, so turning this off really does turn it off.
        'allow_test_code' => env('BHERILA_AUTH_ALLOW_TEST_2FA_CODE', false),
        'test_code_environments' => ['local', 'testing'],
        'test_code' => '999999',
        'mail_subject' => env('BHERILA_AUTH_TWO_FACTOR_MAIL_SUBJECT', 'Verify your login - :app'),
        'login_url' => env('BHERILA_AUTH_LOGIN_URL', '/login'),
        'session_user_key' => 'bherila_auth_2fa_user_id',
        'session_remember_key' => 'bherila_auth_2fa_remember',
    ],

    'passkeys' => [
        'table' => 'auth_passkeys',
        'rp_name' => env('WEBAUTHN_RP_NAME', env('APP_NAME', 'App')),
        // The registrable domain credentials bind to. Set this once per deployment
        // (for example `example.com`) so credentials stay valid across every subdomain
        // rather than being pinned to whichever host served the registration page.
        // Leave unset in local development to derive it from the request host.
        'rp_id' => env('WEBAUTHN_RP_ID'),
        'allowed_origins' => array_filter(array_map('trim', explode(',', env('WEBAUTHN_ALLOWED_ORIGINS', '')))),
        // Optional assertion-only RP => exact HTTPS calling origins. The original RP
        // must separately publish those origins at /.well-known/webauthn.
        'related_origins' => [],
        'timeout' => 60000,
        'resident_key' => env('WEBAUTHN_RESIDENT_KEY', 'preferred'),
        'user_verification' => env('WEBAUTHN_USER_VERIFICATION', 'preferred'),
        // Enrolling a passkey needs a recent password confirmation (RequirePasswordConfirmation):
        // without one, register/options and register answer JSON 423
        // `password_confirmation_required`, and the client confirms at
        // POST {prefix}/auth/confirm-password. A recent provider sign-in also counts.
        'require_password_confirmation' => (bool) env('BHERILA_AUTH_PASSKEYS_REQUIRE_PASSWORD_CONFIRMATION', true),
        // Offer a first passkey to someone who has just replaced a forgotten password, on a page
        // of the package (GET {prefix}/passkeys/offer), then go on to where the sign-in leads.
        // The reset's JSON `redirect` is then that page, so the reset page must open `redirect`
        // with a full page load. Uses `routes.passkeys`.
        'offer_after_password_reset' => (bool) env('BHERILA_AUTH_PASSKEYS_OFFER_AFTER_PASSWORD_RESET', false),
    ],

    'users' => [
        'model' => config('auth.providers.users.model', User::class),
        'name_attribute' => 'name',
        'email_attribute' => 'email',
        'force_change_password_attribute' => null,
    ],
];
