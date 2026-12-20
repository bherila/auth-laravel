<?php

namespace BWH\Auth\OAuth;

/** Why {@see OAuthClient} refused an authorization response before exchanging its code. */
enum OAuthCallbackFailure: string
{
    /** No pending cache/session flow carries the response's `state`: missing, expired from cache, or replayed. */
    case StateMismatch = 'state_mismatch';

    /** The flow was started longer ago than `oauth_client.pending_flow_ttl` allows. */
    case Expired = 'expired';

    /** The flow was started for another authorization server, or that server's settings changed since. */
    case ServerMismatch = 'server_mismatch';

    /** The response reached a route that is not the server's configured callback. */
    case CallbackMismatch = 'callback_mismatch';

    /**
     * The person signed in now is not the one who started the flow; or a guest sign-in flow
     * met a signed-in person or a connect callback, or a connect flow met a sign-in callback.
     */
    case UserMismatch = 'user_mismatch';

    /** A guest sign-in flow came back to a browser session that did not start it. */
    case BrowserMismatch = 'browser_mismatch';

    /** The server sends RFC 9207 `iss` (by configuration or metadata) and this response has none. */
    case IssuerMissing = 'issuer_missing';

    /** The response's `iss` is not exactly the issuer the request was sent to. */
    case IssuerMismatch = 'issuer_mismatch';

    /** The server answered with an OAuth `error` instead of a code. */
    case AuthorizationDenied = 'authorization_denied';

    /** The response carries no authorization code. */
    case CodeMissing = 'code_missing';

    /** The provider's returned `auth_time`, `amr` or `acr` don't meet what the sign-in asked for. */
    case AuthenticationRequirementUnmet = 'authentication_requirement_unmet';

    /**
     * An OpenID Connect server's `id_token` is missing, or fails validation: its signature,
     * algorithm or key, `iss`, `aud`/`azp`, `exp`/`iat`/`nbf` or `nonce`. Checked right after
     * the code exchange, before any identity is read.
     */
    case IdTokenInvalid = 'id_token_invalid';
}
