<?php

namespace BWH\Auth\OAuth;

use BWH\Auth\OAuth\Client\AuthorizationServer;
use BWH\Auth\OAuth\Client\AuthorizationServerMetadata;
use BWH\Auth\OAuth\Client\GuestFlowBinding;
use BWH\Auth\OAuth\Client\IdTokenValidator;
use BWH\Auth\OAuth\Client\JsonWebKeySet;
use BWH\Auth\OAuth\Client\OAuthHttpTransport;
use BWH\Auth\OAuth\Client\PendingFlow;
use BWH\Auth\OAuth\Impersonation\ImpersonationCallback;
use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use BWH\Auth\OAuth\Session\ProviderProfileRefresh;
use Carbon\CarbonImmutable;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Response;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;
use Stringable;
use Symfony\Component\HttpFoundation\HeaderUtils;

/**
 * Authorization-code + S256 PKCE client for the sign-in provider and, optionally, other
 * authorization servers this application calls APIs on for a person.
 *
 * The container's instance is the sign-in provider (`oauth_client`); {@see forServer()}
 * gives one for an entry of `oauth_client.servers`. Each server has its own static
 * callback, and every pending flow is bound to the person that started it, the
 * server (and exact issuer) it was sent to, the callback, the resource and the verifier.
 * A response is checked against all of them, and against RFC 9207 `iss`, before its code is
 * exchanged. Named flows live in cache; the sign-in provider retains its session binding.
 *
 * A named server can also sign a guest in ({@see redirectForSignIn()},
 * {@see signInFromCallback()}): that flow is bound to a random value in the browser's
 * session instead of a person, and is a separate kind of flow from a connect flow. A person
 * already signed in can sign in there again ({@see redirectForReauthentication()},
 * {@see reauthenticateFromCallback()}): bound to the browser and to that person.
 *
 * A named server can be an OpenID Connect provider (`claims_source` `id_token`, usually from
 * {@see OpenIdDiscovery}): its requests carry a `nonce` bound to the pending flow, and the
 * `id_token` of its token response is validated against its pinned issuer and key set before
 * the identity is read from it. See docs/oauth-authorization-servers.md.
 */
final class OAuthClient
{
    private readonly AuthorizationServer $explicitServer;

    private readonly ?OAuthHttpTransport $transport;

    /** @var list<string> */
    private readonly array $tokenResponseContext;

    public function __construct(private readonly ?string $server = null) {}

    /**
     * Whether a client has been issued for this application at the provider, or, given a
     * name, whether that entry of `oauth_client.servers` has a client id and issuer.
     *
     * Every other method here aborts 503 on a missing setting, which is the right answer
     * for a half-configured deploy but the wrong one for an application that is meant to
     * run without a provider at all — local development, or a deploy that has not been
     * registered yet. Asking first lets a relying party fall back to its own sign-in, or
     * 404 the OAuth routes, instead of presenting an outage.
     *
     * `base_url` carries a default, so in practice this is a question about `client_id`;
     * both are checked because a blanked-out base URL would fail later and less clearly.
     */
    public static function isConfigured(?string $server = null): bool
    {
        return AuthorizationServer::isConfigured($server);
    }

    /** The client for a named entry of `oauth_client.servers` (not `default`, the sign-in provider). */
    public function forServer(string $name): self
    {
        return new self($name);
    }

    /**
     * A new named client with an immutable settings snapshot, without changing configuration.
     * The caller supplies these same trusted settings again for the callback and refresh.
     *
     * @param  array<string, mixed>  $settings
     * @param  list<string>  $tokenResponseContext  Optional extra response fields, never OAuth credentials or protocol fields.
     */
    public function forServerSettings(string $name, #[SensitiveParameter] array $settings, ?OAuthHttpTransport $transport = null, array $tokenResponseContext = []): self
    {
        self::validateContextNames($tokenResponseContext);
        $client = new self($name);
        $client->explicitServer = AuthorizationServer::fromSettings($name, $settings);
        $client->transport = $transport;
        $client->tokenResponseContext = $tokenResponseContext;

        return $client;
    }

    /** @return array{server: string} */
    public function __debugInfo(): array
    {
        return ['server' => $this->serverName()];
    }

    /** `default` for the sign-in provider, else the named server's key. */
    public function serverName(): string
    {
        return $this->server ?? AuthorizationServer::DEFAULT;
    }

    /** The exact issuer this server's authorization responses must name in `iss`. */
    public function issuer(): string
    {
        return $this->authorizationServer()->issuer();
    }

    public function redirect(Request $request, ?AuthenticationRequirement $requirement = null): RedirectResponse
    {
        return $this->startFlow($request, $requirement, signIn: false);
    }

    /**
     * Start a sign-in through this named server for a guest (federated sign-in).
     *
     * Opt-in, and separate from {@see redirect()}, which still needs a signed-in person. The
     * flow is bound to a random value kept in this browser's session (it survives
     * `session()->regenerate()` and ends with `invalidate()`), expires after
     * `oauth_client.guest_flow_ttl`, and can only be completed by a guest in the same browser
     * through {@see signInFromCallback()}. Starts are limited per browser
     * (`guest_flow_max_active`) and per address (`guest_flow_starts_per_minute`): a 429.
     *
     * Nothing is read from the request's query or body, so an application's own pending
     * authorization request (its `state`, PKCE challenge or `nonce`) never reaches this server.
     *
     * @throws LogicException for the sign-in provider's own client, which uses redirect()
     */
    public function redirectForSignIn(Request $request, ?AuthenticationRequirement $requirement = null): RedirectResponse
    {
        return $this->startFlow($request, $requirement, signIn: true);
    }

    /**
     * Start a sign-in through this named server for the person already signed in here, who is
     * asked to authenticate there again (re-authentication, or an administrator's test of the
     * server). Opt-in, like {@see redirectForSignIn()}.
     *
     * The flow is bound both to this browser (the guest-flow value in the session) and to the
     * signed-in person, and can only be completed through {@see reauthenticateFromCallback()}
     * by that same person in the same browser. It shares the guest flows' lifetime, per-browser
     * quota and per-address start limit. Pass an {@see AuthenticationRequirement} with
     * `forceLogin` to ask the server for a fresh sign-in; the callback refuses an identity that
     * does not meet it.
     *
     * Nothing is read from the request's query or body.
     *
     * @throws LogicException for the sign-in provider's own client
     */
    public function redirectForReauthentication(Request $request, ?AuthenticationRequirement $requirement = null): RedirectResponse
    {
        return $this->startFlow($request, $requirement, signIn: true, reauthentication: true);
    }

    private function startFlow(Request $request, ?AuthenticationRequirement $requirement, bool $signIn, bool $reauthentication = false): RedirectResponse
    {
        $server = $this->authorizationServer();
        $guest = null;
        if ($signIn) {
            self::namedOnly($server);
            if ($reauthentication) {
                $user = $this->userKey($request);
                abort_unless($user !== null && $user !== '', 403, __('Sign in before signing in again through another provider.'));
                // Bound to the person's realm too, as a connect flow is: equal ids in two realms
                // are two people, even in one browser.
                $namespace = IdentityNamespace::resolve($request, $request->user());
            } else {
                abort_unless($request->user() === null, 403, __('Sign out before signing in through another provider.'));
                $user = null;
                $namespace = null;
            }
            // The identity is read after the code is spent: refuse a server that cannot give one now.
            if (! $server->usesIdToken() || $server->mergesUserinfo()) {
                $server->endpoint('identity_path');
            }
            GuestFlowBinding::throttle($request);
            $guest = GuestFlowBinding::issue($request->session());
        } else {
            $user = $this->userKey($request);
            abort_unless($server->isDefault() || ($user !== null && $user !== ''), 403, __('Sign in before connecting an authorization server.'));
            $namespace = $server->isDefault() ? null : IdentityNamespace::resolve($request, $request->user());
        }
        $state = Str::random(40);
        $verifier = Str::random(96);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        $nonce = null;
        if ($server->usesIdToken()) {
            // Read now so a server that could not validate its id_token is refused before the
            // person is sent anywhere.
            $server->jwksUri();
            $server->idTokenAlgorithms();
            $server->idTokenLeeway();
            $nonce = Str::random(43);
        }

        $requirement = $requirement === null || $requirement->isEmpty() ? null : $requirement;
        // A forced sign-in is spelled the way this server understands it (`forced_sign_in`).
        $forced = $requirement?->forceLogin === true ? $server->forcedSignIn() : null;

        $flow = new PendingFlow(
            server: $server->name,
            issuer: $server->issuer(),
            callback: $server->value('redirect_uri'),
            resource: $server->resource(),
            verifier: $verifier,
            issuerRequired: $this->issuerRequired($server),
            userBound: true,
            user: $user,
            startedAt: Carbon::now()->getTimestamp(),
            scope: $server->value('scope'),
            requirement: $requirement,
            identityNamespace: $namespace,
            guest: $guest,
            reauthentication: $reauthentication,
            nonce: $nonce,
            authTimeOptional: $requirement !== null && $forced?->acceptsMissingAuthTime($requirement) === true,
        );

        $authorize = $server->endpoint('authorize_path');
        $parameters = array_filter([
            'client_id' => $server->value('client_id'),
            'redirect_uri' => $flow->callback,
            'response_type' => 'code',
            'scope' => $flow->scope,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
            'resource' => $flow->resource,
            ...($requirement === null ? [] : ($forced?->parameters($requirement) ?? $requirement->parameters())),
        ], static fn (?string $value): bool => $value !== null);

        $flow->store($request->session(), $state);

        return redirect()->away($authorize.'?'.http_build_query($parameters));
    }

    /**
     * Verify an authorization response and exchange its code for tokens.
     *
     * Every check runs before the code leaves this application: a pending flow for this
     * `state` in the named-flow cache or legacy sign-in session (consumed whatever happens
     * next), not expired, started for
     * this server with its current issuer, callback and resource, arriving at this server's
     * callback (named servers), from the same signed-in person, then RFC 9207 `iss`.
     *
     * @throws OAuthCallbackRejected (403) when the response is refused
     * @throws OAuthTokenRequestFailed (502) when the server does not return a usable token
     */
    public function tokensFromCallback(Request $request): OAuthTokens
    {
        return $this->exchangeCallback($request)[0];
    }

    /**
     * @return array{OAuthTokens, PendingFlow, array<string, mixed>|null} the tokens, the flow, and
     *                                                                    the validated `id_token` claims of an OpenID Connect server
     */
    private function exchangeCallback(Request $request, bool $signIn = false, bool $reauthentication = false): array
    {
        $server = $this->authorizationServer();
        [$flow, $code] = $this->verifiedResponse($request, $server, $signIn, $reauthentication);

        $idToken = null;
        $tokens = $this->requestTokens($server, $flow->issuer, $flow->resource, [
            'grant_type' => 'authorization_code',
            'client_id' => $server->value('client_id'),
            'client_secret' => $server->value('client_secret'),
            'redirect_uri' => $flow->callback,
            'code' => $code,
            'code_verifier' => $flow->verifier,
        ], 'The identity provider rejected the authorization code.',
            // What the flow requested, not today's setting; unknown for a flow that predates it.
            $flow->scope === null ? null : self::scopeList($flow->scope),
            idToken: $idToken,
        );

        return [$tokens, $flow, $flow->nonce === null ? null : $this->idTokenClaims($server, $flow, $idToken)];
    }

    /**
     * The claims of the token response's `id_token`, validated (OpenID Connect Core §3.1.3.7)
     * against the issuer and `nonce` the flow was started with and this server's key set.
     *
     * @return array<string, mixed>
     *
     * @throws OAuthCallbackRejected (403) IdTokenInvalid when it is missing or refused
     */
    private function idTokenClaims(AuthorizationServer $server, PendingFlow $flow, #[SensitiveParameter] mixed $idToken): array
    {
        $keys = new JsonWebKeySet($server->jwksUri(), $this->transport ?? null);
        $claims = IdTokenValidator::validate(
            $idToken,
            $flow->issuer,
            $server->value('client_id'),
            (string) $flow->nonce,
            $server->idTokenAlgorithms(),
            $server->idTokenLeeway(),
            Carbon::now()->getTimestamp(),
            $keys->keys(...),
        );

        return $claims ?? throw new OAuthCallbackRejected(OAuthCallbackFailure::IdTokenInvalid);
    }

    /**
     * Exchange a refresh token at this server's configured token endpoint, for its
     * configured resource.
     *
     * Servers that rotate refresh tokens revoke the whole family when an old one is reused,
     * so persist the returned refresh token in the same transaction that sent the old one.
     * When {@see OAuthTokenRequestFailed::$definitive} is false the server may have rotated
     * already: do not retry with the old token.
     *
     * A refresh response that omits `scope` leaves the grant unchanged (RFC 6749 §6), so
     * pass the scopes granted so far: they are what {@see OAuthTokens::$scopes} reports then.
     * Without them it is null, never the configured request, which may be broader than what
     * was granted.
     *
     * @param  list<string>|null  $grantedScopes  the scopes the grant currently carries
     *
     * @throws OAuthTokenRequestFailed (502)
     * @throws InvalidArgumentException when $refreshToken is not a non-empty 1*VSCHAR token, or
     *                                  $grantedScopes is not a list of scope tokens; nothing is sent
     */
    public function refreshTokens(#[SensitiveParameter] string $refreshToken, ?array $grantedScopes = null): OAuthTokens
    {
        if (! self::isToken($refreshToken)) {
            throw new InvalidArgumentException('The refresh token is not a valid OAuth token.');
        }

        if ($grantedScopes !== null && (! array_is_list($grantedScopes) || array_filter(
            $grantedScopes,
            static fn (mixed $scope): bool => ! is_string($scope) || preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+\z/', $scope) !== 1,
        ) !== [])) {
            throw new InvalidArgumentException('Granted scopes must be a list of OAuth scope tokens.');
        }

        $server = $this->authorizationServer();

        return $this->requestTokens($server, $server->issuer(), $server->resource(), [
            'grant_type' => 'refresh_token',
            'client_id' => $server->value('client_id'),
            'client_secret' => $server->value('client_secret'),
            'refresh_token' => $refreshToken,
        ], 'The authorization server refused the refresh token.', $grantedScopes, $refreshToken);
    }

    public function identityFromCallback(Request $request): OAuthIdentity
    {
        return $this->resolveIdentity($request, signIn: false)[0];
    }

    /**
     * Complete a guest sign-in started with {@see redirectForSignIn()} and return who the
     * server says signed in: its exact issuer and the identity its identity endpoint reports.
     *
     * Every check of {@see tokensFromCallback()} applies (single-use `state`, expiry, server,
     * callback, RFC 9207 `iss`), with the person check replaced by: the flow was started as a
     * guest sign-in, nobody is signed in now, and this browser's session holds the value the
     * flow was bound to. A connect flow is refused here, and a guest flow is refused by
     * tokensFromCallback() and identityFromCallback(). Regenerate the session when you sign
     * the person in.
     *
     * The upstream tokens are dropped once the identity has been read unless `$withTokens` is
     * true; the package stores neither. Never pass the upstream issuer, subject, code or
     * tokens on to a downstream client.
     *
     * @throws OAuthCallbackRejected (403) when the response is refused
     * @throws OAuthTokenRequestFailed (502) when the server does not return a usable token
     * @throws LogicException for the sign-in provider's own client
     */
    public function signInFromCallback(Request $request, bool $withTokens = false): FederatedIdentity
    {
        self::namedOnly($this->authorizationServer());
        [$identity, $tokens] = $this->resolveIdentity($request, signIn: true);

        return new FederatedIdentity($tokens->server, $tokens->issuer, $identity, $withTokens ? $tokens : null);
    }

    /**
     * Complete a re-authentication started with {@see redirectForReauthentication()} and return
     * who the server says signed in. Every check of {@see signInFromCallback()} applies, with
     * the person check replaced by: the flow was started as a re-authentication, the same
     * person is signed in now, and this browser's session holds the value the flow was bound
     * to. A guest sign-in or a connect flow is refused here, and a re-authentication is refused
     * by every other callback method.
     *
     * Nobody is signed in or out. Whether the returned identity is the signed-in person's is
     * the application's decision: compare its issuer and subject with the person's link.
     *
     * @throws OAuthCallbackRejected (403) when the response is refused
     * @throws OAuthTokenRequestFailed (502) when the server does not return a usable token
     * @throws LogicException for the sign-in provider's own client
     */
    public function reauthenticateFromCallback(Request $request, bool $withTokens = false): FederatedIdentity
    {
        self::namedOnly($this->authorizationServer());
        [$identity, $tokens] = $this->resolveIdentity($request, signIn: true, reauthentication: true);

        return new FederatedIdentity($tokens->server, $tokens->issuer, $identity, $withTokens ? $tokens : null);
    }

    private static function namedOnly(AuthorizationServer $server): void
    {
        if ($server->isDefault()) {
            throw new LogicException('Guest sign-in flows are for named authorization servers; the sign-in provider uses redirect() and identityFromCallback().');
        }
    }

    /** @return array{OAuthIdentity, OAuthTokens} */
    private function resolveIdentity(Request $request, bool $signIn, bool $reauthentication = false): array
    {
        [$tokens, $flow, $idTokenClaims] = $this->exchangeCallback($request, $signIn, $reauthentication);
        $server = $this->authorizationServer();

        $identityResponse = null;
        if ($idTokenClaims !== null) {
            $claims = $server->mergesUserinfo()
                ? self::mergeUserinfo($idTokenClaims, $this->identityResponse($server, $tokens, profileRefresh: false))
                : $idTokenClaims;
            // Only the standard claims: the identity endpoint's Auth Manager extensions (apps,
            // credential generation, recovery epoch, profile refresh) are not read from a token.
            $identity = $this->identityFromClaims($claims, profileRefresh: false, extensions: false, idTokenClaims: $idTokenClaims);
        } else {
            // Only the sign-in provider, and only when the application opted in, is asked for the
            // credential that refreshes this person's profile between sign-ins (ProviderSession).
            $profileRefresh = $this->server === null && ProviderProfileRefresh::enabled();
            $identityResponse = $this->identityResponse($server, $tokens, $profileRefresh);
            $identity = $this->validatedIdentity($identityResponse, $profileRefresh);
        }

        // The enforcement: a provider that ignored the request is refused here. A server that
        // cannot report `auth_time` is excused only for a bare forced sign-in (`forced_sign_in`).
        if ($flow->requirement !== null
            && ! ($flow->authTimeOptional && $identity->authTime === null)
            && ! $flow->requirement->satisfiedBy(
                $identity->authTime,
                $identity->amr,
                $identity->acr,
                Carbon::now()->getTimestamp(),
                $flow->startedAt,
            )) {
            throw new OAuthCallbackRejected(OAuthCallbackFailure::AuthenticationRequirementUnmet);
        }

        // A provider-issued "view as" (docs/impersonation.md), for the sign-in to accept or refuse.
        app(ImpersonationCallback::class)->capture($this->server === null ? $identityResponse?->json() : null);

        return [$identity, $tokens];
    }

    private function identityResponse(AuthorizationServer $server, OAuthTokens $tokens, bool $profileRefresh): Response
    {
        $url = $server->endpoint('identity_path');
        $request = Http::acceptJson()->withToken($tokens->accessToken);
        $outbound = ($this->transport ?? null)?->prepare($request, $url) ?? $request;

        return $outbound->withoutRedirecting()->get($url, $profileRefresh ? ['profile_refresh' => '1'] : []);
    }

    /**
     * Complete validated `id_token` claims from the userinfo response. It only fills what the
     * token left out, and its `sub` must be the token's (OpenID Connect Core §5.3.2): userinfo
     * never changes who signed in. `email_verified` is taken only with the email it speaks for.
     *
     * @param  array<string, mixed>  $claims
     * @return array<string, mixed>
     */
    private static function mergeUserinfo(array $claims, Response $userinfo): array
    {
        abort_unless($userinfo->successful(), 502, 'The identity provider did not return an account.');
        $info = $userinfo->json();
        abort_unless(
            is_array($info) && is_string($info['sub'] ?? null) && $info['sub'] === $claims['sub'],
            502,
            'The identity provider returned an invalid account.',
        );

        if (($claims['name'] ?? null) === null && array_key_exists('name', $info)) {
            $claims['name'] = $info['name'];
        }
        if (($claims['email'] ?? null) === null) {
            if (array_key_exists('email', $info)) {
                $claims['email'] = $info['email'];
                unset($claims['email_verified']);
                if (array_key_exists('email_verified', $info)) {
                    $claims['email_verified'] = $info['email_verified'];
                }
            }
        } elseif (! array_key_exists('email_verified', $claims) && array_key_exists('email_verified', $info)
            && ($info['email'] ?? null) === $claims['email']) {
            $claims['email_verified'] = $info['email_verified'];
        }

        return $claims;
    }

    /**
     * @return array{PendingFlow, string}
     */
    private function verifiedResponse(Request $request, AuthorizationServer $server, bool $signIn = false, bool $reauthentication = false): array
    {
        $query = $request->query;
        $flow = PendingFlow::pull(
            $request->session(),
            $server->name,
            $query->all()['state'] ?? null,
            fn (string $verifier): PendingFlow => new PendingFlow(
                server: $server->name,
                issuer: $server->issuer(),
                callback: $server->value('redirect_uri'),
                resource: $server->resource(),
                verifier: $verifier,
                issuerRequired: $this->issuerRequired($server),
                userBound: false,
                user: null,
                startedAt: null,
            ),
        );

        $reject = static fn (OAuthCallbackFailure $reason, ?string $error = null) => new OAuthCallbackRejected($reason, $error);

        if ($flow === null) {
            throw $reject(OAuthCallbackFailure::StateMismatch);
        }
        if ($flow->isExpired()) {
            throw $reject(OAuthCallbackFailure::Expired);
        }
        if ($flow->server !== $server->name
            || $flow->issuer !== $server->issuer()
            || $flow->callback !== $server->value('redirect_uri')
            || $flow->resource !== $server->resource()
            // An OpenID Connect flow is completed only as one, and only while the server is one.
            || ($flow->nonce !== null) !== $server->usesIdToken()) {
            throw $reject(OAuthCallbackFailure::ServerMismatch);
        }
        // The sign-in provider's callback route has never been checked against its setting,
        // and applications (and their tests) mount it at other paths; it is distinguished by
        // its own session keys instead.
        if (! $server->isDefault() && $request->getBaseUrl().$request->getPathInfo() !== $server->callbackPath()) {
            throw $reject(OAuthCallbackFailure::CallbackMismatch);
        }
        if ($signIn) {
            if ($reauthentication) {
                // A re-authentication: started as one, by the person signed in now.
                $user = $this->userKey($request);
                if (! $flow->reauthentication || $flow->guest === null
                    || $user === null || $user === '' || $flow->user !== $user
                    || $flow->identityNamespace !== IdentityNamespace::resolve($request, $request->user())) {
                    throw $reject(OAuthCallbackFailure::UserMismatch);
                }
            } elseif ($flow->guest === null || $flow->reauthentication || $request->user() !== null) {
                // A guest sign-in: started as one, still nobody signed in, and the same browser.
                // A connect flow or a re-authentication never completes here, whoever is asking.
                throw $reject(OAuthCallbackFailure::UserMismatch);
            }
            if (! GuestFlowBinding::matches($request->session(), $flow->guest)) {
                throw $reject(OAuthCallbackFailure::BrowserMismatch);
            }
        } else {
            $user = $this->userKey($request);
            // A guest sign-in flow has no person: it never completes as a connect flow.
            if ($flow->guest !== null
                || (! $server->isDefault() && ($user === null || $user === ''))
                || ($flow->userBound && $flow->user !== $user)) {
                throw $reject(OAuthCallbackFailure::UserMismatch);
            }
            if (! $server->isDefault() && $flow->identityNamespace !== IdentityNamespace::resolve($request, $request->user())) {
                throw $reject(OAuthCallbackFailure::UserMismatch);
            }
        }

        // RFC 9207 §2.4: an `iss` that is present must be the issuer the request went to, on
        // error responses too; one that is expected must be present. Read from the raw query
        // string, so input middleware that trims or nulls values cannot make one match.
        $raw = $request->server->get('QUERY_STRING');
        // A parameter is sent at most once (RFC 6749 §3.1). Parsing keeps the last `iss`, so
        // one sent twice is refused rather than letting either value stand for the response.
        $issuers = is_string($raw) ? count(array_filter(
            explode('&', $raw),
            static fn (string $pair): bool => array_key_exists('iss', HeaderUtils::parseQuery($pair)),
        )) : 0;
        $raw = is_string($raw) ? HeaderUtils::parseQuery($raw) : $query->all();
        if (array_key_exists('iss', $raw)) {
            if ($issuers > 1 || $raw['iss'] !== $flow->issuer) {
                throw $reject(OAuthCallbackFailure::IssuerMismatch);
            }
        } elseif ($flow->issuerRequired) {
            throw $reject(OAuthCallbackFailure::IssuerMissing);
        }

        if (array_key_exists('error', $raw)) {
            $error = $raw['error'];

            throw $reject(
                OAuthCallbackFailure::AuthorizationDenied,
                self::oauthError($error),
            );
        }

        $code = $query->all()['code'] ?? null;
        if (! is_string($code) || $code === '') {
            throw $reject(OAuthCallbackFailure::CodeMissing);
        }

        return [$flow, $code];
    }

    /**
     * @param  array<string, string>  $parameters  carries the client secret and the code or
     *                                             refresh token, so it never appears in a trace
     * @param  list<string>|null  $scopesWhenOmitted  what a response without `scope` was granted
     * @param  string|null  $refreshTokenWhenOmitted  the refresh token sent, which stays valid when a
     *                                                refresh response does not rotate it (RFC 6749 §6)
     */
    private function requestTokens(
        AuthorizationServer $server,
        string $issuer,
        ?string $resource,
        #[SensitiveParameter] array $parameters,
        string $refusal,
        ?array $scopesWhenOmitted,
        #[SensitiveParameter] ?string $refreshTokenWhenOmitted = null,
        #[SensitiveParameter] mixed &$idToken = null,
    ): OAuthTokens {
        if ($resource !== null) {
            $parameters['resource'] = $resource;
        }

        try {
            $url = $server->endpoint('token_path');
            $request = Http::asForm()->acceptJson();
            $request = ($this->transport ?? null)?->prepare($request, $url) ?? $request;
            $response = $request->withoutRedirecting()->post($url, $parameters);
        } catch (ConnectionException) {
            throw new OAuthTokenRequestFailed('The authorization server could not be reached.', definitive: false);
        }

        if (! $response->successful()) {
            $error = $response->json('error');

            throw new OAuthTokenRequestFailed(
                $refusal,
                self::oauthError($error),
                definitive: $response->status() < 500,
            );
        }

        $accessToken = $response->json('access_token');
        $tokenType = $response->json('token_type');
        $body = $response->json();
        $hasRefreshToken = is_array($body) && array_key_exists('refresh_token', $body);
        $idToken = is_array($body) ? ($body['id_token'] ?? null) : null;
        $refreshToken = $hasRefreshToken ? $body['refresh_token'] : null;
        $expiresIn = $response->json('expires_in');
        $expiresIn = is_string($expiresIn) && ctype_digit($expiresIn) ? (int) $expiresIn : $expiresIn;
        $scope = $response->json('scope');

        if (! self::isToken($accessToken)
            || ($tokenType !== null && (! is_string($tokenType) || Str::lower($tokenType) !== 'bearer'))
            || ($hasRefreshToken && ! self::isToken($refreshToken))
            || ($expiresIn !== null && (! is_int($expiresIn) || $expiresIn <= 0))
            || ($scope !== null && ! is_string($scope))) {
            // The server answered success, so it may have used the code or rotated the refresh
            // token sent: as uncertain as no answer at all.
            throw new OAuthTokenRequestFailed('The identity provider returned an invalid token.', definitive: false);
        }

        return new OAuthTokens(
            server: $server->name,
            issuer: $issuer,
            resource: $resource,
            accessToken: $accessToken,
            refreshToken: $hasRefreshToken ? $refreshToken : $refreshTokenWhenOmitted,
            expiresAt: $expiresIn === null ? null : CarbonImmutable::now()->addSeconds($expiresIn),
            scopes: $scope === null ? $scopesWhenOmitted : self::scopeList($scope),
            context: $this->responseContext($response),
        );
    }

    /** @param array<mixed> $names */
    private static function validateContextNames(array $names): void
    {
        $reserved = [
            'access_token', 'refresh_token', 'id_token', 'token_type', 'expires_in', 'scope',
            'error', 'error_description', 'error_uri', 'client_id', 'client_secret', 'client_assertion',
            'client_assertion_type', 'password', 'username', 'code', 'code_verifier', 'code_challenge',
            'code_challenge_method', 'grant_type', 'redirect_uri', 'state', 'iss', 'issuer', 'resource',
            'aud', 'authorization', 'assertion', 'device_code', 'user_code',
        ];
        if (! array_is_list($names) || count($names) > 16) {
            throw new InvalidArgumentException('Token response context names are invalid.');
        }
        $seen = [];
        foreach ($names as $name) {
            if (! is_string($name) || preg_match('/^[A-Za-z][A-Za-z0-9_]{0,63}\z/', $name) !== 1
                || in_array(strtolower($name), $reserved, true) || isset($seen[$name])) {
                throw new InvalidArgumentException('Token response context names are invalid.');
            }
            $seen[$name] = true;
        }
    }

    /** @return array<string, string|null> */
    private function responseContext(#[SensitiveParameter] Response $response): array
    {
        $context = [];
        foreach ($this->tokenResponseContext ?? [] as $name) {
            // Read literal top-level keys: a context name is not a Laravel dot path.
            $body = $response->json();
            if (! is_array($body) || ! array_key_exists($name, $body)) {
                continue;
            }
            $value = $body[$name];
            if ($value !== null && (! is_string($value) || strlen($value) > 2048
                || preg_match('/^[\x20-\x7e]*\z/', $value) !== 1)) {
                throw new OAuthTokenRequestFailed('The authorization server returned invalid token context.', definitive: false);
            }
            $context[$name] = $value;
        }

        return $context;
    }

    /** @return list<string> */
    private static function scopeList(string $scope): array
    {
        return array_values(array_filter(explode(' ', $scope), static fn (string $value): bool => $value !== ''));
    }

    /**
     * An OAuth `error` value as RFC 6749 defines it (1*NQSCHAR: printable ASCII other than
     * `"` and `\`), at most 64 characters; anything else is dropped. It is still data from
     * another server: escape it wherever it is displayed.
     */
    private static function oauthError(mixed $error): ?string
    {
        return is_string($error) && preg_match('/^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}\z/', $error) === 1 ? $error : null;
    }

    /** RFC 6749 Appendix A.12/A.17: an access or refresh token is 1*VSCHAR (%x20-7E). */
    private static function isToken(mixed $token): bool
    {
        return is_string($token) && preg_match('/^[\x20-\x7E]+\z/', $token) === 1;
    }

    private function issuerRequired(AuthorizationServer $server): bool
    {
        return match ($server->issuerParameter()) {
            AuthorizationServer::ISS_REQUIRED => true,
            AuthorizationServer::ISS_ADVERTISED => AuthorizationServerMetadata::issuerParameterSupported($server, $this->transport ?? null),
            default => false,
        };
    }

    /** The signed-in person, as a string, or null for a guest. */
    private function userKey(Request $request): ?string
    {
        $identifier = $request->user()?->getAuthIdentifier();

        return is_scalar($identifier) || $identifier instanceof Stringable ? (string) $identifier : null;
    }

    private function authorizationServer(): AuthorizationServer
    {
        return $this->explicitServer ?? AuthorizationServer::resolve($this->server);
    }

    public function providerName(): string
    {
        return $this->authorizationServer()->value('provider');
    }

    public function providerBaseUrl(): string
    {
        return $this->authorizationServer()->value('base_url');
    }

    /** A navigation destination for the sign-in provider, never a named API server. */
    public function applicationLauncherUrl(): string
    {
        abort_unless($this->authorizationServer()->isDefault(), 503, 'The provider launcher is not configured.');
        $path = ProviderApplications::launcherPath();
        abort_if($path === null, 503, 'The provider launcher is not configured.');

        try {
            return app(ReconciliationTransport::class)->baseUrl().$path;
        } catch (ReconciliationFailure) {
            abort(503, 'The provider launcher is not configured.');
        }
    }

    private function validatedIdentity(Response $response, bool $profileRefresh = false): OAuthIdentity
    {
        abort_unless($response->successful(), 502, 'The identity provider did not return an account.');

        $identity = $response->json();
        abort_unless(is_array($identity), 502, 'The identity provider returned an invalid account.');

        return $this->identityFromClaims($identity, $profileRefresh, extensions: true);
    }

    /**
     * An identity from an identity response or validated `id_token` claims.
     *
     * `name` is optional: without one (or with a blank one) the email's local part stands in,
     * never an empty string.
     *
     * @param  array<array-key, mixed>  $identity
     * @param  bool  $extensions  whether to read the identity endpoint's Auth Manager extensions
     * @param  array<string, mixed>  $idTokenClaims  the validated `id_token` claims, before userinfo completed them
     */
    private function identityFromClaims(array $identity, bool $profileRefresh, bool $extensions, array $idTokenClaims = []): OAuthIdentity
    {
        abort_unless(
            is_string($identity['sub'] ?? null)
            && $identity['sub'] !== ''
            && strlen($identity['sub']) <= 191
            && (($identity['name'] ?? null) === null || is_string($identity['name']))
            && is_string($identity['email'] ?? null)
            && filter_var($identity['email'], FILTER_VALIDATE_EMAIL) !== false,
            502,
            'The identity provider returned an invalid account.',
        );

        $name = trim((string) ($identity['name'] ?? ''));
        if ($name === '') {
            $name = substr($identity['email'], 0, (int) strrpos($identity['email'], '@'));
        }

        if (! $extensions) {
            $identity = array_diff_key($identity, array_flip(['credential_version', 'recovery_epoch', 'apps', 'profile_refresh', 'former_subjects']));
        }

        $generation = $identity['credential_version'] ?? null;
        abort_unless($generation === null || (is_int($generation) && $generation >= 0),
            502, 'The identity provider returned an invalid credential generation.');

        $epoch = $identity['recovery_epoch'] ?? null;
        abort_unless($epoch === null || (is_int($epoch) && $epoch >= 1),
            502, 'The identity provider returned an invalid recovery epoch.');

        $authTime = $identity['auth_time'] ?? null;
        $amr = $identity['amr'] ?? [];
        $acr = $identity['acr'] ?? null;
        abort_unless(
            ($authTime === null || (is_int($authTime) && $authTime > 0))
            && is_array($amr) && array_is_list($amr) && array_filter($amr, 'is_string') === $amr
            && ($acr === null || is_string($acr)),
            502,
            'The identity provider returned an invalid authentication context.',
        );

        $refresh = $profileRefresh ? ProviderProfileRefresh::credentialFrom($identity['profile_refresh'] ?? null) : [];

        return new OAuthIdentity(
            provider: $this->providerName(),
            subject: $identity['sub'],
            name: $name,
            email: Str::lower($identity['email']),
            apps: $this->applications($identity['apps'] ?? null),
            credentialVersion: $generation,
            authTime: $authTime,
            amr: $amr,
            acr: $acr,
            emailVerified: self::emailVerified($identity),
            emailVerifiedNative: ($identity['email_verified'] ?? null) === true,
            recoveryEpoch: $epoch,
            profileRefreshToken: $refresh['profileRefreshToken'] ?? null,
            profileRefreshExpiresAt: $refresh['profileRefreshExpiresAt'] ?? null,
            idTokenClaims: $idTokenClaims,
            formerSubjects: self::formerSubjects($identity),
        );
    }

    /**
     * Read only from the identity provider's own endpoint, since an account can move on the
     * strength of it: `$extensions` drops the claim for every other server.
     *
     * @param  array<array-key, mixed>  $identity
     * @return list<string>
     */
    private static function formerSubjects(array $identity): array
    {
        $subjects = $identity['former_subjects'] ?? [];

        return is_array($subjects) ? array_values(array_unique(array_filter($subjects, static fn (mixed $subject): bool => is_string($subject)
            && $subject !== '' && strlen($subject) <= 191 && $subject !== $identity['sub']))) : [];
    }

    /**
     * The provider's `email_verified` claim, read leniently: some providers send booleans as
     * strings. Only true, or "true" in any case and spacing, means verified; any other value
     * that is present (false, "false", "0", null, something unrecognised) means not verified.
     * An absent claim is null, so an application can keep trusting a provider that never
     * sends it.
     *
     * @param  array<array-key, mixed>  $identity
     */
    private static function emailVerified(array $identity): ?bool
    {
        if (! array_key_exists('email_verified', $identity)) {
            return null;
        }

        $claim = $identity['email_verified'];

        return $claim === true || (is_string($claim) && strtolower(trim($claim)) === 'true');
    }

    /**
     * The applications the provider says this person can move between.
     *
     * Malformed entries are dropped rather than rejected. This list is chrome: a provider
     * that grows a field, or one entry with a broken URL, must not be able to stop somebody
     * signing in — which is what aborting here would do, since this runs inside the callback.
     *
     * @return list<array{key: string, name: string, url: string}>
     */
    private function applications(mixed $apps): array
    {
        if (! is_array($apps)) {
            return [];
        }

        $valid = [];

        foreach ($apps as $app) {
            if (! is_array($app)) {
                continue;
            }

            $key = $app['key'] ?? null;
            $name = $app['name'] ?? null;
            $url = $app['url'] ?? null;

            if (! is_string($key) || ! is_string($name) || ! is_string($url)) {
                continue;
            }

            if ($key === '' || trim($name) === '' || filter_var($url, FILTER_VALIDATE_URL) === false) {
                continue;
            }

            // Only ever a link the browser will follow. A `javascript:` or `data:` URL passes
            // FILTER_VALIDATE_URL, so the scheme is checked rather than assumed.
            if (! in_array(Str::lower((string) parse_url($url, PHP_URL_SCHEME)), ['http', 'https'], true)) {
                continue;
            }

            $valid[] = ['key' => $key, 'name' => trim($name), 'url' => $url];
        }

        return $valid;
    }

    /**
     * Where to send someone so that signing out here also signs them out of the provider.
     *
     * Without this an application can only end its own session; the provider still knows the
     * person, and the next authorization request hands them straight back, which reads as a
     * sign-out that did nothing. The provider validates `$returnTo` against this client's
     * registered redirects, so a value it does not recognise lands on the provider instead.
     */
    public function endSessionUrl(string $returnTo): string
    {
        $server = $this->authorizationServer();

        return $server->endpoint('end_session_path').'?'.http_build_query([
            'client_id' => $server->value('client_id'),
            'post_logout_redirect_uri' => $returnTo,
        ]);
    }
}
