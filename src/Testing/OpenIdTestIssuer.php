<?php

namespace BWH\Auth\Testing;

use BWH\Auth\OAuth\Client\AuthorizationServer;
use BWH\Auth\OAuth\OpenIdDiscovery;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use LogicException;
use OpenSSLAsymmetricKey;

/**
 * A local OpenID Connect provider that signs `id_token`s, for an application's tests and quick
 * local runs that should not need the network.
 *
 *     $issuer = OpenIdTestIssuer::fake();
 *     config(['bherila-auth.oauth_client.servers.idp' => $issuer->serverSettings([
 *         'redirect_uri' => 'https://app.example.test/sign-in/idp/callback',
 *     ])]);
 *
 *     $redirect = $this->get('/sign-in/idp');                        // OAuthClient::redirectForSignIn()
 *     $callback = $issuer->authorize($redirect->headers->get('Location'), ['email' => 'person@example.test']);
 *     $this->get('/sign-in/idp/callback?'.http_build_query($callback)); // OAuthClient::signInFromCallback()
 *
 * {@see fake()} answers this provider's discovery document, key set, token endpoint and userinfo
 * endpoint through Laravel's HTTP fake, each on a host of its own, as real providers have them.
 * {@see authorize()} plays the person approving the request: it returns the callback query and
 * remembers what the token endpoint should answer for that code, including the request's
 * `nonce`. The token endpoint checks the client, callback and PKCE verifier, and a code works
 * once.
 *
 * It refuses to run outside the `testing` and `local` environments: a deployment that loaded it
 * would trust tokens anyone holding the key could mint.
 */
final class OpenIdTestIssuer
{
    public const string DEFAULT_ISSUER = 'https://openid.example.test';

    public const string CLIENT_ID = 'openid-test-client';

    public const string CLIENT_SECRET = 'openid-test-secret';

    /** One key per process: generating one takes a noticeable part of a second. */
    private static ?OpenSSLAsymmetricKey $processKey = null;

    private OpenSSLAsymmetricKey $key;

    /** @var array<string, string> */
    private array $jwk;

    /**
     * Codes handed out by {@see authorize()} and not yet redeemed.
     *
     * @var array<string, array{client_id: string, redirect_uri: string, challenge: string, claims: array<string, mixed>, headers: array<string, mixed>, userinfo: array<string, mixed>, tamper: (callable(string): string)|null}>
     */
    private array $codes = [];

    /** @var array<string, array<string, mixed>> userinfo answers by access token */
    private array $userinfo = [];

    private int $keySetRequests = 0;

    private function __construct(public readonly string $issuer)
    {
        self::$processKey ??= self::newKey();
        $this->useKey(self::$processKey);
    }

    /** Answer this provider's endpoints through `Http::fake()`. Other fakes and stubs are kept. */
    public static function fake(string $issuer = self::DEFAULT_ISSUER): self
    {
        if (! app()->environment(['testing', 'local'])) {
            throw new LogicException('The OpenID Connect test issuer runs only in the testing and local environments.');
        }
        if (preg_match('#^https://[a-z0-9.-]+\z#', $issuer) !== 1) {
            throw new LogicException('The test issuer is an https origin without a path, such as https://openid.example.test.');
        }

        $provider = new self($issuer);
        Http::fake([
            $issuer.'/.well-known/openid-configuration' => static fn (): mixed => Http::response($provider->discoveryDocument()),
            $provider->endpoint('keys', '/jwks') => static function () use ($provider): mixed {
                $provider->keySetRequests++;

                return Http::response(['keys' => [$provider->jwk]]);
            },
            $provider->endpoint('token', '/oauth2/token') => static fn (ClientRequest $request): mixed => $provider->token($request),
            $provider->endpoint('userinfo', '/userinfo') => static fn (ClientRequest $request): mixed => $provider->userinfoResponse($request),
        ]);

        return $provider;
    }

    /**
     * The settings {@see OpenIdDiscovery::discover()} pins for this provider, with
     * a test client: `client_id`, `client_secret`, `scope` and `redirect_uri` may be overridden,
     * and any other key added (`merge_userinfo`, `forced_sign_in`, ...).
     *
     * @param  array<string, mixed>  $settings
     * @return array<string, mixed>
     */
    public function serverSettings(array $settings = []): array
    {
        return [
            'issuer' => $this->issuer,
            'authorize_path' => $this->endpoint('login', '/oauth2/authorize'),
            'token_path' => $this->endpoint('token', '/oauth2/token'),
            'jwks_path' => $this->endpoint('keys', '/jwks'),
            'claims_source' => AuthorizationServer::CLAIMS_ID_TOKEN,
            'id_token_signing_alg_values' => ['RS256'],
            'authorization_response_iss' => AuthorizationServer::ISS_REQUIRED,
            'identity_path' => $this->endpoint('userinfo', '/userinfo'),
            'client_id' => self::CLIENT_ID,
            'client_secret' => self::CLIENT_SECRET,
            'scope' => 'openid email profile',
            'redirect_uri' => rtrim((string) config('app.url'), '/').'/oauth/openid/callback',
            ...$settings,
        ];
    }

    /** @return array<string, mixed> the document served at `/.well-known/openid-configuration` */
    public function discoveryDocument(): array
    {
        return [
            'issuer' => $this->issuer,
            'authorization_endpoint' => $this->endpoint('login', '/oauth2/authorize'),
            'token_endpoint' => $this->endpoint('token', '/oauth2/token'),
            'jwks_uri' => $this->endpoint('keys', '/jwks'),
            'userinfo_endpoint' => $this->endpoint('userinfo', '/userinfo'),
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
        ];
    }

    /**
     * Approve an authorization request, given the URL the client redirected to, and return the
     * callback query (`code`, `state`, `iss`).
     *
     * @param  array<string, mixed>  $claims  `id_token` claim overrides; a null value removes the claim
     * @param  array<string, mixed>  $headers  `id_token` header overrides, e.g. `['kid' => 'unknown']`
     * @param  array<string, mixed>  $userinfo  userinfo overrides; a null value removes the claim
     * @param  (callable(string $idToken): string)|null  $tamper  replaces the signed token, to test a refusal
     * @return array{code: string, state: string, iss: string}
     */
    public function authorize(string $authorizationUrl, array $claims = [], array $headers = [], array $userinfo = [], ?callable $tamper = null): array
    {
        parse_str((string) parse_url($authorizationUrl, PHP_URL_QUERY), $query);
        foreach (['client_id', 'redirect_uri', 'state', 'code_challenge'] as $required) {
            if (! is_string($query[$required] ?? null)) {
                throw new LogicException("The authorization request has no {$required}.");
            }
        }
        if (($query['code_challenge_method'] ?? null) !== 'S256') {
            throw new LogicException('The authorization request does not use S256 PKCE.');
        }

        $now = now()->timestamp;
        $code = Str::random(32);
        $this->codes[$code] = [
            'client_id' => $query['client_id'],
            'redirect_uri' => $query['redirect_uri'],
            'challenge' => $query['code_challenge'],
            'claims' => self::without([
                'iss' => $this->issuer,
                'sub' => 'openid-subject-1',
                'aud' => $query['client_id'],
                'iat' => $now,
                'exp' => $now + 300,
                'auth_time' => $now,
                'nonce' => is_string($query['nonce'] ?? null) ? $query['nonce'] : null,
                'name' => 'Synthetic Person',
                'email' => 'person@example.test',
                'email_verified' => true,
                ...$claims,
            ]),
            'headers' => $headers,
            'userinfo' => $userinfo,
            'tamper' => $tamper,
        ];

        return ['code' => $code, 'state' => $query['state'], 'iss' => $this->issuer];
    }

    /**
     * An `id_token` signed with the current key.
     *
     * @param  array<string, mixed>  $claims  the claims, as given
     * @param  array<string, mixed>  $headers  header overrides; a null value removes the header
     */
    public function idToken(array $claims, array $headers = []): string
    {
        $header = self::without(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $this->jwk['kid'], ...$headers]);
        $input = self::base64Url(json_encode($header, JSON_THROW_ON_ERROR)).'.'.self::base64Url(json_encode($claims, JSON_THROW_ON_ERROR));
        if (! openssl_sign($input, $signature, $this->key, OPENSSL_ALGO_SHA256)) {
            throw new LogicException('The test issuer could not sign.');
        }

        return $input.'.'.self::base64Url($signature);
    }

    /** Publish a new key, under a new key ID, in place of the current one. */
    public function rotateKey(): void
    {
        $this->useKey(self::newKey());
    }

    /** The key ID tokens are signed under now. */
    public function keyId(): string
    {
        return $this->jwk['kid'];
    }

    /** How many times the key set has been fetched. */
    public function keySetRequests(): int
    {
        return $this->keySetRequests;
    }

    private function token(ClientRequest $request): mixed
    {
        $code = $request['code'] ?? null;
        $grant = is_string($code) ? ($this->codes[$code] ?? null) : null;
        unset($this->codes[(string) $code]);
        $verifier = $request['code_verifier'] ?? null;

        if ($grant === null || ($request['grant_type'] ?? null) !== 'authorization_code'
            || ($request['client_id'] ?? null) !== $grant['client_id']
            || ($request['redirect_uri'] ?? null) !== $grant['redirect_uri']
            || ! is_string($verifier) || self::base64Url(hash('sha256', $verifier, true)) !== $grant['challenge']) {
            return Http::response(['error' => 'invalid_grant'], 400);
        }

        $idToken = $this->idToken($grant['claims'], $grant['headers']);
        if ($grant['tamper'] !== null) {
            $idToken = ($grant['tamper'])($idToken);
        }

        $accessToken = 'openid-access-'.Str::random(24);
        $this->userinfo[$accessToken] = self::without([
            'sub' => $grant['claims']['sub'] ?? null,
            'name' => $grant['claims']['name'] ?? null,
            'email' => $grant['claims']['email'] ?? null,
            'email_verified' => $grant['claims']['email_verified'] ?? null,
            ...$grant['userinfo'],
        ]);

        return Http::response(['token_type' => 'Bearer', 'access_token' => $accessToken, 'expires_in' => 3600, 'id_token' => $idToken]);
    }

    private function userinfoResponse(ClientRequest $request): mixed
    {
        $authorization = $request->header('Authorization')[0] ?? '';
        $claims = str_starts_with($authorization, 'Bearer ') ? ($this->userinfo[substr($authorization, 7)] ?? null) : null;

        return $claims === null ? Http::response(['error' => 'invalid_token'], 401) : Http::response($claims);
    }

    /** An endpoint on its own host, as providers spread them: `https://{$subdomain}.{issuer host}{$path}`. */
    private function endpoint(string $subdomain, string $path): string
    {
        return 'https://'.$subdomain.'.'.parse_url($this->issuer, PHP_URL_HOST).$path;
    }

    private function useKey(OpenSSLAsymmetricKey $key): void
    {
        $details = openssl_pkey_get_details($key) ?: throw new LogicException('The test issuer has no key.');
        $members = ['e' => self::base64Url($details['rsa']['e']), 'kty' => 'RSA', 'n' => self::base64Url($details['rsa']['n'])];
        // RFC 7638 thumbprint: the required members in lexical order.
        $kid = self::base64Url(hash('sha256', json_encode($members, JSON_THROW_ON_ERROR), true));
        $this->key = $key;
        $this->jwk = [...$members, 'kid' => $kid, 'alg' => 'RS256', 'use' => 'sig'];
    }

    private static function newKey(): OpenSSLAsymmetricKey
    {
        return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA])
            ?: throw new LogicException('The test issuer could not generate a key.');
    }

    /**
     * @param  array<string, mixed>  $values
     * @return array<string, mixed>
     */
    private static function without(array $values): array
    {
        return array_filter($values, static fn (mixed $value): bool => $value !== null);
    }

    private static function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
