<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\Client\JsonWebKeySet;
use BWH\Auth\OAuth\FederatedIdentity;
use BWH\Auth\OAuth\OAuthCallbackFailure;
use BWH\Auth\OAuth\OAuthCallbackRejected;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\OpenIdDiscovery;
use BWH\Auth\OAuth\OpenIdDiscoveryFailed;
use BWH\Auth\Testing\OpenIdTestIssuer;
use BWH\Auth\Tests\TestCase;
use Illuminate\Auth\GenericUser;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * An OpenID Connect upstream: absolute endpoints on several hosts, settings pinned from
 * discovery, a `nonce` bound to the flow, and the identity read from a validated `id_token`.
 */
class OAuthOpenIdConnectTest extends TestCase
{
    private const string CALLBACK = 'https://client.example.test/sign-in/idp/callback';

    private const string AUTH_MANAGER = 'https://manager.example.test';

    private OpenIdTestIssuer $issuer;

    protected function setUp(): void
    {
        parent::setUp();
        $this->issuer = OpenIdTestIssuer::fake();
        config([
            'cache.default' => 'array',
            'cache.stores.pending' => ['driver' => 'array', 'serialize' => true],
            'bherila-auth.oauth_client.pending_flow_cache_store' => 'pending',
            'bherila-auth.oauth_client.servers' => [
                'idp' => $this->issuer->serverSettings(['redirect_uri' => self::CALLBACK]),
                // An Auth Manager upstream next to it, configured as before this feature.
                'manager' => [
                    'issuer' => self::AUTH_MANAGER,
                    'client_id' => 'manager-client',
                    'client_secret' => 'manager-secret',
                    'redirect_uri' => 'https://client.example.test/sign-in/manager/callback',
                    'scope' => 'identity:read',
                    'identity_path' => '/api/oauth/user',
                    'authorization_response_iss' => 'required',
                ],
            ],
        ]);
        Http::fake([
            self::AUTH_MANAGER.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'manager-access']),
            self::AUTH_MANAGER.'/api/oauth/user' => Http::response(['sub' => 'manager-subject-1', 'name' => 'Synthetic Person', 'email' => 'person@example.test']),
        ]);
    }

    public function test_a_guest_signs_in_with_a_validated_id_token_from_endpoints_on_other_hosts(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $query = self::parameters($url);

        $this->assertStringStartsWith('https://login.openid.example.test/oauth2/authorize?', $url);
        $this->assertSame(OpenIdTestIssuer::CLIENT_ID, $query['client_id']);
        $this->assertSame('openid email profile', $query['scope']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{43}$/', $query['nonce']);

        $signIn = $this->complete($browser, $this->issuer->authorize($url, ['email' => 'Person@Example.Test']));

        $this->assertSame('idp', $signIn->server);
        $this->assertSame(OpenIdTestIssuer::DEFAULT_ISSUER, $signIn->issuer);
        $this->assertSame('idp', $signIn->identity->provider);
        $this->assertSame('openid-subject-1', $signIn->identity->subject);
        $this->assertSame('Synthetic Person', $signIn->identity->name);
        $this->assertSame('person@example.test', $signIn->identity->email);
        $this->assertTrue($signIn->identity->emailVerifiedNative);
        $this->assertNotNull($signIn->identity->authTime);

        Http::assertSent(fn (ClientRequest $request): bool => $request->url() === 'https://token.openid.example.test/oauth2/token'
            && $request['client_secret'] === OpenIdTestIssuer::CLIENT_SECRET);
        // The claims came from the token; discovery was pinned when the provider was saved.
        Http::assertNotSent(fn (ClientRequest $request): bool => str_contains($request->url(), 'userinfo')
            || str_contains($request->url(), '.well-known'));
    }

    public function test_an_auth_manager_upstream_sends_no_nonce_and_reads_its_identity_endpoint(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser, 'manager');
        $this->assertArrayNotHasKey('nonce', self::parameters($url));
        $this->assertStringStartsWith(self::AUTH_MANAGER.'/oauth/authorize?', $url);

        $signIn = $this->complete($browser, ['state' => self::parameters($url)['state'], 'code' => 'synthetic-code', 'iss' => self::AUTH_MANAGER], 'manager');

        $this->assertSame('manager-subject-1', $signIn->identity->subject);
        $this->assertSame([], $signIn->identity->idTokenClaims);
        Http::assertNotSent(fn (ClientRequest $request): bool => str_contains($request->url(), 'jwks'));
    }

    public function test_the_nonce_is_bound_to_the_flow_that_sent_it(): void
    {
        $browser = $this->browser();
        $first = $this->start($browser);
        $second = $this->start($browser);

        // A token minted for the first request, delivered to the second.
        $callback = $this->issuer->authorize($second, ['nonce' => self::parameters($first)['nonce']]);

        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $callback));
    }

    public function test_a_wrong_or_missing_nonce_is_refused(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['nonce' => 'another-nonce'])));

        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['nonce' => null])));
    }

    public function test_a_tampered_id_token_is_refused(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $tamper = static function (string $token): string {
            [$header, $payload, $signature] = explode('.', $token);
            $claims = json_decode(base64_decode(strtr($payload, '-_', '+/')), true);
            $claims['sub'] = 'someone-else';

            return $header.'.'.rtrim(strtr(base64_encode(json_encode($claims)), '+/', '-_'), '=').'.'.$signature;
        };

        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, tamper: $tamper)));
    }

    public function test_an_id_token_for_another_audience_or_authorized_party_is_refused(): void
    {
        $browser = $this->browser();
        foreach ([
            ['aud' => 'another-client'],
            ['aud' => [OpenIdTestIssuer::CLIENT_ID, 'another-client']],
            ['aud' => null],
            ['azp' => 'another-client'],
        ] as $claims) {
            $url = $this->start($browser);
            $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, $claims)));
        }

        $url = $this->start($browser);
        $accepted = $this->complete($browser, $this->issuer->authorize($url, ['aud' => [OpenIdTestIssuer::CLIENT_ID], 'azp' => OpenIdTestIssuer::CLIENT_ID]));
        $this->assertSame('openid-subject-1', $accepted->identity->subject);
    }

    public function test_an_id_token_from_another_issuer_is_refused(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);

        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['iss' => 'https://other.example.test'])));
    }

    public function test_an_expired_or_future_id_token_is_refused_beyond_the_leeway(): void
    {
        $this->freezeTime();
        $browser = $this->browser();
        $now = now()->timestamp;

        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['exp' => $now - 61])));

        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['exp' => $now - 60])));

        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['iat' => $now + 61])));

        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, ['iat' => null])));

        // Within the default 60 seconds of leeway.
        $url = $this->start($browser);
        $this->assertSame('openid-subject-1', $this->complete($browser, $this->issuer->authorize($url, ['exp' => $now - 30]))->identity->subject);

        $url = $this->start($browser);
        $this->assertSame('openid-subject-1', $this->complete($browser, $this->issuer->authorize($url, ['exp' => $now - 59, 'iat' => $now + 60]))->identity->subject);
    }

    public function test_alg_none_and_hmac_tokens_are_refused(): void
    {
        $browser = $this->browser();
        $encode = static fn (array $value): string => rtrim(strtr(base64_encode(json_encode($value)), '+/', '-_'), '=');
        $payload = static fn (string $token): string => explode('.', $token)[1];

        foreach ([
            // Unsigned, with and without an empty signature segment.
            static fn (string $token): string => $encode(['alg' => 'none']).'.'.$payload($token).'.',
            static fn (string $token): string => $encode(['alg' => 'none', 'typ' => 'JWT']).'.'.$payload($token).'.'.explode('.', $token)[2],
            // Signed with the client secret, as if it were a key.
            static function (string $token) use ($encode, $payload): string {
                $input = $encode(['alg' => 'HS256', 'typ' => 'JWT']).'.'.$payload($token);

                return $input.'.'.rtrim(strtr(base64_encode(hash_hmac('sha256', $input, OpenIdTestIssuer::CLIENT_SECRET, true)), '+/', '-_'), '=');
            },
            // Missing altogether.
            static fn (): string => '',
        ] as $tamper) {
            $url = $this->start($browser);
            $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, tamper: $tamper)));
        }
    }

    public function test_an_unknown_key_id_is_refused_after_one_bounded_refetch(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $this->complete($browser, $this->issuer->authorize($url));
        $this->assertSame(1, $this->issuer->keySetRequests());

        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, headers: ['kid' => 'unknown-key'])));
        $this->assertSame(2, $this->issuer->keySetRequests(), 'An unknown key ID is looked up once more.');

        // Another unknown key ID within the minute is refused without asking again.
        $url = $this->start($browser);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => $this->complete($browser, $this->issuer->authorize($url, headers: ['kid' => 'another-unknown-key'])));
        $this->assertSame(2, $this->issuer->keySetRequests());

        // A known key keeps working from the cache.
        $url = $this->start($browser);
        $this->assertSame('openid-subject-1', $this->complete($browser, $this->issuer->authorize($url))->identity->subject);
        $this->assertSame(2, $this->issuer->keySetRequests());
    }

    public function test_a_rotated_key_is_picked_up_by_the_refetch(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $this->complete($browser, $this->issuer->authorize($url));
        $before = $this->issuer->keyId();

        $this->issuer->rotateKey();
        $this->assertNotSame($before, $this->issuer->keyId());

        $url = $this->start($browser);
        $this->assertSame('openid-subject-1', $this->complete($browser, $this->issuer->authorize($url))->identity->subject);
        $this->assertSame(2, $this->issuer->keySetRequests());
    }

    public function test_a_callback_uses_the_rotated_set_another_request_just_fetched(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $this->complete($browser, $this->issuer->authorize($url));
        $cacheKey = 'bherila-auth:oauth-client:jwks:'.hash('sha256', 'https://keys.openid.example.test/jwks');
        $old = Cache::get($cacheKey);
        $this->assertIsArray($old);

        // Another request refetches the rotated set and holds the minute's one refetch.
        $this->issuer->rotateKey();
        $url = $this->start($browser);
        $this->complete($browser, $this->issuer->authorize($url));
        $new = Cache::get($cacheKey);
        $this->assertNotSame($old, $new);
        $this->assertSame(2, $this->issuer->keySetRequests());

        // This one read the old set just before that, and the new one when it looks again.
        $keys = new JsonWebKeySet('https://keys.openid.example.test/jwks');
        Cache::put($cacheKey, $old, 60);
        $this->assertSame($old, $keys->keys());
        Cache::put($cacheKey, $new, 60);
        $this->assertSame($new, $keys->keys(refresh: true));
        $this->assertSame(2, $this->issuer->keySetRequests());
    }

    public function test_a_key_set_without_a_usable_key_is_an_outage_and_is_not_cached(): void
    {
        $uri = 'https://keys.openid.example.test/empty';
        Http::fake([$uri => Http::sequence()
            ->push(['keys' => []])
            ->push(['keys' => [['kty' => 'oct', 'kid' => 'unusable', 'k' => 'c3ludGhldGlj']]])]);
        config(['bherila-auth.oauth_client.servers.idp.jwks_path' => $uri]);

        foreach (['an empty set', 'a set of unusable keys'] as $case) {
            $browser = $this->browser();
            $url = $this->start($browser);
            $this->assertHttp(503, fn () => $this->complete($browser, $this->issuer->authorize($url)));
            $this->assertNull(Cache::get('bherila-auth:oauth-client:jwks:'.hash('sha256', $uri)), $case);
        }
        Http::assertSentCount(4); // Each callback: one token request, one key set request.
    }

    public function test_an_unreadable_key_set_is_an_outage_not_a_refusal(): void
    {
        Http::fake(['https://keys.openid.example.test/unavailable' => Http::response('unavailable', 503)]);
        config(['bherila-auth.oauth_client.servers.idp.jwks_path' => 'https://keys.openid.example.test/unavailable']);

        $browser = $this->browser();
        $url = $this->start($browser);
        $this->assertHttp(503, fn () => $this->complete($browser, $this->issuer->authorize($url)));
    }

    public function test_the_callback_issuer_is_checked_before_the_code_is_exchanged(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $callback = ['iss' => 'https://other.example.test'] + $this->issuer->authorize($url);
        $this->assertRejected(OAuthCallbackFailure::IssuerMismatch, fn () => $this->complete($browser, $callback));

        $url = $this->start($browser);
        $callback = $this->issuer->authorize($url);
        unset($callback['iss']);
        $this->assertRejected(OAuthCallbackFailure::IssuerMissing, fn () => $this->complete($browser, $callback));

        Http::assertNotSent(fn (ClientRequest $request): bool => str_starts_with($request->url(), 'https://token.openid.example.test/'));
    }

    public function test_the_name_falls_back_to_the_email_local_part(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        $this->assertSame('Person.Name', $this->complete($browser, $this->issuer->authorize($url, ['name' => null, 'email' => 'Person.Name@example.test']))->identity->name);

        $url = $this->start($browser);
        $this->assertSame('person', $this->complete($browser, $this->issuer->authorize($url, ['name' => '   ']))->identity->name);

        $url = $this->start($browser);
        $this->assertHttp(502, fn () => $this->complete($browser, $this->issuer->authorize($url, ['email' => null])));
    }

    public function test_userinfo_fills_what_the_id_token_left_out_and_never_changes_the_subject(): void
    {
        config(['bherila-auth.oauth_client.servers.idp.merge_userinfo' => true]);
        $browser = $this->browser();

        $url = $this->start($browser);
        $signIn = $this->complete($browser, $this->issuer->authorize(
            $url,
            ['name' => null, 'email' => null, 'email_verified' => null],
            userinfo: ['name' => 'Userinfo Name', 'email' => 'userinfo@example.test', 'email_verified' => true],
        ));
        $this->assertSame('openid-subject-1', $signIn->identity->subject);
        $this->assertSame('Userinfo Name', $signIn->identity->name);
        $this->assertSame('userinfo@example.test', $signIn->identity->email);
        $this->assertTrue($signIn->identity->emailVerifiedNative);
        Http::assertSent(fn (ClientRequest $request): bool => $request->url() === 'https://userinfo.openid.example.test/userinfo');

        // The token's claims win.
        $url = $this->start($browser);
        $signIn = $this->complete($browser, $this->issuer->authorize($url, userinfo: ['name' => 'Other', 'email' => 'other@example.test']));
        $this->assertSame('Synthetic Person', $signIn->identity->name);
        $this->assertSame('person@example.test', $signIn->identity->email);

        // A userinfo answer about someone else is refused.
        $url = $this->start($browser);
        $this->assertHttp(502, fn () => $this->complete($browser, $this->issuer->authorize($url, userinfo: ['sub' => 'someone-else'])));
    }

    public function test_the_identity_carries_the_claims_the_id_token_signed_and_nothing_userinfo_added(): void
    {
        config(['bherila-auth.oauth_client.servers.idp.merge_userinfo' => true]);
        $browser = $this->browser();
        $url = $this->start($browser);
        $identity = $this->complete($browser, $this->issuer->authorize(
            $url,
            ['tid' => 'synthetic-tenant', 'xms_edov' => true, 'email' => null, 'email_verified' => null],
            userinfo: ['email' => 'userinfo@example.test', 'email_verified' => true, 'hd' => 'unsigned.example.test'],
        ))->identity;

        $this->assertSame('synthetic-tenant', $identity->idTokenClaims['tid']);
        $this->assertTrue($identity->idTokenClaims['xms_edov']);
        $this->assertSame('openid-subject-1', $identity->idTokenClaims['sub']);
        // The identity uses the userinfo address; the signed claims do not gain it.
        $this->assertSame('userinfo@example.test', $identity->email);
        foreach (['email', 'email_verified', 'hd'] as $unsigned) {
            $this->assertArrayNotHasKey($unsigned, $identity->idTokenClaims);
        }
        $dump = print_r($identity, true);
        $this->assertStringContainsString('tid', $dump);
        $this->assertStringNotContainsString('synthetic-tenant', $dump);
    }

    public function test_a_forced_sign_in_uses_the_server_map(): void
    {
        $browser = $this->browser();
        $requirement = new AuthenticationRequirement(forceLogin: true);

        // The default is the Auth Manager spelling, and a fresh auth_time is required.
        $url = $this->startReauthentication($browser, $requirement);
        $this->assertSame('login', self::parameters($url)['prompt']);
        $this->assertArrayNotHasKey('max_age', self::parameters($url));
        $this->assertRejected(OAuthCallbackFailure::AuthenticationRequirementUnmet,
            fn () => $this->completeReauthentication($browser, $this->issuer->authorize($url, ['auth_time' => null])));

        config(['bherila-auth.oauth_client.servers.idp.forced_sign_in' => ['prompt' => 'select_account', 'max_age_zero' => true, 'require_auth_time' => true]]);
        $url = $this->startReauthentication($browser, $requirement);
        $this->assertSame('select_account', self::parameters($url)['prompt']);
        $this->assertSame('0', self::parameters($url)['max_age']);
        $this->assertSame('openid-subject-1', $this->completeReauthentication($browser, $this->issuer->authorize($url))->identity->subject);

        // A provider that never reports auth_time.
        config(['bherila-auth.oauth_client.servers.idp.forced_sign_in' => ['prompt' => null, 'require_auth_time' => false]]);
        $url = $this->startReauthentication($browser, $requirement);
        $this->assertArrayNotHasKey('prompt', self::parameters($url));
        $this->assertSame('openid-subject-1', $this->completeReauthentication($browser, $this->issuer->authorize($url, ['auth_time' => null]))->identity->subject);

        // One it does report is still checked.
        $url = $this->startReauthentication($browser, $requirement);
        $this->assertRejected(OAuthCallbackFailure::AuthenticationRequirementUnmet,
            fn () => $this->completeReauthentication($browser, $this->issuer->authorize($url, ['auth_time' => now()->timestamp - 3600])));

        // And a max_age still needs one.
        $url = $this->startReauthentication($browser, new AuthenticationRequirement(forceLogin: true, maxAge: 300));
        $this->assertRejected(OAuthCallbackFailure::AuthenticationRequirementUnmet,
            fn () => $this->completeReauthentication($browser, $this->issuer->authorize($url, ['auth_time' => null])));
    }

    public function test_a_connect_flow_validates_the_id_token_too(): void
    {
        $browser = $this->browser();
        $response = app(OAuthClient::class)->forServer('idp')->redirect($this->request($browser, 'https://client.example.test/connect/idp', 7));
        $url = $response->getTargetUrl();
        $this->assertArrayHasKey('nonce', self::parameters($url));

        $callback = $this->issuer->authorize($url, ['nonce' => 'another-nonce']);
        $this->assertRejected(OAuthCallbackFailure::IdTokenInvalid, fn () => app(OAuthClient::class)->forServer('idp')
            ->tokensFromCallback($this->request($browser, self::CALLBACK, 7, $callback)));
    }

    public function test_a_flow_started_before_the_server_changed_kind_is_refused(): void
    {
        $browser = $this->browser();
        $url = $this->start($browser);
        config(['bherila-auth.oauth_client.servers.idp.claims_source' => 'identity_path']);

        $this->assertRejected(OAuthCallbackFailure::ServerMismatch, fn () => $this->complete($browser, $this->issuer->authorize($url)));
    }

    public function test_explicit_settings_from_discovery_sign_a_guest_in(): void
    {
        $settings = OpenIdDiscovery::discover(OpenIdTestIssuer::DEFAULT_ISSUER) + [
            'client_id' => OpenIdTestIssuer::CLIENT_ID,
            'client_secret' => OpenIdTestIssuer::CLIENT_SECRET,
            'redirect_uri' => 'https://client.example.test/sign-in/saved/callback',
            'scope' => 'openid email',
        ];
        $client = fn (): OAuthClient => app(OAuthClient::class)->forServerSettings('saved', $settings);

        $browser = $this->browser();
        $url = $client()->redirectForSignIn($this->request($browser, 'https://client.example.test/sign-in/saved', null))->getTargetUrl();
        $callback = $this->issuer->authorize($url);
        $signIn = $client()->signInFromCallback($this->request($browser, 'https://client.example.test/sign-in/saved/callback', null, $callback));

        $this->assertSame('openid-subject-1', $signIn->identity->subject);
        $this->assertSame('saved', $signIn->identity->provider);
    }

    public function test_discovery_pins_the_provider_settings(): void
    {
        $settings = OpenIdDiscovery::discover(OpenIdTestIssuer::DEFAULT_ISSUER);

        $this->assertSame([
            'issuer' => OpenIdTestIssuer::DEFAULT_ISSUER,
            'authorize_path' => 'https://login.openid.example.test/oauth2/authorize',
            'token_path' => 'https://token.openid.example.test/oauth2/token',
            'jwks_path' => 'https://keys.openid.example.test/jwks',
            'claims_source' => 'id_token',
            'id_token_signing_alg_values' => ['RS256'],
            'authorization_response_iss' => 'required',
            'identity_path' => 'https://userinfo.openid.example.test/userinfo',
        ], $settings);
        $this->assertSame(array_intersect_key($this->issuer->serverSettings(), $settings), $settings);

        // Listing the method this client uses, among others, changes nothing.
        $document = ['token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post']] + $this->issuer->discoveryDocument();
        Http::swap(new Factory);
        Http::fake([OpenIdTestIssuer::DEFAULT_ISSUER.'/.well-known/openid-configuration' => Http::response($document)]);
        $this->assertSame($settings, OpenIdDiscovery::discover(OpenIdTestIssuer::DEFAULT_ISSUER));
    }

    public function test_discovery_refuses_a_document_it_cannot_trust(): void
    {
        $document = $this->issuer->discoveryDocument();
        foreach ([
            ['issuer' => 'https://other.example.test'],
            ['response_types_supported' => ['token']],
            ['code_challenge_methods_supported' => ['plain']],
            ['token_endpoint_auth_methods_supported' => ['client_secret_basic', 'private_key_jwt']],
            ['id_token_signing_alg_values_supported' => ['none', 'HS256']],
            ['token_endpoint' => 'http://token.openid.example.test/oauth2/token'],
            ['jwks_uri' => null],
        ] as $change) {
            Http::swap(new Factory);
            Http::fake([OpenIdTestIssuer::DEFAULT_ISSUER.'/.well-known/openid-configuration' => Http::response(array_filter([...$document, ...$change], static fn (mixed $value): bool => $value !== null))]);
            try {
                OpenIdDiscovery::discover(OpenIdTestIssuer::DEFAULT_ISSUER);
                $this->fail('An untrustworthy document was accepted: '.json_encode($change));
            } catch (OpenIdDiscoveryFailed) {
                $this->addToAssertionCount(1);
            }
        }

        Http::swap(new Factory);
        Http::fake([OpenIdTestIssuer::DEFAULT_ISSUER.'/*' => Http::response('', 500)]);
        $this->expectException(OpenIdDiscoveryFailed::class);
        OpenIdDiscovery::discover(OpenIdTestIssuer::DEFAULT_ISSUER);
    }

    public function test_unsafe_settings_are_a_configuration_error(): void
    {
        foreach ([
            ['scope' => 'email profile'],
            ['id_token_signing_alg_values' => ['none']],
            ['id_token_signing_alg_values' => ['HS256']],
            ['id_token_signing_alg_values' => []],
            ['id_token_leeway' => 3600],
            ['jwks_path' => null],
            ['authorize_path' => 'http://login.openid.example.test/oauth2/authorize'],
            ['authorize_path' => 'https://user:secret@login.openid.example.test/oauth2/authorize'],
            ['claims_source' => 'userinfo'],
        ] as $change) {
            config(['bherila-auth.oauth_client.servers.idp' => array_filter(
                [...$this->issuer->serverSettings(['redirect_uri' => self::CALLBACK]), ...$change],
                static fn (mixed $value): bool => $value !== null,
            )]);
            $this->assertHttp(503, fn () => $this->start($this->browser()));
        }

        config(['bherila-auth.oauth_client.servers.idp' => $this->issuer->serverSettings([
            'redirect_uri' => self::CALLBACK,
            'forced_sign_in' => ['prompt' => 'none'],
        ])]);
        $this->assertHttp(503, fn () => $this->startReauthentication($this->browser(), new AuthenticationRequirement(forceLogin: true)));
    }

    /** A browser: its own session, as its cookie would select. */
    private function browser(): Store
    {
        $session = new Store('synthetic-session', new ArraySessionHandler(120));
        $session->start();

        return $session;
    }

    /** @param  array<string, string>  $query */
    private function request(Store $browser, string $uri, ?int $user, array $query = []): Request
    {
        $request = Request::create($uri, 'GET', $query, server: ['REMOTE_ADDR' => '198.51.100.4']);
        $request->setLaravelSession($browser);
        $request->setUserResolver(fn (): ?GenericUser => $user === null ? null : new GenericUser(['id' => $user]));

        return $request;
    }

    private function start(Store $browser, string $server = 'idp'): string
    {
        return app(OAuthClient::class)->forServer($server)
            ->redirectForSignIn($this->request($browser, "https://client.example.test/sign-in/{$server}", null))
            ->getTargetUrl();
    }

    /** @param  array<string, string>  $callback */
    private function complete(Store $browser, array $callback, string $server = 'idp'): FederatedIdentity
    {
        return app(OAuthClient::class)->forServer($server)
            ->signInFromCallback($this->request($browser, "https://client.example.test/sign-in/{$server}/callback", null, $callback));
    }

    private function startReauthentication(Store $browser, AuthenticationRequirement $requirement): string
    {
        return app(OAuthClient::class)->forServer('idp')
            ->redirectForReauthentication($this->request($browser, 'https://client.example.test/sign-in/idp', 7), $requirement)
            ->getTargetUrl();
    }

    /** @param  array<string, string>  $callback */
    private function completeReauthentication(Store $browser, array $callback): FederatedIdentity
    {
        return app(OAuthClient::class)->forServer('idp')
            ->reauthenticateFromCallback($this->request($browser, self::CALLBACK, 7, $callback));
    }

    /** @return array<string, string> */
    private static function parameters(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private function assertRejected(OAuthCallbackFailure $reason, callable $operation): void
    {
        try {
            $operation();
        } catch (OAuthCallbackRejected $rejected) {
            $this->assertSame($reason, $rejected->reason);

            return;
        }
        $this->fail("The response was accepted; expected {$reason->value}.");
    }

    private function assertHttp(int $status, callable $operation): void
    {
        try {
            $operation();
        } catch (HttpException $refused) {
            $this->assertSame($status, $refused->getStatusCode());

            return;
        }
        $this->fail("Expected HTTP {$status}.");
    }
}
