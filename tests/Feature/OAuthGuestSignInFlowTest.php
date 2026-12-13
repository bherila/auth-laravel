<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Client\GuestFlowBinding;
use BWH\Auth\OAuth\FederatedIdentity;
use BWH\Auth\OAuth\OAuthCallbackFailure;
use BWH\Auth\OAuth\OAuthCallbackRejected;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\OAuthTokenRequestFailed;
use BWH\Auth\Tests\TestCase;
use Illuminate\Auth\GenericUser;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use LogicException;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Throwable;

/**
 * Federated sign-in: a guest starts a flow at a named authorization server, bound to a random
 * value in their browser's session, and only a guest in that browser can complete it.
 */
class OAuthGuestSignInFlowTest extends TestCase
{
    private const string NORTH = 'https://north.example.test';

    private const string SOUTH = 'https://south.example.test';

    private const string BINDING = 'oauth.guest_flow_binding';

    protected function setUp(): void
    {
        parent::setUp();
        config([
            'cache.default' => 'array',
            'cache.stores.pending' => ['driver' => 'array', 'serialize' => true],
            'bherila-auth.oauth_client.pending_flow_cache_store' => 'pending',
            'bherila-auth.oauth_client.servers' => [
                'north' => $this->server('north', self::NORTH),
                'south' => $this->server('south', self::SOUTH),
            ],
        ]);
        Http::fake([
            self::NORTH.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'north-access', 'refresh_token' => 'north-refresh']),
            self::NORTH.'/api/oauth/user' => Http::response(['sub' => 'north-subject-1', 'name' => 'Synthetic Person', 'email' => 'Person@Example.Test', 'email_verified' => true]),
            self::SOUTH.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'south-access']),
            self::SOUTH.'/api/oauth/user' => Http::response(['sub' => 'south-subject-9', 'name' => 'Other Person', 'email' => 'other@example.test']),
        ]);
    }

    public function test_a_guest_completes_the_flow_in_the_browser_that_started_it(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');

        $this->assertSame('north-at-client', $query['client_id']);
        $this->assertSame('https://client.example.test/sign-in/north/callback', $query['redirect_uri']);
        $this->assertSame('S256', $query['code_challenge_method']);

        $signIn = $this->complete($browser, 'north', $query['state']);

        $this->assertSame('north', $signIn->server);
        $this->assertSame(self::NORTH, $signIn->issuer);
        $this->assertSame('north', $signIn->identity->provider);
        $this->assertSame('north-subject-1', $signIn->identity->subject);
        $this->assertSame('Synthetic Person', $signIn->identity->name);
        $this->assertSame('person@example.test', $signIn->identity->email);
        $this->assertTrue($signIn->identity->emailVerifiedNative);
        $this->assertNull($signIn->tokens, 'Upstream tokens are returned only on request.');
        Http::assertSent(fn (ClientRequest $request): bool => $request->url() === self::NORTH.'/oauth/token'
            && $request['code'] === 'synthetic-code'
            && rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '=') === $query['code_challenge']);
    }

    public function test_routed_through_the_web_middleware_a_sign_in_survives_regeneration_and_not_a_new_session(): void
    {
        Route::middleware('web')->group(function (): void {
            Route::get('/sign-in/north', fn (Request $request, OAuthClient $oauth) => $oauth->forServer('north')->redirectForSignIn($request));
            Route::get('/sign-in/north/callback', function (Request $request, OAuthClient $oauth) {
                try {
                    $signIn = $oauth->forServer('north')->signInFromCallback($request);
                } catch (OAuthCallbackRejected $rejected) {
                    return response()->json(['rejected' => $rejected->reason->value], 403);
                }
                // What an application does at sign-in; the test stays a guest to answer the second tab.
                $request->session()->regenerate();

                return response()->json(['issuer' => $signIn->issuer, 'subject' => $signIn->identity->subject]);
            });
        });
        $state = function (): string {
            parse_str((string) parse_url((string) $this->get('/sign-in/north')->assertRedirect()->headers->get('Location'), PHP_URL_QUERY), $query);

            return $query['state'];
        };
        $respond = fn (string $state) => $this->get('/sign-in/north/callback?'.http_build_query(['state' => $state, 'code' => 'synthetic-code', 'iss' => self::NORTH]));

        [$first, $second, $third] = [$state(), $state(), $state()];
        $respond($first)->assertOk()->assertExactJson(['issuer' => self::NORTH, 'subject' => 'north-subject-1']);
        $respond($second)->assertOk();
        $respond($first)->assertForbidden()->assertExactJson(['rejected' => 'state_mismatch']);

        $this->flushSession();
        $respond($third)->assertForbidden()->assertExactJson(['rejected' => 'browser_mismatch']);
        $this->actingAs(new GenericUser(['id' => 7]));
        $this->get('/sign-in/north')->assertForbidden();
    }

    public function test_upstream_tokens_are_returned_only_when_asked_for(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');

        $signIn = $this->complete($browser, 'north', $query['state'], withTokens: true);

        $this->assertSame('north-access', $signIn->tokens?->accessToken);
        $this->assertSame('north-refresh', $signIn->tokens?->refreshToken);
        $dump = print_r($signIn, true);
        $this->assertStringNotContainsString('north-access', $dump);
        $this->assertStringNotContainsString('north-refresh', $dump);
    }

    public function test_the_binding_survives_session_id_regeneration(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        $before = $browser->getId();
        $browser->regenerate(true);
        $this->assertNotSame($before, $browser->getId());

        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $query['state'])->identity->subject);
    }

    public function test_invalidating_the_session_ends_its_pending_flows(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        $browser->invalidate();

        $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => $this->complete($browser, 'north', $query['state']));
        Http::assertNothingSent();
    }

    public function test_a_callback_from_another_browser_is_refused_and_spends_the_flow(): void
    {
        $victim = $this->browser();
        $attacker = $this->browser();
        // The attacker starts a flow, signs in upstream as themselves and hands the victim the response.
        $query = $this->start($attacker, 'north');
        // A victim who has their own binding (an earlier start) is refused like one with none.
        $this->start($victim, 'south');

        $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => $this->complete($victim, 'north', $query['state']));
        $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => $this->complete($this->browser(), 'north', $this->start($attacker, 'north')['state']));
        // Refusal consumed it: the browser that started it cannot use it either.
        $this->assertRejected(OAuthCallbackFailure::StateMismatch, fn () => $this->complete($attacker, 'north', $query['state']));
        Http::assertNothingSent();
    }

    public function test_a_binding_value_copied_into_another_session_key_or_altered_does_not_match(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        $browser->put(self::BINDING, strrev((string) $browser->get(self::BINDING)));

        $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => $this->complete($browser, 'north', $query['state']));
        Http::assertNothingSent();
    }

    public function test_state_is_single_use(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        $this->complete($browser, 'north', $query['state']);
        Http::assertSentCount(2);

        $this->assertRejected(OAuthCallbackFailure::StateMismatch, fn () => $this->complete($browser, 'north', $query['state']));
        $this->assertRejected(OAuthCallbackFailure::StateMismatch, fn () => $this->complete($browser, 'north', 'never-issued'));
        Http::assertSentCount(2);
    }

    public function test_an_expired_flow_is_refused(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_ttl' => 120]);
        $browser = $this->browser();
        $fresh = $this->start($browser, 'north');
        $this->travel(119)->seconds();
        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $fresh['state'])->identity->subject);

        $stale = $this->start($browser, 'north');
        $this->travel(121)->seconds();
        try {
            $this->complete($browser, 'north', $stale['state']);
            $this->fail('An expired flow was accepted.');
        } catch (OAuthCallbackRejected $rejected) {
            $this->assertContains($rejected->reason, [OAuthCallbackFailure::Expired, OAuthCallbackFailure::StateMismatch]);
        }
        Http::assertSentCount(2);
    }

    public function test_a_guest_flow_expires_on_its_own_shorter_lifetime_by_default(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        // Inside pending_flow_ttl (1800), outside guest_flow_ttl (600).
        $this->travel(601)->seconds();

        try {
            $this->complete($browser, 'north', $query['state']);
            $this->fail('A guest flow outlived guest_flow_ttl.');
        } catch (OAuthCallbackRejected $rejected) {
            $this->assertContains($rejected->reason, [OAuthCallbackFailure::Expired, OAuthCallbackFailure::StateMismatch]);
        }
        Http::assertNothingSent();
    }

    public function test_the_stored_start_time_is_checked_even_if_the_cache_entry_outlives_it(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        $key = 'bherila-auth:oauth-client:pending-flow:'.hash('sha256', $query['state']);
        $binding = Cache::store('pending')->get($key);
        $binding['started_at'] -= 601;
        Cache::store('pending')->put($key, $binding, 600);

        $this->assertRejected(OAuthCallbackFailure::Expired, fn () => $this->complete($browser, 'north', $query['state']));
        Http::assertNothingSent();
    }

    public function test_a_guest_flow_is_not_completed_by_a_signed_in_person(): void
    {
        $browser = $this->browser();

        $query = $this->start($browser, 'north');
        $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => $this->complete($browser, 'north', $query['state'], user: 7));

        // Nor through the connect methods, signed in or not.
        foreach ([7, null] as $user) {
            foreach (['tokensFromCallback', 'identityFromCallback'] as $method) {
                $query = $this->start($browser, 'north');
                $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => app(OAuthClient::class)->forServer('north')
                    ->{$method}($this->callbackRequest($browser, 'north', $query['state'], $user)));
            }
        }
        Http::assertNothingSent();
    }

    public function test_a_connect_flow_is_not_completed_as_a_guest_sign_in(): void
    {
        $browser = $this->browser();
        // The same browser also holds a guest binding, which must not help.
        $this->start($browser, 'south');

        foreach ([null, 7, 8] as $user) {
            $query = $this->startConnect($browser, 'north', 7);
            $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => $this->complete($browser, 'north', $query['state'], user: $user));
        }

        // The connect flow itself is unchanged: same person completes, another does not.
        $query = $this->startConnect($browser, 'north', 7);
        $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => app(OAuthClient::class)->forServer('north')
            ->tokensFromCallback($this->callbackRequest($browser, 'north', $query['state'], 8)));
        Http::assertNothingSent();
        $query = $this->startConnect($browser, 'north', 7);
        $this->assertSame('north-access', app(OAuthClient::class)->forServer('north')
            ->tokensFromCallback($this->callbackRequest($browser, 'north', $query['state'], 7))->accessToken);
    }

    public function test_only_a_guest_may_start_a_sign_in_flow_and_connect_still_needs_a_person(): void
    {
        $browser = $this->browser();

        $this->assertHttp(403, fn () => $this->start($browser, 'north', user: 7));
        $this->assertFalse($browser->has(self::BINDING));
        $this->assertHttp(403, fn () => $this->startConnect($browser, 'north', null));
        Http::assertNothingSent();
    }

    public function test_the_sign_in_providers_own_client_has_no_guest_mode(): void
    {
        $request = Request::create('https://client.example.test/login');
        $request->setLaravelSession($this->browser());
        config(['bherila-auth.oauth_client.client_id' => 'sign-in-client', 'bherila-auth.oauth_client.client_secret' => 'sign-in-secret']);

        foreach (['redirectForSignIn', 'signInFromCallback'] as $method) {
            try {
                app(OAuthClient::class)->{$method}($request);
                $this->fail('The default client accepted a guest sign-in call.');
            } catch (LogicException $refused) {
                $this->assertStringContainsString('named authorization servers', $refused->getMessage());
            }
        }
    }

    public function test_overlapping_first_starts_in_one_session_share_a_binding(): void
    {
        // Two requests in one session, neither yet holding a binding, each start a flow from
        // its own snapshot of the session. Only one snapshot's save can land; the other
        // tab's flow must still complete.
        $firstTab = $this->browser();
        $secondTab = new Store('synthetic-session', new ArraySessionHandler(120), $firstTab->getId());
        $secondTab->start();
        $secondTab->put('unrelated', 'synthetic-value');

        $north = $this->start($firstTab, 'north');
        $south = $this->start($secondTab, 'south');
        $this->assertSame($firstTab->get(GuestFlowBinding::SESSION_KEY), $secondTab->get(GuestFlowBinding::SESSION_KEY));

        // Whichever save landed, both flows complete from it.
        $this->assertSame('north-subject-1', $this->complete($secondTab, 'north', $north['state'])->identity->subject);
        $this->assertSame('south-subject-9', $this->complete($secondTab, 'south', $south['state'])->identity->subject);
    }

    public function test_a_different_session_derives_a_different_binding(): void
    {
        $one = $this->browser();
        $two = $this->browser();
        $this->start($one, 'north');
        $this->start($two, 'north');

        $this->assertNotSame($one->get(GuestFlowBinding::SESSION_KEY), $two->get(GuestFlowBinding::SESSION_KEY));
    }

    public function test_two_tabs_run_flows_to_different_servers_at_once(): void
    {
        $browser = $this->browser();
        $north = $this->start($browser, 'north');
        $south = $this->start($browser, 'south');
        $again = $this->start($browser, 'north');

        // Answered out of order; none overwrites another.
        $this->assertSame('south-subject-9', $this->complete($browser, 'south', $south['state'])->identity->subject);
        $this->assertSame(self::SOUTH, $this->complete($browser, 'south', $this->start($browser, 'south')['state'])->issuer);
        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $again['state'])->identity->subject);
        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $north['state'])->identity->subject);
        // One binding value serves them all, and no flow material is in the session.
        $this->assertSame(['guest_flow_binding'], array_keys($browser->get('oauth')));
        $this->assertSame(['_token', 'unrelated', 'oauth'], array_keys($browser->all()));
    }

    public function test_a_response_for_one_server_is_refused_at_anothers_callback(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');

        $this->assertRejected(OAuthCallbackFailure::ServerMismatch, fn () => $this->complete($browser, 'south', $query['state'], issuer: self::SOUTH));
        // And at a route that is not the server's own callback.
        $query = $this->start($browser, 'north');
        $elsewhere = $this->callbackRequest($browser, 'north', $query['state'], path: '/sign-in/elsewhere');
        $this->assertRejected(OAuthCallbackFailure::CallbackMismatch, fn () => app(OAuthClient::class)->forServer('north')->signInFromCallback($elsewhere));
        Http::assertNothingSent();
    }

    public function test_the_issuer_is_still_enforced_for_guest_flows(): void
    {
        $browser = $this->browser();

        $query = $this->start($browser, 'north');
        $this->assertRejected(OAuthCallbackFailure::IssuerMismatch, fn () => $this->complete($browser, 'north', $query['state'], issuer: self::SOUTH));

        $query = $this->start($browser, 'north');
        $this->assertRejected(OAuthCallbackFailure::IssuerMismatch, fn () => $this->complete($browser, 'north', $query['state'], issuer: self::NORTH.'/'));

        $query = $this->start($browser, 'north');
        $this->assertRejected(OAuthCallbackFailure::IssuerMissing, fn () => $this->complete($browser, 'north', $query['state'], issuer: null));

        // Sent twice, with the expected value last (the one a parser would keep).
        $query = $this->start($browser, 'north');
        $twice = $this->callbackRequest($browser, 'north', $query['state']);
        $twice->server->set('QUERY_STRING', http_build_query(['state' => $query['state'], 'code' => 'synthetic-code'])
            .'&iss='.urlencode(self::SOUTH).'&iss='.urlencode(self::NORTH));
        $this->assertRejected(OAuthCallbackFailure::IssuerMismatch, fn () => app(OAuthClient::class)->forServer('north')->signInFromCallback($twice));

        // An error response naming another issuer is not reported as that server's denial.
        $query = $this->start($browser, 'north');
        $denied = $this->callbackRequest($browser, 'north', $query['state'], issuer: self::SOUTH, extra: ['error' => 'access_denied'], code: null);
        $this->assertRejected(OAuthCallbackFailure::IssuerMismatch, fn () => app(OAuthClient::class)->forServer('north')->signInFromCallback($denied));

        $query = $this->start($browser, 'north');
        $denied = $this->callbackRequest($browser, 'north', $query['state'], extra: ['error' => 'access_denied'], code: null);
        $rejected = $this->assertRejected(OAuthCallbackFailure::AuthorizationDenied, fn () => app(OAuthClient::class)->forServer('north')->signInFromCallback($denied));
        $this->assertSame('access_denied', $rejected->providerError);
        Http::assertNothingSent();
    }

    public function test_an_advertised_issuer_parameter_is_required_and_unreadable_metadata_fails_closed(): void
    {
        config(['bherila-auth.oauth_client.servers.south.authorization_response_iss' => 'advertised']);
        Http::fake([self::SOUTH.'/.well-known/oauth-authorization-server' => Http::sequence()
            ->push(['issuer' => self::SOUTH, 'authorization_response_iss_parameter_supported' => true])]);
        $browser = $this->browser();

        $query = $this->start($browser, 'south');
        $this->assertRejected(OAuthCallbackFailure::IssuerMissing, fn () => $this->complete($browser, 'south', $query['state'], issuer: null));

        config(['bherila-auth.oauth_client.servers.north.authorization_response_iss' => 'advertised']);
        Http::fake([self::NORTH.'/.well-known/oauth-authorization-server' => Http::response([], 500)]);
        $this->assertHttp(503, fn () => $this->start($browser, 'north'));
    }

    public function test_the_applications_own_authorization_request_never_reaches_the_upstream(): void
    {
        $browser = $this->browser();
        $request = Request::create('https://client.example.test/sign-in/north', 'GET', [
            'state' => 'outer-state', 'code_challenge' => 'outer-challenge', 'nonce' => 'outer-nonce',
            'redirect_uri' => 'https://attacker.example.test/cb', 'client_id' => 'outer-client', 'return' => 'https://attacker.example.test/',
        ]);
        $request->setLaravelSession($browser);
        $location = app(OAuthClient::class)->forServer('north')->redirectForSignIn($request)->getTargetUrl();
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        $this->assertStringStartsWith(self::NORTH.'/oauth/authorize?', $location);
        foreach (['outer-state', 'outer-challenge', 'outer-nonce', 'outer-client', 'attacker.example.test'] as $outer) {
            $this->assertStringNotContainsString($outer, $location);
        }
        $this->assertSame(['client_id', 'redirect_uri', 'response_type', 'scope', 'state', 'code_challenge', 'code_challenge_method'], array_keys($query));
    }

    public function test_each_browser_has_its_own_quota_across_servers_and_completion_frees_a_slot(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_max_active' => 3, 'bherila-auth.oauth_client.pending_flow_max_active' => 1]);
        $browser = $this->browser();
        $states = [
            $this->start($browser, 'north')['state'],
            $this->start($browser, 'south')['state'],
            $this->start($browser, 'north')['state'],
        ];

        $full = $this->assertHttp(429, fn () => $this->start($browser, 'south'));
        $this->assertSame('600', $full->getHeaders()['Retry-After']);
        // Nothing was evicted to make room, and another browser is unaffected.
        $this->start($this->browser(), 'north');
        $this->complete($browser, 'north', $states[2]);
        $this->start($browser, 'south');
        $this->assertHttp(429, fn () => $this->start($browser, 'north'));
        $this->assertSame('south-subject-9', $this->complete($browser, 'south', $states[1])->identity->subject);
        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $states[0])->identity->subject);
    }

    public function test_a_guest_quota_is_separate_from_a_persons_connect_quota(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_max_active' => 1, 'bherila-auth.oauth_client.pending_flow_max_active' => 1]);
        $browser = $this->browser();

        $this->start($browser, 'north');
        $this->startConnect($browser, 'north', 7);
        $this->assertHttp(429, fn () => $this->start($browser, 'north'));
        $this->assertHttp(429, fn () => $this->startConnect($browser, 'north', 7));
    }

    public function test_expired_flows_stop_counting_against_the_browser(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_max_active' => 1]);
        $browser = $this->browser();
        $this->start($browser, 'north');
        $this->assertHttp(429, fn () => $this->start($browser, 'north'));
        $this->travel(601)->seconds();

        $this->assertArrayHasKey('state', $this->start($browser, 'north'));
    }

    public function test_starts_are_throttled_per_address_whatever_the_session(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_starts_per_minute' => 3]);
        for ($i = 0; $i < 3; $i++) {
            $this->start($this->browser(), $i % 2 === 0 ? 'north' : 'south', ip: '203.0.113.7');
        }

        $refused = $this->assertHttp(429, fn () => $this->start($this->browser(), 'north', ip: '203.0.113.7'));
        $this->assertGreaterThan(0, (int) $refused->getHeaders()['Retry-After']);
        $this->assertLessThanOrEqual(60, (int) $refused->getHeaders()['Retry-After']);
        $this->assertSame('private, no-store', $refused->getHeaders()['Cache-Control']);
        // A refused start stores nothing and gives the browser no binding.
        $fresh = $this->browser();
        $this->assertHttp(429, fn () => $this->start($fresh, 'north', ip: '203.0.113.7'));
        $this->assertFalse($fresh->has(self::BINDING));

        $this->start($this->browser(), 'north', ip: '203.0.113.8');
        $this->travel(61)->seconds();
        $this->start($this->browser(), 'north', ip: '203.0.113.7');
    }

    public function test_the_address_throttle_does_not_apply_to_signed_in_connect_flows(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_starts_per_minute' => 1]);
        $this->start($this->browser(), 'north');
        $this->assertHttp(429, fn () => $this->start($this->browser(), 'north'));

        $this->assertArrayHasKey('state', $this->startConnect($this->browser(), 'north', 7));
    }

    public function test_invalid_limits_and_a_server_without_an_identity_endpoint_fail_closed_before_redirecting(): void
    {
        foreach (['guest_flow_max_active', 'guest_flow_starts_per_minute'] as $key) {
            foreach ([0, -1, '10', null] as $invalid) {
                config(['bherila-auth.oauth_client.'.$key => $invalid]);
                $this->assertHttp(503, fn () => $this->start($this->browser(), 'north'));
            }
            config(['bherila-auth.oauth_client.'.$key => 10]);
        }

        config(['bherila-auth.oauth_client.servers.north.identity_path' => null]);
        $browser = $this->browser();
        $this->assertHttp(503, fn () => $this->start($browser, 'north'));
        $this->assertFalse($browser->has(self::BINDING));
    }

    public function test_missing_settings_use_the_defaults_when_an_application_replaces_the_whole_block(): void
    {
        config(['bherila-auth.oauth_client' => [
            'pending_flow_cache_store' => 'pending',
            'servers' => ['north' => $this->server('north', self::NORTH)],
        ]]);
        $browser = $this->browser();
        for ($i = 0; $i < 10; $i++) {
            $query = $this->start($browser, 'north');
        }

        $this->assertHttp(429, fn () => $this->start($browser, 'north'));
        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $query['state'])->identity->subject);
    }

    public function test_only_a_digest_of_the_binding_is_cached_and_the_session_holds_no_flow_material(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north');
        $value = $browser->get(self::BINDING);
        $entry = Cache::store('pending')->get('bherila-auth:oauth-client:pending-flow:'.hash('sha256', $query['state']));

        $this->assertMatchesRegularExpression('/\A[A-Za-z0-9]{64}\z/', $value);
        $this->assertSame(hash('sha256', $value), $entry['guest']);
        $this->assertNull($entry['user']);
        $this->assertNull($entry['identity_namespace']);
        $this->assertStringNotContainsString($value, serialize($entry));
        $this->assertStringNotContainsString($browser->getId(), serialize($entry));
        $this->assertStringNotContainsString($query['state'], serialize($browser->all()));
        $this->assertStringNotContainsString($entry['verifier'], serialize($browser->all()));
        $this->assertSame($entry['started_at'] + 600, $entry['expires_at']);
    }

    public function test_a_tampered_cache_entry_cannot_authorize_a_callback(): void
    {
        $browser = $this->browser();
        foreach ([['guest' => 'not-a-digest'], ['user' => '7'], ['guest' => null]] as $change) {
            $query = $this->start($browser, 'north');
            $key = 'bherila-auth:oauth-client:pending-flow:'.hash('sha256', $query['state']);
            Cache::store('pending')->put($key, [...Cache::store('pending')->get($key), ...$change], 600);

            foreach ([null, 7] as $user) {
                try {
                    $this->complete($browser, 'north', $query['state'], user: $user);
                    $this->fail('A malformed guest binding completed a sign-in.');
                } catch (OAuthCallbackRejected $rejected) {
                    $this->assertContains($rejected->reason, [OAuthCallbackFailure::StateMismatch, OAuthCallbackFailure::UserMismatch]);
                }
            }
        }
        Http::assertNothingSent();
    }

    public function test_nothing_secret_is_logged_or_carried_by_a_refusal(): void
    {
        Log::spy();
        $previous = ini_set('zend.exception_ignore_args', '0');
        try {
            $browser = $this->browser();
            $query = $this->start($browser, 'north');
            $value = (string) $browser->get(self::BINDING);
            $entry = Cache::store('pending')->get('bherila-auth:oauth-client:pending-flow:'.hash('sha256', $query['state']));
            $secrets = ['north-secret', 'one-time-code', $entry['verifier'], $value, 'north-access', 'north-refresh'];

            $rejected = $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => app(OAuthClient::class)->forServer('north')
                ->signInFromCallback($this->callbackRequest($this->browser(), 'north', $query['state'], code: 'one-time-code')));
            $this->assertSame('The OAuth response could not be verified.', $rejected->getMessage());
            $this->assertFailureAvoids($rejected, [...$secrets, $query['state']], withTrace: false);

            // A token endpoint that answers without a token, then an identity endpoint that fails.
            Http::swap(new Factory);
            Http::fake([
                self::NORTH.'/oauth/token' => Http::sequence()
                    ->push(['token_type' => 'Bearer'])
                    ->push(['token_type' => 'Bearer', 'access_token' => 'north-access', 'refresh_token' => 'north-refresh']),
                self::NORTH.'/api/oauth/user' => Http::response(['sub' => 'north-subject-1', 'raw_claim' => 'raw-claim-value'], 200),
            ]);
            $query = $this->start($browser, 'north');
            try {
                app(OAuthClient::class)->forServer('north')->signInFromCallback($this->callbackRequest($browser, 'north', $query['state'], code: 'one-time-code'));
                $this->fail('A token response without a token was accepted.');
            } catch (OAuthTokenRequestFailed $failed) {
                $this->assertFailureAvoids($failed, $secrets, withTrace: true);
            }

            $query = $this->start($browser, 'north');
            try {
                app(OAuthClient::class)->forServer('north')->signInFromCallback($this->callbackRequest($browser, 'north', $query['state'], code: 'one-time-code'));
                $this->fail('An identity without a name or email was accepted.');
            } catch (HttpException $failed) {
                $this->assertSame(502, $failed->getStatusCode());
                $this->assertFailureAvoids($failed, [...$secrets, 'raw-claim-value', 'north-subject-1'], withTrace: false);
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $previous);
        }
        Log::shouldNotHaveReceived('log');
        foreach (['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'] as $level) {
            Log::shouldNotHaveReceived($level);
        }
    }

    /** @param  list<string>  $secrets */
    private function assertFailureAvoids(Throwable $failure, array $secrets, bool $withTrace): void
    {
        $strings = [$failure->getMessage()];
        if ($failure instanceof HttpException) {
            $strings = [...$strings, ...array_map(strval(...), array_values($failure->getHeaders()))];
        }
        $collect = function (mixed $value, int $depth) use (&$collect, &$strings): void {
            if (is_string($value)) {
                $strings[] = $value;
            } elseif (is_array($value) && $depth < 6) {
                foreach ($value as $item) {
                    $collect($item, $depth + 1);
                }
            }
        };
        $frames = 0;
        foreach ($withTrace ? $failure->getTrace() : [] as $frame) {
            // This test's own helpers are handed the values on purpose.
            if (array_key_exists('args', $frame) && ($frame['class'] ?? null) !== self::class) {
                $frames++;
                $collect($frame['args'], 0);
            }
        }
        if ($withTrace) {
            $this->assertGreaterThan(0, $frames, 'Arguments were not recorded; the check proves nothing.');
        }
        foreach ($secrets as $secret) {
            foreach ($strings as $string) {
                $this->assertStringNotContainsString($secret, $string);
            }
        }
    }

    /** @return array<string, string> */
    private function server(string $name, string $issuer): array
    {
        return [
            'issuer' => $issuer,
            'client_id' => $name.'-at-client',
            'client_secret' => $name.'-secret',
            'redirect_uri' => "https://client.example.test/sign-in/{$name}/callback",
            'scope' => 'identity:read',
            'identity_path' => '/api/oauth/user',
            'authorization_response_iss' => 'required',
        ];
    }

    /** A browser: its own session, as its cookie would select. */
    private function browser(): Store
    {
        $session = new Store('synthetic-session', new ArraySessionHandler(120));
        $session->start();
        $session->put('unrelated', 'synthetic-value');

        return $session;
    }

    private function request(Store $browser, string $uri, ?int $user, string $ip = '198.51.100.4', array $query = []): Request
    {
        $request = Request::create($uri, 'GET', $query, server: ['REMOTE_ADDR' => $ip]);
        $request->setLaravelSession($browser);
        $request->setUserResolver(fn (): ?GenericUser => $user === null ? null : new GenericUser(['id' => $user]));

        return $request;
    }

    /** @return array<string, string> */
    private function start(Store $browser, string $server, ?int $user = null, string $ip = '198.51.100.4'): array
    {
        $response = app(OAuthClient::class)->forServer($server)
            ->redirectForSignIn($this->request($browser, "https://client.example.test/sign-in/{$server}", $user, $ip));
        parse_str((string) parse_url($response->getTargetUrl(), PHP_URL_QUERY), $query);

        return $query;
    }

    /** @return array<string, string> */
    private function startConnect(Store $browser, string $server, ?int $user): array
    {
        $response = app(OAuthClient::class)->forServer($server)
            ->redirect($this->request($browser, "https://client.example.test/sign-in/{$server}", $user));
        parse_str((string) parse_url($response->getTargetUrl(), PHP_URL_QUERY), $query);

        return $query;
    }

    /** @param  array<string, string>  $extra */
    private function callbackRequest(
        Store $browser,
        string $server,
        string $state,
        ?int $user = null,
        ?string $issuer = '',
        array $extra = [],
        ?string $code = 'synthetic-code',
        ?string $path = null,
    ): Request {
        $issuer = $issuer === '' ? ($server === 'north' ? self::NORTH : self::SOUTH) : $issuer;

        return $this->request($browser, 'https://client.example.test'.($path ?? "/sign-in/{$server}/callback"), $user, query: array_filter(
            ['state' => $state, 'code' => $code, 'iss' => $issuer, ...$extra],
            static fn (?string $value): bool => $value !== null,
        ));
    }

    private function complete(Store $browser, string $server, string $state, ?int $user = null, ?string $issuer = '', bool $withTokens = false): FederatedIdentity
    {
        return app(OAuthClient::class)->forServer($server)
            ->signInFromCallback($this->callbackRequest($browser, $server, $state, $user, $issuer), $withTokens);
    }

    private function assertRejected(OAuthCallbackFailure $reason, callable $operation): OAuthCallbackRejected
    {
        try {
            $operation();
        } catch (OAuthCallbackRejected $rejected) {
            $this->assertSame($reason, $rejected->reason);

            return $rejected;
        }
        $this->fail("The response was accepted; expected {$reason->value}.");
    }

    private function assertHttp(int $status, callable $operation): HttpException
    {
        try {
            $operation();
        } catch (HttpException $refused) {
            $this->assertSame($status, $refused->getStatusCode());

            return $refused;
        }
        $this->fail("Expected HTTP {$status}.");
    }
}
