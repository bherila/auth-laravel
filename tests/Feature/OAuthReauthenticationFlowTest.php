<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\FederatedIdentity;
use BWH\Auth\OAuth\IdentityNamespaceResolver;
use BWH\Auth\OAuth\OAuthCallbackFailure;
use BWH\Auth\OAuth\OAuthCallbackRejected;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\Tests\TestCase;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use LogicException;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Re-authentication: a person already signed in here signs in again at a named authorization
 * server. The flow is bound to the browser and to that person, and only that person in that
 * browser can complete it, through its own callback method.
 */
class OAuthReauthenticationFlowTest extends TestCase
{
    private const string NORTH = 'https://north.example.test';

    private const string EAST = 'https://east.example.test';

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
                'east' => $this->server('east', self::EAST),
            ],
        ]);
        Http::fake([
            self::NORTH.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'north-access']),
            self::NORTH.'/api/oauth/user' => Http::response(['sub' => 'north-subject-1', 'name' => 'Synthetic Person', 'email' => 'person@example.test']),
            self::EAST.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'east-access']),
            // Signed in upstream well before any flow in these tests starts.
            self::EAST.'/api/oauth/user' => Http::response(['sub' => 'east-subject-3', 'name' => 'Synthetic Person', 'email' => 'person@example.test', 'auth_time' => 1_000_000]),
        ]);
    }

    public function test_the_signed_in_person_completes_the_flow_in_the_same_browser(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north', 7);
        $browser->regenerate(true);

        $again = $this->complete($browser, 'north', $query['state'], 7);

        $this->assertSame(self::NORTH, $again->issuer);
        $this->assertSame('north-subject-1', $again->identity->subject);
        $this->assertNull($again->tokens);
    }

    public function test_a_fresh_sign_in_can_be_asked_for_and_is_enforced(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'east', 7, new AuthenticationRequirement(forceLogin: true));
        $this->assertSame('login', $query['prompt']);

        // The server reported a sign-in from before the flow started.
        $this->assertRejected(OAuthCallbackFailure::AuthenticationRequirementUnmet, fn () => $this->complete($browser, 'east', $query['state'], 7));
    }

    public function test_only_the_person_who_started_it_completes_it(): void
    {
        $browser = $this->browser();

        foreach ([8, null] as $user) {
            $query = $this->start($browser, 'north', 7);
            $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => $this->complete($browser, 'north', $query['state'], $user));
        }
        Http::assertNothingSent();
    }

    public function test_the_same_id_in_another_realm_of_the_same_browser_is_another_person(): void
    {
        $this->app->instance(IdentityNamespaceResolver::class, new class implements IdentityNamespaceResolver
        {
            public function resolve(Request $request, Authenticatable $account): string
            {
                return $request->attributes->get('trusted_realm');
            }
        });
        $browser = $this->browser();
        $query = $this->start($browser, 'north', 7, realm: 'guard:web:tenant:a');

        $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => $this->complete($browser, 'north', $query['state'], 7, realm: 'guard:admin:tenant:b'));
        Http::assertNothingSent();

        $query = $this->start($browser, 'north', 7, realm: 'guard:web:tenant:a');
        $this->assertSame('north-subject-1', $this->complete($browser, 'north', $query['state'], 7, realm: 'guard:web:tenant:a')->identity->subject);
    }

    public function test_another_browser_or_an_invalidated_session_is_refused(): void
    {
        $browser = $this->browser();
        $query = $this->start($browser, 'north', 7);
        $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => $this->complete($this->browser(), 'north', $query['state'], 7));

        $query = $this->start($browser, 'north', 7);
        $browser->invalidate();
        $this->assertRejected(OAuthCallbackFailure::BrowserMismatch, fn () => $this->complete($browser, 'north', $query['state'], 7));
        Http::assertNothingSent();
    }

    public function test_a_reauthentication_completes_through_no_other_callback_method(): void
    {
        $browser = $this->browser();

        foreach ([7, null] as $user) {
            $query = $this->start($browser, 'north', 7);
            $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => app(OAuthClient::class)->forServer('north')
                ->signInFromCallback($this->callbackRequest($browser, 'north', $query['state'], $user)));
            foreach (['tokensFromCallback', 'identityFromCallback'] as $method) {
                $query = $this->start($browser, 'north', 7);
                $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => app(OAuthClient::class)->forServer('north')
                    ->{$method}($this->callbackRequest($browser, 'north', $query['state'], $user)));
            }
        }
        Http::assertNothingSent();
    }

    public function test_a_guest_sign_in_or_a_connect_flow_is_not_completed_as_a_reauthentication(): void
    {
        $browser = $this->browser();
        $client = app(OAuthClient::class)->forServer('north');

        $guest = $client->redirectForSignIn($this->request($browser, 'https://client.example.test/sign-in/north', null));
        parse_str((string) parse_url($guest->getTargetUrl(), PHP_URL_QUERY), $query);
        $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => $this->complete($browser, 'north', $query['state'], 7));

        $connect = $client->redirect($this->request($browser, 'https://client.example.test/sign-in/north', 7));
        parse_str((string) parse_url($connect->getTargetUrl(), PHP_URL_QUERY), $query);
        $this->assertRejected(OAuthCallbackFailure::UserMismatch, fn () => $this->complete($browser, 'north', $query['state'], 7));
        Http::assertNothingSent();
    }

    public function test_a_guest_cannot_start_one_and_the_sign_in_providers_client_has_none(): void
    {
        $browser = $this->browser();
        $this->assertHttp(403, fn () => $this->start($browser, 'north', null));
        $this->assertFalse($browser->has(self::BINDING));

        $request = $this->request($browser, 'https://client.example.test/login', 7);
        config(['bherila-auth.oauth_client.client_id' => 'sign-in-client', 'bherila-auth.oauth_client.client_secret' => 'sign-in-secret']);
        foreach (['redirectForReauthentication', 'reauthenticateFromCallback'] as $method) {
            try {
                app(OAuthClient::class)->{$method}($request);
                $this->fail('The default client accepted a re-authentication call.');
            } catch (LogicException $refused) {
                $this->assertStringContainsString('named authorization servers', $refused->getMessage());
            }
        }
    }

    public function test_it_shares_the_browsers_guest_quota(): void
    {
        config(['bherila-auth.oauth_client.guest_flow_max_active' => 2]);
        $browser = $this->browser();
        $this->start($browser, 'north', 7);
        app(OAuthClient::class)->forServer('east')->redirectForSignIn($this->request($browser, 'https://client.example.test/sign-in/east', null));

        $this->assertHttp(429, fn () => $this->start($browser, 'north', 7));
    }

    public function test_a_tampered_cache_entry_cannot_authorize_a_callback(): void
    {
        $browser = $this->browser();
        $changes = [['user' => null], ['user' => '8'], ['reauthentication' => 'yes'], ['reauthentication' => false], ['guest' => null], ['guest' => 'not-a-digest'], ['identity_namespace' => null], ['identity_namespace' => 'guard:admin:tenant:b']];
        foreach ($changes as $change) {
            $query = $this->start($browser, 'north', 7);
            $key = 'bherila-auth:oauth-client:pending-flow:'.hash('sha256', $query['state']);
            Cache::store('pending')->put($key, [...Cache::store('pending')->get($key), ...$change], 600);

            try {
                $this->complete($browser, 'north', $query['state'], 7);
                $this->fail('A tampered re-authentication completed: '.json_encode($change));
            } catch (OAuthCallbackRejected $rejected) {
                $this->assertContains($rejected->reason, [OAuthCallbackFailure::StateMismatch, OAuthCallbackFailure::UserMismatch]);
            }
        }

        // A guest sign-in turned into a re-authentication is not one either.
        $guest = app(OAuthClient::class)->forServer('north')->redirectForSignIn($this->request($browser, 'https://client.example.test/sign-in/north', null));
        parse_str((string) parse_url($guest->getTargetUrl(), PHP_URL_QUERY), $query);
        $key = 'bherila-auth:oauth-client:pending-flow:'.hash('sha256', $query['state']);
        Cache::store('pending')->put($key, [...Cache::store('pending')->get($key), 'reauthentication' => true], 600);
        $this->assertRejected(OAuthCallbackFailure::StateMismatch, fn () => $this->complete($browser, 'north', $query['state'], 7));
        Http::assertNothingSent();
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

    private function browser(): Store
    {
        $session = new Store('synthetic-session', new ArraySessionHandler(120));
        $session->start();

        return $session;
    }

    /** @param  array<string, string>  $query */
    private function request(Store $browser, string $uri, ?int $user, array $query = [], ?string $realm = null): Request
    {
        $request = Request::create($uri, 'GET', $query, server: ['REMOTE_ADDR' => '198.51.100.4']);
        if ($realm !== null) {
            $request->attributes->set('trusted_realm', $realm);
        }
        $request->setLaravelSession($browser);
        $request->setUserResolver(fn (): ?GenericUser => $user === null ? null : new GenericUser(['id' => $user]));

        return $request;
    }

    /** @return array<string, string> */
    private function start(Store $browser, string $server, ?int $user, ?AuthenticationRequirement $requirement = null, ?string $realm = null): array
    {
        $response = app(OAuthClient::class)->forServer($server)
            ->redirectForReauthentication($this->request($browser, "https://client.example.test/sign-in/{$server}", $user, realm: $realm), $requirement);
        parse_str((string) parse_url($response->getTargetUrl(), PHP_URL_QUERY), $query);

        return $query;
    }

    private function callbackRequest(Store $browser, string $server, string $state, ?int $user, ?string $realm = null): Request
    {
        return $this->request($browser, "https://client.example.test/sign-in/{$server}/callback", $user, [
            'state' => $state, 'code' => 'synthetic-code', 'iss' => $server === 'north' ? self::NORTH : self::EAST,
        ], $realm);
    }

    private function complete(Store $browser, string $server, string $state, ?int $user, ?string $realm = null): FederatedIdentity
    {
        return app(OAuthClient::class)->forServer($server)->reauthenticateFromCallback($this->callbackRequest($browser, $server, $state, $user, $realm));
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
