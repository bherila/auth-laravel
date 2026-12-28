<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\AuthServiceProvider;
use BWH\Auth\OAuth\Credentials\ScopeGroup;
use BWH\Auth\OAuth\Credentials\ScopePresentation;
use BWH\Auth\OAuth\Credentials\ScopePreset;
use BWH\Auth\OAuth\Server\AgentOAuthServer;
use BWH\Auth\OAuth\Server\ConsentChoices;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;

/** A person grants less than an application asked for, through the real authorization server. */
final class ConsentChoicesTest extends TestCase
{
    private const APP = 'https://app.example.test';

    private const REDIRECT = 'https://client.example.test/callback';

    private const VERIFIER = 'vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv';

    private const CATALOG = [
        'mcp:use' => 'Connect through MCP',
        'time:read' => 'Read time',
        'time:write' => 'Log time',
        'reports:read' => 'Read reports',
        'billing:deliver' => 'Send invoices',
        'openid' => 'Sign in',
    ];

    private const EVERYTHING = 'mcp:use time:read time:write reports:read';

    private User $user;

    protected function getPackageProviders($app): array
    {
        return [AuthServiceProvider::class, PassportServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $private = '';
        openssl_pkey_export($key, $private);
        $app['config']->set('app.url', self::APP);
        $app['config']->set('passport.private_key', $private);
        $app['config']->set('passport.public_key', openssl_pkey_get_details($key)['key']);
        $app['config']->set('passport.middleware', AgentOAuthServer::passportMiddleware(['web']));
        $app['config']->set('auth.guards.api', ['driver' => 'passport', 'provider' => 'users']);
        $app['config']->set('bherila-auth.oauth_server', AgentOAuthServer::config(self::CATALOG, [
            'resource_required_scopes' => ['mcp:use'],
            'credentials' => ['enabled' => true, 'token_lifetimes' => ['P30D']],
            'consent' => ['choose_access' => true],
        ], self::APP));
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../../vendor/laravel/passport/database/migrations');
        parent::defineDatabaseMigrations();
    }

    protected function setUp(): void
    {
        parent::setUp();
        Passport::tokensCan(config('bherila-auth.oauth_server.scopes'));
        AgentOAuthServer::routes();
        $this->user = User::query()->create(['name' => 'Person', 'email' => 'person@example.test', 'password' => 'not-used']);
        $this->bind([
            new ScopePreset('see_time', 'See time', 'Look, change nothing', ['time:read']),
            new ScopePreset('log_time', 'Log time', 'Read and log time', ['time:read', 'time:write']),
        ]);
    }

    protected function tearDown(): void
    {
        Passport::tokensCan([]);
        Passport::useAuthorizationServerResponseType(null);
        Passport::$implicitGrantEnabled = false;
        parent::tearDown();
    }

    public function test_a_choice_grants_only_its_scopes_and_keeps_doing_so_on_refresh(): void
    {
        $client = $this->client();
        $page = $this->authorize($client)->assertOk();
        $this->assertSame(['mcp:use time:read', 'mcp:use time:read time:write', self::EVERYTHING], $this->offered($page));
        $this->assertStringNotContainsString(' checked', (string) $page->getContent(), 'Nothing is selected for the person');

        $tokens = $this->exchange($client, $this->approve('mcp:use time:read'));
        $this->assertSame('mcp:use time:read', $tokens['scope'], 'RFC 6749 5.1: a narrower grant is stated');
        $this->assertSame(['mcp:use', 'time:read'], $this->scopesOf($tokens['access_token']));

        $refreshed = $this->post('/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => $client, 'refresh_token' => $tokens['refresh_token']], ['Accept' => 'application/json'])->assertOk()->json();
        $this->assertSame('mcp:use time:read', $refreshed['scope']);
        $this->assertSame(['mcp:use', 'time:read'], $this->scopesOf($refreshed['access_token']));
        $this->post('/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => $client, 'refresh_token' => $refreshed['refresh_token'], 'scope' => self::EVERYTHING], ['Accept' => 'application/json'])->assertStatus(400);

        $this->assertCount(3, $this->offered($this->authorize($client)->assertOk()));
    }

    public function test_a_wider_grant_or_several_narrow_ones_never_answer_for_the_person(): void
    {
        $client = $this->client();
        $this->authorize($client);
        $this->exchange($client, $this->approve(self::EVERYTHING));
        $this->assertCount(3, $this->offered($this->authorize($client)->assertOk()), 'Everything is granted already, and is asked about again');
        $this->exchange($client, $this->approve('mcp:use time:read'));
        $this->assertCount(3, $this->offered($this->authorize($client)->assertOk()), 'The older, wider token does not undo the choice');

        $this->authorize($client, self::EVERYTHING, ['prompt' => 'none'])->assertRedirectContains('error=consent_required');

        // With nothing to choose, Passport reuses consent as before.
        $this->authorize($client, 'mcp:use time:read')->assertRedirectContains('code=');
    }

    public function test_the_implicit_grant_offers_no_choice_and_is_never_narrowed(): void
    {
        Passport::enableImplicitGrant();
        $client = (string) $this->app->make(ClientRepository::class)->createImplicitGrantClient('Example page', [self::REDIRECT])->getKey();

        $this->assertSame([], $this->offered($this->authorize($client, self::EVERYTHING, ['response_type' => 'token'])->assertOk()));
        $this->post('/oauth/authorize', ['auth_token' => (string) session('authToken'), 'access' => 'mcp:use time:read'])->assertStatus(422);

        $location = (string) $this->post('/oauth/authorize', ['auth_token' => (string) session('authToken')])->assertRedirect()->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_FRAGMENT), $answer);
        $this->assertSame(explode(' ', self::EVERYTHING), $this->scopesOf((string) $answer['access_token']));

        // Consent is reused as Passport does without the option.
        $this->authorize($client, self::EVERYTHING, ['response_type' => 'token'])->assertRedirectContains('access_token=');
    }

    /** @return array<string, array{\Closure(self): mixed}> */
    public static function withdrawals(): array
    {
        return [
            'the option was turned off' => [static fn (self $test): mixed => config(['bherila-auth.oauth_server.consent.choose_access' => false])],
            'the presets were removed' => [static fn (self $test): mixed => $test->bind([])],
        ];
    }

    /** @param  \Closure(self): mixed  $withdraw */
    #[DataProvider('withdrawals')]
    public function test_a_choice_no_longer_offered_is_refused_rather_than_read_as_everything(\Closure $withdraw): void
    {
        $this->authorize($this->client())->assertOk();
        $token = (string) session('authToken');
        $withdraw($this);

        $this->post('/oauth/authorize', ['auth_token' => $token, 'access' => 'mcp:use time:read'])->assertStatus(422);
        $this->assertSame(0, Passport::authCode()->newQuery()->count());
    }

    public function test_a_pending_request_that_cannot_be_read_is_refused_rather_than_approved_whole(): void
    {
        $this->authorize($this->client())->assertOk();
        session()->put('authRequest', serialize(new \stdClass));

        $this->post('/oauth/authorize', ['auth_token' => (string) session('authToken'), 'access' => 'mcp:use time:read'])->assertStatus(422);
        $this->assertSame(0, Passport::authCode()->newQuery()->count());
    }

    public function test_everything_is_the_last_choice_and_grants_the_request(): void
    {
        $client = $this->client();
        $this->authorize($client)->assertOk()->assertSee('Everything it asked for')->assertSee('What may Example agent do?');

        $this->assertSame(self::EVERYTHING, $this->exchange($client, $this->approve(self::EVERYTHING))['scope']);
    }

    /** @return array<string, array{mixed}> */
    public static function refused(): array
    {
        return ['nothing chosen' => [null], 'more than was asked for' => [self::EVERYTHING.' billing:deliver'], 'a set that was not offered' => ['mcp:use reports:read'],
            'a preset id' => ['see_time'], 'a list' => [['mcp:use time:read']], 'empty' => ['']];
    }

    #[DataProvider('refused')]
    public function test_a_submission_without_an_offered_choice_grants_nothing_and_can_be_corrected(mixed $access): void
    {
        $client = $this->client();
        $this->authorize($client)->assertOk();
        $token = (string) session('authToken');

        $this->post('/oauth/authorize', array_filter(['auth_token' => $token, 'access' => $access], static fn (mixed $value): bool => $value !== null))->assertStatus(422);
        $this->assertSame(0, Passport::authCode()->newQuery()->count());

        $this->post('/oauth/authorize', ['auth_token' => $token, 'access' => 'mcp:use time:read'])->assertRedirectContains('code=');
    }

    public function test_a_wrong_consent_token_is_still_refused_and_cancelling_needs_no_choice(): void
    {
        $client = $this->client();
        $this->authorize($client)->assertOk();
        $this->post('/oauth/authorize', ['auth_token' => 'someone-elses', 'access' => 'mcp:use time:read'])->assertForbidden();

        $this->authorize($client)->assertOk();
        $this->delete('/oauth/authorize', ['auth_token' => (string) session('authToken')])->assertRedirectContains('error=access_denied');
        $this->assertSame(0, Passport::authCode()->newQuery()->count());
    }

    public function test_there_is_no_choice_when_nothing_narrower_is_offered(): void
    {
        $choices = $this->app->make(ConsentChoices::class);
        $of = static fn (string $scopes): array => array_intersect_key(self::CATALOG, array_flip(explode(' ', $scopes)));

        $this->assertSame([], $choices->for($of('mcp:use time:read')), 'The one preset is the whole request');
        $this->assertSame([], $choices->for($of('mcp:use reports:read')), 'No preset fits');
        $this->assertSame([], $choices->for($of('openid time:read reports:read')), 'A sign-in is never narrowed');

        // Consent then works as it did before, with nothing to choose.
        $client = $this->client('mcp:use time:read');
        $page = $this->authorize($client, 'mcp:use time:read')->assertOk()->assertSee('Requested permissions');
        $this->assertSame([], $this->offered($page));
        $this->assertSame('mcp:use time:read', $this->exchange($client, $this->approve(null))['scope']);
    }

    public function test_a_preset_that_covers_the_whole_request_is_last_under_its_own_name(): void
    {
        $this->bind([
            new ScopePreset('all_time', 'Edit time', 'Read and change time', ['time:read', 'time:write']),
            new ScopePreset('see_time', 'See time', 'Look, change nothing', ['time:read']),
        ]);

        $choices = $this->app->make(ConsentChoices::class)->for(array_intersect_key(self::CATALOG, ['time:read' => 1, 'time:write' => 1]));

        $this->assertSame(['See time', 'Edit time'], array_column($choices, 'label'));
    }

    public function test_a_choice_with_sensitive_permissions_says_so(): void
    {
        $this->bind([new ScopePreset('see_time', 'See time', 'Look', ['time:read'])], [new ScopeGroup('admin', 'Admin', ['billing:deliver'], sensitive: true)]);

        $choices = $this->app->make(ConsentChoices::class)->for(array_intersect_key(self::CATALOG, ['time:read' => 1, 'billing:deliver' => 1]));

        $this->assertSame([[null, true]], array_map(static fn (array $choice): array => [$choice['label'], $choice['sensitive']], array_slice($choices, 1)));
        $this->assertFalse($choices[0]['sensitive']);
    }

    public function test_turned_off_the_page_and_the_grant_are_as_before(): void
    {
        config(['bherila-auth.oauth_server.consent.choose_access' => false]);
        $client = $this->client();

        $this->assertSame([], $this->offered($this->authorize($client)->assertOk()));
        $this->assertSame(explode(' ', self::EVERYTHING), $this->scopesOf($this->exchange($client, $this->approve(null))['access_token']));
    }

    /**
     * @param  list<ScopePreset>  $presets
     * @param  list<ScopeGroup>  $groups
     */
    private function bind(array $presets, array $groups = []): void
    {
        $this->app->instance(ScopePresentation::class, new class($presets, $groups) implements ScopePresentation
        {
            public function __construct(private readonly array $presets, private readonly array $groups) {}

            public function groups(): array
            {
                return $this->groups;
            }

            public function presets(): array
            {
                return $this->presets;
            }
        });
    }

    private function client(string $scope = self::EVERYTHING): string
    {
        return (string) $this->postJson('/oauth/register', [
            'client_name' => 'Example agent', 'redirect_uris' => [self::REDIRECT], 'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'], 'token_endpoint_auth_method' => 'none', 'scope' => $scope,
        ])->assertCreated()->json('client_id');
    }

    /**
     * @param  array<string, string>  $with
     * @return TestResponse<Response> the consent page
     */
    private function authorize(string $client, string $scope = self::EVERYTHING, array $with = []): TestResponse
    {
        return $this->actingAs($this->user, 'web')->get('/oauth/authorize?'.http_build_query([
            'response_type' => 'code', 'client_id' => $client, 'redirect_uri' => self::REDIRECT, 'scope' => $scope, 'state' => 'example-state',
            'resource' => OAuthResourceIndicator::resource(),
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', self::VERIFIER, true)), '+/', '-_'), '='), 'code_challenge_method' => 'S256', ...$with,
        ]));
    }

    /**
     * @param  TestResponse<Response>  $page
     * @return list<string>
     */
    private function offered(TestResponse $page): array
    {
        preg_match_all('/<input type="radio" name="access"[^>]* value="([^"]*)" form="approve" required/', (string) $page->getContent(), $matches);

        return $matches[1];
    }

    private function approve(?string $access): string
    {
        $response = $this->post('/oauth/authorize', array_filter(['auth_token' => (string) session('authToken'), 'access' => $access]))->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('code', $query);

        return (string) $query['code'];
    }

    /** @return array<string, mixed> */
    private function exchange(string $client, string $code): array
    {
        return $this->post('/oauth/token', [
            'grant_type' => 'authorization_code', 'client_id' => $client, 'redirect_uri' => self::REDIRECT, 'code' => $code, 'code_verifier' => self::VERIFIER,
        ], ['Accept' => 'application/json'])->assertOk()->json();
    }

    /** @return list<string> */
    private function scopesOf(string $accessToken): array
    {
        $claims = json_decode((string) base64_decode(strtr(explode('.', $accessToken)[1], '-_', '+/')), true);

        return $claims['scopes'];
    }
}
