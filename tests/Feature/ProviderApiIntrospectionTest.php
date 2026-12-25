<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\Http\Middleware\RequireScopes;
use BWH\Auth\OAuth\Api\ProviderAccessToken;
use BWH\Auth\OAuth\Credentials\ScopeGroup;
use BWH\Auth\OAuth\Credentials\ScopePresentation;
use BWH\Auth\Testing\ProviderApiTestIssuer;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Closure;
use Illuminate\Cache\NullStore;
use Illuminate\Cache\Repository;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Mockery;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

final class ProviderApiIntrospectionTest extends TestCase
{
    private const INTROSPECT = ProviderApiTestIssuer::DEFAULT_ISSUER.'/oauth/agents/introspect';

    private const MCP = 'https://app.example.test/api/mcp';

    private const REST = 'https://app.example.test/api/v1';

    private const PERSONAL = 'amp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKl';

    private ProviderApiTestIssuer $issuer;

    private User $user;

    /** @var array<string, mixed>|Closure */
    private mixed $answer = ['active' => false];

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.oauth_client.provider', 'login');
        $app['config']->set('bherila-auth.oauth_server.resources', [
            'mcp' => ['uri' => self::MCP, 'scopes' => ['mcp:use', 'records:write']],
            'rest' => ['uri' => self::REST, 'scopes' => ['records:read', 'records:write']],
        ]);
        $app['config']->set('bherila-auth.provider_api.sensitive_scopes', 'records:write');
        $app['config']->set('bherila-auth.provider_api.introspection', ['client_id' => 'api-introspection-records', 'client_secret' => 'secret/with:symbols']);
        $app['config']->set('bherila-auth.provider_api.personal_tokens.enabled', true);
        $app['config']->set('cache.default', 'array');
        $app['config']->set('auth.guards.agent', ['driver' => 'provider-api']);
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider', 64)->nullable();
            $table->string('oauth_subject', 191)->nullable();
        });
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->issuer = ProviderApiTestIssuer::install();
        $this->user = User::query()->create(['name' => 'Person', 'email' => 'person@example.test', 'password' => 'x',
            'oauth_provider' => 'login', 'oauth_subject' => 'subject-1']);
        Http::fake([self::INTROSPECT => fn (ClientRequest $request) => is_callable($this->answer)
            ? ($this->answer)($request) : Http::response($this->answer)]);

        $show = fn (Request $request) => ['user' => $request->user()->email, 'personal' => ProviderAccessToken::fromRequest($request)?->personal,
            'scopes' => ProviderAccessToken::fromRequest($request)?->scopes(), 'client' => ProviderAccessToken::fromRequest($request)?->clientId()];
        Route::get('/mcp/use', $show)->middleware([ExpectOAuthResource::class.':mcp', 'auth:agent', RequireScopes::class.':mcp:use']);
        Route::get('/mcp/write', $show)->middleware([ExpectOAuthResource::class.':mcp', 'auth:agent', RequireScopes::class.':mcp:use,records:write']);
        Route::get('/rest/read', $show)->middleware([ExpectOAuthResource::class.':rest', 'auth:agent', RequireScopes::class.':records:read']);
        Route::get('/rest/write', $show)->middleware([ExpectOAuthResource::class.':rest', 'auth:agent', RequireScopes::class.':records:write']);
    }

    private function jwt(string $scopes = 'mcp:use records:write', array $claims = []): string
    {
        return $this->issuer->tokenFor($this->user, 'mcp', $scopes, ['jti' => 'token-1', ...$claims]);
    }

    /** The provider's active answer for the JWT above. */
    private function activeFor(string $token): array
    {
        $claims = json_decode(base64_decode(strtr(explode('.', $token)[1], '-_', '+/')), true);

        return ['active' => true, 'resource' => $claims['aud'], ...array_intersect_key($claims, array_flip(['iss', 'sub', 'aud', 'client_id', 'scope', 'jti', 'exp']))];
    }

    private function personal(array $changes = []): array
    {
        return ['active' => true, 'iss' => ProviderApiTestIssuer::DEFAULT_ISSUER, 'sub' => 'subject-1', 'aud' => self::REST,
            'resource' => self::REST, 'scope' => 'records:read records:write', 'jti' => 'personal-1',
            'iat' => now()->timestamp, 'exp' => now()->addDays(30)->timestamp, 'credential_version' => 0, ...$changes];
    }

    public function test_only_operations_requiring_a_sensitive_scope_check_current_status(): void
    {
        $token = $this->jwt();
        $this->withToken($token)->getJson('/mcp/use')->assertOk();
        Http::assertNothingSent();

        $this->answer = $this->activeFor($token);
        $this->withToken($token)->getJson('/mcp/write')->assertOk()->assertJson(['user' => 'person@example.test', 'personal' => false]);
        $this->withToken($token)->getJson('/mcp/write')->assertOk();
        Http::assertSentCount(1);
        Http::assertSent(fn (ClientRequest $request) => $request->url() === self::INTROSPECT && $request['token'] === $token
            && $request->hasHeader('Authorization', 'Basic '.base64_encode('api-introspection-records:'.urlencode('secret/with:symbols'))));

        // The status answer is cached for 30 seconds at most, then asked again.
        $this->answer = ['active' => false];
        $this->travel(31)->seconds();
        $this->withToken($token)->getJson('/mcp/write')->assertUnauthorized()
            ->assertJsonPath('error', 'invalid_token')->assertHeader('WWW-Authenticate');
    }

    public function test_an_answer_about_another_token_or_resource_is_inactive(): void
    {
        foreach ([['aud' => self::REST], ['resource' => self::REST], ['jti' => 'token-2'], ['sub' => 'subject-2'], ['client_id' => 'other']] as $i => $change) {
            $token = $this->jwt(claims: ['jti' => 'token-'.($i + 10)]);
            $this->answer = [...$this->activeFor($token), ...$change];
            $this->withToken($token)->getJson('/mcp/write')->assertUnauthorized();
        }
    }

    public function test_an_unanswerable_status_check_fails_closed_and_is_not_cached(): void
    {
        $token = $this->jwt();
        foreach ([
            fn () => Http::response(status: 503), fn () => Http::response(['error' => 'slow_down'], 429),
            fn () => Http::response('not json'), fn () => Http::response(['active' => 'yes']),
            fn () => throw new ConnectionException('timeout'),
        ] as $answer) {
            $this->answer = $answer;
            $this->withToken($token)->getJson('/mcp/write')->assertStatus(503)
                ->assertJsonPath('error', 'temporarily_unavailable')->assertHeader('Retry-After');
        }
        // An active answer missing a field this side compares is no answer, and is not cached.
        $complete = $this->activeFor($token);
        foreach ([['active' => true], array_diff_key($complete, ['client_id' => 1]), array_diff_key($complete, ['resource' => 1]),
            [...$complete, 'jti' => 7], [...$complete, 'sub' => ''], [...$complete, 'exp' => (string) $complete['exp']]] as $answer) {
            $this->answer = $answer;
            $this->withToken($token)->getJson('/mcp/write')->assertStatus(503)->assertJsonPath('error', 'temporarily_unavailable');
        }
        $this->answer = $complete;
        $this->withToken($token)->getJson('/mcp/write')->assertOk();

        config(['bherila-auth.provider_api.introspection.client_secret' => null]);
        $this->withToken($this->jwt(claims: ['jti' => 'token-3']))->getJson('/mcp/write')->assertStatus(503);
    }

    public function test_a_sensitive_scope_group_of_the_scope_presentation_counts(): void
    {
        config(['bherila-auth.provider_api.sensitive_scopes' => '']);
        $this->app->instance(ScopePresentation::class, new class implements ScopePresentation
        {
            public function groups(): array
            {
                return [new ScopeGroup('changes', 'Changes', ['records:write'], sensitive: true)];
            }

            public function presets(): array
            {
                return [];
            }
        });
        $token = $this->jwt();
        $this->withToken($token)->getJson('/mcp/write')->assertUnauthorized();
        Http::assertSentCount(1);
    }

    public function test_a_personal_token_is_introspected_and_cached_for_its_own_resource(): void
    {
        $this->answer = $this->personal();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk()
            ->assertJson(['user' => 'person@example.test', 'personal' => true, 'scopes' => ['records:read', 'records:write'], 'client' => null]);
        // Already checked: a sensitive operation does not ask again within the cache.
        $this->withToken(self::PERSONAL)->getJson('/rest/write')->assertOk();
        Http::assertSentCount(1);
        Http::assertSent(fn (ClientRequest $request) => $request['token'] === self::PERSONAL);

        $this->answer = ['active' => false];
        $this->travel(61)->seconds();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertUnauthorized();
        $this->travel(5)->seconds();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertUnauthorized();
        Http::assertSentCount(2);
    }

    public function test_a_personal_token_never_carries_or_reaches_a_connection_scope(): void
    {
        // A resource whose ceiling holds a connection scope admits no personal token.
        $this->answer = $this->personal(['aud' => self::MCP, 'resource' => self::MCP, 'scope' => 'records:write']);
        $this->withToken(self::PERSONAL)->getJson('/mcp/write')->assertUnauthorized();
        Http::assertNothingSent();

        foreach ([
            ['scope' => 'mcp:use'], ['scope' => 'records:read records:admin'], ['aud' => self::MCP],
            ['resource' => self::MCP], ['iss' => 'https://elsewhere.example.test'], ['exp' => now()->subMinute()->timestamp],
            ['sub' => 'subject-unknown'],
        ] as $i => $change) {
            $this->answer = $this->personal($change);
            $token = 'amp_'.str_pad((string) $i, 48, 'x');
            $response = $this->withToken($token)->getJson('/rest/read');
            $change === ['sub' => 'subject-unknown']
                ? $response->assertForbidden()->assertJsonPath('error', 'account_not_provisioned')
                : $response->assertUnauthorized();
        }
    }

    public function test_unknown_personal_tokens_are_limited_per_address_and_outages_fail_closed(): void
    {
        $this->freezeSecond();
        for ($i = 0; $i < 20; $i++) {
            $this->withToken('amp_'.str_pad((string) $i, 48, 'y'))->getJson('/rest/read')->assertUnauthorized();
        }
        Http::assertSentCount(20);
        // The provider was not asked about this one, so it is not called invalid.
        $this->answer = $this->personal();
        $this->travel(15)->seconds();
        for ($i = 0; $i < 3; $i++) {
            $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertTooManyRequests()
                ->assertExactJson(['error' => 'rate_limited'])->assertHeader('Retry-After', '45')
                ->assertHeaderContains('Cache-Control', 'no-store')->assertHeaderMissing('WWW-Authenticate');
        }
        // Past the limit nobody has checked the token, so a valid one is not called invalid, and
        // a valid and an unknown one get the same answer.
        $this->answer = $this->personal();
        Exceptions::fake();
        foreach ([self::PERSONAL, 'amp_'.str_repeat('z', 48)] as $token) {
            $this->assertRateLimited($this->withToken($token)->getJson('/rest/read'));
        }
        Exceptions::assertNothingReported();
        Http::assertSentCount(20);

        $this->travel(61)->seconds();
        $this->answer = fn () => Http::response(status: 503);
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertStatus(503);
        // An incomplete active answer fails closed the same way, uncached.
        foreach ([['active' => true], array_diff_key($this->personal(), ['credential_version' => 1]), $this->personal(['scope' => null])] as $answer) {
            $this->answer = $answer;
            $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertStatus(503);
        }
        $this->answer = $this->personal();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();

        config(['bherila-auth.provider_api.personal_tokens.enabled' => false]);
        $this->answer = $this->personal();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertUnauthorized();
        Http::assertSentCount(25);
    }

    public function test_a_valid_personal_token_whose_cached_answer_lapsed_is_told_to_retry(): void
    {
        config(['bherila-auth.provider_api.personal_tokens.unknown_per_minute' => 2]);
        $this->answer = $this->personal();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
        $this->travel(50)->seconds();
        $this->answer = ['active' => false];
        foreach (['a', 'b'] as $dead) {
            $this->withToken($this->token($dead))->getJson('/rest/read')->assertUnauthorized();
        }
        $this->answer = $this->personal();
        // Still cached, so the spent budget does not matter; then lapsed.
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
        $this->travel(11)->seconds();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertTooManyRequests();
        $this->travel(50)->seconds();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
    }

    public function test_active_personal_tokens_do_not_use_up_the_unknown_budget(): void
    {
        config(['bherila-auth.provider_api.personal_tokens.unknown_per_minute' => 2]);
        for ($i = 0; $i < 6; $i++) {
            $this->answer = $this->personal(['jti' => 'personal-'.$i]);
            $this->withToken($this->token('valid'.$i))->getJson('/rest/read')->assertOk();
        }
        // Nor is credit left behind: exactly two unknown tokens still reach the provider.
        $this->answer = ['active' => false];
        foreach ([401, 401, 429, 429] as $i => $status) {
            $this->withToken($this->token('dead'.$i))->getJson('/rest/read')->assertStatus($status);
        }
        Http::assertSentCount(8);
    }

    public function test_provider_failures_and_requests_in_flight_count_against_the_unknown_budget(): void
    {
        config(['bherila-auth.provider_api.personal_tokens.unknown_per_minute' => 2]);
        $this->answer = fn () => Http::response(status: 503);
        foreach ([503, 503, 429] as $i => $status) {
            $this->withToken($this->token('failed'.$i))->getJson('/rest/read')->assertStatus($status);
        }
        Http::assertSentCount(2);

        // While the provider is being asked, the token already counts.
        $this->travel(61)->seconds();
        $counted = null;
        $this->answer = function () use (&$counted) {
            $counted = RateLimiter::attempts($this->limit());

            return Http::response($this->personal());
        };
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
        $this->assertSame([1, 0], [$counted, RateLimiter::attempts($this->limit())]);
    }

    public function test_a_limiter_that_cannot_count_refuses_without_asking_the_provider(): void
    {
        $this->answer = $this->personal();
        $failing = Mockery::mock(Store::class);
        $failing->shouldReceive('get', 'add', 'put', 'increment')->andThrow(new RuntimeException('store gone'));
        foreach ([new NullStore, $failing] as $store) {
            RateLimiter::swap(new \Illuminate\Cache\RateLimiter(new Repository($store)));
            $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertStatus(503)->assertHeader('Retry-After');
        }
        Http::assertNothingSent();
    }

    private function token(string $name): string
    {
        return 'amp_'.str_pad($name, 48, 'z');
    }

    private function limit(): string
    {
        return 'provider-api-personal:'.hash('sha256', ProviderApiTestIssuer::DEFAULT_ISSUER).':127.0.0.1';
    }

    public function test_the_rate_limit_answer_survives_optional_authentication(): void
    {
        config(['auth.defaults.guard' => 'agent', 'bherila-auth.provider_api.personal_tokens.unknown_per_minute' => 1]);
        $resource = ExpectOAuthResource::class.':rest';
        Route::get('/rest/optional', fn (Request $request) => ['user' => $request->user()?->email])->middleware($resource);
        Route::get('/rest/scopes-only', fn () => ['ok' => true])->middleware([$resource, RequireScopes::class.':records:read']);
        // Something ahead of the scope check reads the user and ignores the failure.
        Route::get('/rest/swallowed', fn () => ['ok' => true])->middleware([$resource, ReadsUserAndIgnoresFailure::class, RequireScopes::class.':records:read']);

        $this->getJson('/rest/optional')->assertOk()->assertJson(['user' => null]);
        $this->withToken('amp_'.str_repeat('y', 48))->getJson('/rest/optional')->assertOk()->assertJson(['user' => null]);
        $this->answer = $this->personal();
        foreach (['/rest/optional', '/rest/scopes-only', '/rest/swallowed'] as $path) {
            $this->assertRateLimited($this->withToken(self::PERSONAL)->getJson($path));
        }
        Http::assertSentCount(1);

        // A token already answered for is not limited, and an outage is repeated the same way.
        $this->travel(61)->seconds();
        $this->withToken(self::PERSONAL)->getJson('/rest/swallowed')->assertOk();
        $this->answer = ['active' => false];
        $this->withToken('amp_'.str_repeat('w', 48))->getJson('/rest/swallowed')->assertUnauthorized();
        $this->withToken(self::PERSONAL)->getJson('/rest/swallowed')->assertOk();
        config(['bherila-auth.provider_api.introspection.client_secret' => null]);
        $this->withToken(self::PERSONAL)->getJson('/rest/swallowed')->assertStatus(503);
    }

    private function assertRateLimited(TestResponse $response): void
    {
        $response->assertStatus(429)->assertExactJson(['error' => 'rate_limited'])
            ->assertHeaderContains('Cache-Control', 'no-store')->assertHeaderMissing('WWW-Authenticate');
        $retryAfter = (int) $response->headers->get('Retry-After');
        $this->assertTrue($retryAfter >= 1 && $retryAfter <= 60, 'Retry-After: '.$retryAfter);
    }
}

final class ReadsUserAndIgnoresFailure
{
    public function handle(Request $request, Closure $next): Response
    {
        rescue(fn () => $request->user(), report: false);

        return $next($request);
    }
}
