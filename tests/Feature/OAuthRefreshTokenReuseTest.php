<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\AuthServiceProvider;
use BWH\Auth\Events\OAuthRefreshTokenReused;
use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\OAuth\Server\AgentOAuthServer;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\Auth\OAuth\Server\RefreshTokenFamilies;
use BWH\Auth\OAuth\Server\ResourceRefreshTokenRepository;
use BWH\Auth\Testing\AssertsAgentOAuthContract;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Closure;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Bridge\Client as BridgeClient;
use Laravel\Passport\Bridge\RefreshTokenRepository;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use RuntimeException;

/** RFC 9700 section 4.14: presenting a rotated refresh token again ends its whole grant. */
final class OAuthRefreshTokenReuseTest extends TestCase
{
    use AssertsAgentOAuthContract;

    private const string APP = 'https://app.example.test';

    private const string CALLBACK = 'http://127.0.0.1:3210/callback';

    /** @var list<OAuthRefreshTokenReused> */
    private array $detections = [];

    private bool $durableRevocation = false;

    private bool $serverSwitch = true;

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
        $app['config']->set('bherila-auth.oauth_server', AgentOAuthServer::config(['items:read' => 'Read items'], [
            'enabled' => $this->serverSwitch,
            'revocation' => ['enabled' => $this->durableRevocation],
        ], self::APP));
    }

    /** Testbench may apply this before or after defineEnvironment(); either way it holds. */
    protected function withDurableRevocation($app): void
    {
        $this->durableRevocation = true;
        $app['config']->set('bherila-auth.oauth_server.revocation.enabled', true);
    }

    /** Detection on, but neither the server switch nor durable revocation. */
    protected function withOnlyReuseDetection($app): void
    {
        $this->serverSwitch = false;
        $app['config']->set('bherila-auth.oauth_server.enabled', false);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../../vendor/laravel/passport/database/migrations');
        parent::defineDatabaseMigrations();
    }

    protected function setUp(): void
    {
        parent::setUp();
        AgentOAuthServer::routes();
        Route::get('/api/v1/items', fn () => response()->json(['ok' => true]))->middleware([ExpectOAuthResource::class, 'auth:api']);
        Event::listen(OAuthRefreshTokenReused::class, function (OAuthRefreshTokenReused $event): void {
            $this->detections[] = $event;
        });
    }

    protected function tearDown(): void
    {
        Passport::tokensCan([]);
        Passport::$revokeRefreshTokenAfterUse = true;
        Passport::$tokensExpireIn = null;
        Passport::$refreshTokensExpireIn = null;
        parent::tearDown();
    }

    public function test_the_agent_preset_turns_detection_on(): void
    {
        $this->assertTrue(RefreshTokenFamilies::enabled());
        $this->assertTrue(app(RefreshTokenFamilies::class)->active());
    }

    public function test_replaying_a_rotated_refresh_token_revokes_the_live_descendants(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();
        $this->api($second)->assertOk();

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->refresh($client, $second)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
        $this->api($second)->assertUnauthorized();
        $this->assertSame(0, Passport::token()->newQuery()->where('revoked', false)->count());
        $this->assertSame(0, Passport::refreshToken()->newQuery()->where('revoked', false)->count());

        $this->assertCount(1, $this->detections);
        $detection = $this->detections[0];
        $this->assertSame($client, $detection->clientId);
        $this->assertSame((string) $user->getKey(), $detection->userId);
        $this->assertSame($this->refreshId($first), $detection->refreshTokenId);
        $this->assertFalse($detection->concurrent);
        $this->assertTrue($detection->familyRevoked);
        $this->assertNotNull(DB::table(RefreshTokenFamilies::FAMILIES)->where('id', $detection->familyId)->value('revoked_at'));
    }

    #[DefineEnvironment('withDurableRevocation')]
    public function test_reuse_also_ends_the_durable_lineage_when_revocation_is_enabled(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();
        $lineage = DB::table('oauth_credential_members')->where('kind', 'access')->where('credential_id', $this->accessId($second))->value('lineage_id');
        $this->assertNotNull($lineage);

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->refresh($client, $second)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
        $this->api($second)->assertUnauthorized();
        $this->assertTrue((bool) DB::table('oauth_credential_lineages')->where('id', $lineage)->value('revoked'));
        $this->assertCount(1, $this->detections);
    }

    public function test_a_rotation_chain_keeps_working_in_one_family(): void
    {
        [$user, $client] = $this->userAndClient();
        $tokens = $this->connect($user, $client)->assertOk();
        for ($i = 0; $i < 3; $i++) {
            $tokens = $this->refresh($client, $tokens)->assertOk();
            $this->api($tokens)->assertOk();
        }

        $this->assertSame(1, DB::table(RefreshTokenFamilies::FAMILIES)->count());
        $this->assertSame(4, DB::table(RefreshTokenFamilies::MEMBERS)->where('kind', 'refresh')->count());
        $this->assertSame(4, DB::table(RefreshTokenFamilies::MEMBERS)->where('kind', 'access')->count());
        $this->assertSame(3, DB::table(RefreshTokenFamilies::MEMBERS)->whereNotNull('consumed_at')->count());
        $this->assertSame([], $this->detections);
    }

    public function test_an_unrelated_consent_of_the_same_user_and_client_is_a_separate_family(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $other = $this->connect($user, $client)->assertOk();
        $this->refresh($client, $first)->assertOk();

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->api($other)->assertOk();
        $rotated = $this->refresh($client, $other)->assertOk();
        $this->api($rotated)->assertOk();
        $this->assertSame(2, DB::table(RefreshTokenFamilies::FAMILIES)->count());
        $this->assertSame(1, DB::table(RefreshTokenFamilies::FAMILIES)->whereNotNull('revoked_at')->count());
    }

    /** The second of two requests presenting one token is refused, and the grant ends. */
    public function test_a_refresh_racing_another_with_the_same_token_ends_the_family(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $winner = null;
        $this->bindRefreshRepository(function () use ($client, $first, &$winner): void {
            if ($winner !== null) {
                return;
            }
            // This request has validated the token; another completes its rotation now.
            $outer = app('request');
            $winner = false;
            $winner = $this->refresh($client, $first);
            $this->app->instance('request', $outer);
        });

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->assertInstanceOf(TestResponse::class, $winner);
        $winner->assertOk();
        $this->rebindRefreshRepository();
        $this->refresh($client, $winner)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
        $this->api($winner)->assertUnauthorized();
        $this->assertSame(0, Passport::token()->newQuery()->where('revoked', false)->count());
        $this->assertCount(1, $this->detections);
        $this->assertTrue($this->detections[0]->concurrent);
    }

    /** Reuse detected after a rotation consumed the token but before it saved: no child survives. */
    public function test_a_rotation_in_flight_when_reuse_is_detected_persists_nothing(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $refreshId = $this->refreshId($first);
        $repository = app(RefreshTokenRepository::class);

        $rotation = $this->tokenRequest($client);
        $this->assertFalse($repository->isRefreshTokenRevoked($refreshId));
        $repository->revokeRefreshToken($refreshId);

        $this->tokenRequest($client);
        $this->assertTrue($repository->isRefreshTokenRevoked($refreshId));
        $this->assertCount(1, $this->detections);

        $this->app->instance('request', $rotation);
        $access = app(AccessTokenRepository::class)->getNewToken(new BridgeClient($client), [new Scope('items:read')], (string) $user->getKey());
        $access->setIdentifier(str_repeat('c', 80));
        $access->setExpiryDateTime(now()->addHour()->toDateTimeImmutable());
        try {
            app(AccessTokenRepository::class)->persistNewAccessToken($access);
            $this->fail('A rotation of an ended family must not persist a child.');
        } catch (OAuthServerException $error) {
            $this->assertSame('invalid_grant', $error->getErrorType());
        }
        $this->assertNull(Passport::token()->newQuery()->find(str_repeat('c', 80)));
    }

    public function test_a_consumed_token_is_recognized_after_passport_purges_its_row(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();
        $this->artisan('passport:purge', ['--revoked' => true])->assertSuccessful();
        $this->assertNull(Passport::refreshToken()->newQuery()->find($this->refreshId($first)));

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->refresh($client, $second)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
        $this->assertCount(1, $this->detections);
    }

    public function test_a_token_revoked_for_another_reason_is_refused_without_ending_the_family(): void
    {
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();
        Passport::refreshToken()->newQuery()->whereKey($this->refreshId($second))->update(['revoked' => true]);

        $this->refresh($client, $second)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->api($second)->assertOk();
        $this->assertSame([], $this->detections);
        $this->assertSame(0, DB::table(RefreshTokenFamilies::FAMILIES)->whereNotNull('revoked_at')->count());
    }

    public function test_a_listener_failure_neither_undoes_the_revocation_nor_the_refusal(): void
    {
        Event::listen(OAuthRefreshTokenReused::class, fn () => throw new RuntimeException('listener failed'));
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->api($second)->assertUnauthorized();
    }

    public function test_a_token_issued_before_the_migration_is_adopted_into_its_own_family(): void
    {
        [$user, $client] = $this->userAndClient();
        config(['bherila-auth.oauth_server.refresh_token_reuse.enabled' => false]);
        $first = $this->connect($user, $client)->assertOk();
        $this->assertSame(0, DB::table(RefreshTokenFamilies::FAMILIES)->count());
        config(['bherila-auth.oauth_server.refresh_token_reuse.enabled' => true]);
        $second = $this->refresh($client, $first)->assertOk();

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->api($second)->assertUnauthorized();
        $this->assertCount(1, $this->detections);
    }

    #[DefineEnvironment('withOnlyReuseDetection')]
    public function test_detection_alone_binds_the_refresh_repository_it_relies_on(): void
    {
        $this->assertFalse((bool) config('bherila-auth.oauth_server.enabled'));
        $this->assertFalse((bool) config('bherila-auth.oauth_server.revocation.enabled'));
        // The access repository is bound in every configuration and joins each rotation to the
        // parent this repository records; with Passport's own bridge here instead, every refresh
        // would be refused. (The consent routes are off with the server switch, so the flow
        // itself is exercised by the tests above, through this same repository.)
        $this->assertInstanceOf(ResourceRefreshTokenRepository::class, app(RefreshTokenRepository::class));
    }

    public function test_adopting_a_token_whose_access_token_was_purged_leaves_nothing_unprunable(): void
    {
        Passport::tokensExpireIn(new \DateInterval('PT1H'));
        Passport::refreshTokensExpireIn(new \DateInterval('P30D'));
        [$user, $client] = $this->userAndClient();
        config(['bherila-auth.oauth_server.refresh_token_reuse.enabled' => false]);
        $first = $this->connect($user, $client)->assertOk();
        Passport::token()->newQuery()->whereKey($this->accessId($first))->delete();
        config(['bherila-auth.oauth_server.refresh_token_reuse.enabled' => true]);

        $this->assertRefreshAfterAccessPurge($this->refresh($client, $first));

        $this->assertSame(0, DB::table(RefreshTokenFamilies::MEMBERS)->whereNull('expires_at')->count());
        $this->travel(40)->days();
        $this->artisan('bherila-auth:prune-refresh-token-families')->assertSuccessful();
        $this->assertSame(0, DB::table(RefreshTokenFamilies::MEMBERS)->count());
        $this->assertSame(0, DB::table(RefreshTokenFamilies::FAMILIES)->count());
    }

    public function test_without_its_migration_rotation_behaves_as_before(): void
    {
        Schema::drop(RefreshTokenFamilies::MEMBERS);
        Schema::drop(RefreshTokenFamilies::FAMILIES);
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->refresh($client, $second)->assertOk();
        $this->assertSame([], $this->detections);
    }

    public function test_a_server_that_does_not_rotate_keeps_issued_tokens_in_the_family(): void
    {
        Passport::$revokeRefreshTokenAfterUse = false;
        $this->rebindRefreshRepository();
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();
        $this->refresh($client, $first)->assertOk();

        $this->assertSame(1, DB::table(RefreshTokenFamilies::FAMILIES)->count());
        $this->assertSame(0, DB::table(RefreshTokenFamilies::MEMBERS)->whereNotNull('consumed_at')->count());
        $this->api($second)->assertOk();
        $this->assertSame([], $this->detections);
    }

    public function test_application_hooks_still_run_and_reuse_is_still_detected(): void
    {
        $calls = new \ArrayObject;
        app()->bind(RefreshTokenRepository::class, fn () => new class(app('events'), $calls) extends ResourceRefreshTokenRepository
        {
            public function __construct(Dispatcher $events, private \ArrayObject $calls)
            {
                parent::__construct($events);
            }

            protected function persistResourceRefreshToken($refreshTokenEntity, ?string $resource, bool $hasResourceColumn): void
            {
                $this->calls[] = 'persist';
                parent::persistResourceRefreshToken($refreshTokenEntity, $resource, $hasResourceColumn);
            }

            protected function isApplicationRefreshTokenRevoked(string $tokenId): bool
            {
                $this->calls[] = 'check';

                return false;
            }
        });
        $this->rebindRefreshRepository(bind: false);
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $second = $this->refresh($client, $first)->assertOk();

        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->api($second)->assertUnauthorized();
        $this->assertSame(['persist', 'check', 'persist'], $calls->getArrayCopy());
        $this->assertCount(1, $this->detections);
    }

    public function test_pruning_keeps_records_until_their_tokens_expire(): void
    {
        Passport::tokensExpireIn(new \DateInterval('PT1H'));
        Passport::refreshTokensExpireIn(new \DateInterval('P30D'));
        [$user, $client] = $this->userAndClient();
        $first = $this->connect($user, $client)->assertOk();
        $this->refresh($client, $first)->assertOk();
        $this->artisan('bherila-auth:prune-refresh-token-families')->expectsOutputToContain('Pruned 0')->assertSuccessful();
        $this->assertSame(4, DB::table(RefreshTokenFamilies::MEMBERS)->count());

        // Past the access tokens' expiry, inside the refresh tokens' lifetime.
        $this->travel(2)->days();
        $this->artisan('bherila-auth:prune-refresh-token-families')->assertSuccessful();
        $this->assertSame(2, DB::table(RefreshTokenFamilies::MEMBERS)->count());
        $this->assertSame(1, DB::table(RefreshTokenFamilies::FAMILIES)->count());
        $this->refresh($client, $first)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
        $this->assertCount(1, $this->detections);

        $this->travel(40)->days();
        $this->artisan('bherila-auth:prune-refresh-token-families')->assertSuccessful();
        $this->assertSame(0, DB::table(RefreshTokenFamilies::MEMBERS)->count());
        $this->assertSame(0, DB::table(RefreshTokenFamilies::FAMILIES)->count());
    }

    /** @return array{User, string} */
    private function userAndClient(string $email = 'agent@example.test'): array
    {
        $user = User::query()->create(['name' => 'Agent', 'email' => $email, 'password' => 'not-used']);
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Agent client', [self::CALLBACK], confidential: false);

        return [$user, (string) $client->getKey()];
    }

    private function connect(User $user, string $client): TestResponse
    {
        return $this->agentOAuthCodeFlow($user, $client, 'items:read', self::CALLBACK);
    }

    private function refresh(string $client, TestResponse $tokens): TestResponse
    {
        $this->app['auth']->forgetGuards();

        return $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client,
            'refresh_token' => $tokens->json('refresh_token'),
        ]);
    }

    private function api(TestResponse $tokens): TestResponse
    {
        $this->app['auth']->forgetGuards();

        return $this->getJson('/api/v1/items', ['Authorization' => 'Bearer '.$tokens->json('access_token')]);
    }

    /** A token request as Passport's endpoint sees it, installed as the current request. */
    private function tokenRequest(string $client): Request
    {
        $request = Request::create('/oauth/token', 'POST', ['grant_type' => 'refresh_token', 'client_id' => $client]);
        $this->app->instance('request', $request);

        return $request;
    }

    private function refreshId(TestResponse $tokens): string
    {
        return (string) Passport::refreshToken()->newQuery()->where('access_token_id', $this->accessId($tokens))->value('id');
    }

    private function accessId(TestResponse $tokens): string
    {
        return OAuthResourceIndicator::tokenClaims($tokens->json('access_token'))['jti'];
    }

    /** Run $race as the refresh request passes its application check, before it rotates. */
    private function bindRefreshRepository(Closure $race): void
    {
        app()->bind(RefreshTokenRepository::class, fn () => new class(app('events'), $race) extends ResourceRefreshTokenRepository
        {
            public function __construct(Dispatcher $events, private Closure $race)
            {
                parent::__construct($events);
            }

            protected function isApplicationRefreshTokenRevoked(string $tokenId): bool
            {
                ($this->race)();

                return false;
            }
        });
        $this->rebindRefreshRepository(bind: false);
    }

    private function rebindRefreshRepository(bool $bind = true): void
    {
        if ($bind) {
            app()->bind(RefreshTokenRepository::class, ResourceRefreshTokenRepository::class);
        }
        app()->forgetInstance(AuthorizationServer::class);
        Route::getRoutes()->getByName('passport.token')?->flushController();
    }
}
