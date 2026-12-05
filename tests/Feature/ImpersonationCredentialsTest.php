<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\AuthServiceProvider;
use BWH\Auth\Http\Middleware\NotImpersonating;
use BWH\Auth\OAuth\Credentials\ApiCredentialService;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Server\AgentOAuthServer;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Route;
use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * bherila/auth-laravel#173: no credential is minted as the person viewed as, whatever
 * `impersonation.read_only` says, and their credentials are not listed.
 */
final class ImpersonationCredentialsTest extends TestCase
{
    private const APP = 'https://app.example.test';

    private const REDIRECT = 'http://127.0.0.1:3210/callback';

    private const BASE = '/account/api-credentials';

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
        $app['config']->set('bherila-auth.oauth_server', AgentOAuthServer::config(
            ['items:read' => 'Read items'],
            ['credentials' => ['enabled' => true, 'token_lifetimes' => ['PT4H']]],
            self::APP,
        ));
        Passport::$deviceCodeGrantEnabled = false;
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../../vendor/laravel/passport/database/migrations');
        parent::defineDatabaseMigrations();
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->travelTo(Carbon::parse('2026-12-05T12:00:00Z'));
        Passport::tokensCan(config('bherila-auth.oauth_server.scopes'));
        Passport::defaultScopes([]);
        Passport::authorizationView('bherila-auth::oauth.authorize');
        AgentOAuthServer::routes();
        $this->user = User::query()->create(['name' => 'Synthetic Member', 'email' => 'member@example.test', 'password' => 'not-used']);
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.impersonation.read_only' => false]);
    }

    public function test_credential_and_authorization_routes_are_refused_while_viewing_as(): void
    {
        $app = $this->actingAs($this->user)->postJson(self::BASE.'/apps', [
            'name' => 'Connector app', 'redirect_uris' => [self::REDIRECT], 'confidential' => true, 'scopes' => ['items:read'],
        ])->assertCreated()->json('data');

        $this->withSession([ImpersonationContext::SESSION_KEY => $this->marker()]);
        $this->getJson(self::BASE)->assertForbidden();
        $this->getJson(self::BASE.'/connections')->assertForbidden();
        $this->postJson(self::BASE.'/tokens', ['name' => 'As them', 'scopes' => ['items:read'], 'lifetime' => 'PT4H'])->assertForbidden();
        $this->postJson(self::BASE.'/apps', [
            'name' => 'As them', 'redirect_uris' => [self::REDIRECT], 'confidential' => true, 'scopes' => ['items:read'],
        ])->assertForbidden();
        $this->get('/oauth/authorize?'.http_build_query([
            'client_id' => $app['client_id'], 'redirect_uri' => self::REDIRECT, 'response_type' => 'code', 'scope' => 'items:read',
            'code_challenge' => str_repeat('a', 43), 'code_challenge_method' => 'S256',
        ]))->assertForbidden();
        $this->post('/oauth/authorize', ['auth_token' => 'irrelevant'])->assertForbidden();

        $this->assertSame(0, Passport::token()->newQuery()->count());
        $this->assertSame(1, Passport::client()->newQuery()->where('name', 'Connector app')->count());
        foreach (['passport.authorizations.authorize', 'passport.authorizations.approve', 'passport.token.refresh'] as $name) {
            $this->assertContains(NotImpersonating::class, Route::getRoutes()->getByName($name)->gatherMiddleware(), $name);
        }
        $this->assertNotContains(NotImpersonating::class, Route::getRoutes()->getByName('passport.authorizations.deny')->gatherMiddleware());
    }

    public function test_the_code_paths_refuse_too_for_an_application_calling_them_itself(): void
    {
        $credentials = app(ApiCredentialService::class);
        // An ordinary session issues as before.
        $this->assertArrayHasKey('token', $credentials->issueToken($this->user, 'Mine', ['items:read'], 'PT4H'));
        $this->assertSame(1, Passport::token()->newQuery()->count());

        $request = Request::create('/account');
        $request->setLaravelSession($session = $this->app['session']->driver());
        $session->put(ImpersonationContext::SESSION_KEY, $this->marker());
        $this->app->instance('request', $request);

        $this->expectRefusal(fn () => $credentials->issueToken($this->user, 'As them', ['items:read'], 'PT4H'));
        $this->expectRefusal(fn () => $credentials->registerApp($this->user, 'As them', [self::REDIRECT], true, ['items:read']));
        $this->expectRefusal(fn () => $this->user->createToken('As them', ['items:read']));
        $codes = app(AuthCodeRepository::class);
        $this->expectRefusal(fn () => $codes->persistNewAuthCode($codes->getNewAuthCode()));

        $this->assertSame(1, Passport::token()->newQuery()->count());
        $this->assertSame(0, Passport::authCode()->newQuery()->count());
    }

    /** @return array<string, string|int> */
    private function marker(): array
    {
        return [
            'user' => (string) $this->user->getKey(), 'subject' => 'target-subject',
            'actor_subject' => 'actor-subject', 'actor_name' => 'Synthetic Support', 'id' => 'Imp0123456789',
            'expires_at' => Carbon::now()->addMinutes(10)->getTimestamp(), 'reason' => 'Synthetic reason',
            'checked_at' => Carbon::now()->getTimestamp(),
        ];
    }

    private function expectRefusal(Closure $call): void
    {
        try {
            $call();
            $this->fail('Expected the view-as refusal.');
        } catch (HttpException $refused) {
            $this->assertSame(403, $refused->getStatusCode());
        }
    }
}
