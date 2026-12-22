<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\Http\Middleware\RequireScopes;
use BWH\Auth\OAuth\Api\ApiKeySet;
use BWH\Auth\OAuth\Api\ProviderAccessToken;
use BWH\Auth\OAuth\Server\OAuthProtectedResource;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Firebase\JWT\JWT;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use LogicException;
use OpenSSLAsymmetricKey;

final class ProviderApiGuardTest extends TestCase
{
    private const ISSUER = 'https://login.example.test/auth';

    private const KEYS = self::ISSUER.'/.well-known/jwks.json';

    private const MCP = 'https://app.example.test/api/mcp';

    private const REST = 'https://app.example.test/api/v1';

    private const OPEN = 'https://app.example.test/api/open';

    private static OpenSSLAsymmetricKey $private;

    private array $jwk;

    private User $person;

    private bool $keysDown = false;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.oauth_client.provider', 'login');
        $app['config']->set('bherila-auth.oauth_client.issuer', self::ISSUER);
        $app['config']->set('bherila-auth.oauth_server.issuer', 'https://app.example.test/');
        $app['config']->set('bherila-auth.oauth_server.resources', [
            'mcp' => ['uri' => self::MCP, 'scopes' => ['mcp:use', 'read']],
            'rest' => ['uri' => self::REST, 'scopes' => ['read']],
            'open' => ['uri' => self::OPEN],
        ]);
        $app['config']->set('bherila-auth.provider_api.enabled', true);
        $app['config']->set('auth.guards.local', ['driver' => 'local-test']);
        $app['config']->set('auth.guards.agent', ['driver' => 'provider-api', 'fallback' => 'local']);
        $app['config']->set('auth.guards.provider-only', ['driver' => 'provider-api']);
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider', 64)->nullable();
            $table->string('oauth_subject', 191)->nullable();
            $table->boolean('is_disabled')->default(false);
        });
    }

    protected function setUp(): void
    {
        parent::setUp();
        self::$private ??= openssl_pkey_new(['private_key_bits' => 3072]);
        $this->jwk = ApiKeySet::publicJwk(self::$private);
        Http::fake([self::KEYS => fn () => $this->keysDown ? Http::response(status: 503) : Http::response(['keys' => [$this->jwk]])]);

        // The fallback: any bearer token it is handed becomes the local person, so a test can
        // tell whether a token reached it.
        Auth::viaRequest('local-test', fn (Request $request): ?User => $request->bearerToken() === null ? null
            : User::query()->where('email', 'local@example.test')->first());
        User::query()->create(['name' => 'Local', 'email' => 'local@example.test', 'password' => 'x']);
        $this->person = User::query()->create(['name' => 'Person', 'email' => 'person@example.test', 'password' => 'x',
            'oauth_provider' => 'login', 'oauth_subject' => 'subject-1']);

        $this->app->make(ExceptionHandler::class)->renderable(
            fn (AuthenticationException $error, Request $request) => OAuthProtectedResource::unauthenticated($request));

        foreach (['mcp', 'rest', 'open'] as $resource) {
            Route::get("/{$resource}", fn (Request $request) => [
                'user' => $request->user()->email,
                'scopes' => ProviderAccessToken::fromRequest($request)?->scopes(),
                'token_can_read' => $request->user()->tokenCan('read'),
            ])->middleware([ExpectOAuthResource::class.":{$resource}", 'auth:agent']);
        }
        // The documented configuration inside Laravel's `api` group, whose SubstituteBindings
        // would otherwise pull authentication ahead of the resource declaration.
        Route::middleware('api')->get('/grouped/mcp', fn (Request $request) => ['user' => $request->user()->email])
            ->middleware([ExpectOAuthResource::class.':mcp', 'auth:agent']);
        Route::get('/undeclared', fn (Request $request) => ['user' => $request->user()->email])->middleware('auth:agent');
        Route::get('/mcp/read', fn () => ['ok' => true])
            ->middleware([ExpectOAuthResource::class.':mcp', 'auth:provider-only', RequireScopes::class.':mcp:use,read']);
    }

    private function token(array $claims = [], array $headers = []): string
    {
        $now = now()->timestamp;

        return JWT::encode([
            'iss' => self::ISSUER, 'sub' => 'subject-1', 'aud' => self::MCP, 'client_id' => 'agent',
            'iat' => $now, 'nbf' => $now, 'exp' => $now + 300, 'scope' => 'mcp:use',
            'credential_version' => 1, 'jti' => 'token-1', ...$claims,
        ], self::$private, 'RS256', $this->jwk['kid'], ['typ' => 'at+jwt', ...$headers]);
    }

    public function test_a_provider_token_reaches_the_bound_account_for_its_own_resource_only(): void
    {
        $this->withToken($this->token(['scope' => 'mcp:use read']))->getJson('/mcp')
            ->assertOk()->assertJson(['user' => 'person@example.test', 'scopes' => ['mcp:use', 'read'], 'token_can_read' => true]);

        // Another resource of the same application is another audience.
        $this->withToken($this->token())->getJson('/rest')
            ->assertUnauthorized()
            ->assertHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Authentication is required.", resource_metadata="https://app.example.test/.well-known/oauth-protected-resource/api/v1"');
        $this->withToken($this->token(['aud' => self::REST, 'scope' => 'read']))->getJson('/rest')
            ->assertOk()->assertJsonPath('user', 'person@example.test');
    }

    public function test_the_resource_is_declared_before_authentication_inside_the_api_group(): void
    {
        $this->withToken($this->token())->getJson('/grouped/mcp')->assertOk()->assertJsonPath('user', 'person@example.test');
    }

    public function test_the_resource_ceiling_and_declaration_bound_what_a_provider_token_may_carry(): void
    {
        $this->withToken($this->token(['scope' => 'mcp:use admin']))->getJson('/mcp')->assertUnauthorized();
        // A resource without a declared ceiling admits no provider token.
        $this->withToken($this->token(['aud' => self::OPEN]))->getJson('/open')->assertUnauthorized();
        // Nor does a route that declares no resource.
        $this->withToken($this->token())->getJson('/undeclared')->assertUnauthorized();
    }

    public function test_tokens_are_routed_by_header_and_never_cross_over(): void
    {
        // Not a provider token: the fallback decides, and the provider's keys are never read.
        $this->withToken('local-opaque-token')->getJson('/mcp')->assertOk()->assertJsonPath('user', 'local@example.test');
        $this->withToken($this->token(headers: ['typ' => 'JWT']))->getJson('/mcp')->assertJsonPath('user', 'local@example.test');
        Http::assertNothingSent();

        // A provider-shaped token that fails verification is refused, never handed to the fallback.
        $forged = substr($this->token(), 0, -4).'AAAA';
        $this->withToken($forged)->getJson('/mcp')->assertUnauthorized();
        $this->withToken($this->token(['iss' => 'https://other.example.test/']))->getJson('/mcp')->assertUnauthorized();
    }

    public function test_a_user_set_explicitly_survives_the_requests_that_follow(): void
    {
        $this->actingAs($this->person, 'agent');
        $this->getJson('/mcp')->assertOk()->assertJsonPath('user', 'person@example.test');
        $this->getJson('/mcp')->assertOk()->assertJsonPath('user', 'person@example.test');

        // Also after a token was resolved, for the same person or another.
        $this->app['auth']->forgetGuards();
        $local = User::query()->where('email', 'local@example.test')->firstOrFail();
        foreach ([$this->person, $local] as $user) {
            $this->getJson('/mcp', ['Authorization' => 'Bearer '.$this->token()])->assertOk();
            $this->actingAs($user, 'agent')->getJson('/mcp')->assertOk()->assertJsonPath('user', $user->email);
            $this->app['auth']->forgetGuards();
        }

        // One set on the fallback guard is the fallback's to keep.
        $this->actingAs($local, 'local');
        for ($i = 0; $i < 2; $i++) {
            $this->getJson('/mcp')->assertOk()->assertJsonPath('user', 'local@example.test');
        }
    }

    public function test_a_user_resolved_from_a_token_never_reaches_the_next_request(): void
    {
        // One guard instance throughout, as in a worker that keeps its guards between requests.
        $guard = Auth::guard('agent');
        foreach ([$this->token(), 'local-token'] as $token) {
            $this->getJson('/mcp', ['Authorization' => 'Bearer '.$token])->assertOk();
            $this->assertTrue($guard->hasUser());
            // Setting the resolved instance again does not make it explicit.
            $guard->setUser($guard->user());
            $this->getJson('/mcp')->assertUnauthorized();
            $this->assertFalse($guard->hasUser());
        }

        // The explicit mark does not outlive its user.
        $guard->setUser($this->person);
        $guard->forgetUser();
        $this->getJson('/mcp', ['Authorization' => 'Bearer '.$this->token()])->assertOk();
        $this->getJson('/mcp')->assertUnauthorized();
        $this->assertSame($guard, Auth::guard('agent'));
    }

    public function test_switched_off_the_guard_refuses_provider_tokens_and_keeps_the_fallback(): void
    {
        config(['bherila-auth.provider_api.enabled' => false]);

        $this->withToken($this->token())->getJson('/mcp')->assertUnauthorized();
        $this->withToken('local-opaque-token')->getJson('/mcp')->assertOk()->assertJsonPath('user', 'local@example.test');
        Http::assertNothingSent();
    }

    public function test_an_unknown_subject_is_not_provisioned_and_a_refused_account_gets_no_user(): void
    {
        $this->withToken($this->token(['sub' => 'subject-2']))->getJson('/mcp')
            ->assertForbidden()->assertJsonPath('error', 'account_not_provisioned');
        // Bound to the same subject at another provider is a different person.
        $this->person->forceFill(['oauth_provider' => 'elsewhere'])->save();
        $this->withToken($this->token())->getJson('/mcp')->assertForbidden();

        $this->person->forceFill(['oauth_provider' => 'login', 'is_disabled' => true])->save();
        $this->withToken($this->token())->getJson('/mcp')->assertUnauthorized();
    }

    public function test_a_provider_outage_without_cached_keys_is_retryable_not_a_refusal(): void
    {
        $this->keysDown = true;

        $this->withToken($this->token())->getJson('/mcp')
            ->assertStatus(503)->assertHeader('Retry-After', '30')->assertJsonPath('error', 'temporarily_unavailable');
    }

    public function test_required_scopes_answer_with_an_insufficient_scope_challenge(): void
    {
        $this->withToken($this->token(['scope' => 'mcp:use read']))->getJson('/mcp/read')->assertOk();
        $this->withToken($this->token())->getJson('/mcp/read')
            ->assertForbidden()
            ->assertJsonPath('error', 'insufficient_scope')
            ->assertHeader('WWW-Authenticate', 'Bearer error="insufficient_scope", scope="mcp:use read", resource_metadata="https://app.example.test/.well-known/oauth-protected-resource/api/mcp"');
        // The provider-only guard has no fallback.
        $this->withToken('local-opaque-token')->getJson('/mcp/read')->assertUnauthorized();
    }

    public function test_discovery_names_the_provider_only_once_it_is_advertised(): void
    {
        $this->assertSame(['https://app.example.test/'], OAuthProtectedResource::metadata(resource: 'mcp')['authorization_servers']);

        config(['bherila-auth.provider_api.advertise' => true]);
        $this->assertSame([self::ISSUER], OAuthProtectedResource::metadata(resource: 'mcp')['authorization_servers']);

        config(['bherila-auth.provider_api.enabled' => false]);
        $this->assertSame(['https://app.example.test/'], OAuthProtectedResource::metadata(resource: 'mcp')['authorization_servers']);
    }

    public function test_a_guard_cannot_fall_back_to_itself(): void
    {
        config(['auth.guards.loop' => ['driver' => 'provider-api', 'fallback' => 'loop']]);

        $this->expectException(LogicException::class);
        Auth::guard('loop');
    }
}
