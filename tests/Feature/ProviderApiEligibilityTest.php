<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\Http\Middleware\RequireScopes;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibilityAnswer;
use BWH\Auth\Testing\ProviderApiTestIssuer;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Closure;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use RuntimeException;

/** `provider_api.check_eligibility`: the application asks its own handler where introspection cannot. */
final class ProviderApiEligibilityTest extends TestCase
{
    private const REST = 'https://app.example.test/api/v1';

    private const PERSONAL = 'amp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKl';

    private string $token;

    /** @var list<list<mixed>> */
    private array $asked = [];

    /** @var Closure(): ApiEligibilityAnswer */
    private Closure $answer;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.oauth_client.provider', 'login');
        $app['config']->set('bherila-auth.oauth_server.resources', ['rest' => ['uri' => self::REST, 'scopes' => ['records:read', 'records:write']]]);
        $app['config']->set('bherila-auth.provider_api.sensitive_scopes', 'records:write');
        $app['config']->set('bherila-auth.provider_api.introspection', ['client_id' => 'api-introspection-records', 'client_secret' => 'secret']);
        $app['config']->set('bherila-auth.provider_api.personal_tokens.enabled', true);
        $app['config']->set('bherila-auth.provider_api.catalog.api', 'records');
        $app['config']->set('bherila-auth.provider_api.check_eligibility', true);
        $app['config']->set('cache.default', 'array');
        $app['config']->set('auth.guards.agent', ['driver' => 'provider-api']);

        $this->answer = ApiEligibilityAnswer::all(...);
        $app->bind(ApiEligibility::class, fn (): ApiEligibility => new class(function (mixed ...$question): ApiEligibilityAnswer {
            $this->asked[] = $question;

            return ($this->answer)();
        }) implements ApiEligibility
        {

            public function __construct(private Closure $ask) {}

            public function answer(string $subject, string $api, string $resource, array $scopes): ApiEligibilityAnswer
            {
                return ($this->ask)($subject, $api, $resource, $scopes);
            }
        });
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
        $issuer = ProviderApiTestIssuer::install();
        $user = User::query()->create(['name' => 'Person', 'email' => 'person@example.test', 'password' => 'x',
            'oauth_provider' => 'login', 'oauth_subject' => 'subject-1']);
        $this->token = $issuer->tokenFor($user, 'rest', 'records:read records:write', ['jti' => 'token-1']);

        $shared = ['active' => true, 'iss' => ProviderApiTestIssuer::DEFAULT_ISSUER, 'sub' => 'subject-1', 'aud' => self::REST, 'resource' => self::REST,
            'scope' => 'records:read records:write', 'exp' => now()->addDay()->timestamp];
        Http::fake(fn ($request) => Http::response($request['token'] === self::PERSONAL
            ? [...$shared, 'jti' => 'personal-1', 'credential_version' => 0] : [...$shared, 'jti' => 'token-1', 'client_id' => 'test-client']));

        foreach (['read' => ':records:read', 'write' => ':records:read,records:write', 'any' => ''] as $path => $scopes) {
            Route::get('/rest/'.$path, fn () => ['ok' => true])->middleware([ExpectOAuthResource::class.':rest', 'auth:agent', RequireScopes::class.$scopes]);
        }
    }

    public function test_it_asks_on_sensitive_operations_and_on_every_personal_token_call(): void
    {
        $this->withToken($this->token)->getJson('/rest/read')->assertOk();
        $this->assertSame([], $this->asked);

        $this->withToken($this->token)->getJson('/rest/write')->assertOk();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
        // No scope required: asked about the token's own.
        $this->withToken(self::PERSONAL)->getJson('/rest/any')->assertOk();
        $this->assertSame([
            ['subject-1', 'records', self::REST, ['records:read', 'records:write']],
            ['subject-1', 'records', self::REST, ['records:read']],
            ['subject-1', 'records', self::REST, ['records:read', 'records:write']],
        ], $this->asked);
    }

    public function test_a_withheld_scope_is_refused_and_one_not_required_is_not(): void
    {
        $this->answer = fn (): ApiEligibilityAnswer => ApiEligibilityAnswer::some(['records:read']);
        foreach ([$this->token, self::PERSONAL] as $token) {
            $this->withToken($token)->getJson('/rest/write')->assertForbidden()->assertHeaderContains('Cache-Control', 'no-store')
                ->assertJsonPath('error', 'account_not_eligible')->assertJsonPath('reason', 'not_permitted');
        }
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
        $this->withToken(self::PERSONAL)->getJson('/rest/any')->assertOk();

        $this->answer = fn (): ApiEligibilityAnswer => ApiEligibilityAnswer::none('suspended');
        foreach (['/rest/read', '/rest/any'] as $path) {
            $this->withToken(self::PERSONAL)->getJson($path)->assertForbidden()->assertJsonPath('reason', 'suspended');
        }
        $this->answer = fn (): ApiEligibilityAnswer => ApiEligibilityAnswer::none('not_provisioned');
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertForbidden()->assertJsonPath('error', 'account_not_provisioned');
    }

    public function test_a_check_that_cannot_be_made_fails_closed(): void
    {
        Exceptions::fake();
        $refused = fn () => $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertStatus(503)
            ->assertJsonPath('error', 'temporarily_unavailable')->assertHeader('Retry-After');

        $this->answer = fn () => throw new RuntimeException('database gone');
        $refused();
        Exceptions::assertReported(fn (RuntimeException $failure): bool => $failure->getMessage() === 'database gone');

        $this->answer = ApiEligibilityAnswer::all(...);
        config(['bherila-auth.provider_api.catalog.api' => null]);
        $refused();
        config(['bherila-auth.provider_api.catalog.api' => 'records']);
        unset($this->app[ApiEligibility::class]);
        $refused();
    }

    public function test_binding_the_handler_alone_changes_nothing(): void
    {
        config(['bherila-auth.provider_api.check_eligibility' => false]);
        $this->answer = fn (): ApiEligibilityAnswer => ApiEligibilityAnswer::none('suspended');
        $this->withToken($this->token)->getJson('/rest/write')->assertOk();
        $this->withToken(self::PERSONAL)->getJson('/rest/read')->assertOk();
        $this->assertSame([], $this->asked);
        $this->assertFalse((require __DIR__.'/../../config/bherila-auth.php')['provider_api']['check_eligibility']);
    }
}
