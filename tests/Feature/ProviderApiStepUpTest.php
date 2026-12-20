<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\Http\Middleware\RequireRecentAuthentication;
use BWH\Auth\Testing\ProviderApiTestIssuer;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;

final class ProviderApiStepUpTest extends TestCase
{
    private const string RESISTANT = 'urn:auth-manager:acr:phishing-resistant';

    private ProviderApiTestIssuer $issuer;

    private User $user;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.oauth_client.provider', 'login');
        $app['config']->set('bherila-auth.oauth_server.resources', [
            'mcp' => ['uri' => 'https://app.example.test/api/mcp', 'scopes' => ['mcp:use']],
        ]);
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
        $guarded = [ExpectOAuthResource::class.':mcp', 'auth:agent'];
        Route::get('/mcp/recent', fn () => 'allowed')->middleware([...$guarded, RequireRecentAuthentication::class.':300']);
        Route::get('/mcp/methods', fn () => 'allowed')->middleware([...$guarded, RequireRecentAuthentication::class.':300,amr=otp|hwk|swk']);
        Route::get('/mcp/resistant', fn () => 'allowed')->middleware([...$guarded, RequireRecentAuthentication::class.':3600,acr='.self::RESISTANT]);
    }

    /** @param  array<string, mixed>  $claims */
    private function callWith(string $path, array $claims): TestResponse
    {
        return $this->withToken($this->issuer->tokenFor($this->user, 'mcp', 'mcp:use', $claims))->getJson($path);
    }

    public function test_a_token_from_a_recent_authentication_passes(): void
    {
        $this->callWith('/mcp/recent', ['auth_time' => now()->subMinutes(4)->timestamp])->assertOk()->assertSee('allowed');
        $this->callWith('/mcp/methods', ['amr' => ['pwd', 'otp', 'mfa']])->assertOk();
        $this->callWith('/mcp/resistant', ['amr' => ['swk'], 'acr' => self::RESISTANT])->assertOk();
    }

    public function test_an_old_authentication_gets_the_rfc_9470_challenge(): void
    {
        $response = $this->callWith('/mcp/recent', ['auth_time' => now()->subMinutes(10)->timestamp])
            ->assertUnauthorized()
            ->assertJson(['error' => 'insufficient_user_authentication', 'max_age' => 300, 'acr_values' => []]);

        $this->assertSame(
            'Bearer error="insufficient_user_authentication", '
            .'error_description="A more recent or stronger authentication is required.", '
            .'resource_metadata="https://app.example.test/.well-known/oauth-protected-resource/api/mcp", '
            .'max_age="300"',
            $response->headers->get('WWW-Authenticate'),
        );
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function test_the_wrong_methods_or_rung_name_what_is_needed(): void
    {
        $this->callWith('/mcp/methods', ['amr' => ['pwd']])->assertUnauthorized()
            ->assertHeader('WWW-Authenticate', 'Bearer error="insufficient_user_authentication", '
                .'error_description="A more recent or stronger authentication is required.", '
                .'resource_metadata="https://app.example.test/.well-known/oauth-protected-resource/api/mcp", '
                .'max_age="300", acr_values="urn:auth-manager:amr:otp urn:auth-manager:amr:hwk urn:auth-manager:amr:swk"');

        // A rung is read only from acr: a passkey in amr doesn't stand in for it.
        $this->callWith('/mcp/resistant', ['amr' => ['hwk'], 'acr' => 'urn:auth-manager:acr:single'])->assertUnauthorized()
            ->assertJson(['acr_values' => [self::RESISTANT], 'max_age' => 3600]);
    }

    public function test_a_token_without_authentication_claims_is_never_satisfied(): void
    {
        $this->callWith('/mcp/recent', ['auth_time' => null])->assertUnauthorized()
            ->assertJsonPath('error', 'insufficient_user_authentication');
        $this->callWith('/mcp/methods', ['amr' => null])->assertUnauthorized();
        $this->callWith('/mcp/resistant', ['acr' => null, 'amr' => ['hwk']])->assertUnauthorized();
        // An auth_time from the future, beyond the allowed clock skew, proves nothing.
        $this->callWith('/mcp/recent', ['auth_time' => now()->addMinutes(5)->timestamp])->assertUnauthorized();
    }

    public function test_a_bearer_request_with_no_provider_token_and_no_session_is_challenged(): void
    {
        Route::get('/local', fn () => 'allowed')->middleware(['auth', RequireRecentAuthentication::class.':300']);

        $this->actingAs($this->user)->getJson('/local')->assertUnauthorized()
            ->assertJsonPath('error', 'insufficient_user_authentication')
            ->assertJsonPath('max_age', 300);
    }

    public function test_an_unauthenticated_request_still_gets_the_plain_401(): void
    {
        $this->getJson('/mcp/recent')->assertUnauthorized();
    }
}
