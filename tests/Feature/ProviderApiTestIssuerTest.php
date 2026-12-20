<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\Http\Middleware\RequireScopes;
use BWH\Auth\OAuth\Api\ProviderAccessToken;
use BWH\Auth\Testing\ProviderApiTestIssuer;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use LogicException;

final class ProviderApiTestIssuerTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.oauth_client.provider', 'login');
        $app['config']->set('bherila-auth.oauth_server.resources', [
            'mcp' => ['uri' => 'https://app.example.test/api/mcp', 'scopes' => ['mcp:use', 'read']],
            'rest' => ['uri' => 'https://app.example.test/api/v1', 'scopes' => ['read']],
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
        Route::get('/mcp', fn (Request $request) => [
            'user' => $request->user()->email,
            'amr' => ProviderAccessToken::fromRequest($request)->amr(),
            'auth_time' => ProviderAccessToken::fromRequest($request)->authTime(),
        ])->middleware([ExpectOAuthResource::class.':mcp', 'auth:agent', RequireScopes::class.':mcp:use']);
    }

    public function test_tokens_it_mints_pass_the_guard_without_a_provider(): void
    {
        Http::preventStrayRequests();
        $issuer = ProviderApiTestIssuer::install();
        $user = User::query()->create(['name' => 'Person', 'email' => 'person@example.test', 'password' => 'x',
            'oauth_provider' => 'login', 'oauth_subject' => 'subject-1']);

        $this->withToken($issuer->tokenFor($user, 'mcp', ['mcp:use']))->getJson('/mcp')
            ->assertOk()->assertJson(['user' => 'person@example.test', 'amr' => ['pwd']]);
        $this->withToken($issuer->tokenFor($user, 'mcp', 'mcp:use', ['amr' => ['otp'], 'auth_time' => 1_900_000_000]))->getJson('/mcp')
            ->assertJson(['amr' => ['otp'], 'auth_time' => 1_900_000_000]);

        // The tokens are real: the guard still checks audience, scopes, header and claims.
        $this->withToken($issuer->tokenFor($user, 'rest', 'read'))->getJson('/mcp')->assertUnauthorized();
        $this->withToken($issuer->tokenFor($user, 'mcp', 'read'))->getJson('/mcp')->assertForbidden();
        $this->withToken($issuer->token('subject-1', 'mcp', 'mcp:use', headers: ['typ' => 'JWT']))->getJson('/mcp')->assertUnauthorized();
        $this->withToken($issuer->token('subject-1', 'mcp', 'mcp:use', ['jti' => null]))->getJson('/mcp')->assertUnauthorized();
        $this->withToken($issuer->token('subject-2', 'https://app.example.test/api/mcp', 'mcp:use'))->getJson('/mcp')->assertForbidden()
            ->assertJsonPath('error', 'account_not_provisioned');

        $this->assertSame(ProviderApiTestIssuer::DEFAULT_ISSUER, config('bherila-auth.provider_api.issuer'));
        $this->assertFileExists(config('bherila-auth.provider_api.pinned_jwks_file'));
    }

    public function test_it_keeps_a_configured_issuer_and_an_unbound_account_has_no_token(): void
    {
        config(['bherila-auth.provider_api.issuer' => 'https://login.example.test/auth']);
        $issuer = ProviderApiTestIssuer::install();
        $this->assertSame('https://login.example.test/auth', $issuer->issuer);

        $this->expectException(LogicException::class);
        $issuer->tokenFor(User::query()->create(['name' => 'Local', 'email' => 'local@example.test', 'password' => 'x']), 'mcp', 'mcp:use');
    }

    public function test_an_account_bound_at_another_provider_has_no_token(): void
    {
        $issuer = ProviderApiTestIssuer::install();

        $this->expectException(LogicException::class);
        $issuer->tokenFor(User::query()->create(['name' => 'Elsewhere', 'email' => 'elsewhere@example.test', 'password' => 'x',
            'oauth_provider' => 'elsewhere', 'oauth_subject' => 'subject-1']), 'mcp', 'mcp:use');
    }

    public function test_it_refuses_to_install_outside_testing_and_local(): void
    {
        $this->app['env'] = 'production';

        try {
            ProviderApiTestIssuer::install();
            $this->fail('The test issuer installed in production.');
        } catch (LogicException) {
            $this->assertFalse((bool) config('bherila-auth.provider_api.enabled'));
        } finally {
            // Teardown rolls back migrations, which asks for confirmation in production.
            $this->app['env'] = 'testing';
        }
    }
}
