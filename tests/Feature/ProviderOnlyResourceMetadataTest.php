<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Server\AgentOAuthServer;
use BWH\Auth\OAuth\Server\OAuthProtectedResource;
use BWH\Auth\Tests\TestCase;
use Illuminate\Routing\Route as RegisteredRoute;
use Illuminate\Routing\RouteCollection;
use Illuminate\Support\Facades\Route;

/** RFC 9728 documents of an application that takes provider tokens and runs no authorization server. */
final class ProviderOnlyResourceMetadataTest extends TestCase
{
    private const APP = 'https://app.example.test';

    private const PROVIDER = 'https://login.example.test/auth';

    private const DOCUMENTS = ['/.well-known/oauth-protected-resource/api/mcp', '/.well-known/oauth-protected-resource/api/v1'];

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('app.url', self::APP);
        $app['config']->set('bherila-auth.oauth_client.issuer', self::PROVIDER);
        $app['config']->set('bherila-auth.oauth_server.issuer', self::APP);
        $app['config']->set('bherila-auth.oauth_server.resources', [
            'mcp' => ['uri' => self::APP.'/api/mcp', 'scopes' => ['mcp:use', 'records:read']],
            'rest' => ['uri' => self::APP.'/api/v1', 'scopes' => ['records:read']],
        ]);
        $app['config']->set('bherila-auth.oauth_server.cors.allowed_origins', ['https://agent.example.test']);
        $app['config']->set('bherila-auth.provider_api.enabled', true);
        $app['config']->set('bherila-auth.provider_api.advertise', true);
    }

    public function test_each_resource_names_the_provider_without_a_local_server(): void
    {
        AgentOAuthServer::protectedResourceRoutes();

        $this->getJson(self::DOCUMENTS[0])->assertOk()->assertExactJson([
            'resource' => self::APP.'/api/mcp', 'authorization_servers' => [self::PROVIDER],
            'scopes_supported' => ['mcp:use', 'records:read'], 'bearer_methods_supported' => ['header'],
        ])->assertHeaderContains('Cache-Control', 'public');
        $this->getJson(self::DOCUMENTS[1])->assertOk()->assertJsonPath('resource', self::APP.'/api/v1')
            ->assertJsonPath('scopes_supported', ['records:read']);
        // Where the challenges point.
        $this->assertSame(self::APP.self::DOCUMENTS[0], OAuthProtectedResource::metadataUrl('mcp'));
        $this->options(self::DOCUMENTS[0], headers: ['Origin' => 'https://agent.example.test'])->assertNoContent();
    }

    public function test_only_the_documents_are_registered(): void
    {
        Route::setRoutes(new RouteCollection);
        AgentOAuthServer::protectedResourceRoutes();
        $this->assertSame(self::DOCUMENTS, array_map(static fn (RegisteredRoute $route): string => '/'.$route->uri(), Route::getRoutes()->getRoutes()));
        $this->assertServesNoAuthorizationServer();
    }

    public function test_the_full_route_set_serves_nothing_else_while_the_local_server_is_off(): void
    {
        AgentOAuthServer::routes();
        $this->getJson(self::DOCUMENTS[0])->assertOk()->assertJsonPath('authorization_servers', [self::PROVIDER]);
        $this->assertServesNoAuthorizationServer();
    }

    public function test_a_server_that_is_off_is_not_named_and_neither_switch_means_no_document(): void
    {
        AgentOAuthServer::routes();
        config(['bherila-auth.provider_api.advertise' => false]);
        $this->getJson(self::DOCUMENTS[0])->assertOk()->assertJsonMissingPath('authorization_servers');
        config(['bherila-auth.oauth_server.enabled' => true]);
        $this->getJson(self::DOCUMENTS[0])->assertOk()->assertJsonPath('authorization_servers', [self::APP]);

        config(['bherila-auth.oauth_server.enabled' => false, 'bherila-auth.provider_api.enabled' => false]);
        $this->getJson(self::DOCUMENTS[0])->assertNotFound();
        $this->options(self::DOCUMENTS[0], headers: ['Origin' => 'https://agent.example.test'])->assertNotFound();
    }

    private function assertServesNoAuthorizationServer(): void
    {
        foreach (['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration', '/oauth/authorize'] as $path) {
            $this->getJson($path)->assertNotFound();
        }
        foreach (['/oauth/register', '/oauth/token', '/oauth/authorize'] as $path) {
            // 405 where only a preflight route exists, which answers 404 itself.
            $this->assertContains($this->postJson($path, ['redirect_uris' => ['https://agent.example.test/callback']])->status(), [404, 405]);
            $this->options($path, headers: ['Origin' => 'https://agent.example.test'])->assertNotFound();
        }
    }
}
