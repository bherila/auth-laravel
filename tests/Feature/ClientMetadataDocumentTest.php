<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\AuthServiceProvider;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Server\AgentOAuthServer;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentClients;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentRefused;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentTransport;
use BWH\Auth\OAuth\Server\ClientMetadata\FetchedClientMetadataDocument;
use BWH\Auth\OAuth\Server\ClientMetadata\HostResolver;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\Auth\Tests\Fixtures\FakeClientMetadataDocumentTransport;
use BWH\Auth\Tests\Fixtures\FakeHostResolver;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Once;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Client ID Metadata Documents end to end: a URL client ID is resolved through a fake resolver
 * and transport (so every SSRF guard is exercised without the network), mapped onto a Passport
 * client, consented to and exchanged for tokens.
 */
final class ClientMetadataDocumentTest extends TestCase
{
    private const APP = 'https://app.example.test';

    private const CLIENT = 'https://agent.example.com/oauth/client.json';

    private const REDIRECT = 'https://agent.example.com/oauth/callback';

    private FakeHostResolver $resolver;

    private FakeClientMetadataDocumentTransport $transport;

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
            ['mcp:use' => 'Connect through MCP', 'items:read' => 'Read items', 'items:write' => 'Write items'],
            ['resource_required_scopes' => ['mcp:use'], 'client_metadata_documents' => ['enabled' => true]],
            self::APP,
        ));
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
        $this->resolver = new FakeHostResolver(['agent.example.com' => ['93.184.216.34', '2606:4700::1111']]);
        $this->transport = new FakeClientMetadataDocumentTransport;
        $this->app->instance(HostResolver::class, $this->resolver);
        $this->app->instance(ClientMetadataDocumentTransport::class, $this->transport);
        $this->transport->serve(self::CLIENT, $this->document());
    }

    protected function tearDown(): void
    {
        Passport::tokensCan([]);
        parent::tearDown();
    }

    public function test_support_is_advertised_only_when_enabled(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
            ->assertJsonPath('client_id_metadata_document_supported', true)
            ->assertJsonPath('registration_endpoint', self::APP.'/oauth/register');

        config(['bherila-auth.oauth_server.client_metadata_documents.enabled' => false]);
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
            ->assertJsonMissingPath('client_id_metadata_document_supported');
    }

    public function test_nothing_is_fetched_while_the_feature_is_off(): void
    {
        config(['bherila-auth.oauth_server.client_metadata_documents.enabled' => false]);

        $this->authorize($this->user(), self::CLIENT)->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->assertSame([], $this->transport->fetches);
        $this->assertSame([], $this->resolver->lookups);
    }

    public function test_a_url_client_completes_the_code_flow_and_refreshes(): void
    {
        $user = $this->user();
        $verifier = $this->verifier();

        $consent = $this->authorize($user, self::CLIENT, 'mcp:use items:read', $verifier)->assertOk()
            ->assertSee('Unverified application')
            ->assertSee('Example Agent (agent.example.com)')
            ->assertSee('agent.example.com')
            ->assertSee(self::REDIRECT)
            ->assertDontSee('This application registered automatically');
        $this->assertStringContainsString(self::CLIENT, (string) $consent->getContent());

        $this->assertCount(1, $this->transport->fetches);
        $this->assertSame(['93.184.216.34', '2606:4700::1111'], $this->transport->fetches[0]['addresses'], 'The fetch is pinned to the vetted answers');

        $client = Passport::client()->newQuery()->sole();
        $this->assertFalse($client->confidential());
        $this->assertFalse($client->firstParty());
        $this->assertNotNull($client->getAttribute('dynamically_registered_at'));
        $this->assertSame(['mcp:use', 'items:read', 'items:write'], $client->getAttribute('scopes'));
        $this->assertSame([self::REDIRECT], $client->getAttribute('redirect_uris'));

        $code = $this->approve($user);
        $tokens = $this->exchange($code, $verifier)->assertOk()->json();
        $this->assertSame(self::APP.'/api/v1', OAuthResourceIndicator::tokenClaims($tokens['access_token'])['resource'] ?? null);

        $refreshed = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token', 'client_id' => self::CLIENT, 'refresh_token' => $tokens['refresh_token'],
        ], ['Accept' => 'application/json'])->assertOk()->json();
        $this->assertArrayHasKey('access_token', $refreshed);
        $this->assertCount(1, $this->transport->fetches, 'The token endpoint never fetches');

        $audit = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_OAUTH_CLIENT_METADATA_AUTHORIZED)->sole();
        $this->assertSame($user->getKey(), $audit->user_id);
        $this->assertSame(self::CLIENT, $audit->metadata['client_id']);
        $this->assertSame('agent.example.com', $audit->metadata['client_host']);
        $this->assertSame(['mcp:use', 'items:read'], $audit->metadata['scopes']);
        $this->assertFalse($audit->metadata['trusted']);
    }

    public function test_a_second_authorization_uses_the_cache_and_the_same_client(): void
    {
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->authorize($user, self::CLIENT)->assertOk();

        $this->assertCount(1, $this->transport->fetches);
        $this->assertSame(1, Passport::client()->newQuery()->count());
        $this->assertSame(1, DB::table(ClientMetadataDocumentClients::TABLE)->count());
    }

    public function test_cache_control_is_honored_within_the_bounds(): void
    {
        $this->transport->serve(self::CLIENT, $this->document(), 'public, max-age=5');
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();

        // max-age=5 is held to the 300-second minimum.
        $this->travel(299)->seconds();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertCount(1, $this->transport->fetches);

        $this->travel(2)->seconds();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertCount(2, $this->transport->fetches);

        // A long max-age is held to the maximum (a day).
        $this->transport->serve(self::CLIENT, $this->document(), 'max-age=31536000');
        $this->travel(301)->seconds();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertCount(3, $this->transport->fetches);
        $this->travel(86_401)->seconds();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertCount(4, $this->transport->fetches);
    }

    public function test_a_failure_is_cached_briefly_and_audited_once(): void
    {
        $this->transport->responses[self::CLIENT] = new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::TIMEOUT);
        $user = $this->user();

        $this->authorize($user, self::CLIENT)->assertStatus(503)->assertJsonPath('error', 'temporarily_unavailable');
        $this->authorize($user, self::CLIENT)->assertStatus(503);
        $this->assertCount(1, $this->transport->fetches);
        $this->assertSame(['timeout'], $this->rejections());

        $this->transport->serve(self::CLIENT, $this->document());
        $this->travel(61)->seconds();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertCount(2, $this->transport->fetches);
    }

    public function test_the_cache_is_keyed_by_the_exact_url_and_can_be_forgotten(): void
    {
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();

        $this->artisan('bherila-auth:forget-client-metadata-document', ['client_id' => self::CLIENT])->assertSuccessful();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertCount(2, $this->transport->fetches);

        // Another URL on the same host is another client, with a document of its own.
        $other = 'https://agent.example.com/oauth/other.json';
        $this->transport->serve($other, $this->document(['client_id' => $other]));
        $this->authorize($user, $other)->assertOk();
        $this->assertCount(3, $this->transport->fetches);
        $this->assertSame(2, Passport::client()->newQuery()->count());
    }

    public function test_a_changed_document_updates_the_client_and_its_redirect_uris(): void
    {
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();

        $moved = 'https://agent.example.com/oauth/new-callback';
        $this->transport->serve(self::CLIENT, $this->document(['redirect_uris' => [$moved], 'client_name' => 'Renamed Agent']));
        $this->artisan('bherila-auth:forget-client-metadata-document', ['client_id' => self::CLIENT]);
        // Passport memoizes client lookups for the process; a real request starts without them.
        Once::flush();

        $this->authorize($user, self::CLIENT)->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->authorize($user, self::CLIENT, redirectUri: $moved)->assertOk()->assertSee('Renamed Agent');
        $client = Passport::client()->newQuery()->sole();
        $this->assertSame([$moved], $client->getAttribute('redirect_uris'));
        $this->assertSame('Renamed Agent', $client->getAttribute('name'));
    }

    public function test_the_redirect_uri_must_match_the_document_exactly(): void
    {
        $user = $this->user();
        foreach ([self::REDIRECT.'/extra', self::REDIRECT.'?x=1', 'https://evil.example.com/oauth/callback', strtoupper(self::REDIRECT)] as $redirect) {
            $response = $this->authorize($user, self::CLIENT, redirectUri: $redirect);
            $this->assertFalse($response->isRedirect(), $redirect);
            $response->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        }
    }

    public function test_a_native_client_may_use_a_loopback_redirect_on_any_port(): void
    {
        $this->transport->serve(self::CLIENT, $this->document(['redirect_uris' => ['http://127.0.0.1/callback'], 'application_type' => 'native']));

        $this->authorize($this->user(), self::CLIENT, redirectUri: 'http://127.0.0.1:53123/callback')->assertOk();
        $this->authorize($this->user('other@example.test'), self::CLIENT, redirectUri: 'http://127.0.0.1:53123/other')->assertStatus(401);
    }

    public function test_a_web_client_may_not_use_a_loopback_redirect(): void
    {
        $this->transport->serve(self::CLIENT, $this->document(['redirect_uris' => ['http://localhost:8080/callback'], 'application_type' => 'web']));

        $this->authorize($this->user(), self::CLIENT, redirectUri: 'http://localhost:8080/callback')->assertStatus(400);
        $this->assertSame(['invalid_metadata:redirect_uris'], $this->rejections());
    }

    public function test_the_document_must_name_exactly_its_own_url(): void
    {
        foreach ([
            'https://agent.example.com/oauth/client.json/',
            'https://AGENT.example.com/oauth/client.json',
            'https://other.example.com/oauth/client.json',
        ] as $claimed) {
            $this->transport->serve(self::CLIENT, $this->document(['client_id' => $claimed]));
            $this->artisan('bherila-auth:forget-client-metadata-document', ['client_id' => self::CLIENT]);
            $this->authorize($this->user(), self::CLIENT)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
        }
        $this->assertSame(['client_id_mismatch', 'client_id_mismatch', 'client_id_mismatch'], $this->rejections());
        $this->assertSame(0, Passport::client()->newQuery()->count());
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function unacceptableDocuments(): iterable
    {
        yield 'a client secret' => [['client_secret' => 'shh'], 'invalid_metadata:client_secret'];
        yield 'a secret expiry' => [['client_secret_expires_at' => 0], 'invalid_metadata:client_secret_expires_at'];
        yield 'client_secret_basic' => [['token_endpoint_auth_method' => 'client_secret_basic'], 'unsupported_auth_method'];
        yield 'client_secret_post' => [['token_endpoint_auth_method' => 'client_secret_post'], 'unsupported_auth_method'];
        yield 'private_key_jwt' => [['token_endpoint_auth_method' => 'private_key_jwt', 'jwks_uri' => 'https://agent.example.com/jwks'], 'unsupported_auth_method'];
        yield 'an implicit grant' => [['grant_types' => ['authorization_code', 'implicit']], 'invalid_metadata:grant_types'];
        yield 'client credentials only' => [['grant_types' => ['client_credentials']], 'invalid_metadata:grant_types'];
        yield 'a token response' => [['response_types' => ['token']], 'invalid_metadata:response_types'];
        yield 'no redirect uris' => [['redirect_uris' => []], 'invalid_metadata:redirect_uris'];
        yield 'a custom scheme redirect' => [['redirect_uris' => ['myapp://callback']], 'invalid_metadata:redirect_uris'];
        yield 'a fragment redirect' => [['redirect_uris' => [self::REDIRECT.'#x']], 'invalid_metadata:redirect_uris'];
        yield 'too many redirects' => [['redirect_uris' => array_map(fn (int $i): string => self::REDIRECT.$i, range(1, 11))], 'invalid_metadata:redirect_uris'];
        yield 'a control character in the name' => [['client_name' => "Agent\u{202E}gnp.exe"], 'invalid_metadata:client_name'];
        yield 'a long name' => [['client_name' => str_repeat('a', 101)], 'invalid_metadata:client_name'];
        yield 'an unknown application type' => [['application_type' => 'browser'], 'invalid_metadata:application_type'];
        yield 'a non-string scope' => [['scope' => ['items:read']], 'invalid_metadata:scope'];
    }

    /** @param array<string, mixed> $override */
    #[DataProvider('unacceptableDocuments')]
    public function test_unsafe_or_malformed_metadata_is_refused(array $override, string $reason): void
    {
        $this->transport->serve(self::CLIENT, $this->document($override));

        $this->authorize($this->user(), self::CLIENT)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
        $this->assertSame([$reason], $this->rejections());
        $this->assertSame(0, Passport::client()->newQuery()->count());
    }

    public function test_unknown_members_are_ignored_and_scopes_never_exceed_the_catalog(): void
    {
        $this->transport->serve(self::CLIENT, $this->document([
            'scope' => 'items:read admin:everything',
            'software_id' => 'example',
            'tos_uri' => 'https://agent.example.com/tos',
        ]));
        $user = $this->user();

        $this->authorize($user, self::CLIENT, 'items:read')->assertOk();
        $this->assertSame(['items:read'], Passport::client()->newQuery()->sole()->getAttribute('scopes'));

        $refused = $this->authorize($user, self::CLIENT, 'items:write');
        $this->assertStringContainsString('error=invalid_scope', (string) $refused->headers->get('Location'));
        $this->assertStringStartsWith(self::REDIRECT.'?', (string) $refused->headers->get('Location'), 'Only the validated redirect URI receives errors');
    }

    public function test_a_private_address_is_never_fetched(): void
    {
        foreach ([['10.0.0.5'], ['169.254.169.254'], ['::1'], ['::ffff:127.0.0.1'], ['100.100.100.200'], ['fd00:ec2::254']] as $i => $answers) {
            $url = "https://agent.example.com/oauth/client-{$i}.json";
            $this->resolver->answers['agent.example.com'] = $answers;
            $this->authorize($this->user("u{$i}@example.test"), $url)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
        }
        $this->assertSame([], $this->transport->fetches);
        $this->assertSame(array_fill(0, 6, 'forbidden_address'), $this->rejections());
    }

    /** A rebinding resolver that mixes a public answer with a private one gets nothing fetched. */
    public function test_one_private_answer_among_public_ones_refuses_the_host(): void
    {
        $this->resolver->answers['agent.example.com'] = ['93.184.216.34', '127.0.0.1'];

        $this->authorize($this->user(), self::CLIENT)->assertStatus(400);
        $this->assertSame([], $this->transport->fetches);
        $this->assertSame(['forbidden_address'], $this->rejections());
    }

    public function test_a_host_that_does_not_resolve_is_refused(): void
    {
        $this->resolver->answers = [];

        $this->authorize($this->user(), self::CLIENT)->assertStatus(503);
        $this->assertSame([], $this->transport->fetches);
        $this->assertSame(['dns_failure'], $this->rejections());
    }

    /** @return iterable<string, array{FetchedClientMetadataDocument, string, int}> */
    public static function unacceptableResponses(): iterable
    {
        $document = json_encode(['client_id' => self::CLIENT, 'redirect_uris' => [self::REDIRECT]], JSON_UNESCAPED_SLASHES);
        yield 'a redirect' => [new FetchedClientMetadataDocument(302, 'text/html', null, ''), 'redirect', 400];
        yield 'a permanent redirect' => [new FetchedClientMetadataDocument(308, 'application/json', null, (string) $document), 'redirect', 400];
        yield 'not found' => [new FetchedClientMetadataDocument(404, 'application/json', null, '{}'), 'http_status', 503];
        yield 'html' => [new FetchedClientMetadataDocument(200, 'text/html', null, (string) $document), 'content_type', 400];
        yield 'json with a suffix' => [new FetchedClientMetadataDocument(200, 'application/jrd+json', null, (string) $document), 'content_type', 400];
        yield 'no content type' => [new FetchedClientMetadataDocument(200, null, null, (string) $document), 'content_type', 400];
        yield 'invalid json' => [new FetchedClientMetadataDocument(200, 'application/json', null, '{"client_id":'), 'invalid_json', 400];
        yield 'a json array' => [new FetchedClientMetadataDocument(200, 'application/json', null, '["'.self::CLIENT.'"]'), 'invalid_json', 400];
        yield 'a json string' => [new FetchedClientMetadataDocument(200, 'application/json', null, '"'.self::CLIENT.'"'), 'invalid_json', 400];
        yield 'too deep' => [new FetchedClientMetadataDocument(200, 'application/json', null, str_repeat('{"a":', 20).'1'.str_repeat('}', 20)), 'invalid_json', 400];
        yield 'oversized' => [new FetchedClientMetadataDocument(200, 'application/json', null, (string) json_encode(['client_id' => self::CLIENT, 'redirect_uris' => [self::REDIRECT], 'pad' => str_repeat('x', 6000)], JSON_UNESCAPED_SLASHES)), 'oversized', 400];
        yield 'an empty body' => [new FetchedClientMetadataDocument(200, 'application/json', null, ''), 'invalid_json', 400];
    }

    #[DataProvider('unacceptableResponses')]
    public function test_unacceptable_responses_are_refused(FetchedClientMetadataDocument $response, string $reason, int $status): void
    {
        $this->transport->responses[self::CLIENT] = $response;

        $this->authorize($this->user(), self::CLIENT)->assertStatus($status);
        $this->assertSame([$reason], $this->rejections());
        $this->assertSame(5_120, $this->transport->fetches[0]['max_bytes']);
    }

    public function test_fetches_are_rate_limited_per_host(): void
    {
        config(['bherila-auth.oauth_server.client_metadata_documents.rate_limit.per_host_per_minute' => 2]);
        $user = $this->user();
        foreach (range(1, 3) as $i) {
            $url = "https://agent.example.com/oauth/client-{$i}.json";
            $this->transport->serve($url, $this->document(['client_id' => $url]));
        }

        $this->authorize($user, 'https://agent.example.com/oauth/client-1.json')->assertOk();
        $this->authorize($user, 'https://agent.example.com/oauth/client-2.json')->assertOk();
        $this->authorize($user, 'https://agent.example.com/oauth/client-3.json')->assertStatus(503)->assertJsonPath('error', 'temporarily_unavailable');
        $this->assertCount(2, $this->transport->fetches);
        // A cached document costs nothing.
        $this->authorize($user, 'https://agent.example.com/oauth/client-1.json')->assertOk();

        // Another host has its own budget.
        $this->resolver->answers['tool.example.org'] = ['93.184.216.35'];
        $other = 'https://tool.example.org/client.json';
        $this->transport->serve($other, $this->document(['client_id' => $other]));
        $this->authorize($user, $other)->assertOk();

        $this->travel(61)->seconds();
        $this->authorize($user, 'https://agent.example.com/oauth/client-3.json')->assertOk();
    }

    public function test_the_global_fetch_budget_applies_across_hosts(): void
    {
        config(['bherila-auth.oauth_server.client_metadata_documents.rate_limit.global_per_minute' => 1]);
        $this->resolver->answers['tool.example.org'] = ['93.184.216.35'];
        $other = 'https://tool.example.org/client.json';
        $this->transport->serve($other, $this->document(['client_id' => $other]));

        $this->authorize($this->user(), self::CLIENT)->assertOk();
        $this->authorize($this->user(), $other)->assertStatus(503);
        $this->assertCount(1, $this->transport->fetches);
    }

    public function test_the_allowlist_is_checked_before_anything_is_fetched(): void
    {
        config(['bherila-auth.oauth_server.client_metadata_documents.allowed' => ['tool.example.org', 'https://agent.example.com/approved/']]);

        $this->authorize($this->user(), self::CLIENT)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
        $this->assertSame([], $this->resolver->lookups);
        $this->assertSame([], $this->transport->fetches);

        $approved = 'https://agent.example.com/approved/client.json';
        $this->transport->serve($approved, $this->document(['client_id' => $approved]));
        $this->authorize($this->user(), $approved)->assertOk()->assertSee('Unverified application');
    }

    public function test_a_trusted_client_is_shown_as_recognized(): void
    {
        config(['bherila-auth.oauth_server.client_metadata_documents.trusted' => ['agent.example.com']]);

        $this->authorize($this->user(), self::CLIENT)->assertOk()
            ->assertSee('Recognized application')
            ->assertSee('Connect Example Agent to')
            ->assertDontSee('Unverified application');
    }

    public function test_presentation_fields_are_escaped_and_kept_only_on_the_client_origin(): void
    {
        $this->transport->serve(self::CLIENT, $this->document([
            'client_name' => '<script>alert(1)</script>',
            'client_uri' => 'https://agent.example.com/about',
            'logo_uri' => 'https://agent.example.com/logo.png',
        ]));
        $page = $this->authorize($this->user(), self::CLIENT)->assertOk();
        $html = (string) $page->getContent();
        $this->assertStringNotContainsString('<script>alert(1)</script>', $html);
        $this->assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $html);
        $this->assertStringContainsString('src="https://agent.example.com/logo.png"', $html);
        $this->assertStringContainsString('referrerpolicy="no-referrer"', $html);
        $this->assertStringContainsString('href="https://agent.example.com/about"', $html);

        $other = 'https://agent.example.com/oauth/elsewhere.json';
        $this->transport->serve($other, $this->document([
            'client_id' => $other,
            'client_uri' => 'https://evil.example.net/about',
            'logo_uri' => 'https://tracker.example.net/pixel.png',
        ]));
        $html = (string) $this->authorize($this->user('second@example.test'), $other)->assertOk()->getContent();
        $this->assertStringNotContainsString('evil.example.net', $html);
        $this->assertStringNotContainsString('tracker.example.net', $html);
        $this->assertStringNotContainsString('<img', $html);
    }

    public function test_the_token_endpoint_refuses_secrets_basic_credentials_and_unknown_urls(): void
    {
        $user = $this->user();
        $verifier = $this->verifier();
        $this->authorize($user, self::CLIENT, 'items:read', $verifier)->assertOk();
        $code = $this->approve($user);

        $this->exchange($code, $verifier, ['client_secret' => 'anything'])->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->post('/oauth/token', [
            'grant_type' => 'authorization_code', 'redirect_uri' => self::REDIRECT, 'code' => $code, 'code_verifier' => $verifier,
        ], ['Accept' => 'application/json', 'Authorization' => 'Basic '.base64_encode(self::CLIENT.':')])
            ->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->exchange($code, $verifier, ['client_id' => 'https://agent.example.com/oauth/never-seen.json'])->assertStatus(401);
        $this->assertCount(1, $this->transport->fetches, 'Nothing is fetched at the token endpoint');

        $this->exchange($code, $verifier)->assertOk();
    }

    public function test_turning_the_feature_off_stops_refresh_by_url_and_by_key(): void
    {
        $user = $this->user();
        $verifier = $this->verifier();
        $this->authorize($user, self::CLIENT, 'items:read', $verifier)->assertOk();
        $tokens = $this->exchange($this->approve($user), $verifier)->assertOk()->json();
        $key = (string) Passport::client()->newQuery()->sole()->getKey();

        config(['bherila-auth.oauth_server.client_metadata_documents.enabled' => false]);
        foreach ([self::CLIENT, $key] as $clientId) {
            $this->post('/oauth/token', [
                'grant_type' => 'refresh_token', 'client_id' => $clientId, 'refresh_token' => $tokens['refresh_token'],
            ], ['Accept' => 'application/json'])->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        }
        $this->authorize($user, $key)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
    }

    public function test_narrowing_the_allowlist_stops_refresh(): void
    {
        $user = $this->user();
        $verifier = $this->verifier();
        $this->authorize($user, self::CLIENT, 'items:read', $verifier)->assertOk();
        $tokens = $this->exchange($this->approve($user), $verifier)->assertOk()->json();

        config(['bherila-auth.oauth_server.client_metadata_documents.allowed' => ['tool.example.org']]);
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token', 'client_id' => self::CLIENT, 'refresh_token' => $tokens['refresh_token'],
        ], ['Accept' => 'application/json'])->assertStatus(401);
    }

    public function test_a_refused_token_request_still_carries_cors_headers(): void
    {
        config(['bherila-auth.oauth_server.cors.allowed_origins' => ['https://agent.example.com']]);
        $user = $this->user();
        $verifier = $this->verifier();
        $this->authorize($user, self::CLIENT, 'items:read', $verifier)->assertOk();
        $tokens = $this->exchange($this->approve($user), $verifier)->assertOk()->json();

        config(['bherila-auth.oauth_server.client_metadata_documents.allowed' => ['tool.example.org']]);
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token', 'client_id' => self::CLIENT, 'refresh_token' => $tokens['refresh_token'],
        ], ['Accept' => 'application/json', 'Origin' => 'https://agent.example.com'])
            ->assertStatus(401)
            ->assertJsonPath('error', 'invalid_client')
            ->assertHeader('Access-Control-Allow-Origin', 'https://agent.example.com');
    }

    public function test_a_revoked_client_stays_blocked_whatever_its_document_says(): void
    {
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();
        Passport::client()->newQuery()->update(['revoked' => true]);

        $this->authorize($user, self::CLIENT)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
        $this->assertSame(1, Passport::client()->newQuery()->count());
    }

    public function test_a_revoked_client_stays_blocked_after_pruning(): void
    {
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();
        Passport::client()->newQuery()->update(['revoked' => true]);

        $this->travel(31)->days();
        $this->artisan('bherila-auth:prune-dynamic-clients')->assertSuccessful();

        $this->authorize($user, self::CLIENT)->assertStatus(400)->assertJsonPath('error', 'invalid_client');
        $this->assertSame(1, Passport::client()->newQuery()->count());
        $this->assertTrue((bool) Passport::client()->newQuery()->sole()->revoked);
    }

    public function test_a_pruned_client_is_replaced_on_the_next_authorization(): void
    {
        $user = $this->user();
        $this->authorize($user, self::CLIENT)->assertOk();
        $this->travel(31)->days();
        $this->artisan('bherila-auth:prune-dynamic-clients')->assertSuccessful();
        $this->assertSame(0, Passport::client()->newQuery()->count());
        $this->assertSame(0, DB::table(ClientMetadataDocumentClients::TABLE)->count());

        $this->authorize($user, self::CLIENT)->assertOk();
        $this->assertSame(1, Passport::client()->newQuery()->count());
        $this->assertSame((string) Passport::client()->newQuery()->sole()->getKey(), DB::table(ClientMetadataDocumentClients::TABLE)->value('client_id'));
    }

    public function test_dynamic_registration_keeps_working_alongside(): void
    {
        $clientId = $this->postJson('/oauth/register', [
            'client_name' => 'Registered connector',
            'redirect_uris' => ['https://registered.example.com/callback'],
            'token_endpoint_auth_method' => 'none',
            'scope' => 'items:read',
        ])->assertCreated()->json('client_id');

        $this->authorize($this->user(), (string) $clientId, redirectUri: 'https://registered.example.com/callback')->assertOk()
            ->assertSee('Connect Registered connector to')
            ->assertDontSee('Unverified application')
            ->assertDontSee('client-metadata');
        $this->assertSame([], $this->transport->fetches);
    }

    public function test_the_feature_fails_closed_without_its_migration(): void
    {
        DB::connection()->getSchemaBuilder()->drop(ClientMetadataDocumentClients::TABLE);
        $this->app->forgetInstance(ClientMetadataDocumentClients::class);

        $this->authorize($this->user(), self::CLIENT)->assertStatus(503);
        $this->assertSame([], $this->transport->fetches);
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
            ->assertJsonMissingPath('client_id_metadata_document_supported');
    }

    private function user(string $email = 'agent@example.test'): User
    {
        return User::query()->firstOrCreate(['email' => $email], ['name' => 'Agent User', 'password' => 'not-used']);
    }

    private function verifier(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');
    }

    private function authorize(User $user, string $clientId, string $scope = 'items:read', ?string $verifier = null, string $redirectUri = self::REDIRECT): TestResponse
    {
        $verifier ??= $this->verifier();

        return $this->actingAs($user)->get('/oauth/authorize?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'scope' => $scope,
            'state' => 'state-value',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ]));
    }

    private function approve(User $user): string
    {
        $approval = $this->actingAs($user)->post('/oauth/authorize', ['auth_token' => (string) session('authToken')])->assertRedirect();
        parse_str((string) parse_url((string) $approval->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertIsString($query['code'] ?? null);

        return $query['code'];
    }

    /** @param array<string, string> $extra */
    private function exchange(string $code, string $verifier, array $extra = []): TestResponse
    {
        return $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT,
            'redirect_uri' => self::REDIRECT,
            'code' => $code,
            'code_verifier' => $verifier,
            ...$extra,
        ], ['Accept' => 'application/json']);
    }

    /** @return list<string> */
    private function rejections(): array
    {
        return AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_OAUTH_CLIENT_METADATA_REJECTED)
            ->orderBy('id')->pluck('reason')->all();
    }

    /**
     * @param  array<string, mixed>  $override
     * @return array<string, mixed>
     */
    private function document(array $override = []): array
    {
        return [
            'client_id' => self::CLIENT,
            'client_name' => 'Example Agent',
            'redirect_uris' => [self::REDIRECT],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => 'none',
            ...$override,
        ];
    }
}
