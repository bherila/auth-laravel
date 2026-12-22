<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Http;

final class ApiCatalogFragmentTest extends TestCase
{
    private const ISSUER = 'https://login.example.test';

    private const CATALOG = self::ISSUER.'/.well-known/api-catalog/records';

    /** The documented canonical form, written out by hand. */
    private const CANONICAL = '{"default_resource":"rest","name":"Records",'
        .'"resources":{"mcp":{"identifier":"https://records.example.test/api/v1/mcp","requires":["mcp:use"],"scopes":["mcp:use","records:read"]},'
        .'"rest":{"identifier":"https://records.example.test/api/v1","scopes":["records:read","records:write"]}},'
        .'"scopes":{"mcp:use":{"connection":true,"description":"Connect an AI assistant to Records"},'
        .'"records:read":{"description":"Read your records"},'
        .'"records:write":{"description":"Create and change your records","sensitive":true}}}';

    private string $path;

    private ?array $published;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.provider_api.issuer', self::ISSUER);
        $app['config']->set('bherila-auth.provider_api.catalog', ['api' => 'records', 'name' => 'Records', 'default_resource' => 'rest', 'resources' => null, 'path' => 'unused.json']);
        $app['config']->set('bherila-auth.provider_api.sensitive_scopes', 'records:write');
        $app['config']->set('bherila-auth.oauth_server.scopes', [
            'records:read' => 'Read your records',
            'records:write' => 'Create and change your records',
            'mcp:use' => 'Connect an AI assistant to Records',
        ]);
        $app['config']->set('bherila-auth.oauth_server.resources', [
            'rest' => ['uri' => 'https://records.example.test/api/v1', 'scopes' => ['records:write', 'records:read']],
            'mcp' => ['uri' => 'https://records.example.test/api/v1/mcp', 'scopes' => ['records:read', 'mcp:use']],
            'unlisted' => ['uri' => 'https://records.example.test/legacy'],
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->path = tempnam(sys_get_temp_dir(), 'fragment-');
        unlink($this->path);
        // The provider's published entry, as its catalog holds it.
        $this->published = [
            'api' => 'records', 'name' => 'Records', 'default_resource' => 'rest',
            'resources' => [
                'rest' => ['identifier' => 'https://records.example.test/api/v1', 'scopes' => ['records:read', 'records:write']],
                'mcp' => ['identifier' => 'https://records.example.test/api/v1/mcp', 'scopes' => ['mcp:use', 'records:read'], 'requires' => ['mcp:use']],
                'mcp_alias' => ['identifier' => 'https://records.example.test/mcp', 'scopes_from' => 'mcp', 'alias_until' => '2027-01-31'],
            ],
            'scopes' => [
                'mcp:use' => ['description' => 'Connect an AI assistant to Records', 'connection' => true],
                'records:read' => ['description' => 'Read your records'],
                'records:write' => ['description' => 'Create and change your records', 'sensitive' => true],
            ],
            'fragment' => ['sha256' => hash('sha256', self::CANONICAL)],
        ];
        Http::fake([self::CATALOG => fn () => $this->published === null ? Http::response(status: 404) : Http::response($this->published)]);
    }

    protected function tearDown(): void
    {
        @unlink($this->path);
        parent::tearDown();
    }

    public function test_the_fragment_and_its_digest_follow_the_documented_canonical_form(): void
    {
        $fragment = ApiCatalogFragment::generate('records@abc123');
        $this->assertSame(hash('sha256', self::CANONICAL), $fragment['sha256']);
        $this->assertSame('records@abc123', $fragment['generated_from']);
        $this->assertSame(['mcp', 'rest'], array_keys($fragment['resources']));
        // The digest ignores key order and generated_from.
        $this->assertSame($fragment['sha256'], ApiCatalogFragment::digest(array_reverse($fragment, true)));
    }

    public function test_check_fails_until_the_fragment_is_regenerated(): void
    {
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog', ['--check' => true, '--path' => $this->path]));
        $this->assertSame(0, Artisan::call('bherila-auth:api-catalog', ['--path' => $this->path, '--generated-from' => 'records@abc123']));
        $this->assertSame(0, Artisan::call('bherila-auth:api-catalog', ['--check' => true, '--path' => $this->path]));

        // A scope description changes in the application, not in the committed file.
        config(['bherila-auth.oauth_server.scopes.records:read' => 'Read all of your records']);
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog', ['--check' => true, '--path' => $this->path]));
        $this->assertStringContainsString('stale', Artisan::output());

        // Editing the committed file without regenerating it is caught too.
        $committed = json_decode(file_get_contents($this->path), true);
        $committed['scopes']['records:read']['description'] = 'Read all of your records';
        file_put_contents($this->path, json_encode($committed));
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog', ['--check' => true, '--path' => $this->path]));

        // So is a committed file for another API key or fragment version, which the digest leaves out.
        config(['bherila-auth.oauth_server.scopes.records:read' => 'Read your records']);
        $this->assertSame(0, Artisan::call('bherila-auth:api-catalog', ['--path' => $this->path]));
        $current = json_decode(file_get_contents($this->path), true);
        foreach ([['api' => 'records-old'], ['fragment_version' => 2]] as $change) {
            file_put_contents($this->path, json_encode([...$current, ...$change]));
            $this->assertSame(1, Artisan::call('bherila-auth:api-catalog', ['--check' => true, '--path' => $this->path]), json_encode($change));
        }
    }

    public function test_a_scope_without_a_description_or_a_missing_api_key_is_refused(): void
    {
        config(['bherila-auth.oauth_server.scopes' => ['records:read' => 'Read your records']]);
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog', ['--path' => $this->path]));
        $this->assertStringContainsString('[records:write] has no description', Artisan::output());
        config(['bherila-auth.provider_api.catalog.api' => null]);
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog', ['--path' => $this->path]));
    }

    public function test_the_checks_warn_about_an_eligibility_handler_that_nothing_asks(): void
    {
        $commands = ['bherila-auth:api-catalog' => ['--check' => true, '--path' => $this->path], 'bherila-auth:api-catalog:verify' => []];
        Artisan::call('bherila-auth:api-catalog', ['--path' => $this->path]);
        $warns = function (bool $expected) use ($commands): void {
            foreach ($commands as $command => $options) {
                // A warning only: the exit code stays the comparison's own.
                $this->assertSame(0, Artisan::call($command, $options));
                $this->assertSame($expected, str_contains(Artisan::output(), 'BHERILA_AUTH_PROVIDER_API_CHECK_ELIGIBILITY=true'), $command);
            }
        };

        config(['bherila-auth.provider_api.enabled' => true, 'bherila-auth.provider_api.personal_tokens.enabled' => true]);
        $warns(false);
        $this->app->bind(ApiEligibility::class, fn () => throw new \LogicException('The check never resolves the handler.'));
        $warns(true);

        foreach (['check_eligibility' => true, 'personal_tokens.enabled' => false, 'enabled' => false] as $key => $value) {
            $before = config('bherila-auth.provider_api.'.$key);
            config(['bherila-auth.provider_api.'.$key => $value]);
            $warns(false);
            config(['bherila-auth.provider_api.'.$key => $before]);
        }

        // Still seen when the comparison itself fails.
        $this->published = null;
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog:verify'));
        $this->assertStringContainsString('without asking the bound ApiEligibility handler', Artisan::output());
    }

    public function test_verify_passes_on_a_match_and_names_each_drift(): void
    {
        $this->assertSame(0, Artisan::call('bherila-auth:api-catalog:verify'), Artisan::output());

        $this->published['scopes']['records:write']['sensitive'] = false;
        $this->published['scopes']['records:admin'] = ['description' => 'Administer'];
        $this->published['resources']['rest']['scopes'] = ['records:read', 'records:admin'];
        $this->published['fragment']['sha256'] = str_repeat('a', 64);
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog:verify'));
        $output = Artisan::output();
        foreach ([
            'another fragment digest',
            'does not offer [records:write] on the resource [rest]',
            'offers [records:admin] on the resource [rest], which nothing here enforces',
            '[sensitive] flag for [records:write] differs',
        ] as $line) {
            $this->assertStringContainsString($line, $output);
        }
        $this->assertStringNotContainsString('mcp_alias', $output);

        // A scope a resource lists but the catalog does not define is drift, not silence.
        $this->published['resources']['rest']['scopes'] = ['records:read', 'records:write'];
        unset($this->published['scopes']['records:write']);
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog:verify'));
        $this->assertStringContainsString('no definition for [records:write]', Artisan::output());

        $this->published = null;
        $this->assertSame(1, Artisan::call('bherila-auth:api-catalog:verify'));
        $this->assertStringContainsString('does not publish the API [records]', Artisan::output());
    }
}
