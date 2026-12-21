<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibilityAnswer;
use BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\Auth\Testing\SendsDelegatedAccessRequests;
use BWH\Auth\Tests\TestCase;
use Closure;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

/** The `eligibility` operation of POST /application-access, asked by the provider itself. */
class DelegatedEligibilityEndpointTest extends TestCase
{
    use SendsDelegatedAccessRequests;

    private const QUESTION = ['operation' => 'eligibility', 'subject' => 'subject-1', 'api' => 'records',
        'resource' => 'https://records.example.test/api/v1', 'scopes' => ['records:read', 'records:write']];

    /** @var list<list<mixed>> */
    private array $asked = [];

    /** @var list<string> */
    private array $managed = [];

    /** @var Closure(): ApiEligibilityAnswer */
    private Closure $answer;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $this->answer = ApiEligibilityAnswer::all(...);

        // Bound before the provider boots, as an application's own provider would bind them.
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
        $app->bind(ApplicationAccessAdapter::class, fn (): ApplicationAccessAdapter => new class(function (string $operation): void {
            $this->managed[] = $operation;
        }) implements ApplicationAccessAdapter
        {

            public function __construct(private Closure $managed) {}

            public function handle(string $actorSubject, array $payload): array
            {
                ($this->managed)($payload['operation']);

                return ['controls' => ['application_admin' => true, 'provisioning' => true, 'workspace_roles' => []]];
            }
        });
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->delegatedAccessEndpointKey();
    }

    public function test_the_application_is_asked_the_question_and_the_package_adds_what_ties_the_answer_to_it(): void
    {
        // A read: neither the write switch nor the receipts table is needed.
        config(['bherila-auth.delegated_access.writes_enabled' => false]);
        $this->assertFalse(Schema::hasTable('bherila_auth_delegated_receipts'));
        $nonce = str_repeat('a', 64);

        $this->answer = fn (): ApiEligibilityAnswer => ApiEligibilityAnswer::some(['records:read', 'records:admin']);
        $response = $this->ask(nonce: $nonce)->assertOk()->assertHeaderContains('Cache-Control', 'no-store');

        $this->assertSame([['subject-1', 'records', 'https://records.example.test/api/v1', ['records:read', 'records:write']]], $this->asked);
        $this->assertSame(['contract_version' => 3, 'application' => config('bherila-auth.delegated_access.application'), 'operation' => 'eligibility',
            'subject' => 'subject-1', 'api' => 'records', 'nonce' => $nonce, 'allowed_scopes' => ['records:read'], 'reason' => 'not_permitted'], $response->json());
        $this->ask(nonce: $nonce)->assertUnauthorized()->assertJsonPath('error', 'replayed_actor_assertion');
        $this->assertCount(1, $this->asked);
    }

    public function test_only_the_provider_asks_about_eligibility_and_it_asks_nothing_else(): void
    {
        foreach (['subject-1', 'manager', $this->issuer().'/', strtoupper($this->issuer())] as $person) {
            $this->delegatedAccessEndpoint($person, self::QUESTION)->assertForbidden()->assertExactJson(['error' => 'not_authorized']);
        }
        $operationId = DelegatedContract::operationId();
        foreach ([
            ['operation' => 'capabilities'], ['operation' => 'subjects'], ['operation' => 'workspaces'], ['operation' => 'read', 'subject' => 'subject-1'],
            ['operation' => 'update', 'subject' => 'subject-1', 'expected_revision' => 'r1', 'access' => ['application_admin' => false, 'workspaces' => []], 'operation_id' => $operationId],
            ['operation' => 'remove', 'subject' => 'subject-1', 'expected_revision' => 'r1', 'operation_id' => $operationId],
            ['operation' => 'receipt', 'operation_id' => $operationId],
        ] as $management) {
            $this->delegatedAccessEndpoint($this->issuer(), $management)->assertForbidden()->assertExactJson(['error' => 'not_authorized']);
        }
        $this->assertSame([[], []], [$this->asked, $this->managed]);
        $this->delegatedAccessEndpoint('manager', ['operation' => 'capabilities'])->assertOk();
    }

    public function test_an_operation_without_its_handler_is_an_invalid_request(): void
    {
        $adapter = $this->app->getBindings()[ApplicationAccessAdapter::class]['concrete'];
        unset($this->app[ApplicationAccessAdapter::class]);
        $this->ask()->assertOk();
        foreach ([['operation' => 'capabilities'], ['operation' => 'receipt', 'operation_id' => DelegatedContract::operationId()]] as $management) {
            $this->delegatedAccessEndpoint('manager', $management)->assertUnprocessable()->assertExactJson(['error' => 'invalid_request']);
        }

        $this->app->bind(ApplicationAccessAdapter::class, $adapter);
        unset($this->app[ApiEligibility::class]);
        $this->ask()->assertUnprocessable()->assertExactJson(['error' => 'invalid_request']);
        $this->delegatedAccessEndpoint('manager', ['operation' => 'capabilities'])->assertOk();
    }

    public function test_a_handler_that_fails_is_reported_and_never_a_refusal(): void
    {
        Exceptions::fake();
        foreach ([
            RuntimeException::class => fn () => throw new RuntimeException('database gone'),
            DelegatedAccessException::class => fn () => throw new DelegatedAccessException('not_provisioned', 404),
            \InvalidArgumentException::class => fn () => ApiEligibilityAnswer::none('Ask Example Person'),
        ] as $reported => $answer) {
            $this->answer = $answer;
            $this->ask()->assertStatus(500)->assertExactJson(['error' => 'internal_error']);
            Exceptions::assertReported($reported);
        }
    }

    public function test_a_malformed_question_never_reaches_the_application(): void
    {
        foreach ([['scopes' => []], ['api' => 'Not A Key'], ['nonce' => str_repeat('a', 64)]] as $change) {
            $this->ask($change)->assertUnprocessable()->assertExactJson(['error' => 'invalid_request']);
        }
        $this->assertSame([], $this->asked);
    }

    public function test_a_question_about_another_api_or_resource_never_reaches_the_application(): void
    {
        config(['bherila-auth.provider_api.catalog.api' => 'records', 'bherila-auth.oauth_server.resources' => [
            'mcp' => ['uri' => 'https://records.example.test/api/mcp', 'scopes' => ['mcp:use']],
            'rest' => ['uri' => self::QUESTION['resource'], 'scopes' => ['records:read', 'records:write']],
        ]]);
        foreach ([['api' => 'billing'], ['resource' => 'https://records.example.test/api/v2'], ['resource' => self::QUESTION['resource'].'/'],
            ['resource' => 'HTTPS://records.example.test/api/v1'], ['resource' => 'rest']] as $change) {
            $this->ask($change)->assertUnprocessable()->assertExactJson(['error' => 'invalid_request']);
        }
        $this->assertSame([], $this->asked);
        $this->ask()->assertOk();
        $this->ask(['resource' => 'https://records.example.test/api/mcp'])->assertOk();
    }

    public function test_an_application_that_declares_neither_is_asked_about_any(): void
    {
        foreach ([null, []] as $resources) {
            config(['bherila-auth.provider_api.catalog.api' => null, 'bherila-auth.oauth_server.resources' => $resources]);
            $this->ask()->assertOk();
        }
        $this->assertCount(2, $this->asked);
    }

    public function test_misconfigured_resources_are_reported_and_never_a_refusal(): void
    {
        Exceptions::fake();
        config(['bherila-auth.oauth_server.resources' => ['rest' => ['uri' => 'not a url']]]);
        $this->ask()->assertStatus(500)->assertExactJson(['error' => 'internal_error']);
        Exceptions::assertReported(RuntimeException::class);
        $this->assertSame([], $this->asked);
    }

    public function test_eligibility_and_management_never_use_up_each_others_limit(): void
    {
        config(['bherila-auth.delegated_access.per_minute' => 1, 'bherila-auth.delegated_access.eligibility_per_minute' => 2]);
        $capabilities = ['operation' => 'capabilities'];

        $this->ask()->assertOk();
        $this->ask()->assertOk();
        $this->ask()->assertTooManyRequests()->assertExactJson(['error' => 'rate_limited']);
        $this->delegatedAccessEndpoint('manager', $capabilities)->assertOk();
        $this->delegatedAccessEndpoint('manager', $capabilities)->assertTooManyRequests();

        $this->travel(61)->seconds();
        // Unverified requests count too, each against the limit its body names; an oversize one names none.
        $this->call('POST', '/application-access', [], [], [], [], '{"operation":"eligibility"}')->assertUnauthorized();
        $this->call('POST', '/application-access', [], [], [], [], '{"operation":"eligibility","pad":"'.str_repeat('x', DelegatedContract::MAX_REQUEST_BYTES).'"}')->assertUnprocessable();
        $this->delegatedAccessEndpoint('manager', $capabilities)->assertTooManyRequests();
        $this->ask()->assertOk();
        $this->ask()->assertTooManyRequests();
    }

    private function issuer(): string
    {
        return (string) config('bherila-auth.delegated_access.issuer');
    }

    /**
     * @param  array<string, mixed>  $change
     * @return TestResponse<Response>
     */
    private function ask(array $change = [], ?string $nonce = null): TestResponse
    {
        return $this->delegatedAccessEndpoint($this->issuer(), [...self::QUESTION, ...$change], $nonce);
    }
}
