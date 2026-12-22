<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibilityAnswer;
use BWH\Auth\Testing\AssertsApiEligibility;
use BWH\Auth\Testing\AssertsDelegatedAccessAdapter;
use BWH\Auth\Tests\TestCase;
use Closure;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The eligibility conformance assertions pass a conformant handler and catch each way to break one.
 * Only {@see ApiEligibility} is bound, so the route exists without an adapter; both conformance
 * traits are used, as in an application that implements both.
 */
class ApiEligibilityConformanceTest extends TestCase
{
    use AssertsApiEligibility, AssertsDelegatedAccessAdapter;

    private const API = 'records';

    private const RESOURCE = 'https://records.example.test/api/v1';

    private const SCOPES = ['records:read', 'records:write'];

    /** @var array<string, list<string>|null> subject => permitted scopes; null when suspended */
    private array $accounts = ['editor' => self::SCOPES, 'viewer' => ['records:read'], 'suspended' => null];

    /** @var Closure(string, list<string>): ApiEligibilityAnswer */
    private Closure $handler;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $this->handler = $this->conformant(...);
        $app->bind(ApiEligibility::class, fn (): ApiEligibility => new class($this->handler) implements ApiEligibility
        {
            public function __construct(private Closure $handler) {}

            public function answer(string $subject, string $api, string $resource, array $scopes): ApiEligibilityAnswer
            {
                return ($this->handler)($subject, $scopes);
            }
        });
    }

    private function conformant(string $subject): ApiEligibilityAnswer
    {
        if (! array_key_exists($subject, $this->accounts)) {
            return ApiEligibilityAnswer::none('not_provisioned');
        }

        return $this->accounts[$subject] === null ? ApiEligibilityAnswer::none('suspended') : ApiEligibilityAnswer::some($this->accounts[$subject]);
    }

    protected function apiEligibilityRecord(): array
    {
        return $this->accounts;
    }

    protected function delegatedAccessTruth(string $subject): array
    {
        return ['application_admin' => false, 'workspaces' => []];
    }

    protected function delegatedAccessManager(): string
    {
        return 'manager';
    }

    public function test_a_conformant_handler_passes_every_assertion(): void
    {
        $this->conformance();
    }

    public function test_the_assertions_work_for_an_application_that_declares_its_api_and_resources(): void
    {
        config(['bherila-auth.provider_api.catalog.api' => self::API,
            'bherila-auth.oauth_server.resources' => ['rest' => ['uri' => self::RESOURCE, 'scopes' => self::SCOPES]]]);
        $this->conformance();
    }

    #[DataProvider('brokenHandlers')]
    public function test_a_broken_handler_is_caught(Closure $broken, string $message): void
    {
        $this->handler = $broken->bindTo($this, self::class);
        try {
            $this->conformance();
        } catch (AssertionFailedError $caught) {
            $this->assertStringContainsString($message, $caught->getMessage());

            return;
        }
        $this->fail('The broken handler passed.');
    }

    /** @return iterable<string, array{Closure, string}> */
    public static function brokenHandlers(): iterable
    {
        yield 'provisions a subject it is asked about' => [function (string $subject): ApiEligibilityAnswer {
            $answer = $this->conformant($subject);
            $this->accounts[$subject] ??= [];

            return $answer;
        }, 'Asking about eligibility changes nothing'];
        yield 'calls an unknown subject not permitted' => [fn (string $subject): ApiEligibilityAnswer => isset($this->accounts[$subject]) || $subject === 'suspended'
            ? $this->conformant($subject) : ApiEligibilityAnswer::none('not_permitted'), 'The reason for the withheld scopes'];
        yield 'allows everyone everything' => [fn (): ApiEligibilityAnswer => ApiEligibilityAnswer::all(), 'Only the scopes this person may use'];
        yield 'refuses a scope asked about alone' => [fn (string $subject, array $scopes): ApiEligibilityAnswer => count($scopes) > 1
            ? $this->conformant($subject) : ApiEligibilityAnswer::none('not_permitted'), 'An eligible person is given no reason'];
        yield 'fails' => [fn () => throw new \RuntimeException('No such account'), 'The provider gets an answer'];
    }

    private function conformance(): void
    {
        $this->assertApiEligibilityAllows('editor', self::API, self::RESOURCE, self::SCOPES);
        $this->assertApiEligibilityWithholds('viewer', self::API, self::RESOURCE, self::SCOPES, ['records:read'], 'not_permitted');
        $this->assertApiEligibilityNeverProvisions(self::API, self::RESOURCE, self::SCOPES);
        $this->assertApiEligibilityWithholds('suspended', self::API, self::RESOURCE, self::SCOPES, [], 'suspended');
        $this->assertApiEligibilityRefusesPeople('editor', self::API, self::RESOURCE, self::SCOPES);
    }
}
