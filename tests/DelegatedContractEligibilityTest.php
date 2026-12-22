<?php

namespace BWH\Auth\Tests;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use PHPUnit\Framework\TestCase;

/** The `eligibility` operation: its question, its answer, and the rule that ties one to the other. */
class DelegatedContractEligibilityTest extends TestCase
{
    private const APP = 'example-app';

    private const NONCE = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private const QUESTION = ['operation' => 'eligibility', 'subject' => 'subject-example', 'api' => 'records',
        'resource' => 'https://records.example.test/api/v1/mcp', 'scopes' => ['mcp:use', 'records:read']];

    public function test_a_question_names_one_subject_api_resource_and_scope_set(): void
    {
        $contract = new DelegatedContract;
        $this->assertSame(['contract_version' => 3, 'application' => self::APP, ...self::QUESTION], $contract->request(self::APP, self::QUESTION));

        foreach ([
            ['subject' => ''], ['subject' => str_repeat('s', 192)], ['api' => 'Records'], ['api' => null], ['resource' => ''],
            ['scopes' => []], ['scopes' => ['mcp:use', 'mcp:use']], ['scopes' => ['a' => 'mcp:use']], ['scopes' => ['not a scope']],
            ['scopes' => 'mcp:use'], ['scopes' => array_map(fn (int $i): string => 's'.$i, range(0, 512))], ['actor' => 'someone'],
        ] as $change) {
            $this->refused(fn () => $contract->request(self::APP, [...self::QUESTION, ...$change]), 'invalid_request');
        }
        $missing = self::QUESTION;
        unset($missing['resource']);
        $this->refused(fn () => $contract->request(self::APP, $missing), 'invalid_request');
    }

    public function test_an_answer_allows_all_some_or_none_of_the_scopes_asked_about(): void
    {
        foreach ([
            [['mcp:use', 'records:read'], null], [['records:read', 'mcp:use'], null],
            [['mcp:use'], 'not_permitted'], [[], 'not_provisioned'], [[], 'suspended'],
        ] as [$allowed, $reason]) {
            $this->assertSame(['allowed_scopes' => $allowed, 'reason' => $reason], $this->answer(['allowed_scopes' => $allowed, 'reason' => $reason]));
        }
    }

    public function test_an_answer_that_does_not_fit_its_question_is_no_answer(): void
    {
        foreach ([
            'another subject' => ['subject' => 'subject-other'],
            'another API' => ['api' => 'billing'],
            'another request' => ['nonce' => str_repeat('b', 64)],
            'no nonce' => ['nonce' => null],
            'another application' => ['application' => 'other-app'],
            'another operation' => ['operation' => 'read'],
            'a scope nobody asked about' => ['allowed_scopes' => ['mcp:use', 'records:read', 'records:write']],
            'a repeated scope' => ['allowed_scopes' => ['mcp:use', 'mcp:use'], 'reason' => 'not_permitted'],
            'a withheld scope without a reason' => ['allowed_scopes' => ['mcp:use']],
            'a reason with nothing withheld' => ['reason' => 'suspended'],
            'an unknown reason' => ['allowed_scopes' => [], 'reason' => 'Ask Example Person'],
            'an extra field' => ['message' => 'Ask Example Person'],
        ] as $label => $change) {
            $this->refused(fn () => $this->answer($change), 'invalid_response', $label);
        }
    }

    private function answer(array $change): array
    {
        return (new DelegatedContract)->eligibility([
            'contract_version' => 3, 'application' => self::APP, 'operation' => 'eligibility', 'subject' => 'subject-example',
            'api' => 'records', 'nonce' => self::NONCE, 'allowed_scopes' => ['mcp:use', 'records:read'], 'reason' => null, ...$change,
        ], self::APP, self::QUESTION, self::NONCE);
    }

    private function refused(callable $call, string $outcome, string $label = ''): void
    {
        try {
            $call();
        } catch (DelegatedAccessException $refused) {
            $this->assertSame($outcome, $refused->outcome, $label);

            return;
        }
        $this->fail('Not refused: '.$label);
    }
}
