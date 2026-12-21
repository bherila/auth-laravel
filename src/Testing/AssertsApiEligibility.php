<?php

namespace BWH\Auth\Testing;

use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use Illuminate\Foundation\Testing\TestCase;

/**
 * Assert what every {@see ApiEligibility} handler owes, by asking it through the real endpoint the
 * way the provider does. Each question is also checked to change nothing the application records.
 *
 * Bind the handler in a service provider's `register()`, so the endpoint route exists. Ask about the
 * application's own API key and one of its configured resource identifiers; the endpoint refuses others.
 *
 * @mixin TestCase
 */
trait AssertsApiEligibility
{
    use SendsDelegatedAccessRequests;

    /**
     * What asking must never change: every account and identity binding, read from the
     * application's tables without going through the handler.
     *
     * @return array<mixed>
     */
    abstract protected function apiEligibilityRecord(): array;

    /**
     * A person who may use every one of these scopes gets them all; asked about one of them alone, as
     * a check on one operation asks, exactly that one.
     *
     * @param  non-empty-list<string>  $scopes
     */
    protected function assertApiEligibilityAllows(string $subject, string $api, string $resource, array $scopes): void
    {
        foreach ([$scopes, ...array_map(static fn (string $scope): array => [$scope], $scopes)] as $asked) {
            $answer = $this->askApiEligibility($subject, $api, $resource, $asked);
            $this->assertNull($answer['reason'], 'An eligible person is given no reason (asked about '.implode(' ', $asked).')');
            $this->assertEqualsCanonicalizing($asked, $answer['allowed_scopes'], 'An eligible person gets the scopes asked about');
        }
    }

    /**
     * A person who may use only some of these scopes, or none, gets exactly those and the reason.
     *
     * @param  non-empty-list<string>  $scopes
     * @param  list<string>  $allowed
     */
    protected function assertApiEligibilityWithholds(string $subject, string $api, string $resource, array $scopes, array $allowed, string $reason): void
    {
        $answer = $this->askApiEligibility($subject, $api, $resource, $scopes);
        $this->assertEqualsCanonicalizing($allowed, $answer['allowed_scopes'], 'Only the scopes this person may use are allowed');
        $this->assertSame($reason, $answer['reason'], 'The reason for the withheld scopes');
    }

    /**
     * A subject no account is bound to is `not_provisioned`, however often it is asked about, and
     * asking does not provision it.
     *
     * @param  non-empty-list<string>  $scopes
     */
    protected function assertApiEligibilityNeverProvisions(string $api, string $resource, array $scopes): void
    {
        $subject = 'unknown-'.bin2hex(random_bytes(8));
        for ($asked = 0; $asked < 2; $asked++) {
            $this->assertApiEligibilityWithholds($subject, $api, $resource, $scopes, [], 'not_provisioned');
        }
    }

    /**
     * A person is refused, even asking about themselves: only the provider asks.
     *
     * @param  non-empty-list<string>  $scopes
     */
    protected function assertApiEligibilityRefusesPeople(string $subject, string $api, string $resource, array $scopes): void
    {
        $before = $this->apiEligibilityRecord();
        $response = $this->delegatedAccessEndpoint($subject, ['operation' => DelegatedContract::ELIGIBILITY,
            'subject' => $subject, 'api' => $api, 'resource' => $resource, 'scopes' => $scopes]);
        $this->assertSame([403, ['error' => 'not_authorized']], [$response->status(), $response->json()], 'A person may not ask about eligibility');
        $this->assertSame($before, $this->apiEligibilityRecord(), 'A refused question changes nothing');
    }

    /**
     * Ask as the provider, and hold the answer to the contract as the provider does.
     *
     * @param  non-empty-list<string>  $scopes
     * @return array{allowed_scopes: list<string>, reason: string|null}
     */
    protected function askApiEligibility(string $subject, string $api, string $resource, array $scopes): array
    {
        $this->delegatedAccessEndpointKey();
        $question = ['operation' => DelegatedContract::ELIGIBILITY, 'subject' => $subject, 'api' => $api, 'resource' => $resource, 'scopes' => $scopes];
        $nonce = bin2hex(random_bytes(32));
        $before = $this->apiEligibilityRecord();
        $response = $this->delegatedAccessEndpoint((string) config('bherila-auth.delegated_access.issuer'), $question, $nonce);
        $this->assertSame(200, $response->status(), 'The provider gets an answer: '.$response->getContent());
        $this->assertSame($before, $this->apiEligibilityRecord(), 'Asking about eligibility changes nothing');

        try {
            return (new DelegatedContract)->eligibility($response->json(), (string) config('bherila-auth.delegated_access.application'), $question, $nonce);
        } catch (DelegatedAccessException) {
            $this->fail('The answer does not fit its question: '.$response->getContent());
        }
    }
}
