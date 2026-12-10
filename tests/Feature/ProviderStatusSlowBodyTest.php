<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\Tests\Fixtures\ServesLocalProvider;
use BWH\Auth\Tests\TestCase;

/**
 * Reading a streamed body never outlasts the request's budget. The idle timeout that bounds
 * the wait for headers is the whole budget, so a body read armed with it alone could block
 * for the full budget again after late headers; each read waits only for what remains.
 * Runs the real HTTP stack against a local server, with a short budget to keep it quick.
 */
class ProviderStatusSlowBodyTest extends TestCase
{
    use ServesLocalProvider;

    private const int BUDGET_MS = 1_500;

    /** Scheduling slack on a loaded machine; far below the overshoot the bound prevents. */
    private const int SLACK_MS = 300;

    public function test_a_body_that_stalls_after_late_headers_fails_within_the_budget(): void
    {
        $this->provider(<<<'PHP'
            <?php
            while (ob_get_level() > 0) {
                ob_end_flush();
            }
            usleep(1_200_000);
            header('Content-Type: application/json');
            echo '{"contract_version": 1,';
            flush();
            sleep(30);
            PHP);

        $this->assertTimesOutWithinBudget();
    }

    public function test_a_body_that_trickles_then_stalls_fails_within_the_budget(): void
    {
        $this->provider(<<<'PHP'
            <?php
            while (ob_get_level() > 0) {
                ob_end_flush();
            }
            header('Content-Type: application/json');
            flush();
            foreach (['{"contract_version"', ': 1,', ' "active": true,'] as $piece) {
                usleep(450_000);
                echo $piece;
                flush();
            }
            sleep(30);
            PHP);

        $this->assertTimesOutWithinBudget();
    }

    public function test_a_prompt_answer_is_read_in_full(): void
    {
        $this->provider(<<<'PHP'
            <?php
            header('Content-Type: application/json');
            echo json_encode(['contract_version' => 1, 'active' => true, 'subject' => '42', 'credential_version' => 7]);
            PHP);

        $status = app(ProviderIdentityStatusClient::class)->status('42');

        $this->assertNotNull($status);
        $this->assertSame(7, $status->credentialVersion);
    }

    public function test_an_oversized_body_is_still_refused(): void
    {
        $this->provider(<<<'PHP'
            <?php
            header('Content-Type: application/json');
            echo json_encode(['padding' => str_repeat('x', 20_000)]);
            PHP);

        try {
            $this->send();
            $this->fail('An oversized body was accepted.');
        } catch (ReconciliationFailure $failure) {
            $this->assertSame(ReconciliationFailure::INVALID, $failure->reason);
            $this->assertSame(ReconciliationFailure::OVERSIZED_BODY, $failure->diagnostic);
        }
    }

    private function assertTimesOutWithinBudget(): void
    {
        $started = hrtime(true);
        try {
            $this->send(self::BUDGET_MS);
            $this->fail('A stalled body was accepted.');
        } catch (ReconciliationFailure $failure) {
            $elapsedMs = (hrtime(true) - $started) / 1_000_000;
            $this->assertSame(ReconciliationFailure::INVALID, $failure->reason);
            $this->assertSame(ReconciliationFailure::TIMEOUT, $failure->diagnostic);
            $this->assertSame(200, $failure->status);
            $this->assertLessThan(self::BUDGET_MS + self::SLACK_MS, $elapsedMs);
        }
    }

    /** @return array<mixed> */
    private function send(?int $budgetMs = null): array
    {
        $deadline = $budgetMs === null ? null : hrtime(true) + $budgetMs * 1_000_000;

        return app(ReconciliationTransport::class)->send('POST', '/api/reconciliation/identity-status', [], ['subject' => '42'], 16_384, 5, $deadline);
    }

    private function provider(string $router): void
    {
        config([
            'app.env' => 'testing',
            'bherila-auth.oauth_client' => [
                'provider' => 'example-provider',
                'client_id' => 'client-example',
                'client_secret' => 'secret-example',
                'base_url' => $this->serve($router),
            ],
        ]);
    }
}
