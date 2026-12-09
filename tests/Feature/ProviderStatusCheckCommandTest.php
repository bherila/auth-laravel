<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Tests\TestCase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;

class ProviderStatusCheckCommandTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example-provider',
            'client_id' => 'client-example',
            'client_secret' => 'secret-example',
            'base_url' => 'https://identity.example.test',
        ]]);
    }

    public function test_it_passes_when_every_check_answers_in_time_and_reads_no_one_by_default(): void
    {
        $subjects = [];
        Http::fake(function (Request $request) use (&$subjects) {
            $subjects[] = $request->data()['subject'];

            return Http::response(['contract_version' => 1, 'active' => false]);
        });

        $this->artisan('bherila-auth:provider-status-check', ['--attempts' => 3])
            ->expectsOutputToContain('0 of 3 checks failed')
            ->assertSuccessful();
        $this->assertSame(array_fill(0, 3, 'bherila-auth-status-check'), $subjects);
    }

    public function test_one_failed_check_fails_the_gate_without_printing_transport_details(): void
    {
        Http::fake(['*' => Http::sequence()
            ->push(['contract_version' => 1, 'active' => false])
            ->pushStatus(500)->pushStatus(500)
            ->push(['contract_version' => 1, 'active' => false])]);

        $this->artisan('bherila-auth:provider-status-check', ['--attempts' => 2])
            ->expectsOutputToContain('failed (http_error, HTTP 500)')
            ->expectsOutputToContain('1 of 2 checks failed')
            ->assertFailed();
    }

    public function test_a_check_that_answers_but_slower_than_the_limit_fails_the_gate(): void
    {
        Http::fake(function () {
            usleep(80_000);

            return Http::response(['contract_version' => 1, 'active' => false]);
        });

        // Each expectation consumes the line it matches, so the limit is asserted on its own run.
        $this->artisan('bherila-auth:provider-status-check', ['--attempts' => 1, '--max-ms' => 50])
            ->expectsOutputToContain('(limit 50 ms)')
            ->assertFailed();
        $this->artisan('bherila-auth:provider-status-check', ['--attempts' => 1, '--max-ms' => 50])
            ->expectsOutputToContain('0 of 1 checks failed; slowest')
            ->doesntExpectOutputToContain('answered: 0 of 1')
            ->assertFailed();
    }

    public function test_the_default_limit_is_the_slow_check_warning_threshold(): void
    {
        Http::fake(['*' => Http::response(['contract_version' => 1, 'active' => false])]);

        $this->artisan('bherila-auth:provider-status-check', ['--attempts' => 1])
            ->expectsOutputToContain('(limit 1000 ms)')
            ->assertSuccessful();
    }

    public function test_invalid_options_are_refused_before_any_request(): void
    {
        Http::fake();

        $this->artisan('bherila-auth:provider-status-check', ['--attempts' => 0])->assertExitCode(2);
        $this->artisan('bherila-auth:provider-status-check', ['--max-ms' => 'soon'])->assertExitCode(2);
        Http::assertNothingSent();
    }
}
