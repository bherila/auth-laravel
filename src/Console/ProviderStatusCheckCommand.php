<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\OAuth\Session\ProviderSessionExpired;
use BWH\Auth\OAuth\Session\ProviderStatusUnavailable;
use Illuminate\Console\Command;

/**
 * A deployment gate for browser session verification: ask the identity provider for an
 * identity's status the way RequireActiveProviderSession does, several times, and fail
 * when any check fails or the slowest one leaves too little headroom.
 *
 * Every signed-in page load depends on this request while enforcement is on, so a release
 * whose HTTP stack, configuration or provider cannot answer it reliably signs everyone out
 * of the application with a 503. Run it from the release being deployed, before it goes
 * live, so a failure stops the deployment instead of reaching production.
 *
 * It calls the status client directly, past the session cache. An inactive answer passes:
 * the check is that the provider answers, not who is active. The default subject belongs
 * to no one, so nobody's status is read; pass --subject to time a real one.
 */
class ProviderStatusCheckCommand extends Command
{
    protected $signature = 'bherila-auth:provider-status-check
        {--attempts=5 : Status checks to make, 1-20; they count against the provider\'s rate limit}
        {--max-ms= : Fail when the slowest check takes longer than this; defaults to the slow-check warning threshold}
        {--subject=bherila-auth-status-check : The provider subject to ask about}';

    protected $description = 'Time the identity provider status check that session verification makes; exit non-zero when one fails or is slow.';

    public function handle(ProviderIdentityStatusClient $client): int
    {
        $attempts = filter_var($this->option('attempts'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 20]]);
        $maxMs = filter_var($this->option('max-ms') ?? ProviderIdentityStatusClient::SLOW_MS, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $subject = $this->option('subject');
        if ($attempts === false || $maxMs === false || ! is_string($subject) || $subject === '') {
            $this->error('--attempts must be 1-20, --max-ms a positive integer and --subject non-empty.');

            return self::INVALID;
        }

        $timings = [];
        $failures = 0;
        for ($i = 1; $i <= $attempts; $i++) {
            $started = hrtime(true);
            try {
                $client->status($subject);
                $outcome = 'answered';
            } catch (ProviderStatusUnavailable $exception) {
                $failures++;
                // The reason and status only: never the transport's message.
                $outcome = 'failed ('.$exception->reason.($exception->httpStatus !== null ? ', HTTP '.$exception->httpStatus : '').')';
            } catch (ProviderSessionExpired) {
                $this->error('--subject is not a valid provider subject.');

                return self::INVALID;
            }
            $timings[] = $ms = (int) round((hrtime(true) - $started) / 1_000_000);
            $this->line(sprintf('check %d/%d: %s in %d ms', $i, $attempts, $outcome, $ms));
        }

        $slowest = max($timings);
        $summary = sprintf('%d of %d checks failed; slowest %d ms (limit %d ms).', $failures, $attempts, $slowest, $maxMs);
        if ($failures > 0 || $slowest > $maxMs) {
            $this->error('Provider session verification is not reliable: '.$summary);

            return self::FAILURE;
        }
        $this->info('Provider session verification answered: '.$summary);

        return self::SUCCESS;
    }
}
