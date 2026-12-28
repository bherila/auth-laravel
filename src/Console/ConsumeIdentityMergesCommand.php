<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Lifecycle\IdentityMergeClient;
use BWH\Auth\OAuth\Lifecycle\IdentityMergeUnresolved;
use BWH\Auth\OAuth\Lifecycle\MergedIdentities;
use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Log;

/**
 * Move this application's records for people whose accounts were merged at the identity provider,
 * and confirm each one. Keeps no state: a merge that was not confirmed is simply read again.
 * Output and logs carry counts and local row ids, never subjects.
 */
class ConsumeIdentityMergesCommand extends Command
{
    protected $signature = 'bherila-auth:consume-identity-merges';

    protected $description = 'Move accounts merged at the identity provider to the person\'s current subject.';

    private const MAX_PAGES = 20;

    public function handle(IdentityMergeClient $client, MergedIdentities $identities): int
    {
        $applied = $waiting = 0;
        $after = null;
        try {
            for ($page = 0; $page < self::MAX_PAGES; $page++) {
                $read = $client->pending($after);
                foreach ($read['merges'] as $merge) {
                    $after = $merge->id;
                    try {
                        $identities->apply($merge);
                    } catch (\Throwable $exception) {
                        $waiting++;
                        // Another exception's message is the application's and may name the person.
                        Log::warning('An identity merge was not applied; nothing was changed.', ['merge_id' => $merge->id]
                            + ($exception instanceof IdentityMergeUnresolved
                                ? ['reason' => $exception->getMessage(), 'former_account' => $exception->former, 'kept_account' => $exception->kept]
                                : ['exception' => $exception::class]));

                        continue;
                    }
                    $client->acknowledge($merge);
                    $applied++;
                }
                if (! $read['has_more']) {
                    break;
                }
            }
        } catch (ReconciliationFailure $failure) {
            // A provider from before merges has no such feed, and so nothing to apply.
            if ($failure->status === 404 && $applied === 0 && $after === null) {
                $this->info('The identity provider does not report merges.');

                return self::SUCCESS;
            }
            $this->error("Identity merges: {$applied} applied, {$waiting} waiting; stopped: the provider was unavailable ({$failure->reason}).");

            return self::FAILURE;
        }
        $summary = "Identity merges: {$applied} applied, {$waiting} waiting.";
        $waiting > 0 ? $this->error($summary) : $this->info($summary);

        return $waiting > 0 ? self::FAILURE : self::SUCCESS;
    }
}
