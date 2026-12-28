<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Lifecycle\IdentityMergeClient;
use BWH\Auth\OAuth\Lifecycle\IdentityMergeUnresolved;
use BWH\Auth\OAuth\Lifecycle\MergedIdentities;
use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;

/**
 * Move this application's records for people whose accounts were merged at the identity provider,
 * and confirm each one. Keeps no state: a merge that was not confirmed is simply read again.
 * Output and logs carry counts and local row ids, never subjects.
 */
class ConsumeIdentityMergesCommand extends Command
{
    protected $signature = 'bherila-auth:consume-identity-merges';

    protected $description = 'Move accounts merged at the identity provider to the person\'s current subject.';

    /** When the previous provider request was sent, for pacing. */
    private ?float $lastRequestAt = null;

    public function handle(IdentityMergeClient $client, MergedIdentities $identities): int
    {
        $applied = $waiting = 0;
        $after = null;
        $seen = [];
        // One command object can serve several calls in a process.
        $this->lastRequestAt = null;
        try {
            // To the end every time: waiting merges stay at the front, and must not hide later ones.
            do {
                $this->pace();
                $read = $client->pending($after);
                foreach ($read['merges'] as $merge) {
                    if (isset($seen[$merge->id])) {
                        throw new ReconciliationFailure(ReconciliationFailure::INVALID);
                    }
                    $seen[$after = $merge->id] = true;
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
                    $this->pace();
                    try {
                        $client->acknowledge($merge);
                    } catch (ReconciliationFailure $failure) {
                        // No longer assigned to this application: nothing is owed.
                        if ($failure->status !== 404) {
                            throw $failure;
                        }
                    }
                    $applied++;
                }
            } while ($read['has_more']);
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

    /** Leave the rest of the provider's per-minute allowance to session checks, as the tombstone consumer does. */
    private function pace(): void
    {
        $perMinute = (int) config('bherila-auth.identity_tombstones.requests_per_minute', 30);
        if ($perMinute < 1) {
            return;
        }
        $now = microtime(true);
        if ($this->lastRequestAt !== null && ($wait = $this->lastRequestAt + 60 / $perMinute - $now) > 0) {
            Sleep::for((int) ceil($wait * 1000))->milliseconds();
        }
        $this->lastRequestAt = microtime(true);
    }
}
