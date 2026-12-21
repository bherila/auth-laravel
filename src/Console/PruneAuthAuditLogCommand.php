<?php

namespace BWH\Auth\Console;

use BWH\Auth\Contracts\AuthAuditRetention;
use BWH\Auth\Support\RetentionDays;
use Illuminate\Console\Command;

class PruneAuthAuditLogCommand extends Command
{
    protected $signature = 'bherila-auth:prune-audit-log';

    protected $description = 'Delete auth audit log rows past bherila-auth.audit.retention_days, and clear personal details from rows past bherila-auth.audit.anonymize_after_days. Each is off unless set to a whole number of days, 1 or more.';

    public function handle(AuthAuditRetention $retention): int
    {
        $keep = RetentionDays::config('bherila-auth.audit.retention_days');
        $identify = RetentionDays::config('bherila-auth.audit.anonymize_after_days');

        $pruned = $keep === null ? 0 : $retention->prune(now()->subDays($keep));
        $this->info("Pruned {$pruned} auth audit log row(s).");

        if ($identify !== null) {
            $anonymized = $retention->anonymize(now()->subDays($identify));
            $this->info("Anonymized {$anonymized} auth audit log row(s).");
        }

        return self::SUCCESS;
    }
}
