<?php

namespace BWH\Auth\Console;

use BWH\Auth\Models\AuthAuditLog;
use Illuminate\Console\Command;

class PruneAuthAuditLogCommand extends Command
{
    protected $signature = 'bherila-auth:prune-audit-log';

    protected $description = 'Delete auth audit log rows older than the configured retention window (bherila-auth.audit.retention_days). No-op unless retention_days is a whole number of days from 1 through 36500.';

    public function handle(): int
    {
        if (config('bherila-auth.audit.retention_days') !== null && AuthAuditLog::retentionDays() === null) {
            $this->warn('bherila-auth.audit.retention_days is not a whole number of days from 1 through 36500; nothing was pruned.');

            return self::SUCCESS;
        }

        $count = (new AuthAuditLog)->pruneAll();
        $this->info("Pruned {$count} auth audit log row(s).");

        return self::SUCCESS;
    }
}
