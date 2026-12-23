<?php

namespace BWH\Auth\Console;

use BWH\Auth\Models\AuthAuditLog;
use Illuminate\Console\Command;

class AnonymizeAuthAuditLogCommand extends Command
{
    protected $signature = 'bherila-auth:anonymize-audit-log';

    protected $description = 'Strip email, IP address, browser and session ID from auth audit log rows older than bherila-auth.audit.anonymize_after_days, keeping the rows. No-op unless it is a whole number of days from 1 through 36500.';

    public function handle(): int
    {
        if (config('bherila-auth.audit.anonymize_after_days') !== null && AuthAuditLog::anonymizeAfterDays() === null) {
            $this->warn('bherila-auth.audit.anonymize_after_days is not a whole number of days from 1 through 36500; nothing was anonymized.');

            return self::SUCCESS;
        }

        $count = (new AuthAuditLog)->anonymizeAll();
        $this->info("Anonymized {$count} auth audit log row(s).");

        return self::SUCCESS;
    }
}
