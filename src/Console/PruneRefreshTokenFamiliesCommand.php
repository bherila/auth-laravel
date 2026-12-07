<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Server\RefreshTokenFamilies;
use Illuminate\Console\Command;

class PruneRefreshTokenFamiliesCommand extends Command
{
    protected $signature = 'bherila-auth:prune-refresh-token-families';

    protected $description = 'Delete refresh-token family records whose tokens have expired. Never deletes a record a live refresh token could still be checked against.';

    public function handle(RefreshTokenFamilies $families): int
    {
        if (! $families->installed()) {
            $this->info('The refresh-token families table is not installed; nothing to prune.');

            return self::SUCCESS;
        }

        $count = $families->pruneExpired();
        $this->info("Pruned {$count} expired refresh-token family record(s).");

        return self::SUCCESS;
    }
}
