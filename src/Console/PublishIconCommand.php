<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use Illuminate\Console\Command;

final class PublishIconCommand extends Command
{
    protected $signature = 'bherila-auth:publish-icon {file : Local path to a public square PNG}';

    protected $description = "Publish this application's icon to its configured identity provider";

    public function handle(ReconciliationTransport $transport): int
    {
        $path = realpath((string) $this->argument('file'));
        $png = $path && is_file($path) ? @file_get_contents($path, length: 131073) : false;
        $size = is_string($png) && strlen($png) <= 131072 ? @getimagesizefromstring($png) : false;
        if (! $size || $size[2] !== IMAGETYPE_PNG || $size[0] !== $size[1] || $size[0] < 16 || $size[0] > 512
            || ! str_ends_with($png, "IEND\xaeB\x60\x82")) {
            $this->error('Choose a local square PNG, 16 to 512 pixels and at most 128 KiB.');

            return self::INVALID;
        }

        try {
            $digest = $transport->publishIcon($png);
        } catch (ReconciliationFailure $failure) {
            $this->error('Could not publish the icon ('.$failure->reason.($failure->status ? ', HTTP '.$failure->status : '').').');

            return self::FAILURE;
        }

        $this->info('Published icon SHA-256 '.$digest);

        return self::SUCCESS;
    }
}
