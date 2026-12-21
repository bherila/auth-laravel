<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\Auth\OAuth\Api\ProviderApi;
use Illuminate\Console\Command;
use RuntimeException;

/** Write this application's provider API catalog fragment, or fail CI when it is stale. */
final class ApiCatalogCommand extends Command
{
    protected $signature = 'bherila-auth:api-catalog
        {--check : Fail when the committed fragment differs from the configuration}
        {--path= : The fragment file (default: provider_api.catalog.path)}
        {--generated-from= : Recorded as generated_from, e.g. the application and commit}';

    protected $description = 'Generate the provider API catalog fragment from the configured resources and scopes';

    public function handle(): int
    {
        // First, so it is seen whatever the comparison finds. It never changes the exit code.
        if ($this->option('check') && ($warning = ProviderApi::eligibilityWarning()) !== null) {
            $this->warn($warning);
        }
        try {
            $fragment = ApiCatalogFragment::generate($this->option('generated-from') ?: null);
        } catch (RuntimeException $error) {
            $this->error($error->getMessage());

            return self::FAILURE;
        }
        $path = $this->option('path') ?: config('bherila-auth.provider_api.catalog.path', 'provider-api-catalog.json');
        $path = str_starts_with($path, '/') ? $path : base_path($path);

        if ($this->option('check')) {
            $committed = is_file($path) ? json_decode((string) file_get_contents($path), true) : null;
            // The digest leaves out `api` and the fragment version, so those are compared too.
            if (! is_array($committed) || ($committed['sha256'] ?? null) !== $fragment['sha256']
                || ApiCatalogFragment::digest($committed) !== $fragment['sha256']
                || ($committed['api'] ?? null) !== $fragment['api']
                || ($committed['fragment_version'] ?? null) !== $fragment['fragment_version']) {
                $this->error('The provider API catalog fragment is stale. Run bherila-auth:api-catalog and commit '.$path.'.');

                return self::FAILURE;
            }
            $this->info('The provider API catalog fragment is current ('.$fragment['sha256'].').');

            return self::SUCCESS;
        }

        file_put_contents($path, json_encode($fragment, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)."\n");
        $this->info('Wrote '.$path.' ('.$fragment['sha256'].').');

        return self::SUCCESS;
    }
}
