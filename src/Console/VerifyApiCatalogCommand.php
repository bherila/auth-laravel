<?php

namespace BWH\Auth\Console;

use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\Auth\OAuth\Api\ProviderApi;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Throwable;

/**
 * Compare the provider's published catalog entry for this API with what this application
 * generates. Run after each deploy and daily: it catches a regenerated fragment the instance
 * catalog has not taken up, and the reverse.
 */
final class VerifyApiCatalogCommand extends Command
{
    protected $signature = 'bherila-auth:api-catalog:verify';

    protected $description = 'Compare the provider\'s published API catalog with this application\'s fragment';

    public function handle(): int
    {
        // First, so it is seen whatever the comparison finds. It never changes the exit code.
        if (($warning = ProviderApi::eligibilityWarning()) !== null) {
            $this->warn($warning);
        }
        try {
            $fragment = ApiCatalogFragment::generate();
            $url = rtrim(ProviderApi::issuer(), '/').'/.well-known/api-catalog/'.$fragment['api'];
        } catch (RuntimeException $error) {
            $this->error($error->getMessage());

            return self::FAILURE;
        }
        try {
            $response = Http::acceptJson()->withoutRedirecting()->connectTimeout(3)->timeout(10)->get($url);
            $published = $response->status() === 404 ? null : $response->throw()->json();
        } catch (Throwable) {
            $this->error('The provider\'s catalog could not be read.');

            return self::FAILURE;
        }
        if ($published === null) {
            $this->error('The provider does not publish the API ['.$fragment['api'].']: it is missing or disabled in the instance catalog.');

            return self::FAILURE;
        }
        if (! is_array($published)) {
            $this->error('The provider\'s catalog answer is malformed.');

            return self::FAILURE;
        }

        $result = ApiCatalogFragment::compare($published, $fragment);
        foreach ($result['warnings'] as $warning) {
            $this->warn($warning);
        }
        foreach ($result['errors'] as $error) {
            $this->error($error);
        }
        if ($result['errors'] !== []) {
            return self::FAILURE;
        }
        $this->info('The provider\'s catalog matches this application ('.$fragment['sha256'].').');

        return self::SUCCESS;
    }
}
