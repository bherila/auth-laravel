<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Http\JsonResponse;
use RuntimeException;

/**
 * The provider's key set could not be read and none was cached. A 503, not a 401: the token
 * may be valid, and a client that sees 401 discards it and reconnects.
 */
final class ProviderApiUnavailable extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('The identity provider\'s API keys are unavailable.');
    }

    public function render(): JsonResponse
    {
        return response()->json(['error' => 'temporarily_unavailable'], 503, [
            'Cache-Control' => 'private, no-store',
            'Retry-After' => '30',
        ]);
    }
}
