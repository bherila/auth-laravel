<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Contracts\Debug\ShouldntReport;
use Illuminate\Http\JsonResponse;
use RuntimeException;

/**
 * This address has presented too many unknown personal tokens this minute, so the provider was not
 * asked about this one. A 429, not a 401: the token may be valid, and a client that sees 401
 * discards it.
 */
final class ProviderApiRateLimited extends RuntimeException implements ShouldntReport
{
    public function __construct(public readonly int $retryAfter)
    {
        parent::__construct('Too many unknown API tokens from this address.');
    }

    public function render(): JsonResponse
    {
        return response()->json(['error' => 'rate_limited'], 429, [
            'Cache-Control' => 'private, no-store',
            'Retry-After' => (string) $this->retryAfter,
        ]);
    }
}
