<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Contracts\Debug\ShouldntReport;
use Illuminate\Http\JsonResponse;
use RuntimeException;

/**
 * The client address presented too many unknown personal tokens, so this one was not checked. A
 * 429, not a 401: the token may be valid, and a client that sees 401 discards it. The answer
 * depends on the address alone and says nothing about the token. Not reported, or whoever sends
 * the unknown tokens would fill the application's error log.
 */
final class ProviderApiRateLimited extends RuntimeException implements ShouldntReport
{
    /** @param  int  $retryAfter  seconds until the address may present another unknown token */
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
