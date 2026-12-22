<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Http\JsonResponse;
use RuntimeException;

/**
 * The provider could not answer: its key set could not be read and none was cached, or a
 * token-status question got no usable answer. Also when the application's own eligibility check
 * fails. A 503, not a 401: the token may be valid, and a client that sees 401 discards it and
 * reconnects.
 */
final class ProviderApiUnavailable extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('API tokens cannot be checked right now.');
    }

    public function render(): JsonResponse
    {
        return response()->json(['error' => 'temporarily_unavailable'], 503, [
            'Cache-Control' => 'private, no-store',
            'Retry-After' => '30',
        ]);
    }
}
