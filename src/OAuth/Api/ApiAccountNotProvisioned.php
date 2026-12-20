<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Http\JsonResponse;
use RuntimeException;

/**
 * A valid provider token for a subject with no local account. API calls never provision
 * accounts; the person signs in to the application first.
 */
final class ApiAccountNotProvisioned extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('No local account is linked to this identity.');
    }

    public function render(): JsonResponse
    {
        return response()->json([
            'error' => 'account_not_provisioned',
            'error_description' => 'Sign in to this application before connecting to its API.',
        ], 403, ['Cache-Control' => 'private, no-store']);
    }
}
