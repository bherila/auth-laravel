<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Http\JsonResponse;
use RuntimeException;

/**
 * The application no longer lets this person do what the token's scopes allow. Not
 * `insufficient_scope`, which would send the client back for a scope it cannot get.
 */
final class ApiAccountNotEligible extends RuntimeException
{
    /** @param  string  $reason  `not_permitted` or `suspended`; `not_provisioned` is {@see ApiAccountNotProvisioned} */
    public function __construct(public readonly string $reason)
    {
        parent::__construct('The application does not allow this account to use its API: '.$reason.'.');
    }

    public function render(): JsonResponse
    {
        return response()->json([
            'error' => 'account_not_eligible',
            'error_description' => 'This account may not use this operation. Ask the application\'s administrator.',
            'reason' => $this->reason,
        ], 403, ['Cache-Control' => 'private, no-store']);
    }
}
