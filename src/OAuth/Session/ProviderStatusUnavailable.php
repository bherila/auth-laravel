<?php

namespace BWH\Auth\OAuth\Session;

use Illuminate\Http\JsonResponse;

final class ProviderStatusUnavailable extends \RuntimeException
{
    public function __construct(
        string $message = '',
        int $code = 0,
        ?\Throwable $previous = null,
        public readonly string $reason = 'verification_unavailable',
        public readonly ?int $httpStatus = null,
        public readonly int $attempts = 0,
    ) {
        parent::__construct($message, $code, $previous);
    }

    /**
     * Uncaught (a bearer request, a token exchange), this is a retryable refusal: the
     * credential is kept and nothing protected runs. Callers that catch it decide for
     * themselves, as the browser middleware does.
     */
    public function render(): JsonResponse
    {
        return new JsonResponse(
            ['error' => 'temporarily_unavailable', 'message' => 'Sign-in verification is temporarily unavailable. Please retry.'],
            503,
            ['Retry-After' => '30', 'Cache-Control' => 'private, no-store'],
        );
    }
}
