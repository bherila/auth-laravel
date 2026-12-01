<?php

namespace BWH\Auth\OAuth\Session;

use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;

final readonly class ProviderIdentityStatusClient
{
    private ReconciliationTransport $transport;

    // The constructor keeps taking the HTTP factory so existing callers are unaffected.
    public function __construct(Factory $http)
    {
        $this->transport = new ReconciliationTransport($http);
    }

    /**
     * Null means definitively inactive; failures never become an active result.
     * An active result carries liveness and generation only. The request is
     * authenticated by this application's client credential, not by the person,
     * so profile fields are never read from it, even if a provider sends them.
     */
    public function status(string $subject): ?ProviderIdentityStatus
    {
        if ($subject === '' || strlen($subject) > 191) {
            throw new ProviderSessionExpired('The provider session binding is invalid.');
        }

        [$data, $attempts] = $this->statusData($subject);
        if (($data['contract_version'] ?? null) !== 1 || ! is_bool($data['active'] ?? null)) {
            throw new ProviderStatusUnavailable('The provider status response is invalid.', reason: 'invalid_response', httpStatus: 200, attempts: $attempts);
        }
        // Inactive v1 responses intentionally omit identity fields. If a provider
        // nevertheless names a subject, it must not contradict this single-subject request.
        if (array_key_exists('subject', $data) && $data['subject'] !== $subject) {
            throw new ProviderStatusUnavailable('The provider status response is invalid.', reason: 'invalid_response', httpStatus: 200, attempts: $attempts);
        }
        if (! $data['active']) {
            return null;
        }
        if (($data['subject'] ?? null) !== $subject
            || ! is_int($data['credential_version'] ?? null) || $data['credential_version'] < 0) {
            throw new ProviderStatusUnavailable('The provider status response is invalid.', reason: 'invalid_response', httpStatus: 200, attempts: $attempts);
        }
        // Additive within contract version 1: absent from a provider that has none.
        $epoch = $data['recovery_epoch'] ?? null;
        if ($epoch !== null && (! is_int($epoch) || $epoch < 1)) {
            throw new ProviderStatusUnavailable('The provider status response is invalid.', reason: 'invalid_response', httpStatus: 200, attempts: $attempts);
        }

        return new ProviderIdentityStatus($subject, $data['credential_version'], $epoch);
    }

    /** Pin cached session verification to this configured provider and client. */
    public function context(): string
    {
        return $this->guard(fn (): string => $this->transport->context());
    }

    /**
     * This POST only reads status. Retry it once, never the transport's other POST/PUT
     * operations. Both attempts and their jitter share the original five-second budget,
     * which also stays within the existing refresh-lock lease and waiter deadline.
     *
     * @return array{array<mixed>, int}
     */
    private function statusData(string $subject): array
    {
        $started = hrtime(true);
        $deadline = $started + 5_000_000_000;
        for ($attempt = 1; ; $attempt++) {
            try {
                return [$this->transport->send('POST', '/api/reconciliation/identity-status', [], ['subject' => $subject], 16_384, 5, $deadline), $attempt];
            } catch (ReconciliationFailure $failure) {
                $delayMs = $failure->retryAfter !== null ? $failure->retryAfter * 1000 : random_int(50, 100);
                $retryable = in_array($failure->diagnostic, [ReconciliationFailure::TIMEOUT, ReconciliationFailure::CONNECTION_ERROR, ReconciliationFailure::EMPTY_BODY, ReconciliationFailure::INCOMPLETE_BODY], true)
                    || ($failure->diagnostic === ReconciliationFailure::HTTP_ERROR && in_array($failure->status, [500, 502, 503, 504], true));
                // Leave at least a millisecond for a second request; a long Retry-After
                // is returned to the caller rather than sleeping a web worker past its budget.
                if ($attempt >= 2 || ! $retryable || hrtime(true) + ($delayMs + 1) * 1_000_000 >= $deadline) {
                    throw $this->unavailable($failure, $attempt);
                }
                Log::notice('Provider identity status check retrying.', [
                    'reason' => $failure->diagnostic,
                    'http_status' => $failure->status,
                    'attempt' => $attempt,
                    'delay_ms' => $delayMs,
                    'elapsed_ms' => (int) ((hrtime(true) - $started) / 1_000_000),
                ]);
                Sleep::for($delayMs)->milliseconds();
            }
        }
    }

    private function unavailable(ReconciliationFailure $failure, int $attempts = 0): ProviderStatusUnavailable
    {
        return new ProviderStatusUnavailable(match ($failure->reason) {
            ReconciliationFailure::NOT_CONFIGURED => 'Provider session verification is not configured.',
            ReconciliationFailure::UNTRUSTED_URL => 'Provider status requires a trusted HTTPS base URL.',
            ReconciliationFailure::INVALID => 'The provider status response is invalid.',
            default => 'Provider session verification is unavailable.',
        }, reason: $failure->diagnostic ?? $failure->reason, httpStatus: $failure->status, attempts: $attempts);
    }

    /**
     * Run a transport call, reporting its failure in this client's own terms.
     *
     * @template T
     *
     * @param  \Closure(): T  $call
     * @return T
     */
    private function guard(\Closure $call): mixed
    {
        try {
            return $call();
        } catch (ReconciliationFailure $failure) {
            throw $this->unavailable($failure);
        }
    }
}
