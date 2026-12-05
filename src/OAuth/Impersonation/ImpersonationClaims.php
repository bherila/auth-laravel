<?php

namespace BWH\Auth\OAuth\Impersonation;

use Carbon\CarbonImmutable;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * What an identity response says about a provider-issued "view as" (docs/impersonation.md):
 * who is acting (RFC 8693 `act`) and the impersonation itself.
 *
 * The identity in the same response is the person being viewed as. An ordinary sign-in carries
 * neither member; a response carrying either must carry both, well formed, or the sign-in is
 * refused rather than read as an ordinary one.
 */
final readonly class ImpersonationClaims
{
    public function __construct(
        public string $actorSubject,
        public string $actorName,
        public string $id,
        public int $expiresAt,
        public string $reason,
    ) {}

    /**
     * Null for an ordinary sign-in.
     *
     * @throws HttpException (502) when the members are
     *                             present but malformed
     */
    public static function fromIdentityResponse(mixed $identity): ?self
    {
        if (! is_array($identity) || (! array_key_exists('act', $identity) && ! array_key_exists('impersonation', $identity))) {
            return null;
        }

        $act = $identity['act'] ?? null;
        $impersonation = $identity['impersonation'] ?? null;
        $expiresAt = is_array($impersonation) ? self::timestamp($impersonation['expires_at'] ?? null) : null;
        abort_unless(
            is_array($act)
            && is_string($act['sub'] ?? null) && $act['sub'] !== '' && strlen($act['sub']) <= 191
            && is_string($act['name'] ?? null) && trim($act['name']) !== ''
            && is_array($impersonation)
            && is_string($impersonation['id'] ?? null) && preg_match('/^[A-Za-z0-9]{1,64}$/D', $impersonation['id']) === 1
            && $expiresAt !== null
            && is_string($impersonation['reason'] ?? null),
            502,
            'The identity provider returned an invalid impersonation.',
        );

        return new self($act['sub'], trim($act['name']), $impersonation['id'], $expiresAt, $impersonation['reason']);
    }

    /** An RFC 3339 UTC instant, as the provider sends it, in Unix seconds; null when it is not one. */
    public static function timestamp(mixed $value): ?int
    {
        if (! is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/D', $value) !== 1) {
            return null;
        }
        $instant = CarbonImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $value, 'UTC');

        return $instant === null || $instant->format('Y-m-d\TH:i:s\Z') !== $value ? null : $instant->getTimestamp();
    }
}
