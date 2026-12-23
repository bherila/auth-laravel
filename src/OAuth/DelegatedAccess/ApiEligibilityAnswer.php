<?php

namespace BWH\Auth\OAuth\DelegatedAccess;

use InvalidArgumentException;

/**
 * An {@see ApiEligibility} answer: what the person may use, and why not the rest.
 *
 * It is read against the scopes asked about ({@see within()}), so an application may answer with
 * everything a role permits: nothing wider than the question leaves, and a reason is given exactly
 * when a scope is withheld.
 */
final readonly class ApiEligibilityAnswer
{
    /** @param  list<string>|null  $scopes  null for every scope asked about */
    private function __construct(private ?array $scopes, private ?string $reason) {}

    /** Every scope asked about. */
    public static function all(): self
    {
        return new self(null, null);
    }

    /**
     * Only these scopes; any other is withheld for the reason.
     *
     * @param  array<string>  $scopes
     * @param  string  $reason  one of {@see DelegatedContract::ELIGIBILITY_REASONS}
     */
    public static function some(array $scopes, string $reason = 'not_permitted'): self
    {
        if (! in_array($reason, DelegatedContract::ELIGIBILITY_REASONS, true)) {
            throw new InvalidArgumentException('Not an eligibility reason: '.$reason);
        }
        if (! array_all($scopes, static fn (mixed $scope): bool => is_string($scope))) {
            throw new InvalidArgumentException('Eligibility scopes are scope names.');
        }

        return new self(array_values($scopes), $reason);
    }

    /** @param  string  $reason  one of {@see DelegatedContract::ELIGIBILITY_REASONS} */
    public static function none(string $reason): self
    {
        return self::some([], $reason);
    }

    /**
     * @param  list<string>  $asked
     * @return array{allowed_scopes: list<string>, reason: string|null}
     */
    public function within(array $asked): array
    {
        $allowed = $this->scopes === null ? $asked : array_values(array_intersect($asked, $this->scopes));

        return ['allowed_scopes' => $allowed, 'reason' => count($allowed) === count($asked) ? null : $this->reason];
    }
}
