<?php

namespace BWH\Auth\OAuth\Lifecycle;

use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use DateTimeImmutable;

/**
 * Reads the merges this application has not confirmed, and confirms them, with its static OAuth
 * client credential. A page is accepted whole or not at all.
 */
final readonly class IdentityMergeClient
{
    public const PAGE = 100;

    private const PATH = '/api/reconciliation/identity-merges';

    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD';

    public function __construct(private ReconciliationTransport $transport) {}

    /**
     * @param  string|null  $after  the id of the last merge already read, or null for the oldest
     * @return array{merges: list<IdentityMerge>, has_more: bool}
     *
     * @throws ReconciliationFailure
     */
    public function pending(?string $after = null): array
    {
        $data = $this->transport->send('GET', self::PATH, ['limit' => self::PAGE] + ($after === null ? [] : ['after' => $after]), null, 262_144, 10);
        $items = $data['data'] ?? null;
        $more = $data['has_more'] ?? null;
        if (($data['contract_version'] ?? null) !== 1 || ! is_array($items) || ! array_is_list($items)
            || count($items) > self::PAGE || ! is_bool($more) || ($more && $items === [])) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID);
        }
        $provider = $this->transport->setting('provider');

        return ['merges' => array_map(static fn (mixed $item): IdentityMerge => self::merge($item, $provider), $items), 'has_more' => $more];
    }

    /** @throws ReconciliationFailure */
    public function acknowledge(IdentityMerge $merge): void
    {
        $data = $this->transport->send('PUT', self::PATH.'/'.$merge->id.'/acknowledgement', [], null, 16_384, 5);
        if (($data['contract_version'] ?? null) !== 1 || ! is_string($data['acknowledgement']['acknowledged_at'] ?? null)) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID);
        }
    }

    private static function merge(mixed $item, string $provider): IdentityMerge
    {
        $subject = static fn (string $key): bool => is_string($item[$key] ?? null) && $item[$key] !== '' && strlen($item[$key]) <= 191;
        // The id becomes a path segment, so it is accepted only when it is exactly a UUID.
        if (! is_array($item) || ! is_string($item['id'] ?? null) || preg_match(self::UUID, $item['id']) !== 1
            || ! $subject('subject') || ! $subject('into_subject') || $item['subject'] === $item['into_subject']
            || ! is_string($item['merged_at'] ?? null)
            || ($at = DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.up', $item['merged_at'])) === false
            // PHP rolls 2026-02-30 over into March and reports it only as a warning.
            || (DateTimeImmutable::getLastErrors()['warning_count'] ?? 0) > 0) {
            throw new ReconciliationFailure(ReconciliationFailure::INVALID);
        }

        return new IdentityMerge($item['id'], $provider, $item['subject'], $item['into_subject'], $at);
    }
}
