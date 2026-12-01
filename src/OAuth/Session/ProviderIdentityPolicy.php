<?php

namespace BWH\Auth\OAuth\Session;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Carbon;

/**
 * Whether a provider identity may still act through a credential established at
 * a given generation, independent of what kind of credential that is.
 *
 * Browser sessions and bearer tokens share one observation per provider context
 * and subject, so a person with several sessions and agent connections costs one
 * status request per freshness window rather than one per credential. The
 * provider throttles the status endpoint per client; widening freshness to hide
 * that would weaken offboarding, so capacity comes from sharing instead.
 *
 * The baseline is always the generation recorded when the credential was
 * established. An observation never replaces it: a newer generation ends the
 * older credential rather than being adopted by it.
 */
final readonly class ProviderIdentityPolicy
{
    /** A successful check is fresh for strictly less than this many seconds. */
    public const FRESHNESS_SECONDS = 60;

    public function __construct(
        private ProviderIdentityStatusClient $client,
        private CacheFactory $cache,
    ) {}

    /**
     * Throws ProviderSessionExpired when the identity is inactive or its generation
     * differs from the baseline, and ProviderStatusUnavailable when no sufficiently
     * fresh answer can be obtained. Returns the time of the observation relied on,
     * which callers keep instead of "now" so a shared answer never extends freshness.
     *
     * `$epoch` is the provider's recovery epoch captured with the baseline, or null when none
     * was (a provider that reports none, or a credential from before it did). A captured epoch
     * must equal the provider's current one: a restored provider raises it, so everything
     * captured before the restore ends, and an epoch the provider stops reporting ends it too.
     * A null epoch is not compared: such sessions and credentials keep working until they end
     * on their own.
     */
    public function verify(string $subject, int $baseline, bool $fresh = false, ?int $epoch = null): int
    {
        if ($baseline < 0 || ($epoch !== null && $epoch < 1)) {
            throw new ProviderSessionExpired('The provider credential baseline is invalid.');
        }

        $observation = $fresh ? null : $this->cached($subject);
        $observation ??= $this->refresh($subject, $fresh);

        if ($observation['generation'] !== $baseline) {
            throw new ProviderSessionExpired('The provider identity is no longer active for this credential.');
        }
        if ($epoch !== null && $observation['epoch'] !== $epoch) {
            throw new ProviderSessionExpired('The provider has been restored since this credential was issued.');
        }

        return $observation['checked_at'];
    }

    /**
     * Ask the provider now for the identity's current generation, for a sign-in being made at
     * this moment through a method other than the provider. Throws ProviderSessionExpired when
     * the identity is not active and ProviderStatusUnavailable when no answer can be had. The
     * answer is shared like any other observation.
     *
     * @return array{generation: int, epoch: int|null, checked_at: int}
     */
    public function current(string $subject): array
    {
        $observation = $this->refresh($subject, true);
        if (! is_int($observation['generation'])) {
            throw new ProviderSessionExpired('The provider identity is not active.');
        }

        return ['generation' => $observation['generation'], 'epoch' => $observation['epoch'],
            'checked_at' => $observation['checked_at']];
    }

    /** Forget one subject in this provider/client context, serialized with refreshes. */
    public function forget(string $subject): void
    {
        if ($subject === '' || strlen($subject) > 191) {
            throw new ProviderSessionExpired('The provider session binding is invalid.');
        }

        $this->withSubjectLock($subject, function () use ($subject): void {
            $this->cache(fn (Repository $store) => $store->forget($this->key($subject)));
            if ($this->cache(fn (Repository $store) => $store->get($this->key($subject))) !== null) {
                throw new ProviderStatusUnavailable('Provider status verification is unavailable.');
            }
        });
    }

    /** Whether an observation made at this time is still fresh. Clock rollback is never fresh. */
    public static function isFresh(int $checkedAt): bool
    {
        $now = Carbon::now()->getTimestamp();

        return $checkedAt <= $now && $now - $checkedAt < self::FRESHNESS_SECONDS;
    }

    /**
     * Ask the provider, one caller per subject at a time.
     *
     * Without the lock, every worker that saw the same expired entry would ask at once,
     * and a slow, older answer could overwrite a newer one. A caller that waited re-reads
     * the entry first, so a burst costs one request; a fresh check always asks, but still
     * in turn, so its newer answer is the one kept.
     *
     * @return array{generation: int|null, epoch: int|null, checked_at: int}
     */
    private function refresh(string $subject, bool $fresh): array
    {
        $ask = function () use ($subject, $fresh): array {
            $observation = $fresh ? null : $this->cached($subject);
            if ($observation !== null) {
                return $observation;
            }
            $status = $this->client->status($subject);
            $observation = ['generation' => $status?->credentialVersion, 'epoch' => $status?->recoveryEpoch,
                'checked_at' => Carbon::now()->getTimestamp()];
            // A store may report a failed write by returning false rather than throwing; an
            // observation nobody else can read would make every caller ask again. The
            // database store also returns false when its upsert rewrites an identical row,
            // because MySQL and MariaDB count that as no affected rows: two fresh checks in
            // one request within the same second do exactly that. A store that holds this
            // observation has not failed, so only a mismatched read-back refuses.
            if (! $this->cache(fn (Repository $store) => $store->put($this->key($subject), $observation, self::FRESHNESS_SECONDS))
                && $this->cache(fn (Repository $store) => $store->get($this->key($subject))) !== $observation) {
                throw new ProviderStatusUnavailable('Provider status verification is unavailable.');
            }

            return $observation;
        };

        return $this->withSubjectLock($subject, $ask);
    }

    /**
     * @template T
     *
     * @param  \Closure(): T  $operation
     * @return T
     */
    private function withSubjectLock(string $subject, \Closure $operation): mixed
    {
        $store = $this->cache(fn (Repository $store) => $store);
        if (! $store->getStore() instanceof LockProvider) {
            // Without a lock, concurrent refreshes return, and a late older answer could
            // overwrite a disable for the whole window.
            throw new ProviderStatusUnavailable('Provider identity enforcement needs a cache store that supports locks.');
        }
        try {
            // Longer than one status request's own deadline, so a waiting caller normally
            // gets the answer instead of timing out behind a request still in flight.
            return $store->lock($this->key($subject).':refresh', 10)->block(6, $operation);
        } catch (LockTimeoutException $exception) {
            throw new ProviderStatusUnavailable('Provider status verification is busy. Please retry.', previous: $exception);
        } catch (ProviderSessionExpired|ProviderStatusUnavailable $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new ProviderStatusUnavailable('Provider status verification is unavailable.', previous: $exception);
        }
    }

    /**
     * Run a cache operation, reporting a failing store as unavailable verification: an
     * outage of the shared store must refuse protected work retryably, never authorize it
     * and never surface as an arbitrary error.
     *
     * @template T
     *
     * @param  \Closure(Repository): T  $operation
     * @return T
     */
    private function cache(\Closure $operation): mixed
    {
        try {
            return $operation($this->cache->store(config('bherila-auth.provider_identity.cache_store')));
        } catch (\Throwable $exception) {
            throw new ProviderStatusUnavailable('Provider status verification is unavailable.', previous: $exception);
        }
    }

    /**
     * A shared observation still fresh enough to rely on. One written by an earlier release
     * carries no epoch entry, and counts as no observation at all rather than as "no epoch".
     *
     * @return array{generation: int|null, epoch: int|null, checked_at: int}|null
     */
    private function cached(string $subject): ?array
    {
        $value = $this->cache(fn (Repository $store) => $store->get($this->key($subject)));
        if (! is_array($value) || ! array_key_exists('generation', $value) || ! array_key_exists('epoch', $value)
            || ! (is_int($value['generation']) || $value['generation'] === null)
            || ! (is_int($value['epoch']) || $value['epoch'] === null)
            || ! is_int($value['checked_at'] ?? null) || ! self::isFresh($value['checked_at'])) {
            return null;
        }

        return ['generation' => $value['generation'], 'epoch' => $value['epoch'], 'checked_at' => $value['checked_at']];
    }

    private function key(string $subject): string
    {
        // Pinned to the configured provider and client, so a configuration change
        // never reuses an answer obtained for a different one.
        return 'bherila_auth:provider_identity:'.$this->client->context().':'.hash('sha256', $subject);
    }
}
