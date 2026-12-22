<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * The warning that the provider API cache store is unavailable, at most once a minute per
 * server: during an outage every check is uncached, and a warning per request would bury it.
 *
 * The last warning's time is kept in a file under the framework storage directory, not in
 * memory, because PHP-FPM discards static state at the end of every request, and not in a
 * cache store, because the cache store is what is unavailable. The throttle never fails a
 * check: if the file cannot be opened, locked, read or written, the check warns without
 * throttling, noisy but never silent.
 */
final class CacheOutageWarning
{
    private const EVERY_SECONDS = 60;

    public static function report(): void
    {
        try {
            $due = self::claim();
        } catch (Throwable) {
            $due = true;
        }
        if ($due) {
            Log::warning('Provider API cache store unavailable; key sets and token checks reach the provider without caching.');
        }
    }

    /** @internal Tests start each case unwarned. */
    public static function forget(): void
    {
        @unlink(self::path());
    }

    /**
     * Whether this check is the one to warn, recording the time when it is. Holds the lock
     * across read, check and write, or concurrent workers all see the expired time and all
     * warn. A worker that finds the lock held leaves the warning to the holder, which is
     * warning or has just warned.
     */
    private static function claim(): bool
    {
        $handle = @fopen(self::path(), 'c+');
        if ($handle === false) {
            return true;
        }
        try {
            if (! @flock($handle, LOCK_EX | LOCK_NB, $held)) {
                return ! $held;
            }
            $now = now()->timestamp;
            $warnedAt = @stream_get_contents($handle);
            if (is_string($warnedAt) && ctype_digit($warnedAt) && $now - (int) $warnedAt < self::EVERY_SECONDS) {
                return false;
            }
            // A failed write only costs the throttle; this check still warns.
            @ftruncate($handle, 0);
            @rewind($handle);
            @fwrite($handle, (string) $now);
            @fflush($handle);

            return true;
        } finally {
            @fclose($handle);
        }
    }

    private static function path(): string
    {
        return storage_path('framework/bherila-auth-provider-api-cache-outage');
    }
}
