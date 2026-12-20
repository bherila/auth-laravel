<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Support\Facades\Log;

/**
 * The warning that the provider API cache store is unavailable, at most once a minute per
 * server: during an outage every check is uncached, and a warning per request would bury it.
 *
 * The last warning's time is kept in a file under the framework storage directory, not in
 * memory, because PHP-FPM discards static state at the end of every request, and not in a
 * cache store, because the cache store is what is unavailable. If the file cannot be
 * opened, every outage check warns: noisy, but never silent.
 */
final class CacheOutageWarning
{
    private const EVERY_SECONDS = 60;

    public static function report(): void
    {
        $handle = @fopen(self::path(), 'c+');
        if ($handle === false) {
            self::warn();

            return;
        }
        try {
            // Hold the lock across read, check and write, or concurrent workers all see the
            // expired time and all warn. A worker that finds it held leaves the decision to
            // the holder, which is warning or has just warned.
            if (! flock($handle, LOCK_EX | LOCK_NB)) {
                return;
            }
            $now = now()->timestamp;
            $warnedAt = stream_get_contents($handle);
            if (is_string($warnedAt) && ctype_digit($warnedAt) && $now - (int) $warnedAt < self::EVERY_SECONDS) {
                return;
            }
            ftruncate($handle, 0);
            rewind($handle);
            fwrite($handle, (string) $now);
            fflush($handle);
            self::warn();
        } finally {
            fclose($handle);
        }
    }

    private static function warn(): void
    {
        Log::warning('Provider API cache store unavailable; the key set is fetched without caching.');
    }

    /** @internal Tests start each case unwarned. */
    public static function forget(): void
    {
        @unlink(self::path());
    }

    private static function path(): string
    {
        return storage_path('framework/bherila-auth-provider-api-cache-outage');
    }
}
