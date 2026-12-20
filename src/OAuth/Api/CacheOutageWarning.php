<?php

namespace BWH\Auth\OAuth\Api;

use Illuminate\Support\Facades\Log;

/**
 * The warning that the provider API cache store is unavailable, at most once a minute per
 * process: during an outage every check is uncached, and a warning per request would bury it.
 */
final class CacheOutageWarning
{
    private const EVERY_SECONDS = 60;

    private static ?int $warnedAt = null;

    public static function report(): void
    {
        $now = now()->timestamp;
        if (self::$warnedAt !== null && $now - self::$warnedAt < self::EVERY_SECONDS) {
            return;
        }
        self::$warnedAt = $now;
        Log::warning('Provider API cache store unavailable; the key set is fetched without caching.');
    }

    /** @internal Tests start each case unwarned. */
    public static function forget(): void
    {
        self::$warnedAt = null;
    }
}
