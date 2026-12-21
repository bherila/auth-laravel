<?php

namespace BWH\Auth\Support;

/**
 * Reads a retention setting. Only a whole number of days, 1 or more, turns it on; anything
 * else means "keep". An `.env` line left blank arrives as an empty string, which a plain
 * integer cast would read as "older than 0 days": every row.
 */
final class RetentionDays
{
    public static function parse(mixed $value): ?int
    {
        if (! is_int($value) && ! is_string($value)) {
            return null;
        }

        return filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) ?: null;
    }

    public static function config(string $key): ?int
    {
        return self::parse(config($key));
    }
}
