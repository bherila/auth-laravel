<?php

namespace BWH\Auth\Tests\Fixtures;

/** Records whether PHP ever restored an instance of it from serialized data. */
final class WakesOnRestore
{
    public static bool $restored = false;

    public function __wakeup(): void
    {
        self::$restored = true;
    }
}
