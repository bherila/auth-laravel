<?php

namespace BWH\Auth\Tests;

use BWH\Auth\Support\RetentionDays;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class RetentionDaysTest extends TestCase
{
    /** @return array<string, array{mixed, int|null}> */
    public static function settings(): array
    {
        return [
            'integer' => [30, 30],
            'env string' => ['365', 365],
            'padded' => [' 90 ', 90],
            'one day' => ['1', 1],
            'unset' => [null, null],
            'blank' => ['', null],
            'zero' => [0, null],
            'zero string' => ['0', null],
            'negative' => ['-5', null],
            'fraction' => ['1.5', null],
            'float' => [30.0, null],
            'words' => ['30 days', null],
            'true' => [true, null],
            'false' => [false, null],
            'list' => [[30], null],
        ];
    }

    #[DataProvider('settings')]
    public function test_only_a_positive_whole_number_is_a_retention(mixed $setting, ?int $days): void
    {
        $this->assertSame($days, RetentionDays::parse($setting));
    }
}
