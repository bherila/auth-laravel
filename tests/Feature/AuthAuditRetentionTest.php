<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class AuthAuditRetentionTest extends TestCase
{
    private function makeLog(int $ageInDays): AuthAuditLog
    {
        $log = AuthAuditLog::create([
            'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED,
            'succeeded' => true,
        ]);

        $timestamp = now()->subDays($ageInDays);
        AuthAuditLog::query()->whereKey($log->getKey())->update([
            'created_at' => $timestamp,
            'updated_at' => $timestamp,
        ]);

        return $log->refresh();
    }

    public function test_nothing_is_pruned_when_retention_is_null(): void
    {
        config(['bherila-auth.audit.retention_days' => null]);
        $this->makeLog(3650);

        $pruned = (new AuthAuditLog)->pruneAll();

        $this->assertSame(0, $pruned);
        $this->assertSame(1, AuthAuditLog::count());
    }

    public function test_old_rows_are_pruned_when_retention_is_set(): void
    {
        config(['bherila-auth.audit.retention_days' => 30]);
        $this->makeLog(60); // older than retention -> pruned
        $this->makeLog(5);  // within retention -> kept

        $pruned = (new AuthAuditLog)->pruneAll();

        $this->assertSame(1, $pruned);
        $this->assertSame(1, AuthAuditLog::count());
    }

    /** @return array<string, array{mixed}> */
    public static function valuesThatKeepEverything(): array
    {
        return [
            'blank line in .env' => [''],
            'spaces' => ['  '],
            'zero' => [0],
            'zero from .env' => ['0'],
            'negative' => ['-30'],
            'not a number' => ['forever'],
            'number with a unit' => ['30 days'],
            'fraction' => ['0.5'],
            'true' => [true],
            'false' => [false],
            'out of range' => ['999999999'],
        ];
    }

    #[DataProvider('valuesThatKeepEverything')]
    public function test_nothing_is_pruned_when_retention_is_not_a_number_of_days(mixed $value): void
    {
        config(['bherila-auth.audit.retention_days' => $value]);
        $this->makeLog(3650);
        $this->makeLog(1);

        $this->assertSame(0, (new AuthAuditLog)->pruneAll());
        $this->assertSame(2, AuthAuditLog::count());
    }

    public function test_a_number_of_days_read_from_the_environment_still_prunes(): void
    {
        config(['bherila-auth.audit.retention_days' => '30']);
        $this->makeLog(60);
        $this->makeLog(5);

        $this->assertSame(1, (new AuthAuditLog)->pruneAll());
        $this->assertSame(1, AuthAuditLog::count());
    }
}
