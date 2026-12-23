<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;

class AuthAuditAnonymizationTest extends TestCase
{
    private const COMMAND = 'bherila-auth:anonymize-audit-log';

    /** @param array<string, mixed> $attributes */
    private function makeLog(int $ageInDays, array $attributes = []): AuthAuditLog
    {
        $log = AuthAuditLog::create($attributes + [
            'event' => AuthAuditLog::EVENT_LOGIN_FAILED,
            'succeeded' => false,
            'reason' => 'Invalid credentials',
            'email' => 'person@example.test',
            'ip_address' => '192.0.2.10',
            'user_agent' => 'SyntheticBrowser/1.0',
            'session_id' => 'synthetic-session',
        ]);
        $timestamp = now()->subDays($ageInDays);
        AuthAuditLog::query()->whereKey($log->getKey())->toBase()->update(['created_at' => $timestamp, 'updated_at' => $timestamp]);

        return $log->refresh();
    }

    public function test_old_rows_lose_their_personal_details_and_nothing_else(): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => '90']);
        $old = $this->makeLog(91, ['metadata' => ['attempt_id' => 7, 'impersonation' => ['actor_subject' => 'subject-1', 'actor_name' => 'Synthetic Person']]]);
        $recent = $this->makeLog(89);
        $before = (array) DB::table('auth_audit_log')->find($old->getKey());
        $recentBefore = (array) DB::table('auth_audit_log')->find($recent->getKey());

        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 1 auth')->assertSuccessful();

        $after = (array) DB::table('auth_audit_log')->find($old->getKey());
        $this->assertSame(['attempt_id' => 7, 'impersonation' => ['actor_subject' => 'subject-1']], json_decode($after['metadata'], true));
        $cleared = ['email' => null, 'ip_address' => null, 'user_agent' => null, 'session_id' => null];
        $this->assertSame([...$before, ...$cleared, 'metadata' => $after['metadata']], $after);
        $this->assertSame($recentBefore, (array) DB::table('auth_audit_log')->find($recent->getKey()));

        // A second run finds nothing left to strip.
        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 0 auth')->assertSuccessful();
    }

    public function test_a_row_with_personal_details_only_in_metadata_is_stripped(): void
    {
        config([
            'bherila-auth.audit.anonymize_after_days' => 90,
            'bherila-auth.audit.anonymize_metadata_keys' => ['attempt_ip_address'],
        ]);
        $log = $this->makeLog(91, ['email' => null, 'ip_address' => null, 'user_agent' => null, 'session_id' => null, 'metadata' => ['attempt_ip_address' => '192.0.2.10']]);

        $this->assertSame(1, (new AuthAuditLog)->anonymizeAll());
        $this->assertNull($log->refresh()->metadata);
    }

    public function test_every_batch_is_stripped(): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => 90]);
        $row = ['event' => 'synthetic', 'succeeded' => true, 'email' => 'person@example.test', 'created_at' => now()->subDays(100)];
        foreach (array_chunk(array_fill(0, 1001, $row), 100) as $rows) {
            DB::table('auth_audit_log')->insert($rows);
        }

        $this->assertSame(1001, (new AuthAuditLog)->anonymizeAll());
        $this->assertSame(0, AuthAuditLog::query()->whereNotNull('email')->count());
    }

    public function test_rows_from_the_given_id_on_are_left_alone(): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => 90]);
        $copied = $this->makeLog(100);
        $waiting = $this->makeLog(100);

        $this->assertSame(1, (new AuthAuditLog)->anonymizeAll(beforeId: $waiting->id));
        $this->assertNull($copied->refresh()->email);
        $this->assertSame('person@example.test', $waiting->refresh()->email);
    }

    /** @return array<string, array{mixed}> */
    public static function valuesThatKeepEverything(): array
    {
        return ['unset' => [null], 'blank' => [''], 'zero' => ['0'], 'negative' => ['-1'], 'with a unit' => ['90 days'], 'true' => [true]];
    }

    #[DataProvider('valuesThatKeepEverything')]
    public function test_nothing_is_stripped_without_a_whole_number_of_days(mixed $value): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => $value]);
        $log = $this->makeLog(3650);

        $command = $this->artisan(self::COMMAND)->assertSuccessful();
        $value === null ? $command->expectsOutputToContain('Anonymized 0 auth') : $command->expectsOutputToContain('nothing was anonymized');
        $command->run();

        $this->assertSame('person@example.test', $log->refresh()->email);
    }
}
