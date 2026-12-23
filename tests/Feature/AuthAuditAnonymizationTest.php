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

    /** @return array<string, array{list<string>, string, string|null}> */
    public static function metadataKeys(): array
    {
        return [
            // Clearing a list item in place keeps the later ones from moving up, to be cleared by the next run.
            'a list position' => [['contacts.0'], '{"contacts":["a","b"]}', '{"contacts":[null,"b"]}'],
            'a field of a list item' => [['contacts.0.email'], '{"contacts":[{"email":"a","id":1},{"email":"b"}]}', '{"contacts":[{"id":1},{"email":"b"}]}'],
            'a number as an object key' => [['attempts.5.ip'], '{"attempts":{"5":{"ip":"a","n":1}}}', '{"attempts":{"5":{"n":1}}}'],
            'a position in a top-level list' => [['0.email'], '[{"email":"a","id":1}]', '[{"id":1}]'],
            'a top-level key after a nested one' => [['person.name', 'email'], '{"person":{"name":"a","email":"kept"},"email":"b"}', '{"person":{"email":"kept"}}'],
            'empty objects and lists elsewhere' => [['email'], '{"email":"a","context":{},"list":[],"ratio":1.0}', '{"context":{},"list":[],"ratio":1.0}'],
            'numbers of both kinds' => [['a.0.1.b'], '{"a":[{"1":{"b":"a","n":1}}]}', '{"a":[{"1":{"n":1}}]}'],
            'an empty value under a key with dots beside the nested one' => [['person.contact.email'], '{"person":{"contact.email":null,"contact":{"email":"a","n":1}}}', '{"person":{"contact.email":null,"contact":{"n":1}}}'],
            'a top-level key with dots beside the nested one' => [['person.email'], '{"person.email":"a","person":{"email":"b","n":1}}', '{"person":{"n":1}}'],
            'a name PHP objects cannot have' => [['email'], '{"email":"a","\u0000n":1}', '{"email":null,"\u0000n":1}'],
            'the last key' => [['email'], '{"email":"a"}', null],
        ];
    }

    /** @param list<string> $keys */
    #[DataProvider('metadataKeys')]
    public function test_only_the_listed_metadata_is_removed(array $keys, string $before, ?string $after): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => 90, 'bherila-auth.audit.anonymize_metadata_keys' => $keys]);
        // Nothing personal in the columns, so only the metadata can make the row eligible.
        $id = $this->makeLog(91, ['email' => null, 'ip_address' => null, 'user_agent' => null, 'session_id' => null])->id;
        DB::table('auth_audit_log')->where('id', $id)->update(['metadata' => $before]);

        $this->assertSame(1, (new AuthAuditLog)->anonymizeAll());
        $this->assertSame($after, DB::table('auth_audit_log')->where('id', $id)->value('metadata'));
        $this->assertSame(0, (new AuthAuditLog)->anonymizeAll());
    }

    public function test_a_key_another_run_removed_meanwhile_is_not_written_back(): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => 90, 'bherila-auth.audit.anonymize_metadata_keys' => ['email']]);
        $id = $this->makeLog(91, ['metadata' => ['email' => 'a', 'phone' => 'b', 'n' => 1]])->id;
        // Runs once the rows are chosen, before they are changed.
        $done = false;
        DB::connection()->beforeStartingTransaction(function () use ($id, &$done): void {
            if (! $done) {
                $done = true;
                DB::table('auth_audit_log')->where('id', $id)->update(['metadata' => '{"email":"a","n":1}']);
            }
        });

        $this->assertSame(1, (new AuthAuditLog)->anonymizeAll());
        $this->assertTrue($done);
        $this->assertSame('{"n":1}', DB::table('auth_audit_log')->where('id', $id)->value('metadata'));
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
