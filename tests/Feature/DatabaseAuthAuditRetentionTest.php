<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Contracts\AuthAuditRetention;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Services\DatabaseAuthAuditRetention;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;

class DatabaseAuthAuditRetentionTest extends TestCase
{
    private const array NETWORK = ['ip_address', 'user_agent', 'session_id'];

    /** @param array<string, mixed> $attributes */
    private function row(array $attributes = [], int $ageInDays = 0): AuthAuditLog
    {
        $at = now()->subDays($ageInDays);
        $row = (new AuthAuditLog)->forceFill([
            'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED,
            'succeeded' => true,
            'email' => 'sam@example.com',
            'reason' => 'kept',
            'metadata' => ['kept' => true],
            'ip_address' => '192.0.2.1',
            'user_agent' => 'Browser',
            'session_id' => 'session',
            'created_at' => $at,
            'updated_at' => $at,
            ...$attributes,
        ]);
        $row->save();

        return $row->refresh();
    }

    private function user(string $email): User
    {
        return User::query()->forceCreate(['name' => 'Person', 'email' => $email, 'password' => 'x']);
    }

    /** @param list<string> $cleared */
    private function assertCleared(array $cleared, AuthAuditLog $before): void
    {
        $after = $before->fresh();
        $this->assertNotNull($after);
        $expected = $before->getRawOriginal();
        foreach ($cleared as $column) {
            $expected[$column] = null;
        }
        $this->assertSame($expected, $after->getRawOriginal());
    }

    /** @return array<string, array{mixed}> */
    public static function offSettings(): array
    {
        return ['unset' => [null], 'blank' => [''], 'zero' => ['0'], 'negative' => ['-1'], 'not a number' => ['never']];
    }

    #[DataProvider('offSettings')]
    public function test_a_setting_that_is_not_a_number_of_days_keeps_everything(mixed $off): void
    {
        config(['bherila-auth.audit.retention_days' => $off, 'bherila-auth.audit.anonymize_after_days' => $off]);
        $row = $this->row(ageInDays: 4000);

        $this->artisan('bherila-auth:prune-audit-log')->assertSuccessful();
        $this->assertSame(0, (new AuthAuditLog)->pruneAll());

        $this->assertCleared([], $row);
    }

    public function test_the_command_anonymizes_then_deletes_by_age(): void
    {
        config(['bherila-auth.audit.retention_days' => '365', 'bherila-auth.audit.anonymize_after_days' => '90']);
        $expired = $this->row(ageInDays: 366);
        $aged = $this->row(ageInDays: 91);
        $recent = $this->row(ageInDays: 89);

        $this->artisan('bherila-auth:prune-audit-log')
            ->expectsOutput('Pruned 1 auth audit log row(s).')
            ->expectsOutput('Anonymized 1 auth audit log row(s).')
            ->assertSuccessful();

        $this->assertModelMissing($expired);
        $this->assertCleared(['email', ...self::NETWORK], $aged);
        $this->assertCleared([], $recent);

        // Rows already cleared are not counted again.
        $this->artisan('bherila-auth:prune-audit-log')->expectsOutput('Anonymized 0 auth audit log row(s).');
    }

    public function test_anonymizing_works_with_rows_kept_forever(): void
    {
        config(['bherila-auth.audit.retention_days' => null, 'bherila-auth.audit.anonymize_after_days' => 90]);
        $row = $this->row(ageInDays: 4000);

        $this->artisan('bherila-auth:prune-audit-log')->assertSuccessful();

        $this->assertCleared(['email', ...self::NETWORK], $row);
    }

    public function test_more_rows_than_one_batch_are_all_handled(): void
    {
        $at = now()->subDays(100);
        foreach (array_chunk(range(1, 2100), 300) as $chunk) {
            DB::table('auth_audit_log')->insert(array_map(static fn (int $n): array => [
                'event' => 'login_failed', 'succeeded' => false, 'email' => "p{$n}@example.com", 'created_at' => $at, 'updated_at' => $at,
            ], $chunk));
        }
        $retention = app(AuthAuditRetention::class);

        $this->assertSame(2100, $retention->anonymize(now()));
        $this->assertSame(0, AuthAuditLog::query()->whereNotNull('email')->count());
        $this->assertSame(2100, $retention->prune(now()));
        $this->assertSame(0, AuthAuditLog::query()->count());
    }

    public function test_an_application_can_keep_rows_longer(): void
    {
        config(['bherila-auth.audit.retention_days' => 365, 'bherila-auth.audit.anonymize_after_days' => 90]);
        $held = $this->row(['reason' => 'held'], 400);
        $free = $this->row(ageInDays: 400);
        $this->app->bind(AuthAuditRetention::class, static fn () => new class extends DatabaseAuthAuditRetention
        {
            protected function expirable(): Builder
            {
                return parent::expirable()->where('reason', '!=', 'held');
            }
        });

        $this->artisan('bherila-auth:prune-audit-log')->assertSuccessful();

        $this->assertCleared([], $held);
        $this->assertModelMissing($free);
    }

    public function test_erasing_a_person_clears_their_details_and_nobody_elses(): void
    {
        $sam = $this->user('sam@example.com');
        $admin = $this->user('admin@example.com');
        $all = ['email', ...self::NETWORK];

        $own = $this->row(['user_id' => $sam->id]);
        $formerAddress = $this->row(['user_id' => $sam->id, 'email' => 'old@example.com']);
        $unlinked = $this->row(['email' => 'Sam@Example.com', 'event' => 'login_failed']);
        $byAdmin = $this->row(['user_id' => $sam->id, 'acting_user_id' => $admin->id]);
        $byProviderAdmin = $this->row(['user_id' => $sam->id, 'acting_subject' => 'admin-subject']);
        $samActing = $this->row(['user_id' => $admin->id, 'acting_user_id' => $sam->id, 'email' => 'admin@example.com']);
        $samViewingAs = $this->row(['user_id' => $admin->id, 'acting_subject' => 'sam-subject', 'email' => 'admin@example.com']);
        $reusedAddress = $this->row(['user_id' => $admin->id]);
        $stranger = $this->row(['email' => 'other@example.com']);

        $changed = app(AuthAuditRetention::class)->erasePerson($sam->id, ' SAM@example.com ', 'sam-subject');

        $this->assertSame(7, $changed);
        $this->assertCleared($all, $own);
        $this->assertCleared($all, $formerAddress);
        $this->assertCleared($all, $unlinked);
        $this->assertCleared(['email'], $byAdmin);
        $this->assertCleared(['email'], $byProviderAdmin);
        $this->assertCleared(self::NETWORK, $samActing);
        $this->assertCleared(self::NETWORK, $samViewingAs);
        $this->assertCleared([], $reusedAddress);
        $this->assertCleared([], $stranger);
    }

    public function test_erasing_without_an_address_or_subject_leaves_unlinked_rows(): void
    {
        $sam = $this->user('sam@example.com');
        $own = $this->row(['user_id' => $sam->id]);
        $unlinked = $this->row(['email' => null]);
        $viewedAs = $this->row(['acting_subject' => '']);

        $this->assertSame(1, app(AuthAuditRetention::class)->erasePerson($sam->id, '', ''));

        $this->assertCleared(['email', ...self::NETWORK], $own);
        $this->assertCleared([], $unlinked);
        $this->assertCleared([], $viewedAs);
    }

    public function test_erasing_is_a_no_op_without_the_audit_table(): void
    {
        Schema::drop('auth_audit_log');

        $this->assertSame(0, app(AuthAuditRetention::class)->erasePerson(1, 'sam@example.com', 'sam'));
    }
}
