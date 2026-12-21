<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Services\AuthAuditErasure;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Schema;

class AuthAuditErasureTest extends TestCase
{
    private const array NETWORK = ['ip_address', 'user_agent', 'session_id'];

    /** @param array<string, mixed> $attributes */
    private function row(array $attributes = []): AuthAuditLog
    {
        $row = (new AuthAuditLog)->forceFill([
            'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED,
            'succeeded' => true,
            'email' => 'sam@example.com',
            'reason' => 'kept',
            'metadata' => ['kept' => true],
            'ip_address' => '192.0.2.1',
            'user_agent' => 'Browser',
            'session_id' => 'session',
            'created_at' => now()->subDay(),
            'updated_at' => now()->subDay(),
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

        $changed = app(AuthAuditErasure::class)->erase($sam->id, ' SAM@example.com ', 'sam-subject');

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

        $this->assertSame(1, app(AuthAuditErasure::class)->erase($sam->id, '', ''));

        $this->assertCleared(['email', ...self::NETWORK], $own);
        $this->assertCleared([], $unlinked);
        $this->assertCleared([], $viewedAs);
    }

    public function test_erasing_is_a_no_op_without_the_audit_table(): void
    {
        Schema::drop('auth_audit_log');

        $this->assertSame(0, app(AuthAuditErasure::class)->erase(1, 'sam@example.com', 'sam'));
    }
}
