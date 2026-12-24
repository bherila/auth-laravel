<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Invitations\HasInviteLink;
use BWH\Auth\Invitations\StoredInviteLink;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\StoredInviteLinks;
use BWH\Auth\Testing\FakeApplicationInviteLinks;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/** An application's own records of personal invite links. */
class StoredInviteLinksTest extends TestCase
{
    private FakeApplicationInviteLinks $provider;

    protected function setUp(): void
    {
        parent::setUp();
        config(['app.key' => 'base64:'.base64_encode(str_repeat('k', 32))]);
        Schema::create('stored_invite_links', function (Blueprint $table): void {
            $table->id();
            $table->string('about')->nullable();
            $table->unsignedBigInteger('provider_link_id')->unique();
            $table->char('code_hash', 64)->unique();
            $table->text('code')->nullable();
            $table->text('provider_url')->nullable();
            $table->string('status', 16)->default('active');
            $table->dateTime('expires_at');
            $table->dateTime('status_checked_at')->nullable();
            $table->timestamps();
        });
        $this->provider = FakeApplicationInviteLinks::swap($this->app);
    }

    private function links(): StoredInviteLinks
    {
        return $this->app->make(StoredInviteLinks::class);
    }

    private function make(string $owner = '42'): StoredInviteLinkRecord
    {
        return StoredInviteLinkRecord::keepInviteLink($this->provider->createLink($owner), ['about' => 'trip']);
    }

    public function test_a_link_is_kept_encrypted_and_found_by_its_code(): void
    {
        $record = $this->make();
        $code = (string) $record->code;
        $row = json_encode(DB::table('stored_invite_links')->sole(), JSON_THROW_ON_ERROR);

        $this->assertStringNotContainsString($code, $row);
        $this->assertStringNotContainsString('identity.example.test', $row);
        $this->assertSame([], array_intersect(['code', 'code_hash', 'provider_url'], array_keys($record->fresh()->toArray())));
        $this->assertSame(['trip', 'active'], [$record->about, $record->inviteLinkStatus()]);

        foreach ([$code, strtolower($code), str_replace('-', '', $code)] as $typed) {
            $this->assertTrue($record->is(StoredInviteLinkRecord::query()->usableInviteCode($typed)->first()));
        }
        $this->assertNull(StoredInviteLinkRecord::query()->usableInviteCode($code.'X')->first());
    }

    public function test_an_expired_link_is_neither_found_nor_shown_as_active(): void
    {
        $record = $this->make();
        $code = (string) $record->code;
        $this->travelTo($record->expires_at->addSecond());

        $this->assertSame('expired', $record->inviteLinkStatus());
        $this->assertNull(StoredInviteLinkRecord::query()->usableInviteCode($code)->first());
        $this->assertSame(1, $this->links()->refresh('42', [$record]));
        $this->assertSame(['expired', null, null], [$record->status, $record->code, $record->provider_url]);
        $this->assertTrue($record->is(StoredInviteLinkRecord::query()->inviteCode($code)->first()));
    }

    public function test_the_expiry_is_the_same_instant_in_any_application_timezone(): void
    {
        $zone = date_default_timezone_get();
        date_default_timezone_set('America/Los_Angeles');
        try {
            $made = $this->provider->createLink('42');

            $this->assertSame($made->link->expiresAt->getTimestamp(), StoredInviteLinkRecord::keepInviteLink($made)->fresh()->expires_at->getTimestamp());
        } finally {
            date_default_timezone_set($zone);
        }
    }

    public function test_cancelling_clears_the_code_and_says_how_the_link_ended(): void
    {
        [$cancelled, $used, $unknown] = [$this->make(), $this->make(), $this->make('7')];
        $this->provider->markUsed($used->inviteLinkId());

        $this->assertSame('revoked', $this->links()->cancel($cancelled, '42'));
        $this->assertSame('used', $this->links()->cancel($used, '42'));
        $this->assertSame('revoked', $this->links()->cancel($unknown, '42'));
        $this->assertSame(0, StoredInviteLinkRecord::query()->whereNotNull('code')->orWhereNotNull('provider_url')->count());
    }

    public function test_a_link_the_provider_could_not_cancel_stays_active(): void
    {
        $record = $this->make();
        $this->provider->refuseNext(ApplicationInvitationError::Unavailable);

        try {
            $this->links()->cancel($record, '42');
            $this->fail('Nothing was refused.');
        } catch (ApplicationInvitationException) {
            $this->assertSame('active', $record->fresh()->status);
            $this->assertNotNull($record->fresh()->code);
        }
    }

    public function test_a_refresh_records_what_changed_and_never_reopens_a_link(): void
    {
        [$used, $open, $cancelled] = [$this->make(), $this->make(), $this->make()];
        $stale = StoredInviteLinkRecord::query()->findOrFail($cancelled->id);
        $this->provider->markUsed($used->inviteLinkId());
        // Cancelled here after the refresh read its records.
        $cancelled->recordInviteLinkStatus('revoked');

        $this->assertSame(1, $this->links()->refresh('42', [$used, $open, $stale]));

        $this->assertSame(['used', 'active', 'revoked'], [$used->status, $open->status, $stale->status]);
        $this->assertNull($stale->code);
        $this->assertSame([$open->id], StoredInviteLinkRecord::query()->activeInviteLinks()->pluck('id')->all());
    }
}

/** @property string|null $code */
class StoredInviteLinkRecord extends Model implements StoredInviteLink
{
    use HasInviteLink;

    protected $table = 'stored_invite_links';
}
