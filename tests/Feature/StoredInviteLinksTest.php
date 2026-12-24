<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Invitations\HasInviteLink;
use BWH\Auth\Invitations\StoredInviteLink;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\RevokeInviteLink;
use BWH\Auth\OAuth\Invitations\StoredInviteLinks;
use BWH\Auth\Testing\FakeApplicationInviteLinks;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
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

    public function test_one_link_is_dealt_with_by_one_worker_at_a_time(): void
    {
        [$record, $other] = [$this->make(), $this->make()];

        $this->assertSame('done', $this->links()->exclusively($record, function () use ($record, $other): string {
            $this->assertSame('other', $this->links()->exclusively($other, fn (): string => 'other', 0));
            try {
                $this->links()->exclusively($record, fn () => $this->fail('Two workers had the link.'), 0);
            } catch (LockTimeoutException) {
                return 'done';
            }
        }));
        $this->assertSame('free', $this->links()->exclusively($record, fn (): string => 'free', 0));
    }

    public function test_the_lock_outlives_the_longest_cancel(): void
    {
        $record = $this->make();

        $this->links()->exclusively($record, function () use ($record): void {
            $this->travel(3 * 30 + 5)->seconds();
            $this->expectException(LockTimeoutException::class);
            $this->links()->exclusively($record, fn () => $this->fail('Two workers had the link.'), 0);
        });
    }

    public function test_it_says_which_links_a_person_used(): void
    {
        config([
            'bherila-auth.oauth_client.base_url' => 'https://identity.example.test',
            'bherila-auth.oauth_client.client_id' => 'app', 'bherila-auth.oauth_client.client_secret' => 'secret',
        ]);
        $use = fn (int $id, int $code): array => ['id' => $id, 'subject' => '42', 'code_id' => $code, 'redeemed_at' => '2026-12-23T10:00:00+00:00', 'payload' => null];
        Http::fake(['https://identity.example.test/api/reconciliation/code-redemptions*' => Http::response([
            'contract_version' => 1, 'application' => 'app', 'redemptions' => [$use(1, 9), $use(2, 5)], 'next_after' => null,
        ])]);

        $this->assertSame([9, 5], $this->links()->usedBy('42'));
    }

    public function test_the_job_ends_a_link_whose_record_is_gone(): void
    {
        Log::spy();
        [$gone, $busy, $failing] = [$this->make(), $this->make(), $this->make()];
        $job = fn (StoredInviteLinkRecord $of): RevokeInviteLink => (new RevokeInviteLink($of->inviteLinkId(), '42'))->withFakeQueueInteractions();

        $this->app->call([$job($gone), 'handle']);
        $this->assertSame('revoked', $this->statusAtProvider($gone));
        $this->app->call([$unknown = (new RevokeInviteLink(999, '42'))->withFakeQueueInteractions(), 'handle']);
        $unknown->assertNotReleased();

        $this->provider->refuseNext(ApplicationInvitationError::Unavailable);
        $this->app->call([$later = $job($busy), 'handle']);
        $later->assertReleased(60);
        Log::shouldNotHaveReceived('warning');

        // Trying again would not help, so it says so once.
        $this->provider->refuseNext(ApplicationInvitationError::ActorNotEligible);
        $this->app->call([$refused = $job($failing), 'handle']);
        $refused->assertNotReleased();
        Log::shouldHaveReceived('warning')->once();
    }

    private function statusAtProvider(StoredInviteLinkRecord $record): ?string
    {
        foreach ($this->provider->links('42') as $link) {
            if ($link->id === $record->inviteLinkId()) {
                return $link->status;
            }
        }

        return null;
    }
}

/** @property string|null $code */
class StoredInviteLinkRecord extends Model implements StoredInviteLink
{
    use HasInviteLink;

    protected $table = 'stored_invite_links';
}
