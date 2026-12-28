<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Lifecycle\IdentityMerge;
use BWH\Auth\OAuth\Lifecycle\IdentityMergeHandler;
use BWH\Auth\OAuth\Lifecycle\IdentityRebound;
use BWH\Auth\OAuth\Login\AccountConflict;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\Login\SubjectBoundAccounts;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\OAuthIdentity;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Sleep;
use ReflectionMethod;

class IdentityMergeTest extends TestCase
{
    private const ID = '648b1f85-9192-4eb2-943d-734c5f5fd817';

    protected function setUp(): void
    {
        parent::setUp();
        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider', 64)->nullable();
            $table->string('oauth_subject', 191)->nullable();
            $table->unique(['oauth_provider', 'oauth_subject'], 'users_oauth_identity_unique');
        });
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example', 'base_url' => 'https://identity.example.test', 'client_id' => 'client', 'client_secret' => 'secret',
        ]]);
        Http::preventStrayRequests();
        Sleep::fake();
    }

    public function test_an_account_used_only_under_the_old_subject_moves_and_is_confirmed(): void
    {
        $account = $this->account('old', 'old@example.test');
        $this->feed();
        Event::fake([IdentityRebound::class]);

        $this->artisan('bherila-auth:consume-identity-merges')->assertSuccessful();

        $this->assertSame('new', $account->refresh()->getAttribute('oauth_subject'));
        Event::assertDispatched(IdentityRebound::class, fn (IdentityRebound $event): bool => $event->formerSubject === 'old' && $event->subject === 'new');
        $this->assertAcknowledged(true);
    }

    public function test_a_merge_of_someone_unknown_here_is_confirmed(): void
    {
        $this->account('new', 'new@example.test');
        $this->feed();
        $this->artisan('bherila-auth:consume-identity-merges')->assertSuccessful();
        $this->assertAcknowledged(true);
    }

    public function test_two_used_accounts_are_left_alone_until_the_application_can_combine_them(): void
    {
        [$former, $kept] = [$this->account('old', 'old@example.test'), $this->account('new', 'new@example.test')];
        $this->feed();

        $this->artisan('bherila-auth:consume-identity-merges')->assertFailed();

        $this->assertSame('old', $former->refresh()->getAttribute('oauth_subject'));
        $this->assertSame('new', $kept->refresh()->getAttribute('oauth_subject'));
        $this->assertAcknowledged(false);
    }

    public function test_the_applications_handler_combines_them(): void
    {
        [$former, $kept] = [$this->account('old', 'old@example.test'), $this->account('new', 'new@example.test')];
        $this->handler(static fn (Model $former, Model $kept) => $former->delete());
        $this->feed();

        $this->artisan('bherila-auth:consume-identity-merges')->assertSuccessful();

        $this->assertModelMissing($former);
        $this->assertModelExists($kept);
        $this->assertAcknowledged(true);
    }

    public function test_a_handler_that_leaves_the_former_account_bound_is_rolled_back(): void
    {
        [, $kept] = [$this->account('old', 'old@example.test'), $this->account('new', 'new@example.test')];
        $this->handler(static fn (Model $former, Model $kept) => $kept->forceFill(['name' => 'Changed'])->save());
        $this->feed();

        $this->artisan('bherila-auth:consume-identity-merges')->assertFailed();

        $this->assertNotSame('Changed', $kept->refresh()->name);
        $this->assertAcknowledged(false);
    }

    public function test_waiting_merges_never_hide_a_later_one_and_requests_are_spaced(): void
    {
        $this->account('old', 'old@example.test');
        $this->account('new', 'new@example.test');
        $later = $this->account('later', 'later@example.test');
        $pages = 25;
        Http::fake(function (Request $request) use ($pages) {
            if ($request->method() === 'PUT') {
                return Http::response(['contract_version' => 1, 'acknowledgement' => ['acknowledged_at' => '2027-01-02T00:00:00.000000Z']]);
            }
            parse_str((string) parse_url($request->url(), PHP_URL_QUERY), $query);
            $page = isset($query['after']) ? (int) substr($query['after'], -4) + 1 : 1;

            return Http::response(['contract_version' => 1, 'has_more' => $page < $pages, 'data' => [[
                'id' => sprintf('648b1f85-9192-4eb2-943d-734c5f5f%04d', $page), 'subject' => $page < $pages ? 'old' : 'later',
                'into_subject' => $page < $pages ? 'new' : 'latest', 'merged_at' => '2027-01-02T00:00:00.000000Z',
            ]]]);
        });

        $this->artisan('bherila-auth:consume-identity-merges')->assertFailed();

        $this->assertSame('latest', $later->refresh()->getAttribute('oauth_subject'));
        Sleep::assertSleptTimes($pages);
    }

    public function test_a_cancelled_move_is_not_confirmed(): void
    {
        $account = $this->account('old', 'old@example.test');
        $this->feed();
        User::updating(static fn (): bool => false);
        try {
            $this->artisan('bherila-auth:consume-identity-merges')->assertFailed();
        } finally {
            User::flushEventListeners();
        }
        $this->assertSame('old', $account->refresh()->getAttribute('oauth_subject'));
        $this->assertAcknowledged(false);
    }

    public function test_an_impossible_date_is_refused(): void
    {
        $this->account('old', 'old@example.test');
        $this->feed(['merged_at' => '2027-02-30T00:00:00.000000Z']);
        $this->artisan('bherila-auth:consume-identity-merges')->assertFailed();
        $this->assertAcknowledged(false);
    }

    public function test_a_refused_sign_in_announces_no_move(): void
    {
        $this->account('old', 'old@example.test');
        $this->account('someone-else', 'new@example.test');
        Event::fake([IdentityRebound::class]);
        try {
            $this->signIn(['old']);
            $this->fail('Expected a conflict.');
        } catch (AccountConflict $conflict) {
            $this->assertSame(AccountConflict::EMAIL_HELD_BY_ANOTHER_ACCOUNT, $conflict->reason);
        }
        Event::assertNotDispatched(IdentityRebound::class);
    }

    public function test_a_provider_without_the_feed_is_not_a_failure(): void
    {
        Http::fake(['*' => Http::response(['message' => 'Not Found'], 404)]);
        $this->artisan('bherila-auth:consume-identity-merges')->assertSuccessful();
    }

    public function test_a_malformed_feed_changes_nothing(): void
    {
        $account = $this->account('old', 'old@example.test');
        $this->feed(['into_subject' => '']);
        $this->artisan('bherila-auth:consume-identity-merges')->assertFailed();
        $this->assertSame('old', $account->refresh()->getAttribute('oauth_subject'));
    }

    public function test_signing_in_before_the_feed_is_read_reaches_the_old_account_instead_of_a_new_one(): void
    {
        $account = $this->account('old', 'old@example.test');

        $resolved = $this->signIn(['unknown', 'old']);

        $this->assertTrue($resolved->is($account));
        $this->assertSame(['new', 'new@example.test'], [$resolved->getAttribute('oauth_subject'), $resolved->getAttribute('email')]);
        $this->assertDatabaseCount('users', 1);
    }

    public function test_the_current_account_wins_and_several_former_ones_are_refused(): void
    {
        $this->account('older', 'older@example.test');
        $this->account('old', 'old@example.test');
        try {
            $this->signIn(['older', 'old']);
            $this->fail('Expected a conflict.');
        } catch (AccountConflict $conflict) {
            $this->assertSame(AccountConflict::SEVERAL_FORMER_ACCOUNTS, $conflict->reason);
        }

        $kept = $this->account('new', 'new@example.test');
        $this->assertTrue($this->signIn(['older', 'old'])->is($kept));
        $this->assertDatabaseCount('users', 3);
    }

    public function test_former_subjects_are_read_only_from_the_identity_provider(): void
    {
        $claims = ['sub' => 'new', 'name' => 'Person', 'email' => 'new@example.test', 'former_subjects' => ['old', 'old', 'new', '', 7, str_repeat('x', 192)]];
        $read = new ReflectionMethod(OAuthClient::class, 'identityFromClaims');

        $this->assertSame(['old'], $read->invoke(app(OAuthClient::class), $claims, false, true)->formerSubjects);
        $this->assertSame([], $read->invoke(app(OAuthClient::class), $claims, false, false)->formerSubjects);
    }

    /** @param  list<string>  $former */
    private function signIn(array $former): Model
    {
        return app(SubjectBoundAccounts::class)->resolve(
            new OAuthIdentity('example', 'new', 'Person', 'new@example.test', formerSubjects: $former),
            RelyingPartyAccounts::configured(),
        );
    }

    private function account(string $subject, string $email): User
    {
        $user = new User;
        $user->forceFill(['name' => 'Person', 'email' => $email, 'password' => 'x', 'oauth_provider' => 'example', 'oauth_subject' => $subject])->save();

        return $user;
    }

    private function handler(\Closure $merge): void
    {
        $this->app->instance(IdentityMergeHandler::class, new class($merge) implements IdentityMergeHandler
        {
            public function __construct(private readonly \Closure $merge) {}

            public function merge(Model $former, Model $kept, IdentityMerge $merge): void
            {
                ($this->merge)($former, $kept);
            }
        });
    }

    private function feed(array $item = []): void
    {
        Http::fake(fn (Request $request) => $request->method() === 'PUT'
            ? Http::response(['contract_version' => 1, 'acknowledgement' => ['merge_id' => self::ID, 'acknowledged_at' => '2027-01-02T00:00:00.000000Z']])
            : Http::response(['contract_version' => 1, 'has_more' => false, 'data' => [
                $item + ['id' => self::ID, 'subject' => 'old', 'into_subject' => 'new', 'merged_at' => '2027-01-02T00:00:00.000000Z'],
            ]]));
    }

    private function assertAcknowledged(bool $expected): void
    {
        $this->assertSame($expected, Http::recorded(fn (Request $request): bool => $request->method() === 'PUT'
            && str_ends_with($request->url(), '/identity-merges/'.self::ID.'/acknowledgement'))->isNotEmpty());
    }
}
