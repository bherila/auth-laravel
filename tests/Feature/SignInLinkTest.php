<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Events\SignInLinkUsed;
use BWH\Auth\Http\Middleware\EndExpiredSignInLinkSessions;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\SignInLink;
use BWH\Auth\Services\DefaultAuthUserPolicy;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\SignInLinks\SignInLinkSession;
use BWH\Auth\Support\RateLimits;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

/**
 * Break-glass sign-in over SSH: `bherila-auth:sign-in-link` prints a single-use link, the GET
 * page never spends it, the POST spends it once, and the session it makes is marked, bounded
 * and audited.
 */
class SignInLinkTest extends TestCase
{
    /** @var list<MessageLogged> */
    private array $logged = [];

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('app.url', 'https://app.example.test');
        $app['config']->set('bherila-auth.sign_in_links.enabled', true);
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->travelTo(Carbon::parse('2026-12-01T12:00:00Z'));
        Log::listen(function (MessageLogged $message): void {
            $this->logged[] = $message;
        });

        Route::middleware(['web', 'auth'])->get('/home', fn () => 'home')->name('home');
    }

    private function user(string $email = 'admin@example.test'): User
    {
        return User::query()->create(['name' => 'Admin', 'email' => $email, 'password' => bcrypt('unused')]);
    }

    /**
     * Run the command and return the secret from the URL it printed.
     *
     * @param  array<string, mixed>  $options
     */
    private function issue(User $user, array $options = []): string
    {
        $exit = Artisan::call('bherila-auth:sign-in-link', ['user' => (string) $user->getKey(), '--reason' => 'Provider outage', ...$options]);
        $output = Artisan::output();

        $this->assertSame(0, $exit, $output);
        $this->assertSame(1, preg_match('#https://app\.example\.test/api/auth/sign-in-link/([A-Za-z0-9_-]{43})#', $output, $match), $output);

        return $match[1];
    }

    /** @param  array<string, mixed>  $arguments */
    private function refuses(array $arguments, string $message): void
    {
        $exit = Artisan::call('bherila-auth:sign-in-link', $arguments);

        $this->assertSame(1, $exit);
        $this->assertStringContainsString($message, Artisan::output());
        $this->assertSame(0, SignInLink::query()->count(), 'A refused command issues nothing.');
    }

    private function denyLogins(): void
    {
        $this->app->bind(AuthUserPolicy::class, fn () => new class extends DefaultAuthUserPolicy
        {
            public function canLogin(Authenticatable $user, Request $request): bool
            {
                return false;
            }
        });
    }

    /** A different browser: no session, nobody signed in. */
    private function newBrowser(): void
    {
        $this->flushSession();
        $this->app['auth']->forgetGuards();
    }

    public function test_the_command_refuses_an_unknown_or_inexact_account(): void
    {
        $this->user('admin@example.test');

        $this->refuses(['user' => '999', '--reason' => 'Outage'], 'No account matches');
        $this->refuses(['user' => 'nobody@example.test', '--reason' => 'Outage'], 'No account matches');
        $this->refuses(['user' => 'ADMIN@example.test', '--reason' => 'Outage'], 'No account matches');
        $this->refuses(['user' => '1oops', '--reason' => 'Outage'], 'No account matches');
        $this->refuses(['user' => ' 1', '--reason' => 'Outage'], 'without surrounding spaces');
    }

    public function test_the_command_finds_an_account_by_its_exact_email_address(): void
    {
        $user = $this->user('admin@example.test');

        $this->assertSame(0, Artisan::call('bherila-auth:sign-in-link', ['user' => 'admin@example.test', '--reason' => 'Outage']));
        $this->assertSame((string) $user->getKey(), SignInLink::query()->sole()->user_id);
    }

    public function test_the_command_requires_a_reason_and_a_ttl_within_the_maximum(): void
    {
        $user = $this->user();
        $id = (string) $user->getKey();

        $this->refuses(['user' => $id], 'Give the reason');
        $this->refuses(['user' => $id, '--reason' => '   '], 'Give the reason');
        $this->refuses(['user' => $id, '--reason' => str_repeat('x', 256)], 'at most 255 characters');
        $this->refuses(['user' => $id, '--reason' => 'Outage', '--ttl' => '31'], 'at most 30 minutes');
        $this->refuses(['user' => $id, '--reason' => 'Outage', '--ttl' => '0'], 'whole number of minutes');
        $this->refuses(['user' => $id, '--reason' => 'Outage', '--ttl' => '5.5'], 'whole number of minutes');

        config(['bherila-auth.sign_in_links.max_ttl_minutes' => 5]);
        $this->refuses(['user' => $id, '--reason' => 'Outage'], 'at most 5 minutes');
    }

    public function test_the_command_prints_the_link_once_and_stores_only_its_hash(): void
    {
        $user = $this->user();

        $token = $this->issue($user, ['--ttl' => '15']);

        $link = SignInLink::query()->sole();
        $this->assertSame(hash('sha256', $token), $link->token_hash);
        $this->assertSame((string) $user->getKey(), $link->user_id);
        $this->assertSame('Provider outage', $link->reason);
        $this->assertNotNull($link->created_by, 'The operating-system account is recorded.');
        $this->assertTrue($link->expires_at->equalTo(Carbon::now()->addMinutes(15)));
        $this->assertNull($link->used_at);
        $this->assertStringNotContainsString($token, json_encode(DB::table(SignInLink::TABLE)->get(), JSON_THROW_ON_ERROR));
        $this->assertArrayNotHasKey('token_hash', $link->toArray());
        // 32 random bytes, base64url without padding.
        $this->assertSame(32, strlen((string) base64_decode(strtr($token, '-_', '+/'), true)));

        $audit = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_CREATED)->sole();
        $this->assertSame($user->getKey(), $audit->user_id);
        $this->assertSame('Provider outage', $audit->reason);
        $this->assertSame($link->id, $audit->metadata['link_id']);
        $this->assertSame($link->created_by, $audit->metadata['created_by']);
        $this->assertNull($audit->ip_address);
    }

    public function test_the_default_lifetime_comes_from_configuration(): void
    {
        $this->issue($this->user());

        $this->assertTrue(SignInLink::query()->sole()->expires_at->equalTo(Carbon::now()->addMinutes(10)));
    }

    public function test_opening_the_link_shows_a_confirmation_and_spends_nothing(): void
    {
        $token = $this->issue($this->user());

        $this->get('/api/auth/sign-in-link/'.$token)
            ->assertOk()
            ->assertSee('Emergency Sign-In')
            ->assertSee('a****@example.test')
            ->assertSee(route(SignInLinks::ROUTE_CONSUME, ['token' => $token]), false)
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertHeader('Cache-Control', 'no-store, private');
        $this->get('/api/auth/sign-in-link/'.$token)->assertOk();

        $this->assertGuest();
        $this->assertNull(SignInLink::query()->sole()->used_at);
        $this->assertSame(0, AuthAuditLog::query()->where('event', 'like', 'sign_in_link_%')->where('event', '!=', AuthAuditLog::EVENT_SIGN_IN_LINK_CREATED)->count());
    }

    public function test_an_unknown_expired_or_used_link_gets_one_generic_page(): void
    {
        $token = $this->issue($this->user());
        $pages = [];

        $pages[] = $this->get('/api/auth/sign-in-link/'.str_repeat('A', 43))->assertNotFound()->getContent();
        $pages[] = $this->get('/api/auth/sign-in-link/short')->assertNotFound()->getContent();

        $this->travel(11)->minutes();
        $pages[] = $this->get('/api/auth/sign-in-link/'.$token)->assertNotFound()->getContent();

        $this->travelBack();
        $this->travelTo(Carbon::parse('2026-12-01T12:00:00Z'));
        $this->post('/api/auth/sign-in-link/'.$token)->assertRedirect();
        $this->newBrowser();
        $pages[] = $this->get('/api/auth/sign-in-link/'.$token)->assertNotFound()->getContent();

        $this->assertCount(1, array_unique($pages));
        $this->assertStringContainsString('This link can&#039;t be used.', $pages[0]);
        $this->getJson('/api/auth/sign-in-link/'.$token)->assertNotFound()->assertExactJson(['success' => false, 'message' => "This link can't be used."]);
    }

    public function test_submitting_the_link_signs_in_once_and_marks_the_session(): void
    {
        Event::fake([SignInLinkUsed::class]);
        $user = $this->user();
        $token = $this->issue($user);

        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.9'])
            ->post('/api/auth/sign-in-link/'.$token)
            ->assertRedirect('/')
            ->assertHeader('Cache-Control', 'no-store, private');

        $this->assertAuthenticatedAs($user);
        $link = SignInLink::query()->sole();
        $this->assertNotNull($link->used_at);
        $this->assertSame('203.0.113.9', $link->used_ip);

        $marker = session(SignInLinkSession::SESSION_KEY);
        $this->assertSame($link->id, $marker['link_id']);
        $this->assertSame((string) $user->getKey(), $marker['user']);
        $this->assertSame(Auth::guard()->getName(), $marker['guard']);
        $this->assertSame($link->created_at->getTimestamp(), $marker['link_issued_at']);
        $this->assertSame(Carbon::now()->getTimestamp(), $marker['signed_in_at']);
        $this->assertSame(Carbon::now()->addMinutes(60)->getTimestamp(), $marker['expires_at']);
        $this->assertTrue(SignInLinkSession::active(request(), $user, Auth::guard()));
        $this->assertFalse($this->app['cookie']->hasQueued(Auth::guard()->getRecallerName()), 'No remember-me cookie.');

        Event::assertDispatched(SignInLinkUsed::class, fn (SignInLinkUsed $event): bool => $event->user->is($user) && $event->link->is($link));
        $used = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_USED)->sole();
        $this->assertSame($user->getKey(), $used->user_id);
        $this->assertSame('203.0.113.9', $used->ip_address);
        $this->assertSame($link->id, $used->metadata['link_id']);

        // The same link from another browser.
        $this->newBrowser();
        $this->post('/api/auth/sign-in-link/'.$token)->assertNotFound();
        $this->assertGuest();
        $rejected = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->sole();
        $this->assertSame('used', $rejected->reason);
        $this->assertSame($user->getKey(), $rejected->user_id);
        Event::assertDispatchedTimes(SignInLinkUsed::class, 1);
    }

    public function test_signing_in_starts_a_fresh_session(): void
    {
        $user = $this->user();
        $token = $this->issue($user);

        $this->withSession(['bherila_auth.provider_session' => ['subject' => 'someone-else'], 'url.intended' => 'https://evil.example.test'])
            ->post('/api/auth/sign-in-link/'.$token)
            ->assertRedirect('/');

        $this->assertNull(session('bherila_auth.provider_session'));
        $this->assertNull(session('url.intended'));
    }

    public function test_the_redirect_after_sign_in_is_configurable(): void
    {
        config(['bherila-auth.sign_in_links.redirect' => '/admin']);
        $token = $this->issue($this->user());

        $this->post('/api/auth/sign-in-link/'.$token)->assertRedirect('/admin');
        $this->newBrowser();

        $token = $this->issue($this->user('second@example.test'));
        $this->postJson('/api/auth/sign-in-link/'.$token)->assertOk()->assertExactJson(['success' => true, 'redirect' => '/admin']);
    }

    public function test_an_expired_link_signs_nobody_in(): void
    {
        $token = $this->issue($this->user());

        $this->travel(10)->minutes();
        $this->post('/api/auth/sign-in-link/'.$token)->assertNotFound();

        $this->assertGuest();
        $this->assertNull(SignInLink::query()->sole()->used_at);
        $this->assertSame('expired', AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->sole()->reason);
    }

    public function test_an_unknown_link_is_audited_as_unknown(): void
    {
        $this->post('/api/auth/sign-in-link/'.str_repeat('B', 43))->assertNotFound();

        $rejected = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->sole();
        $this->assertSame('unknown', $rejected->reason);
        $this->assertNull($rejected->user_id);
    }

    public function test_revoking_spends_the_accounts_unused_links_even_with_the_feature_off(): void
    {
        $user = $this->user();
        $other = $this->user('other@example.test');
        $first = $this->issue($user);
        $second = $this->issue($user);
        $kept = $this->issue($other);

        config(['bherila-auth.sign_in_links.enabled' => false]);
        $this->assertSame(0, Artisan::call('bherila-auth:sign-in-link', ['user' => (string) $user->getKey(), '--revoke' => true]));
        $this->assertStringContainsString('Revoked 2 unused sign-in link(s)', Artisan::output());
        config(['bherila-auth.sign_in_links.enabled' => true]);

        foreach ([$first, $second] as $token) {
            $this->post('/api/auth/sign-in-link/'.$token)->assertNotFound();
        }
        $this->assertGuest();
        $this->assertSame(['revoked', 'revoked'], AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->pluck('reason')->all());
        $this->assertSame(2, AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINKS_REVOKED)->sole()->metadata['revoked']);

        $this->post('/api/auth/sign-in-link/'.$kept)->assertRedirect();
        $this->assertAuthenticatedAs($other);
    }

    public function test_an_account_the_policy_refuses_is_not_signed_in_and_the_link_is_spent(): void
    {
        $user = $this->user();
        $token = $this->issue($user);
        $this->denyLogins();

        $this->post('/api/auth/sign-in-link/'.$token)->assertNotFound();

        $this->assertGuest();
        $this->assertNotNull(SignInLink::query()->sole()->used_at, 'A refused sign-in still spends the link.');
        $rejected = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->sole();
        $this->assertSame('refused', $rejected->reason);
        $this->assertSame($user->getKey(), $rejected->user_id);
        $this->assertNull(session(SignInLinkSession::SESSION_KEY));
    }

    public function test_the_command_warns_when_the_policy_refuses_the_account_now(): void
    {
        $user = $this->user();
        $this->denyLogins();

        $this->assertSame(0, Artisan::call('bherila-auth:sign-in-link', ['user' => (string) $user->getKey(), '--reason' => 'Outage']));
        $this->assertStringContainsString('sign-in policy refuses it now', Artisan::output());
    }

    public function test_a_deleted_account_is_not_signed_in(): void
    {
        $user = $this->user();
        $token = $this->issue($user);
        $user->delete();

        $this->post('/api/auth/sign-in-link/'.$token)->assertNotFound();

        $this->assertGuest();
        $this->assertSame('missing_account', AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->sole()->reason);
    }

    public function test_only_one_of_two_racing_submissions_signs_in(): void
    {
        $user = $this->user();
        $token = $this->issue($user);
        $links = $this->app->make(SignInLinks::class);

        // Both browsers opened the page while the link was still usable.
        $this->get('/api/auth/sign-in-link/'.$token)->assertOk();
        $this->assertTrue($links->find($token)->isUsable());

        // The other submission's conditional update lands between this one's page and its POST.
        $this->assertNotNull($links->consume($token, Request::create('/', 'POST')));
        $this->assertNull($links->consume($token, Request::create('/', 'POST')), 'The conditional update passes once.');

        $this->post('/api/auth/sign-in-link/'.$token)->assertNotFound();
        $this->assertGuest();
        $this->assertSame('used', AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_SIGN_IN_LINK_REJECTED)->sole()->reason);
    }

    public function test_the_session_ends_once_its_lifetime_has_passed(): void
    {
        $user = $this->user();
        $token = $this->issue($user);
        $this->post('/api/auth/sign-in-link/'.$token);

        $this->travel(59)->minutes();
        $this->get('/home')->assertOk();
        $this->assertAuthenticatedAs($user);

        $this->travel(1)->minutes();
        $this->get('/home')->assertRedirect(url('/'));
        $this->assertGuest();
        $this->assertNull(session(SignInLinkSession::SESSION_KEY));
    }

    public function test_lowering_the_lifetime_applies_to_sessions_that_already_exist(): void
    {
        $this->post('/api/auth/sign-in-link/'.$this->issue($this->user()));

        $this->travel(20)->minutes();
        config(['bherila-auth.sign_in_links.session_lifetime_minutes' => 15]);

        $this->getJson('/home')->assertUnauthorized()->assertJson(['message' => 'Your sign-in has ended. Sign in again.']);
        $this->assertGuest();
    }

    public function test_turning_the_feature_off_ends_existing_break_glass_sessions(): void
    {
        $this->post('/api/auth/sign-in-link/'.$this->issue($this->user()));
        config(['bherila-auth.sign_in_links.enabled' => false]);

        $this->get('/home')->assertRedirect(url('/'));
        $this->assertGuest();
    }

    public function test_a_null_lifetime_leaves_the_session_to_the_application(): void
    {
        config(['bherila-auth.sign_in_links.session_lifetime_minutes' => null]);
        $user = $this->user();
        $this->post('/api/auth/sign-in-link/'.$this->issue($user));

        $this->assertNull(session(SignInLinkSession::SESSION_KEY)['expires_at']);
        $this->travel(1)->days();
        $this->get('/home')->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_an_ordinary_session_is_untouched_by_the_lifetime_middleware(): void
    {
        $user = $this->user();

        $this->actingAs($user)->get('/home')->assertOk();
        $this->travel(1)->days();
        $this->get('/home')->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_the_lifetime_middleware_is_in_the_web_group(): void
    {
        $this->assertContains(EndExpiredSignInLinkSessions::class, $this->app['router']->getMiddlewareGroups()['web']);
    }

    public function test_any_other_sign_in_on_the_session_drops_the_marker(): void
    {
        $user = $this->user();
        $this->post('/api/auth/sign-in-link/'.$this->issue($user));
        $this->assertNotNull(session(SignInLinkSession::SESSION_KEY));

        // A later sign-in through the provider, or any other method, on the same session.
        Auth::guard()->login($user);

        $this->assertNull(session(SignInLinkSession::SESSION_KEY));
        $this->assertFalse(SignInLinkSession::active(request(), $user));
    }

    public function test_a_marker_does_not_count_for_another_account(): void
    {
        $user = $this->user();
        $other = $this->user('other@example.test');
        $this->post('/api/auth/sign-in-link/'.$this->issue($user));

        $this->assertTrue(SignInLinkSession::active(request(), $user));
        $this->assertFalse(SignInLinkSession::active(request(), $other));
    }

    public function test_the_routes_use_their_own_named_limiter(): void
    {
        foreach ([SignInLinks::ROUTE_SHOW, SignInLinks::ROUTE_CONSUME] as $name) {
            $middleware = Route::getRoutes()->getByName($name)?->gatherMiddleware() ?? [];
            $this->assertContains('throttle:'.RateLimits::SIGN_IN_LINK, $middleware, $name);
            $this->assertContains('web', $middleware, $name);
        }
        $this->assertNotNull(RateLimiter::limiter(RateLimits::SIGN_IN_LINK));

        $token = $this->issue($this->user());
        foreach (range(1, 5) as $ignored) {
            $this->get('/api/auth/sign-in-link/'.$token)->assertOk();
        }
        $this->get('/api/auth/sign-in-link/'.$token)->assertStatus(429);
        // Another link from the same address still has its own bucket.
        $this->get('/api/auth/sign-in-link/'.$this->issue($this->user('other@example.test')))->assertOk();
    }

    public function test_the_secret_never_reaches_the_audit_log_or_the_application_log(): void
    {
        $user = $this->user();
        $token = $this->issue($user);
        $this->get('/api/auth/sign-in-link/'.$token);
        $this->post('/api/auth/sign-in-link/'.$token);
        $this->newBrowser();
        $this->post('/api/auth/sign-in-link/'.$token);
        Artisan::call('bherila-auth:sign-in-link', ['user' => (string) $user->getKey(), '--revoke' => true]);

        $audit = json_encode(AuthAuditLog::query()->get()->map->getAttributes(), JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
        $this->assertSame(4, AuthAuditLog::query()->where('auth_method', 'sign_in_link')->count());
        $this->assertNotEmpty($this->logged);
        $logs = json_encode(array_map(fn (MessageLogged $m): array => [$m->message, $m->context], $this->logged), JSON_THROW_ON_ERROR);

        foreach ([$token, hash('sha256', $token)] as $secret) {
            $this->assertStringNotContainsString($secret, $audit);
            $this->assertStringNotContainsString($secret, $logs);
        }
    }

    public function test_the_migration_creates_the_table_with_short_index_names(): void
    {
        $this->assertSame(
            ['id', 'user_id', 'token_hash', 'reason', 'created_by', 'expires_at', 'used_at', 'used_ip', 'revoked_at', 'created_at', 'updated_at'],
            Schema::getColumnListing(SignInLink::TABLE),
        );

        $indexes = collect(Schema::getIndexes(SignInLink::TABLE))->keyBy('name');
        $this->assertTrue($indexes['auth_sign_in_links_token_hash']['unique']);
        $this->assertSame(['token_hash'], $indexes['auth_sign_in_links_token_hash']['columns']);
        $this->assertTrue($indexes->has('auth_sign_in_links_user_expires'));
        foreach ($indexes->keys() as $name) {
            $this->assertLessThanOrEqual(64, strlen($name));
        }
    }
}
