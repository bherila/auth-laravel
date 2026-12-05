<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Middleware\RefreshProviderProfile;
use BWH\Auth\Http\Middleware\RequireActiveProviderSession;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\Login\SubjectBoundAccounts;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\OAuthIdentity;
use BWH\Auth\OAuth\Session\ProviderProfileRefresh;
use BWH\Auth\OAuth\Session\ProviderSession;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

/** bherila/auth-manager#46: a central name/email change reaches the application between sign-ins. */
class ProviderProfileRefreshTest extends TestCase
{
    private const CREDENTIAL = 'v1.example-token-id.example-mac';

    private const ENDPOINT = 'https://identity.example.test/api/reconciliation/identity-profile';

    private Request $request;

    protected function setUp(): void
    {
        parent::setUp();
        config(['app.env' => 'testing']);
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example-provider',
            'base_url' => 'https://identity.example.test',
            'client_id' => 'example-client',
            'client_secret' => 'example-secret',
            'redirect_uri' => 'https://app.example.test/oauth/callback',
            'token_path' => '/oauth/token',
            'identity_path' => '/api/oauth/user',
        ]]);
        config(['bherila-auth.provider_identity.profile_refresh.enabled' => true]);
        $this->request = Request::create('/private');
        $this->request->setLaravelSession(app('session.store'));
        $this->travelTo(Carbon::parse('2026-01-01T00:00:00Z'));
        Http::preventStrayRequests();
    }

    public function test_the_sign_in_asks_for_a_credential_only_when_opted_in_and_keeps_it_encrypted(): void
    {
        Route::middleware('web')->get('/profile-callback', function (Request $request, OAuthClient $client) {
            $identity = $client->identityFromCallback($request);
            app(ProviderSession::class)->remember($request, $identity);

            return response()->json(['expires_at' => $identity->profileRefreshExpiresAt, 'debug' => print_r($identity, true)]);
        });
        $identity = [
            'sub' => 'subject-example', 'name' => 'Example User', 'email' => 'user@example.test', 'credential_version' => 7,
            'profile_refresh' => ['token' => self::CREDENTIAL, 'expires_at' => Carbon::now()->addDays(30)->getTimestamp()],
        ];
        Http::fake([
            'identity.example.test/oauth/token' => Http::response(['access_token' => 'example-token']),
            'identity.example.test/api/oauth/user*' => Http::response($identity),
        ]);

        $response = $this->withSession(['oauth.login.state' => 'state', 'oauth.login.code_verifier' => 'verifier'])
            ->get('/profile-callback?state=state&code=example-code')->assertOk()
            ->assertJsonPath('expires_at', Carbon::now()->addDays(30)->getTimestamp());
        $this->assertStringNotContainsString(self::CREDENTIAL, (string) $response->json('debug'));
        Http::assertSent(fn (ClientRequest $request): bool => $request->url() === 'https://identity.example.test/api/oauth/user?profile_refresh=1');
        $state = session('bherila_auth.provider_session');
        $this->assertIsString($state['profile_refresh']['token']);
        $this->assertStringNotContainsString(self::CREDENTIAL, json_encode($state));

        config(['bherila-auth.provider_identity.profile_refresh.enabled' => false]);
        $this->withSession(['oauth.login.state' => 'other', 'oauth.login.code_verifier' => 'verifier'])
            ->get('/profile-callback?state=other&code=example-code')->assertOk()->assertJsonPath('expires_at', null);
        Http::assertSent(fn (ClientRequest $request): bool => $request->url() === 'https://identity.example.test/api/oauth/user');
        $this->assertArrayNotHasKey('profile_refresh', session('bherila_auth.provider_session'));
    }

    public function test_a_malformed_or_expired_credential_is_ignored_without_failing_the_sign_in(): void
    {
        foreach ([
            ['token' => self::CREDENTIAL, 'expires_at' => Carbon::now()->getTimestamp()],
            ['token' => self::CREDENTIAL, 'expires_at' => '9999999999'],
            ['token' => 'has spaces', 'expires_at' => Carbon::now()->addDay()->getTimestamp()],
            ['token' => str_repeat('a', 257), 'expires_at' => Carbon::now()->addDay()->getTimestamp()],
            'v1.not-an-object',
        ] as $member) {
            $this->assertSame([], ProviderProfileRefresh::credentialFrom($member));
        }
    }

    public function test_a_refresh_reads_the_current_profile_with_the_sign_in_credential_at_most_once_per_interval(): void
    {
        Http::fake([self::ENDPOINT => fn () => Http::response($this->profile())]);
        $this->signIn();

        $this->assertNull($this->refresh(), 'The sign-in itself just read the profile.');
        Http::assertNothingSent();
        $this->travel(900)->seconds();
        $identity = $this->refresh();
        $this->assertSame('Renamed User', $identity?->name);
        $this->assertSame('renamed@example.test', $identity?->email);
        $this->assertSame(7, $identity?->credentialVersion);
        Http::assertSent(fn (ClientRequest $request): bool => $request->method() === 'POST' && $request->url() === self::ENDPOINT
            && $request['subject'] === 'subject-example' && $request['profile_refresh_token'] === self::CREDENTIAL
            && $request->hasHeader('Authorization', 'Basic '.base64_encode('example-client:example-secret')));
        // The session reports the refreshed profile from now on, without changing its generation.
        $state = $this->request->session()->get('bherila_auth.provider_session');
        $this->assertSame(['Renamed User', 'renamed@example.test', 7], [$state['name'], $state['email'], $state['generation']]);

        $this->travel(899)->seconds();
        $this->assertNull($this->refresh());
        Http::assertSentCount(1);
        $this->assertNotNull($this->refresh(force: true));
        Http::assertSentCount(2);
    }

    public function test_a_refused_or_expired_credential_is_forgotten_and_the_sign_in_profile_kept(): void
    {
        Http::fake([self::ENDPOINT => fn () => Http::response(['contract_version' => 1, 'available' => false, 'recovery_epoch' => 1])]);
        $this->signIn();
        $this->assertNull($this->refresh(force: true));
        $this->assertNull($this->refresh(force: true));
        Http::assertSentCount(1);
        $state = $this->request->session()->get('bherila_auth.provider_session');
        $this->assertArrayNotHasKey('profile_refresh', $state);
        $this->assertSame(['Example User', 'user@example.test'], [$state['name'], $state['email']]);

        $this->signIn();
        $this->travel(31)->days();
        $this->assertNull($this->refresh(force: true));
        Http::assertSentCount(1);
        $this->assertArrayNotHasKey('profile_refresh', $this->request->session()->get('bherila_auth.provider_session'));
    }

    public function test_an_answer_for_another_subject_generation_or_epoch_or_without_the_epoch_is_never_adopted(): void
    {
        $override = [];
        Http::fake([self::ENDPOINT => function () use (&$override) {
            return Http::response($this->profile($override));
        }]);
        foreach ([['credential_version' => 8], ['recovery_epoch' => 2], ['recovery_epoch' => null], ['subject' => 'subject-other']] as $override) {
            $this->signIn();
            $this->assertNull($this->refresh(force: true));
            $state = $this->request->session()->get('bherila_auth.provider_session');
            $this->assertSame(['Example User', 'user@example.test', 7], [$state['name'], $state['email'], $state['generation']]);
            $this->assertArrayHasKey('profile_refresh', $state);
        }
    }

    public function test_an_unavailable_or_invalid_provider_changes_nothing_and_is_not_retried_every_request(): void
    {
        $answer = [[], 503];
        Http::fake([self::ENDPOINT => function () use (&$answer) {
            return Http::response(...$answer);
        }]);
        $sent = 0;
        foreach ([[[], 503], [['contract_version' => 2, 'available' => true], 200], [$this->profile(['email' => 'not-an-address']), 200], [$this->profile(['name' => ' ']), 200]] as $answer) {
            $this->signIn();
            $this->travel(900)->seconds();
            $this->assertNull($this->refresh());
            $this->assertNull($this->refresh());
            Http::assertSentCount(++$sent);
            $state = $this->request->session()->get('bherila_auth.provider_session');
            $this->assertSame(['Example User', 'user@example.test'], [$state['name'], $state['email']]);
            $this->assertArrayHasKey('profile_refresh', $state);
        }
    }

    public function test_an_unproven_address_is_not_adopted_when_the_application_requires_proof(): void
    {
        $verified = null;
        Http::fake([self::ENDPOINT => function () use (&$verified) {
            return Http::response($this->profile(['email_verified' => $verified]));
        }]);
        config(['bherila-auth.oauth_login.require_verified_email' => true]);
        $this->signIn();
        $identity = $this->refresh(force: true);
        $this->assertSame(['Renamed User', 'user@example.test'], [$identity?->name, $identity?->email]);

        $verified = true;
        $this->assertSame('renamed@example.test', $this->refresh(force: true)?->email);
    }

    public function test_turned_off_nothing_is_read(): void
    {
        $this->signIn();
        config(['bherila-auth.provider_identity.profile_refresh.enabled' => false]);
        $this->assertNull($this->refresh(force: true));
        Http::assertNothingSent();
    }

    public function test_the_middleware_updates_the_bound_account_and_never_takes_another_accounts_address(): void
    {
        $this->bindingColumns();
        $user = $this->user('user@example.test', 'subject-example');
        $other = $this->user('taken@example.test', 'subject-other');
        Route::middleware(['web', RequireActiveProviderSession::class, RefreshProviderProfile::class])
            ->get('/private', fn (Request $request) => $request->user()->name.' '.$request->user()->email);
        Http::fake([self::ENDPOINT => Http::sequence()
            ->push($this->profile())
            ->push($this->profile(['name' => 'Third Name', 'email' => 'taken@example.test']))]);
        $logged = [];
        Event::listen(MessageLogged::class, static function (MessageLogged $event) use (&$logged): void {
            $logged[] = $event->message.' '.json_encode($event->context);
        });

        $this->actingAs($user)->withSession($this->sessionState())->get('/private')
            ->assertOk()->assertSee('Renamed User renamed@example.test');
        $this->assertSame(['Renamed User', 'renamed@example.test'], [$user->fresh()->name, $user->fresh()->email]);

        $this->travel(900)->seconds();
        $this->get('/private')->assertOk()->assertSee('Renamed User renamed@example.test');
        $this->assertSame('renamed@example.test', $user->fresh()->email);
        $this->assertSame('taken@example.test', $other->fresh()->email);
        $this->assertNotSame([], $logged);
        foreach ($logged as $line) {
            $this->assertStringNotContainsString('example.test', $line);
            $this->assertStringNotContainsString(self::CREDENTIAL, $line);
        }

        config(['bherila-auth.provider_identity.profile_refresh.enabled' => false]);
        $this->travel(900)->seconds();
        $this->get('/private')->assertOk();
        Http::assertSentCount(2);
    }

    public function test_applying_a_refresh_never_creates_an_account_and_skips_an_unchanged_one(): void
    {
        $this->bindingColumns();
        $user = $this->user('user@example.test', 'subject-example');
        $accounts = RelyingPartyAccounts::configured();
        $identity = fn (string $subject): OAuthIdentity => new OAuthIdentity('example-provider', $subject, 'Example User', 'user@example.test');
        $writes = 0;
        DB::listen(static function (QueryExecuted $query) use (&$writes): void {
            $writes += str_starts_with($query->sql, 'insert') || str_starts_with($query->sql, 'update') ? 1 : 0;
        });

        $this->assertNull(app(SubjectBoundAccounts::class)->refresh($identity('subject-unknown'), $accounts));
        $this->assertSame($user->getKey(), app(SubjectBoundAccounts::class)->refresh($identity('subject-example'), $accounts)?->getKey());
        $this->assertSame(0, $writes);
        $this->assertSame(1, User::query()->count());
    }

    private function bindingColumns(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider', 64)->nullable();
            $table->string('oauth_subject', 191)->nullable();
        });
    }

    private function signIn(): void
    {
        app(ProviderSession::class)->remember($this->request, new OAuthIdentity('example-provider', 'subject-example',
            'Example User', 'user@example.test', credentialVersion: 7, recoveryEpoch: 1,
            profileRefreshToken: self::CREDENTIAL, profileRefreshExpiresAt: Carbon::now()->addDays(30)->getTimestamp()));
    }

    private function refresh(bool $force = false): ?OAuthIdentity
    {
        return app(ProviderSession::class)->refreshProfile($this->request, 'example-provider', 'subject-example', $force);
    }

    /** @param array<string, mixed> $override */
    private function profile(array $override = []): array
    {
        return array_filter($override + [
            'contract_version' => 1, 'available' => true, 'subject' => 'subject-example', 'credential_version' => 7,
            'recovery_epoch' => 1, 'name' => 'Renamed User', 'email' => 'renamed@example.test', 'email_verified' => true,
        ], static fn (mixed $value): bool => $value !== null);
    }

    private function user(string $email, string $subject): User
    {
        return User::query()->create([
            'name' => 'Example User', 'email' => $email, 'password' => 'unused',
            'oauth_provider' => 'example-provider', 'oauth_subject' => $subject,
        ]);
    }

    /** The state ProviderSession::remember() writes at a sign-in, its profile due for refresh. */
    private function sessionState(): array
    {
        $this->signIn();
        $state = $this->request->session()->get('bherila_auth.provider_session');
        $state['profile_refresh']['checked_at'] = Carbon::now()->subHour()->getTimestamp();

        return ['bherila_auth.provider_session' => $state];
    }
}
