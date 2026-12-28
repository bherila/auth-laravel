<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Controllers\RelyingPartyLoginController;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\ApplicationArtwork;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\OAuthIdentity;
use BWH\Auth\OAuth\PendingAccount;
use BWH\Auth\OAuth\ProviderApplications;
use BWH\Auth\OAuth\Session\AuthenticationContext;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Events\TransactionRolledBack;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;

/**
 * The shared sign-in: which local account an identity reaches, and what a sign-in leaves
 * behind. The account rules are the security argument of the whole design, so each one is
 * pinned here rather than in the applications that rely on it.
 */
class RelyingPartyLoginControllerTest extends TestCase
{
    private const PROVIDER = 'test-provider';

    protected function setUp(): void
    {
        parent::setUp();

        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider', 64)->nullable();
            $table->string('oauth_subject', 191)->nullable();
            $table->boolean('is_disabled')->default(false);
            $table->unique(['oauth_provider', 'oauth_subject'], 'users_oauth_identity_unique');
        });

        config(['bherila-auth.oauth_client' => [
            'provider' => self::PROVIDER,
            'base_url' => 'https://identity.example.test',
            'client_id' => 'test-client',
            'client_secret' => 'test-secret',
            'redirect_uri' => 'https://app.example.test/oauth/callback',
            'scope' => 'identity:read',
            'authorize_path' => '/oauth/authorize',
            'token_path' => '/oauth/token',
            'identity_path' => '/api/oauth/user',
            'end_session_path' => '/oauth/end-session',
        ]]);

        Route::middleware('web')->group(function (): void {
            Route::get('/oauth/redirect', [TestLoginController::class, 'redirect']);
            Route::get('/oauth/callback', [TestLoginController::class, 'callback']);
            Route::post('/logout', [TestLoginController::class, 'logout'])->name('logout');
            Route::get('/dashboard', fn () => 'dashboard')->name('dashboard');
        });

        TestLoginController::$afterSignIn = [];
        TestLoginController::$identities = [];
        TestLoginController::$localOnly = false;
    }

    public function test_reusing_an_existing_session_is_opt_in(): void
    {
        $this->signIn('existing-subject', 'Synthetic User', 'synthetic@example.test')->assertRedirect('/');

        $this->get('/oauth/redirect')->assertRedirectContains('https://identity.example.test/oauth/authorize?')
            ->assertSessionHas('oauth.login.state');
    }

    public function test_an_opted_in_authenticated_launch_keeps_the_validated_intended_destination(): void
    {
        $this->signIn('existing-subject', 'Synthetic User', 'synthetic@example.test')->assertRedirect('/');
        config(['bherila-auth.oauth_login.reuse_existing_session' => true]);
        Http::fake();

        $this->get('/oauth/redirect?redirect=%2Fdashboard%3Ftab%3Dmine')->assertRedirect('/dashboard?tab=mine')
            ->assertSessionMissing('oauth.login.state')->assertSessionMissing('oauth.login.code_verifier');
        Http::assertNothingSent();
    }

    public function test_an_opted_in_launch_refuses_an_untrusted_intended_destination(): void
    {
        $this->signIn('existing-subject', 'Synthetic User', 'synthetic@example.test')->assertRedirect('/');
        config(['bherila-auth.oauth_login.reuse_existing_session' => true]);

        $this->withSession(['url.intended' => 'https://evil.example.test/steal'])
            ->get('/oauth/redirect?redirect=https%3A%2F%2Fevil.example.test')->assertRedirect('/');
    }

    public function test_an_opted_in_launch_keeps_explicit_pending_reauthentication(): void
    {
        $this->signIn('existing-subject', 'Synthetic User', 'synthetic@example.test')->assertRedirect('/');
        config(['bherila-auth.oauth_login.reuse_existing_session' => true]);
        $requirement = new AuthenticationRequirement(maxAge: 0);

        $response = $this->withSession([AuthenticationContext::PENDING_KEY => $requirement->toArray()])
            ->get('/oauth/redirect')->assertRedirectContains('https://identity.example.test/oauth/authorize?');
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertSame('0', $query['max_age']);
    }

    public function test_an_opted_in_guest_launch_still_starts_its_own_state_and_pkce_flow(): void
    {
        config(['bherila-auth.oauth_login.reuse_existing_session' => true]);
        $this->get('/oauth/redirect')->assertRedirectContains('https://identity.example.test/oauth/authorize?')
            ->assertSessionHas('oauth.login.state')->assertSessionHas('oauth.login.code_verifier');
    }

    public function test_reusing_an_existing_session_still_requires_account_admission(): void
    {
        $account = $this->account('Synthetic User', 'synthetic@example.test', 'existing-subject');
        $account->forceFill(['is_disabled' => true])->save();
        config(['bherila-auth.oauth_login.reuse_existing_session' => true]);

        $this->actingAs($account)->get('/oauth/redirect')
            ->assertRedirectContains('https://identity.example.test/oauth/authorize?')->assertSessionHas('oauth.login.state');
    }

    public function test_opted_in_admission_denials_redirect_browsers_but_not_json(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $this->signIn('unverified-subject', 'Synthetic User', 'synthetic@example.test', claims: ['email_verified' => false])
            ->assertRedirect('https://identity.example.test/applications?access_denied=1');
        $this->assertGuest();
        $this->assertDatabaseCount('users', 0);

        $this->withHeaders(['Accept' => 'application/json']);
        $this->signIn('unverified-subject', 'Synthetic User', 'synthetic@example.test', claims: ['email_verified' => false])
            ->assertForbidden();
    }

    public function test_an_opted_in_unknown_account_hook_uses_the_launcher(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.oauth_login.accounts' => NeverProvisions::class]);
        $this->signIn('unknown-subject', 'Synthetic User', 'synthetic@example.test')
            ->assertRedirect('https://identity.example.test/applications?access_denied=1');
        $this->assertGuest();

    }

    public function test_an_opted_in_disabled_account_hook_uses_the_launcher(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $account = $this->account('Synthetic User', 'synthetic@example.test', 'disabled-subject');
        $account->forceFill(['is_disabled' => true])->save();
        $this->signIn('disabled-subject', 'Synthetic User', 'synthetic@example.test')
            ->assertRedirect('https://identity.example.test/applications?access_denied=1');
        $this->assertGuest();
    }

    public function test_opted_in_admission_navigation_does_not_handle_callback_protocol_failures(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        Http::fake();
        $this->get('/oauth/redirect')->assertRedirectContains('https://identity.example.test/oauth/authorize?');
        $this->get('/oauth/callback?code=synthetic-code&state=forged')->assertForbidden();
        $this->assertGuest();
        Http::assertNothingSent();
    }

    /** @return array<string, array{mixed, bool}> claim value => what the identity carries */
    public static function verifiedEmailClaims(): array
    {
        return [
            'boolean true' => [true, true],
            'string true' => ['true', true],
            'string true in another case and spacing' => [' TRUE ', true],
        ];
    }

    #[DataProvider('verifiedEmailClaims')]
    public function test_a_verified_email_claim_signs_in_and_reaches_the_identity(mixed $claim, bool $expected): void
    {
        $this->signIn('subject-ev1', 'Person', 'person@example.test', claims: ['email_verified' => $claim])->assertRedirect('/');

        $this->assertAuthenticatedAs(User::query()->sole());
        $this->assertSame($expected, TestLoginController::$identities[0]->emailVerified);
    }

    public function test_an_identity_without_the_claim_signs_in_with_no_verdict(): void
    {
        $this->signIn('subject-ev2', 'Person', 'person@example.test')->assertRedirect('/');

        $this->assertAuthenticatedAs(User::query()->sole());
        $this->assertNull(TestLoginController::$identities[0]->emailVerified);
    }

    /** @return array<string, array{mixed}> */
    public static function unverifiedEmailClaims(): array
    {
        return [
            'boolean false' => [false],
            'string false' => ['false'],
            'zero' => ['0'],
            'one' => [1],
            'null' => [null],
            'something unrecognised' => [['yes']],
        ];
    }

    #[DataProvider('unverifiedEmailClaims')]
    public function test_an_unverified_email_claim_is_refused_before_any_account_is_created(mixed $claim): void
    {
        $this->signIn('subject-ev3', 'Person', 'person@example.test', claims: ['email_verified' => $claim])->assertForbidden();

        $this->assertGuest();
        $this->assertSame(0, User::query()->count());
        $this->assertSame([], TestLoginController::$afterSignIn);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AuthAuditLog::EVENT_LOGIN_FAILED, 'auth_method' => 'oauth']);
    }

    public function test_an_unverified_email_claim_never_refreshes_a_returning_account(): void
    {
        $user = $this->account('Old Name', 'old@example.test', 'subject-ev4');

        $this->signIn('subject-ev4', 'New Name', 'taken-over@example.test', claims: ['email_verified' => false])->assertForbidden();

        $this->assertGuest();
        $user->refresh();
        $this->assertSame('Old Name', $user->name);
        $this->assertSame('old@example.test', $user->email);
    }

    public function test_refusing_an_unverified_email_can_be_turned_off(): void
    {
        config(['bherila-auth.oauth_login.refuse_unverified_email' => false]);

        $this->signIn('subject-ev5', 'Person', 'person@example.test', claims: ['email_verified' => false])->assertRedirect('/');

        $this->assertAuthenticatedAs(User::query()->sole());
        $this->assertFalse(TestLoginController::$identities[0]->emailVerified);
    }

    /** @return array<string, array{array<string, mixed>}> identity claims => refused under strict proof */
    public static function unprovenEmailClaims(): array
    {
        return [
            'no claim' => [[]],
            'string true' => [['email_verified' => 'true']],
            'string true in another case and spacing' => [['email_verified' => ' TRUE ']],
            'boolean false' => [['email_verified' => false]],
            'null' => [['email_verified' => null]],
            'string false' => [['email_verified' => 'false']],
            'one' => [['email_verified' => 1]],
            'something unrecognised' => [['email_verified' => ['yes']]],
        ];
    }

    /** @param  array<string, mixed>  $claims */
    #[DataProvider('unprovenEmailClaims')]
    public function test_required_proof_refuses_every_identity_without_a_true_claim_before_any_write(array $claims): void
    {
        config(['bherila-auth.oauth_login.require_verified_email' => true]);

        $this->signIn('subject-ev7', 'Person', 'person@example.test', claims: $claims)->assertForbidden();

        $this->assertGuest();
        $this->assertSame(0, User::query()->count());
        $this->assertSame([], TestLoginController::$afterSignIn);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AuthAuditLog::EVENT_LOGIN_FAILED, 'auth_method' => 'oauth']);
    }

    public function test_required_proof_applies_even_with_the_lenient_refusal_turned_off(): void
    {
        config([
            'bherila-auth.oauth_login.refuse_unverified_email' => false,
            'bherila-auth.oauth_login.require_verified_email' => true,
        ]);

        $this->signIn('subject-ev8', 'Person', 'person@example.test', claims: ['email_verified' => false])->assertForbidden();
        $this->signIn('subject-ev8', 'Person', 'person@example.test')->assertForbidden();

        $this->assertSame(0, User::query()->count());
    }

    public function test_required_proof_never_refreshes_a_returning_account_from_an_unproven_address(): void
    {
        config(['bherila-auth.oauth_login.require_verified_email' => true]);
        $user = $this->account('Old Name', 'old@example.test', 'subject-ev9');

        $this->signIn('subject-ev9', 'New Name', 'taken-over@example.test')->assertForbidden();

        $this->assertGuest();
        $user->refresh();
        $this->assertSame('Old Name', $user->name);
        $this->assertSame('old@example.test', $user->email);
    }

    public function test_required_proof_admits_only_the_json_boolean_true(): void
    {
        config(['bherila-auth.oauth_login.require_verified_email' => true]);

        $this->signIn('subject-ev10', 'Person', 'person@example.test', claims: ['email_verified' => true])->assertRedirect('/');

        $this->assertAuthenticatedAs(User::query()->sole());
        $this->assertTrue(TestLoginController::$identities[0]->emailVerified);
        $this->assertTrue(TestLoginController::$identities[0]->emailVerifiedNative);
    }

    public function test_a_string_true_claim_is_verified_but_not_native(): void
    {
        $this->signIn('subject-ev11', 'Person', 'person@example.test', claims: ['email_verified' => 'true'])->assertRedirect('/');

        $this->assertTrue(TestLoginController::$identities[0]->emailVerified, 'The lenient reading is unchanged.');
        $this->assertFalse(TestLoginController::$identities[0]->emailVerifiedNative);
    }

    public function test_required_proof_is_off_by_default(): void
    {
        $this->assertFalse(config('bherila-auth.oauth_login.require_verified_email'));
    }

    public function test_an_override_answers_an_unverified_email_refusal(): void
    {
        $this->signIn('subject-ev6', 'Person', 'person@example.test', controller: ExplainsRefusals::class, claims: ['email_verified' => 'false'])
            ->assertRedirect('/login')->assertSessionHas('refused', 'unverified');

        $this->assertGuest();
        $this->assertSame(0, User::query()->count());
    }

    public function test_switcher_uses_only_the_signed_in_accounts_snapshot_and_never_fetches_the_provider(): void
    {
        Route::middleware('web')->get('/switcher', fn (Request $request) => ['switcher' => ProviderApplications::switcher($request)]);
        $apps = [['key' => 'notes', 'name' => 'Notes', 'url' => 'https://notes.example.test/sign-in']];
        $this->withSession([ProviderApplications::SESSION_KEY => $apps])->get('/switcher')->assertExactJson(['switcher' => null]);

        $this->signIn('first', 'Example', 'first@example.test', $apps, claims: ['credential_version' => 3])->assertRedirect('/');
        Http::fake();
        config(['bherila-auth.oauth_client.application_launcher_path' => '/directory/apps']);
        $this->get('/switcher')->assertExactJson(['switcher' => [
            'providerUrl' => 'https://identity.example.test',
            'launcherPath' => '/directory/apps',
            'applications' => $apps,
        ]]);
        $other = User::forceCreate(['name' => 'Other', 'email' => 'other@example.test', 'password' => 'x',
            'oauth_provider' => self::PROVIDER, 'oauth_subject' => 'second']);
        $this->actingAs($other)->get('/switcher')->assertJsonPath('switcher.applications', []);
        // Check the page helper directly. Middleware would end a synthetic view-as first.
        $request = request();
        $request->session()->put(ImpersonationContext::SESSION_KEY, ['id' => 'example']);
        $this->assertNull(ProviderApplications::switcher($request));
        Http::assertNothingSent();
    }

    public function test_opted_in_artwork_is_bounded_and_filtered_to_the_current_session(): void
    {
        Route::middleware('web')->get('/tiles', fn (Request $request, ApplicationArtwork $icons) => ['switcher' => $icons->switcher($request, '/icons')]);
        $apps = array_map(static fn ($i) => ['key' => "client-$i", 'name' => "Client $i", 'url' => "https://app$i.example.test/start"], range(1, 33));
        $apps[1]['url'] = 'https://App2.example.test:443';
        $this->get('/tiles')->assertExactJson(['switcher' => null]);
        $this->signIn('first', 'Example', 'first@example.test', $apps, claims: ['credential_version' => 3])->assertRedirect('/');
        $digest = hash('sha256', 'icon');
        Http::fake(['identity.example.test/api/reconciliation/application-artwork' => Http::response(['artwork' => [
            ['url' => $apps[0]['url'], 'key' => 'first', 'digest' => $digest],
            ['url' => $apps[1]['url'], 'key' => 'second', 'digest' => null],
            ['url' => $apps[2]['url'], 'key' => 'other', 'digest' => '//other.example.test'],
            ['url' => 'https://unlisted.example.test/', 'key' => 'extra', 'digest' => $digest],
        ]])]);
        $expected = [
            $apps[0]['url'] => ['key' => 'first', 'src' => '/icons/'.$digest.'.png'],
            'https://app2.example.test/' => ['key' => 'second'],
        ];
        $this->get('/tiles')->assertJsonPath('switcher.artwork', $expected);
        $this->get('/tiles')->assertJsonPath('switcher.artwork', $expected);
        $this->actingAs(User::forceCreate(['name' => 'Other', 'email' => 'second@example.test', 'password' => 'x',
            'oauth_provider' => self::PROVIDER, 'oauth_subject' => 'second']))->get('/tiles')->assertJsonMissingPath('switcher.artwork');
        Http::assertSentCount(1);
        Http::assertSent(fn ($request) => $request->method() === 'POST' && $request->data() === [
            'urls' => array_column(array_slice($apps, 0, 32), 'url'),
        ]);
    }

    public function test_unavailable_artwork_keeps_the_original_switcher(): void
    {
        $apps = [['key' => 'notes', 'name' => 'Notes', 'url' => 'https://notes.example.test/sign-in']];
        $this->signIn('first', 'Example', 'first@example.test', $apps, claims: ['credential_version' => 3])->assertRedirect('/');
        Http::fake(['*' => Http::response([], 503)]);
        Route::middleware('web')->get('/tiles', fn (Request $request, ApplicationArtwork $icons) => ['switcher' => $icons->switcher($request)]);
        $this->get('/tiles')->assertExactJson(['switcher' => [
            'providerUrl' => 'https://identity.example.test',
            'launcherPath' => '/applications',
            'applications' => $apps,
        ]]);
    }

    public function test_switcher_offers_provider_links_without_a_snapshot_and_hides_for_invalid_configuration(): void
    {
        Route::middleware('web')->get('/switcher', fn (Request $request) => ['switcher' => ProviderApplications::switcher($request)]);
        $this->signIn('first', 'Example', 'first@example.test')->assertRedirect('/');
        config(['bherila-auth.oauth_client.base_url' => 'https://identity.example.test/mounted/']);
        $this->get('/switcher')->assertExactJson(['switcher' => [
            'providerUrl' => 'https://identity.example.test/mounted',
            'launcherPath' => '/applications',
            'applications' => [],
        ]]);
        config(['bherila-auth.oauth_client.application_launcher_path' => '//other.example.test']);
        $this->get('/switcher')->assertExactJson(['switcher' => null]);
        config(['bherila-auth.oauth_client.application_launcher_path' => '/applications', 'bherila-auth.oauth_client.client_id' => null]);
        $this->get('/switcher')->assertExactJson(['switcher' => null]);
    }

    public function test_a_first_sign_in_creates_an_account_bound_to_the_subject(): void
    {
        $response = $this->signIn('subject-1', 'New Person', 'new@example.test', apps: [
            ['key' => 'phr', 'name' => 'Health', 'url' => 'https://phr.example.test'],
        ]);

        $response->assertRedirect('/');
        $user = User::query()->sole();
        $this->assertSame(self::PROVIDER, $user->oauth_provider);
        $this->assertSame('subject-1', $user->oauth_subject);
        $this->assertSame('New Person', $user->name);
        $this->assertSame('new@example.test', $user->email);
        $this->assertNotNull($user->email_verified_at);
        $this->assertAuthenticatedAs($user);
        $this->assertSame([['key' => 'phr', 'name' => 'Health', 'url' => 'https://phr.example.test']], session(ProviderApplications::SESSION_KEY));
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => $user->id, 'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED, 'auth_method' => 'oauth']);
    }

    public function test_a_returning_sign_in_resolves_on_the_subject_and_refreshes_the_profile(): void
    {
        $user = $this->account('Old Name', 'old@example.test', 'subject-2');

        $this->signIn('subject-2', 'New Name', 'new@example.test')->assertRedirect('/');

        $user->refresh();
        $this->assertSame('New Name', $user->name);
        $this->assertSame('new@example.test', $user->email);
        $this->assertAuthenticatedAs($user);
        $this->assertSame(1, User::query()->count());
    }

    public function test_a_matching_address_never_adopts_an_unbound_account(): void
    {
        $unbound = $this->account('Someone', 'shared@example.test');
        Log::spy();

        $this->signIn('attacker-subject', 'Someone', 'shared@example.test')->assertStatus(409);

        $this->assertGuest();
        $unbound->refresh();
        $this->assertNull($unbound->oauth_subject);
        $this->assertSame(1, User::query()->count());
        Log::shouldHaveReceived('warning')->once()->withArgs(function (string $message, array $context) use ($unbound): bool {
            // Row ids only: the address and subject the conflict is about stay out of logs.
            return $context['reason'] === 'email_held_by_another_account'
                && $context['email_held_by'] === $unbound->id
                && $context['subject_bound_to'] === null
                && ! str_contains(json_encode($context), 'shared@example.test')
                && ! str_contains(json_encode($context), 'attacker-subject');
        });
    }

    public function test_a_bound_account_is_not_signed_in_with_an_address_another_account_holds(): void
    {
        $bound = $this->account('Bound', 'bound@example.test', 'subject-3');
        $other = $this->account('Other', 'taken@example.test');

        $this->signIn('subject-3', 'Bound Renamed', 'taken@example.test')->assertStatus(409);

        $this->assertGuest();
        $this->assertSame('Bound', $bound->refresh()->name, 'nothing about the account is written when it is refused');
        $this->assertSame('bound@example.test', $bound->email);
        $this->assertSame('taken@example.test', $other->refresh()->email);
    }

    public function test_an_application_that_owns_the_address_keeps_it_and_skips_the_collision(): void
    {
        config(['bherila-auth.oauth_login.accounts' => KeepsConfirmedAddress::class]);
        $bound = $this->account('Bound', 'confirmed-here@example.test', 'subject-4');
        $this->account('Other', 'provider-address@example.test');

        $this->signIn('subject-4', 'Bound', 'provider-address@example.test')->assertRedirect('/');

        $this->assertAuthenticatedAs($bound);
        $this->assertSame('confirmed-here@example.test', $bound->refresh()->email);
    }

    public function test_subjects_are_compared_exactly(): void
    {
        $this->account('Upper', 'upper@example.test', 'Alice');

        $this->signIn('alice', 'Lower', 'lower@example.test')->assertRedirect('/');

        $this->assertSame(2, User::query()->count());
        $this->assertSame('alice', User::query()->where('email', 'lower@example.test')->sole()->oauth_subject);
    }

    public function test_an_account_the_application_disables_is_refused_without_a_session(): void
    {
        $user = $this->account('Disabled', 'disabled@example.test', 'subject-5');
        $user->forceFill(['is_disabled' => true])->save();

        $this->signIn('subject-5', 'Disabled', 'disabled@example.test')->assertForbidden();

        $this->assertGuest();
        $this->assertNull(session(ProviderApplications::SESSION_KEY));
        $this->assertDatabaseMissing('auth_audit_log', ['user_id' => $user->id, 'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED]);
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => $user->id, 'event' => AuthAuditLog::EVENT_LOGIN_FAILED, 'auth_method' => 'oauth']);
    }

    public function test_an_application_that_never_provisions_refuses_an_unknown_subject_and_writes_nothing(): void
    {
        config(['bherila-auth.oauth_login.accounts' => NeverProvisions::class]);
        $existing = $this->account('Someone', 'someone@example.test');

        $this->signIn('unknown-subject', 'Someone', 'someone@example.test', controller: ExplainsRefusals::class)
            ->assertRedirect('/login');

        $this->assertGuest();
        $this->assertSame(1, User::query()->count());
        $this->assertNull($existing->refresh()->oauth_subject);
        $this->assertSame('unknown', session('refused'));
        $this->assertDatabaseHas('auth_audit_log', ['event' => AuthAuditLog::EVENT_LOGIN_FAILED, 'reason' => 'No local account for provider subject']);
    }

    public function test_an_application_that_never_provisions_still_signs_in_a_linked_account(): void
    {
        config(['bherila-auth.oauth_login.accounts' => NeverProvisions::class]);
        $linked = $this->account('Linked', 'linked@example.test', 'linked-subject');

        $this->signIn('linked-subject', 'Linked', 'linked@example.test')->assertRedirect('/');

        $this->assertAuthenticatedAs($linked);
    }

    public function test_a_disabled_account_can_be_answered_with_the_application_page(): void
    {
        $user = $this->account('Disabled', 'disabled@example.test', 'subject-disabled');
        $user->forceFill(['is_disabled' => true])->save();

        $this->signIn('subject-disabled', 'Disabled', 'disabled@example.test', controller: ExplainsRefusals::class)
            ->assertRedirect('/login');

        $this->assertGuest();
        $this->assertSame('disabled', session('refused'));
    }

    public function test_a_lost_race_adopts_the_winning_row_when_it_asserts_the_same_profile(): void
    {
        $this->raceWith([
            'name' => 'Raced', 'email' => 'raced@example.test', 'password' => 'x',
            'oauth_provider' => self::PROVIDER, 'oauth_subject' => 'raced-subject',
        ]);

        $this->signIn('raced-subject', 'Raced', 'raced@example.test')->assertRedirect('/');

        $winner = User::query()->sole();
        $this->assertAuthenticatedAs($winner);
    }

    public function test_a_row_committed_after_the_address_check_is_adopted_through_the_unique_index(): void
    {
        // Later than the case above: past the locked address read, so this request's own
        // insert is what collides, and the catch path decides.
        $this->raceWith([
            'name' => 'Raced', 'email' => 'raced@example.test', 'password' => 'x',
            'oauth_provider' => self::PROVIDER, 'oauth_subject' => 'raced-subject',
        ], after: 'insert');

        $this->signIn('raced-subject', 'Raced', 'raced@example.test')->assertRedirect('/');

        $this->assertAuthenticatedAs(User::query()->sole());
    }

    public function test_a_lost_race_against_a_different_profile_is_refused(): void
    {
        $this->raceWith([
            'name' => 'Somebody Else', 'email' => 'else@example.test', 'password' => 'x',
            'oauth_provider' => self::PROVIDER, 'oauth_subject' => 'raced-subject',
        ]);

        $this->signIn('raced-subject', 'Raced', 'raced@example.test')->assertStatus(409);

        $this->assertGuest();
        $this->assertSame('Somebody Else', User::query()->sole()->name);
    }

    public function test_a_placeholder_committed_after_the_first_read_is_filled_in(): void
    {
        $this->raceWith([
            'name' => PendingAccount::name('Pending', 'pending-subject'),
            'email' => PendingAccount::email(self::PROVIDER, 'pending-subject'),
            'password' => 'x',
            'oauth_provider' => self::PROVIDER, 'oauth_subject' => 'pending-subject',
        ]);

        $this->signIn('pending-subject', 'Real Name', 'real@example.test')->assertRedirect('/');

        $user = User::query()->sole();
        $this->assertSame('Real Name', $user->name);
        $this->assertSame('real@example.test', $user->email);
        $this->assertAuthenticatedAs($user);
    }

    public function test_an_unverifiable_sign_in_is_undone_with_a_retryable_503_when_enforcement_is_on(): void
    {
        config(['bherila-auth.provider_identity.enabled' => true]);

        // No credential_version in the identity: the login generation cannot be recorded.
        $response = $this->signIn('subject-6', 'Person', 'person@example.test');

        $response->assertStatus(503);
        $this->assertSame('30', $response->headers->get('Retry-After'));
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $this->assertGuest();
        $this->assertSame([], TestLoginController::$afterSignIn, 'nothing is applied to a sign-in that was undone');
    }

    public function test_the_application_hooks_run_after_sign_in_and_choose_the_landing_page(): void
    {
        $this->signIn('subject-7', 'Person', 'person@example.test', controller: LandsOnDashboard::class)
            ->assertRedirect('/dashboard');

        $this->assertSame(['subject-7'], TestLoginController::$afterSignIn);
    }

    public function test_a_same_site_return_page_is_honoured_and_an_off_site_one_is_dropped(): void
    {
        $this->get('/oauth/redirect?redirect='.rawurlencode('/somewhere?x=1'))->assertRedirect();
        $this->assertSame('http://localhost/somewhere?x=1', session('url.intended'));

        $this->flushSession();

        $this->get('/oauth/redirect?redirect='.rawurlencode('https://evil.example/'))->assertRedirect();
        $this->assertNull(session('url.intended'));
    }

    public function test_an_inertia_visit_gets_an_external_location_rather_than_a_redirect(): void
    {
        $response = $this->get('/oauth/redirect', ['X-Inertia' => 'true']);

        $response->assertStatus(409);
        $this->assertStringStartsWith('https://identity.example.test/oauth/authorize?', (string) $response->headers->get('X-Inertia-Location'));
    }

    public function test_signing_out_ends_the_session_here_and_at_the_provider(): void
    {
        $user = $this->account('Person', 'person@example.test', 'subject-8');

        $response = $this->actingAs($user)->post('/logout', [], ['Accept' => '*/*']);

        $response->assertRedirectContains('https://identity.example.test/oauth/end-session');
        $this->assertGuest();
    }

    public static function browserDocuments(): array
    {
        return [
            'ordinary browser' => ['text/html,application/xhtml+xml,*/*;q=0.8'],
            'prefers XHTML' => ['application/xhtml+xml,text/html;q=0.9'],
            'mixed case and parameters' => ['Application/XHTML+XML,Text/HTML;charset=utf-8;q=0.8'],
        ];
    }

    #[DataProvider('browserDocuments')]
    public function test_an_html_form_ends_locally_before_a_fresh_provider_navigation(string $accept): void
    {
        $user = $this->account('Person', 'person@example.test', 'subject-browser');
        $destination = 'https://identity.example.test/oauth/end-session?client_id=test-client&post_logout_redirect_uri=http%3A%2F%2Flocalhost';

        $response = $this->actingAs($user)->withSession(['private' => 'old'])
            ->post('/logout', ['next' => 'https://other.example.test'], [
                'Accept' => $accept, 'Sec-Fetch-Mode' => 'navigate', 'Sec-Fetch-Dest' => 'document',
            ]);

        $this->assertGuest();
        $response->assertSessionMissing('private')->assertOk()
            ->assertHeaderMissing('Location')
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertSee('<meta http-equiv="refresh" content="0;url='.e($destination).'">', false)
            ->assertSee('<a href="'.e($destination).'" rel="nofollow noreferrer">', false)
            ->assertDontSee('other.example.test');
        $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));
    }

    public static function redirectClients(): array
    {
        return [
            'only XHTML' => ['application/xhtml+xml'],
            'HTML refused' => ['text/html;q=0'],
            'HTML refused with wildcard' => ['application/xhtml+xml,text/html;q=0,*/*;q=0.1'],
            'XHTML with wildcard only' => ['application/xhtml+xml,*/*;q=0.8'],
            'JSON preferred by quality' => ['text/html;q=0.8,application/json'],
            'JSON preferred on tie' => ['application/json,text/html'],
            'wildcard client' => ['*/*,text/html;q=0.1'],
        ];
    }

    #[DataProvider('redirectClients')]
    public function test_non_document_clients_and_html_refusals_keep_the_redirect(string $accept): void
    {
        $this->post('/logout', [], ['Accept' => $accept])
            ->assertRedirectContains('https://identity.example.test/oauth/end-session');
    }

    public function test_an_html_sign_out_after_session_expiry_still_reaches_the_provider(): void
    {
        $this->post('/logout', [], ['Accept' => 'text/html'])->assertOk()
            ->assertSee('https://identity.example.test/oauth/end-session?');
    }

    public function test_a_browser_without_a_provider_keeps_the_local_redirect(): void
    {
        config(['bherila-auth.oauth_client.client_id' => '']);
        $this->post('/logout', [], ['Accept' => 'text/html'])->assertRedirect('http://localhost');
    }

    #[DataProvider('browserDocuments')]
    public function test_an_ajax_client_accepting_html_keeps_the_redirect(string $accept): void
    {
        $this->post('/logout', [], ['Accept' => $accept, 'X-Requested-With' => 'XMLHttpRequest'])
            ->assertRedirectContains('https://identity.example.test/oauth/end-session');
    }

    public function test_an_inertia_sign_out_navigates_the_browser_to_the_provider(): void
    {
        $user = $this->account('Person', 'person@example.test', 'subject-9');

        $response = $this->actingAs($user)->post('/logout', [], ['X-Inertia' => 'true', 'Accept' => 'text/html']);

        $response->assertStatus(409);
        $this->assertStringStartsWith('https://identity.example.test/oauth/end-session', (string) $response->headers->get('X-Inertia-Location'));
        $this->assertGuest();
    }

    public function test_a_session_that_never_involved_the_provider_ends_only_here(): void
    {
        TestLoginController::$localOnly = true;
        $user = $this->account('Person', 'person@example.test');

        $response = $this->actingAs($user)->post('/logout', [], ['Accept' => 'text/html']);

        $response->assertRedirect('http://localhost');
        $this->assertGuest();
    }

    public function test_the_provider_recovery_epoch_is_captured_with_the_sign_in_baseline(): void
    {
        $this->account('Person', 'person@example.test', 'subject-ep1');

        $this->signIn('subject-ep1', 'Person', 'person@example.test',
            claims: ['credential_version' => 4, 'recovery_epoch' => 2])->assertRedirect('/');

        $this->assertSame(2, session('bherila_auth.provider_session.epoch'));
        $this->assertSame(2, TestLoginController::$identities[0]->recoveryEpoch);
    }

    public function test_a_malformed_recovery_epoch_refuses_the_sign_in(): void
    {
        $this->account('Person', 'person@example.test', 'subject-ep2');

        $this->signIn('subject-ep2', 'Person', 'person@example.test',
            claims: ['credential_version' => 4, 'recovery_epoch' => 0])->assertStatus(502);

        $this->assertGuest();
    }

    public function test_a_remembered_sign_in_records_its_baseline_for_the_cookie(): void
    {
        $user = $this->account('Person', 'person@example.test', 'subject-rm1');
        $user->forceFill(['remember_token' => 'token-from-before'])->save();

        $this->signIn('subject-rm1', 'Person', 'person@example.test', controller: RemembersSignIn::class,
            claims: ['credential_version' => 4])->assertRedirect('/');

        $token = (string) $user->fresh()->remember_token;
        $this->assertNotSame('token-from-before', $token, 'A token never recorded under this baseline is replaced.');
        $this->assertDatabaseHas('provider_remembered_logins', [
            'user_id' => (string) $user->getKey(),
            'provider' => self::PROVIDER,
            'subject' => 'subject-rm1',
            'generation' => 4,
            'token_hash' => hash('sha256', $token),
        ]);
    }

    public function test_a_provider_navigation_keeps_cookies_cleared_by_the_application(): void
    {
        Route::middleware('web')->post('/cookie-logout', [CookieLogoutController::class, 'logout']);

        $this->post('/cookie-logout', [], ['Accept' => 'text/html'])
            ->assertOk()
            ->assertCookieExpired('remember_device');
    }

    public function test_the_default_logout_response_is_unchanged_for_json_requests(): void
    {
        $user = $this->account('Person', 'person@example.test', 'subject-j0');

        $this->actingAs($user)->postJson('/logout')->assertRedirectContains('https://identity.example.test/oauth/end-session');
    }

    public function test_an_override_can_answer_json_for_both_sign_outs(): void
    {
        Route::middleware('web')->post('/json-logout', [JsonLogoutController::class, 'logout']);

        $user = $this->account('Person', 'person@example.test', 'subject-j1');
        $response = $this->actingAs($user)->postJson('/json-logout')->assertOk();
        $this->assertStringStartsWith('https://identity.example.test/oauth/end-session', (string) $response->json('redirect'));
        $this->assertGuest();

        JsonLogoutController::$localOnly = true;
        $user = $this->account('Other', 'other@example.test');
        $this->actingAs($user)->postJson('/json-logout')->assertOk()->assertExactJson(['redirect' => 'http://localhost']);
        $this->assertGuest();

        $this->actingAs($user)->post('/json-logout')->assertRedirect('http://localhost');
        JsonLogoutController::$localOnly = false;
    }

    private function account(string $name, string $email, ?string $subject = null): User
    {
        $user = new User;
        $user->forceFill([
            'name' => $name,
            'email' => $email,
            'password' => Hash::make('irrelevant'),
            'oauth_provider' => $subject === null ? null : self::PROVIDER,
            'oauth_subject' => $subject,
        ])->save();

        return $user;
    }

    /**
     * @param  list<array{key: string, name: string, url: string}>  $apps
     * @param  class-string<RelyingPartyLoginController>  $controller
     */
    /** @param  array<string, mixed>  $claims  further identity response members, sent as given */
    private function signIn(string $subject, string $name, string $email, array $apps = [], string $controller = TestLoginController::class, array $claims = []): TestResponse
    {
        if ($controller !== TestLoginController::class) {
            Route::middleware('web')->get('/oauth/callback', [$controller, 'callback']);
        }

        Http::fake([
            'identity.example.test/oauth/token' => Http::response(['access_token' => 'token']),
            'identity.example.test/api/oauth/user' => Http::response(array_filter([
                'sub' => $subject,
                'name' => $name,
                'email' => $email,
                'apps' => $apps === [] ? null : $apps,
            ], static fn (mixed $value): bool => $value !== null) + $claims),
        ]);

        $start = $this->get('/oauth/redirect');
        parse_str((string) parse_url((string) $start->headers->get('Location'), PHP_URL_QUERY), $query);

        return $this->get('/oauth/callback?'.http_build_query(['code' => 'code', 'state' => $query['state']]));
    }

    /**
     * A real race needs a second connection, which one in-memory database cannot give. Its
     * two observable effects are reproduced instead: the competing row lands between this
     * request's subject read and its insert, so the insert collides; and having been
     * committed elsewhere, it is still there after this request's rollback.
     *
     * @param  array<string, mixed>  $winner
     */
    private function raceWith(array $winner, string $after = 'subject read'): void
    {
        $winner += ['created_at' => now(), 'updated_at' => now()];

        $raced = false;
        $beforeInsert = $after === 'insert';
        if ($beforeInsert) {
            // Committed just before this request's insert: hook the address read, the last
            // statement before it.
            DB::listen(function (QueryExecuted $query) use (&$raced, $winner): void {
                if ($raced || ! str_starts_with($query->sql, 'select') || ! str_contains($query->sql, '"email" = ?')) {
                    return;
                }

                $raced = true;
                DB::table('users')->insert($winner);
            });
        } else {
            DB::listen(function (QueryExecuted $query) use (&$raced, $winner): void {
                if ($raced || ! str_starts_with($query->sql, 'select') || ! str_contains($query->sql, 'oauth_subject')) {
                    return;
                }

                $raced = true;
                DB::table('users')->insert($winner);
            });
        }

        $survived = false;
        Event::listen(function (TransactionRolledBack $event) use (&$survived, $winner): void {
            if ($survived) {
                return;
            }

            $survived = true;
            DB::table('users')->insert($winner);
        });
    }
}

class TestLoginController extends RelyingPartyLoginController
{
    /** @var list<string> */
    public static array $afterSignIn = [];

    /** @var list<OAuthIdentity> */
    public static array $identities = [];

    public static bool $localOnly = false;

    protected function afterSignIn(Request $request, Authenticatable $account, OAuthIdentity $identity): void
    {
        self::$afterSignIn[] = $identity->subject;
        self::$identities[] = $identity;
    }

    protected function signsOutLocallyOnly(Request $request, ?Authenticatable $user): bool
    {
        return self::$localOnly;
    }
}

class CookieLogoutController extends TestLoginController
{
    protected function logoutResponse(Request $request, RedirectResponse $redirect): Response
    {
        $redirect->withCookie(cookie()->forget('remember_device'));

        return parent::logoutResponse($request, $redirect);
    }
}

class JsonLogoutController extends TestLoginController
{
    protected function logoutResponse(Request $request, RedirectResponse $redirect): Response
    {
        return $request->expectsJson()
            ? response()->json(['redirect' => $redirect->getTargetUrl()])
            : parent::logoutResponse($request, $redirect);
    }
}

class RemembersSignIn extends TestLoginController
{
    protected bool $remember = true;
}

class LandsOnDashboard extends TestLoginController
{
    protected function landingUrl(Request $request, Authenticatable $account): string
    {
        return route('dashboard');
    }
}

/** An application whose users confirm their own address, which the provider then never overwrites. */
class KeepsConfirmedAddress extends RelyingPartyAccounts
{
    public function refreshedAttributes(Model $account, OAuthIdentity $identity): array
    {
        return ['name' => $identity->name];
    }
}

class NeverProvisions extends RelyingPartyAccounts
{
    public function provisionsNewAccounts(): bool
    {
        return false;
    }
}

class ExplainsRefusals extends TestLoginController
{
    protected function unknownIdentityResponse(Request $request, OAuthIdentity $identity): Response
    {
        return redirect('/login')->with('refused', 'unknown');
    }

    protected function disabledAccountResponse(Request $request, Authenticatable $account): Response
    {
        return redirect('/login')->with('refused', 'disabled');
    }

    protected function unverifiedEmailResponse(Request $request, OAuthIdentity $identity): Response
    {
        return redirect('/login')->with('refused', 'unverified');
    }
}
