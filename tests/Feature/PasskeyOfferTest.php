<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Services\DefaultAuthUserPolicy;
use BWH\Auth\Services\TwoFactorService;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Vite;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;

/** README, "Offering a passkey after a reset". */
class PasskeyOfferTest extends TestCase
{
    private const PAGE = 'http://localhost/api/passkeys/offer';

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.passkeys.offer_after_password_reset', true);
        $app['config']->set('bherila-auth.password_resets.redirect_after_reset', '/home');
    }

    protected function setUp(): void
    {
        parent::setUp();
        Mail::fake();
    }

    private function user(string $email = 'person@example.test'): User
    {
        return User::create(['name' => 'Synthetic Person', 'email' => $email, 'password' => bcrypt('old-password')]);
    }

    private function resetPassword(User $user): TestResponse
    {
        return $this->postJson('/api/auth/reset-password', [
            'token' => Password::broker()->createToken($user),
            'email' => $user->email,
            'password' => 'new-password-1234',
            'password_confirmation' => 'new-password-1234',
        ])->assertOk();
    }

    private function addPasskey(User $user): void
    {
        PasskeyCredential::create([
            'user_id' => $user->id, 'credential_id' => 'synthetic', 'public_key' => 'synthetic', 'counter' => 0, 'name' => 'Synthetic device',
        ]);
    }

    /** Finish the application's own password check and this package's emailed code, in this session. */
    private function signInWithACode(User $user): TestResponse
    {
        $request = Request::create('/login', 'POST');
        $request->setLaravelSession(app('session.store'));
        $attempt = app(TwoFactorService::class)->startChallenge($user, $request);

        return $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertOk();
    }

    public function test_a_reset_leads_to_the_offer_which_may_add_a_passkey_and_leads_on(): void
    {
        $this->resetPassword($this->user())->assertJson(['signed_in' => true, 'redirect' => self::PAGE]);

        $page = $this->get(self::PAGE)->assertOk()
            ->assertSee('Sign in without a password next time')
            ->assertSee('data-continue="http://localhost/home"', false)
            ->assertSee('<a href="http://localhost/home"', false);
        $this->assertTrue($page->headers->hasCacheControlDirective('no-store'));
        // The person has just chosen the password, so it is not asked for again.
        $this->postJson('/api/passkeys/register/options')->assertOk();
    }

    public function test_the_page_leads_on_once_there_is_a_passkey_or_the_confirmation_ran_out(): void
    {
        $user = $this->user();
        $this->resetPassword($user);

        $this->travel(RequirePasswordConfirmation::timeout() + 1)->seconds();
        $this->get(self::PAGE)->assertRedirect('/home');
        $this->travelBack();
        $this->get(self::PAGE)->assertOk();

        $this->addPasskey($user);
        $this->get(self::PAGE)->assertRedirect('/home');
    }

    public function test_registration_stays_under_the_application_mount_path(): void
    {
        $this->resetPassword($this->user());

        $this->withServerVariables([
            'SCRIPT_NAME' => '/portal/index.php',
            'SCRIPT_FILENAME' => '/var/www/portal/index.php',
        ])->get('http://localhost/portal/api/passkeys/offer')->assertOk()
            ->assertSee('data-options-url="/portal/api/passkeys/register/options"', false)
            ->assertSee('data-register-url="/portal/api/passkeys/register"', false);
    }

    public function test_forcing_https_does_not_make_the_http_offer_a_valid_continuation(): void
    {
        config(['bherila-auth.password_resets.redirect_after_reset' => self::PAGE]);
        url()->forceScheme('https');

        $this->resetPassword($this->user())->assertJsonPath('redirect', 'https://localhost/api/passkeys/offer');
        $this->get(self::PAGE)->assertOk()->assertSee('data-continue="https://localhost"', false);
    }

    public function test_a_relative_destination_leads_to_the_same_page_before_and_after_the_offer_closes(): void
    {
        config(['bherila-auth.password_resets.redirect_after_reset' => 'dashboard']);
        $user = $this->user();
        $this->resetPassword($user);

        $this->get(self::PAGE)->assertOk()
            ->assertSee('data-continue="http://localhost/dashboard"', false)
            ->assertSee('<a href="http://localhost/dashboard"', false);
        $this->addPasskey($user);
        $this->get(self::PAGE)->assertRedirect('/dashboard');
    }

    public function test_the_offer_cannot_be_its_own_intended_destination(): void
    {
        config(['bherila-auth.password_resets.sign_in_after_reset' => false]);
        $user = $this->user();
        $this->resetPassword($user);
        session(['url.intended' => self::PAGE.'/?from=login']);

        $this->signInWithACode($user)->assertJsonPath('redirect', self::PAGE);
        $this->get(self::PAGE)->assertOk()->assertSee('data-continue="http://localhost/home"', false);
        $this->addPasskey($user);
        $this->get(self::PAGE)->assertRedirect('/home');
    }

    public function test_even_the_configured_fallback_cannot_redirect_back_to_the_offer(): void
    {
        config(['bherila-auth.password_resets.redirect_after_reset' => '/api/passkeys/offer']);
        $this->resetPassword($this->user());
        $this->get(self::PAGE)->assertOk()->assertSee('<a href="http://localhost"', false);
        $this->travel(RequirePasswordConfirmation::timeout())->seconds();
        $this->get(self::PAGE)->assertRedirect('/');
    }

    public function test_the_reset_deadline_still_applies_with_a_fresh_or_optional_confirmation(): void
    {
        config(['bherila-auth.password_resets.sign_in_after_reset' => false]);
        $user = $this->user();
        $this->resetPassword($user);
        session(['url.intended' => '/reports/7']);
        $this->signInWithACode($user)->assertJsonPath('redirect', self::PAGE);

        $this->travel(RequirePasswordConfirmation::timeout())->seconds();
        session(['auth.password_confirmed_at' => now()->getTimestamp()]);
        $this->get(self::PAGE)->assertRedirect('/reports/7');

        config(['bherila-auth.passkeys.require_password_confirmation' => false]);
        $this->get(self::PAGE)->assertRedirect('/reports/7');
    }

    public function test_someone_with_a_passkey_goes_straight_on(): void
    {
        $user = $this->user();
        $this->addPasskey($user);

        $this->resetPassword($user)->assertJson(['signed_in' => true, 'redirect' => '/home']);
        $this->assertFalse(session()->has('auth.password_confirmed_at'));
    }

    public function test_an_account_that_may_not_sign_in_with_a_passkey_goes_straight_on(): void
    {
        $this->app->bind(AuthUserPolicy::class, fn () => new class extends DefaultAuthUserPolicy
        {
            public function canPasskeyLogin(Authenticatable $user, Request $request): bool
            {
                return false;
            }
        });

        $this->resetPassword($this->user())->assertJson(['signed_in' => true, 'redirect' => '/home']);
    }

    public function test_the_offer_closes_when_the_account_may_no_longer_hold_a_local_credential(): void
    {
        $this->resetPassword($this->user());
        $this->app->bind(LocalCredentialPolicy::class, fn () => new class implements LocalCredentialPolicy
        {
            public function mayUseLocalCredentials(Authenticatable $user, Request $request): bool
            {
                return false;
            }
        });

        $this->get(self::PAGE)->assertRedirect('/home');
    }

    public function test_a_reset_that_signs_nobody_in_offers_only_after_the_second_factor(): void
    {
        config(['bherila-auth.password_resets.sign_in_after_reset' => false]);
        $user = $this->user();

        $this->resetPassword($user)->assertJson(['signed_in' => false, 'redirect' => '/login']);
        $this->assertGuest();
        $this->getJson(self::PAGE)->assertUnauthorized();
        $this->postJson('/api/passkeys/register/options')->assertUnauthorized();

        session(['url.intended' => 'http://localhost/reports/7']);
        $this->signInWithACode($user)->assertJsonPath('redirect', self::PAGE);
        $this->get(self::PAGE)->assertOk()->assertSee('data-continue="http://localhost/reports/7"', false);
        $this->postJson('/api/passkeys/register/options')->assertOk();
    }

    public function test_another_account_signing_in_to_the_session_is_offered_nothing(): void
    {
        config(['bherila-auth.password_resets.sign_in_after_reset' => false]);
        $this->resetPassword($this->user());

        $this->signInWithACode($this->user('other@example.test'))->assertJsonPath('redirect', '/');
        $this->get(self::PAGE)->assertRedirect('/home');
        $this->postJson('/api/passkeys/register/options')->assertStatus(423);
    }

    public function test_an_old_reset_or_an_ordinary_sign_in_offers_nothing(): void
    {
        config(['bherila-auth.password_resets.sign_in_after_reset' => false]);
        $user = $this->user();
        $this->signInWithACode($user)->assertJsonPath('redirect', '/');
        $this->app['auth']->guard()->logout();

        $this->resetPassword($user);
        $this->travel(RequirePasswordConfirmation::timeout())->seconds();
        $this->signInWithACode($user)->assertJsonPath('redirect', '/');
        $this->postJson('/api/passkeys/register/options')->assertStatus(423);
    }

    public function test_a_missing_passkey_table_does_not_fail_the_reset(): void
    {
        Schema::drop('auth_passkeys');

        $this->resetPassword($this->user())->assertJson(['signed_in' => true, 'redirect' => '/home']);
        $this->assertAuthenticated();
    }

    public function test_the_script_is_served_as_a_file_of_its_own_with_the_applications_nonce(): void
    {
        app(Vite::class)->useCspNonce('synthetic-nonce');
        $this->resetPassword($this->user());
        $page = $this->get(self::PAGE)->assertOk()->getContent();

        $this->assertSame(1, preg_match('#<script src="(http://localhost/api/passkeys/offer\.js\?v=[0-9a-f]{12})"\s+nonce="synthetic-nonce"\s*></script>#', $page, $script));
        $this->get($script[1])->assertOk()
            ->assertHeader('Content-Type', 'text/javascript; charset=utf-8')
            ->assertSee("getElementById('passkey-offer')", false);
    }
}
