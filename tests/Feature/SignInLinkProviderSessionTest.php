<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Http\Controllers\RelyingPartyLoginController;
use BWH\Auth\Http\Middleware\EndExpiredSignInLinkSessions;
use BWH\Auth\Http\Middleware\RequireActiveProviderSession;
use BWH\Auth\Models\SignInLink;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\SignInLinks\SignInLinkSession;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

/**
 * A break-glass session for a provider-bound account keeps working while the identity provider
 * is unreachable, and only while it lasts; ordinary sessions are checked exactly as before.
 */
class SignInLinkProviderSessionTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('app.url', 'https://app.example.test');
        $app['config']->set('bherila-auth.sign_in_links.enabled', true);
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();

        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider')->nullable();
            $table->string('oauth_subject')->nullable();
        });
    }

    protected function setUp(): void
    {
        parent::setUp();

        config(['bherila-auth.oauth_client' => [
            'provider' => 'example-provider',
            'base_url' => 'https://identity.example.test',
            'client_id' => 'example-client',
            'client_secret' => 'example-secret',
            'redirect_uri' => 'https://app.example.test/oauth/callback',
            'token_path' => '/oauth/token',
            'identity_path' => '/api/oauth/user',
            'end_session_path' => '/oauth/end-session',
        ]]);
        config(['bherila-auth.provider_identity.enabled' => true]);
        $this->travelTo(Carbon::parse('2026-12-01T12:00:00Z'));

        // The provider is down.
        Http::fake(['*' => Http::failedConnection()]);

        Route::middleware(['web', 'auth', RequireActiveProviderSession::class])->group(function (): void {
            Route::get('/private', fn () => 'ok');
            Route::post('/private', fn () => 'written');
        });
        Route::middleware('web')->post('/logout', [SignInLinkLoginController::class, 'logout'])->name('logout');
    }

    private function boundUser(): User
    {
        return User::query()->create([
            'name' => 'Admin', 'email' => 'admin@example.test', 'password' => 'unused',
            'oauth_provider' => 'example-provider', 'oauth_subject' => 'subject-example',
        ]);
    }

    private function signInWithLink(User $user): SignInLink
    {
        $issued = $this->app->make(SignInLinks::class)->issue($user, 'Provider outage', 10, 'operator');
        $token = substr($issued->url(), strrpos($issued->url(), '/') + 1);

        $this->post('/api/auth/sign-in-link/'.$token)->assertRedirect();
        $this->assertAuthenticatedAs($user);

        return $issued->link;
    }

    public function test_a_break_glass_session_passes_the_provider_gate_while_the_provider_is_down(): void
    {
        $user = $this->boundUser();
        $this->signInWithLink($user);

        $this->get('/private')->assertOk()->assertSee('ok');
        $this->post('/private')->assertOk()->assertSee('written');

        $this->assertAuthenticatedAs($user);
        Http::assertNothingSent();
    }

    public function test_an_ordinary_session_of_the_same_account_is_still_checked(): void
    {
        $user = $this->boundUser();

        // No provider baseline and no break-glass marker: ended, as before.
        $this->actingAs($user)->getJson('/private')->assertUnauthorized();
        $this->assertGuest();
    }

    public function test_once_its_lifetime_passes_the_provider_gate_checks_it_like_any_other(): void
    {
        $user = $this->boundUser();
        $this->signInWithLink($user);

        $this->travel(61)->minutes();
        $this->getJson('/private')->assertUnauthorized();

        $this->assertGuest();
    }

    public function test_the_gate_alone_ends_an_expired_break_glass_session(): void
    {
        // An application that wires the lifetime middleware nowhere still has the gate.
        $user = $this->boundUser();
        $this->signInWithLink($user);
        $this->travel(61)->minutes();

        $this->withoutMiddleware(EndExpiredSignInLinkSessions::class)
            ->getJson('/private')->assertUnauthorized();
        $this->assertGuest();
    }

    public function test_signing_out_of_a_break_glass_session_stays_local(): void
    {
        $user = $this->boundUser();
        $this->signInWithLink($user);

        $this->post('/logout', [], ['Accept' => 'text/html'])->assertRedirect(url('/'));

        $this->assertGuest();
        Http::assertNothingSent();
    }

    public function test_signing_out_of_an_ordinary_session_still_goes_through_the_provider(): void
    {
        $user = $this->boundUser();

        $this->actingAs($user)->post('/logout', [], ['Accept' => 'text/html'])
            ->assertOk()
            ->assertSee('content="0;url=https://identity.example.test/oauth/end-session?', false);
        $this->assertGuest();
    }

    public function test_the_marker_needs_a_request_with_a_session(): void
    {
        $this->assertFalse(SignInLinkSession::active(Request::create('/'), $this->boundUser()));
    }
}

final class SignInLinkLoginController extends RelyingPartyLoginController {}
