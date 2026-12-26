<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Http\Controllers\RelyingPartyLoginController;
use BWH\Auth\Http\Middleware\EnforceImpersonation;
use BWH\Auth\Http\Middleware\NotImpersonating;
use BWH\Auth\Http\Middleware\RefreshProviderProfile;
use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\SignInLink;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Impersonation\ImpersonationLaunch;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\Session\AuthenticationContext;
use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\Services\WebAuthnService;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Closure;
use Illuminate\Auth\Events\Login;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Http\Middleware\CreateFreshApiToken;
use Laravel\Passport\Passport;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

/** bherila/auth-manager#174: signing in through a provider-issued "view as". */
class ImpersonationTest extends TestCase
{
    private const PROVIDER = 'test-provider';

    private const HANDLE = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefABCDEF';

    private const IMPERSONATION = 'Imp0123456789abcdefghijklmnopqrstuvwxyzAB';

    /** What the provider's identity status endpoint answers next: a JSON body, or an HTTP status. */
    private array|int $statusAnswer = 500;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        // Registered at boot: every route the package ships is loaded.
        $app['config']->set('bherila-auth.audit.routes_enabled', true);
        $app['config']->set('bherila-auth.sign_in_links.enabled', true);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->travelTo(Carbon::parse('2026-12-05T12:00:00Z'));

        Schema::table('users', function (Blueprint $table): void {
            $table->string('oauth_provider', 64)->nullable();
            $table->string('oauth_subject', 191)->nullable();
            $table->unique(['oauth_provider', 'oauth_subject'], 'users_oauth_identity_unique');
        });

        config(['app.env' => 'testing', 'bherila-auth.oauth_client' => [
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
            Route::get('/oauth/redirect', [ViewAsLoginController::class, 'redirect']);
            Route::get('/oauth/callback', [ViewAsLoginController::class, 'callback']);
            Route::get('/oauth/callback-page', [ViewAsPageLoginController::class, 'callback']);
            Route::post('/logout', [ViewAsLoginController::class, 'logout'])->name('logout');
            Route::get('/private', fn () => 'private');
            Route::post('/private', fn () => 'written');
            Route::get('/billing', fn () => 'billing')->middleware(NotImpersonating::class);
            Route::get('/refreshed', fn () => 'refreshed')->middleware(RefreshProviderProfile::class);
        });

        Http::preventStrayRequests();
        Http::fake(['identity.example.test/api/reconciliation/identity-status' => fn () => is_int($this->statusAnswer)
            ? Http::response('', $this->statusAnswer)
            : Http::response($this->statusAnswer)]);
    }

    public function test_the_package_enforces_it_on_the_web_group_even_while_off(): void
    {
        $this->assertFalse(ImpersonationContext::enabled());
        $this->assertContains(EnforceImpersonation::class, $this->app['router']->getMiddlewareGroups()['web']);
    }

    public function test_it_is_off_by_default_at_launch_and_at_callback(): void
    {
        $this->get('/oauth/redirect?impersonation='.self::HANDLE)->assertForbidden();

        // Even an application whose own controller forwarded a handle refuses the answer.
        $this->fakeProvider($this->claims());
        $this->returnFromProvider($this->startOrdinary())->assertForbidden();
        $this->assertGuest();
        $this->assertDatabaseCount('users', 0);
    }

    public function test_the_launch_forwards_the_handle_on_a_new_flow_and_drops_any_return_page(): void
    {
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.oauth_login.reuse_existing_session' => true]);
        $actor = $this->account('Synthetic Support', 'support@example.test', 'actor-subject');

        $response = $this->actingAs($actor)->withSession(['url.intended' => '/private'])
            ->get('/oauth/redirect?impersonation='.self::HANDLE.'&redirect=%2Fprivate')
            ->assertRedirectContains('https://identity.example.test/oauth/authorize?')
            ->assertSessionMissing('url.intended')
            ->assertSessionHas(ImpersonationLaunch::SESSION_KEY);
        $query = $this->queryOf((string) $response->headers->get('Location'));
        $this->assertSame(self::HANDLE, $query['impersonation']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame(hash('sha256', $query['state']), session(ImpersonationLaunch::SESSION_KEY)['state']);
    }

    public function test_a_malformed_handle_is_refused(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);

        $this->get('/oauth/redirect?impersonation=short')->assertForbidden();
        $this->get('/oauth/redirect?impersonation='.str_repeat('a', 40).'%2F')->assertForbidden();
        $this->get('/oauth/redirect?impersonation[]=x')->assertForbidden();
    }

    public function test_a_launched_view_as_signs_in_as_the_target_and_marks_the_session(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->viewAs()->assertRedirect('/');

        $this->assertAuthenticatedAs($target);
        $context = ImpersonationContext::current(request());
        $this->assertNotNull($context);
        $this->assertSame('actor-subject', $context->actorSubject);
        $this->assertSame('Synthetic Support', $context->actorName);
        $this->assertSame(self::IMPERSONATION, $context->id);
        $this->assertSame((string) $target->getKey(), $context->user);
        $this->assertSame(['actor_name' => 'Synthetic Support', 'reason' => 'Reproducing a reported display problem',
            'expires_at' => '2026-12-05T12:15:00Z'], $context->toArray());

        // Never remembered, and the actor's authentication passes no step-up gate as the target.
        $this->assertNull($target->fresh()->remember_token);
        $this->assertNull(session(AuthenticationContext::SESSION_KEY));
        $this->assertSame('impersonation', AuthAuditLog::query()->latest('id')->value('auth_method'));
    }

    public function test_login_listeners_can_tell_a_view_as_from_the_account_holders_own_sign_in(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $seen = [];
        Event::listen(Login::class, static function () use (&$seen): void {
            $seen[] = ImpersonationContext::present(request());
        });

        // A second Http::fake would leave the first matching callback in place.
        $profile = ['sub' => 'target-subject', 'name' => 'Synthetic Member', 'email' => 'member@example.test'];
        Http::fake([
            'identity.example.test/oauth/token' => Http::response(['access_token' => 'token']),
            'identity.example.test/api/oauth/user' => Http::sequence()->push($profile + $this->claims())->push($profile),
        ]);
        $start = $this->get('/oauth/redirect?impersonation='.self::HANDLE);
        $this->returnFromProvider((string) $start->headers->get('Location'))->assertRedirect('/');
        $this->post('/logout', [], ['Accept' => '*/*'])->assertRedirectContains('impersonation='.self::IMPERSONATION);
        $this->returnFromProvider($this->startOrdinary())->assertRedirect('/');

        // A listener that records the account holder's own activity (a last sign-in time, a
        // sign-in location) skips the first and records the second.
        $this->assertSame([true, false], $seen);
    }

    public function test_an_identity_with_act_is_refused_unless_this_application_launched_it(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->fakeProvider($this->claims());

        $this->returnFromProvider($this->startOrdinary())->assertForbidden();

        $this->assertGuest();
        $this->assertDatabaseCount('users', 0);
        $this->assertSame('Impersonation not launched by this application', AuthAuditLog::query()->latest('id')->value('reason'));
    }

    public function test_a_launched_flow_answered_with_an_ordinary_identity_is_refused(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->viewAs(claims: [])->assertForbidden();

        $this->assertGuest();
    }

    public function test_an_expired_or_self_naming_view_as_is_refused(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->viewAs(claims: $this->claims(expiresAt: '2026-12-05T12:00:00Z'))->assertForbidden();
        $this->viewAs(claims: $this->claims(actor: 'target-subject'))->assertForbidden();

        $this->assertGuest();
    }

    public function test_malformed_claims_refuse_the_sign_in(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->viewAs(claims: ['act' => ['sub' => 'actor-subject', 'name' => 'Synthetic Support']])->assertStatus(502);
        $this->viewAs(claims: $this->claims(expiresAt: '2026-12-05 12:15:00'))->assertStatus(502);
        $this->viewAs(claims: ['act' => 'actor-subject', 'impersonation' => $this->claims()['impersonation']])->assertStatus(502);

        $this->assertGuest();
    }

    public function test_it_is_read_only_and_sensitive_routes_are_refused(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->get('/private')->assertOk();
        $this->post('/private')->assertForbidden();
        $this->get('/billing')->assertForbidden();
        // A client can tell this refusal apart and show one plain notice.
        $this->postJson('/private')->assertForbidden()
            ->assertExactJson(['message' => 'Viewing as another person is read-only.', 'code' => ImpersonationContext::READ_ONLY_CODE]);

        config(['bherila-auth.impersonation.read_only' => false]);
        $this->post('/private')->assertOk();
    }

    public function test_an_ordinary_session_is_untouched(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $person = $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->actingAs($person)->post('/private')->assertOk();
        $this->get('/billing')->assertOk();
        $this->assertNull(ImpersonationContext::current(request()));
    }

    public function test_proof_from_an_earlier_login_in_this_browser_does_not_carry_into_a_view_as(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->withSession([
            'auth.password_confirmed_at' => time(),
            RequirePasswordConfirmation::PASSKEY_SESSION_KEY => ['at' => time()],
            AuthenticationContext::SESSION_KEY => ['amr' => ['pwd']],
        ]);

        $this->viewAs()->assertRedirect('/');

        $this->assertNull(session('auth.password_confirmed_at'));
        $this->assertNull(session(RequirePasswordConfirmation::PASSKEY_SESSION_KEY));
        $this->assertNull(session(AuthenticationContext::SESSION_KEY));
        $this->assertNotNull(session(ImpersonationContext::SESSION_KEY));
    }

    public function test_ending_a_view_as_keeps_the_targets_remembered_logins(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $target->forceFill(['remember_token' => 'synthetic-remember-token'])->save();

        $this->viewAs();
        $this->post('/logout');
        $this->assertSame('synthetic-remember-token', $target->fresh()->remember_token);

        $this->viewAs();
        $this->statusAnswers($this->activeStatus());
        $this->travelTo(Carbon::parse('2026-12-05T12:15:00Z'));
        $this->get('/private');
        $this->assertGuest();
        $this->assertSame('synthetic-remember-token', $target->fresh()->remember_token);
    }

    public function test_an_inertia_visit_after_the_deadline_is_told_to_navigate_to_the_provider(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->travelTo(Carbon::parse('2026-12-05T12:15:00Z'));
        $response = $this->get('/private', ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);

        $response->assertStatus(409)->assertHeader('Cache-Control', 'no-store, private');
        $this->assertStringContainsString('impersonation='.self::IMPERSONATION, (string) $response->headers->get('X-Inertia-Location'));
        $this->assertGuest();
    }

    public function test_stop_viewing_as_works_while_the_provider_is_unavailable(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->statusAnswer = 500;
        $this->travel(61)->seconds();
        $this->post('/logout', [], ['Accept' => '*/*'])->assertRedirectContains('impersonation='.self::IMPERSONATION);
        $this->assertGuest();
    }

    public function test_stop_viewing_as_ends_the_session_here_and_the_impersonation_at_the_provider(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $location = (string) $this->post('/logout', [], ['Accept' => '*/*'])->headers->get('Location');

        $this->assertStringStartsWith('https://identity.example.test/oauth/end-session?', $location);
        $this->assertSame(['client_id' => 'test-client', 'impersonation' => self::IMPERSONATION], $this->queryOf($location));
        $this->assertGuest();
        $this->assertNull(session(ImpersonationContext::SESSION_KEY));
        // The sign-out row still names who was really acting.
        $loggedOut = AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_LOGGED_OUT)->sole();
        $this->assertSame('actor-subject', $loggedOut->metadata['impersonation']['actor_subject'] ?? null);
        $this->assertSame(self::IMPERSONATION, $loggedOut->metadata['impersonation']['impersonation_id'] ?? null);
    }

    public function test_a_browser_stops_viewing_as_without_signing_out_the_actor(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->assertBrowserEndsOnlyImpersonation();
    }

    public function test_a_browser_can_stop_viewing_as_after_the_deadline(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();
        $this->travel(16)->minutes();

        $this->assertBrowserEndsOnlyImpersonation();
    }

    private function assertBrowserEndsOnlyImpersonation(): void
    {
        $url = 'https://identity.example.test/oauth/end-session?client_id=test-client&impersonation='.self::IMPERSONATION;
        $this->post('/logout', [], ['Accept' => 'text/html'])->assertOk()
            ->assertSee('content="0;url='.e($url).'"', false)
            ->assertSee('href="'.e($url).'"', false)
            ->assertSee('Stop viewing as')
            ->assertDontSee('post_logout_redirect_uri');
        $this->assertGuest();
        $this->assertNull(session(ImpersonationContext::SESSION_KEY));
    }

    public function test_the_deadline_ends_it(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();
        $this->statusAnswers($this->activeStatus());

        $this->travelTo(Carbon::parse('2026-12-05T12:14:59Z'));
        $this->get('/private')->assertOk();

        $this->travelTo(Carbon::parse('2026-12-05T12:15:00Z'));
        $this->get('/private')->assertRedirectContains('https://identity.example.test/oauth/end-session?')
            ->assertRedirectContains('impersonation='.self::IMPERSONATION);
        $this->assertGuest();
    }

    public function test_a_json_request_past_the_deadline_gets_a_401(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->travel(16)->minutes();
        $response = $this->getJson('/private')->assertUnauthorized()
            ->assertJsonPath('code', ImpersonationContext::ENDED_CODE)
            ->assertJsonPath('message', 'Viewing as another person has ended.');
        $this->assertGuest();

        // Where the browser goes next: the provider's end-session URL for this impersonation, not
        // a sign-in page, which would sign the actor in as themselves.
        $redirect = (string) $response->json('redirect');
        $this->assertStringStartsWith('https://identity.example.test/oauth/end-session?', $redirect);
        $this->assertSame(self::IMPERSONATION, $this->queryOf($redirect)['impersonation'] ?? null);
    }

    public function test_turning_it_off_ends_running_sessions(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        config(['bherila-auth.impersonation.enabled' => false]);
        $this->get('/private')->assertRedirectContains('https://identity.example.test/oauth/end-session?');
        $this->assertGuest();
    }

    public function test_the_provider_is_asked_about_both_people_and_its_answer_is_followed(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        // Within the interval nothing is asked.
        $this->statusAnswers($this->activeStatus(expiresAt: '2026-12-05T12:10:00Z'));
        $this->travel(59)->seconds();
        $this->get('/private')->assertOk();
        Http::assertNotSent(fn (HttpRequest $request): bool => str_ends_with($request->url(), '/identity-status'));

        // Past it, both are checked, and an earlier deadline from the provider is adopted.
        $this->travel(1)->seconds();
        $this->get('/private')->assertOk();
        Http::assertSent(fn (HttpRequest $request): bool => str_ends_with($request->url(), '/api/reconciliation/identity-status')
            && $request['subject'] === 'target-subject' && $request['impersonation'] === self::IMPERSONATION);
        $this->assertSame(Carbon::parse('2026-12-05T12:10:00Z')->getTimestamp(), ImpersonationContext::current(request())->expiresAt);

        // The provider says it has ended (target disabled, impersonation revoked, ...): it ends here.
        $this->statusAnswers(['contract_version' => 1, 'active' => false]);
        $this->travel(61)->seconds();
        $this->get('/private')->assertRedirectContains('https://identity.example.test/oauth/end-session?');
        $this->assertGuest();
    }

    public function test_an_answer_naming_another_actor_or_no_impersonation_is_not_active(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $status = $this->activeStatus();
        $status['impersonation']['actor']['subject'] = 'someone-else';
        $this->statusAnswers($status);
        $this->travel(61)->seconds();
        $this->get('/private')->assertRedirectContains('https://identity.example.test/oauth/end-session?');
        $this->assertGuest();

        $this->viewAs();
        $status = $this->activeStatus();
        unset($status['impersonation']);
        $this->statusAnswers($status);
        $this->travel(61)->seconds();
        // A provider that cannot vouch for it is unavailable, never active.
        $this->get('/private')->assertStatus(503);
        $this->assertNotNull(ImpersonationContext::current(request()));
    }

    public function test_an_unavailable_provider_serves_nothing_but_keeps_the_session_until_its_deadline(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->statusAnswer = 500;
        $this->travel(61)->seconds();
        $this->get('/private')->assertStatus(503)->assertHeader('Retry-After', '30');
        $this->assertAuthenticatedAs($target);
    }

    public function test_the_status_client_reads_the_impersonation(): void
    {
        $this->statusAnswers($this->activeStatus());

        $status = app(ProviderIdentityStatusClient::class)->impersonationStatus('target-subject', self::IMPERSONATION);

        $this->assertNotNull($status);
        $this->assertSame('actor-subject', $status->actorSubject);
        $this->assertSame(4, $status->actorCredentialVersion);
        $this->assertSame(Carbon::parse('2026-12-05T12:15:00Z')->getTimestamp(), $status->expiresAt);

        $this->statusAnswers(['contract_version' => 1, 'active' => false]);
        $this->assertNull(app(ProviderIdentityStatusClient::class)->impersonationStatus('target-subject', self::IMPERSONATION));
    }

    public function test_the_packages_own_sensitive_routes_are_refused_even_to_read(): void
    {
        $router = $this->app['router'];
        $sensitive = [
            'GET api/passkeys', 'POST api/passkeys/register/options', 'POST api/passkeys/register',
            'DELETE api/passkeys/{id}', 'POST api/passkeys/confirm/options', 'POST api/passkeys/confirm',
            'POST api/change-password', 'POST api/auth/confirm-password',
            'GET api/auth/audit-log', 'POST api/auth/audit-log/{id}/suspicious', 'GET api/auth/audit-log/all',
            'GET api/auth/sign-in-link/{token}', 'POST api/auth/sign-in-link/{token}',
            'GET api/auth/two-factor/confirm/{token}', 'POST api/auth/two-factor/confirm/{token}',
        ];
        foreach ($sensitive as $route) {
            [$method, $uri] = explode(' ', $route, 2);
            $match = collect($router->getRoutes()->get($method))->first(fn ($candidate) => $candidate->uri() === $uri);
            $this->assertNotNull($match, $route);
            $this->assertContains(NotImpersonating::class, $match->gatherMiddleware(), $route);
        }

        config(['bherila-auth.impersonation.enabled' => true]);
        $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        // A read passes the read-only rule; these are refused all the same.
        $this->getJson('/api/passkeys')->assertForbidden();
        $this->getJson('/api/auth/audit-log')->assertForbidden();
        // Approving a sign-in from the emailed link is refused before the link is even read.
        $this->getJson('/api/auth/two-factor/confirm/'.str_repeat('a', 64))->assertForbidden();
    }

    public function test_no_credential_is_created_as_the_target_even_with_read_only_off(): void
    {
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.impersonation.read_only' => false]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $this->viewAs();

        $this->postJson('/api/passkeys/register/options')->assertForbidden();
        $this->postJson('/api/change-password', ['current_password' => 'irrelevant', 'password' => 'Another-Password-1', 'password_confirmation' => 'Another-Password-1'])
            ->assertForbidden();
        $this->assertTrue(Hash::check('irrelevant', $target->fresh()->password));

        // In the code path too, for an application calling the service from its own controller.
        $this->expectViewAsRefusal(fn () => app(WebAuthnService::class)->generateRegistrationOptions($target, request()));
        $this->expectViewAsRefusal(fn () => app(WebAuthnService::class)->verifyRegistrationResponse($target, request(), [], 'Passkey'));
        $this->expectViewAsRefusal(fn () => ImpersonationContext::refuseCredentialIssuance());
    }

    public function test_listed_abilities_are_denied_while_viewing_as(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        Gate::define('owner-only', fn () => true);
        Gate::define('ordinary', fn () => true);

        $this->actingAs($target);
        config(['bherila-auth.impersonation.denied_abilities' => ['owner-only']]);
        $this->assertTrue(Gate::allows('owner-only'));

        $this->viewAs();
        $this->assertTrue(Gate::allows('ordinary'));
        $this->assertFalse(Gate::allows('owner-only'));
        $this->assertFalse(Gate::forUser($target)->allows('owner-only'));

        // Opt-in: with nothing listed, nothing is denied.
        config(['bherila-auth.impersonation.denied_abilities' => []]);
        $this->assertTrue(Gate::allows('owner-only'));
    }

    public function test_audit_rows_name_the_actor(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->assertNull(ImpersonationContext::actor());
        $this->viewAs();

        $actor = ['actor_subject' => 'actor-subject', 'actor_name' => 'Synthetic Support', 'impersonation_id' => self::IMPERSONATION];
        $this->assertSame($actor, ImpersonationContext::actor(request()));
        $this->assertSame($actor, ImpersonationContext::actor());
        $row = AuthAuditLog::query()->latest('id')->first();
        $this->assertSame((int) $target->getKey(), (int) $row->user_id);
        $this->assertSame('impersonation', $row->auth_method);
        $this->assertSame($actor, $row->metadata['impersonation']);

        // Existing metadata is kept beside it.
        $this->app->make(AuthAuditLogger::class)
            ->passkeyLoginFailed(request(), $target, 'credential-example', 'Synthetic failure');
        $row = AuthAuditLog::query()->latest('id')->first();
        $this->assertSame(['credential_id' => 'credential-example', 'impersonation' => $actor], $row->metadata);

        // An ordinary sign-in, in a later request, names nobody.
        $this->post('/logout');
        $later = Request::create('/');
        $later->setLaravelSession($this->app['session.store']);
        $this->app->make(AuthAuditLogger::class)->loginSucceeded($later, $target, 'oauth');
        $this->assertNull(AuthAuditLog::query()->latest('id')->value('metadata'));
    }

    public function test_the_banner_payload_names_the_actor_reason_deadline_and_sign_out(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->actingAs($target)->get('/private');
        $this->assertNull(ImpersonationContext::banner(request()));

        $this->viewAs();
        $this->assertSame([
            'actor_name' => 'Synthetic Support',
            'reason' => 'Reproducing a reported display problem',
            'expires_at' => '2026-12-05T12:15:00Z',
            'user_name' => 'Synthetic Member',
            'read_only' => true,
            'sign_out_url' => '/logout',
            'sign_out_method' => 'POST',
        ], ImpersonationContext::banner(request()));
        $this->assertSame('/account/sign-out', ImpersonationContext::banner(request(), '/account/sign-out')['sign_out_url']);
    }

    public function test_no_password_reset_or_sign_in_link_is_issued_while_viewing_as(): void
    {
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.impersonation.read_only' => false]);
        Mail::fake();
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $other = $this->account('Synthetic Other', 'other@example.test', 'other-subject');
        $resetToken = Password::broker()->createToken($target);
        $this->viewAs();

        $this->postJson('/api/auth/forgot-password', ['email' => 'other@example.test'])->assertForbidden();
        $this->postJson('/api/auth/reset-password', [
            'token' => $resetToken, 'email' => 'member@example.test',
            'password' => 'Another-Password-1', 'password_confirmation' => 'Another-Password-1',
        ])->assertForbidden();
        $this->assertTrue(Hash::check('irrelevant', $target->fresh()->password));
        $this->assertSame(1, DB::table('password_reset_tokens')->count(), 'Only the token made before the view-as.');
        Mail::assertNothingOutgoing();

        // An application offering sign-in links from a page: none for anybody, as the actor.
        $this->expectViewAsRefusal(fn () => app(SignInLinks::class)->issue($other, 'Synthetic reason', 15, 'page'));
        $this->assertSame(0, SignInLink::query()->count());
    }

    public function test_no_transient_api_token_cookie_is_handed_to_a_view_as(): void
    {
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.impersonation.read_only' => false]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        // The usual place, around everything in the group, and inside it on one route.
        $this->app['router']->prependMiddlewareToGroup('web', CreateFreshApiToken::class);
        Route::middleware(['web', CreateFreshApiToken::class])->get('/inner', fn () => 'inner');

        // An ordinary session gets one, so the setup works.
        $this->actingAs($target)->get('/private')->assertOk()->assertCookieNotExpired(Passport::cookie());
        $this->post('/logout');

        // Nor on the callback that starts it, which arrives with no marker yet: the usual
        // redirect, and a callback that answers with a page.
        $this->viewAs()->assertRedirect('/')->assertCookieExpired(Passport::cookie());
        $this->post('/logout');
        $this->fakeProvider($this->claims());
        $start = $this->get('/oauth/redirect?impersonation='.self::HANDLE);
        $this->get('/oauth/callback-page?'.http_build_query(['code' => 'code', 'state' => $this->queryOf((string) $start->headers->get('Location'))['state']]))
            ->assertOk()->assertSee('landed')->assertCookieExpired(Passport::cookie());
        $this->assertNotNull(session(ImpersonationContext::SESSION_KEY));

        $this->get('/private')->assertOk()->assertCookieExpired(Passport::cookie());
        $this->get('/inner')->assertOk()->assertCookieExpired(Passport::cookie());
        $this->assertCount(1, array_filter($this->get('/inner')->headers->getCookies(),
            fn ($cookie): bool => $cookie->getName() === Passport::cookie()));
        // Nor on a refusal: the provider cannot be reached, so the page is a 503.
        $this->travel(61)->seconds();
        $this->get('/private')->assertServiceUnavailable()->assertHeader('Retry-After', '30')
            ->assertCookieExpired(Passport::cookie());
    }

    public function test_audit_rows_name_the_actor_in_their_own_column(): void
    {
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.audit.admin_ability' => 'audit-admin']);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        $admin = $this->account('Synthetic Admin', 'admin@example.test', 'admin-subject');
        Gate::define('audit-admin', fn (User $user): bool => $user->is($admin));
        $actor = ['actor_subject' => 'actor-subject', 'actor_name' => 'Synthetic Support', 'impersonation_id' => self::IMPERSONATION];
        // Written before the column existed: the actor is in the metadata only.
        AuthAuditLog::query()->forceCreate([
            'user_id' => $target->getKey(), 'event' => AuthAuditLog::EVENT_PASSWORD_CHANGED, 'succeeded' => true,
            'metadata' => ['impersonation' => $actor], 'created_at' => Carbon::now()->subDay(), 'updated_at' => Carbon::now()->subDay(),
        ]);
        // And another actor's, which the filter leaves out.
        AuthAuditLog::query()->forceCreate([
            'user_id' => $target->getKey(), 'event' => AuthAuditLog::EVENT_PASSWORD_CHANGED, 'succeeded' => true,
            'metadata' => ['impersonation' => ['actor_subject' => 'someone-else'] + $actor], 'created_at' => Carbon::now()->subDay(),
        ]);

        $this->viewAs();
        $signIn = AuthAuditLog::query()->latest('id')->first();
        $this->assertSame('actor-subject', $signIn->acting_subject);
        $this->assertSame((int) $target->getKey(), (int) $signIn->user_id);
        $this->assertNull($signIn->acting_user_id);

        // A row with no HTTP request of its own, written while serving the view-as.
        app(SignInLinks::class)->revoke($target);
        $this->app->make(AuthAuditLogger::class)->signInLinksRevoked($target, 0, 'page');
        $revoked = AuthAuditLog::query()->latest('id')->first();
        $this->assertSame(AuthAuditLog::EVENT_SIGN_IN_LINKS_REVOKED, $revoked->event);
        $this->assertSame('actor-subject', $revoked->acting_subject);
        $this->assertSame(['revoked' => 0, 'revoked_by' => 'page', 'impersonation' => $actor], $revoked->metadata);

        $this->post('/logout');
        $this->assertSame('actor-subject', AuthAuditLog::query()->latest('id')->value('acting_subject'));

        // An ordinary session names nobody, and an administrator finds what the actor did.
        $this->actingAs($admin)->get('/private');
        $this->app->make(AuthAuditLogger::class)->loginSucceeded(request(), $admin, 'oauth');
        $this->assertNull(AuthAuditLog::query()->latest('id')->value('acting_subject'));
        $rows = $this->getJson('/api/auth/audit-log/all?acting_subject=actor-subject')->assertOk()->json('data');
        // Rows written in the same second come in no set order.
        $this->assertEqualsCanonicalizing([AuthAuditLog::EVENT_LOGGED_OUT, AuthAuditLog::EVENT_SIGN_IN_LINKS_REVOKED, AuthAuditLog::EVENT_LOGIN_SUCCEEDED, AuthAuditLog::EVENT_PASSWORD_CHANGED],
            array_column($rows, 'event'));
        $this->assertSame(AuthAuditLog::EVENT_PASSWORD_CHANGED, end($rows)['event'], 'The earlier, metadata-only row comes last.');
    }

    public function test_the_blade_banner_shows_who_views_as_whom_with_a_way_out(): void
    {
        config(['bherila-auth.impersonation.enabled' => true]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');

        $this->actingAs($target)->get('/private');
        $this->assertSame('', trim(view('bherila-auth::view-as-banner')->render()));
        $this->post('/logout');

        $this->viewAs(['impersonation' => [
            'id' => self::IMPERSONATION, 'expires_at' => '2026-12-05T12:15:00Z', 'reason' => 'Checking <b>layout</b> & "totals"',
        ]] + $this->claims());
        $this->get('/private')->assertOk();
        $html = view('bherila-auth::view-as-banner')->render();

        $this->assertStringContainsString('<strong>You&#039;re viewing as Synthetic Member.</strong>', $html);
        $this->assertStringContainsString('Read-only: nothing you do here is saved or sent.', $html);
        $this->assertStringContainsString('Opened by Synthetic Support', $html);
        $this->assertStringContainsString('Ends at <time datetime="2026-12-05T12:15:00Z">2026-12-05 12:15 UTC</time>', $html);
        $this->assertStringContainsString('Reason: Checking &lt;b&gt;layout&lt;/b&gt; &amp; &quot;totals&quot;', $html);
        $this->assertStringNotContainsString('<b>layout</b>', $html);
        // Not sticky unless asked; the countdown script carries the page's CSP nonce when given one.
        $this->assertStringContainsString('class="bherila-auth-view-as"', $html);
        $sticky = view('bherila-auth::view-as-banner', ['sticky' => true])->render();
        $this->assertStringContainsString('class="bherila-auth-view-as bherila-auth-view-as--sticky"', $sticky);
        $this->assertStringNotContainsString('class="bherila-auth-view-as"', $sticky);
        $this->assertStringContainsString('<script nonce="synthetic-nonce">',
            view('bherila-auth::view-as-banner', ['cspNonce' => 'synthetic-nonce'])->render());
        // It says read-only only while writes are refused.
        config(['bherila-auth.impersonation.read_only' => false]);
        $this->assertStringNotContainsString('Read-only', view('bherila-auth::view-as-banner')->render());
        config(['bherila-auth.impersonation.read_only' => true]);
        $this->assertStringContainsString('<form method="POST" action="/logout"', $html);
        $this->assertStringContainsString('name="_token" value="'.session()->token().'"', $html);
        $this->assertStringContainsString('Stop viewing as', $html);
        $this->assertStringContainsString('action="/account/sign-out"',
            view('bherila-auth::view-as-banner', ['signOutUrl' => '/account/sign-out'])->render());

        // Its button ends the view-as.
        $this->post('/logout', [], ['Accept' => '*/*'])->assertRedirectContains('https://identity.example.test/oauth/end-session?');
        $this->assertGuest();
    }

    public function test_the_profile_is_not_refreshed_while_viewing_as(): void
    {
        config(['bherila-auth.impersonation.enabled' => true, 'bherila-auth.provider_identity.profile_refresh' => ['enabled' => true, 'interval_seconds' => 60]]);
        $target = $this->account('Synthetic Member', 'member@example.test', 'target-subject');
        Http::fake([
            'identity.example.test/oauth/token' => Http::response(['access_token' => 'token']),
            'identity.example.test/api/oauth/user*' => Http::response(['sub' => 'target-subject', 'name' => 'Synthetic Member', 'email' => 'member@example.test', 'credential_version' => 0]
                + $this->claims() + ['profile_refresh' => ['token' => 'synthetic-refresh-credential', 'expires_at' => Carbon::now()->addDay()->getTimestamp()]]),
        ]);
        Http::fake(['identity.example.test/api/reconciliation/identity-profile' => Http::response([
            'contract_version' => 1, 'available' => true, 'subject' => 'target-subject', 'credential_version' => 0,
            'recovery_epoch' => 1, 'name' => 'Renamed Member', 'email' => 'member@example.test', 'email_verified' => true,
        ])]);
        $start = $this->get('/oauth/redirect?impersonation='.self::HANDLE);
        $this->returnFromProvider((string) $start->headers->get('Location'))->assertRedirect('/');
        $this->statusAnswers($this->activeStatus());

        $this->travel(61)->seconds();
        $this->get('/refreshed')->assertOk();

        Http::assertNotSent(fn (HttpRequest $request): bool => str_ends_with($request->url(), '/identity-profile'));
        $this->assertSame('Synthetic Member', $target->fresh()->name);
    }

    private function expectViewAsRefusal(Closure $call): void
    {
        try {
            $call();
            $this->fail('Expected the view-as refusal.');
        } catch (HttpException $refused) {
            $this->assertSame(403, $refused->getStatusCode());
            $this->assertSame('Credentials cannot be created while viewing as another person.', $refused->getMessage());
        }
    }

    private function account(string $name, string $email, string $subject): User
    {
        $user = new User;
        $user->forceFill([
            'name' => $name,
            'email' => $email,
            'password' => Hash::make('irrelevant'),
            'oauth_provider' => self::PROVIDER,
            'oauth_subject' => $subject,
        ])->save();

        return $user;
    }

    /** @return array<string, mixed> */
    private function claims(string $actor = 'actor-subject', string $expiresAt = '2026-12-05T12:15:00Z'): array
    {
        return [
            'act' => ['sub' => $actor, 'name' => 'Synthetic Support'],
            'impersonation' => ['id' => self::IMPERSONATION, 'expires_at' => $expiresAt, 'reason' => 'Reproducing a reported display problem'],
            'apps' => [],
        ];
    }

    /** @return array<string, mixed> */
    private function activeStatus(string $expiresAt = '2026-12-05T12:15:00Z'): array
    {
        return [
            'contract_version' => 1, 'active' => true, 'subject' => 'target-subject', 'credential_version' => 0,
            'impersonation' => ['id' => self::IMPERSONATION, 'expires_at' => $expiresAt, 'actor' => ['subject' => 'actor-subject', 'credential_version' => 4]],
        ];
    }

    /** @param  array<string, mixed>  $status */
    private function statusAnswers(array $status): void
    {
        $this->statusAnswer = $status;
    }

    /** @param  array<string, mixed>  $claims */
    private function fakeProvider(array $claims): void
    {
        Http::fake([
            'identity.example.test/oauth/token' => Http::response(['access_token' => 'token']),
            'identity.example.test/api/oauth/user' => Http::response(['sub' => 'target-subject', 'name' => 'Synthetic Member', 'email' => 'member@example.test'] + $claims),
        ]);
    }

    /** @param  array<string, mixed>|null  $claims */
    private function viewAs(?array $claims = null): TestResponse
    {
        $this->fakeProvider($claims ?? $this->claims());
        $start = $this->get('/oauth/redirect?impersonation='.self::HANDLE);

        return $this->returnFromProvider((string) $start->headers->get('Location'));
    }

    private function startOrdinary(): string
    {
        return (string) $this->get('/oauth/redirect')->headers->get('Location');
    }

    private function returnFromProvider(string $authorizeUrl): TestResponse
    {
        return $this->get('/oauth/callback?'.http_build_query(['code' => 'code', 'state' => $this->queryOf($authorizeUrl)['state']]));
    }

    /** @return array<string, string> */
    private function queryOf(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }
}

class ViewAsLoginController extends RelyingPartyLoginController
{
    protected bool $remember = true;
}

/** A callback that lands on a page rather than a redirect. */
class ViewAsPageLoginController extends ViewAsLoginController
{
    public function callback(Request $request, OAuthClient $oauth): Response
    {
        parent::callback($request, $oauth);

        return response('landed');
    }
}
