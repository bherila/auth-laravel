<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Login\ApplicationAccessDenied;
use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\ProviderApplications;
use BWH\Auth\OAuth\Session\ProviderBinding;
use BWH\Auth\OAuth\Session\ProviderIdentityPolicy;
use BWH\Auth\OAuth\Session\ProviderIdentityStatusClient;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Auth\SessionGuard;
use Illuminate\Cache\ArrayLock;
use Illuminate\Cache\ArrayStore;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpKernel\Exception\HttpException;

class ApplicationAccessDeniedTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        config(['app.env' => 'testing', 'cache.default' => 'array',
            'bherila-auth.oauth_client' => [
                'provider' => 'example-provider', 'base_url' => 'https://identity.example.test',
                'client_id' => 'example-client', 'client_secret' => 'example-secret',
                'redirect_uri' => 'https://app.example.test/oauth/callback',
            ],
        ]);
        Http::preventStrayRequests();
        Route::middleware('web')->group(function (): void {
            Route::get('/entry-denied', fn (Request $request, ApplicationAccessDenied $denied) => $denied->respond(
                $request, 'This account cannot open the application.', new ProviderBinding('example-provider', 'denied-subject')));
            Route::get('/record-denied', fn () => abort(403, 'This record is private.'));
        });
    }

    public function test_existing_applications_keep_the_original_denial_until_they_opt_in(): void
    {
        $this->withSession([ProviderApplications::SESSION_KEY => [['key' => 'example']]])
            ->get('/entry-denied')->assertForbidden()->assertSessionHas(ProviderApplications::SESSION_KEY);
        Http::assertNothingSent();
    }

    public function test_browser_denial_opens_only_the_trusted_launcher_and_clears_own_cached_session_state(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $this->withSession([ProviderApplications::SESSION_KEY => [['key' => 'example']],
            'bherila_auth.provider_session' => ['checked_at' => Carbon::now()->getTimestamp(), 'generation' => 7]])
            ->get('/entry-denied?redirect=https%3A%2F%2Fevil.example.test&subject=other-subject')
            ->assertRedirect('https://identity.example.test/applications?access_denied=1')
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertSessionMissing(ProviderApplications::SESSION_KEY)
            ->assertSessionMissing('bherila_auth.provider_session');
        Http::assertNothingSent();
    }

    public function test_inertia_admission_denial_uses_external_location_without_following_a_cross_origin_xhr(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $this->withHeaders(['X-Inertia' => 'true', 'Accept' => 'text/html'])
            ->withSession([ProviderApplications::SESSION_KEY => [['key' => 'example']]])
            ->get('/entry-denied?redirect=https%3A%2F%2Fevil.example.test')
            ->assertStatus(409)->assertHeader('X-Inertia-Location', 'https://identity.example.test/applications?access_denied=1')
            ->assertHeaderMissing('Location')->assertHeader('Cache-Control', 'no-store, private')
            ->assertSessionMissing(ProviderApplications::SESSION_KEY);
        Http::assertNothingSent();
    }

    public function test_json_admission_denial_stays_forbidden_even_with_an_inertia_header(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $this->withHeaders(['X-Inertia' => 'true'])->getJson('/entry-denied')
            ->assertForbidden()->assertJsonPath('message', 'This account cannot open the application.')
            ->assertHeaderMissing('X-Inertia-Location')->assertHeader('Cache-Control', 'no-store, private');
        Http::assertNothingSent();
    }

    public function test_json_and_record_denials_remain_forbidden(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $this->getJson('/entry-denied')->assertForbidden()
            ->assertJsonPath('message', 'This account cannot open the application.')
            ->assertHeader('Cache-Control', 'no-store, private');
        $this->get('/record-denied')->assertForbidden();
        Http::assertNothingSent();
    }

    /** @return array<string, array{bool}> */
    public static function denialRequestTypes(): array
    {
        return ['browser' => [false], 'json' => [true]];
    }

    #[DataProvider('denialRequestTypes')]
    public function test_an_entry_denial_ends_the_previous_local_identity_without_signing_out_the_provider(bool $json): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true]);
        $user = User::query()->create(['name' => 'Previous Synthetic User', 'email' => 'previous@example.test',
            'password' => 'unused', 'remember_token' => 'old-synthetic-remember-token']);
        $guard = Auth::guard();
        $this->assertInstanceOf(SessionGuard::class, $guard);

        $this->withHeaders($json ? ['Accept' => 'application/json'] : []);
        $response = $this->actingAs($user)->withCookie($guard->getRecallerName(), $user->getAuthIdentifier().'|old-synthetic-remember-token|synthetic-password-hash')
            ->withSession([ProviderApplications::SESSION_KEY => [['key' => 'example']],
                'bherila_auth.provider_session' => ['generation' => 7, 'checked_at' => Carbon::now()->getTimestamp()]])
            ->get('/entry-denied');
        if ($json) {
            $response->assertForbidden();
        } else {
            $response->assertRedirect('https://identity.example.test/applications?access_denied=1');
        }
        $response->assertCookieExpired($guard->getRecallerName())->assertSessionMissing(ProviderApplications::SESSION_KEY)
            ->assertSessionMissing('bherila_auth.provider_session');

        $this->assertGuest();
        $this->assertNotSame('old-synthetic-remember-token', $user->fresh()->getRememberToken());
        Http::assertNothingSent();
    }

    public function test_the_launcher_preserves_an_embedded_provider_prefix(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.oauth_client.base_url' => 'https://identity.example.test/auth/',
            'bherila-auth.oauth_client.application_launcher_path' => '/applications']);
        $this->get('/entry-denied')->assertRedirect('https://identity.example.test/auth/applications?access_denied=1');
    }

    public function test_an_unconfigured_provider_stays_forbidden_without_forcing_status_configuration(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.oauth_client.client_id' => null,
            'bherila-auth.provider_identity.enabled' => true]);
        $this->get('/entry-denied')->assertForbidden();
        Http::assertNothingSent();
    }

    public function test_disabled_enforcement_does_not_touch_an_unavailable_status_cache(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.oauth_client.client_secret' => null,
            'bherila-auth.provider_identity.enabled' => false,
            'bherila-auth.provider_identity.cache_store' => 'not-configured']);
        $this->get('/entry-denied')->assertRedirect('https://identity.example.test/applications?access_denied=1');
        Http::assertNothingSent();
    }

    public function test_denial_forgets_only_the_bound_subject_and_client_so_a_new_grant_can_be_rechecked(): void
    {
        $this->freezeTime();

        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.provider_identity.enabled' => true]);
        $key = $this->key('denied-subject');
        $otherSubject = $this->key('other-subject');
        config(['bherila-auth.oauth_client.client_id' => 'other-client']);
        $otherClient = $this->key('denied-subject');
        config(['bherila-auth.oauth_client.client_id' => 'example-client']);
        config(['bherila-auth.oauth_client.provider' => 'other-provider']);
        $otherProvider = $this->key('denied-subject');
        config(['bherila-auth.oauth_client.provider' => 'example-provider']);
        $negative = ['generation' => null, 'epoch' => null, 'checked_at' => Carbon::now()->getTimestamp()];
        foreach ([$key, $otherSubject, $otherClient, $otherProvider] as $entry) {
            Cache::put($entry, $negative, 60);
        }

        $this->get('/entry-denied?subject=other-subject')->assertRedirect();

        $this->assertNull(Cache::get($key));
        $this->assertSame($negative, Cache::get($otherSubject));
        $this->assertSame($negative, Cache::get($otherClient));
        $this->assertSame($negative, Cache::get($otherProvider));
        Http::fake(fn () => Http::response(['contract_version' => 1, 'active' => true,
            'subject' => 'denied-subject', 'credential_version' => 7]));
        $this->assertSame(Carbon::now()->getTimestamp(), app(ProviderIdentityPolicy::class)->verify('denied-subject', 7));
        Http::assertSentCount(1);
    }

    public function test_an_enforced_cache_failure_remains_retryable_instead_of_becoming_a_redirect(): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.provider_identity.enabled' => true,
            'bherila-auth.provider_identity.cache_store' => 'not-configured']);
        $user = User::query()->create(['name' => 'Previous Synthetic User', 'email' => 'previous@example.test', 'password' => 'unused']);
        $this->actingAs($user)->get('/entry-denied')->assertStatus(503);
        $this->assertGuest();
        Http::assertNothingSent();
    }

    public function test_forget_uses_the_same_subject_lock_as_refresh(): void
    {
        $store = new class extends ArrayStore
        {
            public array $locked = [];

            public function lock(mixed $name, mixed $seconds = 0, mixed $owner = null): ArrayLock
            {
                $this->locked[] = [$name, $seconds];

                return parent::lock($name, $seconds, $owner);
            }
        };
        config(['cache.stores.observed' => ['driver' => 'observed'],
            'bherila-auth.provider_identity.cache_store' => 'observed']);
        Cache::extend('observed', fn () => Cache::repository($store));
        app(ProviderIdentityPolicy::class)->forget('denied-subject');
        $this->assertSame([[$this->key('denied-subject').':refresh', 10]], $store->locked);
    }

    public function test_named_servers_cannot_supply_the_application_launcher(): void
    {
        config(['bherila-auth.oauth_client.servers.api' => ['issuer' => 'https://api.example.test',
            'client_id' => 'api-client', 'redirect_uri' => 'https://app.example.test/api/callback']]);
        $this->expectException(HttpException::class);
        app(OAuthClient::class)->forServer('api')->applicationLauncherUrl();
    }

    /** @return array<string, array{string}> */
    public static function invalidLauncherPaths(): array
    {
        return ['absolute' => ['https://evil.example.test'], 'protocol relative' => ['//evil.example.test'],
            'parent' => ['/../'], 'query' => ['/applications?redirect=evil'], 'fragment' => ['/applications#fragment']];
    }

    #[DataProvider('invalidLauncherPaths')]
    public function test_invalid_launcher_paths_are_refused(string $path): void
    {
        config(['bherila-auth.oauth_login.redirect_denied_to_provider' => true,
            'bherila-auth.oauth_client.application_launcher_path' => $path]);
        $this->get('/entry-denied')->assertStatus(503);
    }

    private function key(string $subject): string
    {
        return 'bherila_auth:provider_identity:'.app(ProviderIdentityStatusClient::class)->context().':'.hash('sha256', $subject);
    }
}
