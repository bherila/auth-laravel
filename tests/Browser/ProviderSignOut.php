<?php

namespace BWH\Auth\Tests\Browser;

use BWH\Auth\Http\Controllers\RelyingPartyLoginController;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Route;
use Symfony\Component\Process\Process;

/** Run explicitly with PHPUnit after installing the browsers in this directory. */
final class ProviderSignOut extends TestCase
{
    public function test_a_same_origin_form_can_finish_signing_out_at_the_provider(): void
    {
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example',
            'base_url' => 'https://identity.example.test',
            'client_id' => 'example-client',
            'client_secret' => 'example-secret',
            'redirect_uri' => 'https://app.example.test/oauth/callback',
            'end_session_path' => '/oauth/end-session',
        ]]);
        Route::middleware('web')->post('/logout', [BrowserLoginController::class, 'logout']);
        $user = User::query()->create(['name' => 'Example', 'email' => 'user@example.test', 'password' => 'unused']);
        $response = $this->actingAs($user)->post('https://app.example.test/logout', [], ['Accept' => 'application/xhtml+xml,text/html;q=0.9']);

        $this->assertGuest();
        $response->assertOk()->assertHeader('Referrer-Policy', 'no-referrer');
        $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));

        // Replay only public response fields. No session cookies leave the PHP test.
        $browser = new Process(['node', 'sign-out.mjs'], __DIR__);
        $browser->setInput(json_encode([
            'html' => $response->getContent(),
            'referrerPolicy' => $response->headers->get('Referrer-Policy'),
        ], JSON_THROW_ON_ERROR));
        $browser->mustRun();
    }
}

final class BrowserLoginController extends RelyingPartyLoginController {}
