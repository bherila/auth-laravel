<?php

namespace BWH\Auth\Tests\Browser;

use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;
use Symfony\Component\Process\Process;

/** Run explicitly with PHPUnit after installing the browsers in this directory. */
final class PasskeyOffer extends TestCase
{
    private const ORIGIN = 'https://app.example.test';

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('app.url', self::ORIGIN);
        $app['config']->set('bherila-auth.passkeys.offer_after_password_reset', true);
    }

    public function test_the_page_adds_a_passkey_the_package_accepts(): void
    {
        Mail::fake();
        $user = User::query()->create(['name' => 'Synthetic Person', 'email' => 'user@example.test', 'password' => 'unused']);
        $page = $this->postJson(self::ORIGIN.'/api/auth/reset-password', [
            'token' => Password::broker()->createToken($user), 'email' => $user->email,
            'password' => 'new-password-1234', 'password_confirmation' => 'new-password-1234',
        ])->assertOk()->json('redirect');

        // Replay only public response fields. No session cookies leave the PHP test.
        $browser = new Process(['node', 'passkey-offer.mjs'], __DIR__, timeout: 90);
        $browser->setInput(json_encode([
            'page' => $page,
            'html' => $this->get($page)->assertOk()->getContent(),
            'script' => $this->get(self::ORIGIN.'/api/passkeys/offer.js')->assertOk()->getContent(),
            'options' => $this->postJson(self::ORIGIN.'/api/passkeys/register/options')->assertOk()->json(),
        ], JSON_THROW_ON_ERROR));
        $browser->mustRun();

        $this->postJson(self::ORIGIN.'/api/passkeys/register', json_decode($browser->getOutput(), true, flags: JSON_THROW_ON_ERROR))
            ->assertOk()->assertJsonPath('success', true);
        $passkey = PasskeyCredential::query()->sole();
        $this->assertSame($user->id, $passkey->user_id);
        $this->assertStringStartsWith('Chrome on ', $passkey->name);
        $this->get($page)->assertRedirect('/');
    }
}
