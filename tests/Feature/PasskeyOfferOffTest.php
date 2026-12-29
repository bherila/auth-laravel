<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Services\PasskeyOffer;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;

/** As it ships: no page, and a reset answers as it always did. */
class PasskeyOfferOffTest extends TestCase
{
    public function test_nothing_changes_until_it_is_turned_on(): void
    {
        Mail::fake();
        $user = User::create(['name' => 'Synthetic Person', 'email' => 'person@example.test', 'password' => bcrypt('old-password')]);

        $this->postJson('/api/auth/reset-password', [
            'token' => Password::broker()->createToken($user), 'email' => $user->email,
            'password' => 'new-password-1234', 'password_confirmation' => 'new-password-1234',
        ])->assertOk()->assertJson(['signed_in' => true, 'redirect' => '/']);

        $this->assertFalse(session()->has(PasskeyOffer::SESSION_KEY));
        $this->assertFalse(session()->has('auth.password_confirmed_at'));
        $this->postJson('/api/passkeys/register/options')->assertStatus(423);
        $this->get('/api/passkeys/offer')->assertStatus(405);
    }
}
