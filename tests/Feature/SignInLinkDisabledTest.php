<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Models\SignInLink;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Route;

/** Break-glass sign-in links are off unless an application turns them on. */
class SignInLinkDisabledTest extends TestCase
{
    public function test_the_command_refuses_and_the_routes_are_absent_by_default(): void
    {
        $this->assertFalse(SignInLinks::enabled());
        $user = User::query()->create(['name' => 'Admin', 'email' => 'admin@example.test', 'password' => 'unused']);

        $exit = Artisan::call('bherila-auth:sign-in-link', ['user' => (string) $user->getKey(), '--reason' => 'Provider outage']);

        $this->assertSame(1, $exit);
        $this->assertStringContainsString('Sign-in links are disabled', Artisan::output());
        $this->assertSame(0, SignInLink::query()->count());
        $this->assertNull(Route::getRoutes()->getByName(SignInLinks::ROUTE_SHOW));
        $this->assertNull(Route::getRoutes()->getByName(SignInLinks::ROUTE_CONSUME));
        $this->get('/api/auth/sign-in-link/'.str_repeat('a', 43))->assertNotFound();
    }
}
