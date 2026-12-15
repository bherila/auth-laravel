<?php

namespace BWH\Auth\Tests;

use BWH\Auth\AuthServiceProvider;
use BWH\Auth\Tests\Fixtures\User;
use Illuminate\Foundation\Application;
use Orchestra\Testbench\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    /** Passport 13.14 requires the access row even for an otherwise live refresh token. */
    protected function assertRefreshAfterAccessPurge(\Illuminate\Testing\TestResponse $response): bool
    {
        if (version_compare(\Composer\InstalledVersions::getVersion('laravel/passport'), '13.14.0', '>=')) {
            $response->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

            return false;
        }
        $response->assertOk();

        return true;
    }

    /**
     * @param  Application  $app
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [AuthServiceProvider::class];
    }

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);

        $app['config']->set('auth.providers.users.model', User::class);
        $app['config']->set('bherila-auth.users.model', User::class);
        $app['config']->set('bherila-auth.audit.driver', 'database');
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadLaravelMigrations();
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
    }
}
