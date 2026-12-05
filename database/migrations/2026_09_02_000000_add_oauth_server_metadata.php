<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Add only columns that are absent. Passport installations and application
     * migrations vary, so this migration is deliberately safe to publish after
     * an application has already added one of these columns.
     *
     * Every table here is Passport's, so each is altered on Passport's configured connection
     * (`passport.connection`), where Passport creates and reads it.
     */
    public function up(): void
    {
        $passport = Schema::connection($this->passportConnection());
        $this->addColumn($passport, 'oauth_clients', 'dynamically_registered_at', function (Blueprint $table): void {
            $table->timestamp('dynamically_registered_at')->nullable();
        });
        $this->addColumn($passport, 'oauth_clients', 'last_used_at', function (Blueprint $table): void {
            $table->timestamp('last_used_at')->nullable();
        });
        $this->addColumn($passport, 'oauth_clients', 'scopes', function (Blueprint $table): void {
            $table->json('scopes')->nullable();
        });
        $this->addColumn($passport, 'oauth_auth_codes', 'resource_uri', function (Blueprint $table): void {
            $table->text('resource_uri')->nullable();
        });
        $this->addColumn($passport, 'oauth_access_tokens', 'resource_uri', function (Blueprint $table): void {
            $table->text('resource_uri')->nullable();
        });
        $this->addColumn($passport, 'oauth_refresh_tokens', 'resource_uri', function (Blueprint $table): void {
            $table->text('resource_uri')->nullable();
        });
    }

    /**
     * Rollbacks are intentionally a no-op. Because the migration skips columns
     * that an application already owns, a later rollback cannot safely determine
     * which columns it is allowed to remove.
     */
    public function down(): void {}

    /** The connection Passport's models and migrations use; null is the default connection. */
    private function passportConnection(): ?string
    {
        $connection = config('passport.connection');

        return is_string($connection) && $connection !== '' ? $connection : null;
    }

    /** @param  Closure(Blueprint): void  $definition */
    private function addColumn(Builder $schema, string $tableName, string $column, Closure $definition): void
    {
        if (! $schema->hasTable($tableName) || $schema->hasColumn($tableName, $column)) {
            return;
        }

        $schema->table($tableName, $definition);
    }
};
