<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * The provider subject and credential generation an authorization code, access token
     * or refresh token was issued under. A refresh token also records its owner, so it
     * stays checkable after its expired access token is purged. Nullable: rows
     * issued before this migration have none, and are retired rather than upgraded once
     * provider identity enforcement is enabled. Adds only absent columns, like the
     * OAuth server metadata migration, so it is safe beside application-owned columns.
     * The tables are altered on Passport's configured connection (`passport.connection`),
     * where Passport creates and reads them.
     */
    public function up(): void
    {
        $passport = Schema::connection($this->passportConnection());
        foreach (['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'] as $table) {
            $this->addColumn($passport, $table, 'provider_subject', function (Blueprint $blueprint): void {
                $blueprint->string('provider_subject', 191)->nullable();
            });
            $this->addColumn($passport, $table, 'provider_generation', function (Blueprint $blueprint): void {
                $blueprint->unsignedBigInteger('provider_generation')->nullable();
            });
        }
        $this->addColumn($passport, 'oauth_refresh_tokens', 'provider_user_id', function (Blueprint $blueprint): void {
            // Indexed: revoking an account's credentials looks refresh tokens up by owner.
            $blueprint->string('provider_user_id', 191)->nullable()->index();
        });
    }

    /** Intentionally a no-op, for the same reason as the OAuth server metadata migration. */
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
