<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Repairs an application whose Passport tables live on a separate connection
     * (`passport.connection`) and which ran `2026_11_24_000000_add_provider_epoch_columns`
     * as published in v0.32.0. That version altered the OAuth tables on the application
     * connection, so the tables Passport actually reads never received `provider_epoch` and
     * its credentials were issued without a recovery epoch. The migration is recorded as
     * run, so correcting it cannot reach those applications; this one does.
     *
     * Self-contained on purpose: an application that published v0.32.0 keeps that copy of the
     * earlier migration, since publishing does not overwrite an existing file. Adds only absent
     * columns, so it is a no-op wherever the earlier migration already reached the right
     * tables, including every application with no separate Passport connection.
     */
    public function up(): void
    {
        $passport = Schema::connection($this->passportConnection());
        foreach (['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'] as $table) {
            $this->addColumn($passport, $table, 'provider_epoch', function (Blueprint $blueprint): void {
                $blueprint->unsignedInteger('provider_epoch')->nullable();
            });
        }
        // Remembered logins belong on the application connection this migration runs on.
        $this->addColumn(Schema::connection(null), 'provider_remembered_logins', 'epoch', function (Blueprint $blueprint): void {
            $blueprint->unsignedInteger('epoch')->nullable();
        });
    }

    /**
     * Intentionally a no-op: the columns may predate this migration, and dropping them would
     * discard the epochs captured so far.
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
