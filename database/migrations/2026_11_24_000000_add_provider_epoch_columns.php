<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * The identity provider's recovery epoch a credential or remembered login was captured
     * under, beside the generation already recorded. A provider raises its epoch whenever it
     * is restored from a backup, so everything captured before the restore is refused once
     * the provider reports the new one. Nullable: rows captured before this migration, or
     * from a provider that reports no epoch, have none and are not compared. Adds only absent
     * columns, like the migration that added the generation, so it is safe to run twice.
     *
     * The OAuth tables are altered on Passport's configured connection (`passport.connection`),
     * where Passport creates and reads them; remembered logins on the application connection
     * this migration runs on, where they are read. `getConnection()` is deliberately not
     * overridden: the migrator would otherwise run the whole migration, remembered logins
     * included, on the Passport connection.
     */
    public function up(): void
    {
        $passport = Schema::connection($this->passportConnection());
        foreach (['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'] as $table) {
            $this->addColumn($passport, $table, 'provider_epoch', function (Blueprint $blueprint): void {
                $blueprint->unsignedInteger('provider_epoch')->nullable();
            });
        }
        $this->addColumn(Schema::connection(null), 'provider_remembered_logins', 'epoch', function (Blueprint $blueprint): void {
            $blueprint->unsignedInteger('epoch')->nullable();
        });
    }

    /**
     * Intentionally a no-op, for the same reason as the generation migration: a column an
     * application already owned cannot be told apart, and dropping one would discard the
     * epochs captured so far, leaving those credentials and logins uncompared.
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
