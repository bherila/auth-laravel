<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Repairs an application whose Passport tables live on a separate connection
     * (`passport.connection`) and which ran the package's column migrations before they
     * followed it: `2026_09_02_000000_add_oauth_server_metadata`,
     * `2026_10_11_000000_add_provider_identity_to_oauth_credentials` and
     * `2026_11_24_000000_add_provider_epoch_columns`, as published up to v0.32.x. Those
     * altered the application connection, so the tables Passport actually reads never
     * received their columns: credentials were issued without a resource, provider identity
     * or recovery epoch. They are recorded as run, so correcting them cannot reach those
     * applications; this one does.
     *
     * Self-contained on purpose: an application that published an earlier release keeps its
     * copies of those migrations, since publishing does not overwrite an existing file. Adds
     * only absent columns, with the definitions and index the earlier migrations use, so it
     * is a no-op wherever they already reached the right tables, including every application
     * with no separate Passport connection.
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
        foreach (['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'] as $tableName) {
            $this->addColumn($passport, $tableName, 'resource_uri', function (Blueprint $table): void {
                $table->text('resource_uri')->nullable();
            });
            $this->addColumn($passport, $tableName, 'provider_subject', function (Blueprint $table): void {
                $table->string('provider_subject', 191)->nullable();
            });
            $this->addColumn($passport, $tableName, 'provider_generation', function (Blueprint $table): void {
                $table->unsignedBigInteger('provider_generation')->nullable();
            });
            $this->addColumn($passport, $tableName, 'provider_epoch', function (Blueprint $table): void {
                $table->unsignedInteger('provider_epoch')->nullable();
            });
        }
        $this->addColumn($passport, 'oauth_refresh_tokens', 'provider_user_id', function (Blueprint $table): void {
            // The default index name, as the provider identity migration gives it.
            $table->string('provider_user_id', 191)->nullable()->index();
        });
        // Remembered logins belong on the application connection this migration runs on.
        $this->addColumn(Schema::connection(null), 'provider_remembered_logins', 'epoch', function (Blueprint $table): void {
            $table->unsignedInteger('epoch')->nullable();
        });
    }

    /**
     * Intentionally a no-op: the columns may predate this migration, and dropping them would
     * discard the identities and epochs captured so far.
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
