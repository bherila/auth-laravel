<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        $schema = DB::connection($this->getConnection())->getSchemaBuilder();
        // Passport is optional; rerun or publish this migration after installing it.
        // No foreign keys to Passport's purgeable rows: a consumed refresh token must stay
        // recognizable after passport:purge removes it. No bearer or refresh secrets.
        if (! $schema->hasTable('oauth_refresh_tokens')) {
            return;
        }
        if (! $schema->hasTable('oauth_refresh_token_families')) {
            $schema->create('oauth_refresh_token_families', static function (Blueprint $table): void {
                $table->uuid('id')->primary();
                $table->string('client_id', 191)->nullable();
                $table->string('user_id', 191)->nullable();
                $table->timestamp('created_at')->nullable();
                // The latest expiry of a refresh token in the family; pruned after it.
                $table->timestamp('expires_at')->nullable()->index();
                // Set when reuse was detected: the family accepts no new token.
                $table->timestamp('revoked_at')->nullable();
            });
        }
        if (! $schema->hasTable('oauth_refresh_token_family_members')) {
            $schema->create('oauth_refresh_token_family_members', static function (Blueprint $table): void {
                $table->string('kind', 16);
                $table->string('token_id', 100);
                $table->uuid('family_id')->index();
                // Set when a rotation consumed this refresh token.
                $table->timestamp('consumed_at')->nullable();
                // The token's own expiry; the record is kept at least until then.
                $table->timestamp('expires_at')->nullable()->index();
                $table->primary(['kind', 'token_id']);
            });
        }
    }

    // Dropping the tables turns reuse detection off; tokens keep working.
    public function down(): void
    {
        $schema = DB::connection($this->getConnection())->getSchemaBuilder();
        $schema->dropIfExists('oauth_refresh_token_family_members');
        $schema->dropIfExists('oauth_refresh_token_families');
    }

    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }
};
