<?php

use BWH\Auth\Models\SignInLink;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Break-glass sign-in links an operator issued from the application host with
     * `bherila-auth:sign-in-link`. Each is single-use and short-lived; the link's secret is
     * stored only as its SHA-256 hash. The rows are the record of who issued a link, why,
     * and when and from where it was used, so they are kept after use.
     */
    public function up(): void
    {
        if (Schema::hasTable(SignInLink::TABLE)) {
            return;
        }

        Schema::create(SignInLink::TABLE, function (Blueprint $table) {
            $table->id();
            // The account's auth identifier, as a string so any identifier type fits.
            $table->string('user_id', 191);
            $table->char('token_hash', 64);
            $table->string('reason');
            // The operating-system account that ran the command.
            $table->string('created_by', 191)->nullable();
            $table->dateTime('expires_at');
            $table->dateTime('used_at')->nullable();
            $table->string('used_ip', 45)->nullable();
            $table->dateTime('revoked_at')->nullable();
            $table->timestamps();

            $table->unique('token_hash', 'auth_sign_in_links_token_hash');
            $table->index(['user_id', 'expires_at'], 'auth_sign_in_links_user_expires');
        });
    }

    public function down(): void
    {
        if (! config('bherila-auth.migrations.drop_tables_on_rollback', false)) {
            return;
        }

        Schema::dropIfExists(SignInLink::TABLE);
    }
};
