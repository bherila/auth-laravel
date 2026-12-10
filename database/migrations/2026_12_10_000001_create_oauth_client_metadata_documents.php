<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * The URL client IDs (Client ID Metadata Documents) this server has seen, each mapped to the
     * Passport client that stands for it, with the last validated document for the consent
     * screen. On Passport's connection (`passport.connection`), beside the clients it refers to.
     *
     * A new table only: code from before it never reads it, so it is safe to run while the
     * previous release still serves requests. The feature stays off until configured.
     */
    public function up(): void
    {
        $schema = Schema::connection($this->passportConnection());
        if ($schema->hasTable('oauth_client_metadata_documents')) {
            return;
        }

        $schema->create('oauth_client_metadata_documents', function (Blueprint $table): void {
            $table->id();
            // SHA-256 of the exact client ID URL: the lookup key, since a URL is too long to index.
            $table->char('url_hash', 64)->unique();
            $table->text('url');
            // The Passport client's key.
            $table->string('client_id', 100)->unique();
            $table->json('metadata');
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::connection($this->passportConnection())->dropIfExists('oauth_client_metadata_documents');
    }

    /** The connection Passport's models and migrations use; null is the default connection. */
    private function passportConnection(): ?string
    {
        $connection = config('passport.connection');

        return is_string($connection) && $connection !== '' ? $connection : null;
    }
};
