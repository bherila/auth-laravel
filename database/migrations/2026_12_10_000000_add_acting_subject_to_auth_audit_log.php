<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Who was really acting on a row written while viewing as someone (docs/impersonation.md): the
 * actor's provider subject, beside `user_id`, the person viewed as. Additive: a nullable column
 * and its index. A release without it never reads or writes it, and the package writes it only
 * once it exists.
 */
return new class extends Migration
{
    private function table(): string
    {
        return (string) config('bherila-auth.audit.table', 'auth_audit_log');
    }

    public function up(): void
    {
        if (Schema::hasTable($this->table()) && ! Schema::hasColumn($this->table(), 'acting_subject')) {
            Schema::table($this->table(), function (Blueprint $table): void {
                $table->string('acting_subject', 191)->nullable();
                $table->index(['acting_subject', 'created_at']);
            });
        }
    }

    public function down(): void
    {
        if (Schema::hasTable($this->table()) && Schema::hasColumn($this->table(), 'acting_subject')) {
            Schema::table($this->table(), function (Blueprint $table): void {
                $table->dropIndex(['acting_subject', 'created_at']);
                $table->dropColumn('acting_subject');
            });
        }
    }
};
