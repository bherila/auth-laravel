<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The recovery epoch columns belong where each table is read: the OAuth tables on Passport's
 * configured connection, remembered logins on the application connection. The corrective
 * migration repairs applications that already ran the earlier one when it ignored Passport's
 * connection.
 */
final class ProviderEpochColumnsMigrationTest extends TestCase
{
    private const OAUTH_TABLES = ['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'];

    private const ORIGINAL = '2026_11_24_000000_add_provider_epoch_columns.php';

    private const CORRECTIVE = '2026_12_05_000000_add_provider_epoch_columns_on_passport_connection.php';

    /** Each test builds exactly the schema it needs. */
    protected function defineDatabaseMigrations(): void {}

    /** @return array<string, array{string}> */
    public static function migrations(): array
    {
        return ['original' => [self::ORIGINAL], 'corrective' => [self::CORRECTIVE]];
    }

    #[DataProvider('migrations')]
    public function test_the_default_connection_gains_nullable_columns_and_keeps_legacy_rows(string $file): void
    {
        $this->legacyTables(Schema::connection(null), withRememberedLogins: true);
        $this->legacyRows(null);

        $migration = $this->migration($file);
        $migration->up();
        $migration->up();

        foreach (self::OAUTH_TABLES as $table) {
            $this->assertTrue(Schema::hasColumn($table, 'provider_epoch'), $table);
            $this->assertSame([null], DB::table($table)->pluck('provider_epoch')->all(), $table);
        }
        $this->assertSame([null], DB::table('provider_remembered_logins')->pluck('epoch')->all());
        $this->assertSame(['test-legacy'], DB::table('oauth_access_tokens')->pluck('id')->all());
    }

    #[DataProvider('migrations')]
    public function test_a_separate_passport_connection_is_altered_and_remembered_logins_stay_on_the_application(string $file): void
    {
        $this->separatePassportConnection();
        $passport = Schema::connection('test_passport');
        $this->legacyTables($passport, withRememberedLogins: true);
        $this->legacyRows('test_passport');
        $this->legacyTables(Schema::connection(null), withRememberedLogins: true, withOAuthTables: false);
        DB::table('provider_remembered_logins')->insert($this->rememberedLogin());

        $migration = $this->migration($file);
        $migration->up();
        $migration->up();

        foreach (self::OAUTH_TABLES as $table) {
            $this->assertTrue($passport->hasColumn($table, 'provider_epoch'), $table);
            $this->assertSame([null], DB::connection('test_passport')->table($table)->pluck('provider_epoch')->all(), $table);
            $this->assertFalse(Schema::hasTable($table), "The application connection gains no {$table}");
        }
        $this->assertTrue(Schema::hasColumn('provider_remembered_logins', 'epoch'));
        $this->assertSame([null], DB::table('provider_remembered_logins')->pluck('epoch')->all());
        $this->assertFalse($passport->hasColumn('provider_remembered_logins', 'epoch'),
            'Remembered logins are never altered on the Passport connection');
    }

    public function test_the_corrective_migration_repairs_an_application_the_original_reached_on_the_wrong_connection(): void
    {
        // As v0.32.0 left it: the application connection's unused copies and remembered logins
        // have the column, the Passport connection's tables do not.
        $this->separatePassportConnection();
        $passport = Schema::connection('test_passport');
        $this->legacyTables($passport);
        $this->legacyRows('test_passport');
        $this->legacyTables(Schema::connection(null), withRememberedLogins: true);
        foreach (self::OAUTH_TABLES as $table) {
            Schema::table($table, fn (Blueprint $blueprint) => $blueprint->unsignedInteger('provider_epoch')->nullable());
        }
        Schema::table('provider_remembered_logins', fn (Blueprint $blueprint) => $blueprint->unsignedInteger('epoch')->nullable());
        DB::table('provider_remembered_logins')->insert($this->rememberedLogin() + ['epoch' => 4]);

        $migration = $this->migration(self::CORRECTIVE);
        $migration->up();
        $migration->up();

        foreach (self::OAUTH_TABLES as $table) {
            $this->assertTrue($passport->hasColumn($table, 'provider_epoch'), $table);
            $this->assertSame([null], DB::connection('test_passport')->table($table)->pluck('provider_epoch')->all(), $table);
        }
        $this->assertSame([4], DB::table('provider_remembered_logins')->pluck('epoch')->all());
    }

    #[DataProvider('migrations')]
    public function test_rollback_keeps_captured_epochs(string $file): void
    {
        $this->separatePassportConnection();
        $this->legacyTables(Schema::connection('test_passport'));
        $this->legacyTables(Schema::connection(null), withRememberedLogins: true, withOAuthTables: false);
        $migration = $this->migration($file);
        $migration->up();
        DB::connection('test_passport')->table('oauth_access_tokens')->insert(['id' => 'test-captured', 'provider_epoch' => 5]);
        DB::table('provider_remembered_logins')->insert($this->rememberedLogin() + ['epoch' => 5]);

        $migration->down();
        $migration->up();

        $this->assertSame(5, (int) DB::connection('test_passport')->table('oauth_access_tokens')->value('provider_epoch'));
        $this->assertSame(5, (int) DB::table('provider_remembered_logins')->value('epoch'));
    }

    #[DataProvider('migrations')]
    public function test_absent_tables_are_skipped_and_the_migrator_runs_it_on_the_application_connection(string $file): void
    {
        $this->separatePassportConnection();

        $migration = $this->migration($file);
        $migration->up();

        $this->assertNull($migration->getConnection());
        $this->assertFalse(Schema::connection('test_passport')->hasTable('oauth_access_tokens'));
        $this->assertFalse(Schema::hasTable('provider_remembered_logins'));
    }

    private function separatePassportConnection(): void
    {
        config([
            'database.connections.test_passport' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => 'test_'],
            'passport.connection' => 'test_passport',
        ]);
    }

    /** Tables as they stood before the epoch migration. */
    private function legacyTables(Builder $schema, bool $withRememberedLogins = false, bool $withOAuthTables = true): void
    {
        foreach ($withOAuthTables ? self::OAUTH_TABLES : [] as $table) {
            $schema->create($table, static function (Blueprint $blueprint): void {
                $blueprint->string('id')->primary();
                $blueprint->string('provider_subject', 191)->nullable();
                $blueprint->unsignedBigInteger('provider_generation')->nullable();
            });
        }
        if ($withRememberedLogins) {
            $schema->create('provider_remembered_logins', static function (Blueprint $blueprint): void {
                $blueprint->id();
                $blueprint->string('guard', 191);
                $blueprint->string('user_id', 191);
                $blueprint->unsignedBigInteger('generation');
            });
        }
    }

    private function legacyRows(?string $connection): void
    {
        foreach (self::OAUTH_TABLES as $table) {
            DB::connection($connection)->table($table)->insert(['id' => 'test-legacy', 'provider_subject' => 'test-subject', 'provider_generation' => 2]);
        }
        if ($connection === null) {
            DB::table('provider_remembered_logins')->insert($this->rememberedLogin());
        }
    }

    /** @return array{guard: string, user_id: string, generation: int} */
    private function rememberedLogin(): array
    {
        return ['guard' => 'web', 'user_id' => '1', 'generation' => 2];
    }

    private function migration(string $file): Migration
    {
        return require __DIR__.'/../../database/migrations/'.$file;
    }
}
