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
 * The package's columns on Passport's tables (OAuth server metadata, provider identity) are
 * added on Passport's configured connection, where Passport reads them. The corrective
 * migration repairs applications that ran those migrations when they ignored that connection,
 * and leaves Passport's tables exactly as the earlier migrations would have.
 */
final class PassportConnectionColumnsMigrationTest extends TestCase
{
    private const TOKEN_TABLES = ['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'];

    private const METADATA = '2026_09_02_000000_add_oauth_server_metadata.php';

    private const IDENTITY = '2026_10_11_000000_add_provider_identity_to_oauth_credentials.php';

    private const EPOCH = '2026_11_24_000000_add_provider_epoch_columns.php';

    private const CORRECTIVE = '2026_12_05_000000_add_bherila_auth_columns_on_passport_connection.php';

    private const INDEX = 'oauth_refresh_tokens_provider_user_id_index';

    /** Each test builds exactly the schema it needs. */
    protected function defineDatabaseMigrations(): void {}

    /** @return array<string, array{string, array<string, list<string>>}> */
    public static function migrations(): array
    {
        $metadata = ['oauth_clients' => ['dynamically_registered_at', 'last_used_at', 'scopes']]
            + array_fill_keys(self::TOKEN_TABLES, ['resource_uri']);
        $identity = array_fill_keys(self::TOKEN_TABLES, ['provider_subject', 'provider_generation']);
        $identity['oauth_refresh_tokens'][] = 'provider_user_id';
        $corrective = array_merge_recursive($metadata, $identity, array_fill_keys(self::TOKEN_TABLES, ['provider_epoch']));

        return [
            'server metadata' => [self::METADATA, $metadata],
            'provider identity' => [self::IDENTITY, $identity],
            'corrective' => [self::CORRECTIVE, $corrective],
        ];
    }

    /** @param  array<string, list<string>>  $columns */
    #[DataProvider('migrations')]
    public function test_the_default_connection_gains_nullable_columns_and_keeps_legacy_rows(string $file, array $columns): void
    {
        $this->legacyTables(Schema::connection(null));
        $this->legacyRows(null);

        $migration = $this->migration($file);
        $migration->up();
        $migration->up();

        $this->assertColumns(Schema::connection(null), null, $columns);
    }

    /** @param  array<string, list<string>>  $columns */
    #[DataProvider('migrations')]
    public function test_a_separate_passport_connection_is_altered_and_the_application_connection_is_not(string $file, array $columns): void
    {
        $this->separatePassportConnection();
        $passport = Schema::connection('test_passport');
        $this->legacyTables($passport);
        $this->legacyRows('test_passport');

        $migration = $this->migration($file);
        $migration->up();
        $migration->up();

        $this->assertColumns($passport, 'test_passport', $columns);
        foreach (array_keys($columns) as $table) {
            $this->assertFalse(Schema::hasTable($table), "The application connection gains no {$table}");
        }
        $this->assertNull($migration->getConnection(), 'The migrator runs it on the application connection');
    }

    public function test_the_corrective_migration_repairs_what_earlier_releases_left_on_the_wrong_connection(): void
    {
        // As v0.32.x left it: the application connection's unused copies have every column,
        // the Passport connection's tables have none of them.
        $this->separatePassportConnection();
        config(['passport.connection' => null]);
        $this->legacyTables(Schema::connection(null));
        foreach ([self::METADATA, self::IDENTITY, self::EPOCH] as $file) {
            $this->migration($file)->up();
        }
        config(['passport.connection' => 'test_passport']);
        $passport = Schema::connection('test_passport');
        $this->legacyTables($passport);
        $this->legacyRows('test_passport');
        DB::connection('test_passport')->table('oauth_refresh_tokens')->insert(['id' => 'test-unrelated']);

        $migration = $this->migration(self::CORRECTIVE);
        $migration->up();
        $migration->up();

        $this->assertSame($this->schemaOf(Schema::connection(null)), $this->schemaOf($passport),
            'The repaired Passport tables match what the earlier migrations produce');
        $this->assertSame(['test-legacy', 'test-unrelated'],
            DB::connection('test_passport')->table('oauth_refresh_tokens')->orderBy('id')->pluck('id')->all());
        $this->assertSame([null, null],
            DB::connection('test_passport')->table('oauth_refresh_tokens')->pluck('provider_generation')->all());
    }

    public function test_the_corrective_migration_leaves_application_owned_columns_alone(): void
    {
        $this->separatePassportConnection();
        $passport = Schema::connection('test_passport');
        $this->legacyTables($passport);
        $passport->table('oauth_refresh_tokens', static function (Blueprint $table): void {
            $table->string('provider_user_id', 64)->nullable();
        });

        $this->migration(self::CORRECTIVE)->up();

        $this->assertFalse($passport->hasIndex('oauth_refresh_tokens', ['provider_user_id']),
            'An application-owned column is not altered');
        $this->assertTrue($passport->hasColumn('oauth_refresh_tokens', 'provider_generation'));
    }

    /** @param  array<string, list<string>>  $columns */
    #[DataProvider('migrations')]
    public function test_rollback_keeps_captured_values(string $file, array $columns): void
    {
        $this->separatePassportConnection();
        $this->legacyTables(Schema::connection('test_passport'));
        $migration = $this->migration($file);
        $migration->up();
        $captured = ['id' => 'test-captured'] + array_fill_keys($columns['oauth_refresh_tokens'], '5');
        DB::connection('test_passport')->table('oauth_refresh_tokens')->insert($captured);

        $migration->down();
        $migration->up();

        $this->assertEquals($captured, (array) DB::connection('test_passport')->table('oauth_refresh_tokens')->first());
    }

    public function test_absent_tables_are_skipped(): void
    {
        $this->separatePassportConnection();

        foreach ([self::METADATA, self::IDENTITY, self::CORRECTIVE] as $file) {
            $this->migration($file)->up();
        }

        $this->assertFalse(Schema::connection('test_passport')->hasTable('oauth_clients'));
        $this->assertFalse(Schema::hasTable('oauth_clients'));
    }

    /** @param  array<string, list<string>>  $columns */
    private function assertColumns(Builder $schema, ?string $connection, array $columns): void
    {
        foreach ($columns as $table => $names) {
            foreach ($names as $column) {
                $this->assertTrue($schema->hasColumn($table, $column), "{$table}.{$column}");
                $this->assertSame([null], DB::connection($connection)->table($table)->pluck($column)->all(), "{$table}.{$column}");
            }
            $this->assertSame(['test-legacy'], DB::connection($connection)->table($table)->pluck('id')->all(), $table);
        }
        if (in_array('provider_user_id', $columns['oauth_refresh_tokens'], true)) {
            $this->assertTrue($schema->hasIndex('oauth_refresh_tokens', self::INDEX));
        }
    }

    /**
     * Column names, types and nullability, and index names, of Passport's tables.
     *
     * @return array<string, array{columns: list<string>, indexes: list<string>}>
     */
    private function schemaOf(Builder $schema): array
    {
        $tables = [];
        foreach (['oauth_clients', ...self::TOKEN_TABLES] as $table) {
            $columns = array_map(static fn (array $column): string => $column['name'].':'.$column['type'].':'.($column['nullable'] ? 'null' : 'not null'),
                $schema->getColumns($table));
            // SQLite's own primary key index is named after the prefixed table, so leave it out.
            $indexes = array_map(static fn (array $index): string => $index['name'], array_filter($schema->getIndexes($table),
                static fn (array $index): bool => ! $index['primary'] && ! str_starts_with($index['name'], 'sqlite_autoindex_')));
            sort($columns);
            sort($indexes);
            $tables[$table] = ['columns' => $columns, 'indexes' => $indexes];
        }

        return $tables;
    }

    private function separatePassportConnection(): void
    {
        config([
            'database.connections.test_passport' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => 'test_'],
            'passport.connection' => 'test_passport',
        ]);
    }

    /** Passport's tables as they stood before the package's columns. */
    private function legacyTables(Builder $schema): void
    {
        foreach (['oauth_clients', ...self::TOKEN_TABLES] as $table) {
            $schema->create($table, static function (Blueprint $blueprint): void {
                $blueprint->string('id')->primary();
            });
        }
    }

    private function legacyRows(?string $connection): void
    {
        foreach (['oauth_clients', ...self::TOKEN_TABLES] as $table) {
            DB::connection($connection)->table($table)->insert(['id' => 'test-legacy']);
        }
    }

    private function migration(string $file): Migration
    {
        return require __DIR__.'/../../database/migrations/'.$file;
    }
}
