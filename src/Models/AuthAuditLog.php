<?php

namespace BWH\Auth\Models;

use BWH\Auth\Casts\BinaryIpAddressCast;
use BWH\Auth\Services\DatabaseAuthAuditLogger;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Prunable;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * Append-only audit record for authentication events.
 *
 * Written by {@see DatabaseAuthAuditLogger}. The table name
 * is configurable via `bherila-auth.audit.table` so consuming apps can point it
 * at an existing table during migration.
 *
 * @property int $id
 * @property int|null $user_id
 * @property int|null $acting_user_id
 * @property string|null $acting_subject The provider subject of who was really acting, on a row
 *                                       written while viewing as `user_id` (docs/impersonation.md)
 * @property string|null $email
 * @property string $event
 * @property string|null $auth_method
 * @property bool $succeeded
 * @property string|null $reason
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property string|null $session_id
 * @property bool $is_suspicious
 * @property array<string, mixed>|null $metadata
 */
class AuthAuditLog extends Model
{
    use Prunable;

    public const EVENT_LOGIN_SUCCEEDED = 'login_succeeded';

    public const EVENT_LOGIN_FAILED = 'login_failed';

    public const EVENT_LOGIN_BLOCKED = 'login_blocked';

    public const EVENT_LOGGED_OUT = 'logged_out';

    public const EVENT_TWO_FACTOR_CHALLENGE_CREATED = 'two_factor_challenge_created';

    public const EVENT_TWO_FACTOR_SUCCEEDED = 'two_factor_succeeded';

    public const EVENT_TWO_FACTOR_FAILED = 'two_factor_failed';

    public const EVENT_TWO_FACTOR_REPORTED_SUSPICIOUS = 'two_factor_reported_suspicious';

    public const EVENT_PASSKEY_REGISTERED = 'passkey_registered';

    public const EVENT_PASSKEY_DELETED = 'passkey_deleted';

    public const EVENT_PASSKEY_LOGIN_SUCCEEDED = 'passkey_login_succeeded';

    public const EVENT_PASSKEY_LOGIN_FAILED = 'passkey_login_failed';

    public const EVENT_PASSWORD_RESET_REQUESTED = 'password_reset_requested';

    public const EVENT_PASSWORD_RESET_COMPLETED = 'password_reset_completed';

    public const EVENT_PASSWORD_CHANGED = 'password_changed';

    public const EVENT_SIGN_IN_LINK_CREATED = 'sign_in_link_created';

    public const EVENT_SIGN_IN_LINKS_REVOKED = 'sign_in_links_revoked';

    public const EVENT_SIGN_IN_LINK_USED = 'sign_in_link_used';

    public const EVENT_SIGN_IN_LINK_REJECTED = 'sign_in_link_rejected';

    public const EVENT_OAUTH_CLIENT_METADATA_REJECTED = 'oauth_client_metadata_rejected';

    public const EVENT_OAUTH_CLIENT_METADATA_AUTHORIZED = 'oauth_client_metadata_authorized';

    /** What {@see self::anonymizeAll()} clears. */
    public const PERSONAL_COLUMNS = ['email', 'ip_address', 'user_agent', 'session_id'];

    /**
     * @var list<string>
     */
    protected $fillable = [
        'user_id',
        'acting_user_id',
        'acting_subject',
        'email',
        'event',
        'auth_method',
        'succeeded',
        'reason',
        'ip_address',
        'user_agent',
        'session_id',
        'is_suspicious',
        'metadata',
    ];

    /** @var \WeakMap<Connection, array<string, bool>>|null */
    private static ?\WeakMap $actingSubjectColumn = null;

    public function getTable(): string
    {
        return config('bherila-auth.audit.table', 'auth_audit_log');
    }

    /**
     * Whether the table has `acting_subject` yet (2026_12_10_000000_add_acting_subject_to_auth_audit_log).
     * Until it does, the actor is recorded under `metadata.impersonation` only. Remembered per
     * connection, so a long-running worker picks the column up when it restarts.
     */
    public function hasActingSubjectColumn(): bool
    {
        $connection = $this->getConnection();
        self::$actingSubjectColumn ??= new \WeakMap;
        $known = self::$actingSubjectColumn[$connection] ?? [];
        $table = $this->getTable();
        if (! array_key_exists($table, $known)) {
            $known[$table] = $connection->getSchemaBuilder()->hasColumn($table, 'acting_subject');
            self::$actingSubjectColumn[$connection] = $known;
        }

        return $known[$table];
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'succeeded' => 'boolean',
            'is_suspicious' => 'boolean',
            'metadata' => 'array',
            'ip_address' => BinaryIpAddressCast::class,
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(config('bherila-auth.users.model'), 'user_id');
    }

    public function actingUser(): BelongsTo
    {
        return $this->belongsTo(config('bherila-auth.users.model'), 'acting_user_id');
    }

    /**
     * Rows eligible for pruning by `model:prune`.
     *
     * Returns a query matching nothing unless {@see self::retentionDays()} is
     * set, so retention is OFF by default and never deletes audit data for apps
     * that rely on indefinite retention.
     */
    public function prunable(): Builder
    {
        $days = self::retentionDays();

        if ($days === null) {
            return static::query()->whereRaw('1 = 0');
        }

        return static::query()->where('created_at', '<', now()->subDays($days));
    }

    /**
     * How many days of the log to keep, or null to keep all of it.
     *
     * Only a whole number of days from 1 through 36500 turns pruning on. A blank
     * line in `.env` arrives as an empty string, and casting that to an integer
     * would mean "keep 0 days" and delete the whole log, so anything else keeps
     * every row.
     */
    public static function retentionDays(): ?int
    {
        return self::wholeDays(config('bherila-auth.audit.retention_days'));
    }

    /**
     * How many days a row keeps its personal details, or null to keep them as long as the row.
     * Read as strictly as {@see self::retentionDays()}: anything but a whole number of days from
     * 1 through 36500 turns anonymization off.
     */
    public static function anonymizeAfterDays(): ?int
    {
        return self::wholeDays(config('bherila-auth.audit.anonymize_after_days'));
    }

    /**
     * Rows past the anonymization age that still hold a personal detail. Matches nothing unless
     * {@see self::anonymizeAfterDays()} is set.
     *
     * @return Builder<static>
     */
    public function anonymizable(): Builder
    {
        $days = self::anonymizeAfterDays();

        if ($days === null) {
            return static::query()->whereRaw('1 = 0');
        }

        return static::query()
            ->where('created_at', '<', now()->subDays($days))
            ->where(static function (Builder $query): void {
                foreach (self::PERSONAL_COLUMNS as $column) {
                    $query->orWhereNotNull($column);
                }
                foreach (self::personalMetadataKeys() as $key) {
                    foreach (self::metadataPaths($key) as $path) {
                        $query->orWhereNotNull($path);
                    }
                }
            });
    }

    /**
     * Strip the personal details from every {@see self::anonymizable()} row and keep the row: its
     * id, event, time, outcome, reason, account ids and remaining metadata do not change.
     *
     * @param  int|null  $beforeId  leave rows with this id or a later one alone, for an application
     *                              that must copy a row elsewhere first
     * @return int rows changed
     */
    public function anonymizeAll(?int $beforeId = null): int
    {
        $keys = self::personalMetadataKeys();
        $changed = 0;

        $this->anonymizable()
            ->when($beforeId !== null, static fn (Builder $query): Builder => $query->where('id', '<', $beforeId))
            ->select('id')
            ->chunkById(500, function (Collection $rows) use ($keys, &$changed): void {
                $changed += static::query()->getConnection()
                    ->transaction(static fn (): int => self::anonymizeRows($rows->modelKeys(), $keys), attempts: 3);
            });

        return $changed;
    }

    /**
     * @param  array<int, int|string>  $ids
     * @param  list<string>  $keys
     */
    private static function anonymizeRows(array $ids, array $keys): int
    {
        // Locked and read again, so that an overlapping run with other keys cannot write back
        // what this one removes.
        $rows = static::query()->whereKey($ids)->toBase()->lockForUpdate()
            ->get(['id', ...self::PERSONAL_COLUMNS, 'metadata']);
        $identified = $rows->filter(static fn (object $row): bool => array_filter(
            self::PERSONAL_COLUMNS,
            static fn (string $column): bool => $row->{$column} !== null,
        ) !== [])->pluck('id')->all();

        // The base query leaves updated_at alone: the event itself did not change.
        if ($identified !== []) {
            static::query()->whereKey($identified)->toBase()->update(array_fill_keys(self::PERSONAL_COLUMNS, null));
        }

        $stripped = [];
        foreach ($rows as $row) {
            // Decoded as objects: an array would turn an empty object elsewhere into a list. PHP
            // refuses that for a name starting with a null byte, so those rows use the array.
            $json = (string) $row->metadata;
            $metadata = json_decode($json) ?? json_decode($json, true);
            $removed = false;
            foreach ($keys as $key) {
                $removed = self::forgetMetadata($metadata, explode('.', $key)) || $removed;
                // A top-level key can itself contain dots.
                $removed = (str_contains($key, '.') && self::forgetMetadata($metadata, [$key])) || $removed;
            }
            if ($removed) {
                static::query()->whereKey($row->id)->toBase()->update([
                    'metadata' => (array) $metadata === [] ? null : json_encode($metadata, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION),
                ]);
                $stripped[] = $row->id;
            }
        }

        return count(array_unique([...$identified, ...$stripped]));
    }

    /**
     * Remove one value from decoded JSON. Returns whether there was one.
     *
     * @param  non-empty-list<string>  $path
     */
    private static function forgetMetadata(mixed &$node, array $path): bool
    {
        $name = array_shift($path);
        if ($node instanceof \stdClass && property_exists($node, $name)) {
            if ($path !== []) {
                return self::forgetMetadata($node->{$name}, $path);
            }
            $found = $node->{$name} !== null;
            unset($node->{$name});

            return $found;
        }
        if (is_array($node) && array_key_exists($name, $node)) {
            if ($path !== []) {
                return self::forgetMetadata($node[$name], $path);
            }
            // Removing a list item would move the next one into its place, for the next run to remove.
            $found = $node[$name] !== null;
            $node[$name] = null;

            return $found;
        }

        return false;
    }

    /**
     * Where a metadata key can be in the JSON. Each number is a list position or an object's key.
     *
     * @return list<string>
     */
    private static function metadataPaths(string $key): array
    {
        $paths = ['metadata'];
        foreach (explode('.', $key) as $depth => $name) {
            $next = [];
            foreach ($paths as $path) {
                $next[] = $path.'->'.$name;
                // Laravel cannot write a position in a list that is itself under the key "0".
                if (ctype_digit($name) && ! str_ends_with($path, '->0')) {
                    // It reads the column name up to the first arrow.
                    $next[] = $path.($depth === 0 ? '->' : '')."[{$name}]";
                }
            }
            $paths = $next;
        }

        return $paths;
    }

    /** @return list<string> */
    private static function personalMetadataKeys(): array
    {
        return array_values(array_filter(
            (array) config('bherila-auth.audit.anonymize_metadata_keys', []),
            static fn (mixed $key): bool => is_string($key) && $key !== '',
        ));
    }

    private static function wholeDays(mixed $days): ?int
    {
        if (! is_int($days) && ! is_string($days)) {
            return null;
        }
        $days = filter_var($days, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 36500]]);

        return $days === false ? null : $days;
    }
}
