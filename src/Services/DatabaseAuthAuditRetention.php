<?php

namespace BWH\Auth\Services;

use BWH\Auth\Contracts\AuthAuditRetention;
use BWH\Auth\Models\AuthAuditLog;
use DateTimeInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Str;

/**
 * Retention for the {@see AuthAuditLog} table. `reason` and `metadata` are never cleared: they
 * record what happened, and an application must not put contact details in them.
 */
class DatabaseAuthAuditRetention implements AuthAuditRetention
{
    /** What identifies the browser a row came from. */
    private const array NETWORK = ['ip_address' => null, 'user_agent' => null, 'session_id' => null];

    private const int BATCH = 1000;

    public function prune(DateTimeInterface $before): int
    {
        return $this->inBatches(
            fn (): Builder => $this->expirable()->where('created_at', '<', $before),
            static fn (Builder $rows): int => $rows->toBase()->delete(),
        );
    }

    public function anonymize(DateTimeInterface $before): int
    {
        $personal = ['email' => null, ...self::NETWORK];

        return $this->inBatches(
            fn (): Builder => $this->holding($this->expirable()->where('created_at', '<', $before), array_keys($personal)),
            static fn (Builder $rows): int => $rows->toBase()->update($personal),
        );
    }

    public function erasePerson(int|string $userId, ?string $email = null, ?string $subject = null): int
    {
        $model = new AuthAuditLog;
        if (! $model->getConnection()->getSchemaBuilder()->hasTable($model->getTable())) {
            return 0;
        }

        return $model->getConnection()->transaction(function () use ($model, $userId, $email, $subject): int {
            $hasSubject = $model->hasActingSubjectColumn();
            $email = Str::lower(trim((string) $email));

            // Rows about the person. One that names their address with no account is a failed
            // sign-in, or was left when an account was deleted. An address on another
            // account's row is that account's.
            $about = static fn (Builder $rows): Builder => $rows->where('user_id', $userId)
                ->when($email !== '', static fn (Builder $rows) => $rows->orWhere(
                    static fn (Builder $rows) => $rows->whereNull('user_id')->whereRaw('LOWER(email) = ?', [$email]),
                ));

            // Rows from the person's own browser. When someone else acted on the account, the
            // network details are that other person's and stay.
            $from = static fn (Builder $rows): Builder => $rows
                ->where(static fn (Builder $rows) => $rows->where($about)->whereNull('acting_user_id')
                    ->when($hasSubject, static fn (Builder $rows) => $rows->whereNull('acting_subject')))
                ->orWhere('acting_user_id', $userId)
                ->when($hasSubject && (string) $subject !== '', static fn (Builder $rows) => $rows->orWhere('acting_subject', $subject));

            $changed = [
                ...$this->holding(AuthAuditLog::query()->where($from), array_keys(self::NETWORK))->pluck('id'),
                ...AuthAuditLog::query()->where($about)->whereNotNull('email')->pluck('id'),
            ];

            // The network details first: $from finds unlinked rows by the address.
            AuthAuditLog::query()->where($from)->toBase()->update(self::NETWORK);
            AuthAuditLog::query()->where($about)->toBase()->update(['email' => null]);

            return count(array_unique($changed));
        });
    }

    /**
     * Rows that age may delete or anonymize. Override it to keep some longer, such as those of
     * accounts under a legal hold.
     *
     * @return Builder<AuthAuditLog>
     */
    protected function expirable(): Builder
    {
        return AuthAuditLog::query();
    }

    /**
     * @param  Builder<AuthAuditLog>  $rows
     * @param  list<string>  $columns
     * @return Builder<AuthAuditLog>
     */
    private function holding(Builder $rows, array $columns): Builder
    {
        return $rows->where(static function (Builder $rows) use ($columns): void {
            foreach ($columns as $column) {
                $rows->orWhereNotNull($column);
            }
        });
    }

    /**
     * Short statements, so a first run over years of rows never holds one long lock.
     *
     * @param  \Closure(): Builder<AuthAuditLog>  $rows  the rows still to change
     * @param  \Closure(Builder<AuthAuditLog>): int  $change
     */
    private function inBatches(\Closure $rows, \Closure $change): int
    {
        $changed = 0;
        do {
            $ids = $rows()->orderBy('id')->limit(self::BATCH)->pluck('id')->all();
            $changed += $ids === [] ? 0 : $change(AuthAuditLog::query()->whereKey($ids));
        } while (count($ids) === self::BATCH);

        return $changed;
    }
}
