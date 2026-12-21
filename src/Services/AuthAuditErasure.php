<?php

namespace BWH\Auth\Services;

use BWH\Auth\Models\AuthAuditLog;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Str;

/**
 * Clears a deleted person's details from the auth audit log and keeps the rows. The table's
 * foreign keys only unlink them. `reason` and `metadata` stay.
 *
 * Not for rows sealed in a tamper-evident chain: changing one breaks the chain.
 */
class AuthAuditErasure
{
    /** What identifies the browser a row came from. */
    private const array NETWORK = ['ip_address' => null, 'user_agent' => null, 'session_id' => null];

    /**
     * Call it before the account row goes, in the same transaction. Returns how many rows changed.
     *
     * @param  int|string  $userId  the account's id in the audit table's `user_id`
     * @param  string|null  $email  also clears rows with no account that name this address
     * @param  string|null  $subject  the person's provider subject, for rows they wrote viewing as someone
     */
    public function erase(int|string $userId, ?string $email = null, ?string $subject = null): int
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
                ...AuthAuditLog::query()->where($from)->where(static function (Builder $rows): void {
                    foreach (array_keys(self::NETWORK) as $column) {
                        $rows->orWhereNotNull($column);
                    }
                })->pluck('id'),
                ...AuthAuditLog::query()->where($about)->whereNotNull('email')->pluck('id'),
            ];

            // The network details first: $from finds unlinked rows by the address.
            AuthAuditLog::query()->where($from)->toBase()->update(self::NETWORK);
            AuthAuditLog::query()->where($about)->toBase()->update(['email' => null]);

            return count(array_unique($changed));
        });
    }
}
