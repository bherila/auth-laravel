<?php

namespace BWH\Auth\Contracts;

use BWH\Auth\Services\DatabaseAuthAuditRetention;
use DateTimeInterface;

/**
 * Removes auth audit rows, or the personal details in them, once they are no longer kept.
 *
 * The default is {@see DatabaseAuthAuditRetention}. An application whose rows must not be
 * changed in place (a tamper-evident chain), or may be kept longer (a legal hold), binds its own.
 */
interface AuthAuditRetention
{
    /** Delete rows created before $before. Returns how many. */
    public function prune(DateTimeInterface $before): int;

    /**
     * Clear the email, network address, browser and session from rows created before $before,
     * keeping the rows. Returns how many changed.
     */
    public function anonymize(DateTimeInterface $before): int;

    /**
     * Clear a deleted person's details from every row, whatever its age, keeping the rows.
     * Call it before the account row goes, in the same transaction. Returns how many changed.
     *
     * @param  int|string  $userId  the account's id in the audit table's `user_id`
     * @param  string|null  $email  also clears rows with no account that name this address
     * @param  string|null  $subject  the person's provider subject, for rows they wrote viewing as someone
     */
    public function erasePerson(int|string $userId, ?string $email = null, ?string $subject = null): int;
}
