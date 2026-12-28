<?php

namespace BWH\Auth\OAuth\Lifecycle;

use Illuminate\Database\Eloquent\Model;

/**
 * How this application combines two of its own accounts that are one person.
 *
 * Needed only where a person used both: with one local account the package moves its binding and
 * calls nothing. Without a handler such a merge stays unconfirmed, both accounts stay as they
 * are, and the provider shows this application as waiting.
 *
 * Called inside a transaction with both rows locked. Move what `$former` owns to `$kept`, then
 * delete `$former` or clear its provider binding; the package refuses to confirm while it is
 * still bound. Throw to leave everything as it was. Do nothing that cannot be rolled back, and
 * decide for yourself what two disagreeing records mean: never let `$former` give `$kept` access
 * that `$kept` was refused.
 */
interface IdentityMergeHandler
{
    public function merge(Model $former, Model $kept, IdentityMerge $merge): void;
}
