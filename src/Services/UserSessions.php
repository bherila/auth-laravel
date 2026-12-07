<?php

namespace BWH\Auth\Services;

use BWH\Auth\Support\PasswordChangeSessions;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Ends an account's sessions. Resolve it from the container:
 * `app(UserSessions::class)->endAll($user)`.
 *
 * {@see endAll()} signs the account out everywhere the application can reach. The password
 * change and reset use {@see deleteDatabaseSessions()} to end every session but the
 * device's own ({@see PasswordChangeSessions}).
 *
 * Only the `database` session driver can be enumerated. With any other driver no session
 * row can be deleted: remember-me cookies still stop working and this device is still signed
 * out, but another device's session lasts until it expires, unless the password changes too
 * and Laravel's `authenticateSessions()` middleware is enabled.
 */
final class UserSessions
{
    /**
     * Sign the account out of every session, this device's included.
     *
     * 1. With the `database` session driver, deletes every row in the sessions table whose
     *    `user_id` is the account's (none when the table has no `user_id` column).
     * 2. Rotates the account's remember token, so every remember-me cookie stops working. An
     *    account with no token has no cookie to retire and is not given one.
     * 3. When the current request is signed in as the account on the default guard (a session
     *    guard), signs it out: forgets its remember-me cookie, invalidates the session and
     *    issues a new CSRF token. `CurrentDeviceLogout` is announced; `Logout` is not.
     *
     * Every step runs even if an earlier one throws; the first failure is then rethrown (a
     * database failure as the `QueryException`). The password is untouched.
     *
     * @return int The session rows deleted: always 0 with any driver other than `database`.
     */
    public function endAll(Authenticatable $user): int
    {
        $deleted = 0;

        try {
            $deleted = $this->deleteDatabaseSessions($user);
        } finally {
            try {
                $this->rotateRememberToken($user);
            } finally {
                $this->signOutCurrentDevice($user);
            }
        }

        return $deleted;
    }

    /**
     * Delete the account's rows in the sessions table, except `$exceptSessionId` when given.
     * Nothing else: remember-me cookies and the in-memory session are left alone.
     *
     * Does nothing and returns 0 unless the session driver is `database` and the table has a
     * `user_id` column. A database failure is thrown.
     *
     * @return int The rows deleted.
     */
    public function deleteDatabaseSessions(Authenticatable $user, ?string $exceptSessionId = null): int
    {
        if (config('session.driver') !== 'database') {
            return 0;
        }

        $connection = DB::connection(config('session.connection'));
        $table = (string) config('session.table', 'sessions');

        if (! $connection->getSchemaBuilder()->hasColumn($table, 'user_id')) {
            return 0;
        }

        return $connection->table($table)
            ->where('user_id', $user->getAuthIdentifier())
            ->when($exceptSessionId !== null, fn ($query) => $query->where('id', '!=', $exceptSessionId))
            ->delete();
    }

    private function rotateRememberToken(Authenticatable $user): void
    {
        $name = $user->getRememberTokenName();

        // getRememberToken() casts a missing token to ''.
        if (! is_string($name) || $name === '' || in_array($user->getRememberToken(), [null, ''], true)) {
            return;
        }

        $token = Str::random(60);

        if ($user instanceof Model) {
            // As Laravel's EloquentUserProvider::updateRememberToken(), without needing the
            // guard's provider to be the one this account belongs to.
            $user->setRememberToken($token);
            $timestamps = $user->timestamps;
            $user->timestamps = false;

            try {
                $user->save();
            } finally {
                $user->timestamps = $timestamps;
            }

            return;
        }

        $guard = Auth::guard();
        if ($guard instanceof SessionGuard) {
            $guard->getProvider()->updateRememberToken($user, $token);
        }
    }

    private function signOutCurrentDevice(Authenticatable $user): void
    {
        $guard = Auth::guard();

        if (! $guard instanceof SessionGuard) {
            return;
        }

        $current = $guard->user();
        if ($current === null || (string) $current->getAuthIdentifier() !== (string) $user->getAuthIdentifier()) {
            return;
        }

        $request = request();

        try {
            $guard->logoutCurrentDevice();
        } finally {
            if ($request->hasSession()) {
                $request->session()->invalidate();
                $request->session()->regenerateToken();
            }
        }
    }
}
