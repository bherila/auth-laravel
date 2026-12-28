# Merged identities

Sometimes one person ends up with two accounts at the identity provider. When an administrator
there merges them, one subject stops signing in and the person continues under the other. Nobody
was deleted, so this never arrives as an [identity tombstone](identity-tombstones.md).

## What the package does

| Local accounts | Result |
| --- | --- |
| None for the old subject | Nothing to do; confirmed. |
| Only one, for the old subject | Its binding moves to the current subject. Same row, same data. |
| One for each | Your `IdentityMergeHandler` combines them. Without one, both stay as they are and the merge stays unconfirmed. |

This happens in two places:

- **At sign-in**, with no setup, through `RelyingPartyLoginController`. The provider's identity
  response names the person's former subjects (`OAuthIdentity::$formerSubjects`), so someone whose
  account is still under an old one reaches it instead of getting a new, empty account. An
  application with its own callback should look an account up by those subjects before creating
  one. The claim is read only from the identity provider's own endpoint, never from another
  OpenID Connect server.
- **In the background**, for people who do not sign in soon:

  ```php
  Schedule::command('bherila-auth:consume-identity-merges')->everyFiveMinutes()->withoutOverlapping()->runInBackground();
  ```

  It uses the `bherila-auth.oauth_client` credential and needs no tables. It exits non-zero while a
  merge is waiting, and logs the local account ids, never subjects. A provider that does not
  report merges is not an error.

## Other columns that hold a subject

`IdentityRebound` is dispatched inside the transaction that moves a binding. If the application
stores the subject anywhere else, update it in a synchronous listener; throwing undoes the move.

## Combining two used accounts

```php
use BWH\Auth\OAuth\Lifecycle\IdentityMerge;
use BWH\Auth\OAuth\Lifecycle\IdentityMergeHandler;

final class CombineAccounts implements IdentityMergeHandler
{
    public function merge(Model $former, Model $kept, IdentityMerge $merge): void
    {
        Order::where('user_id', $former->id)->update(['user_id' => $kept->id]);
        $former->delete();
    }
}

// In a service provider's register():
$this->app->bind(IdentityMergeHandler::class, CombineAccounts::class);
```

It runs in a transaction with both rows locked. Delete `$former` or clear its binding; a soft
delete keeps the binding in the row but counts as gone. The package rolls back and does not
confirm if `$former` can still be found. Decide what happens where the two disagree, and never let
`$former` give `$kept` access it was refused. If only a person can decide, throw.
