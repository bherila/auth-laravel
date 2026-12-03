# Application admissions

When an application's access list is active on the identity provider (auth-manager), the
provider records how each person first gained access to the application, once: when, by what
(an invitation, an invite code, a registration, an administrator, a group, All users, Everyone)
and, for an invitation or a code's owner, who invited them. The record never changes, so it is a stable basis for features such
as an invite tree, keyed by OAuth subject rather than email address.

`ApplicationAdmissionsClient` reads them with this application's static OAuth client credential,
over the same transport as the identity-status and tombstone clients (`bherila-auth.oauth_client`
`base_url`, `client_id`, `client_secret`; trusted HTTPS only, no redirects, bounded time and size):

```php
use BWH\Auth\OAuth\Admissions\ApplicationAdmissionsClient;
use BWH\Auth\OAuth\Admissions\ApplicationAdmissionsUnavailable;

$client = app(ApplicationAdmissionsClient::class);

$after = $store->lastAdmissionId();          // 0 the first time
do {
    $page = $client->page($after, 200);
    foreach ($page->admissions as $admission) {
        // $admission->subject, ->source, ->invitedBy (a subject or null), ->admittedAt (UTC),
        // ->payload (what this application stored on the invite code, for source `code`)
        $tree->record($admission->subject, $admission->invitedBy);
        $after = $admission->id;
    }
    $store->rememberAdmissionId($after);
} while ($page->nextAfter !== null);

$one = $client->forSubject($user->oauth_subject); // null when the provider has none
```

Every page is validated against contract version 1 and accepted whole or not at all: ids strictly
increase, subjects are non-empty strings, `admitted_at` is an instant with an explicit offset, and
`payload` is a JSON object only on a `code` admission. A page may be up to 2 MiB, room for 500
admissions each carrying a code's 2 KB payload.
Failures throw `ApplicationAdmissionsUnavailable` with a `reason`:

| Reason | Meaning |
| --- | --- |
| `no_access_list` | The provider keeps no admissions for this application: its access list is not active |
| `throttled` | HTTP 429; `retryAfter` carries the provider's delay when it sent one |
| `not_configured`, `untrusted_url` | The OAuth client settings are missing, or the base URL is not trusted HTTPS |
| `invalid` | The response is not the contract |
| `unavailable` | Anything else |

Failures never carry a credential, a response body or the transport's exception. Nothing is lost
by failing: admissions stay on the provider, so the next run reads from the same id.

## Code redemptions

Every person who redeems one of this application's invite codes is recorded once per code, at the
provider signed in, by accepting the invitation a code sent them, or through
`ApplicationInviteCodes::redeem()`. A code with a payload (a season, say) is an entitlement: read
its redemptions to give people what it carries, whoever they are and wherever they redeemed it.

```php
$page = $client->redemptions($after, 200);                    // every redemption, oldest first
$mine = $client->redemptionsFor($user->oauth_subject);        // one person's, across pages
foreach ($mine as $redemption) {
    // $redemption->codeId, ->subject, ->redeemedAt (UTC), ->payload (the code's, or null)
}
```

Pages are validated the same way (contract version 1, strictly increasing ids, a payload that is a
JSON object or null, and only the subject asked for), and fail with the same reasons.

Admissions are a provider fact, not an application permission. What an admitted person may do
inside the application stays the application's decision.
