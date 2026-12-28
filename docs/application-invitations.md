# Application-requested admission invitations

An application that manages its own sharing can ask the identity provider to invite someone who
has never signed in. The invitation admits that person to **this application's sign-in client
only**, with no roles. What they may do inside the application is still the application's to
decide, usually when they first sign in.

This package supplies the client for the provider's invitation endpoints (create, resend, revoke,
status with email delivery, and the actor's invite authority), for this application's own
[invite codes and allowances](#invite-codes-and-allowances), and in-memory fakes for application
tests. Nothing calls the provider until the application does,
and the provider refuses every application until an operator enables it there.

## Trust model

- **The application authenticates as itself**: a client credentials access token for its own
  sign-in client (`bherila-auth.oauth_client`), with exactly the scope `invitations:admit`.
- **It names the person asking** in an actor assertion: an RS256 JWS signed with a key pair the
  application holds for this purpose alone, whose public half the provider pins.
- **The provider relies on the application's authority check.** It verifies only that the actor
  is an active provider account with a current grant to this application's client. Decide that
  the actor may invite *before* calling.
- **The link is a bearer credential.** It is returned on every create and resend so the person who
  asked can copy it. Show it only to them, never log it, and never return it to automated agents.

## Configuration

The client uses the sign-in client's settings (`bherila-auth.oauth_client.base_url`,
`client_id`, `client_secret` and `token_path`) and these:

| Key (`bherila-auth.application_invitations.*`) | Environment | Default | Meaning |
|---|---|---|---|
| `issuer` | `BHERILA_AUTH_INVITATION_ISSUER` | `oauth_client.base_url` | The provider's exact HTTPS issuer, optionally including an embedded mount such as `/auth`. Mount segments use letters, digits, `_` and `-`. Requests go here, and each assertion's audience is this value plus the endpoint path, byte for byte. |
| `key_id` | `BHERILA_AUTH_INVITATION_KEY_ID` | none | The key id the provider pinned this application's public key under. |
| `private_key_path` | `BHERILA_AUTH_INVITATION_PRIVATE_KEY_PATH` | none | A readable PEM file holding the RSA private key (at least 2048 bits). |
| `private_key` | `BHERILA_AUTH_INVITATION_PRIVATE_KEY` | none | The PEM itself; escaped `\n` newlines are accepted. Set exactly one of this and `private_key_path`. |
| `private_key_passphrase` | `BHERILA_AUTH_INVITATION_PRIVATE_KEY_PASSPHRASE` | none | The key's passphrase, if it has one. |
| `timeout_seconds` | `BHERILA_AUTH_INVITATION_TIMEOUT_SECONDS` | `10` | Total time per request, clamped to 1 through 30. Connecting takes at most 3. |
| `token_cache_store` | `BHERILA_AUTH_INVITATION_TOKEN_CACHE_STORE` | default store | Where the token is kept between requests, encrypted with the application key. `false` keeps it in the current process only. |

Generate the key pair for this purpose alone, separate from the application's OAuth and delegated
access keys, keep the private key in the application's secret store, and give the operator the
public key and key id. The provider also has to allow the client credentials grant on the
application's sign-in client.

Any missing or invalid setting refuses every call with `ApplicationInvitationMisconfigured`
(`not_configured`) before anything is sent: no client id or secret, no key id, both or neither key
setting, an unreadable or non-RSA key, a key under 2048 bits, or an issuer that is not HTTPS
(loopback HTTP is allowed in `local` and `testing`), has credentials, a query, a fragment,
or an invalid mount path (including dot segments, encoded characters or empty segments).

## Calling it

Resolve `BWH\Auth\OAuth\Invitations\ApplicationInvitations` from the container. Every call names
the actor by their **provider subject**, the `sub` the provider's user endpoint returned for them
(1 to 64 ASCII letters and digits, case-sensitive: a decimal id or an opaque value), which the
application stores in its provider binding.

```php
use BWH\Auth\OAuth\Invitations\ApplicationInvitationConflict;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationInvalid;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationRateLimited;
use BWH\Auth\OAuth\Invitations\ApplicationInvitations;

// The application's own check comes first: may this manager invite?
$issued = app(ApplicationInvitations::class)->create($manager->oauth_subject, $email);

// When the provider's access list sets invite rules, it decides too. Ask before showing the form:
$authority = app(ApplicationInvitations::class)->authority($manager->oauth_subject);
$authority->inForce;    // false: no provider rules, the application's own check is the only one
$authority->allowed;    // whether a create would be accepted now
$authority->refusal;    // InviteNotPermitted, InviteAllowanceSpent or InviteAllowanceExpired, or null
$authority->remaining;  // invitations left, or null for no limit
$authority->expiresAt;  // when they lapse, or null

$issued->id;         // int: keep it for resend and revoke
$issued->status;     // 'pending'
$issued->expiresAt;  // DateTimeImmutable, UTC, seven days out
$issued->link();     // the acceptance link: a secret, for the manager only
$issued->emailSent;  // whether the provider's email was accepted for delivery

$resent = app(ApplicationInvitations::class)->resend($manager->oauth_subject, $issued->id);   // new link and expiry
$revoked = app(ApplicationInvitations::class)->revoke($manager->oauth_subject, $issued->id);  // RevokedInvitation{id, status: 'revoked'}

// Where the invitation stands now, and whether its email arrived. Changes nothing.
$status = app(ApplicationInvitations::class)->status($manager->oauth_subject, $issued->id);
$status->status;     // 'pending', 'expired', 'revoked' (a superseded one too) or 'accepted'
$status->expiresAt;  // DateTimeImmutable, UTC
$status->acceptedBy; // the subject of the account that accepted; null until then, or when not known
$status->delivery;   // InvitationDelivery, or null when the provider recorded no email
$status->delivery?->state;         // 'sent_to_provider', 'delivered', 'bounced' or 'complained'
$status->delivery?->bounceType;    // 'hard' or 'soft' for a bounce, otherwise null
$status->delivery?->at;            // DateTimeImmutable, UTC, when it reached that state
```

- **Create** supersedes this application's pending invitation to the same address. The answer is
  identical whether or not the address has a provider account.
- **Resend** works on a pending or expired invitation; the old link stops working at once.
- **Revoke** is idempotent. An accepted invitation cannot be revoked: remove the person's access in
  the application instead.
- **Status** reads one invitation and the delivery of the newest email sent about it (the
  invitation, or a code that proves the address); it carries no link. `sent_to_provider` means only
  that the provider's mail service took the message: mail the provider sends over SMTP stays there.
  A state only ever moves to a stronger claim, so a late `delivered` never hides a bounce. A `hard`
  bounce means the address needs correcting; a resend starts a new email with nothing known about
  it. Needs auth-manager with the status endpoint; an older provider answers `unavailable` (404).

To give something to whoever accepts an invitation, record it with the invitation's id and apply it
only to the account whose provider subject equals `acceptedBy`. Never match on the address: the
account's address can change after it accepts, and someone else can take the old one. `acceptedBy` is
null when the account was deleted, and from a provider that does not report it, so an accepted
invitation without a subject gives nothing.

The mail service's own bounce text is not returned: it can name the mailbox or its domain in ways
no sanitizer reliably recognises. Provider administrators see it on the application's access page.

The link is not a property of `IssuedInvitation`, so no way of turning one into text or an array
(`json_encode()`, `print_r()`, `var_export()`, `serialize()`, an array cast, `dump()`) discloses
it. Read `$issued->link()` explicitly where the manager should see it. A copy restored from
serialization carries no link, and `link()` throws `LogicException` for it.

The address is sent exactly as given; the provider validates it. An empty address, one over 255
characters or one that is not UTF-8 is refused before sending (`ApplicationInvitationInvalid` with
a null `status`). An actor subject not in the provider's form, or an invitation id under 1, throws
`InvalidArgumentException`.

## Invite codes and allowances

The same client, key and actor assertion reach this application's own invite codes and invite
allowances at the provider. `ApplicationInvitationClient` implements both interfaces; resolve them
from the container.

```php
use BWH\Auth\OAuth\Invitations\ApplicationInviteAllowances;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodeInvalid;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodes;

$codes = app(ApplicationInviteCodes::class);

// Managing needs AUTH_MANAGER_APPLICATION_ADMINISTRATION at the provider, and this application's
// own decision that the actor may.
$created = $codes->createCode($admin->oauth_subject, maxUses: 50, code: 'SPRING-2027', label: 'Spring',
    expiresAt: $season->ends_at, payload: ['season_id' => $season->id]);
$created->plaintext;       // the code's text: returned only now, the provider keeps a hash
$created->code;            // InviteCode{id, hint, label, maxUses, uses, expiresAt, revokedAt, status, payload, createdAt}
$codes->codes($admin->oauth_subject);          // list<InviteCode>, newest first, never their text
$codes->revokeCode($admin->oauth_subject, $created->code->id);

// Redeeming needs only what invitations need: the person signed in here redeems for themselves.
try {
    $redemption = $codes->redeem($user->oauth_subject, $request->input('code'));
    $redemption->payload;  // the code's payload, every time
    $redemption->redeemed; // false: they had redeemed it before, or it only admits and they were in
} catch (ApplicationInviteCodeInvalid) {
    // unknown, used up, revoked, expired or another application's: one answer for all
}

$allowances = app(ApplicationInviteAllowances::class);
$allowances->allowances($admin->oauth_subject);  // InviteAllowanceList{inForce, defaultAllowance, allowances}
$allowances->setAllowance($admin->oauth_subject, $member->oauth_subject, 5, add: true);  // InviteAllowance
$allowances->removeAllowance($admin->oauth_subject, $member->oauth_subject);           // false when there was none
```

- A code with a payload is spent once per person and answers with its payload every time; a code
  without one spends nothing for someone already admitted. To learn what people redeemed at the
  provider itself (signed in, or by accepting the invitation a code sent them), read
  [`ApplicationAdmissionsClient::redemptions()`](application-admissions.md#code-redemptions).
- `add` adds to what is left now: nothing of a lapsed allowance, the application's default for
  someone who never had one. The expiry given, or none, covers the whole balance. Invitations then
  spend it ([Who may invite](#calling-it): `authority()`).
- Refusals use the same exceptions: `ApplicationInviteCodeInvalid` (`invalid_code`),
  `ApplicationInvitationMisconfigured` for `administration_not_enabled` and `access_list_inactive`,
  `ApplicationInvitationNotFound` for `code_not_found` and `subject_not_found`.
- Arguments are checked before sending (`InvalidArgumentException`): uses 1 to 100,000, a code of
  at most 64 characters, a label of at most 120, a payload that is a JSON object of at most 2 KiB,
  an allowance of 0 to 10,000, subjects in the provider's form.
- A list answer may be up to 2 MiB (500 codes with their payloads); every other answer, 16 KiB.

## Several things waiting on one address

The provider keeps one pending invitation for each address. When two trips, say, are shared with
the same person before they sign up, both wait on that invitation. Store its id with each, and let
`AddressInvitations` send it again rather than replace it, and revoke it once nothing waits:

```php
use BWH\Auth\OAuth\Invitations\AddressInvitations;

try {
    $addresses->exclusively($email, function () use ($addresses, $actor, $email): void {
        $issued = $addresses->send($actor, $email, Membership::waitingFor($email)->max('provider_invitation_id'));
        Membership::waitingFor($email)->update(['provider_invitation_id' => $issued->id]);
    });
} catch (LockTimeoutException|ApplicationInvitationException $failure) {
    $delay = AddressInvitations::retryDelay($failure, $this->attempts());
    $delay === null ? $this->markFailed($failure) : $this->release($delay);
}
```

- Read what waits, call the provider and write the result inside one `exclusively()`, for a send
  and for a revoke. It uses a cache lock, so every worker needs the same cache store.
- `revoke()` answers false when the invitation was already accepted or gone.
- `retryDelay()` is null for a refusal that trying again cannot fix.

## Personal links

Someone can invite one person with a link they share themselves, by text message say. It uses the
same client, key and actor assertion, needs what an email invitation needs, and spends the same
allowance; the provider needs no further setting. The provider must have
`/api/application-invite-links`; an older one answers `ApplicationInvitationUnavailable` with status 404.

```php
use BWH\Auth\OAuth\Invitations\ApplicationInviteLinks;

$links = app(ApplicationInviteLinks::class);
$made = $links->createLink($user->oauth_subject, payload: ['trip_id' => 7]); // payload is optional
$made->url;                                  // the provider's page: only now, never again
$links->links($user->oauth_subject);         // their own, newest first
$links->revokeLink($user->oauth_subject, $made->link->id);
```

- Whoever joins with the link first uses it. For one address only, send an email invitation.
- `status` is `active`, `used`, `revoked` or `expired`. Revoking an unused link gives its invitation
  back; revoking a used one changes nothing.
- The link is a credential. To show it again, keep an encrypted copy, and never log it: see below.
- An application page of its own can come first, to say who is inviting: send the visitor on to
  `url`. Someone already signed in to the application can use `ApplicationInviteCodes::redeem()`
  with `$made->code` instead.
- The person admitted has the link's maker as their inviter in
  [admissions](application-admissions.md).

To let people copy a link again, or to open it on a page of your own, keep a record of it: a model
that implements `BWH\Auth\Invitations\StoredInviteLink` with the `HasInviteLink` trait, whose comment
lists the columns.

```php
$record = TripLink::keepInviteLink($links->createLink($user->oauth_subject), ['trip_id' => 7]);

TripLink::query()->usableInviteCode($code)->first();          // the page a visitor opens
app(StoredInviteLinks::class)->cancel($record, $subject);     // `revoked`, or `used` if someone was first
app(StoredInviteLinks::class)->refresh($subject, $records);   // on a schedule: which were used
```

- The code and the provider's address are encrypted, left out of arrays and JSON, and cleared once
  the link is over.
- Send a visitor on to `provider_url`. The provider checks the link again; the record only decides
  what your page shows.
- `$subject` is the person who made the link, also when someone else cancels it.

A link can also stand for something of the application's own, such as a place on a trip. Make it with
a payload, so the provider records its use by someone who already has access too, and then:

- **Someone new** signs up through `provider_url`. When they first sign in to the application,
  `StoredInviteLinks::usedBy($theirSubject)` lists the ids of the links they used; give them what
  those records stand for. If the provider cannot answer, let them in and ask again next time.
- **Someone with an account** accepts on the application's own page. `cancel()` the link first: only
  on `revoked` is it theirs, because `used` means someone else signed up with it.
- Do both inside `StoredInviteLinks::exclusively($record, ...)`, reading the record again there.
- When what the link stands for is deleted, dispatch `RevokeInviteLink` for each link still active.

`BWH\Auth\Testing\FakeApplicationInviteLinks::swap(remaining: 2)` stands in for the provider in tests.

## Failures

Every failure is an `ApplicationInvitationException`. Catch the subclass for the kind, and read
`$e->error` (an `ApplicationInvitationError`) for the exact reason. `$e->status` is the provider's
HTTP status, null when nothing was answered, and `$e->retryAfter` its `Retry-After` in seconds.
Messages are fixed per reason; no exception carries the address, the link, a token, the assertion,
a response body or the transport's exception.

| Exception | `error` (status) | What to do |
|---|---|---|
| `ApplicationInvitationMisconfigured` | `not_configured`, `token_refused` (400/401 from the token endpoint), `invalid_token` (401), `insufficient_scope` (403), `application_not_enabled` (403), `invalid_actor_assertion` (401), `replayed_actor_assertion` (401), `invalid_configuration` (503) | Tell the manager invitations are unavailable and alert an operator; retrying does not help. |
| `ApplicationInvitationActorNotEligible` | `actor_not_eligible` (403) | The manager cannot sign in to this application at the provider. |
| `ApplicationInvitationNotPermitted` | `invite_not_permitted` (403), `invite_allowance_spent` (403), `invite_allowance_expired` (403) | The provider's invite rules refuse the manager; `authority()` says why beforehand. |
| `ApplicationInvitationInvalid` | `invalid_request` (422, or null when refused here) | Show `$e->errors` (messages by field; they never repeat the address). |
| `ApplicationInvitationNotFound` | `invitation_not_found` (404) | The id was not requested through this application's client. |
| `ApplicationInvitationConflict` | `invitation_not_pending` (409), `invitation_accepted` (409), `concurrent_invitation` (409) | Refresh the invitation's state; `concurrent_invitation` may be tried again. |
| `ApplicationInvitationRateLimited` | `rate_limited` (429) | `$e->limit` is `application`, `actor`, `recipient`, or null for the provider's coarse request throttle. |
| `ApplicationInvitationUnavailable` | `mail_unavailable` (503), `replay_storage_unavailable` (503), `unavailable` (unreachable, or a status the contract does not define), `invalid_response` (an answer outside the contract) | Try again later. |

A provider `error` code is trusted only at the status the contract gives it; anything else is
`unavailable`. A refused request changed nothing at the provider. After `unavailable` or
`invalid_response` the outcome is unknown: a create may have happened, and creating again simply
supersedes it.

## What is sent

The invitation calls `POST` to the issuer:

| Operation | Path | Body | Success |
|---|---|---|---|
| Create | `/api/application-invitations` | `{"email":"<address>"}` | `201` |
| Resend | `/api/application-invitations/{id}/resend` | `{}` | `200` |
| Revoke | `/api/application-invitations/{id}/revoke` | `{}` | `200` |
| Status | `/api/application-invitations/{id}/status` | `{}` | `200` |
| Authority | `/api/application-invitations/authority` | `{}` | `200` |

Codes and allowances `POST` the same way under `/api/application-invite-codes` and
`/api/application-invite-allowances`, with the same token and assertion.

Headers: `Authorization: Bearer <token>`, `Actor-Assertion: <JWS>`, `Content-Type:
application/json`, `Accept: application/json`.

The token comes from `POST <issuer><token_path>` with `grant_type=client_credentials`, the client
id and secret, and `scope=invitations:admit`. It is reused until 30 seconds before `expires_in`,
cached under a key derived from the issuer, client id, secret and scope, so a rotated secret never
reuses an old token. If the provider refuses a *reused* token as `invalid_token`, which it decides
before reading the assertion or changing anything, the client fetches one new token and sends once
more with a new assertion. Nothing else is retried.

The assertion's header is exactly `{alg: RS256, typ: application-invitation+jwt, kid}`. Its claims
are exactly:

| Claim | Value |
|---|---|
| `iss` | `oauth_client.client_id` |
| `sub` | the actor's provider subject |
| `aud` | the exact URL called: issuer plus path |
| `iat`, `exp` | integer seconds, `exp` = `iat` + 60 |
| `jti` | 64 lowercase hex characters, new for every request |
| `method` | `POST` |
| `body_sha256` | lowercase hex SHA-256 of the exact body bytes sent |

The package's tests sign with this client and verify with a verbatim copy of the provider's
verifier, so an assertion the provider would refuse fails the suite.

Requests never follow redirects, are bounded in connect and total time, and read at most 16 KiB of
any answer (2 MiB for a code or allowance list). Invitation answers are checked field by field: the status must be `201` or `200` as above,
the `id` an integer (the same id for resend, revoke and status), `status` exactly `pending` or `revoked`
(any of `pending`, `expired`, `revoked` or `accepted` for status),
`expires_at` a UTC `Y-m-d\TH:i:s\Z` instant, `link` an absolute HTTPS URL without credentials (loopback HTTP in `local` and `testing`), and
`email_sent` a boolean. A status answer's `delivery` may be absent or null; otherwise its `state`
must be one of the four, `bounce_type` present, and `hard` or `soft` exactly when `state` is `bounced` (null otherwise),
and `at` a UTC instant. Its `accepted_by` may be absent or null; otherwise it must be a provider
subject, on an accepted invitation.

## Testing an application

`BWH\Auth\Testing\FakeApplicationInvitations` is an in-memory provider. `swap()` binds it in place
of the client and returns it:

```php
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\InvitationDelivery;
use BWH\Auth\Testing\FakeApplicationInvitations;

$invitations = FakeApplicationInvitations::swap();

$this->actingAs($manager)->post('/settings/contacts', ['email' => 'person@example.test']);

$invitations->assertCreated('person@example.test', actor: $manager->oauth_subject);
$invitations->calls();              // every call: operation, actor, email, invitation_id, result, error
$invitations->invitation(1);        // the fake provider's view: status, expires_at, link, ...

// Script the next call of an operation; the refusal is the client's own exception for the reason.
$invitations->refuseNext('create', ApplicationInvitationError::RateLimited, retryAfter: 60, limit: 'actor');
$invitations->refuseNext('resend', ApplicationInvitationError::InvitationNotPending);
$invitations->respondNext('create', $issuedInvitation);

$invitations->accept(1);            // the recipient accepted: revoke and resend now refuse
$invitations->accept(1, 'person1'); // the same, and status() names the subject that accepted

// What the provider's mail service says about invitation 1's newest email, as status() answers it.
$invitations->withDelivery(1, new InvitationDelivery('bounced', 'hard', new DateTimeImmutable('2026-10-12T12:03:00Z')));
$invitations->refuseNext('status', ApplicationInvitationError::InvitationNotFound);

// The provider's invite rules for one actor: authority() answers them, create() enforces and spends.
$invitations->withAuthority($manager->oauth_subject, new InviteAuthority(inForce: true, allowed: true, remaining: 2));
$invitations->assertResent(1);
$invitations->assertRevoked(1);
$invitations->assertNotCreated();
$invitations->assertNothingRequested();
$invitations->assertRequestCount(2, 'create');
```

`BWH\Auth\Testing\FakeApplicationInviteCodes::swap()` stands in for codes and allowances the same
way, for a person already admitted: `createCode()`, `redeem()` and the rest behave as the provider
does, `redeemers($codeId)` and `assertRedeemed($codeId, $subject)` show who redeemed what, and
`refuseNext($reason)` refuses the next call. It shares no state with `FakeApplicationInvitations`.

Unscripted, the fake behaves as the provider does: ids count up from 1; a create supersedes the
pending invitation to the same address (case-insensitive) and returns a new link
(`https://identity.example.test/invitations/fake-…`); resend and revoke answer
`invitation_not_found` for an id it did not create; resend refuses a revoked or accepted invitation;
revoke refuses an accepted one and is otherwise idempotent; invitations expire seven days after
their create or resend (it follows the test clock); `status()` answers `invitation_not_found` for an
id it did not create, and otherwise the invitation with the delivery `withDelivery()` gave it, which
is none until then and none again after a resend. It refuses an address that fails
`FILTER_VALIDATE_EMAIL` with `invalid_request` (422), and checks arguments exactly as the client
does. Without `withAuthority()`, `authority()` answers that no provider rules are in force. It
sends nothing over HTTP.

## Browser review

`InvitationReview` stores a proposal of up to 20 addresses (send) or invitation IDs
(resend or revoke) in the shared cache for ten minutes. Call `propose` with an
application, actor and grant binding derived on the server. Recompute that binding
from current authority for every read and confirmation. Use a dedicated cache namespace
and a store that supports atomic add. Never send the session or confirmation to an agent.

Render `preview` in the authenticated browser, showing the action, audience and every
recipient. Pass a server-side session identifier to both preview and claim. Protect
confirmation with CSRF. Claim once before sending and recheck permissions for each
item. Stop on uncertainty and review the invitation history before another attempt.
The helper neither sends mail nor grants access.

`ReferralDirectory::members` joins admissions to an already authorized list of local
members from a single provider and application. Supply each member's id, subject, label
and optional existing parent. The result omits provider subjects, preserves existing
links and rejects cycles or ambiguous bindings. Use the first admission for referrals,
and keep subsequent code redemptions separate for entitlement checks.
