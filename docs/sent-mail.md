# Reporting the mail the package sends

After each message the package sends itself, it dispatches
`BWH\Auth\Events\AuthMailSent` with the message id the mail transport assigned. An
application that records its outbound mail can record these messages too, then attach
delivery feedback (a bounce, a complaint) to them. For an application whose sign-in depends
on an emailed code, a hard bounce otherwise leaves the person unable to sign in with nothing
on record to say why.

Nothing changes when no listener is registered: no configuration, no migration.

## The event

| Property | Type | Value |
| --- | --- | --- |
| `kind` | `string` | One of the kinds below |
| `userId` | `int\|string\|null` | The account's `getAuthIdentifier()` |
| `subject` | `?string` | The account's provider subject, read from `provider_identity.binding.subject_column` (`oauth_subject`); null when the record has no such column or no subject |
| `messageId` | `string` | The transport's message id, normalized (see below); never empty |

It carries no address, code, link, token or message body. Look the account up by
`userId` if you need more.

| Kind | Constant | Message |
| --- | --- | --- |
| `sign_in_code` | `AuthMailSent::SIGN_IN_CODE` | The email second factor (`TwoFactorService::startChallenge()`, including a resend): the one-time code and, once the link-secret migration has run, its confirm and report links |
| `password_reset_link` | `AuthMailSent::PASSWORD_RESET_LINK` | The password reset link (`POST /api/auth/forgot-password`) |
| `password_reset_notice` | `AuthMailSent::PASSWORD_RESET_NOTICE` | The notice that the password was reset with that link |
| `password_changed_notice` | `AuthMailSent::PASSWORD_CHANGED_NOTICE` | The notice that a signed-in person changed their password |

`AuthMailSent::KINDS` lists them. These are all the messages the package sends. There is no
separate emailed sign-in link: the second-factor email carries both the code and its links and
is reported once, as `sign_in_code`. Break-glass sign-in links are printed on the application
host, never mailed. Mail an application sends itself, such as its own challenge email built
from `TwoFactorAttempt::linkSecret()`, is not reported.

```php
use BWH\Auth\Events\AuthMailSent;
use Illuminate\Support\Facades\Event;

Event::listen(function (AuthMailSent $sent): void {
    OutboundMailMessage::create([
        'kind' => $sent->kind,
        'user_id' => $sent->userId,
        'provider_message_id' => $sent->messageId,
    ]);
});
```

## The message id

`messageId` is `SentMessage::getMessageId()`, the id the transport reports for the message,
with surrounding whitespace and one pair of enclosing angle brackets removed:
`<202612050000.123456@relay.example.test>` is reported as
`202612050000.123456@relay.example.test`. Normalize the ids in delivery feedback the same way
before comparing, with `AuthMailSent::normalizeMessageId($id)`.

What the id is depends on the transport:

- **API transports** (the Symfony mailer bridges for Brevo, Postmark, Mailgun and others, and
  Laravel's `resend`) report the provider's own id. Brevo's transactional email API returns its
  `messageId` in angle brackets, the same spelling as the `message-id` in its webhooks, so both
  normalize to the same value. That id is the one to match the provider's feedback against.
- **SMTP** reports the `Message-ID` header the mailer generated, unless the server's `250`
  reply names a queue id in a form Symfony recognises (Postfix's `250 2.0.0 Ok: queued as
  4F2A1B`, for example). Then it is that queue id, not the header.
- **Laravel's `ses` and `ses-v2`** report the `Message-ID` header the mailer generated. Amazon's
  own message id, which SES feedback uses, is not the transport id: Laravel adds it as an
  `X-SES-Message-ID` header on the original message, which this event does not carry. A host
  matching SES feedback needs a listener on Laravel's `MessageSent` instead.
- **`log` and `array`** report the generated `Message-ID` header.
- **`failover` and `roundrobin`** report the id of whichever transport delivered the message.

## When it is not dispatched

- Nothing was handed to a transport, so there is no id: `Mail::fake()`, a mailable an
  application has made queueable, or a `MessageSending` listener that cancelled the send.
- The transport reported an empty id.
- The send failed. The exception propagates exactly as before.

## Listener failures

The event is dispatched synchronously, after the send returns and before the package's audit
record for that action. A listener that throws is passed to `report()` and does not fail the
sign-in, reset or password change. A slow listener still delays the response; the reset-link
email is sent inside the password broker's timebox, so put slow work in a queued listener.
