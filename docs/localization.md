# Languages

The package's emails, pages and messages come in English, Spanish (`es`), French (`fr`), Simplified
Chinese (`zh_Hans`) and Traditional Chinese (`zh_Hant`). They follow the application's locale
(`app()->setLocale()`), so an application that stays in English changes nothing.

An application with other codes for Chinese, such as `zh_CN`, uses these codes instead, or copies the
two files under its own names.

## What follows the language

- The emails: the sign-in code, the password reset link, and the notice that a password changed. They
  are in the account's own language when the user model implements Laravel's `HasLocalePreference`, and
  otherwise in the request's.
- The sign-in confirmation and report pages, the emergency sign-in pages, the consent page and the
  "viewing as" banner.
- What a person is told when a request is refused, on a page or in the JSON of the password, API token
  and "view as" endpoints.
- What the package's middleware answers, on every route it guards: an account that is not active, a
  password to confirm, a sign-in link that has ended, a read-only "view as". Clients go by
  the status, and by the `error` or `code` field where there is one, not by the message.

Configured text (email subjects, the consent page's wording) is translated when a translation of that
exact sentence exists. The package has one for each default.

## What stays in English

- The messages the two-factor and passkey controllers put in their JSON, which clients match on, and
  everything a bearer token or another server receives.
- The audit log, the application log and console commands.

Validation messages, and the broker's answer to a password reset, come from the application's own
`validation.php` and `passwords.php`.

## Changing or adding a translation

The English sentence is the key. An application's own `lang/<locale>.json` wins over the package's:

```json
{ "Confirm Login": "Sí, soy yo" }
```

Another language is one more such file in the application, with the keys of
[`resources/lang/es.json`](../resources/lang/es.json). Keep each `:placeholder` spelled as it is in the
English sentence.

Views published earlier stay as they were, in English. Delete the published copies that were never
changed, and the package's own are used. For one with changes, compare it with the package's view and
bring the translated text over by hand. `php artisan vendor:publish --tag=bherila-auth-views` skips
files that exist, and with `--force` it overwrites every one, changes included.

In the package, write `__('A whole sentence with :placeholders.')`, or
`BWH\Auth\Support\Translation::of()` for text held in a variable. `TranslationsTest` fails on a sentence
that a language lacks or no longer needs.
