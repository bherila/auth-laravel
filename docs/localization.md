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

Configured text (email subjects, the consent page's wording) is translated when a translation of that
exact sentence exists. The package has one for each default.

## What stays in English

- The JSON messages of the two-factor and passkey endpoints, which clients match on, and everything a
  bearer token or another server receives.
- The audit log, the application log and console commands.

Validation messages, and the broker's answer to a password reset, come from the application's own
`validation.php` and `passwords.php`.

## Changing or adding a translation

The English sentence is the key. An application's own `lang/<locale>.json` wins over the package's:

```json
{ "Confirm Login": "Sí, soy yo" }
```

Another language is one more such file in the application, with the keys of
[`resources/lang/es.json`](../resources/lang/es.json). Views published earlier
(`--tag=bherila-auth-views`) stay as they were: publish them again to have them translated.

In the package, write `__('A whole sentence with :placeholders.')`, or
`BWH\Auth\Support\Translation::of()` for text held in a variable. `TranslationsTest` fails on a sentence
that a language lacks or no longer needs.
