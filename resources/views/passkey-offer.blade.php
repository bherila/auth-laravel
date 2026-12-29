<!doctype html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>{{ __('Add a passkey') }}</title>
</head>
@php($button = 'box-sizing: border-box; width: 100%; border: 1px solid #2563eb; border-radius: 6px; background: #2563eb; color: white; padding: 10px 16px; font: inherit; font-weight: 600; line-height: 1.5; cursor: pointer;')
<body style="font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 0; background: #f8fafc; color: #0f172a;">
    <main style="box-sizing: border-box; min-height: 100vh; display: grid; place-items: center; padding: 24px;">
        {{-- Adding a passkey takes a script. Until resources/js/passkey-offer.js runs, or without
             it, the page only confirms the reset and leads on. --}}
        <section id="passkey-offer" style="box-sizing: border-box; width: min(100%, 486px); background: white; border: 1px solid #e2e8f0; border-radius: 8px; padding: 32px; box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08); text-align: center;"
            data-csrf="{{ csrf_token() }}"
            data-options-url="{{ $optionsUrl }}"
            data-register-url="{{ $registerUrl }}"
            data-continue="{{ $continueUrl }}"
            data-name="{{ __(':browser on :system') }}"
            data-waiting="{{ __('Waiting for your passkey…') }}"
            data-retry="{{ __('Try again') }}"
            data-cancelled="{{ __('No passkey was added. The request was cancelled or timed out.') }}"
            data-expired="{{ __("It's been a while since you signed in. Continue without a passkey, and add one later in your account settings.") }}"
            data-failed="{{ __("We couldn't add a passkey. Try again, or continue without one.") }}">
            <p style="margin: 0 0 16px; color: #475569; font-size: 14px; font-weight: 600;">{{ $appName }}</p>

            <div data-part="plain">
                <h1 style="font-size: 24px; margin: 0 0 24px;">{{ __("Password reset. You're signed in.") }}</h1>
                <a href="{{ $continueUrl }}" style="{{ $button }} display: block; text-decoration: none;">{{ __('Continue') }}</a>
            </div>

            <div data-part="offer" hidden>
                <p style="margin: 0 0 20px; border-radius: 6px; background: #f1f5f9; padding: 8px 12px; font-size: 14px;">{{ __("Password reset. You're signed in.") }}</p>
                <h1 style="font-size: 24px; margin: 0 0 12px; text-wrap: balance;">{{ __('Sign in without a password next time') }}</h1>
                <p style="margin: 0; color: #475569;">{{ __('Add a passkey to sign in with your fingerprint, face or device PIN. Your new password keeps working too.') }}</p>
                <p data-part="error" role="alert" style="margin: 16px 0 0; color: #b91c1c;"></p>
                <button type="button" data-part="add" style="{{ $button }} margin-top: 24px;">{{ __('Add a passkey') }}</button>
                <a href="{{ $continueUrl }}" style="{{ $button }} display: block; margin-top: 12px; border-color: #cbd5e1; background: white; color: #0f172a; text-decoration: none;">{{ __('Not now') }}</a>
                <p style="margin: 16px 0 0; color: #475569; font-size: 14px;">{{ __("Only add a passkey on a device that's yours. You can also add one later in your account settings.") }}</p>
            </div>

            <div data-part="added" hidden>
                <h1 data-part="added-heading" tabindex="-1" style="font-size: 24px; margin: 0 0 12px; outline: none;">{{ __('Passkey added') }}</h1>
                <p style="margin: 0 0 24px; color: #475569;">{{ __('Next time, sign in with your passkey instead of your password. You can manage your passkeys in your account settings.') }}</p>
                <a href="{{ $continueUrl }}" style="{{ $button }} display: block; text-decoration: none;">{{ __('Continue') }}</a>
            </div>
        </section>
    </main>
    <script src="{{ $scriptUrl }}" @if (($nonce = \Illuminate\Support\Facades\Vite::cspNonce()) !== null) nonce="{{ $nonce }}" @endif></script>
</body>
</html>
