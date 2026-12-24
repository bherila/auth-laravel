@component('mail::message')
# {{ __('Login Verification') }}

@php($name = (string) data_get($user, config('bherila-auth.users.name_attribute', 'name')))
{{ $name === '' ? __('Hi there,') : __('Hi :name,', ['name' => $name]) }}

{{ $confirmUrl
    ? __('We received a login attempt for your account. Use the code below or click the button to verify it was you.')
    : __('We received a login attempt for your account. Use the code below to verify it was you.') }}

**{{ __('Your verification code is:') }}**

<div style="font-size: 2em; font-weight: bold; letter-spacing: 0.3em; text-align: center; margin: 20px 0;">
{{ $attempt->code }}
</div>

@php($minutes = (int) config('bherila-auth.two_factor.expires_minutes', 15))
{!! strtr(e(__('This code expires in :time.')), [':time' => '**'.e(trans_choice(':count minute|:count minutes', $minutes)).'**']) !!}

@if ($confirmUrl)
@component('mail::button', ['url' => $confirmUrl, 'color' => 'primary'])
{{ __('Confirm Login') }}
@endcomponent
@endif

---

@if ($reportUrl)
**{{ __('Not you?') }}** {{ __('If you did not attempt to log in, report this as suspicious.') }}

@component('mail::button', ['url' => $reportUrl, 'color' => 'error'])
{{ __('Report Suspicious Activity') }}
@endcomponent
@else
**{{ __('Not you?') }}** {{ __('If you did not attempt to log in, do not share this code, and change your password.') }}
@endif

{{ __('Thanks,') }}<br>
{{ $appName }}
@endcomponent
