@component('mail::message')
# {{ __('Reset your :app password', ['app' => $appName]) }}

@php($name = (string) data_get($user, config('bherila-auth.users.name_attribute', 'name')))
{{ $name === '' ? __('Hi there,') : __('Hi :name,', ['name' => $name]) }}

{{ __('Use the button below to reset your password.') }}

@component('mail::button', ['url' => $resetUrl])
{{ __('Reset Password') }}
@endcomponent

{{ __('If you did not request a password reset, you can ignore this email.') }}

{{ __('Thanks,') }}<br>
{{ $appName }}
@endcomponent
