@component('mail::message')
# {{ __('Your password was changed') }}

@php($name = (string) data_get($user, config('bherila-auth.users.name_attribute', 'name')))
{{ $name === '' ? __('Hi there,') : __('Hi :name,', ['name' => $name]) }}

{{ __('This is a confirmation that the password for your :app account was changed.', ['app' => $appName]) }}

{{ __('If you did not make this change, contact support immediately.') }}

{{ __('Thanks,') }}<br>
{{ $appName }}
@endcomponent
