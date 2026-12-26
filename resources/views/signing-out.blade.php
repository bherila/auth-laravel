<!doctype html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <meta http-equiv="refresh" content="0;url={{ $destination }}">
    <title>{{ $impersonating ? __('Stop viewing as') : __('Signing out') }}</title>
</head>
<body>
    <main>
        <p>{{ $impersonating ? __('Stop viewing as') : __('Signing out') }}…</p>
        <a href="{{ $destination }}" rel="nofollow noreferrer">{{ $impersonating ? __('Stop viewing as') : __('Continue signing out') }}</a>
    </main>
</body>
</html>
