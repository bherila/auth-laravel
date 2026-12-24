<!doctype html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <meta name="robots" content="noindex, nofollow">
    <title>{{ __('Link Unavailable') }}</title>
</head>
<body style="font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 0; background: #f8fafc; color: #0f172a;">
    <main style="min-height: 100vh; display: grid; place-items: center; padding: 24px;">
        <section style="box-sizing: border-box; width: min(100%, 486px); background: white; border: 1px solid #e2e8f0; border-radius: 8px; padding: 32px; box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08); text-align: center;">
            <h1 style="font-size: 24px; margin: 0 0 12px;">{{ $message }}</h1>
            <p style="margin: 0; color: #475569;">{{ __('Ask the operator for a new link.') }}</p>
        </section>
    </main>
</body>
</html>
