{{--
    "Viewing as" banner for a session running under a provider-issued view-as (docs/impersonation.md).
    Renders nothing for an ordinary session. Include it at the top of every page layout:

        @include('bherila-auth::view-as-banner')
        @include('bherila-auth::view-as-banner', ['signOutUrl' => '/account/sign-out'])
        @include('bherila-auth::view-as-banner', ['sticky' => true])

    "Stop viewing as" posts an ordinary form (with the CSRF token) to the route named `logout`, or
    to `signOutUrl`; the response leaves for the identity provider.

    `sticky` keeps it in view while the page scrolls; place it below a sticky header with the
    `--bherila-auth-view-as-top` and `--bherila-auth-view-as-z` custom properties. It follows a
    dark theme set by a `dark` class or `data-theme="dark"` on an ancestor.

    A small script counts down to the deadline in the viewer's own time, turns the banner red in
    the last two minutes and says when the view has ended. It carries the page's CSP nonce
    (`cspNonce`, or Vite's when one is set); where it cannot run, the banner still shows the
    deadline in UTC. Publish the views (`--tag=bherila-auth-views`) to restyle it.
--}}
@php
    $bherilaAuthViewAs = \BWH\Auth\OAuth\Impersonation\ImpersonationContext::banner(request(), $signOutUrl ?? null);
@endphp
@if ($bherilaAuthViewAs !== null)
    @php
        $bherilaAuthViewAsNonce = $cspNonce ?? (class_exists(\Illuminate\Foundation\Vite::class) ? \Illuminate\Support\Facades\Vite::cspNonce() : null);
        $bherilaAuthViewAsPerson = $bherilaAuthViewAs['user_name'] ?? 'another person';
        $bherilaAuthViewAsNonceAttribute = is_string($bherilaAuthViewAsNonce) && $bherilaAuthViewAsNonce !== '' ? ' nonce="'.e($bherilaAuthViewAsNonce).'"' : '';
    @endphp
    <style{!! $bherilaAuthViewAsNonceAttribute !!}>
        .bherila-auth-view-as { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; padding: 10px 16px; background: #fef3c7; border-bottom: 1px solid #f59e0b; color: #451a03; font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 14px; line-height: 1.4; }
        .bherila-auth-view-as--sticky { position: sticky; top: var(--bherila-auth-view-as-top, 0); z-index: var(--bherila-auth-view-as-z, 30); }
        .bherila-auth-view-as__text { flex: 1 1 320px; }
        .bherila-auth-view-as__text p, .bherila-auth-view-as__form { margin: 0; }
        .bherila-auth-view-as__meta { color: #78350f; }
        .bherila-auth-view-as .bherila-auth-view-as__deadline { display: inline-block; margin-top: 4px; padding: 1px 8px; border-radius: 999px; background: #fde68a; font-variant-numeric: tabular-nums; }
        .bherila-auth-view-as__stop { border: 0; border-radius: 6px; background: #451a03; color: #ffffff; padding: 6px 12px; font: inherit; font-weight: 600; cursor: pointer; }
        .bherila-auth-view-as__stop:focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }
        .bherila-auth-view-as__live { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
        .bherila-auth-view-as[data-ending-soon] { background: #fee2e2; border-bottom-color: #ef4444; color: #450a0a; }
        .bherila-auth-view-as[data-ending-soon] .bherila-auth-view-as__meta { color: #7f1d1d; }
        .bherila-auth-view-as[data-ending-soon] .bherila-auth-view-as__deadline { background: #fca5a5; }
        .bherila-auth-view-as[data-ending-soon] .bherila-auth-view-as__stop { background: #450a0a; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as { background: #451a03; border-bottom-color: #b45309; color: #fef3c7; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as .bherila-auth-view-as__meta { color: #fde68a; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as .bherila-auth-view-as__deadline { background: #78350f; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as .bherila-auth-view-as__stop { background: #fef3c7; color: #451a03; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as[data-ending-soon] { background: #450a0a; border-bottom-color: #b91c1c; color: #fee2e2; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as[data-ending-soon] .bherila-auth-view-as__meta { color: #fecaca; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as[data-ending-soon] .bherila-auth-view-as__deadline { background: #7f1d1d; }
        :is(.dark, [data-theme="dark"]) .bherila-auth-view-as[data-ending-soon] .bherila-auth-view-as__stop { background: #fee2e2; color: #450a0a; }
    </style>
    <div role="region" aria-label="Viewing as another person" data-bherila-auth-view-as
        class="bherila-auth-view-as{{ ($sticky ?? false) ? ' bherila-auth-view-as--sticky' : '' }}">
        <div class="bherila-auth-view-as__text">
            <p>
                <strong>You're viewing as {{ $bherilaAuthViewAsPerson }}.</strong>
                @if ($bherilaAuthViewAs['read_only'])
                    <span>Read-only: nothing you do here is saved or sent.</span>
                @endif
            </p>
            <p class="bherila-auth-view-as__meta">
                Opened by {{ $bherilaAuthViewAs['actor_name'] }}@if (trim($bherilaAuthViewAs['reason']) !== '') · Reason: {{ $bherilaAuthViewAs['reason'] }}@endif
            </p>
            <p class="bherila-auth-view-as__deadline" data-bherila-auth-view-as-deadline>Ends at <time datetime="{{ $bherilaAuthViewAs['expires_at'] }}">{{ \Illuminate\Support\Carbon::parse($bherilaAuthViewAs['expires_at'])->utc()->format('Y-m-d H:i') }} UTC</time></p>
            <p class="bherila-auth-view-as__live" aria-live="polite" data-bherila-auth-view-as-live></p>
        </div>
        <form method="POST" action="{{ $bherilaAuthViewAs['sign_out_url'] }}" class="bherila-auth-view-as__form">
            @csrf
            <button type="submit" class="bherila-auth-view-as__stop">Stop viewing as</button>
        </form>
    </div>
    <script{!! $bherilaAuthViewAsNonceAttribute !!}>
        (function () {
            document.querySelectorAll('[data-bherila-auth-view-as]:not([data-counting])').forEach(function (banner) {
                var line = banner.querySelector('[data-bherila-auth-view-as-deadline]');
                var time = line && line.querySelector('time');
                var live = banner.querySelector('[data-bherila-auth-view-as-live]');
                var deadline = time ? Date.parse(time.getAttribute('datetime')) : NaN;
                if (isNaN(deadline) || !live) return;
                banner.setAttribute('data-counting', '');
                var at = new Date(deadline).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
                var warned = false;
                var timer;
                function left(ms) {
                    var total = Math.max(0, Math.ceil(ms / 1000));
                    var h = Math.floor(total / 3600), m = Math.floor((total % 3600) / 60), s = String(total % 60).padStart(2, '0');
                    return h > 0 ? h + ':' + String(m).padStart(2, '0') + ':' + s : m + ':' + s;
                }
                function tick() {
                    var ms = deadline - Date.now();
                    if (ms <= 0) {
                        banner.setAttribute('data-ending-soon', '');
                        line.textContent = 'This view has ended. Your next page load returns you to the identity provider.';
                        live.textContent = 'This view has ended.';
                        window.clearInterval(timer);
                        return;
                    }
                    if (ms <= 120000) {
                        banner.setAttribute('data-ending-soon', '');
                        if (!warned) {
                            warned = true;
                            live.textContent = 'Less than two minutes left.';
                        }
                    }
                    line.textContent = 'Ends in ' + left(ms) + ' · ' + at;
                }
                timer = window.setInterval(tick, 1000);
                tick();
            });
        })();
    </script>
@endif
