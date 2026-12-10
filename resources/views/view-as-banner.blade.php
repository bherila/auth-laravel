{{--
    "Viewing as" banner for a session running under a provider-issued view-as (docs/impersonation.md).
    Renders nothing for an ordinary session. Include it at the top of every page layout:

        @include('bherila-auth::view-as-banner')
        @include('bherila-auth::view-as-banner', ['signOutUrl' => '/account/sign-out'])

    "Stop viewing as" posts an ordinary form (with the CSRF token) to the route named `logout`, or
    to `signOutUrl`; the response leaves for the identity provider. Publish the views
    (`--tag=bherila-auth-views`) to restyle it.
--}}
@php
    $bherilaAuthViewAs = \BWH\Auth\OAuth\Impersonation\ImpersonationContext::banner(request(), $signOutUrl ?? null);
@endphp
@if ($bherilaAuthViewAs !== null)
    <div role="region" aria-label="Viewing as another person" data-bherila-auth-view-as
        style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; padding: 10px 16px; background: #fef3c7; border-bottom: 1px solid #f59e0b; color: #451a03; font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 14px;">
        <p style="margin: 0; flex: 1 1 320px;">
            <strong>{{ $bherilaAuthViewAs['actor_name'] }}</strong> is viewing as
            <strong>{{ $bherilaAuthViewAs['user_name'] ?? 'this account' }}</strong>
            until <time datetime="{{ $bherilaAuthViewAs['expires_at'] }}">{{ \Illuminate\Support\Carbon::parse($bherilaAuthViewAs['expires_at'])->utc()->format('Y-m-d H:i') }} UTC</time>.
            <span style="display: block; color: #78350f;">Reason: {{ $bherilaAuthViewAs['reason'] }}</span>
        </p>
        <form method="POST" action="{{ $bherilaAuthViewAs['sign_out_url'] }}" style="margin: 0;">
            @csrf
            <button type="submit" style="border: 0; border-radius: 6px; background: #451a03; color: white; padding: 6px 12px; font-weight: 600; cursor: pointer;">
                Stop viewing as
            </button>
        </form>
    </div>
@endif
