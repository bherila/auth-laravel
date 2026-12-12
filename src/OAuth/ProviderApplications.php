<?php

namespace BWH\Auth\OAuth;

use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use BWH\Auth\OAuth\Session\ProviderBindingResolver;
use BWH\Auth\OAuth\Session\ProviderSession;
use BWH\Auth\OAuth\Session\ProviderSessionExpired;
use BWH\Auth\OAuth\Session\ProviderStatusUnavailable;
use Illuminate\Http\Request;

/**
 * The sibling applications the provider says the signed-in person can move between.
 *
 * The list is a snapshot at sign-in. It can grow stale as grants change. Use the
 * provider launcher for the current list. These links confer no access.
 *
 * Every relying party stores it under the same key so the shape is one thing to reason
 * about rather than five near-identical copies that can drift apart.
 */
final class ProviderApplications
{
    public const SESSION_KEY = 'oauth.applications';

    /**
     * Record the list for the lifetime of the session.
     *
     * Call this from the OAuth callback once the application has decided to admit the
     * person — not from inside the token exchange. A sign-in the application refuses
     * should leave nothing behind in the visitor's session.
     *
     * @param  list<array{key: string, name: string, url: string}>  $applications
     */
    public static function remember(Request $request, array $applications): void
    {
        $request->session()->put(self::SESSION_KEY, $applications);
    }

    /**
     * Navigation for a signed-in page. No provider call, credentials or user identifiers.
     * A restored login without a matching local baseline gets provider links only.
     *
     * @return array{providerUrl: string, launcherPath: string, applications: list<array{key: string, name: string, url: string}>}|null
     */
    public static function switcher(Request $request): ?array
    {
        if (! $request->hasSession() || ImpersonationContext::present($request)
            || ! OAuthClient::isConfigured() || ($user = $request->user()) === null) {
            return null;
        }

        try {
            $binding = app(ProviderBindingResolver::class)->binding($user);
            if ($binding === null || $binding->provider !== config('bherila-auth.oauth_client.provider')) {
                return null;
            }
            $base = app(ReconciliationTransport::class)->baseUrl();
            $baseline = app(ProviderSession::class)->baseline($request, $binding->provider, $binding->subject);
        } catch (ProviderSessionExpired|ProviderStatusUnavailable|ReconciliationFailure) {
            return null;
        }

        $path = self::launcherPath();
        if ($path === null) {
            return null;
        }

        return [
            'providerUrl' => $base,
            'launcherPath' => $path,
            'applications' => $baseline === null ? [] : array_map(
                static fn (array $app): array => ['key' => $app['key'], 'name' => $app['name'], 'url' => $app['url']],
                self::forRequest($request),
            ),
        ];
    }

    /** @internal The same provider route for the switcher and the access-denied redirect. */
    public static function launcherPath(): ?string
    {
        $path = config('bherila-auth.oauth_client.application_launcher_path', '/applications');

        return is_string($path) && preg_match('~^/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+/?$~D', $path) === 1 ? $path : null;
    }

    /**
     * The list to render, or none.
     *
     * Reads defensively because it is the boundary between session state and the page:
     * a session written by an older release, or by a provider that has since changed
     * shape, must degrade to an empty menu rather than a broken layout.
     *
     * @return list<array{key: string, name: string, url: string}>
     */
    public static function forRequest(Request $request): array
    {
        $applications = $request->session()->get(self::SESSION_KEY, []);

        if (! is_array($applications)) {
            return [];
        }

        return array_values(array_filter(
            $applications,
            static fn (mixed $application): bool => is_array($application)
                && is_string($application['key'] ?? null)
                && is_string($application['name'] ?? null)
                && is_string($application['url'] ?? null),
        ));
    }
}
