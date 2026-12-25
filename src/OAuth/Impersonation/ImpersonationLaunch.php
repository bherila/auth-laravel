<?php

namespace BWH\Auth\OAuth\Impersonation;

use BWH\Auth\OAuth\OAuthClient;
use Carbon\CarbonImmutable;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Start a provider-issued "view as" from the launch URL the provider opened
 * (`<launch_url>?impersonation=<handle>`, docs/impersonation.md).
 *
 * The handle is forwarded to the provider's authorization endpoint with an ordinary
 * authorization-code flow, and that flow's `state` is remembered: only the callback of this
 * flow may accept an identity that carries `act`.
 */
final class ImpersonationLaunch
{
    /** The query parameter the provider puts the handle in, and the one it is forwarded in. */
    public const PARAMETER = 'impersonation';

    public const SESSION_KEY = 'bherila_auth.impersonation_launch';

    /** How long a launched flow may take to come back, in seconds. */
    private const LIFETIME_SECONDS = 600;

    public static function requested(Request $request): bool
    {
        return $request->query->has(self::PARAMETER);
    }

    /**
     * The redirect to the provider, carrying the handle.
     *
     * @throws HttpException (403) when the application has
     *                             not turned the feature on, or the handle is malformed
     */
    public static function start(Request $request, OAuthClient $oauth): RedirectResponse
    {
        abort_unless(ImpersonationContext::enabled(), 403, __('Viewing as another person is not enabled for this application.'));
        $handle = $request->query(self::PARAMETER);
        abort_unless(is_string($handle) && preg_match('/^[A-Za-z0-9]{32,128}$/D', $handle) === 1, 403, __('The view-as link is invalid.'));

        // A page someone meant to return to before this does not apply to the person viewed as.
        $request->session()->forget('url.intended');

        $redirect = $oauth->redirect($request);
        $target = $redirect->getTargetUrl();
        parse_str((string) parse_url($target, PHP_URL_QUERY), $query);
        $state = $query['state'] ?? null;
        abort_unless(is_string($state) && $state !== '', 500, 'The sign-in could not be started.');

        $request->session()->put(self::SESSION_KEY, [
            'state' => hash('sha256', $state),
            'at' => CarbonImmutable::now()->getTimestamp(),
        ]);

        return redirect()->away($target.'&'.http_build_query([self::PARAMETER => $handle]));
    }

    /** Whether this callback belongs to a flow launched for a view-as. Single use. */
    public static function pull(Request $request): bool
    {
        if (! $request->hasSession()) {
            return false;
        }
        $launch = $request->session()->pull(self::SESSION_KEY);
        $state = $request->query('state');

        return is_array($launch) && is_string($launch['state'] ?? null) && is_int($launch['at'] ?? null)
            && is_string($state) && $state !== ''
            && hash_equals($launch['state'], hash('sha256', $state))
            && $launch['at'] >= CarbonImmutable::now()->getTimestamp() - self::LIFETIME_SECONDS;
    }
}
