<?php

namespace BWH\Auth\Support;

use BWH\Auth\OAuth\OAuthClient;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\AcceptHeader;
use Symfony\Component\HttpFoundation\Response;

/** Navigate the browser when it cannot follow an external redirect directly. */
final class ExternalRedirect
{
    public static function respond(Request $request, RedirectResponse $redirect): Response
    {
        if ($request->headers->has('X-Inertia')) {
            return response('', 409, ['X-Inertia-Location' => $redirect->getTargetUrl()]);
        }

        return $redirect;
    }

    /**
     * Browsers can apply form-action 'self' to every redirect after a POST.
     * Complete the form locally and open the original provider URL with a new GET.
     * Preserve custom responses (including Inertia) and non-browser clients.
     */
    public static function finishSignOut(Request $request, RedirectResponse $redirect, Response $response, bool $impersonating = false): Response
    {
        if ($response !== $redirect || ! $request->isMethod('POST') || $request->ajax()
            || ! self::acceptsSignOutPage($request)
            || ! OAuthClient::isConfigured()) {
            return $response;
        }

        $page = response()->view('bherila-auth::signing-out', [
            'destination' => $redirect->getTargetUrl(),
            'impersonating' => $impersonating,
        ], 200, [
            'Cache-Control' => 'private, no-store',
            'Referrer-Policy' => 'no-referrer',
        ]);

        // A logout hook can expire an application cookie on the redirect itself.
        foreach ($redirect->headers->getCookies() as $cookie) {
            $page->headers->setCookie($cookie);
        }

        return $page;
    }

    private static function acceptsSignOutPage(Request $request): bool
    {
        $accept = AcceptHeader::fromString($request->headers->get('Accept'));
        $preferred = strtolower($accept->first()?->getValue() ?? '');
        if (! in_array($preferred, ['text/html', 'application/xhtml+xml'], true)) {
            return false;
        }

        // The page is HTML. An XHTML preference alone or a wildcard cannot opt in.
        foreach ($accept->all() as $type) {
            if (strtolower($type->getValue()) === 'text/html' && $type->getQuality() > 0) {
                return true;
            }
        }

        return false;
    }
}
