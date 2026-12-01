<?php

namespace BWH\Auth\Support;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Navigate the browser when an Inertia XHR cannot follow an external redirect. */
final class ExternalRedirect
{
    public static function respond(Request $request, RedirectResponse $redirect): Response
    {
        if ($request->headers->has('X-Inertia')) {
            return response('', 409, ['X-Inertia-Location' => $redirect->getTargetUrl()]);
        }

        return $redirect;
    }
}
