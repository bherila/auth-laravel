<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Refuse a route to a session running under a provider-issued "view as" (docs/impersonation.md).
 *
 * For what must never happen as someone else even when reading: payment details, credentials,
 * exports, messages sent in their name. Writes are already refused by `EnforceImpersonation`
 * while `impersonation.read_only` is on. A marker that is present but malformed is refused too.
 */
final class NotImpersonating
{
    public function handle(Request $request, Closure $next): Response
    {
        if (ImpersonationContext::present($request)) {
            abort(403, __('This is not available while viewing as another person.'));
        }

        return $next($request);
    }
}
