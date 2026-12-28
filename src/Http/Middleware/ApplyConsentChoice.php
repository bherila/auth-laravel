<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Server\ConsentChoices;
use Closure;
use Illuminate\Http\Request;
use Laravel\Passport\Bridge\Client;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\Bridge\User;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Symfony\Component\HttpFoundation\Response;

/**
 * Narrows the authorization request Passport holds in the session to what the person chose on the
 * consent page, before Passport approves it: the code, the tokens and every refresh then carry only
 * that. A submission that names none of the offered choices is refused and leaves the request pending,
 * so a consent page that doesn't show them can never grant everything by omission.
 */
final readonly class ApplyConsentChoice
{
    public function __construct(private ConsentChoices $choices) {}

    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->input('auth_token');
        // Passport refuses a missing or mismatched consent token itself.
        if (! is_string($token) || $token === '' || $request->session()->get('authToken') !== $token) {
            return $next($request);
        }
        $pending = $request->session()->get('authRequest');
        // Passport refuses an approval with no pending request itself.
        if ($pending === null) {
            return $next($request);
        }
        // Recent Passport versions keep it serialized, older ones as the object.
        $authorization = is_string($pending)
            ? unserialize($pending, ['allowed_classes' => [AuthorizationRequest::class, Client::class, Scope::class, User::class]])
            : $pending;
        if (! $authorization instanceof AuthorizationRequest) {
            // It can't be narrowed, so where a choice may have been made it must not be approved.
            abort_if(ConsentChoices::enabled() || $request->has('access'), 422, __('Choose what this application may do.'));

            return $next($request);
        }

        $requested = [];
        foreach (Passport::scopesFor(array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $authorization->getScopes())) as $scope) {
            $requested[$scope->id] = $scope->description;
        }
        // The implicit grant can't state a narrower scope in its answer, so it offers no choice.
        $choices = $authorization->getGrantTypeId() === 'implicit' ? [] : $this->choices->for($requested);
        $chosen = $request->input('access');
        // A choice that is no longer offered is refused, never read as consent to the whole request.
        if ($choices === [] && $chosen === null) {
            return $next($request);
        }
        abort_unless(is_string($chosen) && in_array($chosen, array_column($choices, 'value'), true), 422, __('Choose what this application may do.'));

        $granted = explode(' ', $chosen);
        $authorization->setScopes(array_values(array_filter(
            $authorization->getScopes(),
            static fn (ScopeEntityInterface $scope): bool => in_array($scope->getIdentifier(), $granted, true),
        )));
        $request->session()->put('authRequest', is_string($pending) ? serialize($authorization) : $authorization);

        return $next($request);
    }
}
