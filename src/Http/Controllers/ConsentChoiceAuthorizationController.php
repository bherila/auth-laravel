<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\OAuth\Server\ConsentChoices;
use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Passport\Client;
use Laravel\Passport\Http\Controllers\AuthorizationController;

/**
 * Passport's authorization page while a person may grant less than was asked for
 * (`oauth_server.consent.choose_access`). Passport approves a request by itself when the client's active
 * tokens already hold its scopes between them. That would undo a narrower choice made since, or add up two
 * of them, so where there is a choice the person always makes it.
 */
final class ConsentChoiceAuthorizationController extends AuthorizationController
{
    protected function hasGrantedScopes(Authenticatable $user, Client $client, array $scopes): bool
    {
        // The implicit grant offers no choice.
        return (request()->query('response_type') === 'token' || app(ConsentChoices::class)->for(array_column($scopes, 'description', 'id')) === [])
            && parent::hasGrantedScopes($user, $client, $scopes);
    }
}
