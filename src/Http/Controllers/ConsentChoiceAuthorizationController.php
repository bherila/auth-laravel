<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\OAuth\Server\ConsentChoices;
use Laravel\Passport\Http\Controllers\AuthorizationController;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Passport's authorization page while a person may grant less than was asked for
 * (`oauth_server.consent.choose_access`). Passport approves a request by itself when the client's active
 * tokens already hold its scopes between them. That would undo a narrower choice made since, or add up two
 * of them, so where there is a choice the person always makes it.
 */
final class ConsentChoiceAuthorizationController extends AuthorizationController
{
    protected function canReuseConsent(ServerRequestInterface $psrRequest, AuthorizationRequestInterface $authRequest): bool
    {
        return parent::canReuseConsent($psrRequest, $authRequest)
            && ($authRequest->getGrantTypeId() === 'implicit'
                || app(ConsentChoices::class)->for(array_column($this->parseScopes($authRequest), 'description', 'id')) === []);
    }
}
