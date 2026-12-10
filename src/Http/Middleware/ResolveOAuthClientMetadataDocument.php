<?php

namespace BWH\Auth\Http\Middleware;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentClients;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentPolicy;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentRefused;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentResolver;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentUrl;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Lets a URL client ID (a Client ID Metadata Document) through Passport's authorization and
 * token endpoints as the Passport client it maps to.
 *
 * Registered first on `passport.authorizations.authorize` and `passport.token`, ahead of the
 * PKCE and resource middleware, so everything after it - scope ceilings, redirect checks,
 * Passport and League - sees an ordinary public client key:
 *
 * - authorization endpoint: the document is resolved (fetched or taken from the cache) and
 *   validated, the Passport client is created or brought in line with it, and `client_id` is
 *   replaced by that client's key. A document that cannot be used ends the request here with a
 *   local error, never a redirect, because its redirect URIs are not trusted yet.
 * - token endpoint: nothing is fetched. The URL is mapped to the client recorded when the code
 *   was issued; a secret or HTTP Basic credentials are refused (these clients are public).
 *
 * The allowlist and the switch apply to the client's Passport key as well, so turning the
 * feature off or narrowing the list also stops a client that presents the key instead of its
 * URL. With the feature off and no client of this kind recorded, every request passes untouched.
 */
final readonly class ResolveOAuthClientMetadataDocument
{
    public function __construct(
        private ClientMetadataDocumentPolicy $policy,
        private ClientMetadataDocumentResolver $resolver,
        private ClientMetadataDocumentClients $clients,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! config('bherila-auth.oauth_server.enabled', false)) {
            // The server's own switch (EnsureOAuthServerEnabled) answers.
            return $next($request);
        }
        if ($request->isMethod('GET') && $request->routeIs('passport.authorizations.authorize')) {
            return $this->authorizationRequest($request, $next);
        }
        if ($request->isMethod('POST') && $request->routeIs('passport.token')) {
            return $this->tokenRequest($request, $next);
        }

        return $next($request);
    }

    private function authorizationRequest(Request $request, Closure $next): Response
    {
        $clientId = $request->query('client_id');
        if (! is_string($clientId) || $clientId === '') {
            return $next($request);
        }
        $url = ClientMetadataDocumentUrl::looksLikeUrl($clientId) ? $clientId : $this->recordedUrl($clientId);
        if ($url === null) {
            return $next($request);
        }
        if (! $this->policy->enabled()) {
            // Off: a URL is no client Passport knows, and a recorded client's key is refused.
            return ClientMetadataDocumentUrl::looksLikeUrl($clientId) ? $next($request) : $this->invalidClient();
        }
        if (! $this->clients->available()) {
            return $this->unavailable();
        }

        try {
            $client = $this->clients->clientFor($this->resolver->resolve($request, $url));
        } catch (ClientMetadataDocumentRefused $refused) {
            return $refused->transient() ? $this->unavailable() : $this->invalidClient();
        }
        $request->query->set('client_id', (string) $client->getKey());

        return $next($request);
    }

    private function tokenRequest(Request $request, Closure $next): Response
    {
        $basicUser = $request->getUser();
        $bodyClientId = $request->request->get('client_id') ?? ($request->isJson() ? $request->json('client_id') : null);
        $clientId = is_string($bodyClientId) && $bodyClientId !== ''
            ? $bodyClientId
            : (is_string($basicUser) && $basicUser !== '' ? $basicUser : null);
        if (is_string($basicUser) && ClientMetadataDocumentUrl::looksLikeUrl($basicUser)) {
            // A URL client authenticates with nothing but PKCE.
            return $this->invalidClient(401);
        }
        if ($clientId === null) {
            return $next($request);
        }
        $isUrl = ClientMetadataDocumentUrl::looksLikeUrl($clientId);
        $url = $isUrl ? $clientId : $this->recordedUrl($clientId);
        if ($url === null) {
            return $next($request);
        }
        if (! $this->policy->enabled()) {
            return $isUrl ? $next($request) : $this->invalidClient(401);
        }
        try {
            $parsed = ClientMetadataDocumentUrl::parse($url, $this->policy->allowedPorts());
        } catch (ClientMetadataDocumentRefused) {
            return $this->invalidClient(401);
        }
        $secret = $request->input('client_secret');
        if (! $this->policy->permits($parsed) || (is_string($secret) && $secret !== '') || ($basicUser ?? '') !== '') {
            return $this->invalidClient(401);
        }
        if (! $isUrl) {
            return $next($request);
        }

        $key = $this->clients->clientIdFor($url);
        if ($key === null) {
            return $this->invalidClient(401);
        }
        $request->request->set('client_id', $key);
        if ($request->isJson()) {
            $request->json()->set('client_id', $key);
        }

        return $next($request);
    }

    /** The URL recorded for a Passport client key, when that client came from a metadata document. */
    private function recordedUrl(string $clientId): ?string
    {
        // Passport keys are short; anything else is no key worth a lookup.
        return strlen($clientId) <= 100 ? $this->clients->urlFor($clientId) : null;
    }

    private function invalidClient(int $status = 400): JsonResponse
    {
        return $this->error('invalid_client', 'The client metadata document could not be used.', $status);
    }

    private function unavailable(): JsonResponse
    {
        return $this->error('temporarily_unavailable', 'The client metadata document is unavailable. Try again later.', 503);
    }

    private function error(string $error, string $description, int $status): JsonResponse
    {
        return new JsonResponse(['error' => $error, 'error_description' => $description], $status, [
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
