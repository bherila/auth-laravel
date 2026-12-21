<?php

namespace BWH\Auth\OAuth;

use BWH\Auth\OAuth\Client\AuthorizationServer;
use BWH\Auth\OAuth\Client\OAuthHttpTransport;
use Illuminate\Support\Facades\Http;
use Throwable;

/**
 * Read an OpenID Connect provider's configuration once, when the provider is saved, and turn
 * it into the settings of a named authorization server.
 *
 *     $settings = OpenIdDiscovery::discover('https://idp.example.com') + [
 *         'client_id' => ..., 'client_secret' => ..., 'redirect_uri' => ..., 'scope' => 'openid email profile',
 *     ];
 *     // store $settings with the provider, then for each flow:
 *     $oauth->forServerSettings('idp', $settings)->redirectForSignIn($request);
 *
 * The answer is pinned: the client never reads discovery again for a flow, so a provider that
 * later stops answering, or answers differently, cannot remove a check. Discover again only
 * when an administrator saves the provider again.
 *
 * The document at `{issuer}/.well-known/openid-configuration` (OpenID Connect Discovery §4)
 * must name exactly that issuer (§4.3), support the `code` response type, publish absolute
 * `https` endpoints and a key set, and sign `id_token`s with an algorithm this client verifies.
 * A provider that lists PKCE methods must list `S256`, and one that lists token endpoint
 * authentication methods must list `client_secret_post`, the one this client uses.
 */
final class OpenIdDiscovery
{
    private const int MAX_BYTES = 65536;

    /**
     * @return array{issuer: string, authorize_path: string, token_path: string, jwks_path: string,
     *     claims_source: string, id_token_signing_alg_values: non-empty-list<string>,
     *     authorization_response_iss: string, identity_path?: string, end_session_path?: string}
     *
     * @throws OpenIdDiscoveryFailed
     */
    public static function discover(string $issuer, ?OAuthHttpTransport $transport = null): array
    {
        if (! self::secureUrl($issuer) || parse_url($issuer, PHP_URL_QUERY) !== null || parse_url($issuer, PHP_URL_FRAGMENT) !== null) {
            throw new OpenIdDiscoveryFailed('The issuer is not an https URL without a query or fragment.');
        }

        $url = rtrim($issuer, '/').'/.well-known/openid-configuration';
        try {
            $request = Http::acceptJson()->withoutRedirecting()->connectTimeout(5)->timeout(5)->withOptions(['stream' => true]);
            $request = $transport?->prepare($request, $url) ?? $request;
            $response = $request->get($url);
            $body = $response->status() === 200 ? stream_get_contents($response->resource(), self::MAX_BYTES + 1) : false;
            $document = is_string($body) && strlen($body) <= self::MAX_BYTES ? json_decode($body, true, 16, JSON_THROW_ON_ERROR) : null;
        } catch (Throwable) {
            throw new OpenIdDiscoveryFailed('The provider configuration could not be read.');
        }

        if (! is_array($document)) {
            throw new OpenIdDiscoveryFailed('The provider configuration could not be read.');
        }
        if (($document['issuer'] ?? null) !== $issuer) {
            throw new OpenIdDiscoveryFailed('The provider configuration names another issuer.');
        }

        $responseTypes = $document['response_types_supported'] ?? null;
        if (! is_array($responseTypes) || ! in_array('code', $responseTypes, true)) {
            throw new OpenIdDiscoveryFailed('The provider does not support the authorization code flow.');
        }

        $challengeMethods = $document['code_challenge_methods_supported'] ?? null;
        if ($challengeMethods !== null && (! is_array($challengeMethods) || ! in_array('S256', $challengeMethods, true))) {
            throw new OpenIdDiscoveryFailed('The provider does not support S256 PKCE.');
        }

        // Absent means `client_secret_basic` (Discovery §3), but a provider that accepts both may leave
        // it out, so only a list that rules this client out is refused.
        $authMethods = $document['token_endpoint_auth_methods_supported'] ?? null;
        if ($authMethods !== null && (! is_array($authMethods) || ! in_array('client_secret_post', $authMethods, true))) {
            throw new OpenIdDiscoveryFailed('The provider does not accept a client secret in the token request (client_secret_post).');
        }

        $algorithms = $document['id_token_signing_alg_values_supported'] ?? null;
        $usable = is_array($algorithms)
            ? array_values(array_intersect(AuthorizationServer::SUPPORTED_ID_TOKEN_ALGORITHMS, $algorithms))
            : [];
        if ($usable === []) {
            throw new OpenIdDiscoveryFailed('The provider signs id_tokens with no algorithm this client verifies.');
        }

        $settings = [
            'issuer' => $issuer,
            'authorize_path' => self::endpoint($document, 'authorization_endpoint'),
            'token_path' => self::endpoint($document, 'token_endpoint'),
            'jwks_path' => self::endpoint($document, 'jwks_uri'),
            'claims_source' => AuthorizationServer::CLAIMS_ID_TOKEN,
            'id_token_signing_alg_values' => $usable,
            // Pinned as well: a provider that advertised RFC 9207 `iss` must keep sending it.
            'authorization_response_iss' => ($document['authorization_response_iss_parameter_supported'] ?? false) === true
                ? AuthorizationServer::ISS_REQUIRED
                : AuthorizationServer::ISS_WHEN_PRESENT,
        ];
        if (array_key_exists('userinfo_endpoint', $document)) {
            $settings['identity_path'] = self::endpoint($document, 'userinfo_endpoint');
        }
        if (array_key_exists('end_session_endpoint', $document)) {
            $settings['end_session_path'] = self::endpoint($document, 'end_session_endpoint');
        }

        return $settings;
    }

    /** @param  array<array-key, mixed>  $document */
    private static function endpoint(array $document, string $key): string
    {
        $url = $document[$key] ?? null;
        if (! is_string($url) || ! self::secureUrl($url) || parse_url($url, PHP_URL_QUERY) !== null || parse_url($url, PHP_URL_FRAGMENT) !== null) {
            throw new OpenIdDiscoveryFailed("The provider configuration has no usable {$key}.");
        }

        return $url;
    }

    /** `https`, or loopback `http` in the local and testing environments; never with credentials. */
    private static function secureUrl(string $url): bool
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        $loopback = $scheme === 'http'
            && in_array(config('app.env'), ['local', 'testing'], true)
            && in_array(strtolower((string) parse_url($url, PHP_URL_HOST)), ['localhost', '127.0.0.1', '[::1]'], true);

        return $url === trim($url)
            && filter_var($url, FILTER_VALIDATE_URL) !== false
            && ($scheme === 'https' || $loopback)
            && parse_url($url, PHP_URL_USER) === null;
    }
}
