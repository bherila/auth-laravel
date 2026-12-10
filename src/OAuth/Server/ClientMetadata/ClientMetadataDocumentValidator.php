<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

use BWH\Auth\OAuth\Server\DynamicClientRegistrationValidator;

/**
 * Validates a fetched client metadata document against the public-client profile.
 *
 * - `client_id` must equal the URL the document was fetched from, byte for byte.
 * - `redirect_uris` is required: 1 to 10 URIs, each held to the dynamic registration rule
 *   (HTTPS, or HTTP to a loopback host unless `application_type` is `web`); Passport then
 *   matches the request's redirect URI exactly against them.
 * - Public clients only: `token_endpoint_auth_method` must be `none` or absent, and a document
 *   carrying `client_secret` or `client_secret_expires_at` is refused (a URL-identified client
 *   can hold no shared secret). `private_key_jwt` and other methods are refused until key
 *   retrieval, assertion validation and replay protection exist.
 * - `grant_types` within `authorization_code` and `refresh_token` and including the former;
 *   `response_types` only `code`.
 * - `client_name` is optional, at most 100 characters, with no control or formatting
 *   characters (a right-to-left override could disguise it).
 * - `scope` never widens anything: it is intersected with the application's catalog, which is
 *   the upper bound when it is absent. The document is not addressed to this server alone, so
 *   names it does not know are dropped rather than refused.
 * - `client_uri` and `logo_uri` are kept only when they are HTTPS on the client ID's own
 *   origin; anything else is dropped, never shown.
 *
 * Other members are ignored, as RFC 7591 asks of unknown client metadata.
 */
final class ClientMetadataDocumentValidator
{
    private const array GRANT_TYPES = ['authorization_code', 'refresh_token'];

    /**
     * @param  array<mixed>  $metadata  the decoded JSON object
     * @param  list<string>  $catalog  the application's scope identifiers
     *
     * @throws ClientMetadataDocumentRefused
     */
    public function validate(array $metadata, ClientMetadataDocumentUrl $url, array $catalog): ClientMetadataDocument
    {
        if (($metadata['client_id'] ?? null) !== $url->url) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::CLIENT_ID_MISMATCH);
        }
        foreach (['client_secret', 'client_secret_expires_at'] as $secret) {
            if (array_key_exists($secret, $metadata)) {
                throw self::invalid($secret);
            }
        }
        if (array_key_exists('token_endpoint_auth_method', $metadata) && $metadata['token_endpoint_auth_method'] !== 'none') {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::UNSUPPORTED_AUTH_METHOD);
        }

        $applicationType = $metadata['application_type'] ?? null;
        if ($applicationType !== null && ! in_array($applicationType, ['native', 'web'], true)) {
            throw self::invalid('application_type');
        }

        $grantTypes = $metadata['grant_types'] ?? self::GRANT_TYPES;
        if (! self::stringList($grantTypes) || $grantTypes === []
            || array_diff($grantTypes, self::GRANT_TYPES) !== []
            || ! in_array('authorization_code', $grantTypes, true)) {
            throw self::invalid('grant_types');
        }
        $grantTypes = array_values(array_intersect(self::GRANT_TYPES, $grantTypes));

        $responseTypes = $metadata['response_types'] ?? ['code'];
        if (! self::stringList($responseTypes) || array_values(array_unique($responseTypes)) !== ['code']) {
            throw self::invalid('response_types');
        }

        $redirectUris = $metadata['redirect_uris'] ?? null;
        if (! self::stringList($redirectUris) || $redirectUris === [] || count($redirectUris) > 10) {
            throw self::invalid('redirect_uris');
        }
        foreach ($redirectUris as $redirectUri) {
            if (strlen($redirectUri) > 2048
                || preg_match('/[\x00-\x20\x7F]/', $redirectUri) === 1
                || ! DynamicClientRegistrationValidator::acceptableRedirectUri($redirectUri, $applicationType)) {
                throw self::invalid('redirect_uris');
            }
        }
        $redirectUris = array_values(array_unique($redirectUris));

        $clientName = null;
        if (array_key_exists('client_name', $metadata)) {
            $clientName = is_string($metadata['client_name']) ? trim($metadata['client_name']) : null;
            if ($clientName === null || $clientName === '' || mb_strlen($clientName) > 100
                || ! mb_check_encoding($clientName, 'UTF-8')
                || preg_match('/[\p{C}]/u', $clientName) !== 0) {
                throw self::invalid('client_name');
            }
        }

        $scopes = $catalog;
        if (array_key_exists('scope', $metadata)) {
            if (! is_string($metadata['scope']) || strlen($metadata['scope']) > 2048) {
                throw self::invalid('scope');
            }
            $scopes = array_values(array_intersect(DynamicClientRegistrationValidator::parseScopes($metadata['scope']), $catalog));
        }

        return new ClientMetadataDocument(
            clientId: $url->url,
            host: $url->host,
            clientName: $clientName,
            redirectUris: $redirectUris,
            grantTypes: $grantTypes,
            scopes: $scopes,
            applicationType: $applicationType,
            clientUri: self::sameOriginUrl($metadata['client_uri'] ?? null, $url),
            logoUri: self::sameOriginUrl($metadata['logo_uri'] ?? null, $url),
        );
    }

    private static function sameOriginUrl(mixed $value, ClientMetadataDocumentUrl $url): ?string
    {
        if (! is_string($value) || strlen($value) > 2048
            || preg_match('/^[\x21-\x7E]+$/D', $value) !== 1
            || filter_var($value, FILTER_VALIDATE_URL) === false
            || str_contains($value, '@') || str_contains($value, '\\')
            || ! $url->sameOrigin($value)) {
            return null;
        }

        return $value;
    }

    /** @phpstan-assert-if-true list<string> $value */
    private static function stringList(mixed $value): bool
    {
        if (! is_array($value) || ! array_is_list($value)) {
            return false;
        }
        foreach ($value as $item) {
            if (! is_string($item)) {
                return false;
            }
        }

        return true;
    }

    private static function invalid(string $field): ClientMetadataDocumentRefused
    {
        return new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::INVALID_METADATA, $field);
    }
}
