<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * The parts of a validated client metadata document this server acts on.
 *
 * Everything here was checked by {@see ClientMetadataDocumentValidator}: the redirect URIs and
 * grant types are what the Passport client is held to, the scopes are already limited to the
 * application's catalog, and the presentation URLs are kept only when they are HTTPS on the
 * client ID's own origin.
 */
final readonly class ClientMetadataDocument
{
    /**
     * @param  non-empty-list<string>  $redirectUris
     * @param  non-empty-list<string>  $grantTypes
     * @param  list<string>  $scopes
     */
    public function __construct(
        public string $clientId,
        public string $host,
        public ?string $clientName,
        public array $redirectUris,
        public array $grantTypes,
        public array $scopes,
        public ?string $applicationType,
        public ?string $clientUri,
        public ?string $logoUri,
    ) {}

    /** The name a person sees: the document's name, or the host that published it. */
    public function name(): string
    {
        return $this->clientName ?? $this->host;
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'client_id' => $this->clientId,
            'host' => $this->host,
            'client_name' => $this->clientName,
            'redirect_uris' => $this->redirectUris,
            'grant_types' => $this->grantTypes,
            'scopes' => $this->scopes,
            'application_type' => $this->applicationType,
            'client_uri' => $this->clientUri,
            'logo_uri' => $this->logoUri,
        ];
    }

    /**
     * Rebuild a document from {@see toArray()} output (the cache or the mapping table), or null
     * when the stored value is not one.
     *
     * @param  array<mixed>  $data
     */
    public static function fromArray(array $data): ?self
    {
        $strings = static fn (mixed $value): ?array => is_array($value) && array_is_list($value)
            && array_filter($value, static fn (mixed $item): bool => ! is_string($item)) === [] ? $value : null;
        $optional = static fn (mixed $value): ?string => is_string($value) && $value !== '' ? $value : null;

        $redirectUris = $strings($data['redirect_uris'] ?? null);
        $grantTypes = $strings($data['grant_types'] ?? null);
        $scopes = $strings($data['scopes'] ?? null);
        if (! is_string($data['client_id'] ?? null) || ! is_string($data['host'] ?? null)
            || $redirectUris === null || $redirectUris === [] || $grantTypes === null || $grantTypes === [] || $scopes === null) {
            return null;
        }

        return new self(
            $data['client_id'],
            $data['host'],
            $optional($data['client_name'] ?? null),
            $redirectUris,
            $grantTypes,
            $scopes,
            $optional($data['application_type'] ?? null),
            $optional($data['client_uri'] ?? null),
            $optional($data['logo_uri'] ?? null),
        );
    }
}
