<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\OAuthClientMetadataAuditLogger;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;

/**
 * Turns a URL client ID into a validated {@see ClientMetadataDocument}, in a fixed order:
 *
 * 1. the feature is on and the client ID is a canonical HTTPS URL ({@see ClientMetadataDocumentUrl});
 * 2. the allowlist admits it (checked before the cache, so narrowing the list takes effect at once);
 * 3. a cached answer, good or bad, is reused within its lifetime;
 * 4. the per-host and global fetch budgets allow another fetch;
 * 5. the host is resolved once and every address must be public ({@see IpAddressPolicy});
 * 6. the transport fetches it pinned to those addresses, within one deadline and size limit;
 * 7. the answer must be a 200 `application/json` object, and the document must validate.
 *
 * A failure from step 5 on is cached for a short time and recorded in the audit log.
 */
final readonly class ClientMetadataDocumentResolver
{
    /** At most this many resolved addresses are pinned. */
    private const int MAX_ADDRESSES = 16;

    public function __construct(
        private ClientMetadataDocumentPolicy $policy,
        private HostResolver $resolver,
        private ClientMetadataDocumentTransport $transport,
        private ClientMetadataDocumentValidator $validator,
        private CacheFactory $cache,
        private AuthAuditLogger $audit,
    ) {}

    /**
     * @throws ClientMetadataDocumentRefused
     */
    public function resolve(Request $request, string $clientId): ClientMetadataDocument
    {
        if (! $this->policy->enabled()) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::DISABLED);
        }
        $url = ClientMetadataDocumentUrl::parse($clientId, $this->policy->allowedPorts());
        if (! $this->policy->permits($url)) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::NOT_ALLOWED);
        }

        $cached = $this->store()->get($this->key($url->url));
        if (is_array($cached)) {
            if (($cached['ok'] ?? false) === true && is_array($cached['document'] ?? null)) {
                $document = ClientMetadataDocument::fromArray($cached['document']);
                if ($document !== null && $document->clientId === $url->url) {
                    return $document;
                }
            } elseif (is_string($cached['reason'] ?? null)) {
                throw new ClientMetadataDocumentRefused($cached['reason'], is_string($cached['field'] ?? null) ? $cached['field'] : null);
            }
        }

        if (! $this->withinBudget($url)) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::RATE_LIMITED);
        }

        try {
            [$document, $ttl] = $this->fetch($url);
        } catch (ClientMetadataDocumentRefused $refused) {
            $this->store()->put($this->key($url->url), ['ok' => false, 'reason' => $refused->reason, 'field' => $refused->field], $this->policy->negativeTtlSeconds());
            $this->recordRejection($request, $url->url, $refused);

            throw $refused;
        }
        $this->store()->put($this->key($url->url), ['ok' => true, 'document' => $document->toArray()], $ttl);

        return $document;
    }

    /** Drop any cached answer for a client ID, so the next authorization fetches it again. */
    public function forget(string $clientId): void
    {
        $this->store()->forget($this->key($clientId));
    }

    /**
     * @return array{ClientMetadataDocument, int}
     *
     * @throws ClientMetadataDocumentRefused
     */
    private function fetch(ClientMetadataDocumentUrl $url): array
    {
        $deadline = hrtime(true) + $this->policy->timeoutMs() * 1_000_000;

        $addresses = array_values(array_unique(array_filter(
            array_map(static fn (mixed $address): ?string => is_string($address) ? IpAddressPolicy::normalize($address) : null, $this->resolver->resolve($url->host)),
            static fn (?string $address): bool => $address !== null,
        )));
        if ($addresses === []) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::DNS_FAILURE);
        }
        // One unsafe answer refuses the host outright: choosing among mixed answers is how a
        // rebinding resolver gets a private address used.
        foreach ($addresses as $address) {
            if (! IpAddressPolicy::isPublic($address)) {
                throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::FORBIDDEN_ADDRESS);
            }
        }
        if (hrtime(true) >= $deadline) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::TIMEOUT);
        }

        $response = $this->transport->fetch(
            $url,
            array_slice($addresses, 0, self::MAX_ADDRESSES),
            $deadline,
            $this->policy->connectTimeoutMs(),
            $this->policy->maxBytes(),
        );
        if ($response->status >= 300 && $response->status < 400) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::REDIRECT);
        }
        if ($response->status !== 200) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::HTTP_STATUS);
        }
        if (strlen($response->body) > $this->policy->maxBytes()) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::OVERSIZED);
        }
        if (! self::jsonContentType($response->contentType)) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::CONTENT_TYPE);
        }

        try {
            $metadata = json_decode($response->body, true, 8, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::INVALID_JSON);
        }
        // A JSON object: `{}` decodes to an empty array, which is a (useless) object too.
        if (! is_array($metadata) || ($metadata !== [] && array_is_list($metadata)) || ! str_starts_with(ltrim($response->body), '{')) {
            throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::INVALID_JSON);
        }

        $document = $this->validator->validate($metadata, $url, $this->catalog());

        return [$document, $this->policy->ttlSeconds($response->cacheControl)];
    }

    /** `application/json` (any parameters, any case); `+json` suffixes are not accepted. */
    private static function jsonContentType(?string $contentType): bool
    {
        if ($contentType === null) {
            return false;
        }

        return strtolower(trim(explode(';', $contentType, 2)[0])) === 'application/json';
    }

    /**
     * Both budgets are spent only by fetches that will actually be made: a cached answer or a
     * refused client ID costs nothing.
     */
    private function withinBudget(ClientMetadataDocumentUrl $url): bool
    {
        $host = 'bherila-auth:client-metadata:host:'.hash('sha256', $url->host);
        $global = 'bherila-auth:client-metadata:global';
        if (RateLimiter::tooManyAttempts($host, $this->policy->perHostPerMinute())
            || RateLimiter::tooManyAttempts($global, $this->policy->globalPerMinute())) {
            return false;
        }
        RateLimiter::hit($host, 60);
        RateLimiter::hit($global, 60);

        return true;
    }

    private function recordRejection(Request $request, string $clientId, ClientMetadataDocumentRefused $refused): void
    {
        if (! $this->audit instanceof OAuthClientMetadataAuditLogger) {
            return;
        }
        try {
            $this->audit->clientMetadataDocumentRejected($request, $clientId, $refused->detail());
        } catch (\Throwable $exception) {
            // The refusal stands whether or not it could be recorded.
            report($exception);
        }
    }

    /** @return list<string> */
    private function catalog(): array
    {
        $scopes = config('bherila-auth.oauth_server.scopes', []);
        if (! is_array($scopes)) {
            return [];
        }

        return OAuthResourceIndicator::scopeIdentifiers(array_is_list($scopes) ? $scopes : array_keys($scopes));
    }

    private function store(): Repository
    {
        return $this->cache->store($this->policy->cacheStore());
    }

    private function key(string $clientId): string
    {
        return $this->policy->cachePrefix().hash('sha256', $clientId);
    }
}
