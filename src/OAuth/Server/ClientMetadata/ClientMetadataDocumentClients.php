<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\OAuthClientMetadataAuditLogger;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;

/**
 * Maps URL client IDs onto Passport clients.
 *
 * Passport keys clients by UUID and every token, code and grant refers to that key, so each
 * metadata-document client gets one ordinary Passport client row, found through the
 * `oauth_client_metadata_documents` table by the exact URL. The row is a public client
 * (no secret) marked as self-registered, which is what keeps it third party, consent-gated and
 * held to its stored scope ceiling everywhere a dynamically registered client is: it is never a
 * first-party client, and its scopes never exceed the application's catalog. Its name, redirect
 * URIs, grant types and scopes follow the document each time it is resolved again.
 *
 * Revoking the Passport row (its `revoked` flag) blocks the URL for good, whatever its
 * document says; deleting it lets the next authorization create a fresh one.
 */
final class ClientMetadataDocumentClients
{
    public const string TABLE = 'oauth_client_metadata_documents';

    /**
     * Whether the mapping table exists, asked once per instance (a singleton: once per process,
     * so an application that never ran the migration pays for one schema query, not one per
     * authorization or token request). Deploying the migration restarts workers anyway.
     */
    private ?bool $tableExists = null;

    public function __construct(
        private readonly ClientMetadataDocumentPolicy $policy,
        private readonly ClientRepository $clients,
        private readonly AuthAuditLogger $audit,
    ) {}

    /** Whether everything the feature stores into exists: the mapping table and the client columns. */
    public function available(): bool
    {
        $methods = config('bherila-auth.oauth_server.token_endpoint_auth_methods', ['none']);
        if (! is_array($methods) || ! in_array('none', $methods, true)) {
            return false;
        }
        $registeredAt = $this->dynamicColumn('registered_at_column', 'dynamically_registered_at');
        $scopes = $this->dynamicColumn('scopes_column', 'scopes');
        if ($registeredAt === null || $scopes === null) {
            return false;
        }
        $model = Passport::client();

        return $this->tableExists()
            && $model->getConnection()->getSchemaBuilder()->hasColumns($model->getTable(), [$registeredAt, $scopes]);
    }

    /**
     * The Passport client for a validated document, created on first use and brought in line
     * with the document otherwise.
     *
     * @throws ClientMetadataDocumentRefused
     */
    public function clientFor(ClientMetadataDocument $document): Client
    {
        $hash = hash('sha256', $document->clientId);
        for ($attempt = 0; $attempt < 3; $attempt++) {
            $row = $this->table()->where('url_hash', $hash)->first();
            $client = $row !== null ? Passport::client()->newQuery()->find((string) $row->client_id) : null;
            if ($client !== null) {
                if ((bool) $client->getAttribute('revoked')) {
                    throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::REVOKED);
                }
                $this->synchronize($client, $document, (string) $row->metadata);

                return $client;
            }

            $connection = $this->connection();
            $connection->beginTransaction();
            try {
                $client = $this->clients->createAuthorizationCodeGrantClient($document->name(), $document->redirectUris, confidential: false);
                $client->forceFill($this->attributes($client, $document, created: true))->save();
                $now = Date::now();
                if ($row === null) {
                    $this->table()->insert([
                        'url_hash' => $hash,
                        'url' => $document->clientId,
                        'client_id' => (string) $client->getKey(),
                        'metadata' => $this->encode($document),
                        'created_at' => $now,
                        'updated_at' => $now,
                    ]);
                } elseif ($this->table()->where('url_hash', $hash)->where('client_id', $row->client_id)
                    ->update(['client_id' => (string) $client->getKey(), 'metadata' => $this->encode($document), 'updated_at' => $now]) !== 1) {
                    // Its earlier client was deleted (pruned) and another request replaced it first.
                    $connection->rollBack();

                    continue;
                }
                $connection->commit();

                return $client;
            } catch (UniqueConstraintViolationException) {
                // Another request mapped this URL first; use its client.
                $connection->rollBack();
            } catch (\Throwable $exception) {
                $connection->rollBack();

                throw $exception;
            }
        }

        throw new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::UNAVAILABLE);
    }

    /** The Passport client key a URL client ID maps to, without fetching anything. */
    public function clientIdFor(string $url): ?string
    {
        if (! $this->tableExists()) {
            return null;
        }
        $clientId = $this->table()->where('url_hash', hash('sha256', $url))->value('client_id');

        return $clientId === null ? null : (string) $clientId;
    }

    /** The URL client ID behind a Passport client key, or null for any other client. */
    public function urlFor(string $clientId): ?string
    {
        if ($clientId === '' || ! $this->tableExists()) {
            return null;
        }
        $url = $this->table()->where('client_id', $clientId)->value('url');

        return is_string($url) ? $url : null;
    }

    /** The stored document for a Passport client, for the consent screen; null for any other client. */
    public function documentFor(object $client): ?ClientMetadataDocument
    {
        if (! $this->policy->enabled() || ! $this->tableExists()) {
            return null;
        }
        $key = method_exists($client, 'getKey') ? $client->getKey() : ($client->id ?? null);
        if (! is_string($key) && ! is_int($key)) {
            return null;
        }
        $metadata = $this->table()->where('client_id', (string) $key)->value('metadata');
        $decoded = is_string($metadata) ? json_decode($metadata, true) : null;

        return is_array($decoded) ? ClientMetadataDocument::fromArray($decoded) : null;
    }

    /** Whether the operator marked this client ID as recognized. */
    public function trusted(string $url): bool
    {
        try {
            return $this->policy->trusted(ClientMetadataDocumentUrl::parse($url, $this->policy->allowedPorts()));
        } catch (ClientMetadataDocumentRefused) {
            return false;
        }
    }

    /**
     * Record that a person authorized a metadata-document client: called as its authorization
     * code is stored. Never fails the authorization.
     */
    public function recordAuthorization(?Request $request, AuthCodeEntityInterface $code): void
    {
        if ($request === null || ! $this->policy->enabled() || ! $this->audit instanceof OAuthClientMetadataAuditLogger) {
            return;
        }
        try {
            $url = $this->urlFor((string) $code->getClient()->getIdentifier());
            if ($url === null) {
                return;
            }
            $this->audit->clientMetadataDocumentAuthorized(
                $request,
                $request->user(),
                $url,
                OAuthResourceIndicator::scopeIdentifiers($code->getScopes()),
                $this->trusted($url),
            );
        } catch (\Throwable $exception) {
            report($exception);
        }
    }

    /** Remove the mapping for a deleted Passport client. */
    public function forgetClient(string $clientId): void
    {
        if ($this->tableExists()) {
            $this->table()->where('client_id', $clientId)->delete();
        }
    }

    private function synchronize(Client $client, ClientMetadataDocument $document, string $stored): void
    {
        $client->forceFill($this->attributes($client, $document, created: false));
        $metadata = $this->encode($document);
        // Compared decoded and loosely: a JSON column may hand it back reformatted and reordered.
        if (! $client->isDirty() && json_decode($stored, true) == $document->toArray()) {
            return;
        }
        $this->connection()->transaction(function () use ($client, $document, $metadata): void {
            $client->save();
            $this->table()->where('url_hash', hash('sha256', $document->clientId))
                ->update(['metadata' => $metadata, 'updated_at' => Date::now()]);
        });
    }

    /** @return array<string, mixed> */
    private function attributes(Client $client, ClientMetadataDocument $document, bool $created): array
    {
        $attributes = ['name' => $document->name()];
        $columns = $client->getConnection()->getSchemaBuilder()->getColumnListing($client->getTable());
        if (in_array('redirect_uris', $columns, true)) {
            $attributes['redirect_uris'] = $document->redirectUris;
        } elseif (in_array('redirect', $columns, true)) {
            $attributes['redirect'] = implode(',', $document->redirectUris);
        }
        if (in_array('grant_types', $columns, true)) {
            $attributes['grant_types'] = $document->grantTypes;
        }
        $registeredAt = $this->dynamicColumn('registered_at_column', 'dynamically_registered_at');
        if ($registeredAt !== null && ($created || $client->getAttribute($registeredAt) === null)) {
            $attributes[$registeredAt] = Date::now();
        }
        $lastUsedAt = $this->dynamicColumn('last_used_at_column', null);
        if ($created && $lastUsedAt !== null) {
            $attributes[$lastUsedAt] = null;
        }
        $scopes = $this->dynamicColumn('scopes_column', 'scopes');
        if ($scopes !== null) {
            $attributes[$scopes] = $client->hasCast($scopes, ['array', 'json', 'collection'])
                ? $document->scopes
                : json_encode($document->scopes, JSON_THROW_ON_ERROR);
        }

        return $attributes;
    }

    private function encode(ClientMetadataDocument $document): string
    {
        return json_encode($document->toArray(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    private function dynamicColumn(string $key, ?string $default): ?string
    {
        $column = config('bherila-auth.oauth_server.dynamic_clients.'.$key, $default);

        return is_string($column) && $column !== '' ? $column : null;
    }

    private function tableExists(): bool
    {
        return $this->tableExists ??= $this->connection()->getSchemaBuilder()->hasTable(self::TABLE);
    }

    private function table(): Builder
    {
        return $this->connection()->table(self::TABLE);
    }

    private function connection(): Connection
    {
        return Passport::client()->getConnection();
    }
}
