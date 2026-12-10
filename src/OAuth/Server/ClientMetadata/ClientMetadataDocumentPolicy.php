<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * `bherila-auth.oauth_server.client_metadata_documents`, read with every limit clamped to a
 * safe range, so a mistyped setting can narrow the feature but never open it wider than the
 * package's ceilings.
 */
final class ClientMetadataDocumentPolicy
{
    public function enabled(): bool
    {
        return (bool) config('bherila-auth.oauth_server.enabled', false)
            && (bool) $this->setting('enabled', false);
    }

    /** @return list<int> explicit ports a client ID may name, beyond the implicit 443 */
    public function allowedPorts(): array
    {
        $ports = $this->setting('allowed_ports', []);

        return is_array($ports)
            ? array_values(array_filter(array_map(static fn (mixed $port): int => is_numeric($port) ? (int) $port : 0, $ports), static fn (int $port): bool => $port > 0 && $port <= 65535))
            : [];
    }

    /** Whether the allowlist admits this client ID (an empty `allowed` admits every public URL). */
    public function permits(ClientMetadataDocumentUrl $url): bool
    {
        $allowed = $this->entries('allowed');

        return $allowed === [] || $this->matchesAny($url, $allowed) || $this->trusted($url);
    }

    /** Whether the operator marked this client ID as recognized: no "unverified" label on consent. */
    public function trusted(ClientMetadataDocumentUrl $url): bool
    {
        return $this->matchesAny($url, $this->entries('trusted'));
    }

    public function maxBytes(): int
    {
        return $this->clamp('max_bytes', 5_120, 512, 65_536);
    }

    /** The whole fetch, DNS included. */
    public function timeoutMs(): int
    {
        return $this->clamp('timeout_ms', 5_000, 250, 10_000);
    }

    public function connectTimeoutMs(): int
    {
        return min($this->timeoutMs(), $this->clamp('connect_timeout_ms', 2_000, 100, 10_000));
    }

    /** How long a validated document is reused: its Cache-Control max-age within the bounds. */
    public function ttlSeconds(?string $cacheControl): int
    {
        $min = $this->clamp('cache.min_ttl_seconds', 300, 30, 86_400);
        $max = max($min, $this->clamp('cache.max_ttl_seconds', 86_400, 30, 604_800));
        $default = $this->clamp('cache.default_ttl_seconds', 3_600, 30, 604_800);

        $ttl = $default;
        if (is_string($cacheControl)) {
            $directives = array_map(static fn (string $directive): string => strtolower(trim($directive)), explode(',', $cacheControl));
            foreach ($directives as $directive) {
                if ($directive === 'no-store' || $directive === 'no-cache') {
                    // Still reused for the minimum: every authorization request would otherwise
                    // make this server fetch again.
                    return $min;
                }
                if (preg_match('/^max-age\s*=\s*"?([0-9]{1,10})"?$/', $directive, $matches) === 1) {
                    $ttl = (int) $matches[1];
                }
            }
        }

        return max($min, min($max, $ttl));
    }

    /** How long a failed fetch is remembered, so a failing URL is not fetched on every request. */
    public function negativeTtlSeconds(): int
    {
        return $this->clamp('cache.negative_ttl_seconds', 60, 5, 3_600);
    }

    public function perHostPerMinute(): int
    {
        return $this->clamp('rate_limit.per_host_per_minute', 10, 1, 600);
    }

    public function globalPerMinute(): int
    {
        return $this->clamp('rate_limit.global_per_minute', 60, 1, 6_000);
    }

    public function cacheStore(): ?string
    {
        $store = $this->setting('cache.store');

        return is_string($store) && $store !== '' ? $store : null;
    }

    public function cachePrefix(): string
    {
        $prefix = $this->setting('cache.prefix', 'oauth-client-metadata:');

        return is_string($prefix) && $prefix !== '' ? $prefix : 'oauth-client-metadata:';
    }

    public function showLogos(): bool
    {
        return (bool) $this->setting('show_logos', true);
    }

    /** @return list<string> */
    private function entries(string $key): array
    {
        $entries = $this->setting($key, []);

        return is_array($entries) ? array_values(array_filter($entries, 'is_string')) : [];
    }

    /** @param list<string> $entries */
    private function matchesAny(ClientMetadataDocumentUrl $url, array $entries): bool
    {
        foreach ($entries as $entry) {
            if ($url->matches($entry)) {
                return true;
            }
        }

        return false;
    }

    private function clamp(string $key, int $default, int $min, int $max): int
    {
        $value = $this->setting($key, $default);

        return max($min, min($max, is_numeric($value) ? (int) $value : $default));
    }

    private function setting(string $key, mixed $default = null): mixed
    {
        return config('bherila-auth.oauth_server.client_metadata_documents.'.$key, $default);
    }
}
