<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * A URL-form OAuth client ID, accepted only in a narrow canonical shape.
 *
 * The URL is the client's identity, compared byte for byte with the document's own
 * `client_id`, so the accepted shape is kept small enough that two spellings of one location
 * cannot become two identities and nothing in it can redirect the fetch:
 *
 * - `https://` and a lower-case DNS host name: no IP literal, no single-label or local-only
 *   name, no user information;
 * - no port unless the application allows that port explicitly;
 * - a path other than `/`, without dot segments (raw or percent-encoded) or backslashes;
 * - no query and no fragment;
 * - printable ASCII only, at most 2048 bytes.
 */
final readonly class ClientMetadataDocumentUrl
{
    public const int MAX_LENGTH = 2048;

    /** Suffixes that never name a public host. */
    private const array LOCAL_SUFFIXES = ['.localhost', '.local', '.internal', '.arpa', '.home', '.lan', '.test', '.invalid', '.example'];

    private function __construct(
        public string $url,
        public string $host,
        public int $port,
        public string $path,
    ) {}

    /** Whether a client ID is meant as a URL at all (as opposed to a registered client's key). */
    public static function looksLikeUrl(mixed $clientId): bool
    {
        return is_string($clientId) && str_contains($clientId, '://');
    }

    /**
     * @param  list<int>  $allowedPorts  explicit ports besides the implicit 443
     *
     * @throws ClientMetadataDocumentRefused
     */
    public static function parse(string $clientId, array $allowedPorts = []): self
    {
        $refused = new ClientMetadataDocumentRefused(ClientMetadataDocumentRefused::MALFORMED_CLIENT_ID);
        if ($clientId === '' || strlen($clientId) > self::MAX_LENGTH
            || preg_match('/^[\x21-\x7E]+$/D', $clientId) !== 1
            || strpbrk($clientId, '?#\\@') !== false) {
            throw $refused;
        }
        // Scheme and authority are matched literally, so parse_url() can never disagree with
        // the host that is resolved and connected to.
        if (preg_match('~^https://([a-z0-9.-]+)(?::([0-9]{1,5}))?(/[^?#]*)$~D', $clientId, $matches) !== 1) {
            throw $refused;
        }
        [, $host, $port, $path] = $matches;
        if (! self::publicHostName($host)) {
            throw $refused;
        }
        $portNumber = 443;
        if ($port !== '') {
            $portNumber = (int) $port;
            if ($port !== (string) $portNumber || $portNumber < 1 || $portNumber > 65535
                || ! in_array($portNumber, $allowedPorts, true)) {
                throw $refused;
            }
        }
        if ($path === '/' || ! self::safePath($path)) {
            throw $refused;
        }
        $parts = parse_url($clientId);
        if (! is_array($parts) || ($parts['host'] ?? null) !== $host || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])) {
            throw $refused;
        }

        return new self($clientId, $host, $portNumber, $path);
    }

    /** The scheme, host and port, for same-origin comparisons. */
    public function origin(): string
    {
        return 'https://'.$this->host.($this->port === 443 ? '' : ':'.$this->port);
    }

    /** Whether another URL is on exactly this origin (scheme, host and effective port). */
    public function sameOrigin(string $url): bool
    {
        if (preg_match('~^https://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(?:[/?#]|$)~', $url, $matches) !== 1) {
            return false;
        }
        $port = ($matches[2] ?? '') === '' ? 443 : (int) $matches[2];

        return strtolower($matches[1]) === $this->host && $port === $this->port;
    }

    /**
     * Whether an allowlist entry covers this client ID. An entry is a bare host name (that host
     * only, no subdomains), an exact `https://` URL, or an `https://` prefix ending in `/`.
     */
    public function matches(string $entry): bool
    {
        $entry = trim($entry);
        if ($entry === '') {
            return false;
        }
        if (! str_contains($entry, '/')) {
            return strtolower($entry) === $this->host && $this->port === 443;
        }
        if (! str_starts_with($entry, 'https://')) {
            return false;
        }

        return $entry === $this->url || (str_ends_with($entry, '/') && str_starts_with($this->url, $entry));
    }

    private static function publicHostName(string $host): bool
    {
        if (strlen($host) > 253 || ! str_contains($host, '.') || str_ends_with($host, '.')) {
            return false;
        }
        foreach (self::LOCAL_SUFFIXES as $suffix) {
            if (str_ends_with($host, $suffix)) {
                return false;
            }
        }
        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $label) !== 1) {
                return false;
            }
        }

        // An all-numeric final label is an IPv4 literal in some spelling (`127.1`, `0x7f.1`).
        return preg_match('/^[0-9]+$/D', (string) end($labels)) !== 1
            && filter_var($host, FILTER_VALIDATE_IP) === false;
    }

    private static function safePath(string $path): bool
    {
        // Percent-escapes must be well formed; an encoded dot, slash or backslash could turn
        // into a dot segment or a different path once a server decodes it.
        if (preg_match('/%(?![0-9A-Fa-f]{2})/', $path) === 1
            || preg_match('/%(2e|2f|5c|00)/i', $path) === 1) {
            return false;
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return false;
            }
        }

        return ! str_contains($path, '//');
    }
}
