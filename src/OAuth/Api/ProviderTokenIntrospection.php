<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\DelegatedAccess\TrustedUrl;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use SensitiveParameter;
use Throwable;

/**
 * Asks the provider whether a token is still active (RFC 7662), with this API's own
 * introspection credential, and caches the answer in `provider_api.cache_store`.
 *
 * Fails closed: an answer the provider cannot give (a timeout, an error, 429, a malformed
 * body, an active answer missing a field this side compares) is {@see ProviderApiUnavailable},
 * a 503, never a stored answer. A well-formed active answer about another token, subject,
 * client or resource is inactive. Cache trouble only
 * costs a request: entries are written best effort and a store that cannot be read is
 * skipped. Keys carry the issuer's hash, this credential's client ID and a token-derived ID,
 * never the token.
 */
final readonly class ProviderTokenIntrospection
{
    /** A current-status answer for a JWT, keyed by its `jti`. */
    public const STATUS_SECONDS = 30;

    /** A personal token's answer, keyed by the token's SHA-256. */
    public const PERSONAL_ACTIVE_SECONDS = 60;

    public const PERSONAL_INACTIVE_SECONDS = 10;

    private const MAX_BYTES = 16384;

    /** The fields every active answer carries: strings, except `exp`. */
    private const ACTIVE_FIELDS = ['iss', 'sub', 'aud', 'resource', 'jti', 'scope'];

    public function __construct(
        public string $issuer,
        private string $endpoint,
        private string $clientId,
        #[SensitiveParameter] private string $clientSecret,
        private ?string $cacheStore = null,
    ) {
        TrustedUrl::validate($issuer, issuer: true);
        TrustedUrl::validate($endpoint);
    }

    /**
     * Whether a locally verified provider JWT is still active for `$resource`.
     *
     * @throws ProviderApiUnavailable
     */
    public function current(ProviderAccessToken $token, #[SensitiveParameter] string $raw, string $resource): bool
    {
        $key = $this->key('status', hash('sha256', $token->id()."\n".$resource));
        $cached = $this->read($key);
        if (is_bool($cached['active'] ?? null)) {
            return $cached['active'];
        }

        $answer = $this->ask($raw, ['client_id']);
        $active = $answer !== null && $answer['aud'] === $resource && $answer['resource'] === $resource
            && $answer['jti'] === $token->id() && $answer['sub'] === $token->subject()
            && $answer['client_id'] === $token->clientId() && $answer['iss'] === $this->issuer;
        $this->write($key, ['active' => $active], min(self::STATUS_SECONDS, max(1, $token->expiresAt() - now()->timestamp)));

        return $active;
    }

    /**
     * The provider's answer for a personal token, or null when it is not active.
     *
     * @return array<string, mixed>|null
     *
     * @throws ProviderApiUnavailable
     */
    public function personal(#[SensitiveParameter] string $token): ?array
    {
        $key = $this->key('personal', hash('sha256', $token));
        $cached = $this->read($key);
        if (array_key_exists('answer', $cached ?? []) && ($cached['answer'] === null || ($cached['answer']['exp'] ?? 0) > now()->timestamp)) {
            return $cached['answer'];
        }

        $answer = $this->ask($token, integers: ['credential_version']);
        $this->write($key, ['answer' => $answer], $answer === null ? self::PERSONAL_INACTIVE_SECONDS
            : min(self::PERSONAL_ACTIVE_SECONDS, max(1, $answer['exp'] - now()->timestamp)));

        return $answer;
    }

    /** Whether `personal()` already holds an answer for this token, so asking costs no request. */
    public function knows(#[SensitiveParameter] string $token): bool
    {
        return array_key_exists('answer', $this->read($this->key('personal', hash('sha256', $token))) ?? []);
    }

    /**
     * The active answer, or null for `active: false`. An active answer lacking one of
     * {@see ACTIVE_FIELDS}, `exp` or the extra fields named here is no answer at all.
     *
     * @param  list<string>  $strings  further non-empty string fields this caller compares
     * @param  list<string>  $integers  further integer fields this caller reads
     * @return array<string, mixed>|null
     *
     * @throws ProviderApiUnavailable
     */
    private function ask(#[SensitiveParameter] string $token, array $strings = [], array $integers = []): ?array
    {
        try {
            $response = Http::asForm()->acceptJson()->withoutRedirecting()->connectTimeout(2)->timeout(3)
                ->withBasicAuth(urlencode($this->clientId), urlencode($this->clientSecret))
                ->post($this->endpoint, ['token' => $token]);
        } catch (Throwable) {
            throw new ProviderApiUnavailable;
        }
        $body = $response->body();
        if (! $response->ok() || strlen($body) > self::MAX_BYTES) {
            throw new ProviderApiUnavailable;
        }
        try {
            $answer = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            throw new ProviderApiUnavailable;
        }
        if (! is_array($answer) || ! is_bool($answer['active'] ?? null)) {
            throw new ProviderApiUnavailable;
        }

        if (! $answer['active']) {
            return null;
        }
        foreach ([...self::ACTIVE_FIELDS, ...$strings] as $field) {
            if (! is_string($answer[$field] ?? null) || $answer[$field] === '') {
                throw new ProviderApiUnavailable;
            }
        }
        foreach (['exp', ...$integers] as $field) {
            if (! is_int($answer[$field] ?? null)) {
                throw new ProviderApiUnavailable;
            }
        }

        return $answer;
    }

    private function key(string $kind, string $id): string
    {
        return 'provider-api:'.hash('sha256', $this->issuer).':'.hash('sha256', $this->clientId).':'.$kind.':'.$id;
    }

    private function read(string $key): ?array
    {
        try {
            $value = Cache::store($this->cacheStore ?? config('bherila-auth.provider_api.cache_store'))->get($key);
        } catch (Throwable) {
            CacheOutageWarning::report();

            return null;
        }

        return is_array($value) ? $value : null;
    }

    private function write(string $key, array $value, int $seconds): void
    {
        try {
            Cache::store($this->cacheStore ?? config('bherila-auth.provider_api.cache_store'))->put($key, $value, $seconds);
        } catch (Throwable) {
            CacheOutageWarning::report();
        }
    }
}
