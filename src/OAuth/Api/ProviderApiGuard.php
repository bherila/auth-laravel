<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\Credentials\OAuthCredentialOwners;
use BWH\Auth\OAuth\Login\RelyingPartyAccounts;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use Closure;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use SensitiveParameter;
use Throwable;

/**
 * The `provider-api` guard: accepts provider-issued RFC 9068 access tokens for the route's
 * own protected resource, and hands every other bearer token to a fallback guard.
 *
 * Routing is by the token's header alone. A token whose `typ` is `at+jwt` and which names
 * a `kid` is verified against the provider's key set and nothing else; any other token goes
 * to the fallback (Passport, during dual-accept) and is never checked against provider keys.
 * Neither path can vouch for the other's tokens.
 *
 * A provider token is accepted only on a route that declared its resource
 * (`ExpectOAuthResource`), for that resource's identifier exactly, within that resource's
 * configured scope ceiling. Its subject is resolved to the local account the same way
 * sign-in resolves it, by (provider, subject) and never by address; an unknown subject is
 * refused with 403 `account_not_provisioned`, and an account the credential policy refuses
 * gets no user (401). The verified token is attached to the account (`withAccessToken()`,
 * when the model has it) and to the request ({@see ProviderAccessToken::fromRequest()}).
 */
final class ProviderApiGuard implements Guard
{
    use GuardHelpers;

    public const PERSONAL_PREFIX = 'amp_';

    private bool $resolved = false;

    /** Whether the user was given to setUser() rather than resolved from the request's token. */
    private bool $explicit = false;

    /** The fallback guard, when it resolved its user for this request on our behalf. */
    private ?Guard $asked = null;

    /** Why the token could not be checked: a later read must not turn that into "no user". */
    private ProviderApiUnavailable|ProviderApiRateLimited|null $unchecked = null;

    /** @param  Closure(): ?Guard  $fallback */
    public function __construct(private Request $request, private Closure $fallback) {}

    /** @throws ProviderApiUnavailable|ProviderApiRateLimited when the token could not be checked */
    public function user(): ?Authenticatable
    {
        if ($this->user === null && $this->unchecked !== null) {
            throw $this->unchecked;
        }
        if ($this->user !== null || $this->resolved) {
            return $this->user;
        }
        $this->resolved = true;
        $this->explicit = false;

        try {
            return $this->user = $this->resolveUser();
        } catch (ProviderApiUnavailable|ProviderApiRateLimited $unchecked) {
            throw $this->unchecked = $unchecked;
        }
    }

    private function resolveUser(): ?Authenticatable
    {
        $token = $this->request->bearerToken();
        if (is_string($token) && self::isPersonalToken($token)) {
            return $this->personalUser($token);
        }
        if (! is_string($token) || ! self::isProviderToken($token)) {
            return $this->fallbackUser();
        }

        return $this->providerUser($token);
    }

    /** Stateless: there are no credentials to validate apart from the request's token. */
    public function validate(array $credentials = []): bool
    {
        return false;
    }

    /**
     * Set the user outright, as `actingAs()` does. Like Laravel's own guards, this one then keeps
     * the user across requests. Setting the instance the token resolved to changes nothing.
     */
    public function setUser(Authenticatable $user): static
    {
        $this->explicit = $this->explicit || $user !== $this->user;
        $this->user = $user;

        return $this;
    }

    /** A user resolved from the last request's token is dropped, here and in the fallback guard. */
    public function setRequest(Request $request): self
    {
        $this->request = $request;
        $this->resolved = false;
        if (! $this->explicit) {
            $this->user = null;
        }
        if ($this->asked !== null && method_exists($this->asked, 'forgetUser')) {
            $this->asked->forgetUser();
        }
        $this->asked = null;
        $this->unchecked = null;

        return $this;
    }

    private function fallbackUser(): ?Authenticatable
    {
        $guard = ($this->fallback)();
        // Laravel's guards keep the user they resolved when the request changes. One set
        // explicitly on the fallback was there before we asked, and stays.
        $this->asked = $guard?->hasUser() === false ? $guard : null;

        return $guard?->user();
    }

    /** Whether a bearer token claims, by its header, to be a provider-issued access token. */
    public static function isProviderToken(string $token): bool
    {
        if (strlen($token) > 16384 || preg_match('/\A([\w-]+)\.[\w-]+\.[\w-]+\z/', $token, $parts) !== 1) {
            return false;
        }
        try {
            $encoder = new JoseEncoder;
            $headers = $encoder->jsonDecode($encoder->base64UrlDecode($parts[1]));
        } catch (Throwable) {
            return false;
        }

        return is_array($headers) && is_string($headers['typ'] ?? null) && is_string($headers['kid'] ?? null)
            && in_array(strtolower($headers['typ']), ['at+jwt', 'application/at+jwt'], true);
    }

    /** Whether a bearer token is a provider personal token this application accepts. */
    public static function isPersonalToken(string $token): bool
    {
        return ProviderApi::enabled() && (bool) config('bherila-auth.provider_api.personal_tokens.enabled', false)
            && str_starts_with($token, self::PERSONAL_PREFIX);
    }

    /**
     * A personal token, checked by introspection: never a connection scope, never on a
     * resource that admits one, only for the route's resource and within its ceiling.
     */
    private function personalUser(#[SensitiveParameter] string $token): ?Authenticatable
    {
        $expected = OAuthResourceIndicator::expectedFor($this->request);
        if ($expected === null || strlen($token) > 128 || preg_match('/\A'.self::PERSONAL_PREFIX.'[A-Za-z0-9]{16,124}\z/', $token) !== 1) {
            return null;
        }
        $ceiling = OAuthResourceIndicator::resources()[OAuthResourceIndicator::nameFor($expected)]['scopes'] ?? [];
        $connection = ProviderApi::connectionScopes();
        if ($ceiling === [] || array_intersect($ceiling, $connection)) {
            return null;
        }
        $introspection = ProviderApi::introspection() ?? throw new ProviderApiUnavailable;

        // An unknown token counts against its address before the provider is asked, so parallel
        // requests and provider failures count too. Only an active answer gives the count back.
        $limit = 'provider-api-personal:'.hash('sha256', $introspection->issuer).':'.$this->request->ip();
        $known = $introspection->knows($token);
        if (! $known) {
            self::countUnknown($limit);
        }
        $answer = $introspection->personal($token);
        if ($answer === null) {
            return null;
        }
        if (! $known) {
            self::uncount($limit);
        }

        $scope = $answer['scope'] ?? null;
        $scopes = is_string($scope) && trim($scope) !== '' ? explode(' ', $scope) : null;
        $now = now()->timestamp;
        if ($scopes === null || array_diff($scopes, $ceiling) || array_intersect($scopes, [...$connection, 'identity:read', 'invitations:admit'])
            || ($answer['iss'] ?? null) !== ProviderApi::issuer()
            || ($answer['aud'] ?? null) !== $expected || ($answer['resource'] ?? null) !== $expected
            || ! is_string($answer['sub'] ?? null) || $answer['sub'] === '' || ! is_string($answer['jti'] ?? null)
            || ! is_int($answer['exp'] ?? null) || $answer['exp'] <= $now || ! is_int($answer['credential_version'] ?? null)) {
            return null;
        }

        return $this->accountFor(array_intersect_key($answer, array_flip(['iss', 'sub', 'aud', 'scope', 'jti', 'iat', 'exp', 'credential_version'])), true);
    }

    /**
     * @throws ProviderApiRateLimited over the address's budget
     * @throws ProviderApiUnavailable when the limiter store cannot count
     */
    private static function countUnknown(string $limit): void
    {
        $budget = max(1, (int) config('bherila-auth.provider_api.personal_tokens.unknown_per_minute', 20));
        try {
            $count = RateLimiter::hit($limit, 60);
            $retryAfter = $count > $budget ? max(1, RateLimiter::availableIn($limit)) : null;
        } catch (Throwable $failure) {
            report($failure);

            throw new ProviderApiUnavailable;
        }
        // Some stores report a failed increment as false, which arrives here as 0.
        if ($count < 1) {
            throw new ProviderApiUnavailable;
        }
        if ($retryAfter !== null) {
            // The provider is not asked about this token, so retries do not use up the budget.
            self::uncount($limit);

            throw new ProviderApiRateLimited($retryAfter);
        }
    }

    /** Give one count back, unless its minute has ended. A failure only leaves the count higher. */
    private static function uncount(string $limit): void
    {
        try {
            if (RateLimiter::attempts($limit) > 0) {
                RateLimiter::decrement($limit, 60);
            }
        } catch (Throwable $failure) {
            report($failure);
        }
    }

    private function providerUser(string $token): ?Authenticatable
    {
        $expected = OAuthResourceIndicator::expectedFor($this->request);
        if (! ProviderApi::enabled() || $expected === null) {
            return null;
        }
        // A resource that accepts provider tokens declares its ceiling; none admits nothing.
        $ceiling = OAuthResourceIndicator::resources()[OAuthResourceIndicator::nameFor($expected)]['scopes'] ?? [];

        try {
            $claims = ProviderApi::verifier()->verify($token, $expected, $ceiling, []);
        } catch (ApiKeysUnavailable) {
            throw new ProviderApiUnavailable;
        }
        if ($claims === null) {
            return null;
        }

        return $this->accountFor($claims, false);
    }

    /** @param  array<string, mixed>  $claims */
    private function accountFor(array $claims, bool $personal): ?Authenticatable
    {
        $accounts = RelyingPartyAccounts::configured();
        $account = $accounts->query()
            ->where($accounts->providerColumn(), ProviderApi::provider())
            ->where($accounts->subjectColumn(), $claims['sub'])
            ->first();
        if (! $account instanceof Authenticatable) {
            throw new ApiAccountNotProvisioned;
        }
        if (app(OAuthCredentialOwners::class)->refusesOwner($account)) {
            return null;
        }

        $accessToken = ProviderAccessToken::fromClaims($claims, $personal);
        $accessToken->attachTo($this->request);
        if ($account instanceof Model && method_exists($account, 'withAccessToken')) {
            $account->withAccessToken($accessToken);
        }

        return $account;
    }
}
