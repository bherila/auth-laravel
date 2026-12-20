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
use Lcobucci\JWT\Encoding\JoseEncoder;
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

    private bool $resolved = false;

    /** @param  Closure(): ?Guard  $fallback */
    public function __construct(private Request $request, private Closure $fallback) {}

    public function user(): ?Authenticatable
    {
        if ($this->user !== null || $this->resolved) {
            return $this->user;
        }
        $this->resolved = true;

        $token = $this->request->bearerToken();
        if (! is_string($token) || ! self::isProviderToken($token)) {
            return $this->user = ($this->fallback)()?->user();
        }

        return $this->user = $this->providerUser($token);
    }

    /** Stateless: there are no credentials to validate apart from the request's token. */
    public function validate(array $credentials = []): bool
    {
        return false;
    }

    public function setRequest(Request $request): self
    {
        $this->request = $request;
        $this->user = null;
        $this->resolved = false;

        return $this;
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

        $accessToken = ProviderAccessToken::fromClaims($claims);
        $accessToken->attachTo($this->request);
        if ($account instanceof Model && method_exists($account, 'withAccessToken')) {
            $account->withAccessToken($accessToken);
        }

        return $account;
    }
}
