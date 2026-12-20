<?php

namespace BWH\Auth\OAuth\Credentials;

use BWH\Auth\OAuth\Server\CredentialLineages;
use BWH\Auth\OAuth\Server\ProviderIdentityTokens;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Passport;
use RuntimeException;

/**
 * The owners of the OAuth credentials this application issues: resolving them for a
 * stored credential, the optional CredentialOwnerPolicy, and revoking an owner's
 * credentials outright.
 */
final class OAuthCredentialOwners
{
    /** The account a stored credential belongs to, through the bearer guard's user provider. */
    public function find(string|int $userId): ?Authenticatable
    {
        return $this->users()->retrieveById($userId);
    }

    /** Check the current account even when the host has no custom credential policy. */
    public function refused(string|int|null $userId): bool
    {
        if ($userId === null || $userId === '') {
            return false;
        }
        $owner = $this->find($userId);

        return $owner === null || $this->refusesOwner($owner);
    }

    /** Whether the application's policy refuses this account any API credential. */
    public function refusesOwner(Authenticatable $owner): bool
    {
        // Interactive login can be disabled for every user of an OAuth-only host.
        // Only an explicit account disablement is a portable default.
        return app()->bound(CredentialOwnerPolicy::class)
            ? ! app(CredentialOwnerPolicy::class)->mayHoldCredentials($owner)
            : (bool) ($owner->is_disabled ?? false);
    }

    /** Refuse issuing a credential to an owner the application's policy refuses. */
    public function assertMayHold(string|int|null $userId): void
    {
        if ($this->refused($userId)) {
            throw new CredentialOwnerRefused('This account cannot hold API credentials.');
        }
    }

    /**
     * Revoke every authorization code, access token and refresh token an account holds, for
     * an application disabling or deleting it. Revoked rows stay revoked, so re-enabling the
     * account does not revive them. Returns the number of access tokens revoked.
     */
    public function revokeAll(Authenticatable $owner): int
    {
        return $this->revokeAllForOwnerId($owner->getAuthIdentifier());
    }

    /**
     * revokeAll() by account id, for an owner the application can no longer load (a row
     * removed or hidden from the default query). Such an owner is already refused at every
     * use; this makes it durable, so restoring the row does not revive the credentials.
     */
    public function revokeAllForOwnerId(string|int $id): int
    {
        if (CredentialLineages::enabled()) {
            return app(CredentialLineages::class)->revokingOwner($id, null,
                fn (): int => $this->revokeRowsForOwnerId($id));
        }

        return $this->revokeRowsForOwnerId($id);
    }

    private function revokeRowsForOwnerId(string|int $id): int
    {
        $tokenIds = Passport::token()->newQuery()->where('user_id', $id)->pluck('id');

        // Refresh tokens by their access token, and by their own owner record, which outlives
        // a purged access token.
        $refreshTokens = Passport::refreshToken();
        $refresh = $refreshTokens->newQuery()->whereIn('access_token_id', $tokenIds);
        if ($refreshTokens->getConnection()->getSchemaBuilder()->hasColumn($refreshTokens->getTable(), ProviderIdentityTokens::OWNER_COLUMN)) {
            $refresh->orWhere(ProviderIdentityTokens::OWNER_COLUMN, (string) $id);
        }
        $refresh->update(['revoked' => true]);
        Passport::authCode()->newQuery()->where('user_id', $id)->update(['revoked' => true]);

        // Through the repository, one token at a time, so revocation listeners hear of each.
        $repository = app(AccessTokenRepository::class);
        $live = Passport::token()->newQuery()->where('user_id', $id)->where('revoked', false)->pluck('id');
        foreach ($live as $tokenId) {
            $repository->revokeAccessToken((string) $tokenId);
        }

        return $live->count();
    }

    private function users(): UserProvider
    {
        $guard = (string) config('bherila-auth.provider_identity.bearer_guard', 'api');
        $provider = config("auth.guards.{$guard}.provider");
        $users = is_string($provider) ? auth()->createUserProvider($provider) : null;
        if ($users === null) {
            throw new RuntimeException('Credential checks need the bearer guard\'s user provider.');
        }

        return $users;
    }
}
