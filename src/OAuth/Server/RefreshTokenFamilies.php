<?php

namespace BWH\Auth\OAuth\Server;

use BWH\Auth\Events\OAuthRefreshTokenReused;
use Closure;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Connection;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Laravel\Passport\Events\AccessTokenRevoked;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Throwable;

/**
 * Refresh-token families and reuse detection (RFC 9700 section 4.14).
 *
 * A family is one grant: the access and refresh tokens a code exchange issued and every
 * rotation descended from them. A separate consent is a separate family. Rotating a
 * refresh token consumes it exactly once; presenting a consumed token again ends the
 * family: every live refresh and access token in it is revoked and the request refused.
 *
 * Records live on Passport's connection, outside Passport's purgeable rows, so a
 * consumed token is still recognized after `passport:purge` removed its row. They hold
 * token identifiers and the owner and client, never a bearer or refresh-token secret.
 */
final class RefreshTokenFamilies
{
    public const string FAMILIES = 'oauth_refresh_token_families';

    public const string MEMBERS = 'oauth_refresh_token_family_members';

    /** The family the current token request issues into. */
    private const string FAMILY = 'bherila_auth.refresh_token_family';

    /** The refresh token the current request presented, once it passed every check. */
    private const string PARENT = 'bherila_auth.refresh_token_parent';

    public function __construct(private readonly Dispatcher $events) {}

    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.oauth_server.refresh_token_reuse.enabled', false);
    }

    /** Enabled, and its migration has run on Passport's connection. */
    public function active(): bool
    {
        return self::enabled() && $this->connection()->getSchemaBuilder()->hasTable(self::FAMILIES);
    }

    /** The presented refresh token passed every check; what this request issues descends from it. */
    public function validated(string $tokenId): void
    {
        $this->request()?->attributes->set(self::PARENT, $tokenId);
    }

    /**
     * Rotation: consume the validated refresh token exactly once. Of two requests presenting
     * the same token, one consumes it; the other is presenting a consumed token, which is
     * reuse. Any other caller revokes the row as Passport does.
     */
    public function consume(string $tokenId): void
    {
        $request = $this->request();
        if ($request?->input('grant_type') !== 'refresh_token' || $request->attributes->get(self::PARENT) !== $tokenId) {
            Passport::refreshToken()->newQuery()->whereKey($tokenId)->update(['revoked' => true]);

            return;
        }
        $active = $this->active();
        $consumed = $this->connection()->transaction(function () use ($tokenId, $active, $request): bool {
            // Lock order: family, then Passport rows, as revoke() takes them.
            $hint = $active ? $this->member('refresh', $tokenId) : null;
            if ($hint !== null) {
                $this->lockFamily($hint->family_id);
            }
            // The single atomic step: only one request flips the row.
            if (Passport::refreshToken()->newQuery()->whereKey($tokenId)->where('revoked', false)->update(['revoked' => true]) !== 1) {
                return false;
            }
            if ($active) {
                $family = $this->adopt($tokenId);
                $this->connection()->table(self::MEMBERS)->where('kind', 'refresh')->where('token_id', $tokenId)
                    ->update(['consumed_at' => now()]);
                $request->attributes->set(self::FAMILY, $family);
            }

            return true;
        });
        if (! $consumed) {
            $this->refused($tokenId, concurrent: true);

            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }
    }

    /**
     * A refresh token was refused. If it was consumed by an earlier rotation, this is
     * reuse: end its family. A token revoked for any other reason only stays refused.
     */
    public function refused(string $tokenId, bool $concurrent = false): void
    {
        if (! $this->active()) {
            return;
        }
        $member = $this->member('refresh', $tokenId);
        if ($member !== null && $member->consumed_at !== null) {
            $this->revoke($member->family_id, $tokenId, $concurrent);
        }
    }

    /** The save of an access token a rotation issues joins the parent's family, unless it has ended. */
    public function persistAccess(AccessTokenEntityInterface $entity, Closure $save): void
    {
        if ($this->request()?->input('grant_type') !== 'refresh_token' || ! $this->active()) {
            $save();

            return;
        }
        $family = $this->rotationFamily();
        $this->connection()->transaction(function () use ($entity, $family, $save): void {
            $this->assertActive($family);
            $save();
            $this->join($family, 'access', $entity->getIdentifier(), $entity->getExpiryDateTime());
        });
    }

    /**
     * The save of a refresh token: a rotation's joins its parent's family, any other grant's
     * (a code exchange) starts a new family with its access token.
     */
    public function persistRefresh(RefreshTokenEntityInterface $entity, Closure $save): void
    {
        if (! $this->active()) {
            $save();

            return;
        }
        $access = $entity->getAccessToken();
        $family = $this->request()?->input('grant_type') === 'refresh_token' ? $this->rotationFamily() : null;
        $this->connection()->transaction(function () use ($entity, $access, $family, $save): void {
            if ($family === null) {
                $owner = $access->getUserIdentifier();
                $family = $this->newFamily((string) $access->getClient()->getIdentifier(), $owner === null || $owner === '' ? null : (string) $owner);
                $this->join($family, 'access', $access->getIdentifier(), $access->getExpiryDateTime());
            } else {
                $this->assertActive($family);
            }
            $save();
            $this->join($family, 'refresh', $entity->getIdentifier(), $entity->getExpiryDateTime());
            $this->connection()->table(self::FAMILIES)->where('id', $family)
                ->where(fn ($query) => $query->whereNull('expires_at')->orWhere('expires_at', '<', $entity->getExpiryDateTime()))
                ->update(['expires_at' => $entity->getExpiryDateTime()]);
        });
    }

    /**
     * Delete records no token can be checked against any more: members past their token's
     * own expiry (an expired refresh token is refused before its record is read) and
     * families with no member left. Returns the number of member records deleted.
     */
    public function pruneExpired(): int
    {
        $members = $this->connection()->table(self::MEMBERS)->where('expires_at', '<', now())->delete();
        $this->connection()->table(self::FAMILIES)
            ->where(fn ($query) => $query->whereNull('expires_at')->orWhere('expires_at', '<', now()))
            ->whereNotExists(fn ($query) => $query->selectRaw('1')->from(self::MEMBERS)
                ->whereColumn(self::MEMBERS.'.family_id', self::FAMILIES.'.id'))
            ->delete();

        return $members;
    }

    public function installed(): bool
    {
        return $this->connection()->getSchemaBuilder()->hasTable(self::FAMILIES);
    }

    /** Revoke every live token of a family, then announce it. */
    private function revoke(string $familyId, string $reusedTokenId, bool $concurrent): void
    {
        $family = $this->connection()->table(self::FAMILIES)->where('id', $familyId)->first();
        if ($family === null) {
            return;
        }
        $revokedAccess = [];
        $first = app(CredentialLineages::class)->revokingLineageOf('refresh', $reusedTokenId,
            function () use ($familyId, &$revokedAccess): bool {
                $first = $this->lockFamily($familyId)->revoked_at === null;
                if ($first) {
                    $this->connection()->table(self::FAMILIES)->where('id', $familyId)->update(['revoked_at' => now()]);
                }
                Passport::refreshToken()->newQuery()->whereIn('id', $this->tokens($familyId, 'refresh'))
                    ->where('revoked', false)->update(['revoked' => true]);
                $access = Passport::token()->newQuery()->whereIn('id', $this->tokens($familyId, 'access'))->where('revoked', false);
                $revokedAccess = (clone $access)->pluck('id')->map(fn ($id): string => (string) $id)->all();
                $access->update(['revoked' => true]);

                return $first;
            });

        $this->announce(fn () => array_map(fn (string $id) => $this->events->dispatch(new AccessTokenRevoked($id)), $revokedAccess));
        $this->announce(fn () => $this->events->dispatch(new OAuthRefreshTokenReused(
            $familyId,
            $family->client_id,
            $family->user_id,
            $reusedTokenId,
            $concurrent,
            $first,
        )));
    }

    /** A listener's failure is reported; it never undoes the revocation or the refusal. */
    private function announce(Closure $dispatch): void
    {
        try {
            $dispatch();
        } catch (Throwable $exception) {
            report($exception);
        }
    }

    /** The family the presented refresh token belongs to, recorded when it was consumed. */
    private function rotationFamily(): string
    {
        $request = $this->request();
        $family = $request?->attributes->get(self::FAMILY);
        if (is_string($family)) {
            return $family;
        }
        // Passport::$revokeRefreshTokenAfterUse off: no consumption, but the same family.
        $parent = $request?->attributes->get(self::PARENT);
        if (! is_string($parent)) {
            throw OAuthServerException::invalidGrant();
        }
        $family = $this->connection()->transaction(fn (): string => $this->adopt($parent));
        $request->attributes->set(self::FAMILY, $family);

        return $family;
    }

    /**
     * The family of a refresh token, recording one for a token issued before families
     * existed: it has not been consumed, so it starts its own.
     */
    private function adopt(string $tokenId): string
    {
        $member = $this->member('refresh', $tokenId, lock: true);
        if ($member !== null) {
            $this->assertActive($member->family_id);

            return $member->family_id;
        }
        $row = Passport::refreshToken()->newQuery()->whereKey($tokenId)->first();
        $accessId = $row?->getAttribute('access_token_id');
        $access = $accessId === null ? null : Passport::token()->newQuery()->whereKey($accessId)->first();
        $client = $row?->getAttribute('client_id') ?? $access?->getAttribute('client_id');
        $owner = $access?->getAttribute('user_id') ?? $row?->getAttribute(ProviderIdentityTokens::OWNER_COLUMN);
        $family = $this->newFamily($client === null ? null : (string) $client, $owner === null ? null : (string) $owner);
        // An access token Passport has already purged has nothing left to revoke, and a member
        // without an expiry would never be pruned, keeping its family forever.
        if ($access !== null) {
            $this->join($family, 'access', (string) $accessId, $access->getAttribute('expires_at'));
        }
        $this->join($family, 'refresh', $tokenId, $row?->getAttribute('expires_at'));
        $this->connection()->table(self::FAMILIES)->where('id', $family)->update(['expires_at' => $row?->getAttribute('expires_at')]);

        return $family;
    }

    private function newFamily(?string $client, ?string $owner): string
    {
        $id = (string) Str::uuid();
        $this->connection()->table(self::FAMILIES)->insert([
            'id' => $id, 'client_id' => $client, 'user_id' => $owner, 'created_at' => now(),
        ]);

        return $id;
    }

    private function join(string $family, string $kind, string $tokenId, mixed $expiresAt): void
    {
        $existing = $this->member($kind, $tokenId, lock: true);
        if ($existing !== null) {
            if ($existing->family_id !== $family) {
                throw OAuthServerException::invalidGrant();
            }

            return;
        }
        $this->connection()->table(self::MEMBERS)->insert([
            'kind' => $kind, 'token_id' => $tokenId, 'family_id' => $family, 'expires_at' => $expiresAt,
        ]);
    }

    /** Under the family's lock: a family ended by reuse accepts no new token. */
    private function assertActive(string $family): void
    {
        if ($this->lockFamily($family)->revoked_at !== null) {
            throw OAuthServerException::invalidGrant();
        }
    }

    private function lockFamily(string $family): object
    {
        return $this->connection()->table(self::FAMILIES)->where('id', $family)->lockForUpdate()->first()
            ?? throw OAuthServerException::invalidGrant();
    }

    private function member(string $kind, string $tokenId, bool $lock = false): ?object
    {
        return $this->connection()->table(self::MEMBERS)->where('kind', $kind)->where('token_id', $tokenId)
            ->when($lock, fn ($query) => $query->lockForUpdate())->first();
    }

    /** A subquery, so a long family never exceeds a driver's bound-parameter limit. */
    private function tokens(string $family, string $kind): Closure
    {
        return fn ($query) => $query->select('token_id')->from(self::MEMBERS)->where('family_id', $family)->where('kind', $kind);
    }

    private function connection(): Connection
    {
        return Passport::token()->getConnection();
    }

    private function request(): ?Request
    {
        return app()->bound('request') ? app('request') : null;
    }
}
