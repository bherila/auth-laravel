<?php

namespace BWH\Auth\Testing;

use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\ApplicationInviteLinks;
use BWH\Auth\OAuth\Invitations\CreatedInviteLink;
use BWH\Auth\OAuth\Invitations\InvitationArguments;
use BWH\Auth\OAuth\Invitations\InviteLink;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Container\Container;
use Illuminate\Support\Facades\Date;
use PHPUnit\Framework\Assert;
use SensitiveParameter;

/**
 * An in-memory identity provider for application tests of personal invite links.
 *
 *     $links = FakeApplicationInviteLinks::swap(remaining: 2);
 *     $made = $links->createLink('42');
 *     $links->markUsed($made->link->id);
 *
 * Each actor starts with `remaining` invitations (null for no limit). Making a link spends one and
 * revoking an unused one gives it back. Every call is recorded, refused or not; refuse the next one
 * with {@see refuseNext()}. It shares nothing with the other invitation fakes.
 */
final class FakeApplicationInviteLinks implements ApplicationInviteLinks
{
    /** @var array<int, array{owner: string, status: string, expires_at: DateTimeImmutable, created_at: DateTimeImmutable, payload: ?array<string, mixed>}> */
    private array $links = [];

    /** @var array<string, int> */
    private array $spent = [];

    /** @var list<array{operation: string, actor: string, error: ApplicationInvitationError|null}> */
    private array $calls = [];

    /** @var list<ApplicationInvitationException> */
    private array $refusals = [];

    public function __construct(private readonly ?int $remaining = null, private readonly int $days = 7) {}

    /** Bind a new fake as the application's {@see ApplicationInviteLinks}, and return it. */
    public static function swap(?Container $container = null, ?int $remaining = null, int $days = 7): self
    {
        $fake = new self($remaining, $days);
        ($container ?? Container::getInstance())->instance(ApplicationInviteLinks::class, $fake);

        return $fake;
    }

    /** Refuse the next call, whichever it is, with this reason or exception. */
    public function refuseNext(ApplicationInvitationError|ApplicationInvitationException $refusal): self
    {
        $this->refusals[] = $refusal instanceof ApplicationInvitationException ? $refusal : ApplicationInvitationException::for($refusal);

        return $this;
    }

    public function createLink(string $actorSubject, ?array $payload = null): CreatedInviteLink
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::code(null, payload: $payload);

        return $this->run('createLink', $actorSubject, function () use ($actorSubject, $payload): CreatedInviteLink {
            if ($this->remaining !== null && ($this->spent[$actorSubject] ?? 0) >= $this->remaining) {
                throw ApplicationInvitationException::for(ApplicationInvitationError::InviteAllowanceSpent);
            }
            $this->spent[$actorSubject] = ($this->spent[$actorSubject] ?? 0) + 1;
            $id = count($this->links) + 1;
            $this->links[$id] = ['owner' => $actorSubject, 'status' => 'active', 'expires_at' => self::now()->modify("+{$this->days} days"),
                'created_at' => self::now(), 'payload' => $payload];
            $code = sprintf('FAKE-LNK%d-%04d', $id % 10, $id);

            return new CreatedInviteLink($this->link($id), $code, 'https://identity.example.test/codes?code='.$code);
        });
    }

    public function links(string $actorSubject): array
    {
        InvitationArguments::subject($actorSubject);

        return $this->run('links', $actorSubject, fn (): array => array_map($this->link(...), array_reverse(array_keys(
            array_filter($this->links, fn (array $link): bool => $link['owner'] === $actorSubject),
        ))));
    }

    public function revokeLink(string $actorSubject, int $linkId): InviteLink
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::id($linkId);

        return $this->run('revokeLink', $actorSubject, function () use ($actorSubject, $linkId): InviteLink {
            if (($this->links[$linkId]['owner'] ?? null) !== $actorSubject) {
                throw ApplicationInvitationException::for(ApplicationInvitationError::CodeNotFound);
            }
            if ($this->links[$linkId]['status'] === 'active') {
                $this->links[$linkId]['status'] = 'revoked';
                $this->spent[$actorSubject]--;
            }

            return $this->link($linkId);
        });
    }

    /** Someone joined with this link. */
    public function markUsed(int $linkId): self
    {
        Assert::assertArrayHasKey($linkId, $this->links, "There is no link {$linkId}.");
        $this->links[$linkId]['status'] = 'used';

        return $this;
    }

    /** @return list<array{operation: string, actor: string, error: ApplicationInvitationError|null}> */
    public function calls(?string $operation = null): array
    {
        return array_values(array_filter($this->calls, fn (array $call): bool => $operation === null || $call['operation'] === $operation));
    }

    public function assertNothingRequested(): void
    {
        Assert::assertSame([], $this->calls, 'Invite link calls were made.');
    }

    /**
     * @template T
     *
     * @param  \Closure(): T  $provider
     * @return T
     */
    private function run(string $operation, string $actor, #[SensitiveParameter] \Closure $provider): mixed
    {
        $call = ['operation' => $operation, 'actor' => $actor, 'error' => null];
        try {
            $refusal = array_shift($this->refusals);
            if ($refusal !== null) {
                throw $refusal;
            }

            return $provider();
        } catch (ApplicationInvitationException $refused) {
            $call['error'] = $refused->error;

            throw $refused;
        } finally {
            $this->calls[] = $call;
        }
    }

    private function link(int $id): InviteLink
    {
        $link = $this->links[$id];
        $status = $link['status'] === 'active' && $link['expires_at'] <= self::now() ? 'expired' : $link['status'];

        return new InviteLink($id, $status, $link['expires_at'], $link['created_at'], $link['payload']);
    }

    private static function now(): DateTimeImmutable
    {
        return DateTimeImmutable::createFromInterface(Date::now())->setTimezone(new DateTimeZone('UTC'));
    }
}
