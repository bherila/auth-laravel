<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Invitations\ApplicationInvitationClient;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\ApplicationInviteLinks;
use BWH\Auth\Testing\FakeApplicationInviteLinks;
use BWH\Auth\Tests\Fixtures\ConfiguresApplicationInvitations;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

/** Personal invite links: the provider client, and the fake applications test with. */
class ApplicationInviteLinksTest extends TestCase
{
    use ConfiguresApplicationInvitations;

    private const URL = self::ISSUER.'/codes?code=ABCD-EFGH-JKMN';

    /** @var array{0: array<mixed>, 1: int} */
    private array $answer = [[], 200];

    protected function setUp(): void
    {
        parent::setUp();
        $this->configureInvitations();
        $this->provider(fn () => Http::response($this->answer[0], $this->answer[1]));
    }

    public function test_a_link_is_made_with_its_address_and_an_optional_payload(): void
    {
        $this->answer(['link' => self::link(['payload' => ['trip_id' => 7]]), 'code' => 'ABCD-EFGH-JKMN', 'url' => self::URL], 201);
        $made = $this->client()->createLink('42', ['trip_id' => 7]);

        [$request] = $this->invitationRequests();
        $this->assertSame(self::ISSUER.'/api/application-invite-links', $request->url());
        $this->assertSame('{"payload":{"trip_id":7}}', $request->body());
        $this->assertSame([self::URL, 'ABCD-EFGH-JKMN', 5, 'active', ['trip_id' => 7]], [$made->url, $made->code, $made->link->id, $made->link->status, $made->link->payload]);
        $this->assertSame('2027-01-15T12:00:00+00:00', $made->link->expiresAt->format(DATE_ATOM));

        $this->answer(['link' => self::link(), 'code' => 'ABCD-EFGH-JKMN', 'url' => self::URL], 201);
        $this->client()->createLink('42');
        $this->assertSame('{}', $this->invitationRequests()[0]->body());
    }

    public function test_links_are_listed_and_revoked(): void
    {
        $this->answer(['links' => [self::link(['id' => 6, 'status' => 'used']), self::link()]]);
        $this->assertSame(['used', 'active'], array_map(fn ($link) => $link->status, $this->client()->links('42')));
        $this->assertSame(self::ISSUER.'/api/application-invite-links/list', $this->invitationRequests()[0]->url());

        foreach (['revoked', 'used'] as $status) {
            $this->answer(['link' => self::link(['status' => $status])]);
            $this->assertSame($status, $this->client()->revokeLink('42', 5)->status);
            $this->assertSame(self::ISSUER.'/api/application-invite-links/5/revoke', $this->invitationRequests()[0]->url());
        }
    }

    /** @param array<mixed> $body */
    #[DataProvider('malformed')]
    public function test_an_answer_outside_the_contract_is_refused(string $operation, array $body, int $status): void
    {
        $this->answer($body, $status);

        $this->assertRefused(ApplicationInvitationError::InvalidResponse, fn () => match ($operation) {
            'create' => $this->client()->createLink('42'),
            'list' => $this->client()->links('42'),
            'revoke' => $this->client()->revokeLink('42', 5),
        });
    }

    /** @return iterable<string, array{string, array<mixed>, int}> */
    public static function malformed(): iterable
    {
        yield 'no address' => ['create', ['link' => self::link(), 'code' => 'ABCD-EFGH-JKMN'], 201];
        yield 'an address that is not https' => ['create', ['link' => self::link(), 'code' => 'ABCD-EFGH-JKMN', 'url' => 'http://identity.example.test/codes'], 201];
        yield 'no code' => ['create', ['link' => self::link(), 'url' => self::URL], 201];
        yield 'an unknown status' => ['list', ['links' => [self::link(['status' => 'lost'])]], 200];
        yield 'no expiry' => ['list', ['links' => [self::link(['expires_at' => null])]], 200];
        yield 'not a list' => ['list', ['links' => ['a' => self::link()]], 200];
        yield 'another link' => ['revoke', ['link' => self::link(['id' => 9, 'status' => 'revoked'])], 200];
        yield 'still active' => ['revoke', ['link' => self::link()], 200];
    }

    public function test_the_providers_refusals_keep_their_reasons(): void
    {
        $this->answer(['error' => 'invite_allowance_spent'], 403);
        $this->assertRefused(ApplicationInvitationError::InviteAllowanceSpent, fn () => $this->client()->createLink('42'));
        $this->answer(['error' => 'code_not_found'], 404);
        $this->assertRefused(ApplicationInvitationError::CodeNotFound, fn () => $this->client()->revokeLink('42', 5));
        $this->answer(['message' => 'Not found.'], 404);
        $this->assertRefused(ApplicationInvitationError::Unavailable, fn () => $this->client()->links('42'));
    }

    public function test_arguments_are_checked_before_anything_is_sent(): void
    {
        foreach ([
            fn () => $this->client()->createLink('not a subject'),
            fn () => $this->client()->createLink('42', ['list']),
            fn () => $this->client()->revokeLink('42', 0),
        ] as $call) {
            try {
                $call();
                $this->fail('An out-of-range argument was sent.');
            } catch (\InvalidArgumentException) {
            }
        }
        $this->assertSame([], $this->sent);
    }

    public function test_the_fake_keeps_each_persons_links_and_allowance_apart(): void
    {
        $fake = FakeApplicationInviteLinks::swap(remaining: 1);
        $this->assertSame($fake, app(ApplicationInviteLinks::class));
        $made = $fake->createLink('42', ['trip_id' => 7]);
        $fake->createLink('43');

        $this->assertRefused(ApplicationInvitationError::InviteAllowanceSpent, fn () => $fake->createLink('42'));
        $this->assertRefused(ApplicationInvitationError::CodeNotFound, fn () => $fake->revokeLink('43', $made->link->id));
        $this->assertSame([$made->link->id], array_map(fn ($link) => $link->id, $fake->links('42')));
        $this->assertSame('revoked', $fake->revokeLink('42', $made->link->id)->status);
        $again = $fake->createLink('42');
        $this->assertNotSame($made->code, $again->code);

        $fake->markUsed($again->link->id);
        $this->assertSame('used', $fake->revokeLink('42', $again->link->id)->status);
        $this->assertRefused(ApplicationInvitationError::InviteAllowanceSpent, fn () => $fake->createLink('42'));

        $this->travel(8)->days();
        $this->assertSame('expired', $fake->links('43')[0]->status);
        $fake->refuseNext(ApplicationInvitationError::Unavailable);
        $this->assertRefused(ApplicationInvitationError::Unavailable, fn () => $fake->links('42'));
        $this->assertCount(5, $fake->calls('createLink'));
    }

    private function client(): ApplicationInviteLinks
    {
        $client = app(ApplicationInviteLinks::class);
        $this->assertInstanceOf(ApplicationInvitationClient::class, $client);

        return $client;
    }

    /** @param array<mixed> $body */
    private function answer(array $body, int $status = 200): void
    {
        $this->sent = [];
        $this->answer = [$body, $status];
    }

    private function assertRefused(ApplicationInvitationError $error, \Closure $call): void
    {
        try {
            $call();
        } catch (ApplicationInvitationException $refused) {
            $this->assertSame($error, $refused->error);

            return;
        }
        $this->fail("Expected {$error->value}.");
    }

    /**
     * @param  array<string, mixed>  $with
     * @return array<string, mixed>
     */
    private static function link(array $with = []): array
    {
        return [...['id' => 5, 'status' => 'active', 'expires_at' => '2027-01-15T12:00:00Z', 'created_at' => '2027-01-01T12:00:00Z', 'payload' => null], ...$with];
    }
}
