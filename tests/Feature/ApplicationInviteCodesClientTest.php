<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Invitations\ApplicationInvitationClient;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationMisconfigured;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationNotFound;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationUnavailable;
use BWH\Auth\OAuth\Invitations\ApplicationInviteAllowances;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodeInvalid;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodes;
use BWH\Auth\OAuth\Invitations\ReservedInviteCodes;
use BWH\Auth\Tests\Fixtures\ConfiguresApplicationInvitations;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Http;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use PHPUnit\Framework\Attributes\DataProvider;

/** The provider client for this application's invite codes and allowances. */
class ApplicationInviteCodesClientTest extends TestCase
{
    use ConfiguresApplicationInvitations;

    /** @var array{0: array<mixed>, 1: int} the provider's next answer */
    private array $answer = [[], 200];

    protected function setUp(): void
    {
        parent::setUp();
        $this->configureInvitations();
        // One fake for the whole test: a second Http::fake() would not replace the first.
        $this->provider(fn () => Http::response($this->answer[0], $this->answer[1]));
    }

    /** @param array<mixed> $body */
    private function answer(array $body, int $status = 200): void
    {
        $this->sent = [];
        $this->answer = [$body, $status];
    }

    public function test_group_reservation_and_list_explicitly_request_the_metered_contract(): void
    {
        $codes = app(ReservedInviteCodes::class);
        $deadline = now()->addDays(30)->utc();
        $row = self::code(['expires_at' => $deadline->format('Y-m-d\TH:i:s\Z')]);
        $this->answer(['code' => $row, 'plaintext' => 'SEASON-2027'], 201);
        $created = $codes->reserveCode('42', 5, 'Season 2027', $deadline);
        [$request] = $this->invitationRequests();
        $this->assertSame(self::ISSUER.'/api/application-invite-codes', $request->url());
        $this->assertEquals(['reserve_invites' => true, 'max_uses' => 5, 'label' => 'Season 2027', 'expires_at' => $row['expires_at']], $request->data());
        $this->assertSame('SEASON-2027', $created->plaintext);
        $this->answer(['codes' => [$row]]);
        $this->assertSame(7, $codes->reservedCodes('42')[0]->id);
        $this->assertSame('{"reserve_invites":true}', $this->invitationRequests()[0]->body());
    }

    public function test_the_container_resolves_the_provider_client_for_codes_and_allowances(): void
    {
        $this->assertInstanceOf(ApplicationInvitationClient::class, app(ApplicationInviteCodes::class));
        $this->assertInstanceOf(ApplicationInvitationClient::class, app(ApplicationInviteAllowances::class));
    }

    public function test_create_sends_only_what_is_given_and_returns_the_code_with_its_text(): void
    {
        $this->answer(['code' => self::code(['payload' => ['season_id' => 7]]), 'plaintext' => 'SEASON-2027'], 201);

        $created = $this->codes()->createCode('42', 5, 'SEASON-2027', 'Season 2027', new \DateTimeImmutable('2027-01-02T03:04:05-05:00'), ['season_id' => 7]);

        [$request] = $this->invitationRequests();
        $this->assertSame(self::ISSUER.'/api/application-invite-codes', $request->url());
        $this->assertSame('{"code":"SEASON-2027","label":"Season 2027","max_uses":5,"expires_at":"2027-01-02T08:04:05Z","payload":{"season_id":7}}', $request->body());
        $claims = (new Parser(new JoseEncoder))->parse($request->header('Actor-Assertion')[0])->claims();
        $this->assertSame('42', $claims->get('sub'));
        $this->assertSame(hash('sha256', $request->body()), $claims->get('body_sha256'));
        $this->assertSame('SEASON-2027', $created->plaintext);
        $this->assertSame(7, $created->code->id);
        $this->assertSame(['season_id' => 7], $created->code->payload);
        $this->assertSame('active', $created->code->status);
        $this->assertNull($created->code->expiresAt);

        $this->answer(['code' => self::code(), 'plaintext' => 'ABCD-EFGH-JKMN'], 201);
        $this->codes()->createCode('42', 1);
        $this->assertSame('{"max_uses":1}', $this->invitationRequests()[0]->body());
    }

    public function test_arguments_are_checked_before_anything_is_sent(): void
    {
        foreach ([
            fn () => $this->codes()->createCode('42', 0),
            fn () => $this->codes()->createCode('42', ApplicationInviteCodes::MAX_USES + 1),
            fn () => $this->codes()->createCode('42', 1, ''),
            fn () => $this->codes()->createCode('42', 1, null, str_repeat('x', 121)),
            fn () => $this->codes()->createCode('42', 1, null, null, null, ['list']),
            fn () => $this->codes()->createCode('42', 1, null, null, null, ['blob' => str_repeat('x', ApplicationInviteCodes::MAX_PAYLOAD_BYTES)]),
            fn () => $this->codes()->redeem('42', str_repeat('A', 65)),
            fn () => $this->codes()->redeem('not a subject', 'CODE42'),
            fn () => $this->codes()->revokeCode('42', 0),
            fn () => $this->allowances()->setAllowance('42', 'not a subject', 1),
            fn () => $this->allowances()->setAllowance('42', '43', -1),
            fn () => $this->allowances()->setAllowance('42', '43', ApplicationInviteAllowances::MAX_ALLOWANCE + 1),
        ] as $call) {
            try {
                $call();
                $this->fail('An out-of-range argument was sent.');
            } catch (\InvalidArgumentException) {
            }
        }
        $this->assertSame([], $this->sent);
    }

    public function test_a_chosen_code_must_come_back_as_chosen(): void
    {
        $this->answer(['code' => self::code(), 'plaintext' => 'SOMETHING-ELSE'], 201);

        $this->assertSame(ApplicationInvitationError::InvalidResponse, $this->refusal(fn () => $this->codes()->createCode('42', 1, 'SEASON-2027'))->error);
    }

    public function test_codes_lists_and_revoke_returns_the_revoked_code(): void
    {
        $this->answer(['codes' => [self::code(['id' => 8]), self::code(['payload' => []])]], 200);
        $codes = $this->codes()->codes('42');
        $this->assertSame([8, 7], array_map(fn ($code) => $code->id, $codes));
        $this->assertSame([], $codes[1]->payload);
        $this->assertSame('{}', $this->invitationRequests()[0]->body());
        $this->assertSame(self::ISSUER.'/api/application-invite-codes/list', $this->invitationRequests()[0]->url());

        $this->answer(['code' => self::code(['status' => 'revoked', 'revoked_at' => '2026-10-12T12:00:00Z'])], 200);
        $revoked = $this->codes()->revokeCode('42', 7);
        $this->assertSame('revoked', $revoked->status);
        $this->assertSame(self::ISSUER.'/api/application-invite-codes/7/revoke', $this->invitationRequests()[0]->url());

        $this->answer(['code' => self::code()], 200);
        $this->assertSame(ApplicationInvitationError::InvalidResponse, $this->refusal(fn () => $this->codes()->revokeCode('42', 7))->error, 'Not revoked.');
    }

    public function test_a_list_may_be_large_but_a_single_answer_may_not(): void
    {
        $payload = ['blob' => str_repeat('x', 1900)];
        $this->answer(['codes' => array_fill(0, 500, self::code(['payload' => $payload]))], 200);
        $this->assertCount(500, $this->codes()->codes('42'));

        $this->answer(['code' => self::code(['payload' => ['blob' => str_repeat('x', 20000)]]), 'plaintext' => 'X'], 201);
        $this->assertSame(ApplicationInvitationError::InvalidResponse, $this->refusal(fn () => $this->codes()->createCode('42', 1))->error);
    }

    public function test_redeem_returns_what_the_provider_answered(): void
    {
        $this->answer(['redemption' => ['code_id' => 7, 'admitted' => false, 'redeemed' => true, 'payload' => ['season_id' => 7]]], 200);

        $redemption = $this->codes()->redeem('42', 'season-2027');

        $this->assertSame('{"code":"season-2027"}', $this->invitationRequests()[0]->body());
        $this->assertSame(7, $redemption->codeId);
        $this->assertTrue($redemption->redeemed);
        $this->assertFalse($redemption->admitted);
        $this->assertSame(['season_id' => 7], $redemption->payload);
    }

    /** @return array<string, array{0: array<mixed>}> */
    public static function invalidRedemptions(): array
    {
        return [
            'admitted but not redeemed' => [['code_id' => 7, 'admitted' => true, 'redeemed' => false, 'payload' => null]],
            'a list payload' => [['code_id' => 7, 'admitted' => false, 'redeemed' => true, 'payload' => [1, 2]]],
            'no payload member' => [['code_id' => 7, 'admitted' => false, 'redeemed' => true]],
            'no code id' => [['admitted' => false, 'redeemed' => true, 'payload' => null]],
        ];
    }

    #[DataProvider('invalidRedemptions')]
    public function test_a_redemption_outside_the_contract_is_refused(array $redemption): void
    {
        $this->answer(['redemption' => $redemption], 200);

        $this->assertInstanceOf(ApplicationInvitationUnavailable::class, $this->refusal(fn () => $this->codes()->redeem('42', 'CODE42')));
    }

    public function test_refusals_map_to_their_classes(): void
    {
        foreach ([
            [422, 'invalid_code', ApplicationInviteCodeInvalid::class, fn () => $this->codes()->redeem('42', 'CODE42')],
            [403, 'administration_not_enabled', ApplicationInvitationMisconfigured::class, fn () => $this->codes()->codes('42')],
            [409, 'access_list_inactive', ApplicationInvitationMisconfigured::class, fn () => $this->codes()->createCode('42', 1)],
            [404, 'code_not_found', ApplicationInvitationNotFound::class, fn () => $this->codes()->revokeCode('42', 7)],
            [404, 'subject_not_found', ApplicationInvitationNotFound::class, fn () => $this->allowances()->setAllowance('42', '43', 1)],
            // A code at the wrong status is not the contract's.
            [403, 'invalid_code', ApplicationInvitationUnavailable::class, fn () => $this->codes()->redeem('42', 'CODE42')],
        ] as [$status, $code, $class, $call]) {
            $this->answer(['error' => $code, 'message' => 'Refused.'], $status);
            $refusal = $this->refusal($call);
            $this->assertInstanceOf($class, $refusal, $code);
            $this->assertSame($status, $refusal->status);
        }
    }

    public function test_allowances_are_listed_set_and_removed(): void
    {
        $this->answer(['in_force' => true, 'default_allowance' => 2, 'allowances' => [
            ['subject' => '43', 'remaining' => 3, 'expires_at' => null, 'expired' => false],
        ]], 200);
        $list = $this->allowances()->allowances('42');
        $this->assertTrue($list->inForce);
        $this->assertSame(2, $list->defaultAllowance);
        $this->assertSame('43', $list->allowances[0]->subject);
        $this->assertSame(self::ISSUER.'/api/application-invite-allowances/list', $this->invitationRequests()[0]->url());

        $this->answer(['allowance' => ['subject' => '43', 'remaining' => 5, 'expires_at' => '2027-01-02T03:04:05Z', 'expired' => false]], 200);
        $allowance = $this->allowances()->setAllowance('42', '43', 2, new \DateTimeImmutable('2027-01-02T03:04:05Z'), add: true);
        $this->assertSame('{"subject":"43","remaining":2,"expires_at":"2027-01-02T03:04:05Z","add":true}', $this->invitationRequests()[0]->body());
        $this->assertSame(5, $allowance->remaining);
        $this->assertSame('2027-01-02T03:04:05+00:00', $allowance->expiresAt?->format(DATE_ATOM));

        $this->answer(['allowance' => ['subject' => '44', 'remaining' => 5, 'expires_at' => null, 'expired' => false]], 200);
        $this->assertSame(ApplicationInvitationError::InvalidResponse, $this->refusal(fn () => $this->allowances()->setAllowance('42', '43', 2))->error, 'Another person.');

        $this->answer(['removed' => true], 200);
        $this->assertTrue($this->allowances()->removeAllowance('42', '43'));
        $this->assertSame('{"subject":"43"}', $this->invitationRequests()[0]->body());
    }

    /** @return array<string, mixed> */
    private static function code(array $override = []): array
    {
        return array_replace([
            'id' => 7,
            'hint' => 'SEAS',
            'label' => 'Season 2027',
            'max_uses' => 5,
            'uses' => 0,
            'expires_at' => null,
            'revoked_at' => null,
            'status' => 'active',
            'payload' => null,
            'created_at' => '2026-10-12T12:00:00Z',
        ], $override);
    }

    private function codes(): ApplicationInviteCodes
    {
        return app(ApplicationInviteCodes::class);
    }

    private function allowances(): ApplicationInviteAllowances
    {
        return app(ApplicationInviteAllowances::class);
    }

    private function refusal(\Closure $call): ApplicationInvitationException
    {
        try {
            $call();
        } catch (ApplicationInvitationException $refusal) {
            return $refusal;
        }
        $this->fail('The call was not refused.');
    }
}
