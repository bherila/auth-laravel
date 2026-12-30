<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationMisconfigured;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationNotFound;
use BWH\Auth\OAuth\Invitations\ApplicationInviteAllowances;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodeInvalid;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodes;
use BWH\Auth\OAuth\Invitations\ReservedInviteCodes;
use BWH\Auth\Testing\FakeApplicationInviteCodes;
use BWH\Auth\Tests\TestCase;

class FakeApplicationInviteCodesTest extends TestCase
{
    public function test_reservation_charges_only_the_sender_and_refunds_once(): void
    {
        $fake = FakeApplicationInviteCodes::swap($this->app, defaultAllowance: 5);
        $this->assertSame($fake, app(ReservedInviteCodes::class));
        $fake->createCode('42', 100);
        $made = $fake->reserveCode('42', 4, 'Group', now()->addDay());
        $this->assertCount(1, $fake->reservedCodes('53'));
        $this->assertSame(1, $fake->allowances('53')->allowances[0]->remaining);
        $fake->revokeCode('53', $made->code->id);
        $fake->revokeCode('53', $made->code->id);
        $this->assertSame(5, $fake->allowances('53')->allowances[0]->remaining);
        $this->expectException(ApplicationInvitationException::class);
        $fake->reserveCode('42', 6, 'Group', now()->addDay());
    }

    public function test_swap_binds_both_interfaces(): void
    {
        $fake = FakeApplicationInviteCodes::swap($this->app);

        $this->assertSame($fake, app(ApplicationInviteCodes::class));
        $this->assertSame($fake, app(ApplicationInviteAllowances::class));
    }

    public function test_codes_are_created_listed_redeemed_and_revoked_as_the_provider_does(): void
    {
        $fake = FakeApplicationInviteCodes::swap($this->app);
        $season = $fake->createCode('42', 1, 'season-2027', 'Season', null, ['season_id' => 3]);
        $plain = $fake->createCode('42', 5);
        $this->assertSame('FAKE-0001-CODE', $plain->plaintext);
        $this->assertSame(['FAKE', 'SEAS'], array_map(fn ($code) => $code->hint, $fake->codes('42')));

        $first = $fake->redeem('43', 'SEASON 2027');
        $this->assertTrue($first->redeemed);
        $this->assertSame(['season_id' => 3], $first->payload);
        $fake->assertRedeemed($season->code->id, '43');
        // Again by the same person, even used up: the same answer, nothing spent.
        $this->assertFalse($fake->redeem('43', 'season-2027')->redeemed);
        $this->assertSame(1, $fake->codes('42')[1]->uses);
        $this->assertSame('used_up', $fake->codes('42')[1]->status);
        $this->expectRefusal(ApplicationInviteCodeInvalid::class, fn () => $fake->redeem('44', 'season-2027'));

        // A code without a payload only admits: nothing is spent for someone already in.
        $this->assertFalse($fake->redeem('44', 'FAKE-0001-CODE')->redeemed);
        $this->assertSame(0, $fake->codes('42')[0]->uses);

        $this->expectRefusal(ApplicationInviteCodeInvalid::class, fn () => $fake->createCode('42', 1, 'SEASON2027'));
        $this->expectRefusal(ApplicationInviteCodeInvalid::class, fn () => $fake->redeem('44', 'NOSUCHCODE'));
        $this->assertSame('revoked', $fake->revokeCode('42', $plain->code->id)->status);
        $this->expectRefusal(ApplicationInviteCodeInvalid::class, fn () => $fake->redeem('44', 'FAKE-0001-CODE'));
        $this->expectRefusal(ApplicationInvitationNotFound::class, fn () => $fake->revokeCode('42', 99));
        $this->assertCount(6, $fake->calls('redeem'));
    }

    public function test_allowances_add_as_the_provider_adds_them(): void
    {
        $this->travelTo(new \DateTimeImmutable('2026-12-03T12:00:00Z'));
        $fake = FakeApplicationInviteCodes::swap($this->app, defaultAllowance: 2);

        $this->assertSame(5, $fake->setAllowance('42', '43', 3, add: true)->remaining);
        $this->assertSame(1, $fake->setAllowance('42', '43', 1, new \DateTimeImmutable('2026-12-04T00:00:00Z'))->remaining);
        $this->travelTo(new \DateTimeImmutable('2026-12-05T00:00:00Z'));
        $this->assertTrue($fake->allowances('42')->allowances[0]->expired);
        $this->assertSame(2, $fake->setAllowance('42', '43', 2, add: true)->remaining);
        $this->assertTrue($fake->removeAllowance('42', '43'));
        $this->assertFalse($fake->removeAllowance('42', '43'));
        $this->assertSame(2, $fake->allowances('42')->defaultAllowance);
    }

    public function test_the_next_call_can_be_refused(): void
    {
        $fake = FakeApplicationInviteCodes::swap($this->app);
        $fake->refuseNext(ApplicationInvitationError::AdministrationNotEnabled);

        $this->expectRefusal(ApplicationInvitationMisconfigured::class, fn () => $fake->codes('42'));
        $this->assertSame([], $fake->codes('42'));
        $this->assertSame(ApplicationInvitationError::AdministrationNotEnabled, $fake->calls('codes')[0]['error']);
    }

    /** @param class-string<\Throwable> $class */
    private function expectRefusal(string $class, \Closure $call): void
    {
        try {
            $call();
        } catch (\Throwable $refused) {
            $this->assertInstanceOf($class, $refused);

            return;
        }
        $this->fail('The call was not refused.');
    }
}
