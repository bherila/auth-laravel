<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Invitations\AddressInvitations;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationConflict;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\Testing\FakeApplicationInvitations;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Support\Facades\Cache;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Throwable;

/** One invitation for an address that several things in an application wait on. */
class AddressInvitationsTest extends TestCase
{
    private FakeApplicationInvitations $provider;

    protected function setUp(): void
    {
        parent::setUp();
        $this->provider = FakeApplicationInvitations::swap($this->app);
    }

    private function invitations(): AddressInvitations
    {
        return $this->app->make(AddressInvitations::class);
    }

    public function test_the_first_invitation_is_new_and_the_next_send_reuses_it(): void
    {
        $first = $this->invitations()->send('42', 'guest@example.test');
        $again = $this->invitations()->send('42', 'guest@example.test', $first->id);

        $this->assertSame($first->id, $again->id);
        $this->assertNotSame($first->link(), $again->link());
        $this->provider->assertResent($first->id, actor: '42');
    }

    #[DataProvider('overReasons')]
    public function test_one_that_is_over_is_replaced(ApplicationInvitationError $reason): void
    {
        $first = $this->invitations()->send('42', 'guest@example.test');
        $this->provider->refuseNext('resend', $reason);

        $this->assertNotSame($first->id, $this->invitations()->send('42', 'guest@example.test', $first->id)->id);
    }

    /** @return iterable<string, array{ApplicationInvitationError}> */
    public static function overReasons(): iterable
    {
        yield 'unknown' => [ApplicationInvitationError::InvitationNotFound];
        yield 'accepted or revoked' => [ApplicationInvitationError::InvitationNotPending];
    }

    public function test_a_send_the_provider_refuses_or_is_too_busy_for_does_not_make_another(): void
    {
        $first = $this->invitations()->send('42', 'guest@example.test');

        foreach ([ApplicationInvitationError::ConcurrentInvitation, ApplicationInvitationError::InviteAllowanceSpent] as $reason) {
            $this->provider->refuseNext('resend', $reason);
            try {
                $this->invitations()->send('42', 'guest@example.test', $first->id);
                $this->fail('Nothing was refused.');
            } catch (ApplicationInvitationException $refused) {
                $this->assertSame($reason, $refused->error);
            }
        }

        $this->assertSame($first->id, $this->invitations()->send('42', 'guest@example.test', $first->id)->id);
    }

    public function test_revoking_says_whether_there_was_anything_to_revoke(): void
    {
        $first = $this->invitations()->send('42', 'guest@example.test');
        $second = $this->invitations()->send('42', 'other@example.test');
        $this->provider->accept($second->id);

        $this->assertTrue($this->invitations()->revoke('42', $first->id));
        $this->assertFalse($this->invitations()->revoke('42', $second->id));
        $this->assertFalse($this->invitations()->revoke('42', 999));

        $this->provider->refuseNext('revoke', ApplicationInvitationError::ConcurrentInvitation);
        $this->expectException(ApplicationInvitationConflict::class);
        $this->invitations()->revoke('42', $first->id);
    }

    public function test_one_worker_deals_with_an_address_at_a_time(): void
    {
        $impatient = new AddressInvitations($this->provider, waitSeconds: 0);

        $answer = $this->invitations()->exclusively('Guest@Example.test', function () use ($impatient): string {
            try {
                $impatient->exclusively('guest@example.test', fn () => $this->fail('Two workers had the address.'));
            } catch (LockTimeoutException) {
                return $impatient->exclusively('other@example.test', fn (): string => 'done');
            }
        });

        $this->assertSame('done', $answer);
        // Free again, also after the work failed.
        try {
            $impatient->exclusively('guest@example.test', fn () => throw new RuntimeException('failed'));
        } catch (RuntimeException) {
        }
        $this->assertTrue($impatient->exclusively('guest@example.test', fn (): bool => true));
        $this->assertTrue(Cache::lock('provider-invitation:'.hash('sha256', 'guest@example.test'), 1)->get());
    }

    #[DataProvider('retries')]
    public function test_only_a_failure_that_can_pass_is_tried_again(Throwable $failure, int $attempt, ?int $delay): void
    {
        $this->assertSame($delay, AddressInvitations::retryDelay($failure, $attempt));
    }

    /** @return iterable<string, array{Throwable, int, ?int}> */
    public static function retries(): iterable
    {
        $for = ApplicationInvitationException::for(...);
        yield 'unavailable' => [$for(ApplicationInvitationError::Unavailable), 1, 60];
        yield 'another worker' => [new LockTimeoutException, 2, 300];
        yield 'a busy address' => [$for(ApplicationInvitationError::ConcurrentInvitation), 3, 900];
        yield 'later attempts' => [$for(ApplicationInvitationError::Unavailable), 7, 900];
        yield 'as the provider asks' => [$for(ApplicationInvitationError::RateLimited, retryAfter: 45), 1, 45];
        yield 'no invitations left' => [$for(ApplicationInvitationError::InviteAllowanceSpent), 1, null];
        yield 'not pending' => [$for(ApplicationInvitationError::InvitationNotPending), 1, null];
        yield 'misconfigured' => [$for(ApplicationInvitationError::NotConfigured), 1, null];
        yield 'anything else' => [new RuntimeException, 1, null];
    }
}
