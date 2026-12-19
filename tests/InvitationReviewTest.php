<?php

namespace BWH\Auth\Tests;

use BWH\Auth\OAuth\Admissions\ApplicationAdmission;
use BWH\Auth\OAuth\Admissions\ReferralDirectory;
use BWH\Auth\OAuth\Invitations\InvitationReview;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

final class InvitationReviewTest extends TestCase
{
    public function test_review_is_bound_to_actor_grant_session_and_single_use(): void
    {
        $review = new InvitationReview;
        $id = $review->propose('account/grant', 'send', ['one@example.test']);
        $code = $review->preview('account/grant', $id, 'browser')['confirmation'];
        foreach ([['other/grant', 'browser'], ['account/grant', 'other']] as [$grant,$session]) {
            try {
                $review->claim($grant, $id, $session, $code);
                self::fail();
            } catch (HttpExceptionInterface $error) {
                self::assertSame(409, $error->getStatusCode());
            }
        }
        self::assertSame(['one@example.test'], $review->claim('account/grant', $id, 'browser', $code)['recipients']);
        $this->expectException(HttpExceptionInterface::class);
        $review->claim('account/grant', $id, 'browser', $code);
    }

    public function test_rejects_duplicate_addresses(): void
    {
        $this->expectException(ValidationException::class);
        (new InvitationReview)->propose('binding', 'send', ['one@example.test', 'ONE@example.test']);
    }

    public function test_preserves_existing_parent_and_hides_unknown_subjects(): void
    {
        $rows = [['id' => 1, 'subject' => 'third', 'label' => 'A'], ['id' => 2, 'subject' => 'first', 'label' => 'B', 'parent' => 1]];
        $link = fn ($s, $p) => new ApplicationAdmission(1, $s, 'invitation', $p, new \DateTimeImmutable);
        $directory = new ReferralDirectory;
        self::assertSame([['id' => 1, 'label' => 'A', 'parent' => null], ['id' => 2, 'label' => 'B', 'parent' => 1]], $directory->members([$link('third', 'unknown'), $link('first', 'other')], $rows));
        $this->expectException(\UnexpectedValueException::class);
        $directory->members([$link('third', 'first')], $rows);
    }
}
