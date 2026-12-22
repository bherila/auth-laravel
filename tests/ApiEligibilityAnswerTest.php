<?php

namespace BWH\Auth\Tests;

use BWH\Auth\OAuth\DelegatedAccess\ApiEligibilityAnswer;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

class ApiEligibilityAnswerTest extends TestCase
{
    public function test_an_answer_never_exceeds_the_question_and_gives_a_reason_exactly_when_it_withholds(): void
    {
        $asked = ['records:read', 'records:write'];
        foreach ([
            [ApiEligibilityAnswer::all(), $asked, null],
            [ApiEligibilityAnswer::some(['records:write', 'records:read', 'records:admin']), $asked, null],
            [ApiEligibilityAnswer::some(['records:read', 'records:admin']), ['records:read'], 'not_permitted'],
            [ApiEligibilityAnswer::some(['role' => 'records:read'], 'suspended'), ['records:read'], 'suspended'],
            [ApiEligibilityAnswer::some(['records:admin']), [], 'not_permitted'],
            [ApiEligibilityAnswer::none('not_provisioned'), [], 'not_provisioned'],
        ] as [$answer, $allowed, $reason]) {
            $this->assertSame(['allowed_scopes' => $allowed, 'reason' => $reason], $answer->within($asked));
        }
    }

    public function test_an_unknown_reason_or_a_scope_that_is_no_name_cannot_be_answered(): void
    {
        foreach ([
            fn () => ApiEligibilityAnswer::none('Ask Example Person'),
            fn () => ApiEligibilityAnswer::some(['records:read'], ''),
            fn () => ApiEligibilityAnswer::some([['records:read']]),
        ] as $invalid) {
            try {
                $invalid();
                $this->fail('An invalid answer was built.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
