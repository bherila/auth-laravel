<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\Admissions\ApplicationAdmissionsClient;
use BWH\Auth\OAuth\Admissions\ApplicationAdmissionsUnavailable;
use BWH\Auth\Tests\TestCase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

class ApplicationAdmissionsClientTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        config(['app.env' => 'testing']);
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example-provider',
            'base_url' => 'https://identity.example.test',
            'client_id' => 'example-client',
            'client_secret' => 'example-secret',
        ]]);
        Http::preventStrayRequests();
    }

    public static function item(array $override = []): array
    {
        return array_replace([
            'id' => 3,
            'subject' => '01JSYNTHETICSUBJECTAAAAAAA',
            'source' => 'invitation',
            'invited_by' => '01JSYNTHETICINVITERAAAAAAA',
            'admitted_at' => '2026-12-03T10:00:00+02:00',
            'payload' => null,
        ], $override);
    }

    public static function page(array $override = []): array
    {
        return array_replace(['contract_version' => 1, 'application' => 'example-app', 'admissions' => [self::item()], 'next_after' => null], $override);
    }

    private function client(): ApplicationAdmissionsClient
    {
        return app(ApplicationAdmissionsClient::class);
    }

    public function test_a_page_is_read_with_basic_auth_and_validated(): void
    {
        $sent = [];
        Http::fake(function (Request $request, array $options) use (&$sent) {
            $sent[] = [$request, $options];

            return Http::response(self::page(['admissions' => [self::item(), self::item(['id' => 5, 'source' => 'group', 'invited_by' => null])], 'next_after' => 5]));
        });

        $page = $this->client()->page(2, 2);

        [$request, $options] = $sent[0];
        $this->assertSame('https://identity.example.test/api/reconciliation/admissions?after=2&limit=2', $request->url());
        $this->assertSame(['Basic '.base64_encode('example-client:example-secret')], $request->header('Authorization'));
        $this->assertFalse($options['allow_redirects']);
        $this->assertSame(5, $page->nextAfter);
        $this->assertSame(['01JSYNTHETICSUBJECTAAAAAAA', 'invitation', '01JSYNTHETICINVITERAAAAAAA'], [$page->admissions[0]->subject, $page->admissions[0]->source, $page->admissions[0]->invitedBy]);
        $this->assertSame('2026-12-03T08:00:00+00:00', $page->admissions[0]->admittedAt->format(DATE_ATOM));
        $this->assertNull($page->admissions[1]->invitedBy);
    }

    public function test_an_invite_codes_payload_is_returned(): void
    {
        Http::fake(['*' => Http::response(self::page(['admissions' => [self::item(['source' => 'code', 'invited_by' => null, 'payload' => ['season' => 'spring', 'n' => [1, 2]]])]]))]);

        $admission = $this->client()->forSubject('01JSYNTHETICSUBJECTAAAAAAA');

        $this->assertSame('code', $admission?->source);
        $this->assertSame(['season' => 'spring', 'n' => [1, 2]], $admission?->payload);
    }

    public function test_one_person_is_read_by_subject(): void
    {
        Http::fake(['*' => Http::response(self::page())]);

        $admission = $this->client()->forSubject('01JSYNTHETICSUBJECTAAAAAAA');

        $this->assertSame(3, $admission?->id);
        Http::assertSent(fn (Request $request): bool => $request->url() === 'https://identity.example.test/api/reconciliation/admissions?subject=01JSYNTHETICSUBJECTAAAAAAA&limit=1');
    }

    public function test_a_subject_answered_with_someone_else_is_refused(): void
    {
        Http::fake(['*' => Http::response(self::page())]);

        $this->expectExceptionObject(new ApplicationAdmissionsUnavailable(ApplicationAdmissionsUnavailable::INVALID, 'The admissions response is invalid.'));
        $this->client()->forSubject('01JSYNTHETICOTHERAAAAAAAAA');
    }

    public function test_nobody_admitted_is_null(): void
    {
        Http::fake(['*' => Http::response(self::page(['admissions' => []]))]);

        $this->assertNull($this->client()->forSubject('01JSYNTHETICSUBJECTAAAAAAA'));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function malformedPages(): array
    {
        return [
            'wrong contract' => [self::page(['contract_version' => 2])],
            'no application' => [self::page(['application' => null])],
            'admissions not a list' => [self::page(['admissions' => ['a' => self::item()]])],
            'missing next_after' => [array_diff_key(self::page(), ['next_after' => true])],
            'string id' => [self::page(['admissions' => [self::item(['id' => '3'])]])],
            'empty subject' => [self::page(['admissions' => [self::item(['subject' => ''])]])],
            'odd source' => [self::page(['admissions' => [self::item(['source' => 'Invitation; drop'])]])],
            'missing invited_by' => [self::page(['admissions' => [array_diff_key(self::item(), ['invited_by' => true])]])],
            'impossible date' => [self::page(['admissions' => [self::item(['admitted_at' => '2026-02-30T00:00:00Z'])]])],
            'no offset' => [self::page(['admissions' => [self::item(['admitted_at' => '2026-12-03 10:00:00'])]])],
            'repeated id' => [self::page(['admissions' => [self::item(), self::item()]])],
            'id not after the cursor' => [self::page(['admissions' => [self::item(['id' => 1])]])],
            'next_after not the last id' => [self::page(['next_after' => 9])],
            'next_after on an empty page' => [self::page(['admissions' => [], 'next_after' => 4])],
            'missing payload' => [self::page(['admissions' => [array_diff_key(self::item(), ['payload' => true])]])],
            'payload on another source' => [self::page(['admissions' => [self::item(['payload' => ['a' => 1]])]])],
            'payload a list' => [self::page(['admissions' => [self::item(['source' => 'code', 'payload' => [1, 2]])]])],
            'payload a string' => [self::page(['admissions' => [self::item(['source' => 'code', 'payload' => 'x'])]])],
        ];
    }

    #[DataProvider('malformedPages')]
    public function test_malformed_pages_are_refused_whole(array $payload): void
    {
        Http::fake(['*' => Http::response($payload)]);

        try {
            $this->client()->page(2, 2);
            $this->fail('A malformed page was accepted.');
        } catch (ApplicationAdmissionsUnavailable $failure) {
            $this->assertSame(ApplicationAdmissionsUnavailable::INVALID, $failure->reason);
        }
    }

    public function test_failures_name_their_reason_without_the_response(): void
    {
        Http::fakeSequence()
            ->push(['error' => 'application_has_no_access_list'], 404)
            ->push(['message' => 'slow down'], 429, ['Retry-After' => '30'])
            ->push('secret-bearing body', 500);

        foreach ([[ApplicationAdmissionsUnavailable::NO_ACCESS_LIST, null], [ApplicationAdmissionsUnavailable::THROTTLED, 30], [ApplicationAdmissionsUnavailable::UNAVAILABLE, null]] as [$reason, $retryAfter]) {
            try {
                $this->client()->page();
                $this->fail('A failure was not reported.');
            } catch (ApplicationAdmissionsUnavailable $failure) {
                $this->assertSame($reason, $failure->reason);
                $this->assertSame($retryAfter, $failure->retryAfter);
                $this->assertStringNotContainsString('secret', $failure->getMessage());
            }
        }
    }

    public function test_limits_are_checked_before_any_request(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->client()->page(0, ApplicationAdmissionsClient::MAX_LIMIT + 1);
    }

    /** @return array<string, mixed> */
    private static function redemption(array $override = []): array
    {
        return array_replace(['id' => 4, 'subject' => '01JSYNTHETICSUBJECTAAAAAAA', 'code_id' => 7,
            'redeemed_at' => '2026-12-03T10:00:00Z', 'payload' => ['season_id' => 3]], $override);
    }

    public function test_redemptions_are_read_by_page_and_for_one_person_across_pages(): void
    {
        $sent = [];
        Http::fake(function (Request $request) use (&$sent) {
            $sent[] = $request->url();
            $after = (int) ($request->data()['after'] ?? 0);

            return Http::response(['contract_version' => 1, 'application' => 'example-app',
                'redemptions' => $after === 0 ? [self::redemption()] : [self::redemption(['id' => 9, 'code_id' => 8, 'payload' => null])],
                'next_after' => $after === 0 ? 4 : null]);
        });

        $all = $this->client()->redemptionsFor('01JSYNTHETICSUBJECTAAAAAAA');

        $this->assertSame([
            'https://identity.example.test/api/reconciliation/code-redemptions?after=0&limit=500&subject=01JSYNTHETICSUBJECTAAAAAAA',
            'https://identity.example.test/api/reconciliation/code-redemptions?after=4&limit=500&subject=01JSYNTHETICSUBJECTAAAAAAA',
        ], $sent);
        $this->assertSame([7, 8], array_map(fn ($redemption) => $redemption->codeId, $all));
        $this->assertSame(['season_id' => 3], $all[0]->payload);
        $this->assertNull($all[1]->payload);
        $this->assertSame('2026-12-03T10:00:00+00:00', $all[0]->redeemedAt->format(DATE_ATOM));
    }

    /** @return array<string, array{0: array<mixed>}> */
    public static function malformedRedemptions(): array
    {
        return [
            'someone else for a subject' => [self::redemption(['subject' => 'someone-else'])],
            'a list payload' => [self::redemption(['payload' => [1]])],
            'no code id' => [self::redemption(['code_id' => null])],
            'an id not after the cursor' => [self::redemption(['id' => 0])],
            'no time' => [self::redemption(['redeemed_at' => 'yesterday'])],
        ];
    }

    #[DataProvider('malformedRedemptions')]
    public function test_malformed_redemptions_are_refused_whole(array $redemption): void
    {
        Http::fake(['*' => Http::response(['contract_version' => 1, 'application' => 'example-app', 'redemptions' => [$redemption], 'next_after' => null])]);

        $this->expectException(ApplicationAdmissionsUnavailable::class);
        $this->client()->redemptions(subject: '01JSYNTHETICSUBJECTAAAAAAA');
    }
}
