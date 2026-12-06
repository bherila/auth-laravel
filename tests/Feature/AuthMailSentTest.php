<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Events\AuthMailSent;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\Services\TwoFactorService;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\AbstractTransport;
use Symfony\Component\Mime\Email;

/**
 * Every message the package sends itself is reported with the transport's message id, and
 * nothing that would let a reader sign in as, or reach, the person it was sent to.
 */
class AuthMailSentTest extends TestCase
{
    private const ADDRESS = 'synthetic.person@mailbox.example.test';

    /** The id the synthetic transport reports, as an API transport such as Brevo's returns its own. */
    private ?string $transportId = '<202612050000.synthetic@relay.example.test>';

    /** @var list<string> Raw messages the synthetic transport delivered. */
    private array $delivered = [];

    /** @var list<string> Their text and HTML bodies. */
    private array $bodies = [];

    /** @var list<AuthMailSent> */
    private array $reported = [];

    protected function setUp(): void
    {
        parent::setUp();

        Mail::extend('synthetic', fn () => new class($this) extends AbstractTransport
        {
            public function __construct(private readonly AuthMailSentTest $test)
            {
                parent::__construct();
            }

            protected function doSend(SentMessage $message): void
            {
                $this->test->deliver($message);
            }

            public function __toString(): string
            {
                return 'synthetic://';
            }
        });
        config(['mail.mailers.synthetic' => ['transport' => 'synthetic'], 'mail.default' => 'synthetic']);

        Event::listen(AuthMailSent::class, function (AuthMailSent $event): void {
            $this->reported[] = $event;
        });
    }

    /** @internal Called by the synthetic transport. */
    public function deliver(SentMessage $message): void
    {
        $this->delivered[] = $message->toString();
        $email = $message->getOriginalMessage();
        $this->assertInstanceOf(Email::class, $email);
        $this->bodies[] = $email->getTextBody().$email->getHtmlBody();

        if ($this->transportId !== null) {
            $message->setMessageId($this->transportId);
        }
    }

    /** @return array<string, array{string}> */
    public static function kinds(): array
    {
        return array_combine(AuthMailSent::KINDS, array_map(fn (string $kind): array => [$kind], AuthMailSent::KINDS));
    }

    #[DataProvider('kinds')]
    public function test_each_package_message_reports_its_kind_account_and_transport_id(string $kind): void
    {
        $user = $this->person(subject: 'synthetic-subject-123');

        $this->sendKind($kind, $user);

        $this->assertCount(1, $this->delivered);
        $this->assertCount(1, $this->reported);
        $event = $this->reported[0];
        $this->assertSame($kind, $event->kind);
        $this->assertSame($user->getAuthIdentifier(), $event->userId);
        $this->assertSame('synthetic-subject-123', $event->subject);
        $this->assertSame('202612050000.synthetic@relay.example.test', $event->messageId);
    }

    #[DataProvider('kinds')]
    public function test_the_report_carries_no_address_code_link_or_token(string $kind): void
    {
        $user = $this->person(subject: 'synthetic-subject-123');

        $secrets = $this->sendKind($kind, $user);

        $this->assertCount(1, $this->reported);
        $event = $this->reported[0];
        $this->assertSame(['kind', 'userId', 'subject', 'messageId'], array_keys(get_object_vars($event)));
        $payload = serialize($event).json_encode(get_object_vars($event));
        $this->assertStringNotContainsString(self::ADDRESS, $payload);
        $this->assertStringNotContainsString('mailbox.example.test', $payload);
        $this->assertStringNotContainsString('http', $payload);
        foreach ($secrets as $secret) {
            $this->assertNotSame('', $secret);
            $this->assertStringContainsString($secret, $this->bodies[0], 'The secret was in the delivered message.');
            $this->assertStringNotContainsString($secret, $payload);
        }
    }

    public function test_without_a_transport_id_the_message_id_header_is_reported_without_angle_brackets(): void
    {
        $this->transportId = null;

        $this->sendKind(AuthMailSent::SIGN_IN_CODE, $this->person());

        $this->assertCount(1, $this->reported);
        $id = $this->reported[0]->messageId;
        $this->assertMatchesRegularExpression('/^[^<>\s]+@[^<>\s]+$/', $id);
        $this->assertMatchesRegularExpression('/^Message-ID: <'.preg_quote($id, '/').'>\r?$/m', $this->delivered[0]);
    }

    public function test_an_account_without_a_subject_column_reports_no_subject_even_on_a_strict_model(): void
    {
        $user = $this->person();
        $user = User::query()->find($user->id);
        Model::preventAccessingMissingAttributes();

        try {
            $this->sendKind(AuthMailSent::SIGN_IN_CODE, $user);
        } finally {
            Model::preventAccessingMissingAttributes(false);
        }

        $this->assertCount(1, $this->reported);
        $this->assertNull($this->reported[0]->subject);
        $this->assertSame($user->id, $this->reported[0]->userId);
    }

    public function test_a_throwing_listener_is_reported_and_the_challenge_still_starts(): void
    {
        Exceptions::fake();
        Event::listen(AuthMailSent::class, function (): void {
            throw new RuntimeException('The mail log is down.');
        });
        $user = $this->person();

        $attempt = $this->challenge($user);

        $this->assertTrue($attempt->isValid());
        $this->assertCount(1, $this->delivered);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'two_factor_challenge_created']);
        Exceptions::assertReported(fn (RuntimeException $e): bool => $e->getMessage() === 'The mail log is down.');
    }

    public function test_a_throwing_listener_does_not_fail_a_reset_or_its_sign_in(): void
    {
        Exceptions::fake();
        Event::listen(AuthMailSent::class, function (): void {
            throw new RuntimeException('The mail log is down.');
        });
        $user = $this->person();

        $this->postJson('/api/auth/forgot-password', ['email' => self::ADDRESS])->assertOk();
        $this->postJson('/api/auth/reset-password', $this->resetPayload($user))
            ->assertOk()->assertJson(['success' => true, 'signed_in' => true]);

        $this->assertCount(2, $this->delivered);
        $this->assertAuthenticatedAs($user);
        Exceptions::assertReported(RuntimeException::class);
    }

    public function test_a_fake_mailer_sends_nothing_and_reports_nothing(): void
    {
        Mail::fake();

        $this->challenge($this->person());

        $this->assertSame([], $this->reported);
    }

    public function test_message_ids_are_normalized_to_one_spelling(): void
    {
        $this->assertSame('abc@relay.example.test', AuthMailSent::normalizeMessageId('<abc@relay.example.test>'));
        $this->assertSame('abc@relay.example.test', AuthMailSent::normalizeMessageId(' <abc@relay.example.test> '));
        $this->assertSame('abc@relay.example.test', AuthMailSent::normalizeMessageId('abc@relay.example.test'));
        $this->assertSame('4F2A1B', AuthMailSent::normalizeMessageId('4F2A1B'));
        $this->assertSame('<', AuthMailSent::normalizeMessageId('<'));
        $this->assertSame('', AuthMailSent::normalizeMessageId('<>'));
    }

    /**
     * Sends one message of the kind and returns the secrets its body carried.
     *
     * @return list<string>
     */
    private function sendKind(string $kind, User $user): array
    {
        switch ($kind) {
            case AuthMailSent::SIGN_IN_CODE:
                $attempt = $this->challenge($user);
                preg_match('/[?&]secret=([A-Za-z0-9]+)/', $this->bodies[0], $secret);

                return [$attempt->code, $attempt->token, $secret[1] ?? ''];

            case AuthMailSent::PASSWORD_RESET_LINK:
                $this->postJson('/api/auth/forgot-password', ['email' => self::ADDRESS])->assertOk();
                preg_match('/reset-password\/([A-Za-z0-9]+)/', $this->bodies[0], $token);

                return [$token[1] ?? ''];

            case AuthMailSent::PASSWORD_RESET_NOTICE:
                $this->postJson('/api/auth/reset-password', $this->resetPayload($user))->assertOk();

                return [];

            case AuthMailSent::PASSWORD_CHANGED_NOTICE:
                $this->actingAs($user)->postJson('/api/change-password', [
                    'current_password' => 'synthetic-password',
                    'password' => 'a-new-password-123',
                    'password_confirmation' => 'a-new-password-123',
                ])->assertOk();
                $this->assertTrue(Hash::check('a-new-password-123', $user->fresh()->password));

                return [];
        }

        $this->fail("Unknown kind {$kind}.");
    }

    private function challenge(User $user): TwoFactorAttempt
    {
        $request = Request::create('/synthetic-sign-in');
        $request->setLaravelSession(app('session')->driver());

        return app(TwoFactorService::class)->startChallenge($user, $request);
    }

    /** @return array<string, string> */
    private function resetPayload(User $user): array
    {
        return [
            'token' => Password::broker()->createToken($user),
            'email' => self::ADDRESS,
            'password' => 'a-new-password-123',
            'password_confirmation' => 'a-new-password-123',
        ];
    }

    private function person(?string $subject = null): User
    {
        if ($subject !== null) {
            Schema::table('users', fn (Blueprint $table) => $table->string('oauth_subject')->nullable());
        }

        return User::create([
            'name' => 'Synthetic Person',
            'email' => self::ADDRESS,
            'password' => bcrypt('synthetic-password'),
            ...($subject === null ? [] : ['oauth_subject' => $subject]),
        ]);
    }
}
