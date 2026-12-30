<?php

namespace BWH\Auth\Testing;

use BWH\Auth\OAuth\Invitations\ApplicationInvitationError;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationException;
use BWH\Auth\OAuth\Invitations\ApplicationInviteAllowances;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodes;
use BWH\Auth\OAuth\Invitations\CodeRedemption;
use BWH\Auth\OAuth\Invitations\CreatedInviteCode;
use BWH\Auth\OAuth\Invitations\InvitationArguments;
use BWH\Auth\OAuth\Invitations\InviteAllowance;
use BWH\Auth\OAuth\Invitations\InviteAllowanceList;
use BWH\Auth\OAuth\Invitations\InviteCode;
use BWH\Auth\OAuth\Invitations\ReservedInviteCodes;
use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;
use Illuminate\Container\Container;
use Illuminate\Support\Facades\Date;
use PHPUnit\Framework\Assert;
use SensitiveParameter;

/**
 * An in-memory identity provider for application tests of invite codes and allowances.
 *
 *     $codes = FakeApplicationInviteCodes::swap();
 *     $created = $codes->createCode('42', maxUses: 5, payload: ['season_id' => 3]);
 *     $codes->redeem('43', $created->plaintext); // payload ['season_id' => 3]
 *
 * It behaves as the provider does for a person already admitted to the application (the actor is
 * signed in to it): a code with a payload is spent once per person and answers with its payload
 * every time; a code without one spends nothing. An unknown, used-up, revoked or expired code is
 * refused with {@see ApplicationInvitationError::InvalidCode}, and a redeemed code is still found
 * by whoever redeemed it. Codes are matched ignoring case, dashes and spaces. Allowances add as the
 * provider adds them. Every call is recorded, refused or not; refuse the next one with
 * {@see refuseNext()}. It shares nothing with {@see FakeApplicationInvitations}.
 */
final class FakeApplicationInviteCodes implements ApplicationInviteAllowances, ReservedInviteCodes
{
    /** @var array<int, array{text: string, label: ?string, max_uses: int, uses: int, expires_at: ?DateTimeImmutable, revoked_at: ?DateTimeImmutable, payload: ?array<string, mixed>, created_at: DateTimeImmutable, redeemers: array<string, true>}> */
    private array $codes = [];

    /** @var array<int, array{sender:string,paid:bool,expiry:?DateTimeImmutable}> */
    private array $reservations = [];

    /** @var array<string, array{remaining: int, expires_at: ?DateTimeImmutable}> */
    private array $allowances = [];

    /** @var list<array{operation: string, actor: string, error: ApplicationInvitationError|null}> */
    private array $calls = [];

    /** @var list<ApplicationInvitationException> */
    private array $refusals = [];

    private int $generated = 0;

    public function __construct(
        private bool $inForce = true,
        private ?int $defaultAllowance = null,
    ) {}

    /** Bind a new fake as the application's {@see ApplicationInviteCodes} and {@see ApplicationInviteAllowances}, and return it. */
    public static function swap(?Container $container = null, bool $inForce = true, ?int $defaultAllowance = null): self
    {
        $fake = new self($inForce, $defaultAllowance);
        $container ??= Container::getInstance();
        $container->instance(ApplicationInviteCodes::class, $fake);
        $container->instance(ReservedInviteCodes::class, $fake);
        $container->instance(ApplicationInviteAllowances::class, $fake);

        return $fake;
    }

    /** Refuse the next call, whichever it is, with this reason (the class, code and status the client throws) or exception. */
    public function refuseNext(ApplicationInvitationError|ApplicationInvitationException $refusal): self
    {
        $this->refusals[] = $refusal instanceof ApplicationInvitationException ? $refusal : ApplicationInvitationException::for($refusal);

        return $this;
    }

    public function createCode(string $actorSubject, int $maxUses, #[SensitiveParameter] ?string $code = null, ?string $label = null,
        ?DateTimeInterface $expiresAt = null, ?array $payload = null): CreatedInviteCode
    {
        return $this->issueCode($actorSubject, $maxUses, $code, $label, $expiresAt, $payload, false);
    }

    public function reserveCode(#[SensitiveParameter] string $actorSubject, int $maxUses, #[SensitiveParameter] string $label, DateTimeInterface $expiresAt): CreatedInviteCode
    {
        if (trim($label) === '' || $maxUses > 500) {
            throw new \InvalidArgumentException('Group links require a label and at most 500 places.');
        }

        return $this->issueCode($actorSubject, $maxUses, null, $label, $expiresAt, null, true);
    }

    /** @param array<string, mixed>|null $payload */
    private function issueCode(#[SensitiveParameter] string $actorSubject, int $maxUses, #[SensitiveParameter] ?string $code, #[SensitiveParameter] ?string $label,
        ?DateTimeInterface $expiresAt, #[SensitiveParameter] ?array $payload, bool $reserved): CreatedInviteCode
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::code($code, $label, $maxUses, $payload);

        return $this->run($reserved ? 'reserveCode' : 'createCode', $actorSubject, function () use ($reserved, $actorSubject, $code, $label, $maxUses, $expiresAt, $payload): CreatedInviteCode {
            $plaintext = $code ?? sprintf('FAKE-%04d-CODE', ++$this->generated);
            $text = self::normalize($plaintext);
            if (preg_match('/^[A-Z0-9]{6,32}$/D', $text) !== 1 || $this->find($text) !== null) {
                throw ApplicationInvitationException::for(ApplicationInvitationError::InvalidCode);
            }
            $id = count($this->codes) + 1;
            if ($reserved) {
                if (! $this->inForce) {
                    throw ApplicationInvitationException::for(ApplicationInvitationError::InviteNotPermitted);
                }
                $balance = $this->allowances[$actorSubject] ?? null;
                $expiry = $balance['expires_at'] ?? null;
                $remaining = $balance['remaining'] ?? $this->defaultAllowance;
                if ($expiry !== null && $expiry <= self::now()) {
                    throw ApplicationInvitationException::for(ApplicationInvitationError::InviteAllowanceExpired);
                }
                if ($remaining !== null) {
                    if ($remaining < $maxUses) {
                        throw ApplicationInvitationException::for(ApplicationInvitationError::InviteAllowanceSpent);
                    }
                    $this->allowances[$actorSubject] = ['remaining' => $remaining - $maxUses, 'expires_at' => $expiry];
                }
                $this->reservations[$id] = ['sender' => $actorSubject, 'paid' => $remaining !== null, 'expiry' => $expiry];
            }
            $this->codes[$id] = ['text' => $text, 'label' => $label, 'max_uses' => $maxUses, 'uses' => 0,
                'expires_at' => $expiresAt === null ? null : DateTimeImmutable::createFromInterface($expiresAt)->setTimezone(new DateTimeZone('UTC')),
                'revoked_at' => null, 'payload' => $payload, 'created_at' => self::now(), 'redeemers' => []];

            return new CreatedInviteCode($this->code($id), $plaintext);
        });
    }

    public function reservedCodes(#[SensitiveParameter] string $actorSubject): array
    {
        InvitationArguments::subject($actorSubject);

        return $this->run('reservedCodes', $actorSubject, fn (): array => array_map($this->code(...), array_reverse(array_keys($this->reservations))));
    }

    public function codes(string $actorSubject): array
    {
        InvitationArguments::subject($actorSubject);

        return $this->run('codes', $actorSubject, fn (): array => array_map($this->code(...), array_reverse(array_keys($this->codes))));
    }

    public function revokeCode(string $actorSubject, int $codeId): InviteCode
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::id($codeId);

        return $this->run('revokeCode', $actorSubject, function () use ($codeId): InviteCode {
            if (! isset($this->codes[$codeId])) {
                throw ApplicationInvitationException::for(ApplicationInvitationError::CodeNotFound);
            }
            $entry = $this->reservations[$codeId] ?? null;
            if ($entry !== null && $entry['paid'] && $this->codes[$codeId]['revoked_at'] === null
                && ($entry['expiry'] === null || $entry['expiry'] > self::now())
                && isset($this->allowances[$entry['sender']]) && ! $this->allowance($entry['sender'])->expired) {
                $this->allowances[$entry['sender']]['remaining'] += $this->codes[$codeId]['max_uses'] - $this->codes[$codeId]['uses'];
            }
            $this->codes[$codeId]['revoked_at'] ??= self::now();

            return $this->code($codeId);
        });
    }

    public function redeem(string $actorSubject, #[SensitiveParameter] string $code): CodeRedemption
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::code($code);

        return $this->run('redeem', $actorSubject, function () use ($actorSubject, $code): CodeRedemption {
            $id = $this->find(self::normalize($code));
            if ($id === null) {
                throw ApplicationInvitationException::for(ApplicationInvitationError::InvalidCode);
            }
            $found = $this->codes[$id];
            if (isset($found['redeemers'][$actorSubject])) {
                return new CodeRedemption($id, false, false, $found['payload']);
            }
            if ($this->status($id) !== 'active') {
                throw ApplicationInvitationException::for(ApplicationInvitationError::InvalidCode);
            }
            if ($found['payload'] === null) {
                return new CodeRedemption($id, false, false, null);
            }
            $this->codes[$id]['redeemers'][$actorSubject] = true;
            $this->codes[$id]['uses']++;

            return new CodeRedemption($id, false, true, $found['payload']);
        });
    }

    public function allowances(string $actorSubject): InviteAllowanceList
    {
        InvitationArguments::subject($actorSubject);

        return $this->run('allowances', $actorSubject, fn (): InviteAllowanceList => new InviteAllowanceList($this->inForce, $this->defaultAllowance,
            array_map(fn (int|string $subject): InviteAllowance => $this->allowance((string) $subject), array_keys($this->allowances))));
    }

    public function setAllowance(string $actorSubject, string $subject, int $remaining, ?DateTimeInterface $expiresAt = null, bool $add = false): InviteAllowance
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::subject($subject);
        if ($remaining < 0 || $remaining > self::MAX_ALLOWANCE) {
            throw new \InvalidArgumentException('The allowance must be 0 to '.self::MAX_ALLOWANCE.'.');
        }

        return $this->run('setAllowance', $actorSubject, function () use ($subject, $remaining, $expiresAt, $add): InviteAllowance {
            if ($add) {
                $current = isset($this->allowances[$subject]) ? ($this->allowance($subject)->expired ? 0 : $this->allowances[$subject]['remaining']) : ($this->defaultAllowance ?? 0);
                $remaining = min(self::MAX_ALLOWANCE, $current + $remaining);
            }
            $this->allowances[$subject] = ['remaining' => $remaining,
                'expires_at' => $expiresAt === null ? null : DateTimeImmutable::createFromInterface($expiresAt)->setTimezone(new DateTimeZone('UTC'))];

            return $this->allowance($subject);
        });
    }

    public function removeAllowance(string $actorSubject, string $subject): bool
    {
        InvitationArguments::subject($actorSubject);
        InvitationArguments::subject($subject);

        return $this->run('removeAllowance', $actorSubject, function () use ($subject): bool {
            $had = isset($this->allowances[$subject]);
            unset($this->allowances[$subject]);

            return $had;
        });
    }

    /**
     * The subjects that redeemed a code, in order.
     *
     * @return list<string>
     */
    public function redeemers(int $codeId): array
    {
        return array_map('strval', array_keys($this->codes[$codeId]['redeemers'] ?? []));
    }

    /** @return list<array{operation: string, actor: string, error: ApplicationInvitationError|null}> */
    public function calls(?string $operation = null): array
    {
        return array_values(array_filter($this->calls, fn (array $call): bool => $operation === null || $call['operation'] === $operation));
    }

    public function assertRedeemed(int $codeId, string $subject): void
    {
        Assert::assertContains($subject, $this->redeemers($codeId), "Code {$codeId} was not redeemed by {$subject}.");
    }

    public function assertNothingRequested(): void
    {
        Assert::assertSame([], $this->calls, 'Invite code or allowance calls were made.');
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

    private function find(#[SensitiveParameter] string $text): ?int
    {
        foreach ($this->codes as $id => $code) {
            if ($code['text'] === $text) {
                return $id;
            }
        }

        return null;
    }

    private function status(int $id): string
    {
        $code = $this->codes[$id];

        return match (true) {
            $code['revoked_at'] !== null => 'revoked',
            $code['expires_at'] !== null && $code['expires_at'] <= self::now() => 'expired',
            $code['uses'] >= $code['max_uses'] => 'used_up',
            default => 'active',
        };
    }

    private function code(int $id): InviteCode
    {
        $code = $this->codes[$id];

        return new InviteCode($id, substr($code['text'], 0, 4), $code['label'], $code['max_uses'], $code['uses'], $code['expires_at'],
            $code['revoked_at'], $this->status($id), $code['payload'], $code['created_at']);
    }

    private function allowance(string $subject): InviteAllowance
    {
        $allowance = $this->allowances[$subject];

        return new InviteAllowance($subject, $allowance['remaining'], $allowance['expires_at'],
            $allowance['expires_at'] !== null && $allowance['expires_at'] <= self::now());
    }

    private static function normalize(#[SensitiveParameter] string $code): string
    {
        return strtoupper((string) preg_replace('/[\s-]+/', '', $code));
    }

    private static function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('@'.Date::now()->getTimestamp(), new DateTimeZone('UTC'));
    }
}
