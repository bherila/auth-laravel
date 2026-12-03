<?php

namespace BWH\Auth\OAuth\Invitations;

use BWH\Auth\Testing\FakeApplicationInviteCodes;
use DateTimeInterface;
use SensitiveParameter;

/**
 * This application's own invite codes at the identity provider, and codes redeemed for the person
 * signed in here.
 *
 * Resolve this interface from the container. {@see ApplicationInvitationClient} calls the
 * provider, with the same client, key and actor assertion as invitations;
 * {@see FakeApplicationInviteCodes} stands in for it in tests.
 *
 * {@see redeem()} needs only what invitations need. Everything else also needs the provider to let
 * this application manage its codes (`AUTH_MANAGER_APPLICATION_ADMINISTRATION` there), and the
 * application decides beforehand that the actor may. The code's text is returned only by
 * {@see create()}: the provider keeps a hash.
 */
interface ApplicationInviteCodes
{
    /** The most uses one code may have. */
    public const MAX_USES = 100000;

    /** The largest payload, JSON-encoded, in bytes. */
    public const MAX_PAYLOAD_BYTES = 2048;

    /**
     * Create a code, generated unless `$code` chooses one (6 to 32 letters and digits; dashes and
     * spaces are ignored). `$payload` is this application's own data, returned with every
     * redemption and admission the code makes.
     *
     * @param  array<string, mixed>|null  $payload
     *
     * @throws ApplicationInvitationException
     * @throws \InvalidArgumentException when an argument is out of range
     */
    public function createCode(string $actorSubject, int $maxUses, #[SensitiveParameter] ?string $code = null, ?string $label = null,
        ?DateTimeInterface $expiresAt = null, ?array $payload = null): CreatedInviteCode;

    /**
     * This application's codes, newest first, at most 500.
     *
     * @return list<InviteCode>
     *
     * @throws ApplicationInvitationException
     */
    public function codes(string $actorSubject): array;

    /**
     * Revoke a code: nobody more can redeem it. Revoking one already revoked answers the same.
     *
     * @throws ApplicationInvitationException
     */
    public function revokeCode(string $actorSubject, int $codeId): InviteCode;

    /**
     * Redeem a code of this application for the actor. A code with a payload is spent once per
     * person, and answers with its payload every time; a code without one spends nothing for
     * someone already admitted. {@see CodeRedemption::$redeemed} says whether it gave them anything
     * new.
     *
     * @throws ApplicationInviteCodeInvalid for any code that cannot be redeemed, with one answer
     * @throws ApplicationInvitationException
     */
    public function redeem(string $actorSubject, #[SensitiveParameter] string $code): CodeRedemption;
}
