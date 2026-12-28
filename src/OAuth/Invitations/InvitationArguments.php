<?php

namespace BWH\Auth\OAuth\Invitations;

use SensitiveParameter;

/**
 * The checks every {@see ApplicationInvitations} implementation makes before anything is sent, so
 * the provider client and the test fake refuse the same arguments in the same way.
 *
 * @internal
 */
final class InvitationArguments
{
    /**
     * The provider's subject form: 1 to 64 ASCII letters and digits. Accounts created before
     * opaque subjects keep their decimal id as subject; newer ones carry a random ULID.
     */
    private const SUBJECT = '/^[0-9A-Za-z]{1,64}$/D';

    public const MAX_EMAIL_LENGTH = 255;

    /** @throws \InvalidArgumentException */
    public static function subject(string $subject): void
    {
        if (! self::isSubject($subject)) {
            throw new \InvalidArgumentException('The actor subject must be a provider subject: 1 to 64 letters and digits.');
        }
    }

    /** Whether the provider could have issued this subject. */
    public static function isSubject(string $subject): bool
    {
        return preg_match(self::SUBJECT, $subject) === 1;
    }

    /** @throws \InvalidArgumentException */
    public static function id(int $id): void
    {
        if ($id < 1) {
            throw new \InvalidArgumentException('The invitation id must be a positive integer.');
        }
    }

    /**
     * A code's text, and when creating one, its label, uses and payload, within the provider's bounds.
     *
     * @param  array<string, mixed>|null  $payload
     *
     * @throws \InvalidArgumentException
     */
    public static function code(#[SensitiveParameter] ?string $code, ?string $label = null, int $maxUses = 1, ?array $payload = null): void
    {
        if ($code !== null && ($code === '' || strlen($code) > 64)) {
            throw new \InvalidArgumentException('A code must be 1 to 64 characters.');
        }
        if ($label !== null && ($label === '' || ! mb_check_encoding($label, 'UTF-8') || mb_strlen($label) > 120)) {
            throw new \InvalidArgumentException('A label must be 1 to 120 characters.');
        }
        if ($maxUses < 1 || $maxUses > ApplicationInviteCodes::MAX_USES) {
            throw new \InvalidArgumentException('A code must have 1 to '.ApplicationInviteCodes::MAX_USES.' uses.');
        }
        if ($payload !== null && ($payload === [] || array_is_list($payload)
            || strlen((string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) > ApplicationInviteCodes::MAX_PAYLOAD_BYTES)) {
            throw new \InvalidArgumentException('A payload must be a JSON object of at most '.ApplicationInviteCodes::MAX_PAYLOAD_BYTES.' bytes.');
        }
    }

    /**
     * An address that can be sent at all: the provider decides whether it is valid.
     *
     * @throws ApplicationInvitationInvalid with no provider status
     */
    public static function email(#[SensitiveParameter] string $email): void
    {
        if ($email === '' || ! mb_check_encoding($email, 'UTF-8') || mb_strlen($email) > self::MAX_EMAIL_LENGTH) {
            throw new ApplicationInvitationInvalid(ApplicationInvitationError::InvalidRequest,
                errors: ['email' => ['The email must be a valid address of at most '.self::MAX_EMAIL_LENGTH.' characters.']]);
        }
    }
}
