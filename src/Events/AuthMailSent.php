<?php

namespace BWH\Auth\Events;

/**
 * The package handed one of its own messages to the mail transport.
 *
 * Dispatched after the send returns, so an application can record the transport's
 * message id and later attach delivery feedback (a bounce, a complaint) to it. It carries
 * no address, code, link or token: only what kind of message it was, whose account it was
 * for, and the id. A listener that throws is reported and does not affect the sign-in or
 * reset that sent the message. See docs/sent-mail.md.
 */
final class AuthMailSent
{
    /** The email second factor: the one-time code and, once link secrets are migrated, its confirm and report links. */
    public const SIGN_IN_CODE = 'sign_in_code';

    /** The password reset link (`POST /api/auth/forgot-password`). */
    public const PASSWORD_RESET_LINK = 'password_reset_link';

    /** The notice that a password was reset with a reset link. */
    public const PASSWORD_RESET_NOTICE = 'password_reset_notice';

    /** The notice that a signed-in person changed their password. */
    public const PASSWORD_CHANGED_NOTICE = 'password_changed_notice';

    /** Every kind this package reports. */
    public const KINDS = [
        self::SIGN_IN_CODE,
        self::PASSWORD_RESET_LINK,
        self::PASSWORD_RESET_NOTICE,
        self::PASSWORD_CHANGED_NOTICE,
    ];

    public function __construct(
        /** One of the kind constants above. */
        public readonly string $kind,
        /** The account's `getAuthIdentifier()`, or null when the recipient was not an `Authenticatable`. */
        public readonly int|string|null $userId,
        /** The account's provider subject (`provider_identity.binding.subject_column`), or null when it has none. */
        public readonly ?string $subject,
        /** The transport's message id, without angle brackets (see {@see normalizeMessageId()}). */
        public readonly string $messageId,
    ) {}

    /**
     * The spelling this event uses for a message id: surrounding whitespace and one pair of
     * enclosing angle brackets removed. `<abc@relay.example.test>` and `abc@relay.example.test`
     * both become `abc@relay.example.test`. Apply it to the ids in delivery feedback before
     * comparing them with {@see $messageId}.
     */
    public static function normalizeMessageId(string $id): string
    {
        $id = trim($id);

        if (strlen($id) >= 2 && str_starts_with($id, '<') && str_ends_with($id, '>')) {
            $id = trim(substr($id, 1, -1));
        }

        return $id;
    }
}
