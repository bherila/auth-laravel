<?php

namespace BWH\Auth\Mail;

use BWH\Auth\Events\AuthMailSent;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\SentMessage;
use Illuminate\Support\Facades\Mail;
use Throwable;

/**
 * Sends the package's own mail and reports each sent message as {@see AuthMailSent}.
 *
 * The send itself is unchanged: it goes through the `Mail` facade and its failures
 * propagate as before. Only the report is guarded, so a listener cannot break the
 * sign-in or reset that sent the message.
 *
 * @internal
 */
final class AuthMailer
{
    public static function send(string $kind, mixed $to, Mailable $mail, mixed $user): void
    {
        // The person's own language where the application keeps one; otherwise the request's.
        if ($mail->locale === null && $user instanceof HasLocalePreference && is_string($locale = $user->preferredLocale()) && $locale !== '') {
            $mail->locale($locale);
        }

        $sent = Mail::to($to)->send($mail);

        // Null when nothing was handed to a transport: a fake mailer, a mailable that queues,
        // or a `MessageSending` listener that cancelled the send. There is no id to report.
        if (! $sent instanceof SentMessage) {
            return;
        }

        try {
            $messageId = AuthMailSent::normalizeMessageId($sent->getMessageId());

            if ($messageId === '') {
                return;
            }

            event(new AuthMailSent(
                $kind,
                $user instanceof Authenticatable ? self::identifier($user) : null,
                $user instanceof Authenticatable ? self::subject($user) : null,
                $messageId,
            ));
        } catch (Throwable $e) {
            report($e);
        }
    }

    private static function identifier(Authenticatable $user): int|string|null
    {
        $id = $user->getAuthIdentifier();

        return is_int($id) || is_string($id) ? $id : null;
    }

    private static function subject(Authenticatable $user): ?string
    {
        if (! $user instanceof Model) {
            return null;
        }

        $column = (string) config('bherila-auth.provider_identity.binding.subject_column', 'oauth_subject');

        // Read the attribute only when the record holds it, so a strict model
        // (preventAccessingMissingAttributes) in an application without the column does not throw.
        if (! array_key_exists($column, $user->getAttributes())) {
            return null;
        }

        $subject = $user->getAttribute($column);

        return is_string($subject) && $subject !== '' ? $subject : null;
    }
}
