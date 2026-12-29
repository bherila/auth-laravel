<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Mail\AuthMailer;
use BWH\Auth\Mail\PasswordResetNoticeMail;
use BWH\Auth\Mail\TwoFactorLoginMail;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\Support\Translation;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Mail;
use PHPUnit\Framework\Attributes\DataProvider;

/** docs/localization.md. */
class TranslationsTest extends TestCase
{
    private const array LOCALES = ['es', 'fr', 'zh_Hans', 'zh_Hant'];

    /** Laravel's own mail footer, which these emails end with. */
    private const array FROM_LARAVEL = ['All rights reserved.'];

    /** @return array<string, array{string}> */
    public static function locales(): array
    {
        return array_combine(self::LOCALES, array_map(static fn (string $locale): array => [$locale], self::LOCALES));
    }

    #[DataProvider('locales')]
    public function test_every_sentence_is_translated_and_no_translation_is_left_over(string $locale): void
    {
        $messages = $this->messages($locale);
        $used = $this->sentences();

        $this->assertSame([], array_values(array_diff($used, array_keys($messages))), 'Missing');
        $this->assertSame([], array_values(array_diff(array_keys($messages), $used)), 'Unused');

        foreach ($messages as $english => $translation) {
            $this->assertNotSame('', trim($translation), $english);
            foreach (explode('|', $translation) as $form) {
                $this->assertSame($this->placeholders(explode('|', $english)[0]), $this->placeholders($form), $english);
            }
            $this->assertCount(str_contains($english, '|') && ! str_starts_with($locale, 'zh') ? 2 : 1, explode('|', $translation), $english);
        }
    }

    #[DataProvider('locales')]
    public function test_the_pages_have_no_english_left_in_another_language(string $locale): void
    {
        // English that differs from the translation, so a sentence that skips translation shows.
        $english = array_filter($this->messages($locale), static fn (string $text, string $key): bool => $text !== $key && str_contains($key, ' '), ARRAY_FILTER_USE_BOTH);
        $this->app->setLocale($locale);
        $pages = [
            view('bherila-auth::signing-out', ['destination' => 'https://identity.example.test/oauth/end-session', 'impersonating' => false])->render(),
            view('bherila-auth::sign-in-link-confirm', ['userEmail' => 'm***@example.test', 'expiresAt' => now()->addMinutes(15), 'submitRoute' => '/x'])->render(),
            view('bherila-auth::sign-in-link-unavailable', ['message' => __("This link can't be used.")])->render(),
            view('bherila-auth::two-factor-confirm', ['userEmail' => 'm***@example.test', 'submitRoute' => '/x', 'loginUrl' => '/login'])->render(),
            view('bherila-auth::two-factor-report', ['attempt' => null, 'submitRoute' => '/x', 'loginUrl' => '/login'])->render(),
            view('bherila-auth::two-factor-reported', ['passwordResetUrl' => '/reset', 'loginUrl' => '/login'])->render(),
            view('bherila-auth::passkey-offer', ['appName' => 'Example', 'continueUrl' => '/x', 'scriptUrl' => '/x.js', 'optionsUrl' => '/options', 'registerUrl' => '/register'])->render(),
        ];

        foreach ($pages as $page) {
            $this->assertStringContainsString('<html lang="'.str_replace('_', '-', $locale).'">', $page);
            foreach (array_keys($english) as $sentence) {
                $this->assertStringNotContainsString(e($sentence), $page);
            }
        }
    }

    public function test_the_code_email_is_in_the_accounts_language_and_the_request_keeps_its_own(): void
    {
        config(['mail.default' => 'array', 'app.name' => 'Example']);
        $user = new SpanishReader(['name' => 'Alex <b>', 'email' => 'alex@example.test']);
        $attempt = new TwoFactorAttempt;
        $attempt->code = '123456';

        AuthMailer::send('sign_in_code', $user->email, new TwoFactorLoginMail($user, $attempt, 'https://id.example.test/confirm', null, 'Example'), $user);

        $message = Mail::mailer('array')->getSymfonyTransport()->messages()->last()->getOriginalMessage();
        $this->assertSame('Verifica tu inicio de sesión: Example', $message->getSubject());
        $this->assertStringContainsString('Tu código de verificación es:', $message->getHtmlBody());
        $this->assertStringContainsString('>15 minutos</strong>', $message->getHtmlBody());
        $this->assertStringNotContainsString('Alex <b>', $message->getHtmlBody());
        $this->assertSame('en', $this->app->getLocale());
    }

    public function test_a_refused_code_is_audited_and_answered_to_programs_in_english(): void
    {
        $this->app->setLocale('es');
        $input = ['attempt_token' => 'unknown', 'code' => '123456'];

        $this->postJson('/api/auth/two-factor/verify', $input)
            ->assertStatus(422)
            ->assertJsonPath('message', 'Invalid or expired verification attempt.');
        $this->post('/api/auth/two-factor/verify', $input)
            ->assertSessionHasErrors(['code' => 'El intento de verificación no es válido o ha caducado.']);

        $this->assertSame(['Invalid or expired verification attempt.'], AuthAuditLog::query()->distinct()->pluck('reason')->all());
    }

    public function test_an_email_to_an_account_without_a_language_is_in_the_requests(): void
    {
        $this->app->setLocale('fr');

        $mail = new PasswordResetNoticeMail(new User(['email' => 'alex@example.test']), 'Example');

        $mail->assertHasSubject('Votre mot de passe Example a été modifié');
        $mail->assertSeeInHtml('Bonjour,');
    }

    public function test_the_applications_own_translation_wins(): void
    {
        $path = $this->app->langPath('es.json');
        File::ensureDirectoryExists(dirname($path));
        File::put($path, json_encode(['Confirm Login' => 'Sí, soy yo']));

        try {
            $this->app->setLocale('es');
            $this->assertSame('Sí, soy yo', __('Confirm Login'));
            $this->assertSame('Volver al inicio de sesión', __('Return to login'));
        } finally {
            File::delete($path);
        }
    }

    public function test_configured_text_that_names_a_language_file_is_used_as_it_is(): void
    {
        $this->assertSame('auth', Translation::of('auth'));
        $this->assertSame('Other permissions', Translation::of('Other permissions'));
    }

    /** @return array<string, string> */
    private function messages(string $locale): array
    {
        return json_decode((string) file_get_contents(__DIR__."/../../resources/lang/{$locale}.json"), true, flags: JSON_THROW_ON_ERROR);
    }

    /** @return list<string> */
    private function sentences(): array
    {
        $string = "'((?:[^'\\\\]|\\\\.)+)'|\"([^\"]+)\"";
        $found = self::FROM_LARAVEL;
        foreach ([...File::allFiles(__DIR__.'/../../src'), ...File::allFiles(__DIR__.'/../../resources/views')] as $file) {
            // Not the sample applications under Testing. `failure()` messages are translated for the page.
            if (str_contains($file->getPathname(), '/src/Testing/')) {
                continue;
            }
            preg_match_all("/(?:__|trans_choice)\(\s*(?:{$string})|->failure\([^,]+, [^,]+, (?:{$string})/", $file->getContents(), $matches, PREG_SET_ORDER);
            foreach ($matches as $match) {
                $found[] = stripslashes(implode('', array_slice($match, 1)));
            }
        }

        $config = require __DIR__.'/../../config/bherila-auth.php';
        $consent = array_diff_key($config['oauth_server']['consent'], ['app_name' => true, 'identity' => true, 'choose_access' => true]);

        return array_values(array_unique([...$found, ...array_values($consent),
            $config['two_factor']['mail_subject'], $config['password_resets']['mail_subject'], $config['password_resets']['notice_subject']]));
    }

    /** @return list<string> */
    private function placeholders(string $text): array
    {
        preg_match_all('/:[a-z]+/', $text, $matches);
        $names = array_unique($matches[0]);
        sort($names);

        return $names;
    }
}

class SpanishReader extends User implements HasLocalePreference
{
    protected $table = 'users';

    protected $guarded = [];

    public function preferredLocale(): string
    {
        return 'es';
    }
}
