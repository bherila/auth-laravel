<?php

namespace BWH\Auth\Support;

/**
 * Text that arrives in a variable (a configured subject or label, a message that is also
 * audited in English), in the current language.
 *
 * `__()` answers with an array for a string that happens to name a language file, such as an
 * application's own label "auth": then, and without a translation, the text is used as it is.
 *
 * @internal
 */
final class Translation
{
    /** @param array<string, string> $replace `:placeholder` => value */
    public static function of(string $text, array $replace = []): string
    {
        $translated = $text === '' ? '' : __($text);

        return strtr(is_string($translated) ? $translated : $text, $replace);
    }
}
