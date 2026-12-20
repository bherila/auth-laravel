<?php

namespace BWH\Auth\OAuth\Client;

use BWH\Auth\OAuth\AuthenticationRequirement;

/**
 * How one authorization server is asked for a forced fresh sign-in, and what it must return.
 *
 * Providers differ: an Auth Manager understands `prompt=login` and returns `auth_time`; others
 * want another `prompt` value, or `max_age=0` (after which OpenID Connect requires `auth_time`),
 * or never report `auth_time` at all. The default is today's behaviour: `prompt=login`, no
 * `max_age`, and a fresh `auth_time` required.
 *
 *     'forced_sign_in' => ['prompt' => 'login', 'max_age_zero' => true, 'require_auth_time' => true],
 *
 * `require_auth_time => false` accepts a forced sign-in without `auth_time`, because the server
 * cannot prove one. A returned `auth_time` is still checked, and any `max_age` or `acr_values`
 * the requirement carries still needs one.
 *
 * @internal
 */
final readonly class ForcedSignIn
{
    /** OpenID Connect `prompt` values that ask for an interaction; `none` asks for the opposite. */
    private const array PROMPTS = ['login', 'consent', 'select_account'];

    public function __construct(
        public ?string $prompt = 'login',
        public bool $maxAgeZero = false,
        public bool $requireAuthTime = true,
    ) {}

    public static function fromSettings(mixed $settings): ?self
    {
        if ($settings === null) {
            return new self;
        }
        if (! is_array($settings) || array_diff(array_keys($settings), ['prompt', 'max_age_zero', 'require_auth_time']) !== []) {
            return null;
        }

        $prompt = array_key_exists('prompt', $settings) ? $settings['prompt'] : 'login';
        if ($prompt === '') {
            $prompt = null;
        }
        if ($prompt !== null && (! is_string($prompt) || array_diff(explode(' ', $prompt), self::PROMPTS) !== [])) {
            return null;
        }

        $maxAgeZero = $settings['max_age_zero'] ?? false;
        $requireAuthTime = $settings['require_auth_time'] ?? true;
        if (! is_bool($maxAgeZero) || ! is_bool($requireAuthTime)) {
            return null;
        }

        return new self($prompt, $maxAgeZero, $requireAuthTime);
    }

    /**
     * The authorization request parameters for a requirement, with a forced sign-in spelled
     * the way this server understands it.
     *
     * @return array<string, string>
     */
    public function parameters(AuthenticationRequirement $requirement): array
    {
        $parameters = $requirement->parameters();
        if (! $requirement->forceLogin) {
            return $parameters;
        }

        // In the order AuthenticationRequirement::parameters() uses, so the default is unchanged.
        return array_filter([
            'prompt' => $this->prompt,
            // A stricter max_age than one the requirement already carries is still max_age=0.
            'max_age' => $this->maxAgeZero ? '0' : ($parameters['max_age'] ?? null),
            'acr_values' => $parameters['acr_values'] ?? null,
        ], static fn (?string $value): bool => $value !== null);
    }

    /**
     * Whether a forced sign-in through this server may come back without `auth_time`. Only a
     * forced sign-in is relaxed, and only when it asked for nothing that needs a time.
     */
    public function acceptsMissingAuthTime(AuthenticationRequirement $requirement): bool
    {
        return ! $this->requireAuthTime && $requirement->forceLogin
            && $requirement->maxAge === null && $requirement->acrValues === [];
    }
}
