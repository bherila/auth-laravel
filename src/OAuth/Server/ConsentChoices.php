<?php

namespace BWH\Auth\OAuth\Server;

use BWH\Auth\OAuth\Credentials\ScopePresentationResolver;

/**
 * What a person may grant an application that asked for more than they want to give it
 * (`oauth_server.consent.choose_access`, off by default): each bound ScopePreset the request covers,
 * then everything it asked for, last. Nothing is selected for them.
 *
 * A choice only ever narrows a request. It is identified by the scopes it grants, so what is granted
 * is what the page showed, whatever the presets say by the time the form is sent.
 */
final readonly class ConsentChoices
{
    public function __construct(private ScopePresentationResolver $presentation) {}

    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.oauth_server.consent.choose_access', false);
    }

    /**
     * The choices for one request, presets in declared order; empty when there is
     * nothing to choose between, and the page then asks about the whole request as before.
     *
     * @param  array<array-key, string>  $requested  scope id => description, in request order
     * @return list<array{value: string, label: ?string, description: ?string, sensitive: bool, scopes: list<string>}> a null label is everything asked for
     */
    public function for(array $requested): array
    {
        $ids = array_map('strval', array_keys($requested));
        // `openid` is a sign-in, not a connection: narrowing it would break the application's login.
        if (! self::enabled() || in_array('openid', $ids, true)) {
            return [];
        }

        $sensitive = [];
        foreach ($this->presentation->groups($requested) as $group) {
            if ($group['sensitive']) {
                $sensitive = [...$sensitive, ...$group['scopes']];
            }
        }
        // A connection scope is what lets the application connect at all, so every choice keeps it.
        $connection = array_filter($ids, static fn (string $id): bool => OAuthResourceIndicator::scopesRequireResource([$id]));

        $choices = [];
        $add = static function (?string $label, ?string $description, array $granted) use (&$choices, $ids, $sensitive): void {
            $scopes = array_values(array_filter($ids, static fn (string $id): bool => in_array($id, $granted, true)));
            $choices[implode(' ', $scopes)] ??= [
                'value' => implode(' ', $scopes),
                'label' => $label,
                'description' => $description,
                'sensitive' => array_intersect($scopes, $sensitive) !== [],
                'scopes' => $scopes,
            ];
        };
        foreach ($this->presentation->presets($requested) as $preset) {
            $add($preset['label'], $preset['description'], [...$connection, ...$preset['scopes']]);
        }
        // Whatever covers the whole request goes last, under the preset's own label when one does.
        $everything = implode(' ', $ids);
        $whole = $choices[$everything] ?? null;
        unset($choices[$everything]);
        if ($choices === []) {
            return [];
        }
        if ($whole !== null) {
            $choices[$everything] = $whole;
        } else {
            $add(null, null, $ids);
        }

        return array_values($choices);
    }
}
