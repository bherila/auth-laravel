<?php

namespace BWH\Auth\OAuth\Api;

use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use RuntimeException;

/**
 * This application's fragment of the provider's API catalog: its name, resources and
 * scopes, generated from the same configuration the `provider-api` guard enforces
 * (`oauth_server.resources` and `oauth_server.scopes`, with `sensitive` from
 * {@see ProviderApi::sensitiveScopes()} and `connection` from {@see ProviderApi::connectionScopes()}).
 *
 * The digest is the SHA-256 of the canonical JSON of `name`, `default_resource`, `resources`
 * and `scopes`: object keys sorted, scope lists sorted, `requires` only when non-empty,
 * `sensitive` and `connection` only when true, slashes and Unicode unescaped. The provider
 * publishes the digest the catalog pins, so either side can tell the two apart.
 */
final class ApiCatalogFragment
{
    public const VERSION = 1;

    /** @return array<string, mixed> */
    public static function generate(?string $generatedFrom = null): array
    {
        $catalog = config('bherila-auth.provider_api.catalog', []);
        $api = $catalog['api'] ?? null;
        $name = $catalog['name'] ?? null;
        if (! is_string($api) || preg_match('/\A[a-z][a-z0-9-]{0,63}\z/', $api) !== 1 || ! is_string($name) || trim($name) === '') {
            throw new RuntimeException('Set provider_api.catalog.api (a lowercase key) and provider_api.catalog.name.');
        }

        $descriptions = config('bherila-auth.oauth_server.scopes', []);
        $sensitive = ProviderApi::sensitiveScopes();
        $connection = ProviderApi::connectionScopes();
        $included = $catalog['resources'] ?? null;
        $resources = $scopes = [];
        foreach (OAuthResourceIndicator::resources() as $resource => $definition) {
            if ($definition['scopes'] === null || ($included !== null && ! in_array($resource, (array) $included, true))) {
                continue;
            }
            if (preg_match('/\A[a-z][a-z0-9_-]{0,63}\z/', $resource) !== 1) {
                throw new RuntimeException("The resource name [{$resource}] is not a catalog key.");
            }
            $resources[$resource] = [
                'identifier' => $definition['uri'],
                'scopes' => $definition['scopes'],
                'requires' => array_values(array_intersect($definition['scopes'], $connection)),
            ];
            foreach ($definition['scopes'] as $scope) {
                $description = is_array($descriptions) ? ($descriptions[$scope] ?? null) : null;
                if (! is_string($description) || trim($description) === '') {
                    throw new RuntimeException("The scope [{$scope}] has no description in oauth_server.scopes.");
                }
                $scopes[$scope] = [
                    'description' => $description,
                    'sensitive' => in_array($scope, $sensitive, true),
                    'connection' => in_array($scope, $connection, true),
                ];
            }
        }
        if ($resources === []) {
            throw new RuntimeException('No resource with a scope ceiling is configured for the catalog.');
        }
        $default = $catalog['default_resource'] ?? array_key_first($resources);
        if (! is_string($default) || ! isset($resources[$default])) {
            throw new RuntimeException('provider_api.catalog.default_resource names no catalogued resource.');
        }

        $content = self::canonical(['name' => trim($name), 'default_resource' => $default, 'resources' => $resources, 'scopes' => $scopes]);

        return array_filter([
            'fragment_version' => self::VERSION,
            'api' => $api,
            ...$content,
            'sha256' => self::digest($content),
            'generated_from' => $generatedFrom,
        ], static fn (mixed $value): bool => $value !== null);
    }

    /** @param  array<string, mixed>  $content  name, default_resource, resources and scopes */
    public static function digest(array $content): string
    {
        $canonical = self::canonical($content);

        return hash('sha256', self::encode([
            'default_resource' => $canonical['default_resource'] ?? null,
            'name' => $canonical['name'] ?? null,
            'resources' => $canonical['resources'] ?? [],
            'scopes' => $canonical['scopes'] ?? [],
        ]));
    }

    public static function encode(array $value): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * Compare the provider's published entry for this API with the generated fragment.
     *
     * @param  array<string, mixed>  $published  `GET /.well-known/api-catalog/{api}`
     * @param  array<string, mixed>  $fragment
     * @return array{errors: list<string>, warnings: list<string>}
     */
    public static function compare(array $published, array $fragment): array
    {
        $errors = $warnings = [];
        $theirs = self::canonical($published);
        if (($published['fragment']['sha256'] ?? null) !== $fragment['sha256']) {
            $errors[] = 'The provider pins another fragment digest: regenerate the fragment or update the instance catalog.';
        }
        if (($theirs['name'] ?? null) !== $fragment['name']) {
            $errors[] = 'The provider names the API differently.';
        }
        if (($theirs['default_resource'] ?? null) !== $fragment['default_resource']) {
            $errors[] = 'The provider has another default resource.';
        }
        foreach ($fragment['resources'] as $name => $resource) {
            $provider = $theirs['resources'][$name] ?? null;
            if ($provider === null) {
                $errors[] = "The provider lacks the resource [{$name}].";

                continue;
            }
            if (($provider['identifier'] ?? null) !== $resource['identifier']) {
                $errors[] = "The provider has another identifier for the resource [{$name}].";
            }
            foreach (array_diff($resource['scopes'], $provider['scopes'] ?? []) as $scope) {
                $errors[] = "The provider does not offer [{$scope}] on the resource [{$name}], so operations requiring it are unreachable.";
            }
            foreach (array_diff($provider['scopes'] ?? [], $resource['scopes']) as $scope) {
                $warnings[] = "The provider offers [{$scope}] on the resource [{$name}], which nothing here enforces.";
            }
            if (($provider['requires'] ?? []) !== ($resource['requires'] ?? [])) {
                $errors[] = "The provider requires other scopes on the resource [{$name}].";
            }
        }
        foreach (array_diff_key($theirs['resources'] ?? [], $fragment['resources']) as $name => $resource) {
            if (! isset($resource['scopes_from'])) {
                $warnings[] = "The provider has the resource [{$name}], which this application does not configure.";
            }
        }
        foreach ($fragment['scopes'] as $scope => $definition) {
            $provider = $theirs['scopes'][$scope] ?? null;
            if ($provider === null) {
                $errors[] = "The provider has no definition for [{$scope}], so its consent screen cannot describe it.";

                continue;
            }
            if (($provider['description'] ?? null) !== $definition['description']) {
                $errors[] = "The provider shows another description for [{$scope}].";
            }
            foreach (['sensitive', 'connection'] as $flag) {
                if (($provider[$flag] ?? false) !== ($definition[$flag] ?? false)) {
                    $errors[] = "The provider's [{$flag}] flag for [{$scope}] differs.";
                }
            }
        }

        return ['errors' => $errors, 'warnings' => $warnings];
    }

    /**
     * @param  array<string, mixed>  $content
     * @return array<string, mixed>
     */
    private static function canonical(array $content): array
    {
        $resources = [];
        foreach (is_array($content['resources'] ?? null) ? $content['resources'] : [] as $name => $resource) {
            if (! is_array($resource)) {
                continue;
            }
            if (isset($resource['scopes_from'])) {
                $resources[$name] = $resource;

                continue;
            }
            $scopes = array_values(array_filter((array) ($resource['scopes'] ?? []), 'is_string'));
            $requires = array_values(array_filter((array) ($resource['requires'] ?? []), 'is_string'));
            sort($scopes);
            sort($requires);
            $resources[$name] = array_filter(['identifier' => $resource['identifier'] ?? null, 'requires' => $requires, 'scopes' => $scopes],
                static fn (mixed $value): bool => $value !== [] && $value !== null);
        }
        ksort($resources);

        $scopes = [];
        foreach (is_array($content['scopes'] ?? null) ? $content['scopes'] : [] as $scope => $definition) {
            if (! is_array($definition)) {
                continue;
            }
            $scopes[$scope] = array_filter([
                'connection' => ($definition['connection'] ?? false) === true ?: null,
                'description' => $definition['description'] ?? null,
                'sensitive' => ($definition['sensitive'] ?? false) === true ?: null,
            ], static fn (mixed $value): bool => $value !== null);
        }
        ksort($scopes);

        return ['name' => $content['name'] ?? null, 'default_resource' => $content['default_resource'] ?? null,
            'resources' => $resources, 'scopes' => $scopes];
    }
}
