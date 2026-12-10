<?php

namespace BWH\Auth\Tests\Fixtures;

use BWH\Auth\OAuth\Server\ClientMetadata\HostResolver;

/** Answers from a fixed table and records every lookup. */
final class FakeHostResolver implements HostResolver
{
    /** @var list<string> */
    public array $lookups = [];

    /** @param array<string, list<string>> $answers */
    public function __construct(public array $answers = []) {}

    public function resolve(string $host): array
    {
        $this->lookups[] = $host;

        return $this->answers[$host] ?? [];
    }
}
