<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * Resolves a client metadata document's host to the addresses it may be fetched from.
 *
 * The resolver answers once per fetch. Every address is vetted, and the connection is then
 * pinned to the vetted addresses, so a second lookup (a DNS-rebinding answer) is never made.
 * Bind your own implementation to use a specific resolver; return an empty list when the host
 * does not resolve. Never throw with resolver output in the message.
 */
interface HostResolver
{
    /** @return list<string> IPv4 and IPv6 addresses, in any order */
    public function resolve(string $host): array;
}
