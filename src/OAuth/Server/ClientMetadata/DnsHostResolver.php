<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * The default resolver: A and AAAA records from the system's DNS configuration.
 *
 * It does not read the hosts file, so a local alias cannot place a public-looking name on an
 * internal address. Its time is bounded by the system resolver's own timeouts rather than the
 * fetch deadline (PHP offers no per-lookup timeout); the fetch refuses to start if the lookup
 * used up the deadline.
 */
final class DnsHostResolver implements HostResolver
{
    public function resolve(string $host): array
    {
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (! is_array($records)) {
            return [];
        }

        $addresses = [];
        foreach ($records as $record) {
            $address = $record['ip'] ?? $record['ipv6'] ?? null;
            if (is_string($address) && $address !== '') {
                $addresses[] = $address;
            }
        }

        return array_values(array_unique($addresses));
    }
}
