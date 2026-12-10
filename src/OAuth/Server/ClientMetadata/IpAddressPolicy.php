<?php

namespace BWH\Auth\OAuth\Server\ClientMetadata;

/**
 * Which addresses a client metadata document may be fetched from: globally routable unicast
 * only.
 *
 * IPv4 is checked against the IANA special-purpose ranges, IPv6 against a positive rule
 * (global unicast, 2000::/3) minus its special-purpose blocks. Addresses that embed an IPv4
 * address are judged by it: IPv4-mapped and IPv4-compatible IPv6 are refused outright (a
 * resolver has no business answering with them), and the NAT64 well-known prefix is allowed
 * only when the embedded IPv4 address is itself public. Every cloud metadata service address
 * in common use (169.254.169.254, 100.100.100.200, 192.0.0.192, fd00:ec2::254) falls inside a
 * refused range.
 */
final class IpAddressPolicy
{
    /** @var list<string> */
    private const array REFUSED_V4 = [
        '0.0.0.0/8',        // "this network", unspecified
        '10.0.0.0/8',       // private
        '100.64.0.0/10',    // shared address space (CGNAT)
        '127.0.0.0/8',      // loopback
        '169.254.0.0/16',   // link-local, cloud metadata
        '172.16.0.0/12',    // private
        '192.0.0.0/24',     // IETF protocol assignments
        '192.0.2.0/24',     // documentation
        '192.31.196.0/24',  // AS112
        '192.52.193.0/24',  // AMT
        '192.88.99.0/24',   // deprecated 6to4 relay anycast
        '192.168.0.0/16',   // private
        '192.175.48.0/24',  // AS112 direct delegation
        '198.18.0.0/15',    // benchmarking
        '198.51.100.0/24',  // documentation
        '203.0.113.0/24',   // documentation
        '224.0.0.0/4',      // multicast
        '240.0.0.0/4',      // reserved, broadcast
    ];

    /** Special-purpose blocks inside 2000::/3. @var list<string> */
    private const array REFUSED_V6_GLOBAL = [
        '2001::/23',        // IETF protocol assignments (Teredo, benchmarking, ORCHID, ...)
        '2001:db8::/32',    // documentation
        '2002::/16',        // 6to4 (embeds an IPv4 address)
        '3fff::/20',        // documentation
    ];

    public static function isPublic(string $address): bool
    {
        $packed = @inet_pton($address);
        if ($packed === false) {
            return false;
        }
        if (strlen($packed) === 4) {
            return self::publicV4($packed);
        }

        // ::/96 (unspecified, loopback, IPv4-compatible) and ::ffff:0:0/96 (IPv4-mapped).
        if (str_starts_with($packed, str_repeat("\0", 12))
            || str_starts_with($packed, str_repeat("\0", 10)."\xff\xff")) {
            return false;
        }
        // NAT64 well-known prefix 64:ff9b::/96: as public as the IPv4 address it carries.
        if (str_starts_with($packed, "\x00\x64\xff\x9b".str_repeat("\0", 8))) {
            return self::publicV4(substr($packed, 12));
        }
        if (! self::inRange($packed, (string) inet_pton('2000::'), 3)) {
            return false;
        }
        foreach (self::REFUSED_V6_GLOBAL as $cidr) {
            [$network, $bits] = explode('/', $cidr);
            if (self::inRange($packed, (string) inet_pton($network), (int) $bits)) {
                return false;
            }
        }

        return true;
    }

    /** The same address in one canonical spelling, or null when it is not an address. */
    public static function normalize(string $address): ?string
    {
        $address = trim($address, '[] ');
        $packed = @inet_pton($address);

        return $packed === false ? null : (string) inet_ntop($packed);
    }

    private static function publicV4(string $packed): bool
    {
        foreach (self::REFUSED_V4 as $cidr) {
            [$network, $bits] = explode('/', $cidr);
            if (self::inRange($packed, (string) inet_pton($network), (int) $bits)) {
                return false;
            }
        }

        return true;
    }

    private static function inRange(string $packed, string $network, int $bits): bool
    {
        if (strlen($packed) !== strlen($network)) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        if (substr($packed, 0, $bytes) !== substr($network, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rest)) & 0xFF;

        return (ord($packed[$bytes]) & $mask) === (ord($network[$bytes]) & $mask);
    }
}
