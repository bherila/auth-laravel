<?php

namespace BWH\Auth\Http;

use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Which proxies may tell the application who its client is.
 *
 * Every per-client limit - login throttling, client registration, token
 * exchange, API throttles - keys on Request::ip(). Behind a CDN that is the
 * edge's address unless the edge is trusted, so every client behind one edge
 * shares one budget. Trusting too much is worse: an origin that also answers
 * direct connections would let anyone forge their address with a header.
 *
 * So only the CDN's published ranges are trusted, and only X-Forwarded-For
 * and its scheme - never the forwarded port or host. Symfony then takes the
 * rightmost address that is not a trusted proxy, which is the one the edge
 * appended; anything a client wrote further left is ignored.
 *
 * Cloudflare is one hop, not a chain. Its ranges say which peers may be an
 * edge; they do not make every address inside them a proxy. For each request
 * ({@see self::forRequest()}) only the one edge that connected - to the
 * application, or to the application's own listed proxies - is trusted, so
 * the address that edge appended is the client even when that address is
 * itself Cloudflare's, as it is for a request made from Cloudflare's network.
 *
 * Opt in with `bherila-auth.trusted_proxies.apply`. `trusted` accepts
 * `cloudflare` (the default), an explicit comma-separated list of addresses or
 * CIDR ranges, `*` (only where a firewall admits the proxy alone), or empty to
 * trust nothing - which is right for a deployment with no proxy in front.
 */
final class TrustedProxies
{
    /**
     * Published at https://www.cloudflare.com/ips-v4 and /ips-v6. The
     * `bherila-auth:check-cloudflare-ranges` command reports drift; a stale list
     * fails quietly into "clients on a new edge share its address".
     *
     * @var list<string>
     */
    public const array CLOUDFLARE = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /**
     * The client address and scheme only. Cloudflare overwrites
     * X-Forwarded-For (appending) and X-Forwarded-Proto, but passes a
     * client-supplied X-Forwarded-Port through, so trusting the port would let
     * a visitor choose the port in generated absolute URLs.
     */
    /** Matches no real peer: what "trust nothing" is pinned to. */
    public const array NOTHING = ['0.0.0.0/32', '::/128'];

    public const int HEADERS = Request::HEADER_X_FORWARDED_FOR
        | Request::HEADER_X_FORWARDED_PROTO;

    /**
     * Resolve a TRUSTED_PROXIES setting into what TrustProxies::at() accepts.
     *
     * @param  list<string>|null  $cloudflare  the ranges `cloudflare` expands to
     * @return list<string>|string|null null when nothing is trusted
     */
    public static function resolve(mixed $setting, ?array $cloudflare = null): array|string|null
    {
        if (! is_string($setting) || trim($setting) === '') {
            return null;
        }
        $setting = trim($setting);
        if ($setting === '*' || $setting === '**') {
            return $setting;
        }

        $proxies = [];
        foreach (explode(',', $setting) as $entry) {
            $entry = trim($entry);
            if ($entry === 'cloudflare') {
                array_push($proxies, ...($cloudflare ?? self::CLOUDFLARE));
            } elseif ($entry !== '') {
                $proxies[] = $entry;
            }
        }

        return $proxies === [] ? null : array_values(array_unique($proxies));
    }

    /** The ranges `cloudflare` expands to: configured, or the shipped list. */
    /** @return list<string> */
    public static function cloudflareRanges(): array
    {
        $configured = config('bherila-auth.trusted_proxies.cloudflare');

        // Only null means "the shipped list": an explicitly empty list is a
        // deployment saying Cloudflare's ranges must not be trusted.
        return is_array($configured)
            ? array_values(array_map('strval', $configured))
            : self::CLOUDFLARE;
    }

    /**
     * The proxies to trust for this one request, or null to leave what
     * {@see self::apply()} gave Laravel's middleware (a setting without
     * `cloudflare`: an explicit list, `*`, or nothing).
     *
     * With `cloudflare` in the setting the result is every other listed entry,
     * plus the single address of the Cloudflare edge this request came through:
     * the connecting peer, or the hop the listed proxies in front of the
     * application report having received it from. Nothing else in Cloudflare's
     * ranges is a proxy for this request, and a peer that is neither listed
     * nor Cloudflare's gains no trust.
     *
     * @return list<string>|null
     */
    public static function forRequest(Request $request): ?array
    {
        $setting = config('bherila-auth.trusted_proxies.trusted');
        if (! is_string($setting) || ! in_array('cloudflare', array_map(trim(...), explode(',', $setting)), true)) {
            return null;
        }

        $cloudflare = self::cloudflareRanges();
        $others = self::resolve($setting, []) ?? [];
        $others = is_array($others) ? $others : [];

        // The connecting peer, then what each hop reported, nearest first.
        $hops = [(string) $request->server->get('REMOTE_ADDR'), ...array_reverse(self::forwardedFor($request))];
        $edge = null;
        foreach ($hops as $index => $hop) {
            if ($hop === '' || ! filter_var($hop, FILTER_VALIDATE_IP)) {
                break;
            }
            if ($others !== [] && IpUtils::checkIp($hop, $others)) {
                continue;
            }
            // The first hop that is not one of our own proxies is the edge or it is the
            // client. An edge reporting its own address as its client is trusted for
            // nothing: the client is then that address, not whatever stands further left.
            if ($cloudflare !== [] && IpUtils::checkIp($hop, $cloudflare) && ($hops[$index + 1] ?? null) !== $hop) {
                $edge = $hop;
            }
            break;
        }

        $trusted = $edge === null ? $others : [...$others, $edge];

        return $trusted === [] ? self::NOTHING : $trusted;
    }

    /**
     * The addresses in X-Forwarded-For, in the order written, without ports or brackets. The
     * lines of a repeated header make one list, as Symfony reads them.
     *
     * @return list<string>
     */
    private static function forwardedFor(Request $request): array
    {
        $addresses = [];
        foreach (explode(',', implode(',', $request->headers->all('X-Forwarded-For'))) as $entry) {
            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }
            if (preg_match('/^\[([^\]]+)\](?::\d+)?$/', $entry, $bracketed) === 1) {
                $entry = $bracketed[1];
            } elseif (substr_count($entry, ':') === 1) {
                $entry = explode(':', $entry)[0];
            }
            $addresses[] = $entry;
        }

        return $addresses;
    }

    /** Apply the configured setting to Laravel's TrustProxies middleware. */
    public static function apply(): void
    {
        $proxies = self::resolve(config('bherila-auth.trusted_proxies.trusted'), self::cloudflareRanges());
        if ($proxies === null) {
            // "Trust nothing" must override trust configured elsewhere (a `*`
            // left from bootstrap) and must not leave the setting unset, which
            // Laravel turns into `*` on Laravel Cloud and for Forge/Vapor hosts.
            // Neither [] nor null can say it, so pin the unspecified addresses,
            // which are never a connecting peer.
            TrustProxies::at(self::NOTHING);
            TrustProxies::withHeaders(self::HEADERS);

            return;
        }

        TrustProxies::at($proxies);
        TrustProxies::withHeaders(self::HEADERS);
    }
}
