<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Console\CheckCloudflareRangesCommand;
use BWH\Auth\Http\Middleware\TrustConnectingEdge;
use BWH\Auth\Http\TrustedProxies;
use BWH\Auth\Support\ClientIp;
use BWH\Auth\Tests\TestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

/**
 * The client address behind a CDN, and only behind it.
 *
 * Untrusted, every caller looks like an edge address and shares one rate-limit
 * budget. Trusted too broadly, an origin that answers direct connections lets
 * anyone forge their address. These pin the line between the two.
 */
class TrustedProxiesTest extends TestCase
{
    private bool $apply = true;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('bherila-auth.trusted_proxies.apply', $this->apply);
    }

    protected function setUp(): void
    {
        parent::setUp();
        Route::get('/whoami', fn (Request $request) => response()->json([
            'ip' => $request->ip(),
            'audit_ip' => ClientIp::resolve($request),
            'secure' => $request->isSecure(),
            'host' => $request->getHost(),
            'port' => $request->getPort(),
        ]));
        Route::post('/limited', fn () => response()->json(['ok' => true]))->middleware('throttle:2,1');
    }

    protected function tearDown(): void
    {
        TrustProxies::flushState();
        CheckCloudflareRangesCommand::$fetcher = null;
        parent::tearDown();
    }

    public function test_settings_resolve_to_what_trust_proxies_accepts(): void
    {
        $this->assertNull(TrustedProxies::resolve(null));
        $this->assertNull(TrustedProxies::resolve('  '));
        $this->assertSame('*', TrustedProxies::resolve('*'));
        $this->assertSame(TrustedProxies::CLOUDFLARE, TrustedProxies::resolve('cloudflare'));
        $this->assertSame(['10.0.0.1', '192.0.2.0/24'], TrustedProxies::resolve(' 10.0.0.1, 192.0.2.0/24 ,'));
        $this->assertSame(['10.0.0.1', '173.245.48.0/20'], TrustedProxies::resolve('10.0.0.1,cloudflare', ['173.245.48.0/20']));
    }

    public function test_a_cloudflare_edge_forwards_the_client_address(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '104.16.1.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7', 'HTTP_X_FORWARDED_PROTO' => 'https'])
            ->getJson('/whoami')->assertOk()->assertJsonPath('ip', '198.51.100.7')->assertJsonPath('secure', true);
        $this->withServerVariables(['REMOTE_ADDR' => '2606:4700::1234', 'HTTP_X_FORWARDED_FOR' => '2001:db8::9'])
            ->getJson('/whoami')->assertOk()->assertJsonPath('ip', '2001:db8::9');
    }

    /** The edge appends what it saw; that rightmost value is the client, never what the client wrote. */
    public function test_a_client_supplied_chain_resolves_to_the_address_the_edge_appended(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 192.0.2.2, 198.51.100.7'])
            ->getJson('/whoami')->assertOk()->assertJsonPath('ip', '198.51.100.7');
    }

    /**
     * Cloudflare's ranges say who may be an edge, not that every address in them is a
     * proxy: the address the connecting edge appended is the client, whatever it is.
     */
    public function test_the_address_the_edge_appended_is_the_client_even_when_it_is_cloudflares_own(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5, 198.51.100.9'])
            ->getJson('/whoami')->assertOk()->assertJsonPath('ip', '198.51.100.9')->assertJsonPath('audit_ip', '198.51.100.9');

        foreach ([['172.64.9.9', '2a06:98c0:3600::103'], ['2606:4700::1234', '2a06:98c0:3600::103'], ['172.64.9.9', '104.16.5.5'], ['2606:4700::1234', '[2a06:98c0:3600::103]:443']] as [$edge, $appended]) {
            $this->withServerVariables(['REMOTE_ADDR' => $edge, 'HTTP_X_FORWARDED_FOR' => "203.0.113.5, 192.0.2.44, {$appended}", 'HTTP_X_FORWARDED_PROTO' => 'https'])
                ->getJson('/whoami')->assertOk()
                ->assertJsonPath('ip', trim(explode(']', $appended)[0], '['))
                ->assertJsonPath('audit_ip', trim(explode(']', $appended)[0], '['))
                ->assertJsonPath('secure', true);
        }

        // An edge naming itself as its client is believed about nothing further left.
        $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5, 172.64.9.9'])
            ->getJson('/whoami')->assertJsonPath('ip', '172.64.9.9');
    }

    public function test_requests_through_one_appended_address_share_a_throttle_whatever_else_the_header_says(): void
    {
        foreach (['192.0.2.10', '192.0.2.11'] as $written) {
            $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => "{$written}, 2a06:98c0:3600::103"])->postJson('/limited')->assertOk();
        }
        $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => '192.0.2.12, 2a06:98c0:3600::103'])->postJson('/limited')->assertTooManyRequests();
    }

    /** A reverse proxy of the application's own, listed beside `cloudflare`, forwards what the edge told it. */
    public function test_a_listed_local_proxy_in_front_of_the_application_relays_the_edge(): void
    {
        config(['bherila-auth.trusted_proxies.trusted' => '127.0.0.1, 10.0.0.0/8, ::1, cloudflare']);
        TrustProxies::flushState();
        TrustedProxies::apply();

        foreach (['127.0.0.1', '::1'] as $local) {
            $this->withServerVariables(['REMOTE_ADDR' => $local, 'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 198.51.100.7, 172.64.9.9', 'HTTP_X_FORWARDED_PROTO' => 'https'])
                ->getJson('/whoami')->assertJsonPath('ip', '198.51.100.7')->assertJsonPath('secure', true);
            $this->withServerVariables(['REMOTE_ADDR' => $local, 'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 2a06:98c0:3600::103, 2606:4700::1234'])
                ->getJson('/whoami')->assertJsonPath('ip', '2a06:98c0:3600::103');
        }

        // Two proxies of our own between the edge and the application.
        $this->withServerVariables(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 104.16.5.5, 172.64.9.9, 10.1.2.3'])
            ->getJson('/whoami')->assertJsonPath('ip', '104.16.5.5');
        // Reached without Cloudflare: the address the local proxy saw.
        $this->withServerVariables(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 203.0.113.50'])
            ->getJson('/whoami')->assertJsonPath('ip', '203.0.113.50');
        // A peer that is neither listed nor Cloudflare's is believed about nothing.
        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7, 172.64.9.9', 'HTTP_X_FORWARDED_PROTO' => 'https'])
            ->getJson('http://localhost/whoami')->assertJsonPath('ip', '203.0.113.5')->assertJsonPath('secure', false);
    }

    public function test_an_explicit_list_and_the_wildcard_keep_their_meaning(): void
    {
        config(['bherila-auth.trusted_proxies.trusted' => '10.0.0.0/8, 2001:db8:ffff::/48']);
        TrustProxies::flushState();
        TrustedProxies::apply();
        $this->assertNull(TrustedProxies::forRequest(Request::create('/whoami')));

        // Every listed address is a proxy, however many of them the request passed.
        $this->withServerVariables(['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7, 10.0.0.1', 'HTTP_X_FORWARDED_PROTO' => 'https'])
            ->getJson('/whoami')->assertJsonPath('ip', '198.51.100.7')->assertJsonPath('secure', true);
        $this->withServerVariables(['REMOTE_ADDR' => '2001:db8:ffff::2', 'HTTP_X_FORWARDED_FOR' => '2001:db8::9'])
            ->getJson('/whoami')->assertJsonPath('ip', '2001:db8::9');
        $this->withServerVariables(['REMOTE_ADDR' => '104.16.1.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])
            ->getJson('/whoami')->assertJsonPath('ip', '104.16.1.2');

        config(['bherila-auth.trusted_proxies.trusted' => '*']);
        TrustProxies::flushState();
        TrustedProxies::apply();
        $this->assertNull(TrustedProxies::forRequest(Request::create('/whoami')));

        $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.200', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1, 198.51.100.7', 'HTTP_X_FORWARDED_PROTO' => 'https'])
            ->getJson('/whoami')->assertJsonPath('ip', '198.51.100.7')->assertJsonPath('secure', true);
    }

    public function test_the_proxies_trusted_for_a_request_are_the_listed_ones_and_the_one_edge_it_came_through(): void
    {
        $request = fn (string $peer, ?string $forwarded = null): Request => Request::create('/whoami', server: array_filter(['REMOTE_ADDR' => $peer, 'HTTP_X_FORWARDED_FOR' => $forwarded]));

        $this->assertSame(['172.64.9.9'], TrustedProxies::forRequest($request('172.64.9.9', '198.51.100.7')));
        $this->assertSame(['172.64.9.9'], TrustedProxies::forRequest($request('172.64.9.9')));
        $this->assertSame(TrustedProxies::NOTHING, TrustedProxies::forRequest($request('203.0.113.5', '198.51.100.7')));

        config(['bherila-auth.trusted_proxies.trusted' => '127.0.0.1,cloudflare']);
        $this->assertSame(['127.0.0.1', '172.64.9.9'], TrustedProxies::forRequest($request('127.0.0.1', '198.51.100.7, 172.64.9.9')));
        $this->assertSame(['127.0.0.1'], TrustedProxies::forRequest($request('127.0.0.1', '198.51.100.7, not-an-address')));
        $this->assertSame(['127.0.0.1'], TrustedProxies::forRequest($request('203.0.113.5', '198.51.100.7, 172.64.9.9')));

        config(['bherila-auth.trusted_proxies.trusted' => '']);
        $this->assertNull(TrustedProxies::forRequest($request('172.64.9.9', '198.51.100.7')));
    }

    /** A request remembers the address it first worked out, so nothing may ask between the two. */
    public function test_the_edge_is_settled_directly_after_laravels_own_proxy_middleware(): void
    {
        $global = $this->app->make(Kernel::class)->getGlobalMiddleware();
        $position = array_search(TrustProxies::class, $global, true);
        $this->assertIsInt($position);
        $this->assertSame(TrustConnectingEdge::class, $global[$position + 1]);
        $this->assertCount(1, array_keys($global, TrustConnectingEdge::class, true));

        $own = new class(app()) extends TrustProxies {};
        $this->assertSame(['First', $own::class, TrustConnectingEdge::class, 'Last'], TrustConnectingEdge::placedIn(['First', $own::class, 'Last', TrustConnectingEdge::class]));
        $this->assertSame(['First', TrustConnectingEdge::class], TrustConnectingEdge::placedIn(['First']));
    }

    public function test_a_repeated_forwarded_header_is_read_as_one_list(): void
    {
        $request = Request::create('/whoami', server: ['REMOTE_ADDR' => '127.0.0.1']);
        $request->headers->set('X-Forwarded-For', ['104.16.5.5', '198.51.100.7, 172.64.9.9']);
        config(['bherila-auth.trusted_proxies.trusted' => '127.0.0.1,cloudflare']);

        $this->assertSame(['127.0.0.1', '172.64.9.9'], TrustedProxies::forRequest($request));
    }

    public function test_a_direct_connection_cannot_spoof_its_address_or_scheme(): void
    {
        $this->withServerVariables([
            'REMOTE_ADDR' => '203.0.113.5',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.7',
            'HTTP_CF_CONNECTING_IP' => '198.51.100.7',
            'HTTP_X_FORWARDED_PROTO' => 'https',
        ])->getJson('/whoami')->assertOk()->assertJsonPath('ip', '203.0.113.5')->assertJsonPath('secure', false);
    }

    public function test_the_forwarded_host_is_never_trusted(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '104.16.1.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7', 'HTTP_X_FORWARDED_HOST' => 'evil.example.test'])
            ->getJson('/whoami')->assertOk()->assertJsonPath('host', 'localhost');
    }

    /** Cloudflare passes a client-supplied X-Forwarded-Port through, so it is never trusted. */
    public function test_the_forwarded_port_is_never_trusted(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '104.16.1.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_PORT' => '8443', 'SERVER_PORT' => '443'])
            ->getJson('/whoami')->assertJsonPath('port', 443);
    }

    public function test_throttles_key_on_the_client_behind_the_edge_and_on_the_peer_otherwise(): void
    {
        foreach (['198.51.100.7', '198.51.100.7', '198.51.100.8'] as $client) {
            $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => $client])->postJson('/limited')->assertOk();
        }
        $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])->postJson('/limited')->assertTooManyRequests();
        $this->withServerVariables(['REMOTE_ADDR' => '172.64.9.9', 'HTTP_X_FORWARDED_FOR' => '198.51.100.8'])->postJson('/limited')->assertOk();

        foreach (['192.0.2.10', '192.0.2.11'] as $forged) {
            $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => $forged])->postJson('/limited')->assertOk();
        }
        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => '192.0.2.12'])->postJson('/limited')->assertTooManyRequests();
    }

    /** An empty setting trusts nothing, even over a `*` configured elsewhere. */
    public function test_an_empty_setting_clears_trust_configured_elsewhere(): void
    {
        TrustProxies::at('*');
        config(['bherila-auth.trusted_proxies.trusted' => '']);
        TrustedProxies::apply();

        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])
            ->getJson('/whoami')->assertJsonPath('ip', '203.0.113.5');
    }

    /** Laravel trusts `*` for Forge, Vapor and Cloud hosts when nothing is set; empty must still mean nothing. */
    public function test_an_empty_setting_holds_on_hosts_where_laravel_would_trust_everyone(): void
    {
        config(['bherila-auth.trusted_proxies.trusted' => '']);
        TrustProxies::flushState();
        TrustedProxies::apply();

        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.5', 'HTTP_HOST' => 'app.on-forge.com', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])
            ->getJson('http://app.on-forge.com/whoami')->assertJsonPath('ip', '203.0.113.5');
    }

    public function test_a_configured_list_replaces_the_shipped_ranges(): void
    {
        config(['bherila-auth.trusted_proxies.cloudflare' => ['10.9.0.0/16']]);
        TrustProxies::flushState();
        TrustedProxies::apply();

        $this->withServerVariables(['REMOTE_ADDR' => '10.9.1.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])
            ->getJson('/whoami')->assertJsonPath('ip', '198.51.100.7');
        $this->withServerVariables(['REMOTE_ADDR' => '104.16.1.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])
            ->getJson('/whoami')->assertJsonPath('ip', '104.16.1.2');
    }

    /** An explicitly empty Cloudflare list stays empty; only null falls back to the shipped ranges. */
    public function test_an_explicitly_empty_cloudflare_list_is_not_replaced_by_the_shipped_one(): void
    {
        config(['bherila-auth.trusted_proxies.cloudflare' => [], 'bherila-auth.trusted_proxies.trusted' => '10.0.0.1,cloudflare']);
        TrustProxies::flushState();
        TrustedProxies::apply();

        $this->withServerVariables(['REMOTE_ADDR' => '104.16.1.2', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'])
            ->getJson('/whoami')->assertJsonPath('ip', '104.16.1.2');
    }

    public function test_the_drift_check_passes_on_a_match_and_reports_additions_and_removals(): void
    {
        $v4 = array_values(array_filter(TrustedProxies::CLOUDFLARE, static fn (string $r): bool => ! str_contains($r, ':')));
        $v6 = array_values(array_filter(TrustedProxies::CLOUDFLARE, static fn (string $r): bool => str_contains($r, ':')));
        CheckCloudflareRangesCommand::$fetcher = static fn (string $url): string => implode("\n", str_ends_with($url, 'v4') ? $v4 : $v6);
        $this->artisan('bherila-auth:check-cloudflare-ranges')->assertExitCode(0);

        CheckCloudflareRangesCommand::$fetcher = static fn (string $url): string => implode("\n", str_ends_with($url, 'v4') ? [...array_slice($v4, 1), '198.18.0.0/15'] : $v6);
        $this->artisan('bherila-auth:check-cloudflare-ranges')
            ->expectsOutputToContain('add:    198.18.0.0/15')
            ->expectsOutputToContain('remove: '.$v4[0])
            ->assertExitCode(1);

        CheckCloudflareRangesCommand::$fetcher = static fn (string $url): bool => false;
        $this->artisan('bherila-auth:check-cloudflare-ranges')->assertExitCode(2);
    }
}
