<?php

namespace BWH\Auth\Tests;

use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentRefused;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentUrl;
use BWH\Auth\OAuth\Server\ClientMetadata\IpAddressPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The accepted shape of a URL client ID, allowlist matching, and the public-address rule. */
final class ClientMetadataDocumentUrlTest extends TestCase
{
    public function test_a_canonical_https_url_with_a_path_is_accepted(): void
    {
        $url = ClientMetadataDocumentUrl::parse('https://client.example.com/oauth/client.json');

        $this->assertSame('client.example.com', $url->host);
        $this->assertSame(443, $url->port);
        $this->assertSame('/oauth/client.json', $url->path);
        $this->assertSame('https://client.example.com', $url->origin());
    }

    /** @return iterable<string, array{string}> */
    public static function malformedClientIds(): iterable
    {
        yield 'http' => ['http://client.example.com/client.json'];
        yield 'upper-case scheme' => ['HTTPS://client.example.com/client.json'];
        yield 'upper-case host' => ['https://Client.example.com/client.json'];
        yield 'no path' => ['https://client.example.com'];
        yield 'root path' => ['https://client.example.com/'];
        yield 'query' => ['https://client.example.com/client.json?x=1'];
        yield 'empty query' => ['https://client.example.com/client.json?'];
        yield 'fragment' => ['https://client.example.com/client.json#x'];
        yield 'user info' => ['https://user@client.example.com/client.json'];
        yield 'user and password' => ['https://user:pw@client.example.com/client.json'];
        yield 'explicit port' => ['https://client.example.com:8443/client.json'];
        yield 'explicit default port' => ['https://client.example.com:443/client.json'];
        yield 'ipv4 literal' => ['https://93.184.216.34/client.json'];
        yield 'short ipv4 literal' => ['https://127.1/client.json'];
        yield 'ipv6 literal' => ['https://[2606:4700::1111]/client.json'];
        yield 'single label' => ['https://intranet/client.json'];
        yield 'localhost' => ['https://localhost/client.json'];
        yield 'localhost subdomain' => ['https://app.localhost/client.json'];
        yield 'internal suffix' => ['https://metadata.google.internal/client.json'];
        yield 'local suffix' => ['https://printer.local/client.json'];
        yield 'trailing dot' => ['https://client.example.com./client.json'];
        yield 'dot segment' => ['https://client.example.com/a/../client.json'];
        yield 'single dot segment' => ['https://client.example.com/./client.json'];
        yield 'encoded dot segment' => ['https://client.example.com/%2e%2e/client.json'];
        yield 'encoded slash' => ['https://client.example.com/a%2fb'];
        yield 'bad escape' => ['https://client.example.com/a%zz'];
        yield 'double slash' => ['https://client.example.com//client.json'];
        yield 'backslash' => ['https://client.example.com\\@evil.example/x'];
        yield 'space' => ['https://client.example.com/a b'];
        yield 'non-ascii' => ['https://client.example.com/é'];
        yield 'underscore host' => ['https://bad_host.example.com/client.json'];
        yield 'too long' => ['https://client.example.com/'.str_repeat('a', 2048)];
        yield 'empty' => [''];
    }

    #[DataProvider('malformedClientIds')]
    public function test_anything_else_is_refused(string $clientId): void
    {
        try {
            ClientMetadataDocumentUrl::parse($clientId);
            $this->fail('Accepted '.$clientId);
        } catch (ClientMetadataDocumentRefused $refused) {
            $this->assertSame(ClientMetadataDocumentRefused::MALFORMED_CLIENT_ID, $refused->reason);
        }
    }

    public function test_a_port_is_accepted_only_when_allowed(): void
    {
        $this->assertSame(8443, ClientMetadataDocumentUrl::parse('https://client.example.com:8443/c.json', [8443])->port);
        $this->expectException(ClientMetadataDocumentRefused::class);
        ClientMetadataDocumentUrl::parse('https://client.example.com:08443/c.json', [8443]);
    }

    public function test_allowlist_entries_match_a_host_an_exact_url_or_a_slash_prefix(): void
    {
        $url = ClientMetadataDocumentUrl::parse('https://client.example.com/oauth/client.json');

        $this->assertTrue($url->matches('client.example.com'));
        $this->assertTrue($url->matches('CLIENT.example.com'));
        $this->assertFalse($url->matches('example.com'), 'A host entry does not cover subdomains');
        $this->assertTrue($url->matches('https://client.example.com/oauth/client.json'));
        $this->assertTrue($url->matches('https://client.example.com/oauth/'));
        $this->assertFalse($url->matches('https://client.example.com/oauth'), 'A prefix must end at a path boundary');
        $this->assertFalse(ClientMetadataDocumentUrl::parse('https://client.example.com/oauthevil/client.json')->matches('https://client.example.com/oauth/'));
        $this->assertFalse($url->matches('http://client.example.com/oauth/'));
        $this->assertFalse($url->matches(''));
    }

    public function test_same_origin_compares_scheme_host_and_port(): void
    {
        $url = ClientMetadataDocumentUrl::parse('https://client.example.com/client.json');

        $this->assertTrue($url->sameOrigin('https://client.example.com/logo.png'));
        $this->assertTrue($url->sameOrigin('https://client.example.com:443/logo.png'));
        $this->assertFalse($url->sameOrigin('https://client.example.com:8443/logo.png'));
        $this->assertFalse($url->sameOrigin('http://client.example.com/logo.png'));
        $this->assertFalse($url->sameOrigin('https://client.example.com.evil.example/logo.png'));
        $this->assertFalse($url->sameOrigin('https://cdn.example.com/logo.png'));
    }

    /** @return iterable<string, array{string}> */
    public static function nonPublicAddresses(): iterable
    {
        foreach ([
            '0.0.0.0', '10.1.2.3', '100.64.0.1', '100.100.100.200', '127.0.0.1', '127.255.255.254', '169.254.169.254',
            '172.16.0.1', '172.31.255.255', '192.0.0.192', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1',
            '198.51.100.1', '203.0.113.1', '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255',
            '::', '::1', 'fe80::1', 'fc00::1', 'fd00:ec2::254', 'fec0::1', 'ff02::1', '100::1',
            '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:8.8.8.8', '::127.0.0.1', '64:ff9b::a00:1', '64:ff9b::7f00:1',
            '64:ff9b:1::1', '2001::1', '2001:db8::1', '2002:7f00:1::1', '3fff::1', 'not-an-address', '',
        ] as $address) {
            yield $address === '' ? 'empty' : $address => [$address];
        }
    }

    #[DataProvider('nonPublicAddresses')]
    public function test_non_public_addresses_are_refused(string $address): void
    {
        $this->assertFalse(IpAddressPolicy::isPublic($address));
    }

    public function test_public_addresses_are_accepted(): void
    {
        foreach (['8.8.8.8', '93.184.216.34', '1.1.1.1', '172.32.0.1', '100.128.0.1', '2606:4700::1111', '2a00:1450:4001::1', '64:ff9b::808:808'] as $address) {
            $this->assertTrue(IpAddressPolicy::isPublic($address), $address);
        }
    }
}
