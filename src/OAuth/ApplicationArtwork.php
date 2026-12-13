<?php

namespace BWH\Auth\OAuth;

use BWH\Auth\OAuth\Reconciliation\ReconciliationFailure;
use BWH\Auth\OAuth\Reconciliation\ReconciliationTransport;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use Uri\WhatWg\Url;

/** Opt-in endpoints for an application's own routes. No calls on the login path. */
final readonly class ApplicationArtwork
{
    public function __construct(private ReconciliationTransport $transport) {}

    /** Enrich the private switcher response only when the application requests it. */
    public function switcher(Request $request, string $iconPath = '/api/application-icons'): ?array
    {
        $config = ProviderApplications::switcher($request);
        if (! $config || ! preg_match('~^/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+$~D', $iconPath)) {
            return $config;
        }

        $urls = [];
        foreach ($config['applications'] as ['url' => $url]) {
            $parsed = strlen($url) <= 2048 && filter_var($url, FILTER_VALIDATE_URL) ? Url::parse($url) : null;
            if ($parsed?->getScheme() === 'https' && $parsed->getUsername() === null && $parsed->getPassword() === null
                && $parsed->getQuery() === null && $parsed->getFragment() === null) {
                // The provider matches its exact registration, the browser uses URL.href.
                $urls[$url] = $parsed->toAsciiString();
            }
            if (count($urls) === 32) {
                break;
            }
        }
        if (! $urls) {
            return $config;
        }

        try {
            // Only cache the provider's public metadata, scoped to this client and exact set of URLs.
            $key = 'application-artwork:'.$this->transport->context().':'.hash('sha256', implode("\n", array_keys($urls)));
            $tiles = Cache::remember($key, 300, function () use ($urls) {
                $data = $this->transport->send('POST', '/api/reconciliation/application-artwork', [], ['urls' => array_keys($urls)], 131072, 3);
                $tiles = $data['artwork'] ?? null;

                return is_array($tiles) && array_is_list($tiles) && count($tiles) <= 32 ? $tiles : [];
            });
        } catch (\Throwable) {
            // A cache or provider outage must leave the original links usable.
            return $config;
        }

        foreach ($tiles as $tile) {
            $url = $tile['url'] ?? null;
            $key = $tile['key'] ?? null;
            if (! is_string($url) || ! isset($urls[$url]) || ! is_string($key)
                || ! preg_match('/^[a-z][a-z0-9-]{0,63}$/D', $key) || ! array_key_exists('digest', $tile)) {
                continue;
            }
            $digest = $tile['digest'];
            if ($digest === null) {
                $config['artwork'][$urls[$url]] = ['key' => $key];
            } elseif (is_string($digest) && preg_match('/^[a-f0-9]{64}$/D', $digest)) {
                $config['artwork'][$urls[$url]] = ['key' => $key, 'src' => $iconPath.'/'.$digest.'.png'];
            }
        }

        return $config;
    }

    /** Proxy only immutable public artwork. Never forward the provider's headers. */
    public function icon(string $digest): Response
    {
        try {
            $png = $this->transport->publicIcon($digest);
        } catch (ReconciliationFailure) {
            return new Response('', 404, ['Cache-Control' => 'no-store']);
        }

        return new Response($png, 200, [
            'Content-Type' => 'image/png',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'public, max-age=31536000, immutable',
        ]);
    }
}
