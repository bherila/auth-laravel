<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\OAuth\ApplicationArtwork;
use BWH\Auth\Tests\TestCase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

class ApplicationArtworkTest extends TestCase
{
    // Synthetic 16 x 16 black tile.
    private const TILE = 'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAACXBIWXMAAA7EAAAOxAGVKw4bAAAAEElEQVQokWNgGAWjYBTAAAADEAABC3uRhAAAAABJRU5ErkJggg==';

    protected function setUp(): void
    {
        parent::setUp();
        config(['bherila-auth.oauth_client' => [
            'provider' => 'example',
            'base_url' => 'https://identity.example.test/mounted/',
            'client_id' => 'example-client',
            'client_secret' => 'example-secret',
        ]]);
        Http::preventStrayRequests();
    }

    public function test_a_local_png_is_sent_as_bytes_with_this_clients_credentials_only(): void
    {
        $sent = [];
        $digest = hash('sha256', 'normalized');
        Http::fake(function (Request $request, array $options) use (&$sent, $digest) {
            $sent = [$request, $options];

            return Http::response(['digest' => $digest]);
        });
        $this->publish(base64_decode(self::TILE), 0);
        [$request, $options] = $sent;
        $this->assertSame('POST', $request->method());
        $this->assertSame('https://identity.example.test/mounted/api/reconciliation/application-icon', $request->url());
        $this->assertSame(['Basic '.base64_encode('example-client:example-secret')], $request->header('Authorization'));
        $this->assertSame(['image/png'], $request->header('Content-Type'));
        $this->assertSame(base64_decode(self::TILE), $request->body());
        $this->assertFalse($options['allow_redirects']);
    }

    public function test_publication_refuses_bad_input_and_untrusted_destinations_before_sending(): void
    {
        Http::fake();
        $this->artisan('bherila-auth:publish-icon', ['file' => 'https://other.example.test/icon.png'])->assertExitCode(2);
        $this->publish('not an icon', 2);
        $tile = base64_decode(self::TILE);
        $this->publish(str_repeat('x', 131073), 2);
        $this->publish(substr_replace($tile, pack('N', 17), 16, 4), 2);
        config(['bherila-auth.oauth_client.base_url' => 'http://other.example.test']);
        $this->publish($tile, 1);
        Http::assertNothingSent();
    }

    public function test_publication_refuses_a_redirect_or_invalid_receipt(): void
    {
        Http::fake(['*' => Http::sequence()
            ->push('', 302, ['Location' => 'https://other.example.test/'])
            ->push(['digest' => 'bad'])]);
        $this->publish(base64_decode(self::TILE), 1);
        $this->publish(base64_decode(self::TILE), 1);
        Http::assertSentCount(2);
    }

    public function test_the_proxy_is_opt_in_and_only_serves_verified_public_images(): void
    {
        $png = base64_decode(self::TILE);
        $digest = hash('sha256', $png);
        $path = '/api/application-icons/'.$digest.'.png';
        $this->get($path)->assertNotFound();
        Route::get('/api/application-icons/{digest}.png', [ApplicationArtwork::class, 'icon']);
        $sent = [];
        Http::fake(function (Request $request, array $options) use (&$sent, $png) {
            $sent[] = [$request, $options];

            return Http::response($png, 200, ['Content-Type' => 'image/png', 'Set-Cookie' => 'example=unused']);
        });
        $this->get($path)->assertOk()->assertContent($png)
            ->assertHeader('Content-Type', 'image/png')->assertHeaderMissing('Set-Cookie')
            ->assertHeader('X-Content-Type-Options', 'nosniff');
        $this->get('/api/application-icons/invalid.png')->assertNotFound();
        $this->assertCount(1, $sent);
        [$request, $options] = $sent[0];
        $this->assertSame('https://identity.example.test/mounted'.$path, $request->url());
        $this->assertSame('GET', $request->method());
        $this->assertFalse($request->hasHeader('Authorization'));
        $this->assertFalse($options['allow_redirects']);
    }

    public function test_the_proxy_rejects_redirects_unexpected_types_size_and_digest_mismatches(): void
    {
        $png = base64_decode(self::TILE);
        $large = $png.str_repeat('x', 262144);
        $headers = ['Content-Type' => 'image/png'];
        Http::fake(['*' => Http::sequence()
            ->push('', 302, ['Location' => 'https://other.example.test/'])
            ->push($png, 200, ['Content-Type' => 'text/html'])
            ->push($large, 200, $headers)
            ->push($png, 200, $headers)
            ->push('not png', 200, $headers)]);
        $icons = app(ApplicationArtwork::class);
        foreach ([$png, $png, $large, 'different', 'not png'] as $expected) {
            $this->assertSame(404, $icons->icon(hash('sha256', $expected))->status());
        }
        Http::assertSentCount(5);
    }

    private function publish(string $bytes, int $code): void
    {
        $file = tempnam(sys_get_temp_dir(), 'tile');
        try {
            file_put_contents($file, $bytes);
            $this->artisan('bherila-auth:publish-icon', ['file' => $file])->assertExitCode($code);
        } finally {
            unlink($file);
        }
    }
}
