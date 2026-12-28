<?php

namespace BWH\Auth\Tests\Feature;

use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Tests\Fixtures\User;
use BWH\Auth\Tests\Fixtures\WakesOnRestore;
use BWH\Auth\Tests\TestCase;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use OpenSSLAsymmetricKey;
use Webauthn\PublicKeyCredentialRequestOptions;

/**
 * The options of a pending passkey ceremony wait in the session as a JSON document and are
 * restored only as the options class the ceremony expects. Anything else under the key means
 * no ceremony is pending: the answer is the ordinary 422, and asking for options again works.
 */
class PasskeyCeremonyOptionsTest extends TestCase
{
    private const ORIGIN = 'https://id.example.test';

    private const RP_ID = 'id.example.test';

    private const LOGIN_OPTIONS = 'bherila_auth_webauthn_login_options';

    private const REGISTER_OPTIONS = 'bherila_auth_webauthn_register_options';

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('app.url', self::ORIGIN);
        $app['config']->set('session.driver', 'array');
        $app['config']->set('bherila-auth.passkeys.require_password_confirmation', false);
    }

    private function user(): User
    {
        return User::create(['name' => 'Synthetic Person', 'email' => 'person@example.test', 'password' => bcrypt(Str::random(40))]);
    }

    /** @return array{0: OpenSSLAsymmetricKey, 1: string} a throwaway P-256 key and its COSE public key */
    private function key(): array
    {
        $privateKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $this->assertInstanceOf(OpenSSLAsymmetricKey::class, $privateKey);
        $details = openssl_pkey_get_details($privateKey);
        $this->assertIsArray($details);
        // COSE EC2 / ES256 / P-256: {1:2, 3:-7, -1:1, -2:x, -3:y}, both coordinates at 32 bytes.
        $x = str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT);
        $y = str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT);

        return [$privateKey, "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20".$x."\x22\x58\x20".$y];
    }

    /** @return array{credential_id: string, key: OpenSSLAsymmetricKey} */
    private function passkey(User $user): array
    {
        [$privateKey, $publicKey] = $this->key();
        $credentialId = $this->base64Url(random_bytes(32));
        PasskeyCredential::create([
            'user_id' => $user->id, 'credential_id' => $credentialId, 'public_key' => base64_encode($publicKey),
            'counter' => 0, 'rp_id' => self::RP_ID, 'name' => 'Synthetic device',
        ]);

        return ['credential_id' => $credentialId, 'key' => $privateKey];
    }

    /**
     * @param  array{credential_id: string, key: OpenSSLAsymmetricKey}  $passkey
     * @return array<string, mixed>
     */
    private function assertion(array $passkey, User $owner, string $challenge): array
    {
        $clientData = json_encode(['type' => 'webauthn.get', 'challenge' => $challenge, 'origin' => self::ORIGIN], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $authenticatorData = hash('sha256', self::RP_ID, true)."\x05".pack('N', 1);
        $this->assertTrue(openssl_sign($authenticatorData.hash('sha256', $clientData, true), $signature, $passkey['key'], OPENSSL_ALGO_SHA256));

        return [
            'id' => $passkey['credential_id'], 'rawId' => $passkey['credential_id'], 'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $this->base64Url($clientData), 'authenticatorData' => $this->base64Url($authenticatorData),
                'signature' => $this->base64Url($signature), 'userHandle' => $this->base64Url((string) $owner->id),
            ],
        ];
    }

    /** @param  array{credential_id: string, key: OpenSSLAsymmetricKey}  $passkey */
    private function signInWith(array $passkey, User $owner): TestResponse
    {
        $options = $this->postJson(self::ORIGIN.'/api/passkeys/auth/options')->assertOk();

        return $this->postJson(self::ORIGIN.'/api/passkeys/auth', [
            'credential' => $this->assertion($passkey, $owner, $options->json('challenge')),
        ]);
    }

    public function test_pending_options_wait_in_the_session_as_a_json_document(): void
    {
        $user = $this->user();
        $options = $this->postJson(self::ORIGIN.'/api/passkeys/auth/options')->assertOk();

        $stored = session(self::LOGIN_OPTIONS);
        $this->assertIsString($stored);
        $this->assertSame($options->json('challenge'), json_decode($stored, true, flags: JSON_THROW_ON_ERROR)['challenge']);

        $this->actingAs($user)->postJson(self::ORIGIN.'/api/passkeys/register/options')->assertOk();
        $registration = json_decode((string) session(self::REGISTER_OPTIONS), true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame(self::RP_ID, $registration['rp']['id']);
        $this->assertSame($this->base64Url((string) $user->id), $registration['user']['id']);
    }

    public function test_a_value_that_is_not_ceremony_options_is_refused_without_being_restored_as_an_object(): void
    {
        $user = $this->user();
        $passkey = $this->passkey($user);
        WakesOnRestore::$restored = false;

        foreach ([serialize(new WakesOnRestore), base64_encode(serialize(new WakesOnRestore)), '{"challenge":7}', '[]', 'null'] as $stored) {
            $this->withSession([self::LOGIN_OPTIONS => $stored])
                ->postJson(self::ORIGIN.'/api/passkeys/auth', ['credential' => $this->assertion($passkey, $user, 'AAAA')])
                ->assertStatus(422)->assertJsonPath('error', 'Authentication failed.');
            $this->assertFalse(session()->has(self::LOGIN_OPTIONS));
        }

        $this->withSession([self::REGISTER_OPTIONS => base64_encode(serialize(new WakesOnRestore))])->actingAs($user)
            ->postJson(self::ORIGIN.'/api/passkeys/register', ['credential' => ['id' => 'x']])
            ->assertStatus(422)->assertJsonPath('error', 'Registration failed.');

        $this->assertFalse(WakesOnRestore::$restored);
        $this->assertSame(0, PasskeyCredential::query()->whereNotNull('last_used_at')->count());
    }

    public function test_a_ceremony_begun_under_the_earlier_storage_format_fails_as_expired_and_a_new_one_succeeds(): void
    {
        $user = $this->user();
        $passkey = $this->passkey($user);
        $challenge = random_bytes(32);
        // What earlier releases kept in the session: PHP-serialized options, base64-encoded.
        $earlier = base64_encode(serialize(PublicKeyCredentialRequestOptions::create(challenge: $challenge, rpId: self::RP_ID)));

        $this->withSession([self::LOGIN_OPTIONS => $earlier])
            ->postJson(self::ORIGIN.'/api/passkeys/auth', ['credential' => $this->assertion($passkey, $user, $this->base64Url($challenge))])
            ->assertStatus(422)->assertJsonPath('error', 'Authentication failed.');
        $this->assertGuest();

        $this->signInWith($passkey, $user)->assertOk()->assertJsonPath('success', true);
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_passkey_is_enrolled_against_options_restored_from_the_session(): void
    {
        $user = $this->user();
        $existing = $this->passkey($user);
        [, $publicKey] = $this->key();
        $credentialId = random_bytes(32);

        $options = $this->actingAs($user)->postJson(self::ORIGIN.'/api/passkeys/register/options')->assertOk();
        $this->assertSame([$existing['credential_id']], array_column($options->json('excludeCredentials'), 'id'));

        $clientData = json_encode(['type' => 'webauthn.create', 'challenge' => $options->json('challenge'), 'origin' => self::ORIGIN], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        // rpIdHash, flags (present, verified, attested credential data), counter, AAGUID, id, key.
        $authenticatorData = hash('sha256', self::RP_ID, true)."\x45".pack('N', 0).str_repeat("\0", 16).pack('n', strlen($credentialId)).$credentialId.$publicKey;
        // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}.
        $attestationObject = "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".chr(strlen($authenticatorData)).$authenticatorData;

        $this->postJson(self::ORIGIN.'/api/passkeys/register', [
            'name' => 'Second device',
            'credential' => [
                'id' => $this->base64Url($credentialId), 'rawId' => $this->base64Url($credentialId), 'type' => 'public-key',
                'response' => ['clientDataJSON' => $this->base64Url($clientData), 'attestationObject' => $this->base64Url($attestationObject)],
            ],
        ])->assertOk()->assertJsonPath('passkey.name', 'Second device');

        $this->assertSame(2, PasskeyCredential::query()->where('user_id', $user->id)->count());
        // The options were single-use.
        $this->assertFalse(session()->has(self::REGISTER_OPTIONS));
    }

    private function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
