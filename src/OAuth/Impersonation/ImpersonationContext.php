<?php

namespace BWH\Auth\OAuth\Impersonation;

use BWH\Auth\OAuth\OAuthClient;
use Carbon\CarbonImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use LogicException;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * The provider-issued "view as" this session runs under, if any (docs/impersonation.md).
 *
 * The signed-in account is the person viewed as; this says who is really at the keyboard, why,
 * and until when. Use {@see banner()} for the page, {@see actor()} for the application's own audit
 * rows, {@see refuseCredentialIssuance()} before minting anything that signs in as the account,
 * and the `NotImpersonating` middleware for routes that must never run as someone else.
 * `EnforceImpersonation` ends the session at its deadline, when the provider says it has ended,
 * or when the feature is turned off.
 */
final readonly class ImpersonationContext
{
    public const SESSION_KEY = 'bherila_auth.impersonation';

    /** A request attribute, never stored: the actor of a view-as this request ended. */
    public const ENDING_ATTRIBUTE = 'bherila_auth.impersonation_ending';

    /**
     * The `code` of the JSON 403 that refuses a write while viewing as someone, so a client can
     * show one plain "not saved" notice instead of a generic error.
     */
    public const READ_ONLY_CODE = 'view_as_read_only';

    /**
     * The `code` of the JSON 401 sent once a view-as has ended. Its `redirect` is where the
     * browser goes next (the provider's end-session URL). A client must not treat it as an
     * expired session: signing in again would sign the actor in as themselves.
     */
    public const ENDED_CODE = 'view_as_ended';

    public function __construct(
        /** The local account signed in: the person viewed as. */
        public string $user,
        /** Their provider subject. */
        public string $subject,
        public string $actorSubject,
        public string $actorName,
        /** The provider's opaque impersonation id. */
        public string $id,
        /** The deadline, Unix seconds. */
        public int $expiresAt,
        public string $reason,
        /** When the provider last confirmed it, Unix seconds. */
        public int $checkedAt,
    ) {}

    /** Whether this application accepts a provider-issued "view as" (`bherila-auth.impersonation.enabled`). */
    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.impersonation.enabled', false);
    }

    /** The impersonation of this request's session, or null for an ordinary session. */
    public static function current(Request $request): ?self
    {
        if (! $request->hasSession()) {
            return null;
        }

        return self::fromArray($request->session()->get(self::SESSION_KEY));
    }

    /** Whether the session carries an impersonation marker at all, well formed or not. */
    public static function present(Request $request): bool
    {
        return $request->hasSession() && $request->session()->has(self::SESSION_KEY);
    }

    /**
     * Who is really acting in this request, for an audit row the application writes itself:
     * null for an ordinary session. The package's own audit rows carry the same under
     * `metadata.impersonation`.
     *
     * @return array{actor_subject: string, actor_name: string, impersonation_id: string}|null
     */
    public static function actor(?Request $request = null): ?array
    {
        $request ??= self::request();
        if ($request === null) {
            return null;
        }
        $context = self::current($request);
        if ($context === null) {
            // Ended earlier in this request: the session is gone, but its sign-out row is not
            // written yet ({@see self::endingInThisRequest()}).
            $ending = $request->attributes->get(self::ENDING_ATTRIBUTE);

            return is_array($ending) ? $ending : null;
        }

        return [
            'actor_subject' => $context->actorSubject,
            'actor_name' => $context->actorName,
            'impersonation_id' => $context->id,
        ];
    }

    /**
     * Keep who was acting for the rest of this request, before the session that held it is
     * invalidated, so the audit rows written after (the sign-out row above all) still name them.
     */
    public static function endingInThisRequest(Request $request): void
    {
        $actor = self::actor($request);
        if ($actor !== null) {
            $request->attributes->set(self::ENDING_ATTRIBUTE, $actor);
        }
    }

    /**
     * What a "Viewing as" banner needs, to share with the page (Blade, Inertia, a view
     * composer); null for an ordinary session. The banner's "Stop viewing as" submits a form to
     * `sign_out_url` with `sign_out_method` and the CSRF token. `user_name` is the person viewed
     * as: the signed-in account's `users.name_attribute`, or null when it has none. `read_only`
     * says whether writes are refused (`impersonation.read_only`). The package's own Blade
     * banner is `bherila-auth::view-as-banner`.
     *
     * @param  string|null  $signOutUrl  where "Stop viewing as" posts; the route named
     *                                   `logout` when not given
     * @return array{actor_name: string, user_name: string|null, reason: string, expires_at: string, read_only: bool, sign_out_url: string, sign_out_method: 'POST'}|null
     *
     * @throws LogicException when no sign-out URL is given and no route is named `logout`
     */
    public static function banner(Request $request, ?string $signOutUrl = null): ?array
    {
        $context = self::current($request);
        if ($context === null) {
            return null;
        }
        if ($signOutUrl === null) {
            if (! Route::has('logout')) {
                throw new LogicException('Name the sign-out route `logout`, or pass its URL to ImpersonationContext::banner().');
            }
            $signOutUrl = route('logout', [], false);
        }

        $account = $request->user();
        $name = $account instanceof Authenticatable && (string) $account->getAuthIdentifier() === $context->user
            ? data_get($account, (string) config('bherila-auth.users.name_attribute', 'name'))
            : null;

        return [
            ...$context->toArray(),
            'user_name' => is_string($name) && trim($name) !== '' ? $name : null,
            'read_only' => (bool) config('bherila-auth.impersonation.read_only', true),
            'sign_out_url' => $signOutUrl,
            'sign_out_method' => 'POST',
        ];
    }

    /**
     * Refuse to create anything that signs in as the account (an API token, an OAuth
     * authorization, a passkey, a password, a password reset, a sign-in link) while this request
     * runs under a view-as, well formed or not, whatever `impersonation.read_only` says: the actor
     * may look, never leave with a way back in as the person.
     *
     * @throws HttpException (403)
     */
    public static function refuseCredentialIssuance(?Request $request = null): void
    {
        $request ??= self::request();
        if ($request !== null && self::present($request)) {
            throw new HttpException(403, __('Credentials cannot be created while viewing as another person.'));
        }
    }

    /**
     * Mark the session as running under `$claims` for `$account`. Call it before the guard's
     * `login()`, so the `Login` event's listeners see the marker.
     */
    public static function start(Request $request, Authenticatable $account, string $subject, ImpersonationClaims $claims): self
    {
        $context = new self(
            user: (string) $account->getAuthIdentifier(),
            subject: $subject,
            actorSubject: $claims->actorSubject,
            actorName: $claims->actorName,
            id: $claims->id,
            expiresAt: $claims->expiresAt,
            reason: $claims->reason,
            checkedAt: CarbonImmutable::now()->getTimestamp(),
        );
        $request->session()->put(self::SESSION_KEY, $context->toSession());

        return $context;
    }

    /** The same impersonation, confirmed by the provider now, with its deadline as it reported it. */
    public function confirmed(Request $request, int $expiresAt): self
    {
        $context = new self($this->user, $this->subject, $this->actorSubject, $this->actorName, $this->id,
            min($this->expiresAt, $expiresAt), $this->reason, CarbonImmutable::now()->getTimestamp());
        $request->session()->put(self::SESSION_KEY, $context->toSession());

        return $context;
    }

    public function expired(?int $now = null): bool
    {
        return $this->expiresAt <= ($now ?? CarbonImmutable::now()->getTimestamp());
    }

    /**
     * End this view-as in this browser: "Stop viewing as", an idle timeout, anything else that
     * ends it here. Signs out this device only (the account holder's remembered logins elsewhere
     * stay valid), invalidates the session and keeps who was acting for the audit rows written
     * after it ({@see self::actor()}). Send the browser to {@see exitUrl()} next.
     *
     * The guard must support logoutCurrentDevice(), as Laravel's SessionGuard does.
     */
    public function end(Request $request, StatefulGuard $guard): void
    {
        self::endingInThisRequest($request);
        $guard->logoutCurrentDevice();
        $request->session()->invalidate();
        $request->session()->regenerateToken();
    }

    /**
     * Where to send the browser once {@see end()} has run: the provider's end-session endpoint
     * ({@see endSessionUrl()}) when the OAuth client is configured, `$fallback` otherwise.
     * Never the provider's ordinary sign-out, which would end the actor's own provider session.
     */
    public function exitUrl(string $fallback): string
    {
        return OAuthClient::isConfigured() ? $this->endSessionUrl(app(OAuthClient::class)) : $fallback;
    }

    /**
     * Where "Stop viewing as" goes once the session here has ended: the provider's end-session
     * endpoint, which ends the impersonation without signing the actor out of the provider and
     * returns them to the directory.
     */
    public function endSessionUrl(OAuthClient $oauth): string
    {
        $url = $oauth->endSessionUrl(url('/'));
        $base = strtok($url, '?');
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        unset($query['post_logout_redirect_uri']);

        return $base.'?'.http_build_query([...$query, ImpersonationLaunch::PARAMETER => $this->id]);
    }

    /**
     * For a banner: who is viewing, why, and until when (RFC 3339 UTC).
     *
     * @return array{actor_name: string, reason: string, expires_at: string}
     */
    public function toArray(): array
    {
        return [
            'actor_name' => $this->actorName,
            'reason' => $this->reason,
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', $this->expiresAt),
        ];
    }

    /** @return array<string, string|int> */
    private function toSession(): array
    {
        return [
            'user' => $this->user,
            'subject' => $this->subject,
            'actor_subject' => $this->actorSubject,
            'actor_name' => $this->actorName,
            'id' => $this->id,
            'expires_at' => $this->expiresAt,
            'reason' => $this->reason,
            'checked_at' => $this->checkedAt,
        ];
    }

    private static function fromArray(mixed $data): ?self
    {
        if (! is_array($data)) {
            return null;
        }
        foreach (['user', 'subject', 'actor_subject', 'actor_name', 'id', 'reason'] as $key) {
            if (! is_string($data[$key] ?? null)) {
                return null;
            }
        }
        if (! is_int($data['expires_at'] ?? null) || ! is_int($data['checked_at'] ?? null)) {
            return null;
        }

        return new self($data['user'], $data['subject'], $data['actor_subject'], $data['actor_name'], $data['id'],
            $data['expires_at'], $data['reason'], $data['checked_at']);
    }

    private static function request(): ?Request
    {
        $request = app()->bound('request') ? app('request') : null;

        return $request instanceof Request ? $request : null;
    }
}
