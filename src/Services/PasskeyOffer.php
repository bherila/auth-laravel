<?php

namespace BWH\Auth\Services;

use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Models\PasskeyCredential;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Uri\WhatWg\Url;

/**
 * Offers a first passkey to someone who has just replaced a forgotten password, on their way to
 * where the sign-in leads (`bherila-auth.passkeys.offer_after_password_reset`, off by default;
 * README, "Offering a passkey after a reset").
 *
 * The reset is remembered in the session that made it. The sign-in that follows, straight away or
 * once the person has entered their second factor, is then sent through the page. The reset alone
 * never signs anyone in here, so an application that asks for a second factor keeps asking for it.
 *
 * The page only offers: the passkey routes keep every check of their own.
 */
final readonly class PasskeyOffer
{
    /**
     * `{account: string, at: int, continue?: string}`: the account whose password this session
     * reset, when, and, once it has signed in, where it was going.
     */
    public const string SESSION_KEY = 'bherila_auth.passkey_offer';

    public const string ROUTE = 'bherila-auth.passkeys.offer';

    public function __construct(private AuthUserPolicy $users, private LocalCredentialPolicy $localCredentials) {}

    public static function enabled(): bool
    {
        return (bool) config('bherila-auth.passkeys.offer_after_password_reset', false)
            && (bool) config('bherila-auth.routes.enabled', true)
            && (bool) config('bherila-auth.routes.passkeys', true);
    }

    /** This session has just replaced the account's forgotten password. */
    public function passwordWasReset(Request $request, Authenticatable $user): void
    {
        if (self::enabled()) {
            $request->session()->put(self::SESSION_KEY, [
                'account' => (string) $user->getAuthIdentifier(),
                'at' => Carbon::now()->getTimestamp(),
            ]);
        }
    }

    /**
     * Where to send someone who has just signed in: the offer, when this session reset their
     * password a moment ago and they have no passkey; otherwise `$destination`, unchanged.
     *
     * The package calls it after a reset that signs in and after its emailed second factor. An
     * application that finishes a sign-in itself calls it once every factor has been checked.
     * `$destination` must be one the application chose or validated.
     */
    public function afterSignIn(Request $request, Authenticatable $user, string $destination): string
    {
        $reset = $this->reset($request, $user);
        if ($reset === null || isset($reset['continue'])) {
            return $destination;
        }

        if (! $this->recent($reset['at']) || ! $this->eligible($request, $user)) {
            $request->session()->forget(self::SESSION_KEY);

            return $destination;
        }

        // This session chose the account's password itself, within the time a confirmation lasts,
        // so asking for it again would prove nothing more.
        RequirePasswordConfirmation::recordPasswordConfirmation($request, $user);
        $request->session()->put(self::SESSION_KEY, [...$reset, 'continue' => $this->continuation($destination)]);

        return route(self::ROUTE);
    }

    /** Whether the page has something to offer: this account may add a first passkey now. */
    public function open(Request $request, Authenticatable $user): bool
    {
        $reset = $this->reset($request, $user);

        return isset($reset['continue'])
            && $this->recent($reset['at'])
            && $this->eligible($request, $user)
            && (! (bool) config('bherila-auth.passkeys.require_password_confirmation', true) || RequirePasswordConfirmation::confirmed($request));
    }

    /** Where the person was going when they were sent to the page. */
    public function destination(Request $request, Authenticatable $user): string
    {
        return $this->reset($request, $user)['continue'] ?? $this->continuation();
    }

    private function recent(int $resetAt): bool
    {
        return Carbon::now()->getTimestamp() - $resetAt < RequirePasswordConfirmation::timeout();
    }

    // A guest visit can leave the offer itself in url.intended. Neither a query string
    // nor a trailing slash changes which page Laravel serves. A forced HTTPS scheme
    // can also differ from the one recorded before sign-in.
    private function continuation(?string $destination = null): string
    {
        $offer = new Url(route(self::ROUTE));
        $fallback = (string) config('bherila-auth.password_resets.redirect_after_reset', '/');
        foreach ([$destination, $fallback] as $path) {
            if ($path === null) {
                continue;
            }

            $url = url($path);
            $target = Url::parse($url, $offer);
            if ($target !== null && ($target->getAsciiHost() !== $offer->getAsciiHost()
                || $target->getPort() !== $offer->getPort()
                || rtrim(rawurldecode($target->getPath()), '/') !== rawurldecode($offer->getPath()))) {
                return $url;
            }
        }

        return url('/');
    }

    private function eligible(Request $request, Authenticatable $user): bool
    {
        try {
            return $this->users->canPasskeyLogin($user, $request)
                && $this->localCredentials->mayUseLocalCredentials($user, $request)
                && ! PasskeyCredential::query()->where('user_id', $user->getAuthIdentifier())->exists();
        } catch (QueryException $exception) {
            // The person is signed in with their new password; an offer must not undo that.
            report($exception);

            return false;
        }
    }

    /** @return array{account: string, at: int, continue?: string}|null */
    private function reset(Request $request, Authenticatable $user): ?array
    {
        $reset = self::enabled() && $request->hasSession() ? $request->session()->get(self::SESSION_KEY) : null;

        return is_array($reset)
            && ($reset['account'] ?? null) === (string) $user->getAuthIdentifier()
            && is_int($reset['at'] ?? null) ? $reset : null;
    }
}
