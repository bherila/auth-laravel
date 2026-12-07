<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\SignInLinkAuditLogger;
use BWH\Auth\Events\SignInLinkUsed;
use BWH\Auth\Models\SignInLink;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\SignInLinks\SignInLinkSession;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use LogicException;
use Symfony\Component\HttpFoundation\Response;

/**
 * The page a break-glass sign-in link opens, and the form on it that spends the link.
 *
 * The GET page is side-effect-free, so a link scanner or chat previewer that fetches the URL
 * spends nothing. It answers an unknown, expired, used or revoked link with one generic page.
 * The POST spends the link with one conditional update before anything else, so a link is
 * spent whether or not the sign-in then completes, and of two submissions only one wins.
 */
class SignInLinkController extends Controller
{
    private const string UNAVAILABLE = "This link can't be used.";

    public function __construct(
        private readonly SignInLinks $links,
        private readonly AuthUserPolicy $userPolicy,
        private readonly AuthAuditLogger $auditLogger,
    ) {}

    public function show(Request $request, string $token): Response
    {
        $link = $this->links->find($token);
        $user = $link !== null && $link->isUsable() ? $this->account($link) : null;

        if ($user === null) {
            return $this->unavailable($request);
        }

        if ($request->expectsJson()) {
            return $this->private(new JsonResponse(['success' => true]));
        }

        return $this->private(response()->view('bherila-auth::sign-in-link-confirm', [
            'userEmail' => $this->maskEmail((string) data_get($user, config('bherila-auth.users.email_attribute', 'email'), '')),
            'expiresAt' => $link->expires_at,
            'submitRoute' => route(SignInLinks::ROUTE_CONSUME, ['token' => $token]),
        ]));
    }

    public function consume(Request $request, string $token): Response
    {
        $link = $this->links->consume($token, $request);

        if ($link === null) {
            $known = $this->links->find($token);

            return $this->reject($request, $known, $known?->unusableReason() ?? 'unknown');
        }

        $user = $this->account($link);
        if ($user === null) {
            return $this->reject($request, $link, 'missing_account');
        }

        // The link is spent either way: an account refused now cannot use it once its state
        // changes back.
        if (! $this->userPolicy->canLogin($user, $request)) {
            return $this->reject($request, $link, 'refused', $user);
        }

        $guard = $this->guard();

        // A fresh session: nothing from an earlier sign-in in this browser (a provider
        // baseline, an authentication context, an intended URL) carries into this one.
        $request->session()->invalidate();
        $guard->login($user);
        $request->session()->regenerate();
        SignInLinkSession::mark($request, $guard, $user, $link);

        if ($this->auditLogger instanceof SignInLinkAuditLogger) {
            $this->auditLogger->signInLinkUsed($request, $user, $link);
        }
        Log::warning('Break-glass sign-in link used.', [
            'link_id' => $link->getKey(),
            'user_id' => $link->user_id,
            'ip' => $link->used_ip,
        ]);
        event(new SignInLinkUsed($user, $link));

        $redirect = $this->redirectTo($request, $user);

        if ($request->expectsJson()) {
            return $this->private(new JsonResponse(['success' => true, 'redirect' => $redirect]));
        }

        return $this->private(redirect()->to($redirect));
    }

    private function reject(Request $request, ?SignInLink $link, string $reason, ?Authenticatable $user = null): Response
    {
        $user ??= $link !== null ? $this->account($link) : null;

        if ($this->auditLogger instanceof SignInLinkAuditLogger) {
            $this->auditLogger->signInLinkRejected($request, $user, $link, $reason);
        }
        Log::notice('Break-glass sign-in link rejected.', [
            'reason' => $reason,
            'link_id' => $link?->getKey(),
        ]);

        return $this->unavailable($request);
    }

    /** One answer for every link that cannot be used, so the page says nothing about why. */
    private function unavailable(Request $request): Response
    {
        if ($request->expectsJson()) {
            return $this->private(new JsonResponse(['success' => false, 'message' => self::UNAVAILABLE], 404));
        }

        return $this->private(response()->view('bherila-auth::sign-in-link-unavailable', [
            'message' => self::UNAVAILABLE,
        ], 404));
    }

    /** The account a link names, through the guard's own user provider. */
    private function account(SignInLink $link): ?Authenticatable
    {
        return $this->guard()->getProvider()->retrieveById($link->user_id);
    }

    /** @return StatefulGuard&SessionGuard */
    private function guard(): StatefulGuard
    {
        $guard = Auth::guard(config('bherila-auth.sign_in_links.guard'));
        if (! $guard instanceof SessionGuard) {
            throw new LogicException('bherila-auth.sign_in_links.guard must name a session guard.');
        }

        return $guard;
    }

    private function redirectTo(Request $request, Authenticatable $user): string
    {
        $configured = config('bherila-auth.sign_in_links.redirect');

        return is_string($configured) && trim($configured) !== ''
            ? $configured
            : $this->userPolicy->redirectAfterLogin($user, $request);
    }

    /**
     * Never cached, and never sent on as a referrer: the page's own URL carries the secret.
     */
    private function private(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'private, no-store');
        $response->headers->set('Referrer-Policy', 'no-referrer');

        return $response;
    }

    private function maskEmail(string $email): string
    {
        if (! str_contains($email, '@')) {
            return $email;
        }

        [$local, $domain] = explode('@', $email, 2);

        return mb_substr($local, 0, 1).str_repeat('*', max(mb_strlen($local) - 1, 1)).'@'.$domain;
    }
}
