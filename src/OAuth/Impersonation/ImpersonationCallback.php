<?php

namespace BWH\Auth\OAuth\Impersonation;

use BWH\Auth\OAuth\OAuthClient;
use BWH\Auth\OAuth\OAuthIdentity;

/**
 * The impersonation claims of the identity response this request's sign-in read
 * ({@see OAuthClient::identityFromCallback()}), for the sign-in to decide on.
 *
 * Scoped to the request: kept out of {@see OAuthIdentity} so an application
 * reading identities never mistakes a view-as sign-in for the person's own.
 */
final class ImpersonationCallback
{
    private ?ImpersonationClaims $claims = null;

    /**
     * Record what the sign-in provider's identity response said; null for any other server.
     *
     * An application that has not turned the feature on never accepts one, whichever controller
     * signs people in: the sign-in stops here, before any account is touched.
     */
    public function capture(mixed $identityResponse): void
    {
        $claims = ImpersonationClaims::fromIdentityResponse($identityResponse);
        abort_if($claims !== null && ! ImpersonationContext::enabled(), 403,
            __('Viewing as another person is not enabled for this application.'));
        $this->claims = $claims;
    }

    /** Read once: the claims of the last identity response, then nothing. */
    public function pull(): ?ImpersonationClaims
    {
        $claims = $this->claims;
        $this->claims = null;

        return $claims;
    }
}
