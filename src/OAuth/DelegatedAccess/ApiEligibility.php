<?php

namespace BWH\Auth\OAuth\DelegatedAccess;

/**
 * Whether a person may use one of this application's provider-issued APIs, decided by the application.
 *
 * The provider asks through the delegated access endpoint before it issues or refreshes a token. When
 * a token is used, this handler is asked only with `provider_api.check_eligibility`, which is off by
 * default: turn it on where personal tokens are accepted, because they are never refreshed. Binding an
 * implementation is separate from {@see ApplicationAccessAdapter}: either works without the other.
 *
 * Asking is a read. It must never create, bind or update an account: a subject with none is
 * `not_provisioned`. Answer from current local state, and quickly: token refreshes wait for it.
 *
 * The endpoint refuses an `api` other than `provider_api.catalog.api` and a `resource` that is not in
 * `oauth_server.resources` before asking. Where either is not configured, throw for one this
 * application does not serve.
 */
interface ApiEligibility
{
    /**
     * @param  string  $subject  the person's provider subject, resolved as sign-in resolves it
     *                           ({@see DelegatedAccessSettings::bindingIssuer()}), never by address
     * @param  string  $api  the API's key in the provider's catalog
     * @param  string  $resource  the protected resource's identifier
     * @param  non-empty-list<string>  $scopes  the scopes asked about
     */
    public function answer(string $subject, string $api, string $resource, array $scopes): ApiEligibilityAnswer;
}
