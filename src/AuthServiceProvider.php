<?php

namespace BWH\Auth;

use BWH\Auth\Console\AnonymizeAuthAuditLogCommand;
use BWH\Auth\Console\ApiCatalogCommand;
use BWH\Auth\Console\BindOAuthSubjectCommand;
use BWH\Auth\Console\CheckCloudflareRangesCommand;
use BWH\Auth\Console\ConsumeIdentityMergesCommand;
use BWH\Auth\Console\ConsumeIdentityTombstonesCommand;
use BWH\Auth\Console\ForgetClientMetadataDocumentCommand;
use BWH\Auth\Console\ProviderIdentityCutoverCommand;
use BWH\Auth\Console\ProviderStatusCheckCommand;
use BWH\Auth\Console\PruneAuthAuditLogCommand;
use BWH\Auth\Console\PruneDelegatedAccessNoncesCommand;
use BWH\Auth\Console\PruneDynamicClientsCommand;
use BWH\Auth\Console\PruneRefreshTokenFamiliesCommand;
use BWH\Auth\Console\PublishIconCommand;
use BWH\Auth\Console\SignInLinkCommand;
use BWH\Auth\Console\VerifyApiCatalogCommand;
use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Contracts\LoginThrottle;
use BWH\Auth\Http\Controllers\ConsentChoiceAuthorizationController;
use BWH\Auth\Http\Middleware\AppendOAuthAuthorizationResponseIssuer;
use BWH\Auth\Http\Middleware\ApplyConsentChoice;
use BWH\Auth\Http\Middleware\CaptureOAuthRevocationContext;
use BWH\Auth\Http\Middleware\EndExpiredSignInLinkSessions;
use BWH\Auth\Http\Middleware\EnforceImpersonation;
use BWH\Auth\Http\Middleware\EnforceOAuthPkce;
use BWH\Auth\Http\Middleware\EnforceOAuthResourceIndicator;
use BWH\Auth\Http\Middleware\EnsureOAuthServerEnabled;
use BWH\Auth\Http\Middleware\ExpectOAuthResource;
use BWH\Auth\Http\Middleware\IgnoreTransientTokenCookies;
use BWH\Auth\Http\Middleware\NotImpersonating;
use BWH\Auth\Http\Middleware\OAuthEndpointCors;
use BWH\Auth\Http\Middleware\RefuseTransientTokens;
use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Http\Middleware\ResolveOAuthClientMetadataDocument;
use BWH\Auth\Http\Middleware\TrustConnectingEdge;
use BWH\Auth\Http\TrustedProxies;
use BWH\Auth\OAuth\Api\ProviderApiGuard;
use BWH\Auth\OAuth\ConfiguredIdentityNamespaceResolver;
use BWH\Auth\OAuth\Credentials\ConfiguredGrantableScopes;
use BWH\Auth\OAuth\Credentials\CredentialOwnerResolver;
use BWH\Auth\OAuth\Credentials\GrantableScopes;
use BWH\Auth\OAuth\Credentials\ScopePresentation;
use BWH\Auth\OAuth\Credentials\UngroupedScopePresentation;
use BWH\Auth\OAuth\Credentials\UserIsCredentialOwner;
use BWH\Auth\OAuth\DelegatedAccess\ApiEligibility;
use BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter;
use BWH\Auth\OAuth\DelegatedAccess\DatabaseNonceStore;
use BWH\Auth\OAuth\DelegatedAccess\DatabaseReceiptStore;
use BWH\Auth\OAuth\DelegatedAccess\NonceStore;
use BWH\Auth\OAuth\IdentityNamespaceResolver;
use BWH\Auth\OAuth\Impersonation\ImpersonationCallback;
use BWH\Auth\OAuth\Impersonation\ImpersonationContext;
use BWH\Auth\OAuth\Introspection\OAuthIntrospectionValidationContext;
use BWH\Auth\OAuth\Introspection\OAuthTokenIntrospector;
use BWH\Auth\OAuth\Introspection\RemoteOAuthTokenIntrospector;
use BWH\Auth\OAuth\Invitations\ApplicationInvitationClient;
use BWH\Auth\OAuth\Invitations\ApplicationInvitations;
use BWH\Auth\OAuth\Invitations\ApplicationInviteAllowances;
use BWH\Auth\OAuth\Invitations\ApplicationInviteCodes;
use BWH\Auth\OAuth\Invitations\ApplicationInviteLinks;
use BWH\Auth\OAuth\Invitations\ReservedInviteCodes;
use BWH\Auth\OAuth\Login\SubjectBoundAccounts;
use BWH\Auth\OAuth\Server\AgentOAuthServer;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentClients;
use BWH\Auth\OAuth\Server\ClientMetadata\ClientMetadataDocumentTransport;
use BWH\Auth\OAuth\Server\ClientMetadata\CurlClientMetadataDocumentTransport;
use BWH\Auth\OAuth\Server\ClientMetadata\DnsHostResolver;
use BWH\Auth\OAuth\Server\ClientMetadata\HostResolver;
use BWH\Auth\OAuth\Server\ConsentChoices;
use BWH\Auth\OAuth\Server\CredentialLineages;
use BWH\Auth\OAuth\Server\GrantedScopeTokenResponse;
use BWH\Auth\OAuth\Server\RefreshTokenFamilies;
use BWH\Auth\OAuth\Server\ResourceAccessToken;
use BWH\Auth\OAuth\Server\ResourceAccessTokenRepository;
use BWH\Auth\OAuth\Server\ResourceAuthCodeRepository;
use BWH\Auth\OAuth\Server\ResourceClient;
use BWH\Auth\OAuth\Server\ResourceRefreshTokenRepository;
use BWH\Auth\OAuth\Session\AdoptRememberedProviderLogin;
use BWH\Auth\OAuth\Session\ColumnProviderBindingResolver;
use BWH\Auth\OAuth\Session\ProviderBindingResolver;
use BWH\Auth\OAuth\Session\ProviderIdentityEnforcement;
use BWH\Auth\OAuth\Session\RememberedProviderLogins;
use BWH\Auth\Services\AuthAuditLogLoginThrottle;
use BWH\Auth\Services\ConfiguredLocalCredentialPolicy;
use BWH\Auth\Services\DatabaseAuthAuditLogger;
use BWH\Auth\Services\DefaultAuthUserPolicy;
use BWH\Auth\Services\NullAuthAuditLogger;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\SignInLinks\SignInLinkSession;
use BWH\Auth\Support\RateLimits;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Foundation\CachesConfiguration;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Laravel\Passport\Bridge\AccessTokenRepository as PassportAccessTokenRepository;
use Laravel\Passport\Bridge\AuthCodeRepository as PassportAuthCodeRepository;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Client as PassportClient;
use Laravel\Passport\Http\Controllers\AuthorizationController;
use Laravel\Passport\Passport;

class AuthServiceProvider extends ServiceProvider
{
    /**
     * Passport's session routes that read, authorize, mint or manage a person's OAuth
     * credentials: refused to a session viewing as someone. Denying an authorization stays open.
     */
    private const PASSPORT_ROUTES_REFUSED_WHILE_IMPERSONATING = [
        'passport.authorizations.authorize',
        'passport.authorizations.approve',
        'passport.device',
        'passport.device.authorizations.authorize',
        'passport.device.authorizations.approve',
        'passport.token.refresh',
        'passport.tokens.index',
        'passport.tokens.destroy',
        'passport.clients.index',
        'passport.clients.store',
        'passport.clients.update',
        'passport.clients.destroy',
        'passport.personal.tokens.index',
        'passport.personal.tokens.store',
        'passport.personal.tokens.destroy',
    ];

    public function register(): void
    {
        $this->app->bindIf(IdentityNamespaceResolver::class, ConfiguredIdentityNamespaceResolver::class);
        $this->app->bindIf(CredentialOwnerResolver::class, UserIsCredentialOwner::class);
        $this->app->bindIf(GrantableScopes::class, ConfiguredGrantableScopes::class);
        $this->app->bindIf(ScopePresentation::class, UngroupedScopePresentation::class);
        $this->app->bindIf(ProviderBindingResolver::class, ColumnProviderBindingResolver::class);
        $this->mergeConfigRecursivelyFrom(__DIR__.'/../config/bherila-auth.php', 'bherila-auth');
        if ($this->oauthServerEnabled() && AgentOAuthServer::active()) {
            // Before any provider boots, so Passport never registers device routes.
            AgentOAuthServer::configurePassportEarly();
        }

        $this->app->bind(AuthUserPolicy::class, DefaultAuthUserPolicy::class);
        $this->app->bindIf(LocalCredentialPolicy::class, ConfiguredLocalCredentialPolicy::class);
        $this->app->singletonIf(SubjectBoundAccounts::class);
        $this->app->bind(AuthAuditLogger::class, function ($app) {
            return config('bherila-auth.audit.driver') === 'database'
                ? $app->make(DatabaseAuthAuditLogger::class)
                : $app->make(NullAuthAuditLogger::class);
        });
        $this->app->bind(LoginThrottle::class, AuthAuditLogLoginThrottle::class);
        $this->app->scoped(OAuthIntrospectionValidationContext::class);
        $this->app->scoped(ImpersonationCallback::class);
        $this->app->bind(OAuthTokenIntrospector::class, RemoteOAuthTokenIntrospector::class);
        $this->app->bindIf(NonceStore::class, fn ($app): NonceStore => new DatabaseNonceStore(
            $app['db']->connection(config('bherila-auth.delegated_access.nonce_connection')),
        ));
        $this->app->bindIf(DatabaseReceiptStore::class, fn ($app): DatabaseReceiptStore => new DatabaseReceiptStore(
            $app['db']->connection(config('bherila-auth.delegated_access.receipt_connection')),
        ));

        // One client class for invitations, invite codes, links and allowances; the token is shared through the cache.
        $this->app->singletonIf(ApplicationInvitations::class, ApplicationInvitationClient::class);
        $this->app->singletonIf(ApplicationInviteCodes::class, ApplicationInvitationClient::class);
        $this->app->singletonIf(ReservedInviteCodes::class, ApplicationInvitationClient::class);
        $this->app->singletonIf(ApplicationInviteLinks::class, ApplicationInvitationClient::class);
        $this->app->singletonIf(ApplicationInviteAllowances::class, ApplicationInvitationClient::class);

        $this->app->singleton(CredentialLineages::class);
        // Caches the recorded cutover for a minute per process; see ProviderIdentityEnforcement.
        $this->app->singleton(ProviderIdentityEnforcement::class);
        $this->app->singleton(RememberedProviderLogins::class);

        // Client ID Metadata Documents: the resolver and transport are replaceable, so an
        // application can route lookups through its own resolver or egress policy.
        $this->app->bindIf(HostResolver::class, DnsHostResolver::class);
        $this->app->bindIf(ClientMetadataDocumentTransport::class, static fn (): ClientMetadataDocumentTransport => new CurlClientMetadataDocumentTransport(
            (string) config('bherila-auth.oauth_server.client_metadata_documents.user_agent', 'bherila-auth-client-metadata/1'),
        ));
        $this->app->singleton(ClientMetadataDocumentClients::class);

        $this->registerOAuthServerBindings();
    }

    public function boot(): void
    {
        // Again at boot for deferred configuration; this provider boots before
        // Passport's, which reads the flag when it loads its routes.
        if ($this->oauthServerEnabled() && AgentOAuthServer::active()) {
            AgentOAuthServer::configurePassportEarly();
        }

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'bherila-auth');
        // Keyed by the English sentence. An application's own translation of one wins.
        $this->loadJsonTranslationsFrom(__DIR__.'/../resources/lang');

        // Before the routes that name them. A limiter the application already defined is kept.
        RateLimits::register();

        $this->registerProviderApiGuard();

        // A session restored from a remember-me cookie adopts the provider baseline recorded for
        // its token, so provider lifecycle enforcement checks it rather than ending it at once.
        Event::listen(Login::class,
            AdoptRememberedProviderLogin::class);

        // Only a sign-in through a break-glass link may carry its session marker: any other
        // sign-in on the session drops it (the link's own sign-in sets it afterwards).
        Event::listen(Login::class,
            static function (Login $event): void {
                $guard = Auth::guard($event->guard);
                if ($guard instanceof SessionGuard) {
                    SignInLinkSession::forget($guard->getSession());
                }
            });

        // A password or passkey confirmation belongs to the account that made it: a sign-in as
        // another account, or to a session that did not record whose they were, drops them.
        Event::listen(Login::class,
            static function (Login $event): void {
                $guard = Auth::guard($event->guard);
                if ($guard instanceof SessionGuard) {
                    RequirePasswordConfirmation::adoptSignIn($guard->getSession(), $event->user);
                }
            });

        $this->publishes([
            __DIR__.'/../config/bherila-auth.php' => config_path('bherila-auth.php'),
        ], 'bherila-auth-config');

        $this->publishes([
            __DIR__.'/../database/migrations' => database_path('migrations'),
        ], 'bherila-auth-migrations');

        $this->publishes([
            __DIR__.'/../database/delegated-access-migrations' => database_path('migrations'),
        ], 'bherila-auth-delegated-access-migrations');

        $this->publishes([
            __DIR__.'/../database/identity-tombstone-migrations' => database_path('migrations'),
        ], 'bherila-auth-identity-tombstone-migrations');

        $this->publishes([
            __DIR__.'/../database/oauth-identity-migrations/add_oauth_identity_to_users_table.php.stub' => database_path('migrations/'.date('Y_m_d_His').'_add_oauth_identity_to_users_table.php'),
        ], 'bherila-auth-oauth-identity-migration');

        $this->publishes([
            __DIR__.'/../resources/views' => resource_path('views/vendor/bherila-auth'),
        ], 'bherila-auth-views');

        if (config('bherila-auth.routes.enabled', true) && config('bherila-auth.routes.passkeys', true)) {
            Route::prefix(config('bherila-auth.routes.prefix', 'api'))
                ->middleware(config('bherila-auth.routes.middleware', ['web']))
                ->group(__DIR__.'/../routes/passkeys.php');
        }

        if (config('bherila-auth.routes.enabled', true) && $this->shouldLoadAuthRoutes()) {
            Route::prefix(config('bherila-auth.routes.prefix', 'api'))
                ->middleware(config('bherila-auth.routes.middleware', ['web']))
                ->group(__DIR__.'/../routes/auth.php');
        }

        if (config('bherila-auth.routes.enabled', true) && SignInLinks::enabled()) {
            Route::prefix(config('bherila-auth.routes.prefix', 'api'))
                ->middleware(config('bherila-auth.routes.middleware', ['web']))
                ->group(__DIR__.'/../routes/sign-in-links.php');
        }

        // Whether or not the feature is on: turning it off must end the break-glass sessions that
        // already exist. A session without the marker passes straight through.
        $this->registerSignInLinkSessionMiddleware();
        // Likewise for a provider-issued "view as": turning it off ends the sessions under one.
        $this->registerImpersonationMiddleware();
        $this->registerImpersonationGuards();

        if (config('bherila-auth.audit.routes_enabled', false)) {
            Route::prefix(config('bherila-auth.routes.prefix', 'api'))
                ->middleware(config('bherila-auth.routes.middleware', ['web']))
                ->group(__DIR__.'/../routes/audit.php');
        }

        if (config('bherila-auth.oauth_server.credentials.enabled', false)) {
            Route::prefix((string) config('bherila-auth.oauth_server.credentials.prefix', 'account/api-credentials'))
                ->middleware(config('bherila-auth.oauth_server.credentials.middleware', ['web', 'auth']))
                ->group(__DIR__.'/../routes/credentials.php');
        }

        // Binding either handler is the opt-in: an application with neither has nothing to answer with.
        if ($this->app->bound(ApplicationAccessAdapter::class) || $this->app->bound(ApiEligibility::class)) {
            Route::group([], __DIR__.'/../routes/delegated-access.php');
        }

        if ($this->app->runningInConsole()) {
            $this->commands([AnonymizeAuthAuditLogCommand::class, PruneAuthAuditLogCommand::class, PruneDelegatedAccessNoncesCommand::class, CheckCloudflareRangesCommand::class, PruneDynamicClientsCommand::class, PruneRefreshTokenFamiliesCommand::class, ForgetClientMetadataDocumentCommand::class]);
        }

        // Registered whether or not a handler is bound, so a scheduled run without one
        // reports the missing handler rather than an unknown command.
        if ($this->app->runningInConsole()) {
            $this->commands([ConsumeIdentityTombstonesCommand::class, ConsumeIdentityMergesCommand::class, BindOAuthSubjectCommand::class, ProviderIdentityCutoverCommand::class, SignInLinkCommand::class, ProviderStatusCheckCommand::class, PublishIconCommand::class, ApiCatalogCommand::class, VerifyApiCatalogCommand::class]);
        }

        // Opt-in: an application that manages trusted proxies itself, or has no
        // proxy in front, leaves this off and nothing changes.
        if ((bool) config('bherila-auth.trusted_proxies.apply', false)) {
            TrustedProxies::apply();

            // Directly after Laravel's TrustProxies: per request, only the Cloudflare edge that
            // connected is a proxy, not every address in its ranges. Nothing may run between the
            // two, because a request remembers the client address it first worked out.
            $kernel = $this->app->make(Kernel::class);
            if (method_exists($kernel, 'getGlobalMiddleware') && method_exists($kernel, 'setGlobalMiddleware')) {
                $kernel->setGlobalMiddleware(TrustConnectingEdge::placedIn($kernel->getGlobalMiddleware()));
            }
        }

        // Testbench and applications with deferred configuration can apply the
        // opt-in setting after provider registration but before provider boot.
        $this->registerOAuthServerBindings(preserveExisting: true);
        if ($this->oauthServerEnabled() && class_exists(Passport::class)) {
            Passport::useAccessTokenEntity(ResourceAccessToken::class);
            if (Passport::clientModel() === PassportClient::class) {
                Passport::useClientModel(ResourceClient::class);
            }
            if (AgentOAuthServer::active()) {
                AgentOAuthServer::configurePassport();
            }
        }

        // Follows the profile, not the issuance switch: turning issuance off must not reopen
        // the cookie path for credentials that already exist.
        if (AgentOAuthServer::active()) {
            $kernel = $this->app->make(Kernel::class);
            if (method_exists($kernel, 'prependMiddleware')) {
                $kernel->prependMiddleware(IgnoreTransientTokenCookies::class);
            }
            $this->app->booted(function (): void {
                Route::getRoutes()->getByName('passport.token.refresh')?->middleware(
                    RefuseTransientTokens::class,
                );
            });
        }

        if (CredentialLineages::enabled() && class_exists(Passport::class)) {
            $this->app->booted(function (): void {
                foreach (['passport.token', 'passport.authorizations.authorize', 'passport.authorizations.approve', 'passport.personal.tokens.store'] as $routeName) {
                    $route = Route::getRoutes()->getByName($routeName);
                    if ($route !== null) {
                        $route->setAction(array_replace($route->getAction(), ['middleware' => [
                            CaptureOAuthRevocationContext::class,
                            ...$route->middleware(),
                        ]]));
                    }
                }
            });
        }

        // On the authorization and token routes, ahead of the PKCE and resource middleware so a URL
        // client ID reaches them as the Passport client it maps to, but inside the endpoint CORS
        // middleware so a refusal still carries its CORS headers. Installed whenever the server is
        // on, not only with the feature: turning it off must also stop a recorded client that
        // presents its Passport key. Without such a client it passes requests through.
        if ($this->oauthServerEnabled() && class_exists(Passport::class)) {
            $this->app->booted(function (): void {
                foreach (['passport.authorizations.authorize', 'passport.token'] as $routeName) {
                    $route = Route::getRoutes()->getByName($routeName);
                    if ($route !== null && ! in_array(ResolveOAuthClientMetadataDocument::class, $route->middleware(), true)) {
                        $route->setAction(array_replace($route->getAction(), [
                            'middleware' => self::withClientMetadataDocumentResolution($route->middleware()),
                        ]));
                    }
                }
            });
        }

        // The middleware is there while `consent.choose_access` is off too, so that a choice made on a
        // page shown before it was turned off is refused rather than ignored.
        if ($this->oauthServerEnabled() && class_exists(Passport::class)) {
            if (ConsentChoices::enabled()) {
                if (Passport::$authorizationServerResponseType === null) {
                    Passport::useAuthorizationServerResponseType(new GrantedScopeTokenResponse);
                }
                $this->app->bindIf(AuthorizationController::class, ConsentChoiceAuthorizationController::class);
                // As Passport does for its own controller.
                $this->app->when(ConsentChoiceAuthorizationController::class)->needs(StatefulGuard::class)
                    ->give(static fn (): Guard => Auth::guard(config('passport.guard')));
            }
            $this->app->booted(function (): void {
                Route::getRoutes()->getByName('passport.authorizations.approve')?->middleware(ApplyConsentChoice::class);
            });
        }

        if ($this->oauthServerEnabled()
            && config('bherila-auth.oauth_server.authorization_response_issuer.enabled', false)) {
            $this->app->booted(function (): void {
                foreach ([
                    'passport.authorizations.authorize',
                    'passport.authorizations.approve',
                    'passport.authorizations.deny',
                ] as $routeName) {
                    Route::getRoutes()->getByName($routeName)?->middleware(
                        AppendOAuthAuthorizationResponseIssuer::class,
                    );
                }
            });
        }
    }

    /**
     * The route's middleware with ResolveOAuthClientMetadataDocument placed just before the first
     * PKCE or resource-indicator middleware; failing those, just after the last endpoint CORS (or
     * server-enabled) middleware; failing those, first.
     *
     * @param  list<mixed>  $middleware
     * @return list<mixed>
     */
    private static function withClientMetadataDocumentResolution(array $middleware): array
    {
        $middleware = array_values($middleware);
        $position = null;
        foreach ($middleware as $index => $entry) {
            if (in_array($entry, [EnforceOAuthPkce::class, EnforceOAuthResourceIndicator::class], true)) {
                $position = $index;
                break;
            }
        }
        if ($position === null) {
            $position = 0;
            foreach ($middleware as $index => $entry) {
                if (in_array($entry, [OAuthEndpointCors::class, EnsureOAuthServerEnabled::class], true)) {
                    $position = $index + 1;
                }
            }
        }
        array_splice($middleware, $position, 0, [ResolveOAuthClientMetadataDocument::class]);

        return $middleware;
    }

    /**
     * Append EndExpiredSignInLinkSessions to `sign_in_links.middleware_group` (`web`), so the
     * break-glass session lifetime is enforced without the application wiring anything.
     */
    private function registerSignInLinkSessionMiddleware(): void
    {
        $group = config('bherila-auth.sign_in_links.middleware_group', 'web');
        if (! is_string($group) || $group === '') {
            return;
        }

        $kernel = $this->app->make(Kernel::class);
        if (! $kernel instanceof \Illuminate\Foundation\Http\Kernel) {
            return;
        }

        try {
            $kernel->appendMiddlewareToGroup($group, EndExpiredSignInLinkSessions::class);
        } catch (\InvalidArgumentException) {
            // No such group in this application: it registers the middleware itself.
        }
    }

    /**
     * Append EnforceImpersonation to `impersonation.middleware_group` (`web`), so a view-as session
     * keeps to its deadline, the provider's word and read-only without the application wiring it.
     */
    private function registerImpersonationMiddleware(): void
    {
        $group = config('bherila-auth.impersonation.middleware_group', 'web');
        if (! is_string($group) || $group === '') {
            return;
        }

        $kernel = $this->app->make(Kernel::class);
        if (! $kernel instanceof \Illuminate\Foundation\Http\Kernel) {
            return;
        }

        try {
            $kernel->appendMiddlewareToGroup($group, EnforceImpersonation::class);
        } catch (\InvalidArgumentException) {
            // No such group in this application: it registers the middleware itself.
        }
    }

    /**
     * The `provider-api` guard driver. `fallback` names the guard every token that is not a
     * provider access token goes to (Passport's, during dual-accept); omit it to accept only
     * provider tokens.
     */
    private function registerProviderApiGuard(): void
    {
        Auth::extend('provider-api', static function ($app, string $name, array $config): ProviderApiGuard {
            $fallback = $config['fallback'] ?? null;
            if ($fallback !== null && (! is_string($fallback) || $fallback === '' || $fallback === $name)) {
                throw new \LogicException("The [{$name}] guard's fallback must name another guard.");
            }
            $guard = new ProviderApiGuard($app['request'], static fn (): ?Guard => $fallback === null ? null : Auth::guard($fallback));
            $app->refresh('request', $guard, 'setRequest');

            return $guard;
        });

        // A route declares its resource before any guard reads it. Without a priority, Laravel's
        // sorting moves authentication ahead of SubstituteBindings (in the `api` group), and the
        // unprioritized declaration behind it, so a provider token would meet no expected resource.
        $kernel = $this->app->make(Kernel::class);
        if ($kernel instanceof \Illuminate\Foundation\Http\Kernel) {
            $kernel->addToMiddlewarePriorityBefore(AuthenticatesRequests::class, ExpectOAuthResource::class);
        }
    }

    /**
     * Deny `impersonation.denied_abilities` to a request running under a provider-issued "view
     * as", and refuse Passport's session routes that authorize a client or mint a token as the
     * signed-in person (docs/impersonation.md). Both pass an ordinary session untouched.
     */
    private function registerImpersonationGuards(): void
    {
        Gate::before(static function (mixed $user, string $ability): ?bool {
            $denied = config('bherila-auth.impersonation.denied_abilities', []);
            if (! is_array($denied) || ! in_array($ability, $denied, true)) {
                return null;
            }
            $request = app()->bound('request') ? app('request') : null;

            return $request instanceof Request
                && ImpersonationContext::present($request) ? false : null;
        });

        if (! class_exists(Passport::class)) {
            return;
        }
        $this->app->booted(function (): void {
            foreach (self::PASSPORT_ROUTES_REFUSED_WHILE_IMPERSONATING as $routeName) {
                Route::getRoutes()->getByName($routeName)?->middleware(NotImpersonating::class);
            }
        });
    }

    private function registerOAuthServerBindings(bool $preserveExisting = false): void
    {
        if (! class_exists(PassportAccessTokenRepository::class)) {
            return;
        }

        // Keep bearer audience enforcement active for already-issued bound tokens
        // after issuance is disabled. The repository delegates unbound issuance and
        // persistence to Passport while the opt-in server switch is off.
        $bindings = [
            PassportAccessTokenRepository::class => ResourceAccessTokenRepository::class,
        ];
        if ($this->oauthServerEnabled() || CredentialLineages::enabled()) {
            $bindings += [
                PassportAuthCodeRepository::class => ResourceAuthCodeRepository::class,
                PassportRefreshTokenRepository::class => ResourceRefreshTokenRepository::class,
            ];
        }
        // Reuse detection records each rotation's parent in the refresh repository, and the
        // access repository (bound above in every case) relies on it: without this binding
        // every refresh would be refused once detection is on.
        if (RefreshTokenFamilies::enabled()) {
            $bindings += [
                PassportRefreshTokenRepository::class => ResourceRefreshTokenRepository::class,
            ];
        }

        // Passport resolves these concrete bridge classes while constructing its
        // authorization/resource servers. Applications may still replace any of
        // the bindings in their own provider when they need additional bookkeeping.
        foreach ($bindings as $abstract => $implementation) {
            if (! $preserveExisting || ! $this->app->bound($abstract)) {
                $this->app->bind($abstract, $implementation);
            }
        }
    }

    private function oauthServerEnabled(): bool
    {
        return (bool) config('bherila-auth.oauth_server.enabled', false);
    }

    /**
     * Merge the package defaults under the application's configuration, one nested key
     * at a time.
     *
     * mergeConfigFrom() is a top-level array_merge: an application that published this
     * file before a release added a key inside `passkeys`, `two_factor`, `oauth_client`
     * or `oauth_server` replaces that whole nested array, and the new key silently
     * disappears — reading as null rather than as its default. Every setting this
     * package added since a consumer last republished its config has that failure mode.
     *
     * Laravel's replaceConfigRecursivelyFrom() fixes the nesting but merges lists by
     * index, so an application that shortens a list (emptying `required_columns`, or
     * narrowing `test_code_environments`) keeps the tail of the package's default.
     * Recursing into associative arrays only, and letting a configured list replace the
     * default outright, is what a published config file actually means.
     */
    private function mergeConfigRecursivelyFrom(string $path, string $key): void
    {
        if ($this->app instanceof CachesConfiguration && $this->app->configurationIsCached()) {
            return;
        }

        $config = $this->app->make('config');

        $config->set($key, $this->mergeConfigArrays(require $path, (array) $config->get($key, [])));
    }

    /**
     * @param  array<mixed>  $defaults
     * @param  array<mixed>  $configured
     * @return array<mixed>
     */
    private function mergeConfigArrays(array $defaults, array $configured): array
    {
        foreach ($configured as $key => $value) {
            $default = $defaults[$key] ?? null;

            $defaults[$key] = is_array($value) && is_array($default) && ! array_is_list($value)
                ? $this->mergeConfigArrays($default, $value)
                : $value;
        }

        return $defaults;
    }

    private function shouldLoadAuthRoutes(): bool
    {
        return config('bherila-auth.routes.password_resets', true)
            || config('bherila-auth.routes.change_password', true)
            || config('bherila-auth.routes.confirm_password', true)
            || config('bherila-auth.routes.two_factor', true);
    }
}
