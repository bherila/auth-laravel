<?php

namespace BWH\Auth;

use BWH\Auth\Console\CheckCloudflareRangesCommand;
use BWH\Auth\Console\PruneAuthAuditLogCommand;
use BWH\Auth\Console\PruneDelegatedAccessNoncesCommand;
use BWH\Auth\Console\PruneDynamicClientsCommand;
use BWH\Auth\Http\TrustedProxies;
use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Contracts\AuthUserPolicy;
use BWH\Auth\Contracts\LoginThrottle;
use BWH\Auth\OAuth\DelegatedAccess\ApplicationAccessAdapter;
use BWH\Auth\OAuth\DelegatedAccess\DatabaseNonceStore;
use BWH\Auth\OAuth\DelegatedAccess\DatabaseReceiptStore;
use BWH\Auth\OAuth\DelegatedAccess\NonceStore;
use BWH\Auth\Services\AuthAuditLogLoginThrottle;
use BWH\Auth\Services\DatabaseAuthAuditLogger;
use BWH\Auth\Services\DefaultAuthUserPolicy;
use BWH\Auth\Services\NullAuthAuditLogger;
use Illuminate\Contracts\Foundation\CachesConfiguration;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Laravel\Passport\Passport;
use Laravel\Passport\Client as PassportClient;
use Laravel\Passport\Bridge\AccessTokenRepository as PassportAccessTokenRepository;
use Laravel\Passport\Bridge\AuthCodeRepository as PassportAuthCodeRepository;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use BWH\Auth\OAuth\Server\ResourceAccessToken;
use BWH\Auth\OAuth\Server\ResourceAccessTokenRepository;
use BWH\Auth\OAuth\Server\ResourceAuthCodeRepository;
use BWH\Auth\OAuth\Server\ResourceRefreshTokenRepository;
use BWH\Auth\OAuth\Server\ResourceClient;
use BWH\Auth\Http\Middleware\AppendOAuthAuthorizationResponseIssuer;
use BWH\Auth\OAuth\Introspection\OAuthIntrospectionValidationContext;
use BWH\Auth\OAuth\Introspection\OAuthTokenIntrospector;
use BWH\Auth\OAuth\Introspection\RemoteOAuthTokenIntrospector;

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
        $this->app->bindIf(\BWH\Auth\OAuth\IdentityNamespaceResolver::class, \BWH\Auth\OAuth\ConfiguredIdentityNamespaceResolver::class);
        $this->app->bindIf(\BWH\Auth\OAuth\Credentials\CredentialOwnerResolver::class, \BWH\Auth\OAuth\Credentials\UserIsCredentialOwner::class);
        $this->app->bindIf(\BWH\Auth\OAuth\Credentials\GrantableScopes::class, \BWH\Auth\OAuth\Credentials\ConfiguredGrantableScopes::class);
        $this->app->bindIf(\BWH\Auth\OAuth\Credentials\ScopePresentation::class, \BWH\Auth\OAuth\Credentials\UngroupedScopePresentation::class);
        $this->app->bindIf(\BWH\Auth\OAuth\Session\ProviderBindingResolver::class, \BWH\Auth\OAuth\Session\ColumnProviderBindingResolver::class);
        $this->mergeConfigRecursivelyFrom(__DIR__.'/../config/bherila-auth.php', 'bherila-auth');
        if ($this->oauthServerEnabled() && \BWH\Auth\OAuth\Server\AgentOAuthServer::active()) {
            // Before any provider boots, so Passport never registers device routes.
            \BWH\Auth\OAuth\Server\AgentOAuthServer::configurePassportEarly();
        }

        $this->app->bind(AuthUserPolicy::class, DefaultAuthUserPolicy::class);
        $this->app->bindIf(\BWH\Auth\Contracts\LocalCredentialPolicy::class, \BWH\Auth\Services\ConfiguredLocalCredentialPolicy::class);
        $this->app->singletonIf(\BWH\Auth\OAuth\Login\SubjectBoundAccounts::class);
        $this->app->bind(AuthAuditLogger::class, function ($app) {
            return config('bherila-auth.audit.driver') === 'database'
                ? $app->make(DatabaseAuthAuditLogger::class)
                : $app->make(NullAuthAuditLogger::class);
        });
        $this->app->bind(LoginThrottle::class, AuthAuditLogLoginThrottle::class);
        $this->app->scoped(OAuthIntrospectionValidationContext::class);
        $this->app->scoped(\BWH\Auth\OAuth\Impersonation\ImpersonationCallback::class);
        $this->app->bind(OAuthTokenIntrospector::class, RemoteOAuthTokenIntrospector::class);
        $this->app->bindIf(NonceStore::class, fn ($app): NonceStore => new DatabaseNonceStore(
            $app['db']->connection(config('bherila-auth.delegated_access.nonce_connection')),
        ));
        $this->app->bindIf(DatabaseReceiptStore::class, fn ($app): DatabaseReceiptStore => new DatabaseReceiptStore(
            $app['db']->connection(config('bherila-auth.delegated_access.receipt_connection')),
        ));

        // One client class for invitations, invite codes and allowances; the token is shared through the cache.
        $this->app->singletonIf(\BWH\Auth\OAuth\Invitations\ApplicationInvitations::class, \BWH\Auth\OAuth\Invitations\ApplicationInvitationClient::class);
        $this->app->singletonIf(\BWH\Auth\OAuth\Invitations\ApplicationInviteCodes::class, \BWH\Auth\OAuth\Invitations\ApplicationInvitationClient::class);
        $this->app->singletonIf(\BWH\Auth\OAuth\Invitations\ApplicationInviteAllowances::class, \BWH\Auth\OAuth\Invitations\ApplicationInvitationClient::class);

        $this->app->singleton(\BWH\Auth\OAuth\Server\CredentialLineages::class);
        // Caches the recorded cutover for a minute per process; see ProviderIdentityEnforcement.
        $this->app->singleton(\BWH\Auth\OAuth\Session\ProviderIdentityEnforcement::class);
        $this->app->singleton(\BWH\Auth\OAuth\Session\RememberedProviderLogins::class);

        $this->registerOAuthServerBindings();
    }

    public function boot(): void
    {
        // Again at boot for deferred configuration; this provider boots before
        // Passport's, which reads the flag when it loads its routes.
        if ($this->oauthServerEnabled() && \BWH\Auth\OAuth\Server\AgentOAuthServer::active()) {
            \BWH\Auth\OAuth\Server\AgentOAuthServer::configurePassportEarly();
        }

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'bherila-auth');

        // Before the routes that name them. A limiter the application already defined is kept.
        \BWH\Auth\Support\RateLimits::register();

        // A session restored from a remember-me cookie adopts the provider baseline recorded for
        // its token, so provider lifecycle enforcement checks it rather than ending it at once.
        \Illuminate\Support\Facades\Event::listen(\Illuminate\Auth\Events\Login::class,
            \BWH\Auth\OAuth\Session\AdoptRememberedProviderLogin::class);

        // Only a sign-in through a break-glass link may carry its session marker: any other
        // sign-in on the session drops it (the link's own sign-in sets it afterwards).
        \Illuminate\Support\Facades\Event::listen(\Illuminate\Auth\Events\Login::class,
            static function (\Illuminate\Auth\Events\Login $event): void {
                $guard = \Illuminate\Support\Facades\Auth::guard($event->guard);
                if ($guard instanceof \Illuminate\Auth\SessionGuard) {
                    \BWH\Auth\SignInLinks\SignInLinkSession::forget($guard->getSession());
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

        if (config('bherila-auth.routes.enabled', true) && \BWH\Auth\SignInLinks\SignInLinks::enabled()) {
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

        // Binding an adapter is the opt-in: an application without one has nothing to answer with.
        if ($this->app->bound(ApplicationAccessAdapter::class)) {
            Route::group([], __DIR__.'/../routes/delegated-access.php');
        }

        if ($this->app->runningInConsole()) {
            $this->commands([PruneAuthAuditLogCommand::class, PruneDelegatedAccessNoncesCommand::class, CheckCloudflareRangesCommand::class, PruneDynamicClientsCommand::class, \BWH\Auth\Console\PruneRefreshTokenFamiliesCommand::class]);
        }

        // Registered whether or not a handler is bound, so a scheduled run without one
        // reports the missing handler rather than an unknown command.
        if ($this->app->runningInConsole()) {
            $this->commands([\BWH\Auth\Console\ConsumeIdentityTombstonesCommand::class, \BWH\Auth\Console\BindOAuthSubjectCommand::class, \BWH\Auth\Console\ProviderIdentityCutoverCommand::class, \BWH\Auth\Console\SignInLinkCommand::class]);
        }

        // Opt-in: an application that manages trusted proxies itself, or has no
        // proxy in front, leaves this off and nothing changes.
        if ((bool) config('bherila-auth.trusted_proxies.apply', false)) {
            TrustedProxies::apply();
        }

        // Testbench and applications with deferred configuration can apply the
        // opt-in setting after provider registration but before provider boot.
        $this->registerOAuthServerBindings(preserveExisting: true);
        if ($this->oauthServerEnabled() && class_exists(Passport::class)) {
            Passport::useAccessTokenEntity(ResourceAccessToken::class);
            if (Passport::clientModel() === PassportClient::class) {
                Passport::useClientModel(ResourceClient::class);
            }
            if (\BWH\Auth\OAuth\Server\AgentOAuthServer::active()) {
                \BWH\Auth\OAuth\Server\AgentOAuthServer::configurePassport();
            }
        }

        // Follows the profile, not the issuance switch: turning issuance off must not reopen
        // the cookie path for credentials that already exist.
        if (\BWH\Auth\OAuth\Server\AgentOAuthServer::active()) {
            $kernel = $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
            if (method_exists($kernel, 'prependMiddleware')) {
                $kernel->prependMiddleware(\BWH\Auth\Http\Middleware\IgnoreTransientTokenCookies::class);
            }
            $this->app->booted(function (): void {
                Route::getRoutes()->getByName('passport.token.refresh')?->middleware(
                    \BWH\Auth\Http\Middleware\RefuseTransientTokens::class,
                );
            });
        }

        if (\BWH\Auth\OAuth\Server\CredentialLineages::enabled() && class_exists(Passport::class)) {
            $this->app->booted(function (): void {
                foreach (['passport.token', 'passport.authorizations.authorize', 'passport.authorizations.approve', 'passport.personal.tokens.store'] as $routeName) {
                    $route = Route::getRoutes()->getByName($routeName);
                    if ($route !== null) {
                        $route->setAction(array_replace($route->getAction(), ['middleware' => [
                            \BWH\Auth\Http\Middleware\CaptureOAuthRevocationContext::class,
                            ...$route->middleware(),
                        ]]));
                    }
                }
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
     * Append EndExpiredSignInLinkSessions to `sign_in_links.middleware_group` (`web`), so the
     * break-glass session lifetime is enforced without the application wiring anything.
     */
    private function registerSignInLinkSessionMiddleware(): void
    {
        $group = config('bherila-auth.sign_in_links.middleware_group', 'web');
        if (! is_string($group) || $group === '') {
            return;
        }

        $kernel = $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
        if (! $kernel instanceof \Illuminate\Foundation\Http\Kernel) {
            return;
        }

        try {
            $kernel->appendMiddlewareToGroup($group, \BWH\Auth\Http\Middleware\EndExpiredSignInLinkSessions::class);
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

        $kernel = $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
        if (! $kernel instanceof \Illuminate\Foundation\Http\Kernel) {
            return;
        }

        try {
            $kernel->appendMiddlewareToGroup($group, \BWH\Auth\Http\Middleware\EnforceImpersonation::class);
        } catch (\InvalidArgumentException) {
            // No such group in this application: it registers the middleware itself.
        }
    }

    /**
     * Deny `impersonation.denied_abilities` to a request running under a provider-issued "view
     * as", and refuse Passport's session routes that authorize a client or mint a token as the
     * signed-in person (docs/impersonation.md). Both pass an ordinary session untouched.
     */
    private function registerImpersonationGuards(): void
    {
        \Illuminate\Support\Facades\Gate::before(static function (mixed $user, string $ability): ?bool {
            $denied = config('bherila-auth.impersonation.denied_abilities', []);
            if (! is_array($denied) || ! in_array($ability, $denied, true)) {
                return null;
            }
            $request = app()->bound('request') ? app('request') : null;

            return $request instanceof \Illuminate\Http\Request
                && \BWH\Auth\OAuth\Impersonation\ImpersonationContext::present($request) ? false : null;
        });

        if (! class_exists(Passport::class)) {
            return;
        }
        $this->app->booted(function (): void {
            foreach (self::PASSPORT_ROUTES_REFUSED_WHILE_IMPERSONATING as $routeName) {
                Route::getRoutes()->getByName($routeName)?->middleware(\BWH\Auth\Http\Middleware\NotImpersonating::class);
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
        if ($this->oauthServerEnabled() || \BWH\Auth\OAuth\Server\CredentialLineages::enabled()) {
            $bindings += [
                PassportAuthCodeRepository::class => ResourceAuthCodeRepository::class,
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
