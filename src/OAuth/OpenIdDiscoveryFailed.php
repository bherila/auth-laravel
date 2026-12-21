<?php

namespace BWH\Auth\OAuth;

use RuntimeException;

/**
 * An OpenID Connect provider's configuration could not be read or is not usable.
 *
 * The message is fixed per reason and names nothing from the response, so it can be shown to
 * the administrator saving the provider.
 */
final class OpenIdDiscoveryFailed extends RuntimeException {}
