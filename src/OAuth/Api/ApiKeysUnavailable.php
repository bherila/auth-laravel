<?php

namespace BWH\Auth\OAuth\Api;

use RuntimeException;

/** The trusted issuer cannot be checked. Return 503 without asking the client to reconnect. */
final class ApiKeysUnavailable extends RuntimeException {}
