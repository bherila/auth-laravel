<?php

namespace BWH\Auth\Services;

use BWH\Auth\AuthServiceProvider;

/**
 * Default logger that discards every auth event.
 *
 * Bound by {@see AuthServiceProvider} when the audit driver is not
 * 'database', so that out of the box the package persists nothing.
 */
class NullAuthAuditLogger extends AbstractAuthAuditLogger {}
