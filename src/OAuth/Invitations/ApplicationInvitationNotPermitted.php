<?php

namespace BWH\Auth\OAuth\Invitations;

/**
 * The provider's invite rules for this application refuse the actor: no entry lets them invite
 * ({@see ApplicationInvitationError::InviteNotPermitted}), or their allowance is spent or expired.
 * Read {@see ApplicationInvitations::authority()} to show them why before they try.
 */
final class ApplicationInvitationNotPermitted extends ApplicationInvitationException {}
