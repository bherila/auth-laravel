<?php

namespace BWH\Auth\OAuth\Invitations;

/**
 * The provider has no invitation with that id requested through this application's client, no
 * invite code with that id for this application, or no person with that subject.
 */
final class ApplicationInvitationNotFound extends ApplicationInvitationException {}
