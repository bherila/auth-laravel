<?php

namespace BWH\Auth\OAuth\Invitations;

/**
 * The code cannot be redeemed: unknown, used up, revoked, expired or another application's, with
 * one answer for all of them. On create, the chosen code is malformed or already taken.
 */
final class ApplicationInviteCodeInvalid extends ApplicationInvitationException {}
