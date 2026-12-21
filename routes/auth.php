<?php

use BWH\Auth\Http\Controllers\AuthenticatedPasswordController;
use BWH\Auth\Http\Controllers\PasswordConfirmationController;
use BWH\Auth\Http\Controllers\PasswordResetController;
use BWH\Auth\Http\Controllers\TwoFactorController;
use BWH\Auth\Http\Middleware\NotImpersonating;
use BWH\Auth\Http\Middleware\RequireActiveUser;
use BWH\Auth\Support\RateLimits;
use BWH\Auth\Support\TwoFactorRoutes;
use Illuminate\Support\Facades\Route;

// Every route that sends mail or checks a password, code or reset token carries its own named
// limiter (BWH\Auth\Support\RateLimits, tuned by `bherila-auth.rate_limits`). The emailed
// two-factor confirm and report links carry none: their secrets are 64 random characters.
if (config('bherila-auth.routes.password_resets', true)) {
    Route::post('/auth/forgot-password', [PasswordResetController::class, 'sendResetLink'])
        ->middleware(RateLimits::middleware(RateLimits::FORGOT_PASSWORD));
    Route::post('/auth/reset-password', [PasswordResetController::class, 'reset'])
        ->middleware(RateLimits::middleware(RateLimits::RESET_PASSWORD));
}

if (config('bherila-auth.routes.change_password', true)) {
    // RequireActiveUser as well as `auth`: changing the credential that grants access is
    // a login-adjacent action, so it answers to the same canLogin() gate every login does.
    // Never while viewing as the person (docs/impersonation.md).
    Route::middleware(['auth', RequireActiveUser::class, NotImpersonating::class, RateLimits::middleware(RateLimits::CHANGE_PASSWORD)])
        ->post('/change-password', [AuthenticatedPasswordController::class, 'update']);
}

if (config('bherila-auth.routes.confirm_password', true)) {
    // The confirmation RequirePasswordConfirmation (passkey enrollment) checks. Never while
    // viewing as the person: a confirmation is a proof of the person's own credential.
    Route::middleware(['auth', RequireActiveUser::class, NotImpersonating::class, RateLimits::middleware(RateLimits::CONFIRM_PASSWORD)])
        ->post('/auth/confirm-password', [PasswordConfirmationController::class, 'store']);
}

if (config('bherila-auth.routes.two_factor', true)) {
    Route::post('/auth/two-factor/verify', [TwoFactorController::class, 'verify'])
        ->middleware(RateLimits::middleware(RateLimits::TWO_FACTOR_VERIFY));
    Route::post('/auth/two-factor/resend', [TwoFactorController::class, 'resend'])
        ->middleware(RateLimits::middleware(RateLimits::TWO_FACTOR_RESEND));
    // The emailed link that finishes a sign-in: never opened or spent by a browser viewing as
    // someone (docs/impersonation.md), which would approve a sign-in from there.
    Route::get('/auth/two-factor/confirm/{token}', [TwoFactorController::class, 'confirm'])->name(TwoFactorRoutes::name('confirm'))
        ->middleware(NotImpersonating::class);
    Route::post('/auth/two-factor/confirm/{token}', [TwoFactorController::class, 'confirmSubmit'])->name(TwoFactorRoutes::name('confirm.submit'))
        ->middleware(NotImpersonating::class);
    Route::get('/auth/two-factor/report/{token}', [TwoFactorController::class, 'report'])->name(TwoFactorRoutes::name('report'));
    Route::post('/auth/two-factor/report/{token}', [TwoFactorController::class, 'reportSubmit'])->name(TwoFactorRoutes::name('report.submit'));
}
