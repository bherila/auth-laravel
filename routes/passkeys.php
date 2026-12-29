<?php

use BWH\Auth\Http\Controllers\PasskeyController;
use BWH\Auth\Http\Controllers\PasskeyOfferController;
use BWH\Auth\Http\Middleware\NotImpersonating;
use BWH\Auth\Http\Middleware\RequireActiveUser;
use BWH\Auth\Services\PasskeyOffer;
use BWH\Auth\Support\RateLimits;
use Illuminate\Support\Facades\Route;

// Credential management sits behind RequireActiveUser as well as `auth`: enrolling or
// removing a passkey decides future logins, so a pending or disabled account must not
// reach it even if it still holds a session from before its state changed. None of it is
// reachable while viewing as the person (docs/impersonation.md), not even the list.
Route::middleware(['auth', RequireActiveUser::class, NotImpersonating::class])->group(function () {
    Route::get('/passkeys', [PasskeyController::class, 'index']);
    Route::post('/passkeys/register/options', [PasskeyController::class, 'registrationOptions']);
    Route::post('/passkeys/register', [PasskeyController::class, 'register']);
    Route::delete('/passkeys/{id}', [PasskeyController::class, 'destroy']);

    // Re-proving the signed-in account with one of its own passkeys (user verification
    // required) satisfies RequirePasswordConfirmation, as POST /auth/confirm-password does,
    // and shares its limiter.
    Route::middleware(RateLimits::middleware(RateLimits::CONFIRM_PASSWORD))->group(function () {
        Route::post('/passkeys/confirm/options', [PasskeyController::class, 'confirmationOptions']);
        Route::post('/passkeys/confirm', [PasskeyController::class, 'confirm']);
    });
});

// Signing in: reachable by anyone, so limited per IP. Both requests count in one bucket.
Route::middleware(RateLimits::middleware(RateLimits::PASSKEY_SIGN_IN))->group(function () {
    Route::post('/passkeys/auth/options', [PasskeyController::class, 'authOptions']);
    Route::post('/passkeys/auth', [PasskeyController::class, 'authenticate']);
});

// The page that offers a first passkey after a password reset, and its script.
if (PasskeyOffer::enabled()) {
    Route::middleware(['auth', RequireActiveUser::class, NotImpersonating::class])
        ->get('/passkeys/offer', [PasskeyOfferController::class, 'show'])->name(PasskeyOffer::ROUTE);
    Route::get('/passkeys/offer.js', [PasskeyOfferController::class, 'script'])->name(PasskeyOffer::ROUTE.'.script');
}
