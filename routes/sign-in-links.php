<?php

use BWH\Auth\Http\Controllers\SignInLinkController;
use BWH\Auth\SignInLinks\SignInLinks;
use BWH\Auth\Support\RateLimits;
use Illuminate\Support\Facades\Route;

// Registered only when `sign_in_links.enabled` is on. The GET page never spends the link, so a
// scanner or link previewer that fetches it changes nothing; only the POST form signs in.
Route::middleware(RateLimits::middleware(RateLimits::SIGN_IN_LINK))->group(function (): void {
    Route::get('/'.SignInLinks::PATH.'/{token}', [SignInLinkController::class, 'show'])
        ->name(SignInLinks::ROUTE_SHOW);
    Route::post('/'.SignInLinks::PATH.'/{token}', [SignInLinkController::class, 'consume'])
        ->name(SignInLinks::ROUTE_CONSUME);
});
