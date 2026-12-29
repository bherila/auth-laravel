<?php

namespace BWH\Auth\Http\Controllers;

use BWH\Auth\Services\PasskeyOffer;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Controller;

/** The page that offers a first passkey after a forgotten password was replaced ({@see PasskeyOffer}). */
final class PasskeyOfferController extends Controller
{
    private const string SCRIPT = __DIR__.'/../../../resources/js/passkey-offer.js';

    public function show(Request $request, PasskeyOffer $offer): Response|RedirectResponse
    {
        $destination = $offer->destination($request, $request->user());

        if (! $offer->open($request, $request->user())) {
            return redirect()->to($destination);
        }

        return response()->view('bherila-auth::passkey-offer', [
            'appName' => config('app.name', 'Application'),
            'continueUrl' => $destination,
            // Laravel removes the application's mount path from relative action URLs.
            'optionsUrl' => $request->getBaseUrl().action([PasskeyController::class, 'registrationOptions'], absolute: false),
            'registerUrl' => $request->getBaseUrl().action([PasskeyController::class, 'register'], absolute: false),
            'scriptUrl' => route(PasskeyOffer::ROUTE.'.script', ['v' => substr((string) hash_file('sha256', self::SCRIPT), 0, 12)]),
        ])->header('Cache-Control', 'no-store, private');
    }

    /** A file of its own, so a policy of `script-src 'self'` allows it. */
    public function script(): Response
    {
        return response((string) file_get_contents(self::SCRIPT), 200, [
            'Content-Type' => 'text/javascript; charset=utf-8',
            'Cache-Control' => 'private, max-age=86400',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
