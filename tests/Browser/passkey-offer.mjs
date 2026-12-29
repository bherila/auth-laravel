import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

// Chromium only: its virtual authenticator has no counterpart in WebKit.
const { page: offerUrl, html, script, options } = JSON.parse(readFileSync(0, 'utf8'));
const { origin, pathname } = new URL(offerUrl);
const headers = { 'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'" };

const browser = await chromium.launch();

/** The page with its requests answered here. `registered` collects what it asks the server to store. */
async function open({ statuses = [], ...context } = {}) {
    const page = await browser.newPage({ serviceWorkers: 'block', ...context });
    page.setDefaultTimeout(7000);
    const registered = [];
    await page.route('**/*', route => {
        const request = route.request();
        const { pathname: path, origin: host } = new URL(request.url());
        if (host !== origin) return route.abort();
        if (path === pathname || path === pathname + '/') return route.fulfill({ headers, contentType: 'text/html; charset=utf-8', body: html });
        if (path === pathname + '.js') return route.fulfill({ contentType: 'text/javascript; charset=utf-8', body: script });
        if (path === '/api/passkeys/register/options') {
            assert.ok(request.headers()['x-csrf-token']);
            const status = statuses.shift() ?? 200;
            return route.fulfill({ status, json: status === 200 ? options : {} });
        }
        if (path === '/api/passkeys/register') {
            registered.push(request.postDataJSON());
            return route.fulfill({ json: { success: true } });
        }
        return route.fulfill({ contentType: 'text/html', body: 'Home' });
    });
    return { page, registered };
}

try {
    // Refused twice, then added.
    const { page, registered } = await open({ statuses: [500, 423] });
    const authenticator = await page.context().newCDPSession(page);
    await authenticator.send('WebAuthn.enable');
    const { authenticatorId } = await authenticator.send('WebAuthn.addVirtualAuthenticator', {
        options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
    });
    await page.goto(offerUrl + '/');
    assert.equal(await page.getByRole('heading').count(), 1);
    await page.getByRole('button', { name: 'Add a passkey' }).click();
    await page.getByRole('alert').filter({ hasText: "We couldn't add a passkey." }).waitFor();
    await page.getByRole('button', { name: 'Try again' }).click();
    await page.getByRole('alert').filter({ hasText: "It's been a while since you signed in." }).waitFor();
    await page.getByRole('button', { name: 'Try again' }).click();
    await page.getByRole('heading', { name: 'Passkey added' }).waitFor();
    assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Passkey added');
    assert.equal(registered.length, 1);
    await authenticator.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await page.getByRole('link', { name: 'Continue' }).click();
    await page.waitForURL(origin + '/');

    // The browser's own prompt is dismissed; the offer stays and can be skipped.
    const dismissed = await open();
    await dismissed.page.addInitScript(() => {
        navigator.credentials.create = () => Promise.reject(new DOMException('Dismissed', 'NotAllowedError'));
    });
    await dismissed.page.goto(offerUrl);
    await dismissed.page.getByRole('button', { name: 'Add a passkey' }).click();
    await dismissed.page.getByRole('alert').filter({ hasText: 'No passkey was added.' }).waitFor();
    assert.equal(dismissed.registered.length, 0);
    await dismissed.page.getByRole('link', { name: 'Not now' }).click();
    await dismissed.page.waitForURL(origin + '/');

    // Without a script the page still leads on; without passkeys it does so by itself.
    const plain = await open({ javaScriptEnabled: false });
    await plain.page.goto(offerUrl);
    assert.equal(await plain.page.getByRole('button').count(), 0);
    await plain.page.getByRole('link', { name: 'Continue' }).click();
    await plain.page.waitForURL(origin + '/');

    const unsupported = await open();
    await unsupported.page.addInitScript(() => { delete window.PublicKeyCredential; });
    await unsupported.page.goto(offerUrl);
    await unsupported.page.waitForURL(origin + '/');

    process.stdout.write(JSON.stringify(registered[0]));
} finally {
    await browser.close();
}
