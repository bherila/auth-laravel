import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium, devices, webkit } from 'playwright-core';

const { html, referrerPolicy } = JSON.parse(readFileSync(0, 'utf8'));
const origin = 'https://app.example.test';
const destination = 'https://identity.example.test/oauth/end-session?client_id=example-client&post_logout_redirect_uri='
    + encodeURIComponent(origin);
const headers = {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; form-action 'self'; base-uri 'none'",
};

for (const [engine, device] of [[chromium, 'Pixel 5'], [webkit, 'iPhone 13']]) {
    const browser = await engine.launch();
    try {
        for (const manual of [false, true]) {
            const page = await browser.newPage({ ...devices[device], javaScriptEnabled: false, serviceWorkers: 'block' });
            page.setDefaultTimeout(7000);
            const requests = [];

            // Intercept every request. The provider never sees a real session.
            await page.route('**/*', route => {
                const request = route.request();
                if (!request.isNavigationRequest()) return route.abort();
                const url = request.url();
                requests.push(request);
                if (url === origin + '/private') {
                    return route.fulfill({ headers, body: '<form action="/logout" method="post"><input name="local" value="private"><button>Sign out</button></form>' });
                }
                if (url === origin + '/logout') {
                    // Simulate a user agent that has disabled automatic refresh.
                    const body = manual ? html.replace(/<meta\b[^>]*http-equiv="refresh"[^>]*>/i, '') : html;
                    return route.fulfill({ headers: { ...headers, 'Referrer-Policy': referrerPolicy }, body });
                }
                return route.fulfill({ headers, body: 'Signed out' });
            });

            await page.goto(origin + '/private');
            await page.getByRole('button', { name: 'Sign out' }).click();
            if (manual) await page.getByRole('link', { name: 'Continue signing out' }).click();
            await page.waitForURL(destination);
            const request = requests.at(-1);
            assert.equal(request.postData(), null);
            assert.equal(request.headers().referer, undefined);
            assert.deepEqual(requests.map(r => [r.method(), r.url()]), [
                ['GET', origin + '/private'], ['POST', origin + '/logout'], ['GET', destination],
            ]);
            await page.close();
        }
    } finally {
        await browser.close();
    }
}
