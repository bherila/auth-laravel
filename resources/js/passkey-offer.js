// The page BWH\Auth\Http\Controllers\PasskeyOfferController shows. No build step and no
// dependencies: it is served as it is.
(() => {
    const root = document.getElementById('passkey-offer');
    const part = (name) => root.querySelector(`[data-part="${name}"]`);
    const text = root.dataset;

    if (!window.PublicKeyCredential || !navigator.credentials?.create) {
        // Nothing to offer in this browser: go on, without leaving this page to come back to.
        window.location.replace(text.continue);
        return;
    }

    const add = part('add');
    const error = part('error');
    part('plain').hidden = true;
    part('offer').hidden = false;

    const decode = (value) => Uint8Array.from(
        atob(value.replace(/-/g, '+').replace(/_/g, '/')),
        (character) => character.charCodeAt(0),
    );
    const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    // Relative to this page, so the routes' prefix and host are always this page's own.
    async function post(path, body = {}) {
        const response = await fetch(path, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-TOKEN': text.csrf },
            body: JSON.stringify(body),
        });
        if (!response.ok) throw Object.assign(new Error('Refused'), { status: response.status });
        return response.json();
    }

    /** "Safari on iOS", to tell passkeys apart in a list. An iPhone also says "Mac OS X", and Android "Linux". */
    function name() {
        const find = (names) => names.find(([pattern]) => pattern.test(navigator.userAgent))?.[1];
        const browser = find([[/Edg/, 'Edge'], [/Firefox|FxiOS/, 'Firefox'], [/Chrome|CriOS/, 'Chrome'], [/Safari/, 'Safari']]);
        const system = find([[/iPhone|iPad/, 'iOS'], [/Android/, 'Android'], [/Mac OS X/, 'macOS'], [/Windows/, 'Windows'], [/Linux/, 'Linux']]);
        return browser && system ? text.name.replace(':browser', browser).replace(':system', system) : 'Passkey';
    }

    async function register() {
        const options = await post('register/options');
        const credential = await navigator.credentials.create({
            publicKey: {
                ...options,
                challenge: decode(options.challenge),
                user: { ...options.user, id: decode(options.user.id) },
                excludeCredentials: (options.excludeCredentials ?? []).map((item) => ({ ...item, id: decode(item.id) })),
            },
        });
        await post('register', {
            name: name(),
            credential: {
                id: credential.id,
                rawId: encode(credential.rawId),
                type: credential.type,
                response: {
                    clientDataJSON: encode(credential.response.clientDataJSON),
                    attestationObject: encode(credential.response.attestationObject),
                    transports: credential.response.getTransports?.() ?? [],
                },
            },
        });
    }

    function explain(problem) {
        if (problem.name === 'NotAllowedError' || problem.name === 'AbortError') return text.cancelled;
        // Signed out, an expired page, or a password confirmation that ran out.
        return [401, 419, 423].includes(problem.status) ? text.expired : text.failed;
    }

    add.addEventListener('click', async () => {
        error.textContent = '';
        add.disabled = true;
        add.textContent = text.waiting;
        try {
            await register();
            part('offer').hidden = true;
            part('added').hidden = false;
            // The button that had the keyboard is gone, so the new heading takes it and is read out.
            part('added-heading').focus();
        } catch (problem) {
            error.textContent = explain(problem);
            add.textContent = text.retry;
            add.disabled = false;
        }
    });
})();
