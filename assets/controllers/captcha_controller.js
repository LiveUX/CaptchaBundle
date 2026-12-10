/* stimulusFetch: 'lazy' */
import { Controller } from '@hotwired/stimulus';

const TURNSTILE_SCRIPT_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

function loadTurnstileScript() {
    if (window.turnstile) {
        return Promise.resolve(window.turnstile);
    }

    if (window.__liveuxCaptchaTurnstilePromise) {
        return window.__liveuxCaptchaTurnstilePromise;
    }

    window.__liveuxCaptchaTurnstilePromise = new Promise((resolve, reject) => {
        const onError = () => {
            window.__liveuxCaptchaTurnstilePromise = null;
            reject(new Error('Failed to load Turnstile script.'));
        };

        const existing = document.querySelector(`script[src="${TURNSTILE_SCRIPT_SRC}"]`);
        if (existing) {
            existing.addEventListener('load', () => resolve(window.turnstile), { once: true });
            existing.addEventListener('error', onError, { once: true });
            return;
        }

        const script = document.createElement('script');
        script.src = TURNSTILE_SCRIPT_SRC;
        script.async = true;
        script.defer = true;
        script.onload = () => resolve(window.turnstile);
        script.onerror = onError;
        document.head.appendChild(script);
    });

    return window.__liveuxCaptchaTurnstilePromise;
}

async function sha256Hex(text) {
    if (window.crypto && window.crypto.subtle) {
        const data = new TextEncoder().encode(text);
        const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
        const bytes = new Uint8Array(hashBuffer);
        let hex = '';
        for (let i = 0; i < bytes.length; i++) {
            hex += bytes[i].toString(16).padStart(2, '0');
        }
        return hex;
    }

    return sha256FallbackHex(text);
}

// Compact pure-JS SHA-256 fallback for non-secure HTTP contexts (e.g. local LAN testing)
function sha256FallbackHex(ascii) {
    const rightRotate = (value, amount) => (value >>> amount) | (value << (32 - amount));
    const mathPow = Math.pow;
    const maxWord = mathPow(2, 32);
    const words = [];
    const asciiBitLength = ascii.length * 8;
    const hash = [];
    const k = [];
    let primeCounter = 0;
    const isComposite = {};

    for (let candidate = 2; primeCounter < 64; candidate++) {
        if (!isComposite[candidate]) {
            for (let i = 0; i < 313; i += candidate) {
                isComposite[i] = candidate;
            }
            hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
            k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
        }
    }

    ascii += '\x80';
    while ((ascii.length % 64) - 56) {
        ascii += '\x00';
    }
    for (let i = 0; i < ascii.length; i++) {
        const j = ascii.charCodeAt(i);
        words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;

    for (let j = 0; j < words.length;) {
        const w = words.slice(j, (j += 16));
        const oldHash = hash.slice(0);
        for (let i = 0; i < 64; i++) {
            const w15 = w[i - 15];
            const w2 = w[i - 2];
            const a = hash[0];
            const e = hash[4];
            const temp1 =
                hash[7] +
                (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
                ((e & hash[5]) ^ (~e & hash[6])) +
                k[i] +
                (w[i] =
                    i < 16
                        ? w[i]
                        : (w[i - 16] +
                              (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                              w[i - 7] +
                              (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                          0);
            const temp2 =
                (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
                ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

            hash.unshift((temp1 + temp2) | 0);
            hash[4] = (hash[4] + temp1) | 0;
            hash.pop();
        }
        for (let i = 0; i < 8; i++) {
            hash[i] = (hash[i] + oldHash[i]) | 0;
        }
    }

    let result = '';
    for (let i = 0; i < 8; i++) {
        for (let j = 3; j + 1; j--) {
            const b = (hash[i] >> (j * 8)) & 255;
            result += (b < 16 ? '0' : '') + b.toString(16);
        }
    }
    return result;
}

export default class extends Controller {
    static values = {
        provider: String,
        form: { type: String, default: '' },
        mode: { type: String, default: 'checkbox' },
        siteKey: String,
        challenge: String,
        challengeUrl: String,
        theme: { type: String, default: 'auto' },
        turnstileSize: { type: String, default: 'normal' },
        locale: { type: String, default: 'auto' },
        labelIdle: { type: String, default: "I'm not a robot" },
        statusIdle: { type: String, default: 'Click to verify' },
        labelLoading: { type: String, default: 'Verifying...' },
        statusLoading: { type: String, default: 'Running security check' },
        labelVerified: { type: String, default: 'Verified' },
        statusVerified: { type: String, default: 'Security check complete' },
        labelError: { type: String, default: 'Verification failed - Try again' },
        statusError: { type: String, default: 'Connection or verification error' },
        errorMissing: { type: String, default: 'Please complete the security verification.' },
        turnstileError: { type: String, default: 'Security verification could not be loaded. Please refresh the page.' },
    };

    static targets = [
        'tokenInput',
        'turnstileBox',
        'altchaButton',
        'altchaIconIdle',
        'altchaIconSpin',
        'altchaIconOk',
        'altchaLabel',
        'altchaStatus',
    ];

    challengeValueChanged() {
        this._inlineChallengeUsed = false;
    }

    connect() {
        this._widgetId = null;
        this._solving = false;
        this._solvePromise = null;
        this._inlineChallengeUsed = false;
        this._form = this.element.closest('form');
        this._onReset = (event) => {
            const targetForm = event?.detail?.form;
            if (targetForm && this.formValue && targetForm !== this.formValue) {
                return;
            }
            this.reset();
        };
        this._onTurboBeforeCache = () => this.#resetForCache();
        this._onFormFocus = () => {
            if (!this.hasTokenInputTarget || this.tokenInputTarget.value === '') {
                void this.solveAltcha();
            }
        };
        this._onFormSubmit = (event) => {
            if (!this.hasTokenInputTarget || this.tokenInputTarget.value !== '') {
                return;
            }

            if (this.providerValue === 'altcha' && (this.modeValue === 'invisible' || this.modeValue === 'auto')) {
                const submitter = event.submitter || null;
                event.preventDefault();
                event.stopImmediatePropagation();
                this.solveAltcha().then((ok) => {
                    if (ok && this._form) {
                        this._form.requestSubmit(submitter || undefined);
                    }
                });
                return;
            }

            // Block submission client-side until the user completes the CAPTCHA widget.
            event.preventDefault();
            event.stopImmediatePropagation();

            if (this.providerValue === 'altcha') {
                this.#setAltchaState('error', this.labelIdleValue, this.errorMissingValue);
                if (this.hasAltchaButtonTarget) {
                    this.altchaButtonTarget.focus();
                }
            } else if (this.providerValue === 'turnstile') {
                this.element.classList.add('liveux-captcha--error');
            }
        };

        window.addEventListener('liveux:captcha:reset', this._onReset);
        window.addEventListener('captcha:reset', this._onReset);
        document.addEventListener('turbo:before-cache', this._onTurboBeforeCache);

        if (this._form) {
            this._form.addEventListener('submit', this._onFormSubmit, { capture: true });
        }

        if (this.providerValue === 'turnstile') {
            this.#mountTurnstile();
        } else if (this.providerValue === 'altcha') {
            if (this.modeValue === 'auto' || this.modeValue === 'invisible') {
                if (this._form) {
                    this._form.addEventListener('focusin', this._onFormFocus, { once: true });
                } else {
                    void this.solveAltcha();
                }
            }
        }
    }

    disconnect() {
        window.removeEventListener('liveux:captcha:reset', this._onReset);
        window.removeEventListener('captcha:reset', this._onReset);
        document.removeEventListener('turbo:before-cache', this._onTurboBeforeCache);
        if (this._form) {
            this._form.removeEventListener('focusin', this._onFormFocus);
            this._form.removeEventListener('submit', this._onFormSubmit, { capture: true });
            this._form = null;
        }
        if (this._widgetId !== null && window.turnstile) {
            try {
                window.turnstile.remove(this._widgetId);
            } catch {
                // ignore cleanup errors
            }
            this._widgetId = null;
        }
    }

    reset() {
        this.#setToken('');

        if (this.providerValue === 'turnstile' && this._widgetId !== null && window.turnstile) {
            try {
                window.turnstile.reset(this._widgetId);
            } catch {
                // ignore reset errors
            }
        }

        if (this.providerValue === 'altcha') {
            this._solving = false;
            this._solvePromise = null;
            this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
            if (this.modeValue === 'auto' || this.modeValue === 'invisible') {
                void this.solveAltcha();
            }
        }
    }

    #resetForCache() {
        this.#setToken('');
        this._solving = false;
        this._solvePromise = null;

        if (this.providerValue === 'turnstile' && this._widgetId !== null && window.turnstile) {
            try {
                window.turnstile.remove(this._widgetId);
            } catch {
                // ignore cleanup errors
            }
            this._widgetId = null;
        }

        if (this.providerValue === 'altcha') {
            this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
        }
    }

    async solveAltcha(event) {
        if (event) {
            event.preventDefault();
        }
        if (this._solvePromise) {
            return this._solvePromise;
        }
        if (this.hasTokenInputTarget && this.tokenInputTarget.value !== '') {
            return true;
        }
        if (
            (!this.hasChallengeValue || !this.challengeValue || this._inlineChallengeUsed)
            && (!this.hasChallengeUrlValue || !this.challengeUrlValue)
        ) {
            return false;
        }

        this._solving = true;
        this.#setAltchaState('loading', this.labelLoadingValue, this.statusLoadingValue);

        this._solvePromise = (async () => {
            try {
                const data = await this.#acquireAltchaChallenge();
                const max = Number(data.maxnumber) || 20000;
                const salt = String(data.salt || '');
                const targetChallenge = String(data.challenge || '');
                let foundNumber = -1;

                for (let n = 0; n <= max; n++) {
                    const candidate = await sha256Hex(salt + n);
                    if (candidate === targetChallenge) {
                        foundNumber = n;
                        break;
                    }
                    if (n % 400 === 0) {
                        await new Promise((r) => setTimeout(r, 0));
                    }
                }

                if (foundNumber < 0) {
                    throw new Error('Challenge could not be solved.');
                }

                const payload = btoa(
                    JSON.stringify({
                        algorithm: data.algorithm || 'SHA-256',
                        challenge: targetChallenge,
                        number: foundNumber,
                        salt,
                        signature: data.signature,
                    })
                );

                this.#setToken(payload);
                this.#setAltchaState('verified', this.labelVerifiedValue, this.statusVerifiedValue);

                return true;
            } catch {
                this.#setToken('');
                this.#setAltchaState('error', this.labelErrorValue, this.statusErrorValue);

                return false;
            } finally {
                this._solving = false;
                this._solvePromise = null;
            }
        })();

        return this._solvePromise;
    }

    async #acquireAltchaChallenge() {
        if (!this._inlineChallengeUsed && this.hasChallengeValue && this.challengeValue) {
            try {
                const parsed = JSON.parse(this.challengeValue);
                if (parsed && typeof parsed.salt === 'string' && typeof parsed.challenge === 'string' && this.#isChallengeFresh(parsed.salt)) {
                    this._inlineChallengeUsed = true;

                    return parsed;
                }
            } catch {
                // Fall back to remote endpoint when inline JSON is malformed
            }
        }

        if (!this.hasChallengeUrlValue || !this.challengeUrlValue) {
            throw new Error('No fresh ALTCHA challenge available.');
        }

        const response = await fetch(this.challengeUrlValue, {
            method: 'GET',
            credentials: 'same-origin',
            headers: { Accept: 'application/json' },
        });

        if (!response.ok) {
            throw new Error('Challenge request failed.');
        }

        return response.json();
    }

    #isChallengeFresh(salt) {
        const parts = salt.split('?expires=');
        if (parts.length !== 2) {
            return true;
        }
        const expiresAt = Number(parts[1]);
        if (!Number.isFinite(expiresAt)) {
            return false;
        }

        return expiresAt > Math.floor(Date.now() / 1000) + 5;
    }

    async #mountTurnstile() {
        if (!this.hasTurnstileBoxTarget || !this.siteKeyValue) {
            return;
        }

        try {
            const turnstile = await loadTurnstileScript();
            if (!turnstile || !this.hasTurnstileBoxTarget) {
                return;
            }

            this.turnstileBoxTarget.innerHTML = '';
            this._widgetId = turnstile.render(this.turnstileBoxTarget, {
                sitekey: this.siteKeyValue,
                theme: this.themeValue || 'auto',
                size: this.turnstileSizeValue || 'normal',
                language: this.localeValue || 'auto',
                callback: (token) => this.#setToken(token || ''),
                'expired-callback': () => this.#setToken(''),
                'error-callback': () => this.#setToken(''),
            });
        } catch {
            if (this.hasTurnstileBoxTarget) {
                const p = document.createElement('p');
                p.className = 'liveux-captcha__turnstile-error';
                p.textContent = this.turnstileErrorValue;
                this.turnstileBoxTarget.replaceChildren(p);
            }
        }
    }

    #setToken(token) {
        if (!this.hasTokenInputTarget) {
            return;
        }
        if (token) {
            this.element.classList.remove('liveux-captcha--error');
        }
        this.tokenInputTarget.value = token;
        this.tokenInputTarget.dispatchEvent(new Event('input', { bubbles: true }));
        this.tokenInputTarget.dispatchEvent(new Event('change', { bubbles: true }));
    }

    #setAltchaState(state, label, statusText) {
        if (this.hasAltchaLabelTarget) {
            this.altchaLabelTarget.textContent = label;
        }
        if (this.hasAltchaStatusTarget) {
            this.altchaStatusTarget.textContent = statusText;
        }
        if (this.hasAltchaIconIdleTarget) {
            this.altchaIconIdleTarget.classList.toggle('liveux-captcha__hidden', state !== 'idle' && state !== 'error');
        }
        if (this.hasAltchaIconSpinTarget) {
            this.altchaIconSpinTarget.classList.toggle('liveux-captcha__hidden', state !== 'loading');
        }
        if (this.hasAltchaIconOkTarget) {
            this.altchaIconOkTarget.classList.toggle('liveux-captcha__hidden', state !== 'verified');
        }

        this.element.classList.remove(
            'liveux-captcha--loading',
            'liveux-captcha--verified',
            'liveux-captcha--error'
        );
        if (state === 'loading') {
            this.element.classList.add('liveux-captcha--loading');
        } else if (state === 'verified') {
            this.element.classList.add('liveux-captcha--verified');
        } else if (state === 'error') {
            this.element.classList.add('liveux-captcha--error');
        }
    }
}
