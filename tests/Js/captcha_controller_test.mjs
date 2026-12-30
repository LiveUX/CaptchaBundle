import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const controllerPath = path.resolve(__dirname, '../../assets/controllers/captcha_controller.js');
const cssPath = path.resolve(__dirname, '../../assets/styles/captcha.css');
const sourceCode = fs.readFileSync(controllerPath, 'utf8');
const cssCode = fs.readFileSync(cssPath, 'utf8');

function extractSha256Fallback() {
    const startIdx = sourceCode.indexOf('const SHA256_INIT_HASH =');
    const endIdx = sourceCode.indexOf('// Inline Web Worker source');
    assert.ok(startIdx > 0 && endIdx > startIdx, 'Could not locate SHA-256 fallback section');

    const snippet = sourceCode
        .slice(startIdx, endIdx)
        .replace('export function sha256FallbackHex', 'function sha256FallbackHex');

    const sandbox = {
        TEXT_ENCODER: new TextEncoder(),
        Int32Array,
        Uint8Array,
        Array,
    };
    vm.runInNewContext(`${snippet}\nthis.sha256FallbackHex = sha256FallbackHex;`, sandbox);
    return sandbox.sha256FallbackHex;
}

test('Pure-JS SHA-256 fallback matches node:crypto bit-for-bit across boundary lengths and ALTCHA salts', () => {
    const sha256FallbackHex = extractSha256Fallback();
    const vectors = [
        '',
        'abc',
        'a'.repeat(55),
        'a'.repeat(56),
        'a'.repeat(63),
        'a'.repeat(64),
        'a'.repeat(119),
        'a'.repeat(120),
        'a'.repeat(200),
        '0123456789abcdef01234567?expires=1796910000&s=1&' + '13610',
        'deadbeefcafebabe00112233?expires=1796910000' + '0',
        'deadbeefcafebabe00112233?expires=1796910000&s=1' + '200000',
        'Türkçe doğrulama şğüöçıİ',
        'ALTCHA 🛡️ PoW 🚀',
        'ş'.repeat(28),
        'ş'.repeat(60),
    ];

    for (const input of vectors) {
        const expected = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
        const actual = sha256FallbackHex(input);
        assert.equal(actual, expected, `Mismatch for input length ${input.length}`);
    }
});

test('Stimulus controller has zero unsafe DOM or eval sinks (Trusted Types safe)', () => {
    assert.equal(/\binnerHTML\b/.test(sourceCode), false, 'Must not use innerHTML');
    assert.equal(/\bouterHTML\b/.test(sourceCode), false, 'Must not use outerHTML');
    assert.equal(/\binsertAdjacentHTML\s*\(/.test(sourceCode), false, 'Must not use insertAdjacentHTML');
    assert.equal(/\beval\s*\(|new\s+Function\s*\(/.test(sourceCode), false, 'Must not use eval or Function');
    assert.equal(/document\.writeln?\s*\(/.test(sourceCode), false, 'Must not use document.write or document.writeln');
    assert.equal(/\bparseFromString\s*\(/.test(sourceCode), false, 'Must not use DOMParser.parseFromString');
    assert.equal(/\bcreateContextualFragment\s*\(/.test(sourceCode), false, 'Must not use Range.createContextualFragment');
    assert.equal(/\bjQuery\b|\$\s*\(/.test(sourceCode), false, 'Must have zero jQuery usage');
});

test('Controller cleans up all event listeners, workers, and abort controllers on disconnect', () => {
    assert.match(sourceCode, /removeEventListener\('liveux:captcha:reset'/);
    assert.match(sourceCode, /removeEventListener\('captcha:reset'/);
    assert.match(sourceCode, /removeEventListener\('pageshow'/);
    assert.match(sourceCode, /removeEventListener\('focus'/);
    assert.match(sourceCode, /removeEventListener\('turbo:before-cache'/);
    assert.match(sourceCode, /removeEventListener\('focusin'/);
    assert.match(sourceCode, /removeEventListener\('submit'/);
    assert.match(sourceCode, /removeEventListener\('reset'/);
    assert.match(sourceCode, /#abortInFlight\(\)/);
    assert.match(sourceCode, /worker\.terminate\(\)/);
    assert.match(sourceCode, /this\._pendingAutoSubmit/);
    assert.match(sourceCode, /this\._solvePromise === solvePromise/);
    assert.match(sourceCode, /clearTimeout\(this\._expiryTimer\)/);
    assert.match(sourceCode, /signal\.removeEventListener\('abort', onAbort\)/);
});

test('CSS exposes compact error message, Turnstile state borders, and reduced-motion rule', () => {
    assert.match(cssCode, /\.liveux-captcha__message\[hidden\]/);
    assert.match(cssCode, /\.liveux-captcha__icon\[hidden\]/);
    assert.match(cssCode, /--liveux-captcha-styled:\s*1;/);
    assert.match(cssCode, /\.liveux-captcha\s*>\s*\.liveux-captcha__body\[hidden\]\s*\{\s*display:\s*block\s*!important;\s*content-visibility:\s*visible\s*!important;/);
    assert.match(cssCode, /\.liveux-captcha:where\(/);
    assert.match(cssCode, /--_liveux-inh-bg:/);
    assert.match(cssCode, /:where\(\[data-liveux-theme="dark"\]\)/);
    assert.match(cssCode, /:where\(\[data-liveux-theme="light"\]\)/);
    assert.match(cssCode, /--_liveux-fb-bg:/);
    assert.match(cssCode, /font-family:\s*inherit;/);
    assert.match(cssCode, /text-align:\s*start;/);
    assert.match(cssCode, /\.liveux-captcha--loading \.liveux-captcha__altcha/);
    assert.match(cssCode, /\.liveux-captcha--verified \.liveux-captcha__altcha:not\(:disabled\)\s*\{\s*cursor:\s*default;/);
    assert.match(cssCode, /:not\(\.liveux-captcha--verified, \.liveux-captcha--error\)\)\s*\.liveux-captcha__altcha:hover:not\(:disabled\)/);
    assert.match(cssCode, /\.liveux-captcha--mode-compact\.liveux-captcha--error \.liveux-captcha__status/);
    assert.match(cssCode, /\.liveux-captcha--error \.liveux-captcha__turnstile/);
    assert.match(cssCode, /\.liveux-captcha--verified \.liveux-captcha__turnstile/);
    assert.match(cssCode, /(?:^|\n)\.liveux-captcha \.liveux-captcha__altcha\s*\{/);
    assert.match(cssCode, /\.liveux-captcha--mode-invisible \.liveux-captcha__turnstile-loading\s*\{\s*display:\s*none;/);
    assert.match(cssCode, /\.liveux-captcha--mode-invisible:not\(\.liveux-captcha--error, \.liveux-captcha--turnstile-interactive\) \.liveux-captcha__turnstile/);
    assert.match(cssCode, /@supports \(background: color-mix\(/);
    assert.match(cssCode, /@media \(prefers-reduced-motion: reduce\)/);
    assert.match(cssCode, /@media \(forced-colors: active\)/);
    assert.match(cssCode, /justify-content:\s*safe center;/);
    assert.match(cssCode, /\.liveux-captcha--skin-shadcn\[data-liveux-theme-override="light"\]/);
    assert.match(cssCode, /\.liveux-captcha--skin-bootstrap\[data-liveux-theme-override="dark"\]/);
    // skin="unstyled" omits .liveux-captcha on root: visual .liveux-captcha__* rules must be scoped under :where(.liveux-captcha) so unstyled buttons/icons are never stripped or rendered white-on-white
    assert.equal(/(?:^|\n)\s*\.liveux-captcha__(?!honeypot\[hidden\]|message\[hidden\]|icon\[hidden\]|hidden\b)/.test(cssCode), false, 'Visual .liveux-captcha__* rules must be scoped under .liveux-captcha / :where(.liveux-captcha) so skin="unstyled" is genuinely unstyled');
});

test('assets/package.json satisfies both Symfony AssetMapper and Webpack Encore stimulus-bridge contracts', () => {
    const pkgPath = path.resolve(__dirname, '../../assets/package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

    assert.equal(pkg.name, '@liveux/captcha-bundle');
    assert.equal(pkg.type, 'module');
    assert.deepEqual(pkg.sideEffects, ['**/*.css']);
    assert.equal(pkg.exports['.'], './controllers/captcha_controller.js');
    assert.equal(pkg.exports['./package.json'], './package.json');
    assert.equal(pkg.exports['./controllers/*'], './controllers/*');
    assert.equal(pkg.exports['./styles/*'], './styles/*');

    const ctrl = pkg.symfony?.controllers?.captcha;
    assert.ok(ctrl, 'Missing symfony.controllers.captcha definition');
    assert.equal(ctrl.name, 'liveux/captcha');
    assert.equal(ctrl.name.replace(/\//g, '--'), 'liveux--captcha');
    assert.equal(ctrl.fetch, 'lazy');
    assert.equal(ctrl.webpackMode, 'lazy');
    assert.equal(ctrl.enabled, true);
    assert.equal(ctrl.autoimport['@liveux/captcha-bundle/styles/captcha.css'], true);

    // Verify all referenced package files exist on disk (mirrors @symfony/stimulus-bridge resolution)
    const assetsDir = path.dirname(pkgPath);
    assert.ok(fs.existsSync(path.join(assetsDir, ctrl.main)), 'Controller main file must exist');
    assert.ok(fs.existsSync(path.join(assetsDir, 'styles/captcha.css')), 'Autoimported CSS file must exist');

    assert.equal(/dataset\.liveuxLoaded/.test(sourceCode), false, 'Dead dataset.liveuxLoaded attribute must stay removed');
    assert.match(sourceCode, /script\.nonce = cspNonce/);
    assert.match(sourceCode, /new Worker\(\/\* webpackIgnore: true \*\/ blobUrl\)/);
    assert.match(sourceCode, /self\.postMessage\(\{ ready: true \}\)/);
});

test('Stimulus controller executes solveAltcha, #setToken, reset, and disconnect without runtime errors', async () => {
    const createClassList = () => {
        const set = new Set();
        return {
            add: (...names) => names.forEach((n) => set.add(n)),
            remove: (...names) => names.forEach((n) => set.delete(n)),
            toggle: (name, force) => {
                if (force === undefined) {
                    if (set.has(name)) {
                        set.delete(name);
                        return false;
                    }
                    set.add(name);
                    return true;
                }
                if (force) {
                    set.add(name);
                    return true;
                }
                set.delete(name);
                return false;
            },
            contains: (name) => set.has(name),
            item: (index) => [...set][index] ?? null,
        };
    };

    const createElementMock = () => {
        const attrs = new Map();
        const dispatched = [];
        return {
            value: '',
            textContent: '',
            classList: createClassList(),
            setAttribute: (k, v) => attrs.set(k, String(v)),
            getAttribute: (k) => attrs.get(k) ?? null,
            removeAttribute: (k) => attrs.delete(k),
            dispatchEvent: (ev) => dispatched.push(ev.type),
            addEventListener: () => {},
            removeEventListener: () => {},
            closest: () => null,
            focus: () => {},
            _dispatched: dispatched,
        };
    };

    const executableCode = sourceCode
        .replace(/import\s+\{\s*Controller\s*\}\s+from\s+['"]@hotwired\/stimulus['"];/, '')
        .replace(/export\s+function\s+sha256FallbackHex/, 'function sha256FallbackHex')
        .replace(/export\s+default\s+class\s+extends\s+Controller/, 'class CaptchaController extends Controller');

    const windowListeners = new Map();
    const documentListeners = new Map();
    const sandbox = {
        Controller: class {
            constructor(el) {
                this.element = el;
            }
        },
        Event: class {
            constructor(type, opts) {
                this.type = type;
                this.bubbles = Boolean(opts?.bubbles);
            }
        },
        AbortController,
        TextEncoder,
        TextDecoder,
        crypto,
        btoa,
        atob,
        setTimeout: (fn, ms, ...args) => {
            const h = setTimeout(fn, ms, ...args);
            if (Number(ms) >= 1000 && typeof h?.unref === 'function') {
                h.unref();
            }
            return h;
        },
        clearTimeout,
        Date,
        Math,
        Number,
        String,
        Boolean,
        Array,
        WeakSet,
        Int32Array,
        Uint8Array,
        Promise,
        Error,
        JSON,
        parseInt,
        queueMicrotask,
        window: {
            addEventListener: (type, fn) => windowListeners.set(type, fn),
            removeEventListener: (type) => windowListeners.delete(type),
        },
        document: {
            addEventListener: (type, fn) => documentListeners.set(type, fn),
            removeEventListener: (type) => documentListeners.delete(type),
            visibilityState: 'visible',
            activeElement: null,
            documentElement: { classList: createClassList(), dataset: {} },
        },
    };

    vm.runInNewContext(`${executableCode}\nthis.CaptchaController = CaptchaController;`, sandbox);

    const rootEl = createElementMock();
    const tokenInput = createElementMock();
    const altchaButton = createElementMock();
    const altchaLabel = createElementMock();
    const altchaStatus = createElementMock();
    const altchaIconIdle = createElementMock();
    const altchaIconSpin = createElementMock();
    const altchaIconOk = createElementMock();

    const salt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    const secretNumber = 42;
    const challengeHash = crypto.createHash('sha256').update(salt + secretNumber).digest('hex');
    const signatureHex = 'a'.repeat(64);

    const ctrl = new sandbox.CaptchaController(rootEl);
    ctrl.providerValue = 'altcha';
    ctrl.formValue = 'login';
    ctrl.modeValue = 'checkbox';
    ctrl.themeValue = 'auto';
    ctrl.hasChallengeValue = true;
    ctrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: challengeHash,
        maxnumber: 200,
        salt,
        signature: signatureHex,
    });
    ctrl.hasChallengeUrlValue = false;
    ctrl.hasTokenInputTarget = true;
    ctrl.tokenInputTarget = tokenInput;
    ctrl.hasAltchaButtonTarget = true;
    ctrl.altchaButtonTarget = altchaButton;
    ctrl.hasAltchaLabelTarget = true;
    ctrl.altchaLabelTarget = altchaLabel;
    ctrl.hasAltchaStatusTarget = true;
    ctrl.altchaStatusTarget = altchaStatus;
    ctrl.hasAltchaIconIdleTarget = true;
    ctrl.altchaIconIdleTarget = altchaIconIdle;
    ctrl.hasAltchaIconSpinTarget = true;
    ctrl.altchaIconSpinTarget = altchaIconSpin;
    ctrl.hasAltchaIconOkTarget = true;
    ctrl.altchaIconOkTarget = altchaIconOk;
    ctrl.labelIdleValue = "I'm not a robot";
    ctrl.statusIdleValue = 'Click to verify';
    ctrl.labelLoadingValue = 'Verifying...';
    ctrl.statusLoadingValue = 'Running security check';
    ctrl.labelVerifiedValue = 'Verified';
    ctrl.statusVerifiedValue = 'Security check complete';
    ctrl.labelErrorValue = 'Error';
    ctrl.statusErrorValue = 'Error';

    // The initial nonce reported before connect() must not reset anything
    ctrl.resetNonceValueChanged('initial');
    assert.equal(altchaButton.getAttribute('aria-pressed'), null);

    ctrl.connect();
    try {
    const solved = await ctrl.solveAltcha();
    assert.equal(solved, true, 'solveAltcha() must succeed without throwing');
    assert.ok(tokenInput.value.length > 0, 'token input must receive solved base64 payload');
    assert.equal(altchaButton.getAttribute('aria-pressed'), 'true');
    assert.equal(altchaButton.getAttribute('aria-busy'), 'false');
    assert.equal(altchaIconIdle.hidden, true);
    assert.equal(altchaIconSpin.hidden, true);
    assert.equal(altchaIconOk.hidden, false);
    assert.equal(rootEl.classList.contains('liveux-captcha--verified'), true);
    assert.deepEqual(tokenInput._dispatched, ['input', 'change']);

    const decodedPayload = JSON.parse(Buffer.from(tokenInput.value, 'base64').toString('utf8'));
    assert.equal(decodedPayload.number, secretNumber);
    assert.equal(decodedPayload.challenge, challengeHash);
    assert.equal(decodedPayload.signature, signatureHex);

    // A new server nonce (token used up by a failed LiveAction save) must clear the token and the verified state
    ctrl.resetNonceValueChanged('used-1');
    assert.equal(tokenInput.value, '');
    assert.equal(rootEl.classList.contains('liveux-captcha--verified'), false);
    assert.equal(await ctrl.solveAltcha(), true);
    tokenInput._dispatched.length = 0;
    // Re-setting the same value must not fire input/change again (avoids extra LiveComponent re-renders)
    ctrl.resetNonceValueChanged('');
    assert.deepEqual(tokenInput._dispatched, []);

    // A server-side CAPTCHA error must stay visible after the reset (LiveComponent re-renders drop form errors)
    const messageEl = createElementMock();
    messageEl.hidden = true;
    ctrl.hasMessageTarget = true;
    ctrl.messageTarget = messageEl;
    ctrl.serverErrorValue = 'Security verification is invalid or expired.';
    ctrl.resetNonceValueChanged('used-2');
    assert.equal(messageEl.textContent, 'Security verification is invalid or expired.');
    assert.equal(messageEl.hidden, false);
    ctrl.serverErrorValue = '';
    ctrl.resetNonceValueChanged('used-3');
    assert.equal(messageEl.hidden, true, 'A reset without a server error must hide the old message');
    assert.equal(await ctrl.solveAltcha(), true);

    // Manual reset() must clear a visible server error banner so Turbo cache or later interactions do not keep stale errors
    ctrl.messageTarget.textContent = 'Stale error';
    ctrl.messageTarget.hidden = false;
    ctrl.reset();
    assert.equal(messageEl.textContent, '');
    assert.equal(messageEl.hidden, true, 'Manual reset() must clear any visible error message');

    // Solving (setting a non-empty token) must also hide any visible missing-token error banner
    ctrl.messageTarget.textContent = 'Please complete the security verification.';
    ctrl.messageTarget.hidden = false;
    assert.equal(await ctrl.solveAltcha(), true);
    assert.equal(messageEl.textContent, '');
    assert.equal(messageEl.hidden, true, 'Setting a solved token must clear any visible error message');

    // Race condition: in mode=auto when resetNonceValueChanged fires BEFORE challengeValueChanged during a DOM morph,
    // #acquireAltchaChallenge must still recognize the new challengeValue instead of reusing stale submitted flags.
    const prevMode = ctrl.modeValue;
    ctrl.modeValue = 'auto';
    ctrl._inlineChallengeUsed = true;
    ctrl._inlineChallengeSubmitted = true;
    const morphedSalt = `1234567890abcdef12345678?expires=${Math.floor(Date.now() / 1000) + 300}&s=1`;
    const morphedChallenge = crypto.createHash('sha256').update(morphedSalt + 13).digest('hex');
    ctrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: morphedChallenge,
        maxnumber: 200,
        salt: morphedSalt,
        signature: signatureHex,
    });
    // Note: challengeValueChanged() is intentionally NOT called yet
    ctrl.resetNonceValueChanged('used-race');
    await ctrl._solvePromise;
    assert.ok(tokenInput.value.length > 0, 'Auto-mode reset before challengeValueChanged must solve the newly morphed challenge');
    assert.equal(rootEl.classList.contains('liveux-captcha--verified'), true);
    ctrl.modeValue = prevMode;

    // Targeted reset for a different form must NOT reset a widget with empty formValue or different formValue
    const resetHandler = windowListeners.get('liveux:captcha:reset');
    assert.equal(typeof resetHandler, 'function');
    const prevFormVal = ctrl.formValue;
    ctrl.formValue = '';
    resetHandler({ detail: { form: 'other_form' } });
    assert.ok(tokenInput.value.length > 0, 'Targeted reset for other_form must not clear widget with empty formValue');
    ctrl.formValue = prevFormVal;

    // Zero-allocation ASCII integer encoding boundary check (n = 0 and multi-digit n = 1005)
    for (const boundaryN of [0, 1005]) {
        const bSalt = `abcdef0123456789abcdef01?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        ctrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(bSalt + boundaryN).digest('hex').toUpperCase(),
            maxnumber: 1500,
            salt: bSalt,
            signature: signatureHex.toUpperCase(),
        });
        ctrl.reset();
        assert.equal(await ctrl.solveAltcha(), true, `Zero-alloc solver must solve n=${boundaryN}`);
        const solvedObj = JSON.parse(Buffer.from(tokenInput.value, 'base64').toString('utf8'));
        assert.equal(solvedObj.number, boundaryN);
        assert.equal(solvedObj.signature, signatureHex, 'Uppercase signature hex must be normalized to lowercase');
    }

    // Disabled button (e.g. inside <fieldset disabled>) must refuse solveAltcha()
    ctrl.reset();
    altchaButton.disabled = true;
    assert.equal(await ctrl.solveAltcha(), false, 'Disabled altchaButton must not solve');
    altchaButton.disabled = false;
    assert.equal(await ctrl.solveAltcha(), true);

    // Simulated laptop sleep: returning to tab after ALTCHA token expired must reset the stale verified widget
    assert.ok(ctrl._tokenExpiresAt !== null);
    ctrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 10;
    const visHandler = documentListeners.get('visibilitychange');
    assert.equal(typeof visHandler, 'function');
    visHandler();
    assert.equal(tokenInput.value, '', 'Expired token must be cleared when tab becomes visible again');
    assert.equal(rootEl.classList.contains('liveux-captcha--verified'), false);
    assert.equal(await ctrl.solveAltcha(), true);

    // Browser bfcache pageshow (persisted: true) must clear consumed single-use token
    const pageShowHandler = windowListeners.get('pageshow');
    assert.equal(typeof pageShowHandler, 'function');
    pageShowHandler({ persisted: true });
    assert.equal(tokenInput.value, '');
    assert.equal(altchaButton.getAttribute('aria-pressed'), 'false');
    assert.equal(rootEl.classList.contains('liveux-captcha--verified'), false);

    // Unsubmitted inline challenge must remain solvable after reset when no challengeUrl endpoint is mounted
    const reSolvedBeforeSubmit = await ctrl.solveAltcha();
    assert.equal(reSolvedBeforeSubmit, true, 'Unsubmitted inline challenge must be reusable on reset without endpoint');

    // Once marked as submitted, resetting without an endpoint must reject reuse of consumed inline challenge
    ctrl._inlineChallengeSubmitted = true;
    ctrl.reset();
    const solvedAfterSubmit = await ctrl.solveAltcha();
    assert.equal(solvedAfterSubmit, false, 'Submitted inline challenge must not be reused after reset');

    // A visitor clock that runs ahead must not block the only available (inline) challenge
    const skewedSalt = `fedcba9876543210fedcba98?expires=${Math.floor(Date.now() / 1000) - 3600}&s=1`;
    ctrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(skewedSalt + 7).digest('hex'),
        maxnumber: 200,
        salt: skewedSalt,
        signature: signatureHex,
    });
    ctrl.challengeValueChanged();
    ctrl.reset();
    const solvedWithSkew = await ctrl.solveAltcha();
    assert.equal(solvedWithSkew, true, 'Inline challenge must be used when the client clock looks ahead and no endpoint exists');
    assert.equal(ctrl._expiryTimer, null, 'No expiry timer may be scheduled for an already-past client-side expiry');
    } finally {
        ctrl.disconnect();
    }
    assert.equal(ctrl._expiryTimer, null);
    assert.equal(ctrl._tokenExpiresAt, null);
    assert.equal(windowListeners.has('pageshow'), false);
    assert.equal(documentListeners.has('visibilitychange'), false);

    // Turnstile locale normalization: Symfony underscore locales (e.g. tr_TR) must become BCP-47 hyphenated lowercase (tr-tr)
    let capturedRenderOptions = null;
    const prevTsForLocale = sandbox.window.turnstile;
    const prevCreateElForLocale = sandbox.document.createElement;
    try {
    sandbox.window.turnstile = {
        render: (_box, opts) => {
            capturedRenderOptions = opts;
            return 'ts-widget-1';
        },
        reset: () => {
            throw new Error('detached iframe');
        },
        remove: () => {},
    };
    const tsRoot = createElementMock();
    const darkAncestorEl = createElementMock();
    darkAncestorEl.classList.add('dark');
    const tsBox = createElementMock();
    tsBox.replaceChildren = () => {};
    const tsToken = createElementMock();
    const tsCtrl = new sandbox.CaptchaController(tsRoot);
    tsCtrl.providerValue = 'turnstile';
    tsCtrl.formValue = 'login';
    tsCtrl.themeValue = 'auto';
    tsCtrl.turnstileSizeValue = 'normal';
    tsCtrl.localeValue = 'tr_TR';
    tsCtrl.hasSiteKeyValue = true;
    tsCtrl.siteKeyValue = '1x00000000000000000000AA';
    tsCtrl.hasTurnstileBoxTarget = true;
    tsCtrl.turnstileBoxTarget = tsBox;
    tsCtrl.hasTokenInputTarget = true;
    tsCtrl.tokenInputTarget = tsToken;
    tsRoot.parentElement = darkAncestorEl;
    tsCtrl.connect();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(capturedRenderOptions?.language, 'tr-tr');
    assert.equal(capturedRenderOptions?.action, 'login');
    assert.equal(capturedRenderOptions?.theme, 'dark', 'Ancestor .dark / data-bs-theme=dark must resolve Turnstile theme to dark');

    // Real-browser DOMTokenList has item(index); accessing classList/dataset getter on prototype throws Illegal invocation
    const realProto = {};
    Object.defineProperty(realProto, 'classList', {
        get() {
            if (this === realProto) {
                throw new TypeError('Illegal invocation');
            }
            return this._cl;
        },
        configurable: true,
    });
    const realDarkRoot = Object.create(realProto);
    realDarkRoot._cl = createClassList();
    realDarkRoot._cl.add('dark');
    assert.equal(sandbox.elementHasClass(realDarkRoot, 'dark'), true, 'elementHasClass() must accept real DOMTokenList with item() without invoking prototype getter');

    const realDatasetProto = {};
    Object.defineProperty(realDatasetProto, 'dataset', {
        get() {
            if (this === realDatasetProto) {
                throw new TypeError('Illegal invocation');
            }
            return this._ds;
        },
        configurable: true,
    });
    const clobberedDsEl = Object.create(realDatasetProto);
    clobberedDsEl._ds = { nodeType: 1 };
    assert.equal(sandbox.getSafeDataset(clobberedDsEl), null, 'getSafeDataset() must return null on clobbered dataset without throwing Illegal invocation');

    // Cross-realm subclass node: getUnclobberedProp() must walk prototype chain instead of stopping at immediate prototype
    const crossRealmBase = {};
    Object.defineProperty(crossRealmBase, 'parentElement', {
        get() {
            return this._realParent;
        },
        configurable: true,
    });
    const crossRealmSub = Object.create(crossRealmBase);
    Object.defineProperty(crossRealmSub, 'parentElement', {
        set(_v) {},
        configurable: true,
    });
    const crossRealmNode = Object.create(crossRealmSub);
    crossRealmNode._realParent = { tagName: 'DIV' };
    Object.defineProperty(crossRealmNode, 'parentElement', { value: { clobbered: true }, configurable: true });
    assert.equal(sandbox.getUnclobberedProp(crossRealmNode, 'parentElement', null), crossRealmNode._realParent, 'getUnclobberedProp() must walk past setter-only prototype descriptors for cross-realm nodes');

    // Turnstile callback + timeout-callback must set and clear token cleanly
    capturedRenderOptions.callback('ts-solved-token');
    assert.equal(tsToken.value, 'ts-solved-token');
    assert.equal(tsRoot.classList.contains('liveux-captcha--verified'), true);
    capturedRenderOptions['timeout-callback']();
    assert.equal(tsToken.value, '');
    assert.equal(tsRoot.classList.contains('liveux-captcha--verified'), false);

    // Dynamic theme/locale/size/mode changes must clear stale Turnstile tokens and apply appearance=interaction-only in invisible mode
    capturedRenderOptions.callback('ts-stale-before-remount');
    assert.equal(tsToken.value, 'ts-stale-before-remount');
    tsRoot.dataset = {};
    tsCtrl.themeValue = 'light';
    tsCtrl.modeValue = 'invisible';
    tsCtrl.localeValue = 'en_US';
    tsCtrl.turnstileSizeValue = 'flexible';
    tsCtrl.themeValueChanged('light');
    tsCtrl.localeValueChanged();
    tsCtrl.turnstileSizeValueChanged();
    tsCtrl.modeValueChanged();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(tsRoot.dataset.liveuxTheme, 'light');
    assert.equal(capturedRenderOptions?.theme, 'light');
    assert.equal(capturedRenderOptions?.language, 'en-us');
    assert.equal(capturedRenderOptions?.size, 'flexible');
    assert.equal(capturedRenderOptions?.appearance, 'interaction-only');
    assert.equal(capturedRenderOptions?.['response-field'], undefined, 'Classic non-live forms keep Turnstile response-field enabled');
    assert.equal(tsToken.value, '', 'Remounting Turnstile must clear any stale token from the destroyed widget');
    assert.equal(tsRoot.classList.contains('liveux-captcha--verified'), false);

    // LiveComponent Turnstile widget must set response-field=false so cf-turnstile-response cannot crash <form data-model="*">
    tsToken.dataset = { model: 'norender|contact[captcha]' };
    tsCtrl.modeValueChanged('checkbox');
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(capturedRenderOptions?.['response-field'], false);

    // siteKeyValueChanged while Turnstile mount is in-flight must pick up the latest siteKey instead of dropping the update
    tsCtrl._mountingTurnstile = true;
    tsCtrl.siteKeyValue = '3x00000000000000000000FF';
    tsCtrl.siteKeyValueChanged();
    assert.equal(tsCtrl._remountTurnstileQueued, true);
    tsCtrl._mountingTurnstile = false;
    tsCtrl.siteKeyValueChanged();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(capturedRenderOptions?.sitekey, '3x00000000000000000000FF');

    // If turnstile.reset() throws (e.g. modal detached iframe), reset() must recover by re-mounting
    capturedRenderOptions = null;
    tsCtrl.localeValue = 'invalid locale!';
    tsCtrl.reset();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(capturedRenderOptions?.language, 'auto');

    // If turnstile.render() silently returns undefined, _widgetId must remain null and fallback error must render
    let renderedErrorNode = null;
    sandbox.document.createElement = (tag) => {
        const el = createElementMock();
        el.tagName = tag.toUpperCase();
        return el;
    };
    tsBox.replaceChildren = (...nodes) => {
        renderedErrorNode = nodes[0] || null;
    };
    sandbox.window.turnstile.render = () => undefined;
    tsCtrl.turnstileErrorValue = 'Turnstile failed to load.';
    tsCtrl._widgetId = null;
    tsCtrl.reset();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(tsCtrl._widgetId, null, '_widgetId must stay null when turnstile.render returns undefined');
    assert.equal(renderedErrorNode?.textContent, 'Turnstile failed to load.');

    // turbo:before-cache must clear stale Turnstile error DOM even when _widgetId is null
    const beforeCacheHandler = documentListeners.get('turbo:before-cache');
    assert.equal(typeof beforeCacheHandler, 'function');
    beforeCacheHandler();
    assert.equal(renderedErrorNode, null, 'turbo:before-cache must wipe stale Turnstile error nodes');

    // Empty Turnstile siteKey must render error message immediately with error class instead of leaving loading spinner forever
    tsCtrl.siteKeyValue = '   ';
    tsCtrl.reset();
    assert.equal(renderedErrorNode?.textContent, 'Turnstile failed to load.');
    assert.equal(tsRoot.classList.contains('liveux-captcha--error'), true, 'Failed Turnstile load must mark root element with liveux-captcha--error');
    const tsMsg = createElementMock();
    tsMsg.hidden = true;
    tsCtrl.hasMessageTarget = true;
    tsCtrl.messageTarget = tsMsg;
    tsCtrl.errorMissingValue = 'Please complete the security verification.';
    tsCtrl._onFormSubmit({
        defaultPrevented: false,
        preventDefault: () => {},
        stopImmediatePropagation: () => {},
    });
    assert.equal(tsMsg.textContent, '', 'Failed Turnstile mount must not duplicate a second contradictory missing-token banner below turnstileBox');
    tsCtrl.disconnect();
    } finally {
        sandbox.window.turnstile = prevTsForLocale;
        sandbox.document.createElement = prevCreateElForLocale;
    }

    // Turnstile remount via siteKeyValueChanged() / themeValueChanged() / empty siteKey must invalidate stale widget callbacks
    const remountCallbacks = [];
    let remountIdCounter = 0;
    const prevTsForRemount = sandbox.window.turnstile;
    let remountCtrl = null;
    try {
    sandbox.window.turnstile = {
        render: (_box, opts) => {
            remountIdCounter += 1;
            remountCallbacks.push(opts);
            return `ts-remount-${remountIdCounter}`;
        },
        reset: () => {},
        remove: () => {},
    };
    const remountRoot = createElementMock();
    const remountBox = createElementMock();
    remountBox.replaceChildren = () => {};
    const remountToken = createElementMock();
    remountCtrl = new sandbox.CaptchaController(remountRoot);
    remountCtrl.providerValue = 'turnstile';
    remountCtrl.formValue = 'login';
    remountCtrl.themeValue = 'light';
    remountCtrl.hasSiteKeyValue = true;
    remountCtrl.siteKeyValue = '1x00000000000000000000AA';
    remountCtrl.hasTurnstileBoxTarget = true;
    remountCtrl.turnstileBoxTarget = remountBox;
    remountCtrl.hasTokenInputTarget = true;
    remountCtrl.tokenInputTarget = remountToken;
    remountCtrl.connect();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(remountCallbacks.length, 1);

    // Trigger remount via siteKeyValueChanged(); old widget A's callbacks must be ignored
    remountCtrl.siteKeyValue = '2x00000000000000000000AB';
    remountCtrl.siteKeyValueChanged();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(remountCallbacks.length, 2);
    remountCallbacks[1].callback('fresh-widget-b-token');
    assert.equal(remountToken.value, 'fresh-widget-b-token');
    remountCallbacks[0].callback('stale-widget-a-token');
    assert.equal(remountToken.value, 'fresh-widget-b-token', 'Stale callback from replaced Turnstile widget A must not overwrite widget B token');
    remountCallbacks[0]['expired-callback']();
    assert.equal(remountToken.value, 'fresh-widget-b-token', 'Stale expired-callback from replaced Turnstile widget A must not clear widget B token');

    // Empty siteKey remount must also invalidate widget B callbacks
    remountCtrl.siteKeyValue = '';
    remountCtrl.siteKeyValueChanged();
    await new Promise((r) => setTimeout(r, 0));
    remountCallbacks[1].callback('stale-widget-b-token');
    assert.equal(remountToken.value, '', 'Stale callback from removed Turnstile widget B must not overwrite empty-siteKey error state');
    assert.equal(remountRoot.classList.contains('liveux-captcha--verified'), false);
    } finally {
        remountCtrl?.disconnect();
        sandbox.window.turnstile = prevTsForRemount;
    }

    // providerValueChanged() must clear _pendingAutoSubmit, _preserveResetError, and _hasActiveServerError
    let altchaBtnFocusedAfterSwitch = false;
    const switchRoot = createElementMock();
    const switchToken = createElementMock();
    const switchBtn = createElementMock();
    switchBtn.focus = () => {
        altchaBtnFocusedAfterSwitch = true;
    };
    const switchMsg = createElementMock();
    switchMsg.hidden = true;
    const switchFormSubmitHandlers = [];
    const switchForm = {
        addEventListener: (t, fn) => {
            if (t === 'submit') switchFormSubmitHandlers.push(fn);
        },
        removeEventListener: () => {},
    };
    switchToken.form = switchForm;
    const switchCtrl = new sandbox.CaptchaController(switchRoot);
    switchCtrl.providerValue = 'altcha';
    switchCtrl.modeValue = 'auto';
    switchCtrl.hasChallengeUrlValue = true;
    switchCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
    switchCtrl.hasTokenInputTarget = true;
    switchCtrl.tokenInputTarget = switchToken;
    switchCtrl.hasAltchaButtonTarget = true;
    switchCtrl.altchaButtonTarget = switchBtn;
    switchCtrl.hasMessageTarget = true;
    switchCtrl.messageTarget = switchMsg;
    const prevFetchForSwitch = sandbox.fetch;
    try {
    sandbox.fetch = (_url, opts) => new Promise((_resolve, reject) => {
        opts?.signal?.addEventListener('abort', () => reject(new Error('Aborted')));
    });
    switchCtrl.connect();
    switchCtrl._preserveResetError = true;
    switchCtrl._hasActiveServerError = true;
    switchFormSubmitHandlers[0]({
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    });
    assert.equal(switchCtrl._pendingAutoSubmit, true);
    switchCtrl.providerValue = 'disabled';
    switchCtrl.providerValueChanged();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(switchCtrl._pendingAutoSubmit, false, 'providerValueChanged() must reset _pendingAutoSubmit');
    assert.equal(switchCtrl._preserveResetError, false, 'providerValueChanged() must reset _preserveResetError');
    assert.equal(switchCtrl._hasActiveServerError, false, 'providerValueChanged() must reset _hasActiveServerError');
    assert.equal(altchaBtnFocusedAfterSwitch, false, 'Aborting auto-submit via providerValueChanged() must not steal focus onto ALTCHA button');
    switchCtrl.disconnect();
    } finally {
        sandbox.fetch = prevFetchForSwitch;
    }

    // Shadow DOM: (1) form="..." must NOT leak across ShadowRoot into light-DOM document.getElementById(),
    // (2) retargeted liveux:captcha:reset must resolve via composedPath()[0],
    // (3) #resolveTurnstileTheme() must step out through ShadowRoot.host to enclosing light-DOM dark ancestor.
    {
        const origGetById = sandbox.document.getElementById;
        const lightDomForm = {
            tagName: 'FORM',
            addEventListener: () => {},
            removeEventListener: () => {},
        };
        sandbox.document.getElementById = (id) => (id === 'checkout' ? lightDomForm : null);
        try {
            const lightDarkWrapper = createElementMock();
            lightDarkWrapper.setAttribute('data-bs-theme', 'dark');
            const shadowHost = createElementMock();
            shadowHost.parentElement = lightDarkWrapper;
            const isolatedShadowRoot = {
                nodeType: 11,
                host: shadowHost,
                getElementById: () => null,
                addEventListener: () => {},
                removeEventListener: () => {},
            };
            const shWidget = createElementMock();
            shWidget.getRootNode = () => isolatedShadowRoot;
            const shToken = createElementMock();
            shToken.setAttribute('form', 'checkout');
            shToken.getRootNode = () => isolatedShadowRoot;
            const shCtrl = new sandbox.CaptchaController(shWidget);
            shCtrl.providerValue = 'turnstile';
            shCtrl.themeValue = 'auto';
            shCtrl.hasTokenInputTarget = true;
            shCtrl.tokenInputTarget = shToken;
            shCtrl.connect();
            assert.equal(shCtrl._form, null, 'Shadow DOM form="checkout" must not bind to an unrelated light-DOM <form id="checkout">');
            let shRenderedTheme = null;
            const prevTsSh = sandbox.window.turnstile;
            try {
            sandbox.window.turnstile = {
                render: (_b, opts) => {
                    shRenderedTheme = opts.theme;
                    return 'wid-shadow-theme';
                },
                remove: () => {},
                reset: () => {},
            };
            const shBox = createElementMock();
            shBox.replaceChildren = () => {};
            shCtrl.hasSiteKeyValue = true;
            shCtrl.siteKeyValue = '1x00000000000000000000AA';
            shCtrl.hasTurnstileBoxTarget = true;
            shCtrl.turnstileBoxTarget = shBox;
            shCtrl.themeValueChanged();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(shRenderedTheme, 'dark', '#resolveTurnstileTheme() must cross ShadowRoot.host to detect enclosing light-DOM dark theme');
            } finally {
                sandbox.window.turnstile = prevTsSh;
                shCtrl.disconnect();
            }

            // Retargeted liveux:captcha:reset inside Shadow DOM: event.target is shadowHost, composedPath()[0] is innerForm
            const innerForm = {
                tagName: 'FORM',
                contains: (el) => el === shWidget2,
                addEventListener: () => {},
                removeEventListener: () => {},
            };
            const shWidget2 = createElementMock();
            shWidget2.closest = (sel) => (sel === 'form' ? innerForm : null);
            const shToken2 = createElementMock();
            shToken2.form = innerForm;
            shToken2.value = 'solved-in-shadow';
            const shCtrl2 = new sandbox.CaptchaController(shWidget2);
            shCtrl2.providerValue = 'altcha';
            shCtrl2.modeValue = 'checkbox';
            shCtrl2.hasTokenInputTarget = true;
            shCtrl2.tokenInputTarget = shToken2;
            shCtrl2.connect();
            shToken2.value = 'solved-in-shadow';
            shCtrl2._onReset({
                target: shadowHost,
                composedPath: () => [innerForm, isolatedShadowRoot, shadowHost, sandbox.window],
                detail: {},
            });
            assert.equal(shToken2.value, '', 'Shadow DOM liveux:captcha:reset retargeted to shadowHost must reset widget via composedPath()[0]');
            shCtrl2.disconnect();

            // Cross-ShadowRoot focusin isolation: focusing <input form="checkout"> inside an open ShadowRoot must NOT trigger auto-solve on a light-DOM <form id="checkout">
            const lightCheckoutForm = {
                id: 'checkout',
                tagName: 'FORM',
                contains: () => false,
                addEventListener: () => {},
                removeEventListener: () => {},
            };
            const lightWidget = createElementMock();
            lightWidget.closest = (sel) => (sel === 'form' ? lightCheckoutForm : null);
            const lightToken = createElementMock();
            lightToken.form = lightCheckoutForm;
            const lightCtrl = new sandbox.CaptchaController(lightWidget);
            lightCtrl.providerValue = 'altcha';
            lightCtrl.modeValue = 'auto';
            lightCtrl.hasChallengeUrlValue = false;
            lightCtrl.hasChallengeValue = true;
            lightCtrl.challengeValue = JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(`aabbccddeeff001122334455?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&` + 2).digest('hex'),
                maxnumber: 50,
                salt: `aabbccddeeff001122334455?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`,
                signature: signatureHex,
            });
            lightCtrl.hasTokenInputTarget = true;
            lightCtrl.tokenInputTarget = lightToken;
            lightCtrl.connect();
            const shadowForeignInput = createElementMock();
            shadowForeignInput.setAttribute('form', 'checkout');
            shadowForeignInput.getRootNode = () => isolatedShadowRoot;
            const docFocusFn = documentListeners.get('focusin');
            assert.equal(typeof docFocusFn, 'function');
            docFocusFn({
                target: shadowHost,
                composedPath: () => [shadowForeignInput, isolatedShadowRoot, shadowHost, sandbox.document],
            });
            assert.equal(lightCtrl._solvePromise, null, 'Focusing <input form="checkout"> inside an unrelated ShadowRoot must not trigger auto-solve on light-DOM <form id="checkout">');
            lightCtrl.disconnect();
        } finally {
            sandbox.document.getElementById = origGetById;
        }
    }

    // 1. Short TTL / slight clock skew (1..5s left with challengeUrl): freshly-solved token must NOT immediately report expired and wipe itself on submit
    {
        const skewRoot = createElementMock();
        const skewToken = createElementMock();
        const skewFormSubmit = [];
        const skewForm = {
            addEventListener: (t, fn) => { if (t === 'submit') skewFormSubmit.push(fn); },
            removeEventListener: () => {},
        };
        skewToken.form = skewForm;
        const skewCtrl = new sandbox.CaptchaController(skewRoot);
        skewCtrl.providerValue = 'altcha';
        skewCtrl.modeValue = 'checkbox';
        skewCtrl.hasChallengeUrlValue = true;
        skewCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        skewCtrl.hasTokenInputTarget = true;
        skewCtrl.tokenInputTarget = skewToken;
        const shortSalt = `1234567890abcdef12345678?expires=${Math.floor(Date.now() / 1000) + 3}&s=1&`;
        const prevFetchSkew = sandbox.fetch;
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
            text: async () => JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(shortSalt + 4).digest('hex'),
                maxnumber: 50,
                salt: shortSalt,
                signature: signatureHex,
            }),
        });
        skewCtrl.connect();
        try {
            assert.equal(await skewCtrl.solveAltcha(), true);
            assert.ok(skewToken.value !== '', 'Token must be populated after solve');
            const subEvt = {
                defaultPrevented: false,
                preventDefault() { this.defaultPrevented = true; },
                stopImmediatePropagation() {},
            };
            skewFormSubmit[0](subEvt);
            assert.equal(subEvt.defaultPrevented, false, 'Freshly-solved token within 5s lead window must not immediately expire and block form submit');
            assert.ok(skewToken.value !== '', 'Freshly-solved token within 5s lead window must not be wiped on submit');
        } finally {
            skewCtrl.disconnect();
            sandbox.fetch = prevFetchSkew;
        }
    }

    // 2. ALTCHA mode="auto"/"invisible" must NOT immediately auto-solve and erase serverErrorValue on connect() (autofocus) or turbo:morph-element
    {
        const autoErrSalt = `abcdef1234567890abcdef12?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const autoErrChallenge = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(autoErrSalt + 3).digest('hex'),
            maxnumber: 50,
            salt: autoErrSalt,
            signature: signatureHex,
        });
        const autoInput = createElementMock();
        const autoForm = {
            contains: (el) => el === autoInput,
            addEventListener: () => {},
            removeEventListener: () => {},
        };
        const prevActive = sandbox.document.activeElement;
        sandbox.document.activeElement = autoInput;
        try {
            const aeRoot = createElementMock();
            const aeToken = createElementMock();
            aeToken.form = autoForm;
            const aeMsg = createElementMock();
            aeMsg.hidden = true;
            const aeCtrl = new sandbox.CaptchaController(aeRoot);
            aeCtrl.providerValue = 'altcha';
            aeCtrl.modeValue = 'auto';
            aeCtrl.hasChallengeUrlValue = false;
            aeCtrl.hasChallengeValue = true;
            aeCtrl.challengeValue = autoErrChallenge;
            aeCtrl.hasServerErrorValue = true;
            aeCtrl.serverErrorValue = 'Server verification failed.';
            aeCtrl.hasTokenInputTarget = true;
            aeCtrl.tokenInputTarget = aeToken;
            aeCtrl.hasMessageTarget = true;
            aeCtrl.messageTarget = aeMsg;
            aeCtrl.connect();
            assert.equal(aeCtrl._solvePromise, null, 'connect() with serverErrorValue in auto mode must not immediately auto-solve and erase the error');
            assert.equal(aeMsg.textContent, 'Server verification failed.');
            assert.equal(aeRoot.classList.contains('liveux-captcha--error'), true);

            // turbo:morph-element with active serverErrorValue while focus is inside form must also preserve error without auto-solving
            aeCtrl._onTurboMorphElement({ target: aeRoot });
            await new Promise((r) => queueMicrotask(r));
            assert.equal(aeCtrl._solvePromise, null, 'turbo:morph-element with serverErrorValue in auto mode must not immediately auto-solve and erase the error');
            assert.equal(aeMsg.textContent, 'Server verification failed.');
            assert.equal(aeRoot.classList.contains('liveux-captcha--error'), true);
            aeCtrl.disconnect();
        } finally {
            sandbox.document.activeElement = prevActive;
        }
    }

    // 3. #liveComponentModelStatus() must prefer bound this._liveComponent over DOM-clobbered liveEl.__component (<input name="__component">)
    {
        const clobberInput = Object.assign(createElementMock(), { nodeType: 1 });
        const clobberLiveForm = createElementMock();
        clobberLiveForm.setAttribute('data-controller', 'live');
        clobberLiveForm.__component = clobberInput;
        const liveListeners = new Map();
        clobberLiveForm.addEventListener = (t, fn) => liveListeners.set(t, fn);
        clobberLiveForm.removeEventListener = (t) => liveListeners.delete(t);
        const lcRoot = createElementMock();
        lcRoot.closest = (sel) => (sel === '[data-controller~="live"]' || sel === 'form' ? clobberLiveForm : null);
        const lcToken = createElementMock();
        lcToken.dataset = {};
        lcToken.name = 'contact[captcha]';
        lcToken.form = clobberLiveForm;
        const lcCtrl = new sandbox.CaptchaController(lcRoot);
        lcCtrl.providerValue = 'altcha';
        lcCtrl.modeValue = 'checkbox';
        lcCtrl.hasTokenInputTarget = true;
        lcCtrl.tokenInputTarget = lcToken;
        lcCtrl.connect();
        // Fire live:connect with the real component instance while liveEl.__component stays clobbered by <input name="__component">
        const realComp = {
            on: () => {},
            off: () => {},
            valueStore: { has: (key) => key === 'contact.captcha' },
        };
        const origNode = sandbox.Node;
        sandbox.Node = function FakeNode() {};
        Object.setPrototypeOf(clobberInput, sandbox.Node.prototype);
        try {
            liveListeners.get('live:connect')({ detail: { component: realComp } });
            assert.equal(lcToken.dataset.model, 'norender|contact[captcha]', '#liveComponentModelStatus() must use bound this._liveComponent when liveEl.__component is DOM-clobbered');
        } finally {
            sandbox.Node = origNode;
            lcCtrl.disconnect();
        }
    }

    // 4. LiveComponent render:finished must restore stripped liveux-captcha--error / --loading root classes and preserve client ALTCHA error
    {
        const renderCallbacks = [];
        const mockLiveComp = {
            on: (evt, fn) => { if (evt === 'render:finished') renderCallbacks.push(fn); },
            off: () => {},
            valueStore: { has: () => false },
        };
        const liveHost = createElementMock();
        liveHost.setAttribute('data-controller', 'live');
        liveHost.__component = mockLiveComp;
        liveHost.addEventListener = () => {};
        liveHost.removeEventListener = () => {};
        const rfRoot = createElementMock();
        rfRoot.closest = (sel) => (sel === '[data-controller~="live"]' ? liveHost : null);
        const rfToken = createElementMock();
        const rfCtrl = new sandbox.CaptchaController(rfRoot);
        rfCtrl.providerValue = 'altcha';
        rfCtrl.modeValue = 'auto';
        rfCtrl.hasChallengeUrlValue = false;
        rfCtrl.hasChallengeValue = false;
        rfCtrl.hasTokenInputTarget = true;
        rfCtrl.tokenInputTarget = rfToken;
        rfCtrl.connect();
        // Trigger client-side ALTCHA error (no challenge configured)
        assert.equal(await rfCtrl.solveAltcha(), false);
        assert.equal(rfRoot.classList.contains('liveux-captcha--error'), true);
        // Simulate Idiomorph stripping client-added root class on LiveComponent re-render
        rfRoot.classList.remove('liveux-captcha--error');
        renderCallbacks[0]();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(rfRoot.classList.contains('liveux-captcha--error'), true, 'LiveComponent render:finished must restore stripped liveux-captcha--error class');
        assert.equal(rfCtrl._solvePromise, null, 'LiveComponent render:finished must not restart auto-solve over an active client ALTCHA error');
        // In-flight retry after error must restore --loading without re-adding --error simultaneously
        rfCtrl._solvePromise = Promise.resolve(false);
        rfRoot.classList.remove('liveux-captcha--error', 'liveux-captcha--loading');
        renderCallbacks[0]();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(rfRoot.classList.contains('liveux-captcha--loading'), true);
        assert.equal(rfRoot.classList.contains('liveux-captcha--error'), false, 'In-flight retry must not combine --loading and --error');
        rfCtrl._solvePromise = null;
        // _onTurboMorphElement must clear _altchaError so a subsequent render:finished does not repaint stale error
        rfCtrl.modeValue = 'checkbox';
        rfCtrl._onTurboMorphElement({ target: rfRoot });
        await new Promise((r) => queueMicrotask(r));
        assert.equal(rfCtrl._altchaError, false, '_onTurboMorphElement must reset _altchaError');
        rfCtrl.disconnect();
    }

    // 5. Turbo Drive submit (preventDefault() + turbo:submit-start) must mark inline-only ALTCHA challenge as submitted so turbo:before-cache strips it
    {
        const tdListeners = new Map();
        const tdForm = {
            addEventListener: (t, fn) => tdListeners.set(t, fn),
            removeEventListener: (t) => tdListeners.delete(t),
            contains: () => false,
        };
        const tdRoot = createElementMock();
        let tdRemovedAttr = null;
        tdRoot.removeAttribute = (name) => { tdRemovedAttr = name; };
        const tdToken = createElementMock();
        tdToken.form = tdForm;
        const tdSalt = `556677889900aabbccddeeff?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const tdCtrl = new sandbox.CaptchaController(tdRoot);
        tdCtrl.providerValue = 'altcha';
        tdCtrl.modeValue = 'checkbox';
        tdCtrl.hasChallengeUrlValue = false;
        tdCtrl.hasChallengeValue = true;
        tdCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(tdSalt + 3).digest('hex'),
            maxnumber: 50,
            salt: tdSalt,
            signature: signatureHex,
        });
        tdCtrl.hasTokenInputTarget = true;
        tdCtrl.tokenInputTarget = tdToken;
        tdCtrl.connect();
        assert.equal(await tdCtrl.solveAltcha(), true);
        const turboSubmitEvt = {
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        };
        tdListeners.get('submit')(turboSubmitEvt);
        // Turbo Drive FormSubmitObserver cancels native submit and dispatches turbo:submit-start on form
        turboSubmitEvt.preventDefault();
        // turbo:submit-start with formnovalidate submitter (e.g. FormFlow Previous/Reset) must NOT mark inline challenge as submitted
        tdListeners.get('turbo:submit-start')?.({
            detail: { formSubmission: { submitter: { formNoValidate: true, hasAttribute: (a) => a === 'formnovalidate' } } },
        });
        assert.equal(tdCtrl._inlineChallengeSubmitted, false, 'turbo:submit-start for formnovalidate submitter must not mark inline challenge as submitted');
        // Normal Turbo Drive submit marks inline challenge as submitted
        tdListeners.get('turbo:submit-start')?.({});
        await new Promise((r) => queueMicrotask(r));
        assert.equal(tdCtrl._inlineChallengeSubmitted, true, 'turbo:submit-start must mark inline ALTCHA challenge as submitted');
        documentListeners.get('turbo:before-cache')();
        assert.equal(tdRemovedAttr, 'data-liveux--captcha-challenge-value', 'turbo:before-cache must strip spent inline challenge after Turbo Drive submit');
        tdCtrl.disconnect();
        assert.equal(tdListeners.has('turbo:submit-start'), false, 'disconnect() must remove turbo:submit-start listener from form');
    }

    // 6. solveAltcha() re-entrancy: synchronous input listener calling reset() or disconnect() must see verified state and must NOT be overwritten or leak _expiryTimer
    {
        const reRoot = createElementMock();
        const reBtn = createElementMock();
        const reToken = createElementMock();
        let sawVerifiedInInputListener = false;
        const reSalt = `aabbccddeeff112233445566?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const reCtrl = new sandbox.CaptchaController(reRoot);
        reCtrl.providerValue = 'altcha';
        reCtrl.modeValue = 'checkbox';
        reCtrl.hasChallengeUrlValue = false;
        reCtrl.hasChallengeValue = true;
        reCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(reSalt + 2).digest('hex'),
            maxnumber: 50,
            salt: reSalt,
            signature: signatureHex,
        });
        reCtrl.hasTokenInputTarget = true;
        reCtrl.tokenInputTarget = reToken;
        reCtrl.hasAltchaButtonTarget = true;
        reCtrl.altchaButtonTarget = reBtn;
        const origDispatch = reToken.dispatchEvent;
        reToken.dispatchEvent = (evt) => {
            origDispatch(evt);
            if (evt.type === 'input' && reToken.value !== '') {
                sawVerifiedInInputListener = reRoot.classList.contains('liveux-captcha--verified')
                    && reBtn.getAttribute('aria-pressed') === 'true';
                reCtrl.disconnect();
            }
        };
        reCtrl.connect();
        assert.equal(await reCtrl.solveAltcha(), true);
        assert.equal(sawVerifiedInInputListener, true, 'input listener fired by solveAltcha() must already see verified DOM/ARIA state');
        assert.equal(reCtrl._expiryTimer, null, 'Disconnecting inside synchronous input listener must not leak _expiryTimer');
    }

    // 7. WHATWG HTML §4.10.16: Turnstile widget inside the first <legend> child of <fieldset disabled> (preceded by a non-legend <div>) is NOT disabled
    {
        const headerDiv = { tagName: 'DIV', nextElementSibling: null };
        const firstLegend = {
            tagName: 'LEGEND',
            contains: (el) => el === legRoot,
            nextElementSibling: null,
        };
        headerDiv.nextElementSibling = firstLegend;
        const fsWithPrefix = {
            tagName: 'FIELDSET',
            disabled: true,
            hasAttribute: (attr) => attr === 'disabled',
            firstElementChild: headerDiv,
            children: [headerDiv, firstLegend],
            parentElement: null,
        };
        firstLegend.parentElement = fsWithPrefix;
        const legRoot = createElementMock();
        legRoot.parentElement = firstLegend;
        const legToken = createElementMock();
        const legSubmitHandlers = [];
        legToken.form = {
            addEventListener: (t, fn) => { if (t === 'submit') legSubmitHandlers.push(fn); },
            removeEventListener: () => {},
        };
        const legCtrl = new sandbox.CaptchaController(legRoot);
        legCtrl.providerValue = 'turnstile';
        legCtrl.hasTokenInputTarget = true;
        legCtrl.tokenInputTarget = legToken;
        legCtrl.hasAltchaButtonTarget = false;
        legCtrl.connect();
        const legSubEvt = {
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        };
        legSubmitHandlers[0](legSubEvt);
        assert.equal(legSubEvt.defaultPrevented, true, 'Turnstile widget inside first <legend> child of <fieldset disabled> (even after a <div>) is enabled and must still guard form submit');
        legCtrl.disconnect();
    }

    // 8. solveAltcha() must clear stale serverError banner & preservation flags before loading/failing
    {
        const retryRoot = createElementMock();
        const retryMsg = createElementMock();
        retryMsg.hidden = false;
        retryMsg.textContent = 'Stale server error.';
        const retryToken = createElementMock();
        const retryCtrl = new sandbox.CaptchaController(retryRoot);
        retryCtrl.providerValue = 'altcha';
        retryCtrl.modeValue = 'checkbox';
        retryCtrl.hasChallengeUrlValue = false;
        retryCtrl.hasChallengeValue = false;
        retryCtrl.hasTokenInputTarget = true;
        retryCtrl.tokenInputTarget = retryToken;
        retryCtrl.hasMessageTarget = true;
        retryCtrl.messageTarget = retryMsg;
        retryCtrl.connect();
        retryCtrl._preserveResetError = true;
        retryCtrl._hasActiveServerError = true;
        assert.equal(await retryCtrl.solveAltcha(), false);
        assert.equal(retryMsg.textContent, '', 'solveAltcha() retry must clear stale server error banner');
        assert.equal(retryMsg.hidden, true, 'solveAltcha() retry must hide stale server error banner');
        assert.equal(retryCtrl._preserveResetError, false);
        assert.equal(retryCtrl._hasActiveServerError, false);
        retryCtrl.disconnect();
    }

    // 9. #mountTurnstile() remount (e.g. themeValueChanged) must clear stale client error banner when no serverError is active
    {
        const tmRoot = createElementMock();
        const tmBox = createElementMock();
        tmBox.replaceChildren = () => {};
        const tmToken = createElementMock();
        const tmMsg = createElementMock();
        tmMsg.hidden = true;
        const prevTsTm = sandbox.window.turnstile;
        try {
        sandbox.window.turnstile = {
            render: () => 'wid-tm-clean',
            reset: () => {},
            remove: () => {},
        };
        const tmCtrl = new sandbox.CaptchaController(tmRoot);
        tmCtrl.providerValue = 'turnstile';
        tmCtrl.themeValue = 'light';
        tmCtrl.hasSiteKeyValue = true;
        tmCtrl.siteKeyValue = '1x00000000000000000000AA';
        tmCtrl.hasTurnstileBoxTarget = true;
        tmCtrl.turnstileBoxTarget = tmBox;
        tmCtrl.hasTokenInputTarget = true;
        tmCtrl.tokenInputTarget = tmToken;
        tmCtrl.hasMessageTarget = true;
        tmCtrl.messageTarget = tmMsg;
        tmCtrl.errorMissingValue = 'Please complete verification.';
        tmCtrl.connect();
        await new Promise((r) => setTimeout(r, 0));
        // Simulate submit before solving -> sets client error message
        tmCtrl._onFormSubmit({
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        });
        assert.equal(tmMsg.textContent, 'Please complete verification.');
        // Toggle theme -> remounts Turnstile and must clear stale client error banner
        tmCtrl.themeValue = 'dark';
        tmCtrl.themeValueChanged();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(tmMsg.textContent, '', '#mountTurnstile() remount must clear stale client error banner');
        assert.equal(tmMsg.hidden, true);
        tmCtrl.disconnect();
        } finally {
            sandbox.window.turnstile = prevTsTm;
        }
    }

    // 10. _onFormSubmit must clear _pendingAutoSubmit before calling requestSubmit() so re-entrant submits are not silently dropped
    {
        const reSubRoot = createElementMock();
        const reSubToken = createElementMock();
        const reSubFormHandlers = [];
        let reSubSeenPendingDuringRequestSubmit = null;
        const reSubForm = {
            addEventListener: (t, fn) => { if (t === 'submit') reSubFormHandlers.push(fn); },
            removeEventListener: () => {},
            requestSubmit: () => {
                reSubSeenPendingDuringRequestSubmit = reSubCtrl._pendingAutoSubmit;
            },
        };
        reSubToken.form = reSubForm;
        const reSubSalt = `223344556677889900aabbcc?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const reSubCtrl = new sandbox.CaptchaController(reSubRoot);
        reSubCtrl.providerValue = 'altcha';
        reSubCtrl.modeValue = 'auto';
        reSubCtrl.hasChallengeUrlValue = false;
        reSubCtrl.hasChallengeValue = true;
        reSubCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(reSubSalt + 3).digest('hex'),
            maxnumber: 50,
            salt: reSubSalt,
            signature: signatureHex,
        });
        reSubCtrl.hasTokenInputTarget = true;
        reSubCtrl.tokenInputTarget = reSubToken;
        reSubCtrl.connect();
        reSubFormHandlers[0]({
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        });
        await reSubCtrl._solvePromise;
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(reSubSeenPendingDuringRequestSubmit, false, '_pendingAutoSubmit must be cleared before calling requestSubmit()');
        reSubCtrl.disconnect();
    }

    // 11. _onTurboMorphElement preserving a valid ALTCHA token must restore verified button/ARIA state if Idiomorph reset the inner DOM
    {
        const vmRoot = createElementMock();
        const vmBtn = createElementMock();
        const vmToken = createElementMock();
        const vmSalt = `3344556677889900aabbccdd?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const vmCtrl = new sandbox.CaptchaController(vmRoot);
        vmCtrl.providerValue = 'altcha';
        vmCtrl.modeValue = 'checkbox';
        vmCtrl.labelVerifiedValue = 'Verified';
        vmCtrl.statusVerifiedValue = 'Done';
        vmCtrl.hasTokenInputTarget = true;
        vmCtrl.tokenInputTarget = vmToken;
        vmCtrl.hasAltchaButtonTarget = true;
        vmCtrl.altchaButtonTarget = vmBtn;
        vmCtrl.connect();
        const vmPayload = btoa(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'a'.repeat(64),
            number: 1,
            salt: vmSalt,
            signature: signatureHex,
        }));
        vmToken.value = vmPayload;
        vmCtrl._lastSolvedToken = vmPayload;
        vmRoot.classList.remove('liveux-captcha--verified');
        vmBtn.setAttribute('aria-pressed', 'false');
        vmCtrl._onTurboMorphElement({ target: vmRoot });
        await new Promise((r) => queueMicrotask(r));
        assert.equal(vmRoot.classList.contains('liveux-captcha--verified'), true, '_onTurboMorphElement with valid token must restore liveux-captcha--verified');
        assert.equal(vmBtn.getAttribute('aria-pressed'), 'true', '_onTurboMorphElement with valid token must restore aria-pressed=true');
        vmCtrl.disconnect();
    }

    // 12. reset() auto-solving ALTCHA must disarm previously attached focusin listeners on document and form
    {
        const rf2FormListeners = new Map();
        const rf2Form = {
            id: 'rf2-form',
            contains: () => false,
            addEventListener: (t, fn) => rf2FormListeners.set(t, fn),
            removeEventListener: (t) => rf2FormListeners.delete(t),
        };
        const rf2Root = createElementMock();
        rf2Root.closest = (sel) => (sel === 'form' ? rf2Form : null);
        const rf2Token = createElementMock();
        rf2Token.form = rf2Form;
        const rf2Salt = `44556677889900aabbccddee?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const rf2Ctrl = new sandbox.CaptchaController(rf2Root);
        rf2Ctrl.providerValue = 'altcha';
        rf2Ctrl.modeValue = 'auto';
        rf2Ctrl.hasChallengeUrlValue = false;
        rf2Ctrl.hasChallengeValue = true;
        rf2Ctrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(rf2Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: rf2Salt,
            signature: signatureHex,
        });
        rf2Ctrl.hasTokenInputTarget = true;
        rf2Ctrl.tokenInputTarget = rf2Token;
        rf2Ctrl.connect();
        assert.equal(rf2FormListeners.has('focusin'), true, 'Unfocused auto-mode form arms focusin listener');
        rf2Ctrl.reset();
        assert.equal(rf2FormListeners.has('focusin'), false, 'reset() immediately auto-solving ALTCHA must disarm dangling focusin listeners');
        await rf2Ctrl._solvePromise;
        rf2Ctrl.disconnect();
    }

    // 13. #scheduleTokenExpiry() returning early (no ?expires=) must clear any stale _tokenExpiresAt from a prior challenge
    {
        const expRoot = createElementMock();
        const expToken = createElementMock();
        const expCtrl = new sandbox.CaptchaController(expRoot);
        expCtrl.providerValue = 'altcha';
        expCtrl.modeValue = 'checkbox';
        expCtrl.hasChallengeUrlValue = true;
        expCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        expCtrl.hasTokenInputTarget = true;
        expCtrl.tokenInputTarget = expToken;
        const firstSalt = `556677889900112233445566?expires=${Math.floor(Date.now() / 1000) + 120}&s=1&`;
        const secondSalt = '667788990011223344556677&s=1&';
        let fetchCallCount = 0;
        const prevFetchExp = sandbox.fetch;
        sandbox.fetch = async () => {
            fetchCallCount += 1;
            const salt = fetchCallCount === 1 ? firstSalt : secondSalt;
            return {
                ok: true,
                headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
                text: async () => JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: crypto.createHash('sha256').update(salt + 3).digest('hex'),
                    maxnumber: 50,
                    salt,
                    signature: signatureHex,
                }),
            };
        };
        expCtrl.connect();
        try {
            assert.equal(await expCtrl.solveAltcha(), true);
            assert.ok(expCtrl._tokenExpiresAt !== null, 'First challenge schedules _tokenExpiresAt');
            // External code clears token input without calling reset()
            expToken.value = '';
            assert.equal(await expCtrl.solveAltcha(), true);
            assert.equal(expCtrl._tokenExpiresAt, null, '#scheduleTokenExpiry() early return must clear stale _tokenExpiresAt from prior challenge');
        } finally {
            expCtrl.disconnect();
            sandbox.fetch = prevFetchExp;
        }
    }

    // 14. Clean Turbo 8 morph (_onTurboMorphElement without serverErrorValue) must clear stale _preserveResetError and error UI
    {
        const tm2Root = createElementMock();
        const tm2Msg = createElementMock();
        tm2Msg.hidden = true;
        const tm2Token = createElementMock();
        const tm2Ctrl = new sandbox.CaptchaController(tm2Root);
        tm2Ctrl.providerValue = 'altcha';
        tm2Ctrl.modeValue = 'checkbox';
        tm2Ctrl.hasTokenInputTarget = true;
        tm2Ctrl.tokenInputTarget = tm2Token;
        tm2Ctrl.hasMessageTarget = true;
        tm2Ctrl.messageTarget = tm2Msg;
        tm2Ctrl.connect();
        tm2Ctrl.hasServerErrorValue = true;
        tm2Ctrl.serverErrorValue = 'Security verification failed.';
        tm2Ctrl.resetNonceValueChanged('n-morph-1');
        assert.equal(tm2Ctrl._preserveResetError, true);
        assert.equal(tm2Msg.textContent, 'Security verification failed.');
        // Clean Turbo 8 morph omits serverErrorValue
        tm2Ctrl.serverErrorValue = '';
        tm2Ctrl.serverErrorValueChanged('');
        tm2Ctrl._onTurboMorphElement({ target: tm2Root });
        await new Promise((r) => queueMicrotask(r));
        assert.equal(tm2Ctrl._preserveResetError, false, 'Clean Turbo 8 morph must clear stale _preserveResetError');
        assert.equal(tm2Root.classList.contains('liveux-captcha--error'), false, 'Clean Turbo 8 morph must remove liveux-captcha--error');
        assert.equal(tm2Msg.textContent, '', 'Clean Turbo 8 morph must clear stale error message');
        assert.equal(tm2Msg.hidden, true);
        tm2Ctrl.disconnect();
    }

    // 15. _onTurboResume must NOT repeatedly retry a failed Turnstile mount on unrelated turbo:load / turbo:render / turbo:morph events
    {
        let renderAttempts = 0;
        const prevTsFail = sandbox.window.turnstile;
        try {
        sandbox.window.turnstile = {
            render: () => {
                renderAttempts += 1;
                return undefined;
            },
            remove: () => {},
            reset: () => {},
        };
        const tfRoot = createElementMock();
        const tfBox = createElementMock();
        tfBox.replaceChildren = () => {};
        const tfToken = createElementMock();
        const tfCtrl = new sandbox.CaptchaController(tfRoot);
        tfCtrl.providerValue = 'turnstile';
        tfCtrl.hasSiteKeyValue = true;
        tfCtrl.siteKeyValue = '1x00000000000000000000AA';
        tfCtrl.hasTurnstileBoxTarget = true;
        tfCtrl.turnstileBoxTarget = tfBox;
        tfCtrl.hasTokenInputTarget = true;
        tfCtrl.tokenInputTarget = tfToken;
        tfCtrl.connect();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(renderAttempts, 1);
        assert.equal(tfCtrl._turnstileFailed, true);
        // Unrelated turbo:load / turbo:render / turbo:morph must NOT re-attempt mounting Turnstile
        documentListeners.get('turbo:load')();
        documentListeners.get('turbo:render')();
        documentListeners.get('turbo:morph')();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(renderAttempts, 1, 'Failed Turnstile mount must not retry on unrelated turbo:load/render/morph events');
        // After turbo:before-cache clears _turnstileFailed, returning via turbo:load DOES recover
        documentListeners.get('turbo:before-cache')();
        documentListeners.get('turbo:load')();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(renderAttempts, 2, 'Turnstile must still recover on turbo:load after turbo:before-cache');
        tfCtrl.disconnect();
        } finally {
            sandbox.window.turnstile = prevTsFail;
        }
    }

    // 16. _onFormReset / _resetCheckTimer must NOT fire reset() while cached (_cachedForTurbo) or after #resetForCache()
    {
        let cacheResetRenderCount = 0;
        const prevTsCache = sandbox.window.turnstile;
        try {
        sandbox.window.turnstile = {
            render: () => {
                cacheResetRenderCount += 1;
                return `wid-cache-${cacheResetRenderCount}`;
            },
            remove: () => {},
            reset: () => {},
        };
        const crRoot = createElementMock();
        const crBox = createElementMock();
        crBox.replaceChildren = () => {};
        const crToken = createElementMock();
        const crCtrl = new sandbox.CaptchaController(crRoot);
        crCtrl.providerValue = 'turnstile';
        crCtrl.hasSiteKeyValue = true;
        crCtrl.siteKeyValue = '1x00000000000000000000AA';
        crCtrl.hasTurnstileBoxTarget = true;
        crCtrl.turnstileBoxTarget = crBox;
        crCtrl.hasTokenInputTarget = true;
        crCtrl.tokenInputTarget = crToken;
        crCtrl.connect();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(cacheResetRenderCount, 1);
        // Case A: form.reset() fires right before turbo:before-cache on the same tick
        crCtrl._onFormReset({ defaultPrevented: false });
        documentListeners.get('turbo:before-cache')();
        assert.equal(crCtrl._resetCheckTimer, null, '#resetForCache() must cancel pending _resetCheckTimer');
        // Case B: application turbo:before-cache listener calls form.reset() after #resetForCache()
        crCtrl._onFormReset({ defaultPrevented: false });
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(crCtrl._cachedForTurbo, true, '_onFormReset must not clear _cachedForTurbo while cached');
        assert.equal(cacheResetRenderCount, 1, '_onFormReset during turbo:before-cache must not remount Turnstile while cached');
        crCtrl.disconnect();
        } finally {
            sandbox.window.turnstile = prevTsCache;
        }
    }

    // 17. _onTurboMorphElement expired-token branch must preserve liveux-captcha--error when serverErrorValue is active
    {
        const expMorphRoot = createElementMock();
        const expMorphToken = createElementMock();
        const expMorphMsg = createElementMock();
        expMorphMsg.hidden = true;
        const expMorphCtrl = new sandbox.CaptchaController(expMorphRoot);
        expMorphCtrl.providerValue = 'altcha';
        expMorphCtrl.modeValue = 'checkbox';
        expMorphCtrl.hasChallengeUrlValue = true;
        expMorphCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        expMorphCtrl.hasServerErrorValue = true;
        expMorphCtrl.serverErrorValue = 'Verification expired.';
        expMorphCtrl.hasTokenInputTarget = true;
        expMorphCtrl.tokenInputTarget = expMorphToken;
        expMorphCtrl.hasMessageTarget = true;
        expMorphCtrl.messageTarget = expMorphMsg;
        expMorphCtrl.connect();
        const expiredSalt = `778899001122334455667788?expires=${Math.floor(Date.now() / 1000) - 60}&s=1&`;
        expMorphToken.value = btoa(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'a'.repeat(64),
            number: 1,
            salt: expiredSalt,
            signature: signatureHex,
        }));
        expMorphCtrl._onTurboMorphElement({ target: expMorphRoot });
        await new Promise((r) => queueMicrotask(r));
        assert.equal(expMorphToken.value, '', 'Expired token must be cleared on morph');
        assert.equal(expMorphRoot.classList.contains('liveux-captcha--error'), true, '_onTurboMorphElement expired-token branch must keep liveux-captcha--error when serverErrorValue is active');
        assert.equal(expMorphMsg.textContent, 'Verification expired.');
        expMorphCtrl.disconnect();
    }

    // Checkbox mode: clicking Submit while solveAltcha() is actively in-flight must await completion and call requestSubmit() without error flash
    const formListeners = new Map();
    let requestSubmitCount = 0;
    const mockForm = {
        dataset: { controller: 'live', model: 'on(change)|*' },
        getAttribute: (k) => (k === 'data-controller' ? 'live' : (k === 'data-model' ? 'on(change)|*' : null)),
        addEventListener: (type, fn) => formListeners.set(type, fn),
        removeEventListener: (type) => formListeners.delete(type),
        contains: () => false,
        requestSubmit: () => {
            requestSubmitCount += 1;
        },
    };
    const fastRoot = createElementMock();
    fastRoot.closest = (sel) => (sel.includes('data-controller') ? mockForm : null);
    const fastToken = createElementMock();
    fastToken.name = 'contact[captcha]';
    fastToken.dataset = {};
    fastToken.form = mockForm;
    const fastCtrl = new sandbox.CaptchaController(fastRoot);
    fastCtrl.providerValue = 'altcha';
    fastCtrl.formValue = 'login';
    fastCtrl.modeValue = 'checkbox';
    fastCtrl.hasChallengeValue = true;
    const fastSalt = `112233445566778899aabbcc?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    fastCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(fastSalt + 19).digest('hex'),
        maxnumber: 200,
        salt: fastSalt,
        signature: signatureHex,
    });
    fastCtrl.hasChallengeUrlValue = false;
    fastCtrl.hasTokenInputTarget = true;
    fastCtrl.tokenInputTarget = fastToken;
    fastCtrl.labelIdleValue = 'Idle';
    fastCtrl.statusIdleValue = 'Idle';
    fastCtrl.labelLoadingValue = 'Loading';
    fastCtrl.statusLoadingValue = 'Loading';
    fastCtrl.labelVerifiedValue = 'Verified';
    fastCtrl.statusVerifiedValue = 'Verified';
    fastCtrl.labelErrorValue = 'Error';
    fastCtrl.statusErrorValue = 'Error';
    fastCtrl.errorMissingValue = 'Missing';
    fastCtrl.connect();
    try {
        assert.equal(fastToken.dataset.model, 'norender|contact[captcha]', 'Token input inside <form data-model="*"> must default to norender binding');

        const inFlightSolve = fastCtrl.solveAltcha();
        const submitHandler = formListeners.get('submit');
        assert.equal(typeof submitHandler, 'function');
        let submitPrevented = false;
        submitHandler({
            preventDefault: () => {
                submitPrevented = true;
            },
            stopImmediatePropagation: () => {},
            submitter: null,
        });
        assert.equal(submitPrevented, true);
        assert.equal(fastRoot.classList.contains('liveux-captcha--error'), false, 'In-flight checkbox solve must not flash error on early submit');
        await inFlightSolve;
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(requestSubmitCount, 1, 'Form must auto-submit via requestSubmit() once in-flight checkbox solve finishes');

        // Already-cancelled submit event (event.defaultPrevented) or disabled fieldset input must not block or re-submit
        let cancelledPreventedAgain = false;
        submitHandler({
            defaultPrevented: true,
            preventDefault: () => {
                cancelledPreventedAgain = true;
            },
            stopImmediatePropagation: () => {},
        });
        assert.equal(cancelledPreventedAgain, false, 'Already-cancelled submit event must be ignored');

        fastToken.matches = (sel) => sel === ':disabled';
        let disabledPrevented = false;
        submitHandler({
            defaultPrevented: false,
            preventDefault: () => {
                disabledPrevented = true;
            },
            stopImmediatePropagation: () => {},
        });
        assert.equal(disabledPrevented, false, 'Disabled fieldset token input must not block form submission');
        fastToken.matches = undefined;

        // Even if Idiomorph already synced tokenInput.value to "" during a LiveComponent re-render, reset() must notify valueStore
        fastToken.value = '';
        const eventsBeforeReset = fastToken._dispatched.length;
        fastCtrl.reset();
        assert.equal(fastToken._dispatched.length, eventsBeforeReset + 2, 'reset() must force-dispatch input and change so LiveComponent valueStore clears stale tokens');

        // Submitter fallback: if requestSubmit(submitter) throws because a 3rd-party spinner script broke submitter, fall back to requestSubmit()
        mockForm.requestSubmit = (sub) => {
            if (sub !== undefined) {
                throw new TypeError('The specified element is not a submit button');
            }
            requestSubmitCount += 1;
        };
        const secondSolve = fastCtrl.solveAltcha();
        submitHandler({
            preventDefault: () => {},
            stopImmediatePropagation: () => {},
            submitter: { isConnected: true, disabled: false, form: mockForm, type: 'submit' },
        });
        await secondSolve;
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(requestSubmitCount, 2, 'requestSubmit() must fall back to no-arg requestSubmit() when submitter argument throws');
    } finally {
        fastCtrl.disconnect();
    }

    // Initial serverErrorValue on mount (e.g. Turbo 422 / classic POST re-render) and dynamic serverErrorValueChanged
    const errRoot = createElementMock();
    const errMsg = createElementMock();
    const errCtrl = new sandbox.CaptchaController(errRoot);
    errCtrl.providerValue = 'altcha';
    errCtrl.modeValue = 'checkbox';
    errCtrl.hasMessageTarget = true;
    errCtrl.messageTarget = errMsg;
    errCtrl.hasServerErrorValue = true;
    errCtrl.serverErrorValue = 'Security verification expired.';
    errCtrl.connect();
    try {
        assert.equal(errRoot.classList.contains('liveux-captcha--error'), true, 'Initial serverErrorValue on mount must mark widget in error state');
        assert.equal(errMsg.textContent, 'Security verification expired.');
        assert.equal(errMsg.hidden, false);

        errCtrl.serverErrorValueChanged('');
        assert.equal(errRoot.classList.contains('liveux-captcha--error'), false);
        assert.equal(errMsg.hidden, true);

        errCtrl.serverErrorValueChanged('Rate limited.');
        assert.equal(errRoot.classList.contains('liveux-captcha--error'), true);
        assert.equal(errMsg.textContent, 'Rate limited.');

        let autoSolveTriggered = false;
        const origSolve = errCtrl.solveAltcha.bind(errCtrl);
        errCtrl.solveAltcha = async () => {
            autoSolveTriggered = true;
            return true;
        };
        errCtrl.serverErrorValueChanged('');
        errRoot.classList.add('liveux-captcha', 'liveux-captcha--mode-checkbox');
        errCtrl.modeValueChanged('auto');
        assert.equal(autoSolveTriggered, true, 'Switching ALTCHA mode dynamically to auto must trigger solveAltcha()');
        assert.equal(errRoot.classList.contains('liveux-captcha--mode-auto'), true);
        assert.equal(errRoot.classList.contains('liveux-captcha--mode-checkbox'), false);
        errCtrl.solveAltcha = origSolve;

        // Unsupported algorithm (e.g. SHA-512) or HTML login-redirect Content-Type on challenge endpoint must fail cleanly
        errCtrl.hasChallengeValue = true;
        errCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-512',
            challenge: 'a'.repeat(64),
            maxnumber: 100,
            salt: '0123456789abcdef01234567?expires=1999999999&',
            signature: 'b'.repeat(64),
        });
        errCtrl.challengeValueChanged();
        assert.equal(await errCtrl.solveAltcha(), false, 'Unsupported PoW algorithm must fail immediately without hashing');

        errCtrl.hasChallengeValue = false;
        errCtrl.challengeValue = '';
        errCtrl.hasChallengeUrlValue = true;
        errCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        const cspSalt = `aabbccddeeff001122334455?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const prevFetchErr = sandbox.fetch;
        try {
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'text/html; charset=UTF-8' : null) },
            json: async () => ({}),
        });
        assert.equal(await errCtrl.solveAltcha(), false, 'HTML firewall redirect response on challenge endpoint must fail fast');

        let fetchCalledForBadScheme = false;
        sandbox.fetch = async () => {
            fetchCalledForBadScheme = true;
            return { ok: true, json: async () => ({}) };
        };
        errCtrl.challengeUrlValue = 'data:application/json,{}';
        assert.equal(await errCtrl.solveAltcha(), false, 'Non-HTTP(S) challengeUrlValue scheme must be rejected');
        assert.equal(fetchCalledForBadScheme, false, 'fetch() must not be invoked for disallowed URL schemes');

        // Set up a valid inline challenge for turbo:before-cache checks below (CSP blobWorkerBlocked mutation is isolated in its own VM test at the bottom)
        errCtrl.hasChallengeUrlValue = false;
        errCtrl.hasChallengeValue = true;
        errCtrl.hasTokenInputTarget = true;
        const cspToken = createElementMock();
        errCtrl.tokenInputTarget = cspToken;
        errCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(cspSalt + 7).digest('hex'),
            maxnumber: 100,
            salt: cspSalt,
            signature: signatureHex,
        });
        errCtrl.challengeValueChanged();
        assert.equal(await errCtrl.solveAltcha(), true);
        } finally {
            sandbox.fetch = prevFetchErr;
        }

        // turbo:before-cache must preserve unsubmitted inline challenges when no endpoint exists, and strip spent ones
        const beforeCache = documentListeners.get('turbo:before-cache');
        assert.equal(typeof beforeCache, 'function');
        errCtrl._inlineChallengeSubmitted = false;
        errCtrl.hasChallengeUrlValue = false;
        beforeCache();
        assert.ok(errCtrl.challengeValue !== '', 'Unsubmitted inline challenge without endpoint must stay usable across Turbo cache');

        let removedAttr = null;
        errRoot.removeAttribute = (name) => {
            removedAttr = name;
        };
        errCtrl._inlineChallengeSubmitted = true;
        beforeCache();
        assert.equal(errCtrl.challengeValue, '', 'Submitted/spent inline challenge must be stripped before Turbo snapshots the DOM');
        assert.equal(removedAttr, 'data-liveux--captcha-challenge-value');

        // LiveComponent resetNonce error must survive follow-up plain data-model re-renders (serverErrorValueChanged('')) until solved or reset
        errCtrl.serverErrorValue = 'Security verification expired.';
        errCtrl.resetNonceValueChanged('nonce-live-1');
        assert.equal(errMsg.textContent, 'Security verification expired.');
        assert.equal(errMsg.hidden, false);
        errCtrl.serverErrorValue = '';
        errCtrl.serverErrorValueChanged('');
        assert.equal(errMsg.textContent, 'Security verification expired.', 'Follow-up LiveComponent re-render must not wipe unread resetNonce error');
        assert.equal(errMsg.hidden, false);
        errCtrl.reset();
        assert.equal(errMsg.hidden, true);

        // LiveComponent resetNonce error in auto/invisible mode must NOT immediately auto-solve and erase serverError
        errCtrl.modeValue = 'auto';
        errCtrl.hasChallengeUrlValue = false;
        errCtrl.hasChallengeValue = true;
        errCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(cspSalt + 5).digest('hex'),
            maxnumber: 50,
            salt: cspSalt,
            signature: signatureHex,
        });
        errCtrl.challengeValueChanged();
        errCtrl.serverErrorValue = 'Security verification failed.';
        errCtrl.resetNonceValueChanged('nonce-auto-err-1');
        assert.equal(errRoot.classList.contains('liveux-captcha--error'), true, 'Error class must stay set after resetNonce in auto mode');
        assert.equal(errRoot.classList.contains('liveux-captcha--loading'), false, 'resetNonce with serverError must not immediately start loading in auto mode');
        assert.equal(errCtrl._solvePromise, null, 'resetNonce with serverError must not kick off auto-solve that wipes the error');
        assert.equal(errMsg.textContent, 'Security verification failed.');
        assert.equal(errMsg.hidden, false);

        // Turbo 8 morph-element must clear stale loading/verified state when token is empty and no solve is active
        errCtrl.modeValue = 'checkbox';
        errCtrl.serverErrorValue = '';
        errCtrl.tokenInputTarget.value = '';
        errCtrl._solvePromise = null;
        errRoot.classList.remove('liveux-captcha--error');
        errRoot.classList.add('liveux-captcha--loading');
        errCtrl._onTurboMorphElement({ target: errRoot });
        await new Promise((r) => queueMicrotask(r));
        assert.equal(errRoot.classList.contains('liveux-captcha--loading'), false, 'turbo:morph-element must clear stale loading class when token is empty');
        errRoot.classList.add('liveux-captcha--verified');
        errCtrl._onTurboMorphElement({ target: errRoot });
        await new Promise((r) => queueMicrotask(r));
        assert.equal(errRoot.classList.contains('liveux-captcha--verified'), false, 'turbo:morph-element must clear stale verified class when token is empty');

        // Turbo 8 morph-element on an already-solved ALTCHA widget must restore _tokenExpiresAt and _expiryTimer
        const freshSalt = `11223344556677889900aabb?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const freshErrPayload = btoa(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'a'.repeat(64),
            number: 1,
            salt: freshSalt,
            signature: signatureHex,
        }));
        errCtrl.tokenInputTarget.value = freshErrPayload;
        errCtrl._lastSolvedToken = freshErrPayload;
        errCtrl._onTurboMorphElement({ target: errRoot });
        await new Promise((r) => queueMicrotask(r));
        assert.ok(errCtrl._tokenExpiresAt !== null, 'turbo:morph-element must restore _tokenExpiresAt for a solved ALTCHA token');
        assert.ok(errCtrl._expiryTimer !== null, 'turbo:morph-element must restore _expiryTimer for a solved ALTCHA token');
        errCtrl.reset();

        // providerValueChanged() must clear stale _widgetId even if window.turnstile is unavailable
        const prevTurnstile = sandbox.window.turnstile;
        try {
            sandbox.window.turnstile = undefined;
            errCtrl._widgetId = 'stale-widget-id';
            errCtrl.providerValue = 'disabled';
            errCtrl.providerValueChanged();
            assert.equal(errCtrl._widgetId, null, 'providerValueChanged() must clear _widgetId even when window.turnstile is unavailable');
        } finally {
            sandbox.window.turnstile = prevTurnstile;
        }

        // #disarmAutoFocusListeners() must clear _focusRoot reference
        const fakeShadowRoot = { addEventListener() {}, removeEventListener() {} };
        errCtrl._focusRoot = fakeShadowRoot;
        errCtrl.providerValue = 'disabled';
        errCtrl.providerValueChanged();
        assert.equal(errCtrl._focusRoot, null, '#disarmAutoFocusListeners() must clear _focusRoot reference');

        // #isDisabled() must detect <fieldset disabled> for Turnstile widgets (no altchaButtonTarget)
        const tsRoot = createElementMock();
        const tsToken = createElementMock();
        const disabledFieldset = {
            tagName: 'FIELDSET',
            disabled: true,
            hasAttribute: (attr) => attr === 'disabled',
            firstElementChild: null,
            parentElement: null,
        };
        tsRoot.parentElement = disabledFieldset;
        const tsCtrl = new sandbox.CaptchaController(tsRoot);
        tsCtrl.providerValue = 'turnstile';
        tsCtrl.hasTokenInputTarget = true;
        tsCtrl.tokenInputTarget = tsToken;
        tsCtrl.hasAltchaButtonTarget = false;
        assert.equal(tsCtrl._onFormSubmit, undefined);
        const tsSubmitEvt = {
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        };
        tsCtrl.connect();
        try {
            // Without a form listener test via submit handler attached to a mock form
            tsCtrl.disconnect();
            const tsFormSubmitHandlers = [];
            tsToken.form = {
                addEventListener: (t, fn) => { if (t === 'submit') tsFormSubmitHandlers.push(fn); },
                removeEventListener: () => {},
            };
            tsCtrl.connect();
            tsFormSubmitHandlers[0](tsSubmitEvt);
            assert.equal(tsSubmitEvt.defaultPrevented, false, 'Turnstile widget inside <fieldset disabled> must not block form submit');
        } finally {
            tsCtrl.disconnect();
        }
    } finally {
        errCtrl.disconnect();
    }

    // Multi-widget <form> coordination & <fieldset disabled> focusin preservation
    const multiSubmitListeners = [];
    const multiFocusListeners = new Set();
    const sharedForm = {
        addEventListener: (type, fn) => {
            if (type === 'submit') multiSubmitListeners.push(fn);
            if (type === 'focusin') multiFocusListeners.add(fn);
        },
        removeEventListener: (type, fn) => {
            if (type === 'focusin') multiFocusListeners.delete(fn);
        },
        contains: () => false,
    };
    const w1Root = createElementMock();
    const w1Token = createElementMock();
    w1Token.form = sharedForm;
    const w1Btn = createElementMock();
    let fieldsetDisabled = true;
    w1Btn.matches = (sel) => sel === ':disabled' && fieldsetDisabled;
    const w1 = new sandbox.CaptchaController(w1Root);
    w1.providerValue = 'altcha';
    w1.modeValue = 'auto';
    w1.hasChallengeUrlValue = false;
    w1.hasChallengeValue = true;
    const w1Salt = `99887766554433221100aabb?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    w1.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(w1Salt + 5).digest('hex'),
        maxnumber: 50,
        salt: w1Salt,
        signature: signatureHex,
    });
    w1.hasTokenInputTarget = true;
    w1.tokenInputTarget = w1Token;
    w1.hasAltchaButtonTarget = true;
    w1.altchaButtonTarget = w1Btn;

    const w2Root = createElementMock();
    const w2Token = createElementMock();
    w2Token.form = sharedForm;
    const w2 = new sandbox.CaptchaController(w2Root);
    w2.providerValue = 'altcha';
    w2.modeValue = 'checkbox';
    w2.hasChallengeUrlValue = false;
    w2.hasChallengeValue = false;
    w2.hasTokenInputTarget = true;
    w2.tokenInputTarget = w2Token;
    w2.labelIdleValue = 'Idle';
    w2.errorMissingValue = 'Missing';

    w1.connect();
    w2.connect();
    try {
        // Focusing while <fieldset disabled> is active must not solve and must NOT discard the focusin listener
        assert.equal(await w1.solveAltcha(), false, 'Fieldset-disabled altchaButton (:disabled) must refuse solveAltcha()');
        for (const fn of [...multiFocusListeners]) fn();
        assert.equal(w1Token.value, '');
        assert.equal(multiFocusListeners.size, 1, 'focusin listener must stay attached while fieldset is disabled');

        // Re-enabling fieldset and focusing solves Widget 1 and detaches focusin listener
        fieldsetDisabled = false;
        for (const fn of [...multiFocusListeners]) fn();
        await w1._solvePromise;
        assert.ok(w1Token.value !== '');
        assert.equal(multiFocusListeners.size, 0);

        // Submitting sharedForm while Widget 2 is unsolved must block submission AND keep w1._inlineChallengeSubmitted === false
        const blockedEvent = {
            defaultPrevented: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
            stopImmediatePropagation() {
                this._stopped = true;
            },
        };
        for (const fn of multiSubmitListeners) {
            if (blockedEvent._stopped) break;
            fn(blockedEvent);
            // Simulate WHATWG HTML §8.1.5.2 per-listener microtask checkpoint on native user clicks
            await new Promise((r) => queueMicrotask(r));
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(blockedEvent.defaultPrevented, true);
        assert.equal(w1._inlineChallengeSubmitted, false, 'Sibling CAPTCHA blocking submit must not mark Widget 1 inline challenge as spent');

        // Once Widget 2 also has a token, submitting sharedForm marks Widget 1 inline challenge as spent
        w2Token.value = '';
        const formNoValidateEvent = {
            defaultPrevented: false,
            submitter: {
                formNoValidate: true,
                hasAttribute: (attr) => attr === 'formnovalidate',
            },
            preventDefault() {
                this.defaultPrevented = true;
            },
            stopImmediatePropagation() {
                this._stopped = true;
            },
        };
        for (const fn of multiSubmitListeners) {
            if (formNoValidateEvent._stopped) break;
            fn(formNoValidateEvent);
            await new Promise((r) => queueMicrotask(r));
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(formNoValidateEvent.defaultPrevented, false, 'formnovalidate submitter (e.g. FormFlow Previous/Reset button) must not be blocked client-side');
        assert.equal(w1._inlineChallengeSubmitted, false, 'formnovalidate navigation submit must not mark inline challenge as spent');

        // A non-LiveUX bubble-phase submit listener calling event.preventDefault() must NOT mark w1 inline challenge as spent
        w2Token.value = 'solved-w2';
        w1._inlineChallengeSubmitted = false;
        const externalCancelEvent = {
            defaultPrevented: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
            stopImmediatePropagation() {
                this._stopped = true;
            },
        };
        for (const fn of multiSubmitListeners) {
            if (externalCancelEvent._stopped) break;
            fn(externalCancelEvent);
            await new Promise((r) => queueMicrotask(r));
        }
        // Simulate a bubble-phase listener cancelling the submit after capture-phase _onFormSubmit ran and its microtask checkpoint flushed
        externalCancelEvent.preventDefault();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(w1._inlineChallengeSubmitted, false, 'External submit listener calling preventDefault() must not mark inline challenge as spent');

        // Native form reset event cancelled by a later listener after per-listener microtask checkpoint must NOT reset w1
        const cancelledResetEvent = {
            defaultPrevented: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
        };
        w1._onFormReset(cancelledResetEvent);
        await new Promise((r) => queueMicrotask(r));
        cancelledResetEvent.preventDefault();
        await new Promise((r) => setTimeout(r, 0));
        assert.ok(w1Token.value !== '', 'Native reset event cancelled by a later listener must not reset solved CAPTCHA token');

        const okEvent = {
            defaultPrevented: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
            stopImmediatePropagation() {
                this._stopped = true;
            },
        };
        for (const fn of multiSubmitListeners) {
            if (okEvent._stopped) break;
            fn(okEvent);
            await new Promise((r) => queueMicrotask(r));
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(okEvent.defaultPrevented, false);
        assert.equal(w1._inlineChallengeSubmitted, true, 'Unblocked submit must mark Widget 1 inline challenge as spent');

        // Scoped liveux:captcha:reset from another LiveComponent container must NOT reset w1, while w1's own container DOES reset w1
        const otherLiveComponentEl = { contains: () => false };
        w1._onReset({ target: otherLiveComponentEl, detail: {} });
        assert.ok(w1Token.value !== '', 'Reset event bubbling from an unrelated LiveComponent must not clear w1 token');

        const ownLiveComponentEl = { contains: (el) => el === w1Root };
        w1._inlineChallengeSubmitted = false;
        w1.modeValue = 'checkbox';
        w1._onReset({ target: ownLiveComponentEl, detail: {} });
        assert.equal(w1Token.value, '', 'Reset event bubbling from w1 ancestor LiveComponent must reset w1');

        // Non-string algorithm (e.g. 123) and oversized challenge Content-Length (> 16 KB) must fail cleanly
        w1.challengeValue = JSON.stringify({
            algorithm: 123,
            challenge: 'a'.repeat(64),
            maxnumber: 50,
            salt: w1Salt,
            signature: signatureHex,
        });
        w1.challengeValueChanged();
        assert.equal(await w1.solveAltcha(), false, 'Non-string algorithm field must be rejected');

        w1.hasChallengeValue = false;
        w1.challengeValue = '';
        w1.hasChallengeUrlValue = true;
        w1.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        let oversizedJsonParsed = false;
        const prevFetchOversized = sandbox.fetch;
        try {
            sandbox.fetch = async () => ({
                ok: true,
                headers: {
                    get: (h) => {
                        const key = h.toLowerCase();
                        if (key === 'content-type') return 'application/json';
                        if (key === 'content-length') return '50000';
                        return null;
                    },
                },
                json: async () => {
                    oversizedJsonParsed = true;
                    return {};
                },
            });
            assert.equal(await w1.solveAltcha(), false, 'Oversized challenge endpoint response (>16 KB) must be rejected');
            assert.equal(oversizedJsonParsed, false, 'response.json() must not run when Content-Length exceeds 16 KB');
        } finally {
            sandbox.fetch = prevFetchOversized;
        }
    } finally {
        w1.disconnect();
        w2.disconnect();
    }

    // DOM clobbering (<div id="turnstile"> / <a id="__liveuxCaptchaTurnstilePromise">) must not prevent loading real Turnstile SDK
    let appendedScript = null;
    const prevTsClobber = sandbox.window.turnstile;
    const prevPromiseClobber = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const prevQsClobber = sandbox.document.querySelector;
    const prevCreateClobber = sandbox.document.createElement;
    const prevHeadClobber = sandbox.document.head;
    const prevFetchSleep = sandbox.fetch;
    const reparentSalt = `abcdef1234567890abcdef12?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    try {
    sandbox.window.turnstile = { tagName: 'DIV', id: 'turnstile' };
    sandbox.window.__liveuxCaptchaTurnstilePromise = { tagName: 'A', id: '__liveuxCaptchaTurnstilePromise' };
    sandbox.document.querySelector = () => null;
    sandbox.document.createElement = (tag) => {
        const el = createElementMock();
        el.tagName = tag.toUpperCase();
        el.dataset = {};
        return el;
    };
    sandbox.document.head = {
        appendChild: (script) => {
            appendedScript = script;
            sandbox.window.turnstile = {
                render: () => 'clobber-recovered-id',
                remove: () => {},
            };
            if (typeof script.onload === 'function') {
                script.onload();
            }
        },
    };
    const clobberRoot = createElementMock();
    const clobberBox = createElementMock();
    clobberBox.replaceChildren = () => {};
    const clobberToken = createElementMock();
    const clobberCtrl = new sandbox.CaptchaController(clobberRoot);
    clobberCtrl.providerValue = 'turnstile';
    clobberCtrl.hasSiteKeyValue = true;
    clobberCtrl.siteKeyValue = '1x00000000000000000000AA';
    clobberCtrl.hasTurnstileBoxTarget = true;
    clobberCtrl.turnstileBoxTarget = clobberBox;
    clobberCtrl.hasTokenInputTarget = true;
    clobberCtrl.tokenInputTarget = clobberToken;
    clobberCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.ok(appendedScript !== null, 'DOM-clobbered window.turnstile must still load the official Turnstile script');
        assert.equal(clobberCtrl._widgetId, 'clobber-recovered-id');
    } finally {
        clobberCtrl.disconnect();
    }

    // Strict Trusted Types synchronous throw on script.src assignment must clear the 15s load timer and reset __liveuxCaptchaTurnstilePromise to null
    sandbox.window.turnstile = undefined;
    sandbox.window.__liveuxCaptchaTurnstilePromise = null;
    const origCreateElement = sandbox.document.createElement;
    sandbox.document.createElement = (tag) => {
        const el = origCreateElement(tag);
        if (el.tagName === 'SCRIPT') {
            Object.defineProperty(el, 'src', {
                set() {
                    throw new TypeError('This document requires TrustedScriptURL assignment.');
                },
            });
        }
        return el;
    };
    const ttRoot = createElementMock();
    const ttBox = createElementMock();
    ttBox.replaceChildren = () => {};
    const ttCtrl = new sandbox.CaptchaController(ttRoot);
    ttCtrl.providerValue = 'turnstile';
    ttCtrl.hasSiteKeyValue = true;
    ttCtrl.siteKeyValue = '1x00000000000000000000AA';
    ttCtrl.hasTurnstileBoxTarget = true;
    ttCtrl.turnstileBoxTarget = ttBox;
    ttCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(sandbox.window.__liveuxCaptchaTurnstilePromise, null, 'Synchronous script.src throw must clear __liveuxCaptchaTurnstilePromise via finishReject');
        assert.equal(ttRoot.classList.contains('liveux-captcha--error'), true);
    } finally {
        ttCtrl.disconnect();
        sandbox.document.createElement = origCreateElement;
    }

    // Foreground laptop sleep: submitting an auto-mode form after _tokenExpiresAt passed without visibilitychange must fetch & solve a fresh token
    let sleepRequestSubmits = 0;
    let sleepSubmitListener = null;
    const sleepForm = {
        addEventListener: (type, fn) => {
            if (type === 'submit') sleepSubmitListener = fn;
        },
        removeEventListener: () => {},
        contains: () => true,
        requestSubmit: () => {
            sleepRequestSubmits += 1;
        },
    };
    const sleepSaltFresh = `111122223333444455556666?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    sandbox.fetch = async () => ({
        ok: true,
        headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
        json: async () => ({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(sleepSaltFresh + 9).digest('hex'),
            maxnumber: 50,
            salt: sleepSaltFresh,
            signature: signatureHex,
        }),
    });
    const sleepRoot = createElementMock();
    const sleepToken = createElementMock();
    sleepToken.form = sleepForm;
    const sleepCtrl = new sandbox.CaptchaController(sleepRoot);
    sleepCtrl.providerValue = 'altcha';
    sleepCtrl.modeValue = 'auto';
    sleepCtrl.hasChallengeValue = false;
    sleepCtrl.hasChallengeUrlValue = true;
    sleepCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
    sleepCtrl.hasTokenInputTarget = true;
    sleepCtrl.tokenInputTarget = sleepToken;
    sleepCtrl.connect();
    try {
        assert.equal(await sleepCtrl.solveAltcha(), true);
        const firstToken = sleepToken.value;
        assert.ok(firstToken !== '');
        // Simulate laptop waking up 20 minutes later while tab stayed visible (no visibilitychange fired)
        sleepCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 60;
        let blockedStaleSubmit = false;
        sleepSubmitListener({
            defaultPrevented: false,
            preventDefault() {
                blockedStaleSubmit = true;
                this.defaultPrevented = true;
            },
            stopImmediatePropagation() {},
            submitter: null,
        });
        assert.equal(blockedStaleSubmit, true, 'Expired token after foreground sleep must pause submit and refresh');
        await sleepCtrl._solvePromise;
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(sleepRequestSubmits, 1, 'Form must auto-submit once refreshed token is solved');
        assert.ok(sleepToken.value !== '', 'Refreshed token must be populated');

        // Turbo cache race: if turbo:before-cache runs before an in-flight Turnstile script resolves, render() must be skipped
        let renderAfterCacheCalled = false;
        let resolveSlowTurnstile = null;
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = new Promise((res) => {
            resolveSlowTurnstile = res;
        });
        const raceRoot = createElementMock();
        const raceBox = createElementMock();
        raceBox.replaceChildren = () => {};
        const raceCtrl = new sandbox.CaptchaController(raceRoot);
        raceCtrl.providerValue = 'turnstile';
        raceCtrl.hasSiteKeyValue = true;
        raceCtrl.siteKeyValue = '1x00000000000000000000AA';
        raceCtrl.hasTurnstileBoxTarget = true;
        raceCtrl.turnstileBoxTarget = raceBox;
        raceCtrl.connect();
        try {
            const beforeCacheFn = documentListeners.get('turbo:before-cache');
            beforeCacheFn();
            resolveSlowTurnstile({
                render: () => {
                    renderAfterCacheCalled = true;
                    return 'late-widget';
                },
                remove: () => {},
            });
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(renderAfterCacheCalled, false, 'Turnstile must not mount into a DOM snapshot already cleaned for turbo:before-cache');
        } finally {
            raceCtrl.disconnect();
            sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        }
    } finally {
        sleepCtrl.disconnect();
    }

    // DOM reparenting (disconnect -> connect), browser form-restoration purge, Turnstile load-error cleanup, and uppercase Stimulus value normalization
    const reparentRoot = createElementMock();
    const reparentToken = createElementMock();
    const reparentBtn = createElementMock();
    const reparentCtrl = new sandbox.CaptchaController(reparentRoot);
    reparentCtrl.providerValue = '  ALTCHA  ';
    reparentCtrl.modeValue = '  CHECKBOX  ';
    reparentCtrl.hasChallengeUrlValue = false;
    reparentCtrl.hasChallengeValue = true;
    reparentCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(reparentSalt + 11).digest('hex'),
        maxnumber: 50,
        salt: reparentSalt,
        signature: signatureHex,
    });
    reparentCtrl.hasTokenInputTarget = true;
    reparentCtrl.tokenInputTarget = reparentToken;
    reparentCtrl.hasAltchaButtonTarget = true;
    reparentCtrl.altchaButtonTarget = reparentBtn;
    reparentCtrl.labelIdleValue = 'Idle';
    reparentCtrl.statusIdleValue = 'Idle';
    reparentCtrl.labelLoadingValue = 'Loading';
    reparentCtrl.statusLoadingValue = 'Loading';
    reparentCtrl.labelVerifiedValue = 'Verified';
    reparentCtrl.statusVerifiedValue = 'Verified';

    // 1. Browser soft-reload form-restoration (stale tokenInput.value on unverified idle DOM) must be purged on connect()
    reparentToken.value = 'restored-stale-token';
    reparentCtrl.connect();
    assert.equal(reparentToken.value, '', 'Form-restored token on unverified DOM must be cleared on connect()');

    // 2. Solved ALTCHA widget reparented into a modal (disconnect -> connect) preserves valid token and re-arms expiry timer
    assert.equal(await reparentCtrl.solveAltcha(), true);
    const solvedModalToken = reparentToken.value;
    assert.ok(solvedModalToken !== '');
    reparentCtrl.disconnect();
    assert.equal(reparentCtrl._tokenExpiresAt, null);
    reparentCtrl.connect();
    assert.equal(reparentToken.value, solvedModalToken, 'Fresh solved ALTCHA token must survive DOM reparenting');
    assert.ok(reparentCtrl._tokenExpiresAt !== null, 'Expiry tracking must be re-armed after DOM reparenting');
    reparentCtrl.disconnect();

    // 3. Mid-solve loading widget aborted by disconnect() must reset to idle on connect() instead of staying frozen on spinner
    reparentToken.value = '';
    reparentRoot.classList.remove('liveux-captcha--verified');
    reparentRoot.classList.add('liveux-captcha--loading');
    reparentBtn.setAttribute('aria-busy', 'true');
    reparentCtrl.connect();
    assert.equal(reparentRoot.classList.contains('liveux-captcha--loading'), false);
    assert.equal(reparentBtn.getAttribute('aria-busy'), 'false');
    reparentCtrl.disconnect();

    // 4. Turnstile load-error after a previously mounted widget removes old widgetId, clears stale token, and normalizes uppercase theme/size
    let removedWidgetIds = [];
    let normalizedRenderOpts = null;
    sandbox.window.turnstile = {
        render: (_box, opts) => {
            normalizedRenderOpts = opts;
            return 'ts-reparent-1';
        },
        remove: (id) => {
            removedWidgetIds.push(id);
        },
    };
    const tsNormRoot = createElementMock();
    tsNormRoot.dataset = {};
    const tsNormBox = createElementMock();
    tsNormBox.replaceChildren = () => {};
    const tsNormToken = createElementMock();
    const tsNormCtrl = new sandbox.CaptchaController(tsNormRoot);
    tsNormCtrl.providerValue = ' TURNSTILE ';
    tsNormCtrl.themeValue = ' DARK ';
    tsNormCtrl.turnstileSizeValue = ' COMPACT ';
    tsNormCtrl.modeValue = ' INVISIBLE ';
    tsNormCtrl.hasSiteKeyValue = true;
    tsNormCtrl.siteKeyValue = '1x00000000000000000000AA';
    tsNormCtrl.hasTurnstileBoxTarget = true;
    tsNormCtrl.turnstileBoxTarget = tsNormBox;
    tsNormCtrl.hasTokenInputTarget = true;
    tsNormCtrl.tokenInputTarget = tsNormToken;
    tsNormCtrl.turnstileErrorValue = 'Load error';
    tsNormCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(normalizedRenderOpts?.theme, 'dark');
        assert.equal(normalizedRenderOpts?.size, 'compact');
        assert.equal(normalizedRenderOpts?.appearance, 'interaction-only');
        normalizedRenderOpts.callback('ts-valid-tok');
        assert.equal(tsNormToken.value, 'ts-valid-tok');

        // Clearing siteKey triggers #renderTurnstileLoadError: must remove old widgetId and purge stale token
        tsNormCtrl.siteKeyValue = '';
        tsNormCtrl.siteKeyValueChanged();
        assert.deepEqual(removedWidgetIds, ['ts-reparent-1']);
        assert.equal(tsNormCtrl._widgetId, null);
        assert.equal(tsNormToken.value, '');
    } finally {
        tsNormCtrl.disconnect();
    }

    // 5. Nested light card ([data-bs-theme="light"]) inside a dark page resolves Turnstile auto theme to "light"
    sandbox.window.turnstile = {
        render: (_box, opts) => {
            normalizedRenderOpts = opts;
            return 'ts-nested-1';
        },
        remove: () => {},
    };
    const nestedLightCard = {
        getAttribute: (attr) => (attr === 'data-bs-theme' ? 'light' : null),
    };
    const nestedTsRoot = createElementMock();
    nestedTsRoot.parentElement = nestedLightCard;
    const nestedTsBox = createElementMock();
    nestedTsBox.replaceChildren = () => {};
    const nestedTsCtrl = new sandbox.CaptchaController(nestedTsRoot);
    nestedTsCtrl.providerValue = 'turnstile';
    nestedTsCtrl.themeValue = 'auto';
    nestedTsCtrl.hasSiteKeyValue = true;
    nestedTsCtrl.siteKeyValue = '1x00000000000000000000AA';
    nestedTsCtrl.hasTurnstileBoxTarget = true;
    nestedTsCtrl.turnstileBoxTarget = nestedTsBox;
    sandbox.document.documentElement.classList.add('dark');
    nestedTsCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(normalizedRenderOpts?.theme, 'light', 'Nearest light ancestor must win over dark documentElement');

        // Intermediate non-light/dark theme wrapper (e.g. data-bs-theme="auto" or data-theme="brand") inside a light card inside a dark page must still resolve to "light"
        const darkPageEl = createElementMock();
        darkPageEl.classList.add('dark');
        const lightCardEl = createElementMock();
        lightCardEl.setAttribute('data-bs-theme', 'light');
        lightCardEl.parentElement = darkPageEl;
        const autoInnerWrapperEl = createElementMock();
        autoInnerWrapperEl.setAttribute('data-bs-theme', 'auto');
        autoInnerWrapperEl.parentElement = lightCardEl;
        nestedTsRoot.parentElement = autoInnerWrapperEl;
        nestedTsRoot.closest = (sel) => {
            if (sel.includes('[data-bs-theme]')) return autoInnerWrapperEl;
            if (sel.includes('.dark')) return darkPageEl;
            return null;
        };
        nestedTsCtrl.themeValueChanged('auto');
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(normalizedRenderOpts?.theme, 'light', 'Intermediate data-bs-theme="auto" wrapper must not shadow closer light ancestor with outer dark page');
    } finally {
        nestedTsCtrl.disconnect();
        sandbox.document.documentElement.classList.remove('dark');
    }

    // 6. Auto-mode inside <fieldset disabled> when activeElement is already inside <form> still attaches focusin listener for later enablement
    const activeDisabledListeners = new Set();
    const activeFocusedEl = {};
    sandbox.document.activeElement = activeFocusedEl;
    const activeDisabledForm = {
        addEventListener: (type, fn) => {
            if (type === 'focusin') activeDisabledListeners.add(fn);
        },
        removeEventListener: (type, fn) => {
            if (type === 'focusin') activeDisabledListeners.delete(fn);
        },
        contains: (el) => el === activeFocusedEl,
    };
    const adRoot = createElementMock();
    const adToken = createElementMock();
    adToken.form = activeDisabledForm;
    const adBtn = createElementMock();
    let adDisabled = true;
    adBtn.matches = (sel) => sel === ':disabled' && adDisabled;
    const adCtrl = new sandbox.CaptchaController(adRoot);
    adCtrl.providerValue = 'altcha';
    adCtrl.modeValue = 'auto';
    adCtrl.hasChallengeUrlValue = false;
    adCtrl.hasChallengeValue = true;
    adCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(reparentSalt + 11).digest('hex'),
        maxnumber: 50,
        salt: reparentSalt,
        signature: signatureHex,
    });
    adCtrl.hasTokenInputTarget = true;
    adCtrl.tokenInputTarget = adToken;
    adCtrl.hasAltchaButtonTarget = true;
    adCtrl.altchaButtonTarget = adBtn;
    adCtrl.connect();
    try {
        assert.equal(activeDisabledListeners.size, 1, 'Disabled fieldset must still attach focusin even when activeElement is inside form');
        adDisabled = false;
        for (const fn of [...activeDisabledListeners]) fn();
        await adCtrl._solvePromise;
        assert.ok(adToken.value !== '', 'Enabling fieldset and focusing must auto-solve');

        // 7. Inline-only token (no challengeUrl) must NOT expire 3 seconds early, whereas endpoint-backed token proactively refreshes within 5s lead window
        adCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) + 3;
        const visFn = documentListeners.get('visibilitychange');
        visFn();
        assert.ok(adToken.value !== '', 'Inline-only widget without challengeUrl must not discard a still-valid token 3s before expiry');

        adCtrl.hasChallengeUrlValue = true;
        adCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
            json: async () => ({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(reparentSalt + 11).digest('hex'),
                maxnumber: 50,
                salt: reparentSalt,
                signature: signatureHex,
            }),
        });
        visFn();
        await adCtrl._solvePromise;
        assert.ok(adCtrl._tokenExpiresAt > Math.floor(Date.now() / 1000) + 100, 'Endpoint-backed widget must proactively refresh within 5s lead window');
    } finally {
        adCtrl.disconnect();
        sandbox.document.activeElement = null;
    }

    // 8. Reparenting (disconnect -> connect) while loadTurnstileScript() is in flight must mount Turnstile once, and providerValueChanged() cleans up Turnstile and switches to ALTCHA
    let delayedResolveApi = null;
    sandbox.window.turnstile = undefined;
    sandbox.window.__liveuxCaptchaTurnstilePromise = new Promise((resolve) => {
        delayedResolveApi = resolve;
    });
    const tsRaceMounts = [];
    const tsRaceRemoved = [];
    const tsRaceCallbacks = [];
    const fakeTurnstileApi = {
        render: (_box, opts) => {
            const id = `ts-race-${tsRaceMounts.length + 1}`;
            tsRaceMounts.push(id);
            tsRaceCallbacks.push(opts.callback);
            return id;
        },
        remove: (id) => {
            tsRaceRemoved.push(id);
        },
    };
    const raceRoot = createElementMock();
    const raceToken = createElementMock();
    const raceBox = createElementMock();
    raceBox.replaceChildren = () => {};
    const raceCtrl = new sandbox.CaptchaController(raceRoot);
    raceCtrl.providerValue = 'turnstile';
    raceCtrl.modeValue = 'auto';
    raceCtrl.hasSiteKeyValue = true;
    raceCtrl.siteKeyValue = '1x00000000000000000000AA';
    raceCtrl.hasTurnstileBoxTarget = true;
    raceCtrl.turnstileBoxTarget = raceBox;
    raceCtrl.hasTokenInputTarget = true;
    raceCtrl.tokenInputTarget = raceToken;
    raceCtrl.hasChallengeUrlValue = false;
    raceCtrl.hasChallengeValue = true;
    raceCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(reparentSalt + 11).digest('hex'),
        maxnumber: 50,
        salt: reparentSalt,
        signature: signatureHex,
    });

    // Initial connect starts async #mountTurnstile #1; reparenting disconnects and reconnects before script resolves
    raceCtrl.connect();
    raceCtrl.disconnect();
    raceCtrl.connect();
    sandbox.window.turnstile = fakeTurnstileApi;
    delayedResolveApi(fakeTurnstileApi);
    await new Promise((r) => setTimeout(r, 0));
    try {
        assert.deepEqual(tsRaceMounts, ['ts-race-1'], 'Stale pre-reparent #mountTurnstile must be discarded so Turnstile mounts only once');
        tsRaceCallbacks[0]('ts-live-token');
        assert.equal(raceToken.value, 'ts-live-token');

        // Switching provider dynamically from turnstile to altcha (mode=auto) removes Turnstile widget and auto-solves ALTCHA
        raceCtrl.providerValue = 'altcha';
        raceCtrl.providerValueChanged();
        assert.deepEqual(tsRaceRemoved, ['ts-race-1']);
        assert.equal(raceCtrl._widgetId, null);
        await raceCtrl._solvePromise;
        assert.notEqual(raceToken.value, 'ts-live-token');
        assert.ok(raceToken.value.length > 20, 'providerValueChanged to altcha in mode=auto must solve ALTCHA');

        // Stale Turnstile callback from before providerValueChanged must be ignored due to _mountGen increment
        tsRaceCallbacks[0]('stale-turnstile-token');
        assert.notEqual(raceToken.value, 'stale-turnstile-token');
    } finally {
        raceCtrl.disconnect();
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
    }

    // 9. #mountTurnstile() purges browser-restored stale tokens BEFORE loadTurnstileScript() resolves, and #resolveTurnstileLanguage() supports 3-part BCP-47/ICU locales
    let resolveSlowTurnstile = null;
    let lastRenderedTurnstileOpts = null;
    sandbox.window.turnstile = undefined;
    sandbox.window.__liveuxCaptchaTurnstilePromise = new Promise((resolve) => {
        resolveSlowTurnstile = resolve;
    });
    const slowTsApi = {
        render: (_box, opts) => {
            lastRenderedTurnstileOpts = opts;
            return 'ts-slow-1';
        },
        remove: () => {},
    };
    const slowRoot = createElementMock();
    slowRoot.classList.add('liveux-captcha--verified');
    const slowToken = createElementMock();
    slowToken.value = 'restored-stale-bfcache-token';
    const slowBox = createElementMock();
    slowBox.replaceChildren = () => {};
    const slowCtrl = new sandbox.CaptchaController(slowRoot);
    slowCtrl.providerValue = 'turnstile';
    slowCtrl.localeValue = 'zh_Hans_CN';
    slowCtrl.hasSiteKeyValue = true;
    slowCtrl.siteKeyValue = '1x00000000000000000000AA';
    slowCtrl.hasTurnstileBoxTarget = true;
    slowCtrl.turnstileBoxTarget = slowBox;
    slowCtrl.hasTokenInputTarget = true;
    slowCtrl.tokenInputTarget = slowToken;

    slowCtrl.connect();
    try {
        assert.equal(slowToken.value, '', 'Stale token must be cleared synchronously before loadTurnstileScript() finishes');
        assert.equal(slowRoot.classList.contains('liveux-captcha--verified'), false);
        sandbox.window.turnstile = slowTsApi;
        resolveSlowTurnstile(slowTsApi);
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(lastRenderedTurnstileOpts?.language, 'zh-cn');

        for (const [inputLocale, expectedLang] of [
            ['zh_Hant_TW', 'zh-tw'],
            ['sr_Latn_RS', 'sr'],
            ['es_419', 'es'],
        ]) {
            slowCtrl.localeValue = inputLocale;
            slowCtrl.localeValueChanged();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(lastRenderedTurnstileOpts?.language, expectedLang);
        }
    } finally {
        slowCtrl.disconnect();
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
    }
    } finally {
        sandbox.window.turnstile = prevTsClobber;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromiseClobber;
        sandbox.document.querySelector = prevQsClobber;
        sandbox.document.createElement = prevCreateClobber;
        sandbox.document.head = prevHeadClobber;
        sandbox.fetch = prevFetchSleep;
    }

    // 10. DOM reparenting (disconnect -> connect) of an already-verified inline-only ALTCHA widget preserves the solved token even when client clock is ahead of server expiry
    const skewRepRoot = createElementMock();
    const skewRepToken = createElementMock();
    const skewRepSalt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) - 3600}&s=1&`;
    const skewRepCtrl = new sandbox.CaptchaController(skewRepRoot);
    skewRepCtrl.providerValue = 'altcha';
    skewRepCtrl.modeValue = 'checkbox';
    skewRepCtrl.hasChallengeUrlValue = false;
    skewRepCtrl.hasChallengeValue = true;
    skewRepCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(skewRepSalt + 9).digest('hex'),
        maxnumber: 50,
        salt: skewRepSalt,
        signature: signatureHex,
    });
    skewRepCtrl.hasTokenInputTarget = true;
    skewRepCtrl.tokenInputTarget = skewRepToken;
    skewRepCtrl.connect();
    try {
        assert.equal(await skewRepCtrl.solveAltcha(), true);
        const solvedSkewToken = skewRepToken.value;
        assert.ok(solvedSkewToken !== '');
        skewRepCtrl.disconnect();
        skewRepCtrl.connect();
        assert.equal(skewRepToken.value, solvedSkewToken, 'Reparenting an inline-only verified ALTCHA widget must not drop its token when client clock is skewed ahead');
    } finally {
        skewRepCtrl.disconnect();
    }

    // 11. LiveComponent data-model safety:
    // (a) Unbound <twig:LiveUX:CaptchaWidget /> (name="_captcha_token") inside <form data-model="on(change)|*"> inside [data-controller="live"]
    //     must NOT set dataset.model, must sync value attribute for Idiomorph ExternalMutationTracker, and must dispatch non-bubbling events so LiveController never throws "Invalid model name".
    // (b) Bound CaptchaType (name="contact[captcha]") inside [data-controller="live"] when getDataModelValue() returned null (no data-model on <form>)
    //     must still auto-bind dataset.model="norender|contact[captcha]" from data-live-props-value.
    const liveContainerEl = createElementMock();
    liveContainerEl.setAttribute('data-live-props-value', JSON.stringify({ contact: { email: '', captcha: '' } }));
    const liveFormWithStar = {
        dataset: { model: 'on(change)|*' },
        addEventListener: () => {},
        removeEventListener: () => {},
        contains: () => false,
    };
    const unboundRoot = createElementMock();
    unboundRoot.closest = (sel) => (sel.includes('live') ? liveContainerEl : null);
    const unboundEvents = [];
    const unboundToken = createElementMock();
    unboundToken.name = '_captcha_token';
    unboundToken.dataset = {};
    unboundToken.form = liveFormWithStar;
    unboundToken.dispatchEvent = (ev) => unboundEvents.push({ type: ev.type, bubbles: ev.bubbles });
    const unboundCtrl = new sandbox.CaptchaController(unboundRoot);
    unboundCtrl.providerValue = 'altcha';
    unboundCtrl.modeValue = 'checkbox';
    unboundCtrl.hasChallengeUrlValue = false;
    unboundCtrl.hasChallengeValue = true;
    unboundCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(reparentSalt + 11).digest('hex'),
        maxnumber: 50,
        salt: reparentSalt,
        signature: signatureHex,
    });
    unboundCtrl.hasTokenInputTarget = true;
    unboundCtrl.tokenInputTarget = unboundToken;
    unboundCtrl.connect();
    try {
        assert.equal(unboundToken.dataset.model, undefined, 'Unbound _captcha_token inside LiveComponent must not set an invalid data-model');
        assert.equal(await unboundCtrl.solveAltcha(), true);
        assert.equal(unboundToken.getAttribute('value'), unboundToken.value, 'Unbound token input inside LiveComponent form must sync HTML value attribute for Idiomorph');
        assert.equal(unboundEvents.every((e) => e.bubbles === false), true, 'Unbound token input inside LiveComponent <form data-model="*"> must not bubble input/change to LiveController');
    } finally {
        unboundCtrl.disconnect();
    }

    const liveFormNoModel = {
        dataset: {},
        addEventListener: () => {},
        removeEventListener: () => {},
        contains: () => false,
    };
    const boundRoot = createElementMock();
    boundRoot.closest = (sel) => (sel.includes('live') ? liveContainerEl : null);
    const boundEvents = [];
    const boundToken = createElementMock();
    boundToken.name = 'contact[captcha]';
    boundToken.dataset = {};
    boundToken.form = liveFormNoModel;
    boundToken.dispatchEvent = (ev) => boundEvents.push({ type: ev.type, bubbles: ev.bubbles });
    const boundCtrl = new sandbox.CaptchaController(boundRoot);
    boundCtrl.providerValue = 'altcha';
    boundCtrl.modeValue = 'checkbox';
    boundCtrl.hasChallengeUrlValue = false;
    boundCtrl.hasChallengeValue = true;
    boundCtrl.challengeValue = unboundCtrl.challengeValue;
    boundCtrl.hasTokenInputTarget = true;
    boundCtrl.tokenInputTarget = boundToken;
    boundCtrl.connect();
    try {
        assert.equal(boundToken.dataset.model, 'norender|contact[captcha]', 'Matching LiveComponent prop in data-live-props-value must bind norender model even when <form> has no data-model');
        assert.equal(await boundCtrl.solveAltcha(), true);
        assert.equal(boundEvents.every((e) => e.bubbles === true), true, 'Bound LiveComponent token input must bubble input/change to LiveController');
    } finally {
        boundCtrl.disconnect();
    }

    // 12. HTMLFormElement & Document [LegacyOverrideBuiltIns] DOM clobbering + nested data-liveux-theme / multi-attribute theme resolution
    const clobberedFormListeners = new Map();
    let clobberedFormSubmits = 0;
    const siblingInForm = createElementMock();
    const formProto = {
        hasAttribute(name) {
            return name === 'data-model';
        },
        contains(node) {
            return node === siblingInForm;
        },
        addEventListener(type, fn) {
            clobberedFormListeners.set(type, fn);
        },
        removeEventListener(type) {
            clobberedFormListeners.delete(type);
        },
        requestSubmit() {
            clobberedFormSubmits += 1;
        },
        submit() {
            clobberedFormSubmits += 1;
        },
    };
    const clobberedForm = Object.create(formProto);
    clobberedForm.contains = { nodeType: 1, tagName: 'INPUT', name: 'contains' };
    clobberedForm.dataset = { nodeType: 1, tagName: 'INPUT', name: 'dataset' };
    clobberedForm.hasAttribute = { nodeType: 1, tagName: 'INPUT', name: 'hasAttribute' };
    clobberedForm.addEventListener = { nodeType: 1, tagName: 'INPUT', name: 'addEventListener' };
    clobberedForm.removeEventListener = { nodeType: 1, tagName: 'INPUT', name: 'removeEventListener' };
    clobberedForm.requestSubmit = { nodeType: 1, tagName: 'INPUT', name: 'requestSubmit' };
    clobberedForm.submit = { nodeType: 1, tagName: 'BUTTON', name: 'submit' };

    const prevActiveEl = sandbox.document.activeElement;
    sandbox.document.activeElement = createElementMock();
    const cfRoot = createElementMock();
    cfRoot.closest = (sel) => (sel.includes('live') ? liveContainerEl : null);
    const cfEvents = [];
    const cfToken = createElementMock();
    cfToken.name = '_captcha_token';
    cfToken.dataset = {};
    cfToken.form = clobberedForm;
    cfToken.dispatchEvent = (ev) => cfEvents.push({ type: ev.type, bubbles: ev.bubbles });
    const cfCtrl = new sandbox.CaptchaController(cfRoot);
    cfCtrl.providerValue = 'altcha';
    cfCtrl.modeValue = 'auto';
    cfCtrl.hasChallengeUrlValue = false;
    cfCtrl.hasChallengeValue = true;
    cfCtrl.challengeValue = unboundCtrl.challengeValue;
    cfCtrl.hasTokenInputTarget = true;
    cfCtrl.tokenInputTarget = cfToken;
    cfCtrl.hasServerErrorValue = true;
    cfCtrl.serverErrorValue = 'Initial error';
    cfCtrl.connect();
    try {
        assert.equal(clobberedFormListeners.has('focusin'), true, 'connect() must not throw when form.contains / form.addEventListener are shadowed by named inputs');
        assert.equal(cfRoot.classList.contains('liveux-captcha--error'), true, 'connect() must complete and render serverErrorValue despite shadowed form methods');
        assert.equal(await cfCtrl.solveAltcha(), true);
        assert.equal(cfEvents.every((e) => e.bubbles === false), true, 'formHasDataModel must detect data-model even when form.dataset is shadowed by <input name="dataset">');
        windowListeners.get('liveux:captcha:reset')({ target: siblingInForm });
        assert.equal(cfToken.value, '', 'Scoped reset from sibling inside form must work even when form.contains is shadowed');
        clobberedFormListeners.get('submit')({
            defaultPrevented: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
            stopImmediatePropagation() {},
            submitter: null,
        });
        await cfCtrl._solvePromise;
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(clobberedFormSubmits, 1, 'Auto-submit must invoke prototype requestSubmit/submit even when form.requestSubmit and form.submit are shadowed');
    } finally {
        cfCtrl.disconnect();
        sandbox.document.activeElement = prevActiveEl;
    }

    // Document DOM clobbering (<img name="scripts">, <form name="scripts"><input name="nonce">, <form name="head"><input name="appendChild">) + nested theme checks
    let docFallbackScript = null;
    let renderedThemeOpts = null;
    const prevHead = sandbox.document.head;
    const prevDocEl = sandbox.document.documentElement;
    const prevQuerySelector = sandbox.document.querySelector;
    const prevCreateElDocClobber = sandbox.document.createElement;
    let docClobberCtrl = null;
    try {
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.createElement = (tag) => {
            const el = createElementMock();
            el.tagName = tag.toUpperCase();
            el.dataset = {};
            return el;
        };
        sandbox.document.scripts = [{ tagName: 'FORM', nonce: { nodeType: 1, tagName: 'INPUT' } }];
        sandbox.document.head = { nodeType: 1, tagName: 'FORM', appendChild: { nodeType: 1, tagName: 'INPUT' } };
        sandbox.document.querySelector = (sel) => {
            if (sel.includes('meta[name="csp-nonce"]')) {
                return { getAttribute: (k) => (k === 'content' ? 'safe-meta-nonce' : null) };
            }
            return null;
        };
        sandbox.document.documentElement = {
            tagName: 'HTML',
            classList: createClassList(),
            dataset: {},
            appendChild: (script) => {
                docFallbackScript = script;
                sandbox.window.turnstile = {
                    render: (_el, opts) => {
                        renderedThemeOpts = opts;
                        return 'doc-clobber-id';
                    },
                    remove: () => {},
                };
                if (typeof script.onload === 'function') {
                    script.onload();
                }
            },
        };
        const outerDark = createElementMock();
        outerDark.classList.add('dark');
        const midLight = createElementMock();
        midLight.classList.add('light');
        midLight.parentElement = outerDark;
        const innerLiveuxDark = createElementMock();
        innerLiveuxDark.setAttribute('data-bs-theme', 'auto');
        innerLiveuxDark.setAttribute('data-liveux-theme', 'dark');
        innerLiveuxDark.parentElement = midLight;
        const docClobberRoot = createElementMock();
        docClobberRoot.setAttribute('data-liveux-theme', 'auto');
        docClobberRoot.parentElement = innerLiveuxDark;
        docClobberRoot.closest = (sel) => (sel.includes('data-controller') ? clobberedForm : null);
        const docClobberBox = createElementMock();
        docClobberBox.replaceChildren = () => {};
        const docClobberToken = createElementMock();
        docClobberToken.dataset = {};
        docClobberToken.form = clobberedForm;
        docClobberCtrl = new sandbox.CaptchaController(docClobberRoot);
        docClobberCtrl.providerValue = 'turnstile';
        docClobberCtrl.themeValue = 'auto';
        docClobberCtrl.hasSiteKeyValue = true;
        docClobberCtrl.siteKeyValue = '1x00000000000000000000AA';
        docClobberCtrl.hasTurnstileBoxTarget = true;
        docClobberCtrl.turnstileBoxTarget = docClobberBox;
        docClobberCtrl.hasTokenInputTarget = true;
        docClobberCtrl.tokenInputTarget = docClobberToken;
        docClobberCtrl.connect();
        await new Promise((r) => setTimeout(r, 0));
        assert.ok(docFallbackScript !== null, 'Turnstile loader must bypass clobbered document.head / document.scripts');
        assert.equal(docFallbackScript.nonce, 'safe-meta-nonce', 'Clobbered form.nonce must not poison CSP script.nonce');
        assert.equal(renderedThemeOpts?.theme, 'dark', 'Nested data-liveux-theme="dark" (with data-bs-theme="auto" on same element) inside .dark > .light must resolve to dark');
        assert.equal(renderedThemeOpts?.['response-field'], false, 'Turnstile must omit response-field inside LiveComponent form even when form.dataset is clobbered');
    } finally {
        docClobberCtrl?.disconnect();
        delete sandbox.document.scripts;
        sandbox.document.head = prevHead;
        sandbox.document.documentElement = prevDocEl;
        sandbox.document.querySelector = prevQuerySelector;
        sandbox.document.createElement = prevCreateElDocClobber;
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
    }

    // Ancestor <form> DOM clobbering: <input name="parentElement"> (infinite loop), <input name="classList"> (Node.prototype.contains TypeError / RadioNodeList), and <form data-controller="live"><input name="getAttribute">
    const ancOuterDark = createElementMock();
    ancOuterDark.classList.add('dark');
    const ancFormClassList = createClassList();
    const ancFormProto = {
        get parentElement() {
            return ancOuterDark;
        },
        get classList() {
            return ancFormClassList;
        },
        get dataset() {
            return { livePropsValue: JSON.stringify({ contact: { captcha: '' } }) };
        },
        getAttribute(name) {
            return name === 'data-live-props-value' ? JSON.stringify({ contact: { captcha: '' } }) : null;
        },
        hasAttribute(name) {
            return name === 'data-model';
        },
        addEventListener() {},
        removeEventListener() {},
        contains() {
            return false;
        },
    };
    const ancClobberedForm = Object.create(ancFormProto);
    let parentHopCount = 0;
    const parentElemInput = {
        nodeType: 1,
        tagName: 'INPUT',
        get parentElement() {
            parentHopCount += 1;
            if (parentHopCount > 16) {
                throw new RangeError('Infinite parentElement oscillation on <form><input name="parentElement">');
            }
            return ancClobberedForm;
        },
    };
    Object.defineProperties(ancClobberedForm, {
        parentElement: { value: parentElemInput, configurable: true },
        classList: {
            value: {
                nodeType: 1,
                tagName: 'INPUT',
                contains() {
                    throw new TypeError("Failed to execute 'contains' on 'Node': parameter 1 is not of type 'Node'.");
                },
            },
            configurable: true,
        },
        dataset: { value: { item: () => null, length: 2 }, configurable: true },
        getAttribute: { value: { nodeType: 1, tagName: 'INPUT', name: 'getAttribute' }, configurable: true },
    });

    let ancTurnstileOpts = null;
    sandbox.window.turnstile = {
        render: (_el, opts) => {
            ancTurnstileOpts = opts;
            return 'anc-form-clobber-id';
        },
        remove: () => {},
    };
    const ancWidgetRoot = createElementMock();
    ancWidgetRoot.parentElement = ancClobberedForm;
    ancWidgetRoot.closest = (sel) => (sel.includes('live') || sel === 'form' ? ancClobberedForm : null);
    const ancBox = createElementMock();
    ancBox.replaceChildren = () => {};
    const ancToken = createElementMock();
    ancToken.name = 'contact[captcha]';
    ancToken.dataset = {};
    ancToken.form = ancClobberedForm;
    const ancCtrl = new sandbox.CaptchaController(ancWidgetRoot);
    ancCtrl.providerValue = 'turnstile';
    ancCtrl.themeValue = 'auto';
    ancCtrl.hasSiteKeyValue = true;
    ancCtrl.siteKeyValue = '1x00000000000000000000AA';
    ancCtrl.hasTurnstileBoxTarget = true;
    ancCtrl.turnstileBoxTarget = ancBox;
    ancCtrl.hasTokenInputTarget = true;
    ancCtrl.tokenInputTarget = ancToken;
    ancCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(ancToken.dataset.model, 'norender|contact[captcha]', 'Root <form data-controller="live"> with <input name="getAttribute"> must not crash connect() and must read data-live-props-value');
        assert.equal(ancTurnstileOpts?.theme, 'dark', '<form><input name="parentElement"><input name="classList"> must not hang or throw and must resolve outer .dark theme');
        assert.equal(parentHopCount, 0, 'parentElement traversal must bypass shadowed own property on <form>');
    } finally {
        ancCtrl.disconnect();
        sandbox.window.turnstile = undefined;
    }

    // 13. Turbo 8 DOM morph / data-turbo-permanent recovery after turbo:before-cache + ShadowRoot activeElement + classic <form> inside LiveComponent value sync
    let morphTsRenders = 0;
    sandbox.window.turnstile = {
        render: () => {
            morphTsRenders += 1;
            return `morph-ts-${morphTsRenders}`;
        },
        remove: () => {},
    };
    const morphTsRoot = createElementMock();
    const morphTsBox = createElementMock();
    morphTsBox.replaceChildren = () => {};
    const morphTsToken = createElementMock();
    const morphTsCtrl = new sandbox.CaptchaController(morphTsRoot);
    morphTsCtrl.providerValue = 'turnstile';
    morphTsCtrl.hasSiteKeyValue = true;
    morphTsCtrl.siteKeyValue = '1x00000000000000000000AA';
    morphTsCtrl.hasTurnstileBoxTarget = true;
    morphTsCtrl.turnstileBoxTarget = morphTsBox;
    morphTsCtrl.hasTokenInputTarget = true;
    morphTsCtrl.tokenInputTarget = morphTsToken;
    morphTsCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(morphTsRenders, 1);
        documentListeners.get('turbo:before-cache')();
        assert.equal(morphTsCtrl._widgetId, null);
        assert.ok(documentListeners.has('turbo:morph'), 'Controller must listen for turbo:morph to recover kept-alive widgets after turbo:before-cache');
        documentListeners.get('turbo:morph')();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(morphTsRenders, 2, 'turbo:morph after turbo:before-cache must remount Turnstile on kept-alive elements');
        assert.equal(morphTsCtrl._widgetId, 'morph-ts-2');

        // Turbo 8 POST -> 303 / <turbo-frame refresh="morph"> morphs without turbo:before-cache: Idiomorph restores loading placeholder and fires turbo:morph-element
        let morphTsResetOnDetached = 0;
        sandbox.window.turnstile.reset = () => {
            morphTsResetOnDetached += 1;
        };
        const morphElListeners = new Map();
        morphTsRoot.addEventListener = (type, fn) => morphElListeners.set(type, fn);
        morphTsRoot.removeEventListener = (type) => morphElListeners.delete(type);
        let boxHasLoadingPlaceholder = false;
        morphTsBox.querySelector = (sel) => (boxHasLoadingPlaceholder && sel === '.liveux-captcha__turnstile-loading' ? {} : null);
        morphTsBox.replaceChildren = () => {
            boxHasLoadingPlaceholder = false;
        };
        morphTsCtrl.disconnect();
        morphTsCtrl.connect();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(morphTsRenders, 3);
        assert.ok(morphElListeners.has('turbo:morph-element'), 'Controller must listen for turbo:morph-element on this.element');

        // Simulate Turbo 8 POST -> 303 morph (no turbo:before-cache, loading placeholder restored in turnstileBoxTarget)
        boxHasLoadingPlaceholder = true;
        morphTsToken.value = '';
        morphElListeners.get('turbo:morph-element')({ target: morphTsRoot });
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(morphTsRenders, 4, 'turbo:morph-element after POST -> 303 morph without turbo:before-cache must remount Turnstile');

        // Simulate Turbo 8 POST -> 422 morph with resetNonceValueChanged + repeated serverErrorValue while Turnstile box holds loading placeholder
        boxHasLoadingPlaceholder = true;
        morphTsRoot.classList.remove('liveux-captcha--error');
        morphTsCtrl.hasServerErrorValue = true;
        morphTsCtrl.serverErrorValue = 'Invalid CAPTCHA';
        morphTsCtrl.resetNonceValueChanged('nonce-422');
        morphElListeners.get('turbo:morph-element')({ target: morphTsRoot });
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(morphTsResetOnDetached, 0, 'reset() must not call turnstile.reset() when Idiomorph already detached the Turnstile iframe');
        assert.equal(morphTsRenders, 5, 'POST -> 422 morph with detached Turnstile box must remount Turnstile');
        assert.equal(morphTsRoot.classList.contains('liveux-captcha--error'), true, 'Remounting Turnstile after 422 morph must preserve active serverErrorValue state');
    } finally {
        morphTsCtrl.disconnect();
        sandbox.window.turnstile = undefined;
    }

    // Turbo 8 POST -> 303 morph on ALTCHA mode="auto" without turbo:before-cache must re-arm focusin after Idiomorph clears tokenInputTarget.value
    const morphAltchaFormListeners = new Map();
    const morphAltchaForm = {
        addEventListener: (type, fn) => morphAltchaFormListeners.set(type, fn),
        removeEventListener: (type) => morphAltchaFormListeners.delete(type),
        contains: () => false,
    };
    const morphAltchaElListeners = new Map();
    const morphAltchaRoot = createElementMock();
    morphAltchaRoot.addEventListener = (type, fn) => morphAltchaElListeners.set(type, fn);
    morphAltchaRoot.removeEventListener = (type) => morphAltchaElListeners.delete(type);
    const morphAltchaToken = createElementMock();
    morphAltchaToken.form = morphAltchaForm;
    const morphAltchaCtrl = new sandbox.CaptchaController(morphAltchaRoot);
    morphAltchaCtrl.providerValue = 'altcha';
    morphAltchaCtrl.modeValue = 'auto';
    morphAltchaCtrl.hasChallengeUrlValue = false;
    morphAltchaCtrl.hasChallengeValue = true;
    morphAltchaCtrl.challengeValue = unboundCtrl.challengeValue;
    morphAltchaCtrl.hasTokenInputTarget = true;
    morphAltchaCtrl.tokenInputTarget = morphAltchaToken;
    morphAltchaCtrl.connect();
    try {
        assert.equal(morphAltchaFormListeners.has('focusin'), true);
        // First focus removes focusin and solves
        morphAltchaFormListeners.get('focusin')();
        assert.equal(morphAltchaFormListeners.has('focusin'), false);
        await morphAltchaCtrl._solvePromise;
        assert.ok(morphAltchaToken.value !== '');
        // Simulate Turbo 8 POST -> 303 morph without turbo:before-cache
        morphAltchaToken.value = '';
        morphAltchaCtrl.challengeValueChanged();
        morphAltchaElListeners.get('turbo:morph-element')({ target: morphAltchaRoot });
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(morphAltchaFormListeners.has('focusin'), true, 'turbo:morph-element on auto ALTCHA must re-arm focusin after token is cleared');
    } finally {
        morphAltchaCtrl.disconnect();
    }

    // ShadowRoot activeElement detection in mode="auto"
    const shadowFocusedInput = createElementMock();
    const shadowHost = createElementMock();
    const prevDocActive = sandbox.document.activeElement;
    sandbox.document.activeElement = shadowHost;
    const shadowForm = {
        addEventListener: () => {},
        removeEventListener: () => {},
        contains: (el) => el === shadowFocusedInput,
    };
    const shadowWidgetRoot = createElementMock();
    shadowWidgetRoot.getRootNode = () => ({ activeElement: shadowFocusedInput });
    const shadowToken = createElementMock();
    shadowToken.form = shadowForm;
    const shadowCtrl = new sandbox.CaptchaController(shadowWidgetRoot);
    shadowCtrl.providerValue = 'altcha';
    shadowCtrl.modeValue = 'auto';
    shadowCtrl.hasChallengeUrlValue = false;
    shadowCtrl.hasChallengeValue = true;
    shadowCtrl.challengeValue = unboundCtrl.challengeValue;
    shadowCtrl.hasTokenInputTarget = true;
    shadowCtrl.tokenInputTarget = shadowToken;
    shadowCtrl.connect();
    try {
        assert.ok(shadowCtrl._solvePromise !== null || shadowToken.value !== '', 'Auto mode inside ShadowRoot must detect getRootNode().activeElement and solve immediately');
        if (shadowCtrl._solvePromise) {
            await shadowCtrl._solvePromise;
        }
        assert.ok(shadowToken.value !== '');
    } finally {
        shadowCtrl.disconnect();
        sandbox.document.activeElement = prevDocActive;
    }

    // Unbound <twig:LiveUX:CaptchaWidget /> inside a classic <form> (no data-model) inside [data-controller="live"] must still sync HTML value attribute for Idiomorph
    const classicLiveRoot = createElementMock();
    classicLiveRoot.closest = (sel) => (sel.includes('live') ? liveContainerEl : null);
    const classicLiveEvents = [];
    const classicLiveToken = createElementMock();
    classicLiveToken.name = '_captcha_token';
    classicLiveToken.dataset = {};
    classicLiveToken.form = liveFormNoModel;
    classicLiveToken.dispatchEvent = (ev) => classicLiveEvents.push({ type: ev.type, bubbles: ev.bubbles });
    const classicLiveCtrl = new sandbox.CaptchaController(classicLiveRoot);
    classicLiveCtrl.providerValue = 'altcha';
    classicLiveCtrl.modeValue = 'checkbox';
    classicLiveCtrl.hasChallengeUrlValue = false;
    classicLiveCtrl.hasChallengeValue = true;
    classicLiveCtrl.challengeValue = unboundCtrl.challengeValue;
    classicLiveCtrl.hasTokenInputTarget = true;
    classicLiveCtrl.tokenInputTarget = classicLiveToken;
    classicLiveCtrl.connect();
    try {
        assert.equal(await classicLiveCtrl.solveAltcha(), true);
        assert.equal(classicLiveToken.getAttribute('value'), classicLiveToken.value, 'Unbound token input inside classic <form> inside LiveComponent must sync HTML value attribute for Idiomorph');
        assert.equal(classicLiveEvents.every((e) => e.bubbles === true), true, 'Classic <form> without data-model keeps normal bubbling input/change events');
    } finally {
        classicLiveCtrl.disconnect();
    }

    // 14. LiveComponent resetForm() / cleared #[LiveProp] without submitForm() must reset <div data-live-ignore> Turnstile & ALTCHA UI on render:finished
    let liveTsResets = 0;
    let liveTsCallback = null;
    const prevTsLive = sandbox.window.turnstile;
    const liveHooks = new Map();
    const liveElListeners = new Map();
    const liveHostEl = createElementMock();
    let mockLiveComponent = null;
    sandbox.window.turnstile = {
        render: (_box, opts) => {
            liveTsCallback = opts.callback;
            return 'live-ts-widget-1';
        },
        reset: () => {
            liveTsResets += 1;
        },
        remove: () => {},
    };
    const liveValueMap = new Map([
        ['nodeType', 1], // Integer #[LiveProp] $nodeType on proxied LiveComponent must not be mistaken for a DOM Node
        ['contact.captcha', ''],
    ]);
    const rawLiveComponent = {
        valueStore: {
            has: (k) => liveValueMap.has(k),
            get: (k) => liveValueMap.get(k),
        },
        on: (hook, fn) => {
            if (!liveHooks.has(hook)) liveHooks.set(hook, new Set());
            liveHooks.get(hook).add(fn);
        },
        off: (hook, fn) => {
            liveHooks.get(hook)?.delete(fn);
        },
    };
    // Mirror @symfony/ux-live-component proxifyComponent() Proxy trap
    mockLiveComponent = new Proxy(rawLiveComponent, {
        get(comp, prop) {
            if (prop in comp || typeof prop !== 'string') {
                return comp[prop];
            }
            if (comp.valueStore.has(prop)) {
                return comp.valueStore.get(prop);
            }
            return () => {};
        },
    });
    const childLiveHooks = new Map();
    const childLiveComponent = {
        valueStore: { has: () => false },
        on: (hook, fn) => {
            if (!childLiveHooks.has(hook)) childLiveHooks.set(hook, new Set());
            childLiveHooks.get(hook).add(fn);
        },
        off: (hook, fn) => {
            childLiveHooks.get(hook)?.delete(fn);
        },
    };
    liveHostEl.addEventListener = (type, fn) => liveElListeners.set(type, fn);
    liveHostEl.removeEventListener = (type) => liveElListeners.delete(type);
    const liveTsRoot = createElementMock();
    liveTsRoot.closest = (sel) => (sel.includes('live') ? liveHostEl : null);
    const liveTsBox = createElementMock();
    liveTsBox.replaceChildren = () => {};
    const liveTsToken = createElementMock();
    liveTsToken.name = 'contact[captcha]';
    liveTsToken.dataset = {};
    const liveTsCtrl = new sandbox.CaptchaController(liveTsRoot);
    liveTsCtrl.providerValue = 'turnstile';
    liveTsCtrl.hasSiteKeyValue = true;
    liveTsCtrl.siteKeyValue = '1x00000000000000000000AA';
    liveTsCtrl.hasTurnstileBoxTarget = true;
    liveTsCtrl.turnstileBoxTarget = liveTsBox;
    liveTsCtrl.hasTokenInputTarget = true;
    liveTsCtrl.tokenInputTarget = liveTsToken;
    liveTsCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        // Simulate LiveController connecting slightly after child CaptchaController via live:connect event
        assert.equal(liveElListeners.has('live:connect'), true, 'Controller inside [data-controller~="live"] must listen for live:connect');
        liveHostEl.__component = mockLiveComponent;
        liveElListeners.get('live:connect')({ target: liveHostEl, detail: { component: mockLiveComponent } });
        assert.equal(liveHooks.get('render:finished')?.size, 1, 'Controller must subscribe to proxied LiveComponent render:finished even when #[LiveProp] nodeType is an integer');
        assert.equal(liveTsToken.dataset.model, 'norender|contact[captcha]', 'live:connect must upgrade token dataset.model when valueStore has the field');
        assert.equal(liveTsCtrl._syncValueAttr, false, 'Upgrading token dataset.model on live:connect must clear _syncValueAttr');

        // Bubbled live:connect from a nested child LiveComponent must NOT hijack _liveComponent away from liveHostEl
        const nestedChildEl = createElementMock();
        liveElListeners.get('live:connect')({ target: nestedChildEl, detail: { component: childLiveComponent } });
        assert.equal(liveHooks.get('render:finished')?.size, 1, 'Bubbled live:connect from nested child LiveComponent must not unsubscribe from parent LiveComponent');
        assert.equal(childLiveHooks.get('render:finished')?.size ?? 0, 0, 'Bubbled live:connect from nested child LiveComponent must not subscribe to child LiveComponent');

        // User completes Turnstile
        liveTsCallback('ts-solved-token');
        assert.equal(liveTsToken.value, 'ts-solved-token');
        assert.equal(liveTsRoot.classList.contains('liveux-captcha--verified'), true);

        // Simulate LiveComponent resetForm() re-render without submitForm(): value cleared to '', ExternalMutationTracker keeps --verified, render:finished fires
        liveTsToken.value = '';
        for (const fn of liveHooks.get('render:finished') || []) {
            fn(mockLiveComponent);
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(liveTsResets, 1, 'LiveComponent render:finished with cleared token after solved state must call turnstile.reset()');
        assert.equal(liveTsRoot.classList.contains('liveux-captcha--verified'), false, 'LiveComponent resetForm() must clear liveux-captcha--verified');
    } finally {
        liveTsCtrl.disconnect();
        sandbox.window.turnstile = prevTsLive;
    }
    assert.equal(liveHooks.get('render:finished')?.size ?? 0, 0, 'disconnect() must unsubscribe from LiveComponent render:finished');
    assert.equal(liveElListeners.has('live:connect'), false, 'disconnect() must remove live:connect listener');

    // Same LiveComponent resetForm() scenario for ALTCHA checkbox mode
    const liveAltchaRoot = createElementMock();
    liveAltchaRoot.closest = (sel) => (sel.includes('live') ? liveHostEl : null);
    const liveAltchaBtn = createElementMock();
    const liveAltchaToken = createElementMock();
    liveAltchaToken.name = 'contact[captcha]';
    liveAltchaToken.dataset = { model: 'norender|contact[captcha]' };
    const liveAltchaCtrl = new sandbox.CaptchaController(liveAltchaRoot);
    liveAltchaCtrl.providerValue = 'altcha';
    liveAltchaCtrl.modeValue = 'checkbox';
    liveAltchaCtrl.hasChallengeUrlValue = false;
    liveAltchaCtrl.hasChallengeValue = true;
    liveAltchaCtrl.challengeValue = unboundCtrl.challengeValue;
    liveAltchaCtrl.hasAltchaButtonTarget = true;
    liveAltchaCtrl.altchaButtonTarget = liveAltchaBtn;
    liveAltchaCtrl.hasTokenInputTarget = true;
    liveAltchaCtrl.tokenInputTarget = liveAltchaToken;
    liveAltchaCtrl.connect();
    try {
        assert.equal(await liveAltchaCtrl.solveAltcha(), true);
        assert.equal(liveAltchaRoot.classList.contains('liveux-captcha--verified'), true);
        assert.equal(liveAltchaBtn.getAttribute('aria-pressed'), 'true');

        // Simulate LiveComponent resetForm() re-render: token cleared, ExternalMutationTracker keeps --verified, render:finished fires
        liveAltchaToken.value = '';
        liveAltchaCtrl.challengeValueChanged();
        for (const fn of liveHooks.get('render:finished') || []) {
            fn(mockLiveComponent);
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(liveAltchaRoot.classList.contains('liveux-captcha--verified'), false, 'LiveComponent resetForm() must reset ALTCHA verified class');
        assert.equal(liveAltchaBtn.getAttribute('aria-pressed'), 'false', 'LiveComponent resetForm() must reset ALTCHA aria-pressed inside data-live-ignore');
    } finally {
        liveAltchaCtrl.disconnect();
    }

    // Early CaptchaController.connect() + solve before lazy LiveController live:connect: must sync pre-solved token on live:connect and restore dataset.model + value from valueStore when Idiomorph strips JS-added data-model
    const lazyLiveHooks = new Map();
    const lazyValueMap = new Map([['contact.captcha', '']]);
    const lazyLiveComp = {
        valueStore: {
            has: (k) => lazyValueMap.has(k),
            get: (k) => lazyValueMap.get(k),
            set: (k, v) => lazyValueMap.set(k, v),
        },
        on: (hook, fn) => {
            if (!lazyLiveHooks.has(hook)) lazyLiveHooks.set(hook, new Set());
            lazyLiveHooks.get(hook).add(fn);
        },
        off: (hook, fn) => {
            lazyLiveHooks.get(hook)?.delete(fn);
        },
    };
    const lazyLiveElListeners = new Map();
    const lazyLiveHostEl = createElementMock();
    lazyLiveHostEl.setAttribute('data-live-props-value', JSON.stringify({ contact: { captcha: '' } }));
    lazyLiveHostEl.addEventListener = (type, fn) => lazyLiveElListeners.set(type, fn);
    lazyLiveHostEl.removeEventListener = (type) => lazyLiveElListeners.delete(type);
    const lazyCaptchaRoot = createElementMock();
    lazyCaptchaRoot.closest = (sel) => (sel.includes('live') ? lazyLiveHostEl : null);
    const lazyToken = createElementMock();
    lazyToken.name = 'contact[captcha]';
    lazyToken.dataset = {};
    let lazyInputDispatches = 0;
    lazyToken.dispatchEvent = (ev) => {
        if (ev.type === 'input' && lazyLiveHostEl.__component) {
            lazyInputDispatches += 1;
            lazyLiveComp.valueStore.set('contact.captcha', lazyToken.value);
        }
    };
    const lazyCtrl = new sandbox.CaptchaController(lazyCaptchaRoot);
    lazyCtrl.providerValue = 'altcha';
    lazyCtrl.modeValue = 'checkbox';
    lazyCtrl.hasChallengeUrlValue = false;
    lazyCtrl.hasChallengeValue = true;
    lazyCtrl.challengeValue = unboundCtrl.challengeValue;
    lazyCtrl.hasTokenInputTarget = true;
    lazyCtrl.tokenInputTarget = lazyToken;
    lazyCtrl.connect();
    try {
        // Solve BEFORE LiveController connects
        assert.equal(lazyToken.dataset.model, 'norender|contact[captcha]');
        assert.equal(await lazyCtrl.solveAltcha(), true);
        const preSolvedToken = lazyToken.value;
        assert.ok(preSolvedToken !== '');
        assert.equal(lazyValueMap.get('contact.captcha'), '', 'Before live:connect, LiveController has not attached input listeners yet');

        // Now lazy LiveController initializes: SetValueOntoModelFieldsPlugin overwrites lazyToken.value = "" BEFORE live:connect dispatches
        lazyToken.value = '';
        lazyLiveHostEl.__component = lazyLiveComp;
        lazyLiveElListeners.get('live:connect')({ target: lazyLiveHostEl, detail: { component: lazyLiveComp } });
        assert.ok(lazyInputDispatches >= 1, 'live:connect must recover pre-solved token after SetValueOntoModelFieldsPlugin clears tokenInput.value');
        assert.equal(lazyToken.value, preSolvedToken);
        assert.equal(lazyValueMap.get('contact.captcha'), preSolvedToken);

        // Simulate Idiomorph re-render stripping JS-added dataset.model AND liveux-captcha--verified (both added before ExternalMutationTracker started) and resetting value="", while valueStore still holds preSolvedToken
        delete lazyToken.dataset.model;
        lazyCaptchaRoot.classList.remove('liveux-captcha--verified');
        lazyToken.value = '';
        for (const fn of lazyLiveHooks.get('render:finished') || []) {
            fn(lazyLiveComp);
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(lazyToken.dataset.model, 'norender|contact[captcha]', 'render:finished must restore stripped dataset.model while ExternalMutationTracker is active');
        assert.equal(lazyToken.value, preSolvedToken, 'render:finished must restore solved token from valueStore instead of resetting verified widget');
        assert.equal(lazyCaptchaRoot.classList.contains('liveux-captcha--verified'), true, 'Verified widget must restore liveux-captcha--verified when valueStore still holds the token');
    } finally {
        lazyCtrl.disconnect();
    }

    // Unbound <twig:LiveUX:CaptchaWidget /> inside <form data-model="on(change)|*"> solved before LiveController connects must preserve its pre-solved token across sibling re-renders
    const unboundDataModelForm = {
        getAttribute: (k) => (k === 'data-model' ? 'on(change)|*' : null),
        hasAttribute: (k) => k === 'data-model',
        dataset: { model: 'on(change)|*' },
        addEventListener: () => {},
        removeEventListener: () => {},
        contains: () => true,
    };
    const unboundPreRoot = createElementMock();
    unboundPreRoot.closest = (sel) => (sel.includes('live') ? lazyLiveHostEl : null);
    const unboundPreToken = createElementMock();
    unboundPreToken.name = '_captcha_token';
    unboundPreToken.dataset = {};
    unboundPreToken.form = unboundDataModelForm;
    const unboundPreCtrl = new sandbox.CaptchaController(unboundPreRoot);
    unboundPreCtrl.providerValue = 'altcha';
    unboundPreCtrl.modeValue = 'checkbox';
    unboundPreCtrl.hasChallengeUrlValue = false;
    unboundPreCtrl.hasChallengeValue = true;
    unboundPreCtrl.challengeValue = unboundCtrl.challengeValue;
    unboundPreCtrl.hasTokenInputTarget = true;
    unboundPreCtrl.tokenInputTarget = unboundPreToken;
    lazyLiveHostEl.__component = undefined;
    unboundPreCtrl.connect();
    try {
        assert.equal(unboundPreCtrl._syncValueAttr, true);
        assert.equal(unboundPreCtrl._unboundInLiveForm, true);
        assert.equal(await unboundPreCtrl.solveAltcha(), true);
        const unboundSolved = unboundPreToken.value;
        assert.ok(unboundSolved !== '');

        lazyLiveHostEl.__component = lazyLiveComp;
        lazyLiveElListeners.get('live:connect')({ target: lazyLiveHostEl, detail: { component: lazyLiveComp } });

        // Simulate Idiomorph wiping unbound input value & verified class because solve happened before ExternalMutationTracker.start()
        unboundPreToken.value = '';
        unboundPreRoot.classList.remove('liveux-captcha--verified');
        for (const fn of lazyLiveHooks.get('render:finished') || []) {
            fn(lazyLiveComp);
        }
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(unboundPreToken.value, unboundSolved, 'Unbound widget inside <form data-model="*"> must preserve pre-connect solved token on re-render');
        assert.equal(unboundPreToken.getAttribute('value'), unboundSolved);
        assert.equal(unboundPreRoot.classList.contains('liveux-captcha--verified'), true);
    } finally {
        unboundPreCtrl.disconnect();
    }

    // Dynamic switch to provider="disabled" (or unrecognized provider) must NOT block <form> submission in _onFormSubmit
    const disabledFormListeners = new Map();
    const disabledFormEl = {
        addEventListener: (type, fn) => disabledFormListeners.set(type, fn),
        removeEventListener: (type) => disabledFormListeners.delete(type),
        contains: () => true,
    };
    const disabledProviderRoot = createElementMock();
    const disabledProviderToken = createElementMock();
    disabledProviderToken.form = disabledFormEl;
    const disabledProviderCtrl = new sandbox.CaptchaController(disabledProviderRoot);
    disabledProviderCtrl.providerValue = 'altcha';
    disabledProviderCtrl.modeValue = 'checkbox';
    disabledProviderCtrl.hasChallengeUrlValue = false;
    disabledProviderCtrl.hasChallengeValue = true;
    disabledProviderCtrl.challengeValue = unboundCtrl.challengeValue;
    disabledProviderCtrl.hasTokenInputTarget = true;
    disabledProviderCtrl.tokenInputTarget = disabledProviderToken;
    disabledProviderCtrl.connect();
    try {
        disabledProviderCtrl.providerValue = 'disabled';
        disabledProviderCtrl.providerValueChanged();
        let preventedWhenDisabled = false;
        disabledFormListeners.get('submit')({
            defaultPrevented: false,
            preventDefault: () => {
                preventedWhenDisabled = true;
            },
            stopImmediatePropagation: () => {},
        });
        assert.equal(preventedWhenDisabled, false, '_onFormSubmit must allow form submission when providerValue is "disabled"');
    } finally {
        disabledProviderCtrl.disconnect();
    }

    // 16. Idiomorph DOM attribute-order race (resetNonceValueChanged followed by challengeValueChanged in one MutationObserver batch), cancelled _pendingAutoSubmit focus/submit guard, and reset()/modeValueChanged() under <fieldset disabled>
    const raceSalt2 = `fedcba9876543210fedcba98?expires=${Math.floor(Date.now() / 1000) + 600}&s=1&`;
    const raceNumber2 = 7;
    const raceChallenge2 = crypto.createHash('sha256').update(raceSalt2 + raceNumber2, 'utf8').digest('hex');
    const inlineChallenge2 = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: raceChallenge2,
        maxnumber: 50,
        salt: raceSalt2,
        signature: 'b'.repeat(64),
    });
    let raceBtnFocused = 0;
    let raceReqSubmits = 0;
    let raceFieldsetDisabled = false;
    const raceFormListeners = new Map();
    const raceFormEl = {
        addEventListener: (type, fn) => raceFormListeners.set(type, fn),
        removeEventListener: (type) => raceFormListeners.delete(type),
        contains: () => false,
        requestSubmit: () => {
            raceReqSubmits += 1;
        },
    };
    const raceRootEl = createElementMock();
    let raceAttrRemoved = false;
    raceRootEl.removeAttribute = (attr) => {
        if (attr === 'data-liveux--captcha-challenge-value') {
            raceAttrRemoved = true;
        }
    };
    const raceBtnEl = createElementMock();
    raceBtnEl.focus = () => {
        raceBtnFocused += 1;
    };
    raceBtnEl.matches = (sel) => sel === ':disabled' && raceFieldsetDisabled;
    const raceTokenEl = createElementMock();
    raceTokenEl.form = raceFormEl;
    raceTokenEl.matches = (sel) => sel === ':disabled' && raceFieldsetDisabled;
    const morphOrderCtrl = new sandbox.CaptchaController(raceRootEl);
    morphOrderCtrl.providerValue = 'altcha';
    morphOrderCtrl.modeValue = 'auto';
    morphOrderCtrl.hasChallengeUrlValue = false;
    morphOrderCtrl.hasChallengeValue = true;
    morphOrderCtrl.challengeValue = unboundCtrl.challengeValue;
    morphOrderCtrl.hasAltchaButtonTarget = true;
    morphOrderCtrl.altchaButtonTarget = raceBtnEl;
    morphOrderCtrl.hasTokenInputTarget = true;
    morphOrderCtrl.tokenInputTarget = raceTokenEl;
    morphOrderCtrl.connect();
    try {
        // Simulate Idiomorph morphing DOM attributes in template order: challengeValue is already inlineChallenge2 in DOM when resetNonceValueChanged fires, followed immediately by challengeValueChanged()
        morphOrderCtrl.challengeValue = inlineChallenge2;
        morphOrderCtrl.resetNonceValueChanged('nonce-order-2');
        morphOrderCtrl.challengeValueChanged();
        assert.equal(morphOrderCtrl._inlineChallengeUsed, true, 'challengeValueChanged() must not reset _inlineChallengeUsed=false after resetNonceValueChanged() already started solving that exact inline challenge');
        await morphOrderCtrl._solvePromise;
        assert.ok(raceTokenEl.value !== '');

        // Submitting that solved challenge2 and firing turbo:before-cache must strip data-liveux--captcha-challenge-value because _inlineChallengeUsed stayed true
        raceFormListeners.get('submit')({
            defaultPrevented: false,
            preventDefault: () => {},
            stopImmediatePropagation: () => {},
        });
        await new Promise((r) => setTimeout(r, 0));
        documentListeners.get('turbo:before-cache')();
        assert.equal(raceAttrRemoved, true, 'Spent inline challenge2 must be stripped on turbo:before-cache even when challengeValueChanged ran after resetNonceValueChanged');

        // Restore fresh challenge and test reset() cancelling an in-flight _onFormSubmit auto-submit: must NOT focus altchaButtonTarget or call requestSubmit()
        morphOrderCtrl.challengeValue = inlineChallenge2;
        morphOrderCtrl.challengeValueChanged();
        raceTokenEl.value = '';
        raceBtnFocused = 0;
        raceReqSubmits = 0;
        raceFormListeners.get('submit')({
            defaultPrevented: false,
            preventDefault: () => {},
            stopImmediatePropagation: () => {},
        });
        assert.equal(morphOrderCtrl._pendingAutoSubmit, true);
        morphOrderCtrl.reset(); // Aborts in-flight solve while _pendingAutoSubmit was true
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(raceBtnFocused, 0, 'Cancelling in-flight auto-submit via reset() must not steal focus onto altchaButtonTarget');
        assert.equal(raceReqSubmits, 0, 'Cancelling in-flight auto-submit via reset() must not call form.requestSubmit()');

        // Calling reset() while <fieldset disabled> is active must re-arm focusin so re-enabling fieldset and focusing auto-solves
        await morphOrderCtrl._solvePromise;
        raceFieldsetDisabled = true;
        raceFormListeners.delete('focusin');
        morphOrderCtrl.reset();
        assert.equal(raceFormListeners.has('focusin'), true, 'reset() while <fieldset disabled> is active must re-arm focusin listener');
        raceFieldsetDisabled = false;
        raceFormListeners.get('focusin')();
        await morphOrderCtrl._solvePromise;
        assert.ok(raceTokenEl.value !== '', 'Re-enabling <fieldset> and focusing after disabled reset() must auto-solve ALTCHA');
    } finally {
        morphOrderCtrl.disconnect();
    }

    // 15. External HTML5 form="..." (Symfony Form form_attr) widget rendered outside <form id="form_checkout"> resolves _form via getElementById fallback and auto-solves on external sibling <input form="form_checkout"> focusin
    const extFormListeners = new Map();
    const extFormEl = {
        tagName: 'FORM',
        id: 'form_checkout',
        addEventListener: (type, fn) => extFormListeners.set(type, fn),
        removeEventListener: (type) => extFormListeners.delete(type),
        contains: () => false, // Widget and external inputs live outside <form id="form_checkout">
    };
    const origGetElementById = sandbox.document.getElementById;
    sandbox.document.getElementById = (id) => (id === 'form_checkout' ? extFormEl : (origGetElementById ? origGetElementById(id) : null));
    const extWidgetRoot = createElementMock();
    const extTokenInput = createElementMock();
    extTokenInput.setAttribute('form', 'form_checkout');
    const extSiblingInput = createElementMock();
    extSiblingInput.form = extFormEl;
    const extCtrl = new sandbox.CaptchaController(extWidgetRoot);
    extCtrl.providerValue = 'altcha';
    extCtrl.modeValue = 'auto';
    extCtrl.hasChallengeUrlValue = false;
    extCtrl.hasChallengeValue = true;
    extCtrl.challengeValue = unboundCtrl.challengeValue;
    extCtrl.hasTokenInputTarget = true;
    extCtrl.tokenInputTarget = extTokenInput;
    extCtrl.connect();
    try {
        assert.equal(extCtrl._form, extFormEl, 'Controller outside <form> must resolve this._form from tokenInput form="..." attribute when .form getter is null');
        assert.equal(documentListeners.has('focusin'), true, 'External form_attr widget in auto mode must listen for document focusin so sibling <input form="..."> fields trigger solving');

        // Runtime mode switch to checkbox must disarm focusin on both form and document
        extCtrl.modeValue = 'checkbox';
        extCtrl.modeValueChanged('checkbox');
        assert.equal(documentListeners.has('focusin'), false, 'modeValueChanged("checkbox") must disarm document focusin listener');
        assert.equal(extFormListeners.has('focusin'), false, 'modeValueChanged("checkbox") must disarm form focusin listener');

        // Re-arm auto mode, then trigger external sibling focusin
        extCtrl.modeValue = 'auto';
        extCtrl.disconnect();
        extCtrl.connect();
        assert.equal(documentListeners.has('focusin'), true);
        documentListeners.get('focusin')({ target: extSiblingInput });
        assert.equal(documentListeners.has('focusin'), false, 'First matching external sibling focusin must detach document focusin listener');
        await extCtrl._solvePromise;
        assert.ok(extTokenInput.value !== '', 'Focusing an external <input form="form_checkout"> sibling must trigger auto ALTCHA solve');
    } finally {
        extCtrl.disconnect();
        sandbox.document.getElementById = origGetElementById;
    }
    assert.equal(documentListeners.has('focusin'), false, 'disconnect() must clean up document focusin listener');

    // <form> without id attribute containing <input name="id"> (form.id clobbered to DOM node) must not set _formId or attach document focusin
    const clobberedIdForm = {
        getAttribute: () => null,
        id: { nodeType: 1, tagName: 'INPUT' },
        addEventListener: () => {},
        removeEventListener: () => {},
        contains: () => false,
    };
    const clobberedIdRoot = createElementMock();
    const clobberedIdToken = createElementMock();
    clobberedIdToken.form = clobberedIdForm;
    const clobberedIdCtrl = new sandbox.CaptchaController(clobberedIdRoot);
    clobberedIdCtrl.providerValue = 'altcha';
    clobberedIdCtrl.modeValue = 'auto';
    clobberedIdCtrl.hasChallengeUrlValue = false;
    clobberedIdCtrl.hasChallengeValue = true;
    clobberedIdCtrl.challengeValue = unboundCtrl.challengeValue;
    clobberedIdCtrl.hasTokenInputTarget = true;
    clobberedIdCtrl.tokenInputTarget = clobberedIdToken;
    clobberedIdCtrl.connect();
    try {
        assert.equal(clobberedIdCtrl._formId, '', '<form><input name="id"> must not clobber _formId');
        assert.equal(clobberedIdCtrl._hasExternalFormAttr, false, '<form><input name="id"> must not set _hasExternalFormAttr');
        assert.equal(documentListeners.has('focusin'), false, 'Unnamed <form><input name="id"> must not attach document focusin');
    } finally {
        clobberedIdCtrl.disconnect();
    }

    // WHATWG HTML Section 4.10.18.3: tokenInput with explicit form="missing_external_form" (or form="") inside an outer <form> must NOT fall back to closest('form')
    const outerFormListeners = new Map();
    const outerFormEl = {
        tagName: 'FORM',
        id: 'outer_form',
        addEventListener: (type, fn) => outerFormListeners.set(type, fn),
        removeEventListener: (type) => outerFormListeners.delete(type),
        contains: () => true,
    };
    const disassocRoot = createElementMock();
    disassocRoot.closest = (sel) => (sel === 'form' ? outerFormEl : null);
    const disassocToken = createElementMock();
    disassocToken.setAttribute('form', 'missing_external_form');
    const disassocCtrl = new sandbox.CaptchaController(disassocRoot);
    disassocCtrl.providerValue = 'altcha';
    disassocCtrl.modeValue = 'checkbox';
    disassocCtrl.hasTokenInputTarget = true;
    disassocCtrl.tokenInputTarget = disassocToken;
    disassocCtrl.connect();
    try {
        assert.equal(disassocCtrl._form, null, 'Explicit form="missing_external_form" on tokenInput must not hijack ancestor closest("form")');
        assert.equal(outerFormListeners.has('submit'), false, 'Unrelated ancestor outer <form> must not have its submit blocked');
    } finally {
        disassocCtrl.disconnect();
    }

    // LiveComponent root <div data-controller="live" data-model="on(change)|*"> (without data-model on <form>):
    // (a) Unbound ALTCHA widget must set _unboundInLiveForm=true, dispatch non-bubbling events, and restore silently on render:finished.
    // (b) Unbound Turnstile widget must pass response-field=false to turnstile.render().
    // (c) Expired storedLiveToken on render:finished must reset instead of resurrecting an expired token.
    const rootModelHooks = new Map();
    const rootModelComp = {
        on: (hook, cb) => {
            if (!rootModelHooks.has(hook)) rootModelHooks.set(hook, new Set());
            rootModelHooks.get(hook).add(cb);
        },
        off: (hook, cb) => rootModelHooks.get(hook)?.delete(cb),
    };
    const rootModelLiveEl = createElementMock();
    rootModelLiveEl.setAttribute('data-controller', 'live');
    rootModelLiveEl.setAttribute('data-model', 'on(change)|*');
    rootModelLiveEl.setAttribute('data-live-props-value', JSON.stringify({ email: '' }));
    rootModelLiveEl.__component = rootModelComp;
    const plainInnerForm = {
        tagName: 'FORM',
        parentElement: rootModelLiveEl,
        hasAttribute: () => false,
        getAttribute: () => null,
        dataset: {},
        addEventListener: () => {},
        removeEventListener: () => {},
        contains: () => true,
    };
    const rootModelWidget = createElementMock();
    rootModelWidget.parentElement = plainInnerForm;
    rootModelWidget.closest = (sel) => {
        if (sel === 'form') return plainInnerForm;
        if (String(sel).includes('live')) return rootModelLiveEl;
        return null;
    };
    const rootModelToken = createElementMock();
    rootModelToken.name = '_captcha_token';
    rootModelToken.dataset = {};
    rootModelToken.parentElement = rootModelWidget;
    rootModelToken.form = plainInnerForm;
    const dispatchedBubbles = [];
    rootModelToken.dispatchEvent = (ev) => {
        dispatchedBubbles.push(Boolean(ev.bubbles));
        return true;
    };
    const rootModelCtrl = new sandbox.CaptchaController(rootModelWidget);
    rootModelCtrl.providerValue = 'altcha';
    rootModelCtrl.modeValue = 'checkbox';
    rootModelCtrl.hasChallengeUrlValue = false;
    rootModelCtrl.hasChallengeValue = true;
    rootModelCtrl.challengeValue = unboundCtrl.challengeValue;
    rootModelCtrl.hasTokenInputTarget = true;
    rootModelCtrl.tokenInputTarget = rootModelToken;
    rootModelCtrl.connect();
    try {
        assert.equal(rootModelCtrl._unboundInLiveForm, true, 'Ancestor <div data-controller="live" data-model="*"> must mark unbound widget as _unboundInLiveForm');
        assert.equal(await rootModelCtrl.solveAltcha(), true);
        assert.ok(dispatchedBubbles.length >= 2 && dispatchedBubbles.every((b) => b === false), 'Unbound widget inside ancestor [data-model="*"] must dispatch non-bubbling events');
        const solvedVal = rootModelToken.value;
        dispatchedBubbles.length = 0;
        rootModelToken.value = '';
        for (const cb of rootModelHooks.get('render:finished') || []) cb();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(rootModelToken.value, solvedVal, 'Unbound widget inside ancestor [data-model="*"] must restore token on render:finished');
        assert.equal(dispatchedBubbles.length, 0, 'render:finished token restoration must not re-dispatch input/change events');
    } finally {
        rootModelCtrl.disconnect();
    }

    let rootModelTurnstileOpts = null;
    const prevTurnstileObj = sandbox.window.turnstile;
    sandbox.window.turnstile = {
        render: (_el, opts) => {
            rootModelTurnstileOpts = opts;
            return 'wid-root-model';
        },
        remove: () => {},
        reset: () => {},
    };
    const tsRootModelWidget = createElementMock();
    tsRootModelWidget.parentElement = plainInnerForm;
    tsRootModelWidget.closest = rootModelWidget.closest;
    const tsRootModelToken = createElementMock();
    tsRootModelToken.name = '_captcha_token';
    tsRootModelToken.dataset = {};
    tsRootModelToken.parentElement = tsRootModelWidget;
    tsRootModelToken.form = plainInnerForm;
    const tsRootModelBox = createElementMock();
    tsRootModelBox.replaceChildren = () => {};
    const tsRootModelCtrl = new sandbox.CaptchaController(tsRootModelWidget);
    tsRootModelCtrl.providerValue = 'turnstile';
    tsRootModelCtrl.modeValue = 'checkbox';
    tsRootModelCtrl.hasSiteKeyValue = true;
    tsRootModelCtrl.siteKeyValue = '1x00000000000000000000AA';
    tsRootModelCtrl.hasTokenInputTarget = true;
    tsRootModelCtrl.tokenInputTarget = tsRootModelToken;
    tsRootModelCtrl.hasTurnstileBoxTarget = true;
    tsRootModelCtrl.turnstileBoxTarget = tsRootModelBox;
    tsRootModelCtrl.connect();
    try {
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(rootModelTurnstileOpts?.['response-field'], false, 'Turnstile inside ancestor <div data-controller="live" data-model="*"> must disable cf-turnstile-response');
    } finally {
        tsRootModelCtrl.disconnect();
        sandbox.window.turnstile = prevTurnstileObj;
    }

    const expLiveHooks = new Map();
    const expStore = new Map([['contact.captcha', 'stale-expired-token']]);
    const expLiveEl = createElementMock();
    expLiveEl.setAttribute('data-controller', 'live');
    expLiveEl.setAttribute('data-live-props-value', JSON.stringify({ contact: { captcha: '' } }));
    expLiveEl.__component = {
        valueStore: {
            has: (k) => expStore.has(k),
            get: (k) => expStore.get(k),
        },
        on: (hook, cb) => {
            if (!expLiveHooks.has(hook)) expLiveHooks.set(hook, new Set());
            expLiveHooks.get(hook).add(cb);
        },
        off: (hook, cb) => expLiveHooks.get(hook)?.delete(cb),
    };
    const expWidget = createElementMock();
    expWidget.parentElement = expLiveEl;
    expWidget.closest = (sel) => (String(sel).includes('live') ? expLiveEl : null);
    const expToken = createElementMock();
    expToken.name = 'contact[captcha]';
    expToken.dataset = {};
    expToken.parentElement = expWidget;
    expToken.dispatchEvent = () => {
        expStore.set('contact.captcha', expToken.value);
        return true;
    };
    const expCtrl = new sandbox.CaptchaController(expWidget);
    expCtrl.providerValue = 'altcha';
    expCtrl.modeValue = 'checkbox';
    expCtrl.hasChallengeUrlValue = false;
    expCtrl.hasChallengeValue = true;
    expCtrl.challengeValue = unboundCtrl.challengeValue;
    expCtrl.hasTokenInputTarget = true;
    expCtrl.tokenInputTarget = expToken;
    expCtrl.connect();
    try {
        assert.equal(await expCtrl.solveAltcha(), true);
        assert.ok(expStore.get('contact.captcha') !== '');
        expCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 5;
        expToken.value = '';
        for (const cb of expLiveHooks.get('render:finished') || []) cb();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(expToken.value, '', 'Expired storedLiveToken must be reset on render:finished rather than restored');
        assert.equal(expWidget.classList.contains('liveux-captcha--verified'), false);
    } finally {
        expCtrl.disconnect();
    }

    // Chunked ALTCHA challenge endpoint response without Content-Length exceeding 16 KB must cancel stream and fail closed without buffering unbounded bytes
    let streamCancelled = false;
    let extraChunksRead = 0;
    const prevFetchForStream = sandbox.fetch;
    sandbox.fetch = async () => ({
        ok: true,
        headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
        body: {
            getReader() {
                let step = 0;
                return {
                    async read() {
                        step += 1;
                        if (step === 1) {
                            return { done: false, value: new Uint8Array(10000).fill(0x20) };
                        }
                        if (step === 2) {
                            return { done: false, value: new Uint8Array(7000).fill(0x20) };
                        }
                        extraChunksRead += 1;
                        return { done: true, value: undefined };
                    },
                    async cancel() {
                        streamCancelled = true;
                    },
                };
            },
        },
        async json() {
            return JSON.parse(unboundCtrl.challengeValue);
        },
    });
    const streamWidget = createElementMock();
    const streamToken = createElementMock();
    const streamCtrl = new sandbox.CaptchaController(streamWidget);
    streamCtrl.providerValue = 'altcha';
    streamCtrl.modeValue = 'checkbox';
    streamCtrl.hasChallengeValue = false;
    streamCtrl.hasChallengeUrlValue = true;
    streamCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
    streamCtrl.hasTokenInputTarget = true;
    streamCtrl.tokenInputTarget = streamToken;
    streamCtrl.connect();
    try {
        assert.equal(await streamCtrl.solveAltcha(), false, 'Chunked response > 16 KB without Content-Length must reject');
        assert.equal(streamCancelled, true, 'Reader must be cancelled as soon as cumulative bytes exceed 16 KB');
        assert.equal(extraChunksRead, 0, 'Must stop reading immediately once 16 KB cap is exceeded');
        assert.equal(streamWidget.classList.contains('liveux-captcha--error'), true);

        // Valid multi-chunk UTF-8 JSON stream <= 16 KB without Content-Length must decode and solve cleanly
        const validChallengeBytes = new TextEncoder().encode(unboundCtrl.challengeValue);
        const mid = Math.floor(validChallengeBytes.length / 2);
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
            body: {
                getReader() {
                    let idx = 0;
                    const parts = [validChallengeBytes.subarray(0, mid), validChallengeBytes.subarray(mid)];
                    return {
                        async read() {
                            if (idx < parts.length) {
                                return { done: false, value: parts[idx++] };
                            }
                            return { done: true, value: undefined };
                        },
                        async cancel() {},
                    };
                },
            },
        });
        assert.equal(await streamCtrl.solveAltcha(), true, 'Valid multi-chunk JSON stream without Content-Length must solve cleanly');
        assert.ok(streamToken.value !== '');

        // Stalled reader.cancel() (never-resolving promise) on > 16 KB stream must still reject immediately without hanging,
        // non-digit Content-Length (e.g. "0x10") must be rejected per RFC 9110, and locked response.body (APM wrapper) must fall back to text()/json()
        streamCtrl.reset();
        let abortSignalFiredOnOverflow = false;
        sandbox.fetch = async (_url, init) => {
            init?.signal?.addEventListener?.('abort', () => {
                abortSignalFiredOnOverflow = true;
            });
            return {
                ok: true,
                headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
                body: {
                    locked: false,
                    getReader() {
                        return {
                            async read() {
                                return { done: false, value: new Uint8Array(20000).fill(0x20) };
                            },
                            cancel() {
                                return new Promise(() => {}); // Never settles
                            },
                        };
                    },
                },
            };
        };
        let hungCancelTimer = null;
        const hungCancelOutcome = await Promise.race([
            streamCtrl.solveAltcha(),
            new Promise((r) => { hungCancelTimer = setTimeout(() => r('hung'), 80); }),
        ]).finally(() => clearTimeout(hungCancelTimer));
        assert.equal(hungCancelOutcome, false, 'Never-resolving reader.cancel() on oversized stream must not hang solveAltcha()');
        assert.equal(abortSignalFiredOnOverflow, true, 'Oversized stream must abort fetchController signal immediately');

        // Non-digit Content-Length ("0x10") must reject and abort fetchController
        let abortedOnBadHeader = false;
        sandbox.fetch = async (_url, init) => {
            init?.signal?.addEventListener?.('abort', () => {
                abortedOnBadHeader = true;
            });
            return {
                ok: true,
                headers: {
                    get: (h) => {
                        if (h.toLowerCase() === 'content-type') return 'application/json';
                        if (h.toLowerCase() === 'content-length') return '0x10';
                        return null;
                    },
                },
                async json() {
                    return JSON.parse(unboundCtrl.challengeValue);
                },
            };
        };
        assert.equal(await streamCtrl.solveAltcha(), false, 'Hex/non-digit Content-Length must be rejected per RFC 9110');
        assert.equal(abortedOnBadHeader, true, 'Invalid Content-Length must abort fetchController');

        // Locked response.body (e.g. APM/RUM fetch instrumentation) must fall back cleanly to response.text() instead of throwing TypeError
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
            body: {
                locked: true,
                getReader() {
                    throw new TypeError('ReadableStream is locked');
                },
            },
            async text() {
                return unboundCtrl.challengeValue;
            },
        });
        assert.equal(await streamCtrl.solveAltcha(), true, 'Locked response.body from APM wrapper must fall back cleanly to response.text()');

        // WHATWG URL C0 control / ASCII tab-newline scheme bypass ("data\t:application/json,..." / "\x01data:...") must be rejected before fetch()
        let fetchCalledOnControlUrl = false;
        sandbox.fetch = async () => {
            fetchCalledOnControlUrl = true;
            return { ok: true, json: async () => JSON.parse(unboundCtrl.challengeValue) };
        };
        for (const maliciousUrl of [
            `data\t:application/json,${unboundCtrl.challengeValue}`,
            `\x01data:application/json,${unboundCtrl.challengeValue}`,
            'blob\n:https://example.com/123',
            'javascript\r:alert(1)',
        ]) {
            streamCtrl.reset();
            streamCtrl.challengeUrlValue = maliciousUrl;
            assert.equal(await streamCtrl.solveAltcha(), false, `Must reject WHATWG control-char scheme URL: ${JSON.stringify(maliciousUrl)}`);
        }
        assert.equal(fetchCalledOnControlUrl, false, 'fetch() must never be invoked for control-char obfuscated URL schemes');
    } finally {
        streamCtrl.disconnect();
        sandbox.fetch = prevFetchForStream;
    }

    // Pre-existing server-rendered Turnstile <script nonce="..."> must preserve its CSP nonce when replaced and must reuse in-flight server <script> under Trusted Types
    {
        const origQS = sandbox.document.querySelector;
        const origQSA = sandbox.document.querySelectorAll;
        const origCreateEl = sandbox.document.createElement;
        const origDocHead = sandbox.document.head;
        const origReadyState = sandbox.document.readyState;
        const origTurnstile = sandbox.window.turnstile;
        const origTurnstilePromise = sandbox.window.__liveuxCaptchaTurnstilePromise;
        try {
            // (a) Stale pre-existing <script nonce="rAnd0m123"> replaced after readyState="complete" must preserve nonce="rAnd0m123" on replacement <script>
            sandbox.window.turnstile = undefined;
            sandbox.window.__liveuxCaptchaTurnstilePromise = null;
            sandbox.document.readyState = 'complete';
            let removedStale = false;
            let appendedReplacement = null;
            const headMock = {
                tagName: 'HEAD',
                removeChild: () => {
                    removedStale = true;
                },
                appendChild: (node) => {
                    appendedReplacement = node;
                    sandbox.window.turnstile = {
                        render: () => 'wid-nonced',
                        remove: () => {},
                        reset: () => {},
                    };
                    if (typeof node.onload === 'function') {
                        node.onload();
                    }
                },
            };
            const staleNoncedScript = {
                tagName: 'SCRIPT',
                nonce: 'rAnd0m123',
                dataset: {},
                parentNode: headMock,
                getAttribute: (k) => (k === 'nonce' ? 'rAnd0m123' : null),
            };
            sandbox.document.head = headMock;
            sandbox.document.querySelector = (sel) => {
                if (sel.includes('challenges.cloudflare.com/turnstile')) {
                    return removedStale ? null : staleNoncedScript;
                }
                if (sel === 'head') {
                    return headMock;
                }
                return null;
            };
            sandbox.document.querySelectorAll = () => [{ tagName: 'SCRIPT', nonce: 'other-script-nonce' }];
            sandbox.document.createElement = (tag) => ({
                tagName: String(tag).toUpperCase(),
                dataset: {},
                setAttribute: () => {},
                replaceChildren: () => {},
            });
            const nonceWidget = createElementMock();
            const nonceBox = createElementMock();
            nonceBox.replaceChildren = () => {};
            const nonceCtrl = new sandbox.CaptchaController(nonceWidget);
            nonceCtrl.providerValue = 'turnstile';
            nonceCtrl.hasSiteKeyValue = true;
            nonceCtrl.siteKeyValue = '1x00000000000000000000AA';
            nonceCtrl.hasTurnstileBoxTarget = true;
            nonceCtrl.turnstileBoxTarget = nonceBox;
            nonceCtrl.connect();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(appendedReplacement?.nonce, 'rAnd0m123', 'Replacement Turnstile script must inherit CSP nonce from replaced Turnstile script');
            assert.equal(nonceCtrl._widgetId, 'wid-nonced');
            nonceCtrl.disconnect();

            // (b) Server-rendered <script> under Trusted Types (script.src setter throws) must attach load listener to existing <script> instead of failing
            sandbox.window.turnstile = undefined;
            sandbox.window.__liveuxCaptchaTurnstilePromise = null;
            sandbox.document.readyState = 'interactive';
            const serverScriptListeners = new Map();
            let serverScriptRemoved = false;
            const serverScript = {
                tagName: 'SCRIPT',
                dataset: {},
                parentNode: {
                    removeChild: () => {
                        serverScriptRemoved = true;
                    },
                },
                addEventListener: (type, fn) => serverScriptListeners.set(type, fn),
            };
            sandbox.document.querySelector = (sel) => (sel.includes('challenges.cloudflare.com/turnstile') ? serverScript : null);
            sandbox.document.createElement = (tag) => {
                const el = { tagName: String(tag).toUpperCase(), dataset: {} };
                if (el.tagName === 'SCRIPT') {
                    Object.defineProperty(el, 'src', {
                        set() {
                            throw new TypeError('TrustedScriptURL required');
                        },
                    });
                }
                return el;
            };
            const ttServerWidget = createElementMock();
            const ttServerBox = createElementMock();
            ttServerBox.replaceChildren = () => {};
            const ttServerCtrl = new sandbox.CaptchaController(ttServerWidget);
            ttServerCtrl.providerValue = 'turnstile';
            ttServerCtrl.hasSiteKeyValue = true;
            ttServerCtrl.siteKeyValue = '1x00000000000000000000AA';
            ttServerCtrl.hasTurnstileBoxTarget = true;
            ttServerCtrl.turnstileBoxTarget = ttServerBox;
            ttServerCtrl.connect();
            assert.equal(serverScriptRemoved, false, 'In-flight server-rendered Turnstile script must not be removed under Trusted Types');
            assert.equal(typeof serverScriptListeners.get('load'), 'function');
            sandbox.window.turnstile = {
                render: () => 'wid-tt-server',
                remove: () => {},
                reset: () => {},
            };
            serverScriptListeners.get('load')();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(ttServerCtrl._widgetId, 'wid-tt-server', 'Turnstile must mount cleanly once server-rendered script fires load');
            ttServerCtrl.disconnect();

            // (c) Stale/errored <script> under Trusted Types (readyState="complete", script.src throws) must reject immediately instead of hanging 15s
            sandbox.window.turnstile = undefined;
            sandbox.window.__liveuxCaptchaTurnstilePromise = null;
            sandbox.document.readyState = 'complete';
            const staleErrListeners = new Map();
            const staleErrScript = {
                tagName: 'SCRIPT',
                dataset: { liveuxTurnstile: 'error' },
                parentNode: { removeChild: () => {} },
                addEventListener: (type, fn) => staleErrListeners.set(type, fn),
            };
            sandbox.document.querySelector = (sel) => (sel.includes('challenges.cloudflare.com/turnstile') ? staleErrScript : null);
            const ttStaleWidget = createElementMock();
            const ttStaleBox = createElementMock();
            ttStaleBox.replaceChildren = () => {};
            const ttStaleCtrl = new sandbox.CaptchaController(ttStaleWidget);
            ttStaleCtrl.providerValue = 'turnstile';
            ttStaleCtrl.hasSiteKeyValue = true;
            ttStaleCtrl.siteKeyValue = '1x00000000000000000000AA';
            ttStaleCtrl.hasTurnstileBoxTarget = true;
            ttStaleCtrl.turnstileBoxTarget = ttStaleBox;
            ttStaleCtrl.connect();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(sandbox.window.__liveuxCaptchaTurnstilePromise, null, 'Stale Turnstile script under Trusted Types must reject immediately and clear the cached promise');
            assert.equal(ttStaleCtrl._turnstileFailed, true, 'Stale Turnstile script under Trusted Types must transition to error state immediately');
            assert.equal(staleErrListeners.size, 0, 'Must not attach dead load/error listeners to an already-settled stale script');
            ttStaleCtrl.disconnect();
        } finally {
            sandbox.document.querySelector = origQS;
            sandbox.document.querySelectorAll = origQSA;
            sandbox.document.createElement = origCreateEl;
            sandbox.document.head = origDocHead;
            sandbox.document.readyState = origReadyState;
            sandbox.window.turnstile = origTurnstile;
            sandbox.window.__liveuxCaptchaTurnstilePromise = origTurnstilePromise;
        }
    }

    // Shadow DOM external form="..." (form_attr) must resolve form via shadowRoot.getElementById() and trigger auto-solve on shadowRoot focusin
    {
        const shadowListeners = new Map();
        const shadowFormListeners = new Map();
        const shadowForm = {
            tagName: 'FORM',
            id: 'shadow_checkout',
            addEventListener: (type, fn) => shadowFormListeners.set(type, fn),
            removeEventListener: (type) => shadowFormListeners.delete(type),
            contains: () => false,
        };
        const shadowRootMock = {
            activeElement: null,
            getElementById: (id) => (id === 'shadow_checkout' ? shadowForm : null),
            addEventListener: (type, fn) => shadowListeners.set(type, fn),
            removeEventListener: (type) => shadowListeners.delete(type),
        };
        const shadowWidget = createElementMock();
        shadowWidget.getRootNode = () => shadowRootMock;
        const shadowToken = createElementMock();
        shadowToken.setAttribute('form', 'shadow_checkout');
        shadowToken.getRootNode = () => shadowRootMock;
        const shadowExternalInput = createElementMock();
        shadowExternalInput.setAttribute('form', 'shadow_checkout');
        const shadowCtrl = new sandbox.CaptchaController(shadowWidget);
        shadowCtrl.providerValue = 'altcha';
        shadowCtrl.modeValue = 'auto';
        shadowCtrl.hasChallengeUrlValue = false;
        shadowCtrl.hasChallengeValue = true;
        shadowCtrl.challengeValue = unboundCtrl.challengeValue;
        shadowCtrl.hasTokenInputTarget = true;
        shadowCtrl.tokenInputTarget = shadowToken;
        shadowCtrl.connect();
        try {
            assert.equal(shadowCtrl._form, shadowForm, 'Must resolve external form="shadow_checkout" via ShadowRoot.getElementById()');
            assert.equal(shadowListeners.has('focusin'), true, 'Auto-mode external form widget inside ShadowRoot must listen for focusin on ShadowRoot');
            shadowListeners.get('focusin')({ target: shadowExternalInput });
            await shadowCtrl._solvePromise;
            assert.ok(shadowToken.value !== '', 'Focusing external <input form="shadow_checkout"> inside ShadowRoot must trigger auto-solve');
        } finally {
            shadowCtrl.disconnect();
        }
        assert.equal(shadowListeners.has('focusin'), false, 'disconnect() must remove focusin listener from ShadowRoot');
    }

    // LiveComponent morph adding data-model onto previously unbound tokenInput inside <form data-model="*"> must clear _unboundInLiveForm so solved events bubble to LiveController
    {
        const morphBindHooks = new Map();
        const morphBindLiveEl = createElementMock();
        morphBindLiveEl.setAttribute('data-controller', 'live');
        morphBindLiveEl.setAttribute('data-model', 'on(change)|*');
        morphBindLiveEl.setAttribute('data-live-props-value', JSON.stringify({ step: 1 }));
        morphBindLiveEl.__component = {
            on: (hook, cb) => {
                if (!morphBindHooks.has(hook)) morphBindHooks.set(hook, new Set());
                morphBindHooks.get(hook).add(cb);
            },
            off: (hook, cb) => morphBindHooks.get(hook)?.delete(cb),
        };
        const morphBindWidget = createElementMock();
        morphBindWidget.parentElement = morphBindLiveEl;
        morphBindWidget.closest = (sel) => (String(sel).includes('live') ? morphBindLiveEl : null);
        const morphBindToken = createElementMock();
        morphBindToken.name = '_captcha_token';
        morphBindToken.dataset = {};
        morphBindToken.parentElement = morphBindWidget;
        const morphBubbled = [];
        morphBindToken.dispatchEvent = (ev) => {
            morphBubbled.push(Boolean(ev.bubbles));
            return true;
        };
        const morphBindCtrl = new sandbox.CaptchaController(morphBindWidget);
        morphBindCtrl.providerValue = 'altcha';
        morphBindCtrl.modeValue = 'checkbox';
        morphBindCtrl.hasChallengeUrlValue = false;
        morphBindCtrl.hasChallengeValue = true;
        morphBindCtrl.challengeValue = unboundCtrl.challengeValue;
        morphBindCtrl.hasTokenInputTarget = true;
        morphBindCtrl.tokenInputTarget = morphBindToken;
        morphBindCtrl.connect();
        try {
            assert.equal(morphBindCtrl._unboundInLiveForm, true);
            // Step 2 morph binds tokenInput to LiveProp
            morphBindToken.dataset.model = 'norender|captchaToken';
            for (const cb of morphBindHooks.get('render:finished') || []) cb();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(morphBindCtrl._unboundInLiveForm, false, 'Acquiring dataset.model on morph must reset _unboundInLiveForm to false');
            assert.equal(await morphBindCtrl.solveAltcha(), true);
            assert.ok(morphBubbled.length >= 2 && morphBubbled.every((b) => b === true), 'Bound tokenInput must dispatch bubbling input/change events to LiveController');
        } finally {
            morphBindCtrl.disconnect();
        }
    }

    // 48. Zero-FOUC body reveal: synchronous when captcha.css is applied, deferred while a lazy stylesheet <link> loads, fail-safe on link error or custom CSS, cleaned up on disconnect, and re-applied on Turbo morph
    {
        const makeBodyTarget = (initiallyHidden = 'until-found') => {
            const attrs = new Map();
            if (initiallyHidden !== false) {
                attrs.set('hidden', initiallyHidden === true ? '' : String(initiallyHidden));
            }
            return {
                tagName: 'DIV',
                get hidden() {
                    if (!attrs.has('hidden')) {
                        return false;
                    }
                    const val = attrs.get('hidden');
                    return String(val).toLowerCase() === 'until-found' ? 'until-found' : true;
                },
                set hidden(v) {
                    if (v === false || v === null || v === undefined) {
                        attrs.delete('hidden');
                    } else if (String(v).toLowerCase() === 'until-found') {
                        attrs.set('hidden', 'until-found');
                    } else {
                        attrs.set('hidden', '');
                    }
                },
                hasAttribute: (k) => attrs.has(k),
                removeAttribute: (k) => attrs.delete(k),
                setAttribute: (k, v) => attrs.set(k, String(v)),
            };
        };

        const makeLinkEl = (rel = 'stylesheet', href = '/assets/@liveux/captcha-bundle/styles/captcha-abc.css', sheet = null, media = '') => {
            const linkListeners = new Map();
            const attrs = new Map([['rel', rel]]);
            if (href !== null) {
                attrs.set('href', href);
            }
            if (media !== '') {
                attrs.set('media', media);
            }
            return {
                tagName: 'LINK',
                rel,
                href: href ?? '',
                media,
                disabled: false,
                sheet,
                getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
                addEventListener(type, fn) {
                    if (!linkListeners.has(type)) linkListeners.set(type, new Set());
                    linkListeners.get(type).add(fn);
                },
                removeEventListener(type, fn) {
                    linkListeners.get(type)?.delete(fn);
                },
                listenerCount(type) {
                    return linkListeners.get(type)?.size ?? 0;
                },
                emit(type) {
                    for (const fn of [...(linkListeners.get(type) || [])]) {
                        linkListeners.get(type)?.delete(fn);
                        fn();
                    }
                },
            };
        };

        const prevGetComputedStyle = sandbox.getComputedStyle;
        const prevDocQsa = sandbox.document.querySelectorAll;
        let styledFlag = '';
        let mockLinks = [];

        sandbox.getComputedStyle = () => ({
            getPropertyValue: (prop) => (prop === '--liveux-captcha-styled' ? styledFlag : ''),
        });
        sandbox.document.querySelectorAll = (selector) => {
            if (selector === 'link[rel]') {
                return mockLinks;
            }
            return typeof prevDocQsa === 'function' ? prevDocQsa.call(sandbox.document, selector) : [];
        };

        try {
            // (a) Eager CSS already loaded (--liveux-captcha-styled: 1): connect() removes hidden="until-found" synchronously
            styledFlag = '1';
            mockLinks = [];
            const eagerEl = createElementMock();
            const eagerBody = makeBodyTarget('until-found');
            const eagerCtrl = new sandbox.CaptchaController(eagerEl);
            eagerCtrl.providerValue = 'altcha';
            eagerCtrl.modeValue = 'checkbox';
            eagerCtrl.hasBodyTarget = true;
            eagerCtrl.bodyTarget = eagerBody;
            eagerCtrl.connect();
            assert.equal(eagerBody.hidden, false, 'Eagerly loaded captcha.css must reveal bodyTarget synchronously on connect()');
            // Turbo 8 morph re-adds hidden="until-found" -> _onTurboMorphElement strips it synchronously
            eagerBody.setAttribute('hidden', 'until-found');
            assert.equal(eagerBody.hidden, 'until-found');
            eagerCtrl._onTurboMorphElement({ target: eagerEl });
            assert.equal(eagerBody.hidden, false, 'turbo:morph-element on root must strip re-added hidden="until-found" when captcha.css is already loaded');
            // Turbo 8 child morph on bodyTarget alone must also strip hidden="until-found"
            eagerBody.setAttribute('hidden', 'until-found');
            eagerCtrl._onTurboMorphElement({ target: eagerBody });
            assert.equal(eagerBody.hidden, false, 'turbo:morph-element on bodyTarget must strip re-added hidden="until-found"');
            eagerCtrl.disconnect();

            // (b) Lazy CSS still downloading (<link rel="stylesheet"> with sheet === null): stays hidden="until-found" until load fires (zero FOUC)
            styledFlag = '';
            const pendingCaptchaLink = makeLinkEl('stylesheet', '/assets/@liveux/captcha-bundle/styles/captcha-123.css', null);
            const printLink = makeLinkEl('stylesheet', '/assets/print.css', null, 'print');
            const alternateLink = makeLinkEl('alternate stylesheet', '/assets/alt.css', null);
            mockLinks = [pendingCaptchaLink, printLink, alternateLink];
            const lazyEl = createElementMock();
            const lazyBody = makeBodyTarget('until-found');
            const lazyCtrl = new sandbox.CaptchaController(lazyEl);
            lazyCtrl.providerValue = 'altcha';
            lazyCtrl.modeValue = 'checkbox';
            lazyCtrl.hasBodyTarget = true;
            lazyCtrl.bodyTarget = lazyBody;
            lazyCtrl.connect();
            assert.equal(lazyBody.hidden, 'until-found', 'Must keep bodyTarget hidden="until-found" while lazy captcha.css <link> is still downloading');
            assert.equal(pendingCaptchaLink.listenerCount('load'), 1, 'Must listen for load on active pending stylesheet link');
            assert.equal(alternateLink.listenerCount('load'), 0, 'Must skip alternate stylesheets');
            // Simulate stylesheet finishing download
            styledFlag = '1';
            pendingCaptchaLink.sheet = {};
            pendingCaptchaLink.emit('load');
            assert.equal(lazyBody.hidden, false, 'Must remove hidden once captcha.css finishes loading');
            assert.equal(pendingCaptchaLink.listenerCount('error'), 0, 'Must clean up sibling error listener once revealed');
            lazyCtrl.disconnect();

            // (c) Pending stylesheet fails with network error: bodyTarget still reveals so user is never locked out
            styledFlag = '';
            const brokenLink = makeLinkEl('stylesheet', '/assets/captcha-broken.css', null);
            mockLinks = [brokenLink];
            const errEl = createElementMock();
            const errBody = makeBodyTarget(true);
            const errCtrl = new sandbox.CaptchaController(errEl);
            errCtrl.providerValue = 'altcha';
            errCtrl.modeValue = 'checkbox';
            errCtrl.hasBodyTarget = true;
            errCtrl.bodyTarget = errBody;
            errCtrl.connect();
            assert.equal(errBody.hidden, true);
            brokenLink.emit('error');
            assert.equal(errBody.hidden, false, 'Stylesheet error must still reveal bodyTarget instead of locking out the user');
            errCtrl.disconnect();

            // (d) Custom CSS without importing captcha.css (no pending stylesheet links): reveals after deferred check
            styledFlag = '';
            mockLinks = [makeLinkEl('stylesheet', '/assets/app.css', {})];
            const customEl = createElementMock();
            const customBody = makeBodyTarget(true);
            const customCtrl = new sandbox.CaptchaController(customEl);
            customCtrl.providerValue = 'altcha';
            customCtrl.modeValue = 'checkbox';
            customCtrl.hasBodyTarget = true;
            customCtrl.bodyTarget = customBody;
            customCtrl.connect();
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(customBody.hidden, false, 'Widget without captcha.css and without pending stylesheets must still reveal cleanly');
            customCtrl.disconnect();

            // (e) disconnect() while stylesheet is still pending must clean up link listeners and timer
            styledFlag = '';
            const slowLink = makeLinkEl('stylesheet', '/assets/captcha-slow.css', null);
            mockLinks = [slowLink];
            const dcEl = createElementMock();
            const dcBody = makeBodyTarget(true);
            const dcCtrl = new sandbox.CaptchaController(dcEl);
            dcCtrl.providerValue = 'altcha';
            dcCtrl.modeValue = 'checkbox';
            dcCtrl.hasBodyTarget = true;
            dcCtrl.bodyTarget = dcBody;
            dcCtrl.connect();
            assert.equal(slowLink.listenerCount('load'), 1);
            assert.equal(slowLink.listenerCount('error'), 1);
            dcCtrl.disconnect();
            assert.equal(slowLink.listenerCount('load'), 0, 'disconnect() must remove pending stylesheet load listener');
            assert.equal(slowLink.listenerCount('error'), 0, 'disconnect() must remove pending stylesheet error listener');
            assert.equal(dcCtrl._revealTimer, null, 'disconnect() must clear pending reveal fail-safe timer');
            assert.equal(dcBody.hidden, true, 'disconnect() must not mutate hidden state after disconnect');

            // (f) skin="unstyled" (bodyTarget not hidden): connect() installs zero listeners or timers
            styledFlag = '';
            const unstyledPendingLink = makeLinkEl('stylesheet', '/assets/other.css', null);
            mockLinks = [unstyledPendingLink];
            const unstyledEl = createElementMock();
            const unstyledBody = makeBodyTarget(false);
            const unstyledCtrl = new sandbox.CaptchaController(unstyledEl);
            unstyledCtrl.providerValue = 'altcha';
            unstyledCtrl.modeValue = 'checkbox';
            unstyledCtrl.hasBodyTarget = true;
            unstyledCtrl.bodyTarget = unstyledBody;
            unstyledCtrl.connect();
            assert.equal(unstyledBody.hidden, false);
            assert.equal(unstyledPendingLink.listenerCount('load'), 0, 'Unstyled skin (no hidden attr) must not attach stylesheet listeners');
            unstyledCtrl.disconnect();

            // (g) Pending captcha-specific stylesheet link takes priority over unrelated slow/404 font stylesheet
            styledFlag = '';
            const unrelatedSlowLink = makeLinkEl('stylesheet', 'https://fonts.example/slow.css', null);
            const captchaLazyLink = makeLinkEl('stylesheet', '/assets/@liveux/captcha-bundle/styles/captcha-999.css', null);
            mockLinks = [unrelatedSlowLink, captchaLazyLink];
            const prioEl = createElementMock();
            const prioBody = makeBodyTarget('until-found');
            const prioCtrl = new sandbox.CaptchaController(prioEl);
            prioCtrl.providerValue = 'altcha';
            prioCtrl.modeValue = 'checkbox';
            prioCtrl.hasBodyTarget = true;
            prioCtrl.bodyTarget = prioBody;
            prioCtrl.connect();
            assert.equal(captchaLazyLink.listenerCount('load'), 1, 'Must watch pending captcha.css link');
            assert.equal(unrelatedSlowLink.listenerCount('load'), 0, 'Must not block reveal on unrelated slow/404 stylesheets when captcha.css link is present');
            styledFlag = '1';
            captchaLazyLink.sheet = {};
            captchaLazyLink.emit('load');
            assert.equal(prioBody.hidden, false);
            prioCtrl.disconnect();

            // (h) Submitting while body is still hidden forces immediate reveal so focus() and role="alert" work
            styledFlag = '';
            const stillPendingLink = makeLinkEl('stylesheet', '/assets/@liveux/captcha-bundle/styles/captcha-hang.css', null);
            mockLinks = [stillPendingLink];
            const subEl = createElementMock();
            const subBody = makeBodyTarget('until-found');
            const subBtn = createElementMock();
            let subBtnFocused = false;
            subBtn.focus = () => { subBtnFocused = true; };
            const subToken = createElementMock();
            const subSubmitListeners = [];
            const subForm = {
                addEventListener: (t, fn) => { if (t === 'submit') subSubmitListeners.push(fn); },
                removeEventListener: () => {},
            };
            subToken.form = subForm;
            const subCtrl = new sandbox.CaptchaController(subEl);
            subCtrl.providerValue = 'altcha';
            subCtrl.modeValue = 'checkbox';
            subCtrl.hasBodyTarget = true;
            subCtrl.bodyTarget = subBody;
            subCtrl.hasAltchaButtonTarget = true;
            subCtrl.altchaButtonTarget = subBtn;
            subCtrl.hasTokenInputTarget = true;
            subCtrl.tokenInputTarget = subToken;
            subCtrl.connect();
            assert.equal(subBody.hidden, 'until-found');
            subSubmitListeners[0]({ defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopImmediatePropagation() {} });
            assert.equal(subBody.hidden, false, 'Submit validation error must reveal hidden body immediately so alert and focus work');
            assert.equal(subBtnFocused, true);
            assert.equal(stillPendingLink.listenerCount('load'), 0, 'Forced reveal on submit must clear pending stylesheet listeners');
            subCtrl.disconnect();
        } finally {
            sandbox.getComputedStyle = prevGetComputedStyle;
            sandbox.document.querySelectorAll = prevDocQsa;
        }
    }

    // 49. Turnstile action collision hashing matches PHP TurnstileService::normalizeAction(), short-TTL expiry scheduling, already-expired remote rejection, and inline expiry auto-re-solve suppression
    {
        const phpActionMatch = (input) => {
            const clean = String(input || '').trim();
            if (clean === '') return '';
            if (/^[a-zA-Z0-9_-]{1,32}$/.test(clean)) return clean;
            const sanitized = clean.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 20);
            const hash = crypto.createHash('sha256').update(clean, 'utf8').digest('hex').slice(0, 11);
            return `${sanitized}_${hash}`;
        };
        const capturedActions = [];
        const prevTs = sandbox.window.turnstile;
        sandbox.window.turnstile = {
            render: (_box, opts) => {
                capturedActions.push(opts.action);
                return 'ts-act-1';
            },
            remove: () => {},
            reset: () => {},
        };
        try {
            for (const formCode of ['login', 'user_login', 'user.login', 'user:login', 'checkout_shipping_address_step_1a', 'checkout_shipping_address_step_1b']) {
                const aEl = createElementMock();
                const aBox = createElementMock();
                aBox.replaceChildren = () => {};
                const aCtrl = new sandbox.CaptchaController(aEl);
                aCtrl.providerValue = 'turnstile';
                aCtrl.hasSiteKeyValue = true;
                aCtrl.siteKeyValue = '1x00000000000000000000AA';
                aCtrl.formValue = formCode;
                aCtrl.hasTurnstileBoxTarget = true;
                aCtrl.turnstileBoxTarget = aBox;
                aCtrl.connect();
                await new Promise((r) => setTimeout(r, 5));
                aCtrl.disconnect();
            }
            assert.deepEqual(
                capturedActions,
                ['login', 'user_login', 'user.login', 'user:login', 'checkout_shipping_address_step_1a', 'checkout_shipping_address_step_1b'].map(phpActionMatch),
                'Turnstile widget action must match PHP TurnstileService::normalizeAction() to prevent cross-form replay collisions',
            );
        } finally {
            sandbox.window.turnstile = prevTs;
        }

        // (a) With challengeUrl and 3s left on challenge, _tokenExpiresAt MUST still be set (with 0s lead window so immediate submit succeeds)
        const shortExpSalt = `1234567890abcdef12345678?expires=${Math.floor(Date.now() / 1000) + 3}&s=1&`;
        const shortExpCtrl = new sandbox.CaptchaController(createElementMock());
        shortExpCtrl.providerValue = 'altcha';
        shortExpCtrl.modeValue = 'checkbox';
        shortExpCtrl.hasChallengeUrlValue = true;
        shortExpCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        shortExpCtrl.hasTokenInputTarget = true;
        shortExpCtrl.tokenInputTarget = createElementMock();
        const prevFetchShort = sandbox.fetch;
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
            text: async () => JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(shortExpSalt + 4).digest('hex'),
                maxnumber: 50,
                salt: shortExpSalt,
                signature: signatureHex,
            }),
        });
        shortExpCtrl.connect();
        try {
            assert.equal(await shortExpCtrl.solveAltcha(), true);
            assert.ok(shortExpCtrl._tokenExpiresAt !== null, 'Short-TTL remote ALTCHA token must still schedule expiry instead of leaving _tokenExpiresAt null');
            assert.equal(shortExpCtrl._tokenExpiryLeadOverride, 0, 'Short-TTL token inside 5s lead window must use 0s lead so immediate submit still passes');
        } finally {
            shortExpCtrl.disconnect();
            sandbox.fetch = prevFetchShort;
        }

        // (b) With challengeUrl, if remote challenge expires before PoW completes, solveAltcha() must NOT mark it verified
        const expiredRemoteSalt = `1234567890abcdef12345678?expires=${Math.floor(Date.now() / 1000) - 2}&s=1&`;
        const expRemoteEl = createElementMock();
        const expRemoteCtrl = new sandbox.CaptchaController(expRemoteEl);
        expRemoteCtrl.providerValue = 'altcha';
        expRemoteCtrl.modeValue = 'checkbox';
        expRemoteCtrl.hasChallengeUrlValue = true;
        expRemoteCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
        expRemoteCtrl.hasTokenInputTarget = true;
        expRemoteCtrl.tokenInputTarget = createElementMock();
        const prevFetchExpired = sandbox.fetch;
        sandbox.fetch = async () => ({
            ok: true,
            headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
            text: async () => JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(expiredRemoteSalt + 4).digest('hex'),
                maxnumber: 50,
                salt: expiredRemoteSalt,
                signature: signatureHex,
            }),
        });
        expRemoteCtrl.connect();
        try {
            assert.equal(await expRemoteCtrl.solveAltcha(), false, 'Already-expired remote challenge must not be marked verified when challengeUrl is configured');
            assert.equal(expRemoteEl.classList.contains('liveux-captcha--verified'), false);
            assert.equal(expRemoteEl.classList.contains('liveux-captcha--error'), true);
        } finally {
            expRemoteCtrl.disconnect();
            sandbox.fetch = prevFetchExpired;
        }

        // (c) Without challengeUrl in mode="auto", expiry reset must NOT auto-re-solve the same expired inline challenge into verified
        const autoExpSalt = `1234567890abcdef12345678?expires=${Math.floor(Date.now() / 1000) + 120}&s=1&`;
        const autoExpEl = createElementMock();
        const autoExpToken = createElementMock();
        const autoExpCtrl = new sandbox.CaptchaController(autoExpEl);
        autoExpCtrl.providerValue = 'altcha';
        autoExpCtrl.modeValue = 'auto';
        autoExpCtrl.hasChallengeUrlValue = false;
        autoExpCtrl.hasChallengeValue = true;
        autoExpCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(autoExpSalt + 5).digest('hex'),
            maxnumber: 50,
            salt: autoExpSalt,
            signature: signatureHex,
        });
        autoExpCtrl.hasTokenInputTarget = true;
        autoExpCtrl.tokenInputTarget = autoExpToken;
        autoExpCtrl.connect();
        try {
            await autoExpCtrl._solvePromise;
            assert.ok(autoExpToken.value !== '');
            autoExpCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 5;
            documentListeners.get('visibilitychange')();
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(autoExpToken.value, '', 'Expired inline-only auto challenge must clear token and must not auto-re-solve into verified');
            assert.equal(autoExpEl.classList.contains('liveux-captcha--verified'), false);
        } finally {
            autoExpCtrl.disconnect();
        }
    }

    // 50. demo/index.html avoids inline onload and innerHTML; index.html uses %env(default::...)% for Turnstile keys; #resolveTurnstileTheme() has no dead closest() fallback
    {
        const demoHtml = fs.readFileSync(path.resolve(__dirname, '../../demo/index.html'), 'utf8');
        assert.equal(/\bonload\s*=/i.test(demoHtml), false, 'demo/index.html must not use inline onload attributes');
        assert.equal(/\.innerHTML\b/.test(demoHtml), false, 'demo/index.html must not use innerHTML');
        assert.match(demoHtml, /addEventListener\('error'/, 'demo/index.html must handle Turnstile script load failures');

        const pgHtml = fs.readFileSync(path.resolve(__dirname, '../../index.html'), 'utf8');
        assert.match(pgHtml, /%env\(default::TURNSTILE_SITE_KEY\)%/);
        assert.match(pgHtml, /%env\(default::TURNSTILE_SECRET_KEY\)%/);

        const themeFnStart = sourceCode.indexOf('#resolveTurnstileTheme()');
        const themeFnEnd = sourceCode.indexOf('#resolveTurnstileAction(');
        const themeFnBody = sourceCode.slice(themeFnStart, themeFnEnd);
        assert.equal(/closestFn/.test(themeFnBody), false, 'Dead closest() fallback should be removed from #resolveTurnstileTheme()');

        // (d) Fresh inline challenge adopted in #acquireAltchaChallenge() before challengeValueChanged() must clear _inlineChallengeExpired
        const c1Salt = `1234567890abcdef12345678?expires=${Math.floor(Date.now() / 1000) + 120}&s=1&`;
        const c2Salt = `abcdef0123456789abcdef01?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const raceEl = createElementMock();
        const raceToken = createElementMock();
        const raceCtrl = new sandbox.CaptchaController(raceEl);
        raceCtrl.providerValue = 'altcha';
        raceCtrl.modeValue = 'auto';
        raceCtrl.hasChallengeUrlValue = false;
        raceCtrl.hasChallengeValue = true;
        raceCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        raceCtrl.hasTokenInputTarget = true;
        raceCtrl.tokenInputTarget = raceToken;
        raceCtrl.connect();
        try {
            await raceCtrl._solvePromise;
            raceCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 5;
            documentListeners.get('visibilitychange')();
            assert.equal(raceCtrl._inlineChallengeExpired, true);
            raceCtrl.challengeValue = JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(c2Salt + 3).digest('hex'),
                maxnumber: 50,
                salt: c2Salt,
                signature: signatureHex,
            });
            assert.equal(await raceCtrl.solveAltcha(), true);
            assert.equal(raceCtrl._inlineChallengeExpired, false, 'Adopting a fresh inline challenge before challengeValueChanged() must clear _inlineChallengeExpired');
            raceCtrl.challengeValueChanged();
            raceCtrl.reset();
            await raceCtrl._solvePromise;
            assert.ok(raceToken.value !== '', 'Auto-mode reset on fresh C2 must still auto-solve');
        } finally {
            raceCtrl.disconnect();
        }

        // (e) 1-second Date.now() boundary crossing between solveAltcha() expiry check and #scheduleTokenExpiry() must share one timestamp
        const origNow = Date.now;
        const fixedExpires = 1700000010;
        let nowStep = 0;
        const boundSalt = `1234567890abcdef12345678?expires=${fixedExpires}&s=1&`;
        const boundCtrl = new sandbox.CaptchaController(createElementMock());
        const prevFetchBound = sandbox.fetch;
        try {
            Date.now = () => {
                nowStep += 1;
                return nowStep <= 2 ? 1700000009999 : 1700000010000;
            };
            boundCtrl.providerValue = 'altcha';
            boundCtrl.modeValue = 'checkbox';
            boundCtrl.hasChallengeUrlValue = true;
            boundCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
            boundCtrl.hasTokenInputTarget = true;
            boundCtrl.tokenInputTarget = createElementMock();
            sandbox.fetch = async () => ({
                ok: true,
                headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) },
                text: async () => JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: crypto.createHash('sha256').update(boundSalt + 2).digest('hex'),
                    maxnumber: 50,
                    salt: boundSalt,
                    signature: signatureHex,
                }),
            });
            boundCtrl.connect();
            assert.equal(await boundCtrl.solveAltcha(), true);
            assert.equal(boundCtrl._tokenExpiresAt, fixedExpires, 'solveAltcha() and #scheduleTokenExpiry() must share one nowSeconds snapshot');
        } finally {
            Date.now = origNow;
            boundCtrl.disconnect();
            sandbox.fetch = prevFetchBound;
        }

        // (f) Explicit theme="light" / "dark" sets data-liveux-theme-override only when nearest ancestor/OS polarity conflicts
        const darkOuter = createElementMock();
        darkOuter.classList.add('dark');
        const lightInner = createElementMock();
        lightInner.setAttribute('data-bs-theme', 'light');
        lightInner.parentElement = darkOuter;
        const matchWidget = createElementMock();
        matchWidget.parentElement = lightInner;
        const matchCtrl = new sandbox.CaptchaController(matchWidget);
        matchCtrl.themeValue = 'light';
        matchCtrl.providerValue = 'altcha';
        matchCtrl.modeValue = 'checkbox';
        matchCtrl.connect();
        assert.equal(matchWidget.getAttribute('data-liveux-theme-override'), null, 'Matching nearest ancestor must keep host framework brand tokens');
        matchCtrl.themeValue = 'dark';
        matchCtrl.themeValueChanged('dark');
        assert.equal(matchWidget.getAttribute('data-liveux-theme-override'), 'dark', 'Conflicting nearest ancestor must set data-liveux-theme-override');
        matchCtrl.themeValue = 'auto';
        matchCtrl.themeValueChanged('auto');
        assert.equal(matchWidget.getAttribute('data-liveux-theme-override'), null, 'theme="auto" must clear data-liveux-theme-override');
        matchCtrl.disconnect();

        // (g) resetNonceValueChanged firing BEFORE challengeValueChanged must still clear _inlineChallengeExpired and auto-solve fresh C2
        const rnEl = createElementMock();
        const rnToken = createElementMock();
        const rnCtrl = new sandbox.CaptchaController(rnEl);
        rnCtrl.providerValue = 'altcha';
        rnCtrl.modeValue = 'auto';
        rnCtrl.hasChallengeUrlValue = false;
        rnCtrl.hasChallengeValue = true;
        rnCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        rnCtrl.hasTokenInputTarget = true;
        rnCtrl.tokenInputTarget = rnToken;
        rnCtrl.connect();
        try {
            await rnCtrl._solvePromise;
            rnCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 5;
            documentListeners.get('visibilitychange')();
            assert.equal(rnCtrl._inlineChallengeExpired, true);
            rnCtrl.challengeValue = JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(c2Salt + 3).digest('hex'),
                maxnumber: 50,
                salt: c2Salt,
                signature: signatureHex,
            });
            rnCtrl.resetNonceValueChanged('rn-2');
            await rnCtrl._solvePromise;
            assert.ok(rnToken.value !== '', 'resetNonceValueChanged before challengeValueChanged must clear _inlineChallengeExpired and eagerly solve fresh C2');
        } finally {
            rnCtrl.disconnect();
        }

        // (h) _onTurboMorphElement resets aborted ALTCHA button back to idle even after Idiomorph strips root loading class
        const morphAbEl = createElementMock();
        const morphAbBtn = createElementMock();
        const morphAbToken = createElementMock();
        const morphAbCtrl = new sandbox.CaptchaController(morphAbEl);
        morphAbCtrl.providerValue = 'altcha';
        morphAbCtrl.modeValue = 'checkbox';
        morphAbCtrl.hasAltchaButtonTarget = true;
        morphAbCtrl.altchaButtonTarget = morphAbBtn;
        morphAbCtrl.hasTokenInputTarget = true;
        morphAbCtrl.tokenInputTarget = morphAbToken;
        morphAbCtrl.labelIdleValue = "I'm not a robot";
        morphAbCtrl.statusIdleValue = 'Click to verify';
        morphAbCtrl.connect();
        morphAbCtrl._solvePromise = new Promise(() => {});
        morphAbBtn.setAttribute('aria-busy', 'true');
        morphAbEl.classList.remove('liveux-captcha--loading');
        morphAbCtrl._onTurboMorphElement({ target: morphAbEl });
        await Promise.resolve();
        assert.equal(morphAbBtn.getAttribute('aria-busy'), 'false', '_onTurboMorphElement must reset aborted ALTCHA button aria-busy even without root loading class');
        morphAbCtrl.disconnect();

        // (i) Explicit theme="dark" without :root theme attr/class under OS dark mode must still set data-liveux-theme-override="dark"
        const prevWinMatchMedia = sandbox.matchMedia;
        sandbox.matchMedia = () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} });
        const osDarkWidget = createElementMock();
        osDarkWidget.classList.add('liveux-captcha', 'liveux-captcha--skin-shadcn');
        const osDarkCtrl = new sandbox.CaptchaController(osDarkWidget);
        osDarkCtrl.themeValue = 'dark';
        osDarkCtrl.providerValue = 'altcha';
        osDarkCtrl.modeValue = 'checkbox';
        try {
            osDarkCtrl.connect();
            assert.equal(osDarkWidget.getAttribute('data-liveux-theme-override'), 'dark', 'Explicit theme="dark" on unthemed :root must not assume OS dark mode makes Bootstrap/Shadcn tokens dark');
        } finally {
            osDarkCtrl.disconnect();
            sandbox.matchMedia = prevWinMatchMedia;
        }

        // (j) #resetForCache() cancels _submitCheckTimer and marks uncancelled pending inline submit as spent before snapshot
        const cacheSubForm = createElementMock();
        const cacheSubEl = createElementMock();
        const cacheSubTok = createElementMock();
        cacheSubTok.form = cacheSubForm;
        const cacheSubCtrl = new sandbox.CaptchaController(cacheSubEl);
        cacheSubCtrl.providerValue = 'altcha';
        cacheSubCtrl.modeValue = 'auto';
        cacheSubCtrl.hasChallengeUrlValue = false;
        cacheSubCtrl.hasChallengeValue = true;
        cacheSubCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        let cacheFormSubmitListener;
        cacheSubForm.addEventListener = (t, fn) => {
            if (t === 'submit') cacheFormSubmitListener = fn;
        };
        cacheSubCtrl.hasTokenInputTarget = true;
        cacheSubCtrl.tokenInputTarget = cacheSubTok;
        cacheSubCtrl.connect();
        await cacheSubCtrl.solveAltcha();
        assert.ok(cacheSubTok.value !== '', 'Precondition: ALTCHA challenge must be solved before submit');
        cacheSubEl.setAttribute('data-liveux--captcha-challenge-value', cacheSubCtrl.challengeValue);
        const liveSubmitEvt = {
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        };
        cacheFormSubmitListener(liveSubmitEvt);
        cacheSubCtrl._onTurboBeforeCache();
        assert.equal(cacheSubCtrl._submitCheckTimer, null, '#resetForCache() must clear _submitCheckTimer');
        assert.equal(cacheSubCtrl._inlineChallengeSubmitted, true, '#resetForCache() must mark uncancelled pending submit as spent');
        assert.equal(cacheSubCtrl.challengeValue, '', '#resetForCache() must strip spent challengeValue before Turbo caches snapshot');
        assert.equal(cacheSubEl.getAttribute('data-liveux--captcha-challenge-value'), null);
        cacheSubCtrl.disconnect();

        // (k) demo/index.html isolates window.turnstile.render() throws per box
        const demoThrowHtml = fs.readFileSync(path.resolve(__dirname, '../../demo/index.html'), 'utf8');
        const demoThrowScriptStart = demoThrowHtml.indexOf('<script>');
        const demoThrowScriptEnd = demoThrowHtml.lastIndexOf('</script>');
        const demoBox1 = { textContent: '', className: '', children: [], replaceChildren(...n) { this.children = n; }, appendChild(n) { this.children.push(n); } };
        const demoBox2 = { textContent: '', className: '', children: [], replaceChildren(...n) { this.children = n; }, appendChild(n) { this.children.push(n); } };
        let demoCalls = 0;
        const demoSandbox = {
            window: {
                turnstile: {
                    render() {
                        demoCalls += 1;
                        if (demoCalls === 1) throw new Error('Turnstile blocked');
                        return 'demo-2';
                    },
                },
                addEventListener() {},
            },
            document: {
                getElementById(id) {
                    if (id === 'ts-light-pass') return demoBox1;
                    if (id === 'ts-dark-interactive') return demoBox2;
                    return { addEventListener() {} };
                },
                createElement() {
                    const attrs = {};
                    return {
                        className: '',
                        textContent: '',
                        setAttribute(k, v) { attrs[k] = String(v); },
                        getAttribute(k) { return attrs[k] ?? null; },
                    };
                },
            },
            setTimeout,
            clearTimeout,
        };
        vm.runInNewContext(demoThrowHtml.slice(demoThrowScriptStart + '<script>'.length, demoThrowScriptEnd), demoSandbox);
        assert.equal(demoBox1.children.length, 1, 'demo/index.html must show an error box if render() throws on box 1');
        assert.equal(demoBox1.children[0].className, 'liveux-captcha__turnstile-error');
        assert.equal(demoBox1.children[0].getAttribute('role'), 'alert', 'demo/index.html error box must announce via role="alert"');
        assert.equal(demoCalls, 2, 'demo/index.html must still mount box 2 if box 1 render() throws');

        // (l) Expired inline-only ALTCHA must not auto-re-solve on focusin, modeValueChanged, or reset()
        const expForm = createElementMock();
        const expEl = createElementMock();
        const expTok = createElementMock();
        expTok.form = expForm;
        const expCtrl = new sandbox.CaptchaController(expEl);
        expCtrl.providerValue = 'altcha';
        expCtrl.modeValue = 'auto';
        expCtrl.hasChallengeUrlValue = false;
        expCtrl.hasChallengeValue = true;
        expCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        expCtrl.hasTokenInputTarget = true;
        expCtrl.tokenInputTarget = expTok;
        expCtrl.connect();
        await expCtrl.solveAltcha();
        expCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 5;
        documentListeners.get('visibilitychange')();
        assert.equal(expCtrl._inlineChallengeExpired, true);
        assert.equal(expTok.value, '');
        expCtrl._onFormFocus();
        expCtrl.modeValue = 'invisible';
        expCtrl.modeValueChanged('invisible');
        expCtrl.reset();
        await Promise.resolve();
        assert.equal(expTok.value, '', 'Expired inline-only challenge must not auto-re-solve on focusin, mode change, or reset');
        expCtrl.disconnect();

        // (m) #detectRootComputedTheme() checks skin-matched variable first, trims before fallback, and handles rgb(%) / oklab / black
        const prevGcs = sandbox.getComputedStyle;
        const csEl = createElementMock();
        csEl.classList.add('liveux-captcha--skin-shadcn');
        const csCtrl = new sandbox.CaptchaController(csEl);
        csCtrl.themeValue = 'light';
        csCtrl.providerValue = 'altcha';
        csCtrl.modeValue = 'checkbox';
        sandbox.getComputedStyle = () => ({
            getPropertyValue: (prop) => (prop === '--bs-body-bg' ? '   ' : (prop === '--background' ? 'oklab(0.15 0 0)' : '')),
        });
        try {
            csCtrl.connect();
            assert.equal(csEl.getAttribute('data-liveux-theme-override'), 'light', 'skin="shadcn" with dark oklab --background must set light override despite blank --bs-body-bg');
        } finally {
            csCtrl.disconnect();
            sandbox.getComputedStyle = prevGcs;
        }

        // (n) #resetForCache() must not mark fresh C2 as submitted when pending submit timer belonged to C1
        const c1c2Form = createElementMock();
        const c1c2El = createElementMock();
        const c1c2Tok = createElementMock();
        c1c2Tok.form = c1c2Form;
        let c1c2SubmitListener;
        c1c2Form.addEventListener = (t, fn) => {
            if (t === 'submit') c1c2SubmitListener = fn;
        };
        const c1c2Ctrl = new sandbox.CaptchaController(c1c2El);
        c1c2Ctrl.providerValue = 'altcha';
        c1c2Ctrl.modeValue = 'auto';
        c1c2Ctrl.hasChallengeUrlValue = false;
        c1c2Ctrl.hasChallengeValue = true;
        c1c2Ctrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        c1c2Ctrl.hasTokenInputTarget = true;
        c1c2Ctrl.tokenInputTarget = c1c2Tok;
        c1c2Ctrl.connect();
        await c1c2Ctrl.solveAltcha();
        c1c2SubmitListener({ defaultPrevented: false, preventDefault() {}, stopImmediatePropagation() {} });
        c1c2Ctrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c2Salt + 3).digest('hex'),
            maxnumber: 50,
            salt: c2Salt,
            signature: signatureHex,
        });
        c1c2Ctrl.challengeValueChanged();
        c1c2Ctrl._inlineChallengeUsed = true;
        c1c2Ctrl._onTurboBeforeCache();
        assert.equal(c1c2Ctrl._inlineChallengeSubmitted, false, '#resetForCache() must not mark fresh C2 as submitted for a pending C1 submit timer');
        assert.ok(c1c2Ctrl.challengeValue !== '', 'Fresh C2 challengeValue must remain intact');
        c1c2Ctrl.disconnect();

        // (o) CSS Color 4 leading-dot decimals, 4/8-digit hex, and HSL negative hue with angle units parse accurately without cross-skin fallback
        const prevGcs2 = sandbox.getComputedStyle;
        try {
            for (const darkColor of ['#000f', '#09090bff', 'rgb(.5%, .5%, .5%)', 'oklch(.145 0 0)', 'oklab(.15 0 0)', 'lab(.5 0 0)', 'hsl(222deg 84% 4.9%)', 'hsl(-120 50% 10%)', 'hsl(240 10% .5%)']) {
                const c4El = createElementMock();
                c4El.classList.add('liveux-captcha--skin-shadcn');
                const c4Ctrl = new sandbox.CaptchaController(c4El);
                c4Ctrl.themeValue = 'light';
                c4Ctrl.providerValue = 'altcha';
                c4Ctrl.modeValue = 'checkbox';
                sandbox.getComputedStyle = () => ({
                    getPropertyValue: (prop) => (prop === '--background' ? darkColor : ''),
                });
                c4Ctrl.connect();
                assert.equal(c4El.getAttribute('data-liveux-theme-override'), 'light', `Dark color "${darkColor}" must trigger light override on skin="shadcn"`);
                c4Ctrl.disconnect();
            }
            const isoEl = createElementMock();
            isoEl.classList.add('liveux-captcha--skin-shadcn');
            const isoCtrl = new sandbox.CaptchaController(isoEl);
            isoCtrl.themeValue = 'light';
            isoCtrl.providerValue = 'altcha';
            isoCtrl.modeValue = 'checkbox';
            sandbox.getComputedStyle = () => ({
                getPropertyValue: (prop) => (prop === '--bs-body-bg' ? '#000000' : ''),
            });
            isoCtrl.connect();
            assert.equal(isoEl.getAttribute('data-liveux-theme-override'), null, 'skin="shadcn" must not read Bootstrap --bs-body-bg');
            isoCtrl.disconnect();
        } finally {
            sandbox.getComputedStyle = prevGcs2;
        }

        // (p) Uncancelled submit followed by a second cancelled submit in the same tick still marks spent C1 in #resetForCache()
        const multiForm = createElementMock();
        const multiEl = createElementMock();
        const multiTok = createElementMock();
        multiTok.form = multiForm;
        let multiSubmitListener;
        multiForm.addEventListener = (t, fn) => {
            if (t === 'submit') multiSubmitListener = fn;
        };
        const multiCtrl = new sandbox.CaptchaController(multiEl);
        multiCtrl.providerValue = 'altcha';
        multiCtrl.modeValue = 'auto';
        multiCtrl.hasChallengeUrlValue = false;
        multiCtrl.hasChallengeValue = true;
        multiCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        multiCtrl.hasTokenInputTarget = true;
        multiCtrl.tokenInputTarget = multiTok;
        multiCtrl.connect();
        await multiCtrl.solveAltcha();
        multiSubmitListener({ defaultPrevented: false, preventDefault() {}, stopImmediatePropagation() {} });
        multiSubmitListener({ defaultPrevented: true, preventDefault() {}, stopImmediatePropagation() {} });
        multiCtrl._onTurboBeforeCache();
        assert.equal(multiCtrl._inlineChallengeSubmitted, true, 'Cancelled second submit in same tick must not erase earlier uncancelled submit');
        assert.equal(multiCtrl.challengeValue, '');
        multiCtrl.disconnect();

        // (q) Computed skin variable takes precedence over mismatched ancestor class, transparent colors return null, and CSS Color 4 lch/unitless hsl parse properly
        const prevGcs3 = sandbox.getComputedStyle;
        try {
            const darkDiv = createElementMock();
            darkDiv.classList.add('dark');
            const bsEl = createElementMock();
            bsEl.parentElement = darkDiv;
            bsEl.classList.add('liveux-captcha--skin-bootstrap');
            const bsCtrl = new sandbox.CaptchaController(bsEl);
            bsCtrl.themeValue = 'dark';
            bsCtrl.providerValue = 'altcha';
            bsCtrl.modeValue = 'checkbox';
            sandbox.getComputedStyle = () => ({ getPropertyValue: (p) => (p === '--bs-body-bg' ? '#ffffff' : '') });
            bsCtrl.connect();
            assert.equal(bsEl.getAttribute('data-liveux-theme-override'), 'dark', 'Light --bs-body-bg must override .dark ancestor class and set dark override');
            bsCtrl.disconnect();

            for (const transparentColor of ['rgba(0, 0, 0, 0)', '#0000', '#00000000', 'oklch(0.145 0 0 / 0)', 'hsla(0, 0%, 0%, 0)']) {
                const trEl = createElementMock();
                trEl.classList.add('liveux-captcha--skin-shadcn');
                const trCtrl = new sandbox.CaptchaController(trEl);
                trCtrl.themeValue = 'dark';
                trCtrl.providerValue = 'altcha';
                trCtrl.modeValue = 'checkbox';
                sandbox.getComputedStyle = () => ({ getPropertyValue: (p) => (p === '--background' ? transparentColor : '') });
                trCtrl.connect();
                assert.equal(trEl.getAttribute('data-liveux-theme-override'), 'dark', `Transparent color "${transparentColor}" must not be misclassified as dark`);
                trCtrl.disconnect();
            }

            for (const darkC4 of ['hsl(222.2 84 4.9)', 'hsl(+222.2deg 84% 4.9%)', 'lch(10 0 0)']) {
                const c4bEl = createElementMock();
                c4bEl.classList.add('liveux-captcha--skin-shadcn');
                const c4bCtrl = new sandbox.CaptchaController(c4bEl);
                c4bCtrl.themeValue = 'light';
                c4bCtrl.providerValue = 'altcha';
                c4bCtrl.modeValue = 'checkbox';
                sandbox.getComputedStyle = () => ({ getPropertyValue: (p) => (p === '--background' ? darkC4 : '') });
                c4bCtrl.connect();
                assert.equal(c4bEl.getAttribute('data-liveux-theme-override'), 'light', `Dark color "${darkC4}" must trigger light override`);
                c4bCtrl.disconnect();
            }
        } finally {
            sandbox.getComputedStyle = prevGcs3;
        }

        // (r) Switching from ALTCHA to Turnstile and submitting Turnstile must not mark unsubmitted inline ALTCHA challenge as spent
        const swForm = createElementMock();
        const swEl = createElementMock();
        const swTok = createElementMock();
        swTok.form = swForm;
        let swSubmitListener;
        swForm.addEventListener = (t, fn) => {
            if (t === 'submit') swSubmitListener = fn;
        };
        const swCtrl = new sandbox.CaptchaController(swEl);
        swCtrl.providerValue = 'altcha';
        swCtrl.modeValue = 'auto';
        swCtrl.hasChallengeUrlValue = false;
        swCtrl.hasChallengeValue = true;
        swCtrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        swCtrl.hasTokenInputTarget = true;
        swCtrl.tokenInputTarget = swTok;
        swCtrl.connect();
        await swCtrl.solveAltcha();
        swCtrl.providerValue = 'turnstile';
        swCtrl.providerValueChanged();
        swTok.value = 'ts-token';
        swSubmitListener({ defaultPrevented: false, preventDefault() {}, stopImmediatePropagation() {} });
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(swCtrl._inlineChallengeSubmitted, false, 'Turnstile submit must not mark inline ALTCHA challenge as submitted');
        swCtrl.disconnect();

        // (s) Switching from ALTCHA to Turnstile after scheduling _submitCheckTimer cancels timer and keeps _inlineChallengeSubmitted false even on turbo:before-cache
        const sw2Form = createElementMock();
        const sw2El = createElementMock();
        const sw2Tok = createElementMock();
        sw2Tok.form = sw2Form;
        let sw2SubmitListener;
        sw2Form.addEventListener = (t, fn) => {
            if (t === 'submit') sw2SubmitListener = fn;
        };
        const sw2Ctrl = new sandbox.CaptchaController(sw2El);
        sw2Ctrl.providerValue = 'altcha';
        sw2Ctrl.modeValue = 'auto';
        sw2Ctrl.hasChallengeUrlValue = false;
        sw2Ctrl.hasChallengeValue = true;
        sw2Ctrl.challengeValue = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(c1Salt + 2).digest('hex'),
            maxnumber: 50,
            salt: c1Salt,
            signature: signatureHex,
        });
        sw2Ctrl.hasTokenInputTarget = true;
        sw2Ctrl.tokenInputTarget = sw2Tok;
        sw2Ctrl.connect();
        await sw2Ctrl.solveAltcha();
        sw2SubmitListener({ defaultPrevented: false, preventDefault() {}, stopImmediatePropagation() {} });
        sw2Ctrl.providerValue = 'turnstile';
        sw2Ctrl.providerValueChanged();
        assert.equal(sw2Ctrl._submitCheckTimer, null, 'providerValueChanged() must clear _submitCheckTimer');
        sw2Ctrl._onTurboBeforeCache();
        assert.equal(sw2Ctrl._inlineChallengeSubmitted, false, 'Switching to Turnstile before turbo:before-cache must not mark inline ALTCHA spent');
        sw2Ctrl.disconnect();

        // (t) Anchored CSS Color 4 regexes reject unparsed alpha expressions (none, calc, var, trailing junk)
        const prevGcs4 = sandbox.getComputedStyle;
        try {
            for (const unparsedColor of ['oklch(0.145 0 0 / none)', 'oklch(0.145 0 0 / -0.5)', 'oklch(0.145 0 0 / calc(0))', 'oklch(0.145 0.02 calc(360 / 2) / 0)', 'rgb(0 0 0 / none)', 'rgb(0 0 0 / 1) invalid', 'hsl(0 0% 100% / none)']) {
                const upEl = createElementMock();
                upEl.classList.add('liveux-captcha--skin-shadcn');
                const upCtrl = new sandbox.CaptchaController(upEl);
                upCtrl.themeValue = 'dark';
                upCtrl.providerValue = 'altcha';
                upCtrl.modeValue = 'checkbox';
                sandbox.getComputedStyle = () => ({ getPropertyValue: (p) => (p === '--background' ? unparsedColor : '') });
                upCtrl.connect();
                assert.equal(upEl.getAttribute('data-liveux-theme-override'), 'dark', `Unparsed color "${unparsedColor}" must return null and fall back to light host -> dark override`);
                upCtrl.disconnect();
            }
        } finally {
            sandbox.getComputedStyle = prevGcs4;
        }

        // (u) finishReject() marks failed Turnstile script data-liveux-turnstile="error" even when removeChild() throws
        const prevDocQuery = sandbox.document.querySelector;
        const prevDocCreate = sandbox.document.createElement;
        const prevDocHead = sandbox.document.head;
        const prevReadyState = sandbox.document.readyState;
        const prevTurnstile = sandbox.window.turnstile;
        const prevTsPromise = sandbox.window.__liveuxCaptchaTurnstilePromise;
        let appendedScript = null;
        let appendAttempts = 0;
        sandbox.document.readyState = 'interactive';
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.querySelector = (sel) => (sel.includes('challenges.cloudflare.com/turnstile') ? appendedScript : null);
        sandbox.document.createElement = () => {
            const el = createElementMock();
            el.dataset = {};
            el.parentNode = null;
            return el;
        };
        sandbox.document.head = {
            appendChild(el) {
                appendAttempts += 1;
                appendedScript = el;
                el.parentNode = {
                    removeChild() {
                        throw new Error('removeChild blocked');
                    },
                };
                el.onerror?.();
            },
        };
        const frEl = createElementMock();
        const frBox = createElementMock();
        frBox.replaceChildren = () => {};
        const frCtrl = new sandbox.CaptchaController(frEl);
        frCtrl.providerValue = 'turnstile';
        frCtrl.siteKeyValue = 'test-key';
        frCtrl.hasSiteKeyValue = true;
        frCtrl.hasTurnstileBoxTarget = true;
        frCtrl.turnstileBoxTarget = frBox;
        try {
            frCtrl.connect();
            await new Promise((r) => setTimeout(r, 10));
            assert.equal(appendedScript?.dataset?.liveuxTurnstile, 'error', 'finishReject() must mark script errored even when removeChild() throws');
            assert.equal(appendAttempts, 1);
            // Retry must see dataset.liveuxTurnstile === 'error' and replace immediately instead of hanging 15s
            frCtrl.siteKeyValueChanged();
            await new Promise((r) => setTimeout(r, 10));
            assert.equal(appendAttempts, 2, 'Retry after removeChild() throw must replace errored script immediately');
        } finally {
            frCtrl.disconnect();
            sandbox.document.querySelector = prevDocQuery;
            sandbox.document.createElement = prevDocCreate;
            sandbox.document.head = prevDocHead;
            sandbox.document.readyState = prevReadyState;
            sandbox.window.turnstile = prevTurnstile;
            sandbox.window.__liveuxCaptchaTurnstilePromise = prevTsPromise;
        }
    }
});

test('Interactive playground index.html cancels in-flight ALTCHA worker solves on remount and handles missing-token simulator, in-flight submits, and copy double-clicks', async () => {
    const playgroundPath = path.resolve(__dirname, '../../index.html');
    const playgroundHtml = fs.readFileSync(playgroundPath, 'utf8');
    const mountFnStart = playgroundHtml.indexOf('async function mountWidget()');
    assert.ok(mountFnStart > 0, 'Could not locate mountWidget() in index.html');
    const mountFnSection = playgroundHtml.slice(mountFnStart, mountFnStart + 1200);
    assert.match(mountFnSection, /state\.worker\.terminate\(\)/, 'mountWidget() must terminate an active ALTCHA worker on remount');
    assert.match(mountFnSection, /state\.abortWorker\(\)/, 'mountWidget() must abort any active ALTCHA worker on remount');
    assert.equal(playgroundHtml.includes('state.solving'), false, 'Unused write-only state.solving flag should be removed from index.html');

    const buildStart = playgroundHtml.indexOf('function buildAltchaDom(');
    const buildSection = playgroundHtml.slice(buildStart, mountFnStart);
    assert.match(buildSection, /seq\s*!==\s*mountSeq/, 'ALTCHA _solve() must guard against stale mountSeq writes after async awaits');

    const workerCodeStart = playgroundHtml.indexOf('const WORKER_CODE = `');
    const workerCodeEnd = playgroundHtml.indexOf('`;', workerCodeStart);
    assert.ok(workerCodeStart > 0 && workerCodeEnd > workerCodeStart, 'Could not locate WORKER_CODE in index.html');
    const workerCodeSection = playgroundHtml.slice(workerCodeStart, workerCodeEnd);
    assert.equal(/sha256FallbackBytes|challengeData/.test(workerCodeSection), false, 'WORKER_CODE must not contain main-thread fallback references');

    // Execute index.html script in a minimal DOM VM to verify runtime behavior
    const scriptStart = playgroundHtml.indexOf('<script>');
    const scriptEnd = playgroundHtml.lastIndexOf('</script>');
    assert.ok(scriptStart > 0 && scriptEnd > scriptStart, 'Could not extract inline <script> from index.html');
    const scriptBody = playgroundHtml.slice(scriptStart + '<script>'.length, scriptEnd);

    const byId = new Map();
    const pendingTimers = [];
    const makePgEl = (tag = 'DIV', id = '') => {
        let currentId = id;
        const listeners = new Map();
        const classes = new Set();
        const children = [];
        const el = {
            tagName: tag.toUpperCase(),
            value: '',
            checked: true,
            hidden: false,
            textContent: '',
            innerHTML: '',
            className: '',
            style: {},
            dataset: {},
            isConnected: true,
            get id() {
                return currentId;
            },
            set id(v) {
                if (currentId && byId.get(currentId) === el) {
                    byId.delete(currentId);
                }
                currentId = String(v || '');
                if (currentId) {
                    byId.set(currentId, el);
                }
            },
            classList: {
                add: (...n) => n.forEach((c) => classes.add(c)),
                remove: (...n) => n.forEach((c) => classes.delete(c)),
                toggle: (c, force) => {
                    const add = force === undefined ? !classes.has(c) : Boolean(force);
                    if (add) classes.add(c);
                    else classes.delete(c);
                    return add;
                },
                contains: (c) => classes.has(c),
            },
            setAttribute() {},
            getAttribute: () => null,
            addEventListener(type, fn) {
                if (!listeners.has(type)) listeners.set(type, []);
                listeners.get(type).push(fn);
            },
            async dispatch(type, ev = {}) {
                for (const fn of listeners.get(type) || []) {
                    await fn({ target: el, preventDefault() {}, ...ev });
                }
            },
            appendChild(child) {
                if (child) {
                    child.isConnected = true;
                    children.push(child);
                }
                return child;
            },
            append(...nodes) {
                nodes.forEach((n) => el.appendChild(n));
            },
            prepend(child) {
                if (child) {
                    child.isConnected = true;
                    children.unshift(child);
                }
            },
            replaceChildren(...nodes) {
                for (const old of children) {
                    old.isConnected = false;
                    if (old.id && byId.get(old.id) === old) {
                        byId.delete(old.id);
                    }
                }
                children.length = 0;
                nodes.forEach((n) => el.appendChild(n));
            },
            remove() {
                el.isConnected = false;
            },
            closest(sel) {
                if (sel === 'button[data-mode]' && el.dataset.mode) return el;
                if (sel === 'button[data-provider]' && el.dataset.provider) return el;
                if (sel === 'button[data-tab]' && el.dataset.tab) return el;
                return null;
            },
            querySelector(sel) {
                if (sel === 'span') return children.find((c) => c.tagName === 'SPAN') || null;
                if (sel === '.log-empty') return children.find((c) => c.className === 'log-empty') || null;
                return null;
            },
            querySelectorAll() {
                return [];
            },
        };
        if (currentId) {
            byId.set(currentId, el);
        }
        return el;
    };

    const installBtn = makePgEl('BUTTON', 'copyInstallBtn');
    const installSpan = makePgEl('SPAN');
    installSpan.textContent = '$ composer require liveux/captcha-bundle';
    installBtn.appendChild(installSpan);
    const copyCodeBtn = makePgEl('BUTTON', 'copyCodeBtn');
    copyCodeBtn.textContent = 'Copy';
    makePgEl('Select', 'difficultySelect').value = '5000';

    const pgSandbox = {
        window: {},
        navigator: {
            clipboard: {
                writeText: async () => {},
            },
        },
        document: {
            documentElement: makePgEl('HTML'),
            head: makePgEl('HEAD'),
            getElementById: (id) => byId.get(id) || makePgEl('DIV', id),
            createElement: (tag) => makePgEl(tag),
            querySelectorAll: () => [],
        },
        crypto: crypto.webcrypto,
        TextEncoder,
        Uint8Array,
        Int32Array,
        Array,
        Set,
        Math,
        Number,
        String,
        Boolean,
        Promise,
        Error,
        JSON,
        btoa,
        atob,
        parseInt,
        performance,
        setTimeout: (fn, ms) => {
            if (ms >= 1000) {
                const handle = { fn, cleared: false };
                pendingTimers.push(handle);
                return handle;
            }
            return setTimeout(fn, ms);
        },
        clearTimeout: (h) => {
            if (h && typeof h === 'object') {
                h.cleared = true;
            } else {
                clearTimeout(h);
            }
        },
    };

    vm.runInNewContext(scriptBody, pgSandbox);
    await new Promise((r) => setTimeout(r, 20));

    // (a) Double-clicking copyInstallBtn within 1.4s must restore the original command once timers expire (never stick on "Copied!")
    await installBtn.dispatch('click');
    await installBtn.dispatch('click');
    for (const t of pendingTimers.splice(0)) {
        if (!t.cleared) t.fn();
    }
    assert.equal(installSpan.textContent, '$ composer require liveux/captcha-bundle', 'Rapid double-click on copyInstallBtn must not permanently overwrite label with "Copied!"');

    // (b) Switching to mode="auto" starts an in-flight solve; submitting #demoForm immediately while solving must await the in-flight solve and PASS
    const autoModeBtn = makePgEl('BUTTON');
    autoModeBtn.dataset.mode = 'auto';
    byId.get('difficultySelect').value = '5000';
    await byId.get('difficultySelect').dispatch('change', { target: byId.get('difficultySelect') });
    void byId.get('modeSeg').dispatch('click', { target: autoModeBtn });
    const waitUntil = async (predicate, timeoutMs = 3000) => {
        const deadline = Date.now() + timeoutMs;
        while (!predicate() && Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, 5));
        }
    };

    // Submit immediately on the very next tick while _solve() is still in flight
    await Promise.resolve();
    const inFlightSolve = byId.get('altchaRoot')?._solvePromise;
    assert.ok(inFlightSolve, 'Auto mode must expose an in-flight _solvePromise immediately after mount');
    await byId.get('demoForm').dispatch('submit');
    await inFlightSolve;
    await waitUntil(() => byId.get('metricPass')?.textContent === '1');
    assert.equal(byId.get('metricPass')?.textContent, '1', 'Submitting #demoForm while an auto ALTCHA solve is in flight must await it and pass');
    assert.equal(byId.get('metricFail')?.textContent, '0', 'Submitting #demoForm while an auto ALTCHA solve is in flight must not flash token_missing');

    // (c) Clicking "Submit Without Verifying" (#simMissingBtn) in mode="auto" must simulate a missing-token attack and BLOCK (never auto-solve and pass)
    await byId.get('simMissingBtn').dispatch('click');
    await waitUntil(() => byId.get('metricFail')?.textContent === '1');
    assert.equal(byId.get('metricFail')?.textContent, '1', '#simMissingBtn in auto mode must block with token_missing instead of auto-solving');
    assert.equal(byId.get('metricPass')?.textContent, '1', '#simMissingBtn in auto mode must not increment Passed counter');

    // (d) Remounting (e.g. switching provider to Disabled) while an awaited submit solve is in flight must abort stale handleVerifySubmit without logging a false failure
    await byId.get('resetWidgetBtn').dispatch('click');
    await Promise.resolve();
    assert.ok(byId.get('altchaRoot')?._solvePromise, 'Resetting in auto mode starts a fresh solve');
    void byId.get('demoForm').dispatch('submit');
    const disabledProviderBtn = makePgEl('BUTTON');
    disabledProviderBtn.dataset.provider = 'disabled';
    await byId.get('providerSeg').dispatch('click', { target: disabledProviderBtn });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(byId.get('metricFail')?.textContent, '1', 'Remounting to Disabled during an awaited submit must not leak a stale token_missing failure');

    // (e) Clicking #simMissingBtn after Turnstile solves must simulate missing token without wiping the solved widget token for subsequent Sign In
    pgSandbox.window.turnstile = {
        render: (_box, opts) => {
            opts.callback('live-turnstile-test-token-1234567890');
            return 'pg-ts-1';
        },
        remove: () => {},
    };
    const tsProviderBtn = makePgEl('BUTTON');
    tsProviderBtn.dataset.provider = 'turnstile';
    await byId.get('providerSeg').dispatch('click', { target: tsProviderBtn });
    await waitUntil(() => byId.get('captchaTokenInput')?.value === 'live-turnstile-test-token-1234567890');
    await byId.get('simMissingBtn').dispatch('click');
    await waitUntil(() => byId.get('metricFail')?.textContent === '2');
    assert.equal(byId.get('captchaTokenInput')?.value, 'live-turnstile-test-token-1234567890', '#simMissingBtn must not wipe the live solved Turnstile token');

    // (f) Clicking #simHoneypotBtn shows #honeypotHint; a subsequent clean #demoForm submit must clear #honeypotHint and pass with the unspent token
    await byId.get('simHoneypotBtn').dispatch('click');
    await waitUntil(() => byId.get('metricFail')?.textContent === '3');
    assert.equal(byId.get('honeypotHint')?.className.includes('show'), true, '#simHoneypotBtn must display #honeypotHint');
    await byId.get('demoForm').dispatch('submit');
    await waitUntil(() => byId.get('metricPass')?.textContent === '2');
    assert.equal(byId.get('metricPass')?.textContent, '2', 'Real form submit after #simMissingBtn and #simHoneypotBtn on solved Turnstile must succeed');
    assert.equal(byId.get('honeypotHint')?.className, 'honeypot-visible-hint', 'Clean submit after #simHoneypotBtn must hide #honeypotHint');
    assert.equal(byId.get('honeypotHint')?.textContent, '', 'Clean submit after #simHoneypotBtn must clear #honeypotHint text');

    // (g) Terminating an in-flight Web Worker via mountWidget() must immediately clear the 15s watchdog, revoke the Blob URL, and settle _solvePromise
    const createdUrls = [];
    const revokedUrls = [];
    pgSandbox.Blob = class {
        constructor(parts) {
            this.parts = parts;
        }
    };
    pgSandbox.URL = {
        createObjectURL: () => {
            const u = `blob:pg-worker-${createdUrls.length + 1}`;
            createdUrls.push(u);
            return u;
        },
        revokeObjectURL: (u) => {
            revokedUrls.push(u);
        },
    };
    pgSandbox.Worker = class {
        constructor(url) {
            this.url = url;
            this.terminated = false;
            this.onmessage = null;
        }
        postMessage() {
            // Post { ready: true } asynchronously so the 15-second watchdog is armed, then remain busy hashing
            setTimeout(() => {
                if (!this.terminated && typeof this.onmessage === 'function') {
                    this.onmessage({ data: { ready: true } });
                }
            }, 0);
        }
        terminate() {
            // Per WHATWG HTML spec, Worker.prototype.terminate() does NOT fire onerror or onmessage
            this.terminated = true;
        }
    };

    pendingTimers.length = 0;
    const altchaProviderBtn = makePgEl('BUTTON');
    altchaProviderBtn.dataset.provider = 'altcha';
    void byId.get('providerSeg').dispatch('click', { target: altchaProviderBtn });
    await waitUntil(() => createdUrls.length === 1 && pendingTimers.length >= 1);
    const workerSolvePromise = byId.get('altchaRoot')?._solvePromise;
    assert.ok(workerSolvePromise, 'Worker auto-solve must expose _solvePromise while worker is hashing');

    // Remount to Disabled mid-solve
    await byId.get('providerSeg').dispatch('click', { target: disabledProviderBtn });
    assert.equal(revokedUrls.length, 1, 'Aborting an in-flight Worker on remount must immediately revoke its Blob URL');
    assert.equal(pendingTimers.every((t) => t.cleared), true, 'Aborting an in-flight Worker on remount must immediately clear its 15s watchdog timer');
    let workerRaceTimer = null;
    const raceOutcome = await Promise.race([
        workerSolvePromise.then(() => 'settled'),
        new Promise((r) => { workerRaceTimer = setTimeout(() => r('hung'), 60); }),
    ]).finally(() => clearTimeout(workerRaceTimer));
    assert.equal(raceOutcome, 'settled', 'Aborting an in-flight Worker on remount must settle _solvePromise immediately without waiting 15s');

    // (h) Plain-HTTP LAN/intranet context without crypto.subtle (crypto.subtle = undefined) must generate, solve, and verify ALTCHA via pure-JS SHA-256 + HMAC-SHA256 fallback
    pgSandbox.crypto = {
        getRandomValues: (arr) => crypto.webcrypto.getRandomValues(arr),
        subtle: undefined,
    };
    await byId.get('providerSeg').dispatch('click', { target: altchaProviderBtn });
    await waitUntil(() => Boolean(byId.get('captchaTokenInput')?.value));
    assert.ok(byId.get('captchaTokenInput')?.value !== '', 'Playground ALTCHA must solve via pure-JS SHA-256 fallback when crypto.subtle is undefined');
    await byId.get('demoForm').dispatch('submit');
    await waitUntil(() => byId.get('metricPass')?.textContent === '3');
    assert.equal(byId.get('metricPass')?.textContent, '3', 'Playground ALTCHA HMAC-SHA256 verification must pass when crypto.subtle is undefined');

    // (i) Tampered signature on the same form ("login") must log reason="token_invalid" (not "scope_mismatch"), and disabled provider must allow simulator buttons without "Solve ALTCHA first"
    const validDecoded = JSON.parse(atob(byId.get('captchaTokenInput').value));
    validDecoded.signature = validDecoded.signature.startsWith('0') ? `1${validDecoded.signature.slice(1)}` : `0${validDecoded.signature.slice(1)}`;
    byId.get('captchaTokenInput').value = btoa(JSON.stringify(validDecoded));
    await byId.get('demoForm').dispatch('submit');
    await waitUntil(() => byId.get('metricFail')?.textContent === '4');
    assert.equal(byId.get('formAlert')?.textContent?.includes('scope') || false, false, 'Tampered signature on login form must not claim a login -> contact scope mismatch');

    await byId.get('providerSeg').dispatch('click', { target: disabledProviderBtn });
    await byId.get('simCrossFormBtn').dispatch('click');
    await waitUntil(() => byId.get('metricPass')?.textContent === '4');
    assert.equal(byId.get('metricPass')?.textContent, '4', 'Cross-form simulator when provider is disabled must demonstrate skipped pass instead of asking to solve ALTCHA');

    // (j) Switching ALTCHA mode to "invisible" and then switching Provider to "Turnstile" must keep #modeField visible outside #altchaOptions and reflect mode in #activeModeBadge
    assert.ok(playgroundHtml.indexOf('id="modeField"') > 0 && playgroundHtml.indexOf('id="modeField"') < playgroundHtml.indexOf('id="altchaOptions"'), '#modeField must sit outside #altchaOptions so Turnstile can exit invisible mode');
    const invisibleModeBtn = makePgEl('BUTTON');
    invisibleModeBtn.dataset.mode = 'invisible';
    await byId.get('providerSeg').dispatch('click', { target: altchaProviderBtn });
    await byId.get('modeSeg').dispatch('click', { target: invisibleModeBtn });
    const turnstileProviderBtn = makePgEl('BUTTON');
    turnstileProviderBtn.dataset.provider = 'turnstile';
    await byId.get('providerSeg').dispatch('click', { target: turnstileProviderBtn });
    assert.equal(byId.get('modeField')?.style?.display, 'block', 'Widget mode selector (#modeField) must stay visible under Turnstile so users can exit invisible mode');
    assert.equal(byId.get('activeModeBadge')?.textContent, 'Turnstile · invisible · normal · default', '#activeModeBadge must display active mode for Turnstile too');

    // (k) Playground Turnstile loader must remove failed scripts, enforce timeout watchdog, validate render() widget id, and avoid dead lastChallenge state
    assert.equal(playgroundHtml.includes('lastChallenge'), false, 'Unused state.lastChallenge property should be removed from index.html');
    assert.equal(playgroundHtml.includes('s.remove()'), true, 'loadTurnstile() must remove failed script tags from <head>');
    assert.equal(playgroundHtml.includes('clearTimeout(watchdog)'), true, 'loadTurnstile() must clear its timeout watchdog on settle');
    assert.match(playgroundHtml, /ts\.render\(box, tsOptions\)[\s\S]{0,160}state\.turnstileWidgetId =/, 'index.html must validate ts.render() return value before assigning state.turnstileWidgetId');
    assert.equal(playgroundHtml.includes("id === undefined || id === null || id === ''"), true, 'index.html must reject empty/null/undefined Turnstile widget IDs');
    assert.equal(playgroundHtml.includes('.innerHTML'), false, 'index.html must not assign .innerHTML so it stays compatible with strict Trusted Types');
    assert.match(playgroundHtml, /try\s*\{[\s\S]{0,200}s\.src\s*=/, 'index.html loadTurnstile() must wrap s.src assignment in try/catch to prevent watchdog timer leak and poisoned promise under Trusted Types');
    assert.match(playgroundHtml, /simReplayBtn[\s\S]{0,650}const seq = mountSeq;[\s\S]{0,600}if \(seq !== mountSeq\) return;/, 'index.html #simReplayBtn must guard its second handleVerifySubmit() with mountSeq check');

    // (l) Turnstile dummy token "XXXX.DUMMY.TOKEN.XXXX" must still pass after Reset / remount while replay on the same mount is rejected
    const resetBtn = byId.get('resetWidgetBtn');
    const prevTsPg = pgSandbox.window.turnstile;
    pgSandbox.window.turnstile = {
        render: (_box, opts) => {
            opts.callback('XXXX.DUMMY.TOKEN.XXXX');
            return 'pg-ts-1';
        },
        remove: () => {},
        reset: () => {},
    };
    try {
        const beforePass = Number(byId.get('metricPass').textContent || '0');
        const beforeFail = Number(byId.get('metricFail').textContent || '0');
        await byId.get('providerSeg').dispatch('click', { target: turnstileProviderBtn });
        await waitUntil(() => byId.get('captchaTokenInput').value === 'XXXX.DUMMY.TOKEN.XXXX');
        await byId.get('demoForm').dispatch('submit');
        assert.equal(Number(byId.get('metricPass').textContent), beforePass + 1, 'First Turnstile submit must pass');
        // Second submit on the same mount must be blocked as replay
        await byId.get('demoForm').dispatch('submit');
        assert.equal(Number(byId.get('metricFail').textContent), beforeFail + 1, 'Replay on the same Turnstile mount must be blocked');
        // Clicking Reset mounts a fresh Turnstile widget; same Cloudflare dummy token must pass on the new mount
        await resetBtn.dispatch('click');
        await waitUntil(() => byId.get('captchaTokenInput').value === 'XXXX.DUMMY.TOKEN.XXXX');
        await byId.get('demoForm').dispatch('submit');
        assert.equal(Number(byId.get('metricPass').textContent), beforePass + 2, 'Turnstile submit after Reset must not permanently fail as replay_blocked on Cloudflare dummy token');
    } finally {
        pgSandbox.window.turnstile = prevTsPg;
    }

    // (l2) Runtime tests for index.html loadTurnstile(): sync/async onload clears promise & reloads after window.turnstile removal, onerror/missing-api/throw cleanup
    {
        const loaderMatch = playgroundHtml.match(/(let turnstilePromise = null;[\s\S]*?function loadTurnstile\(\) \{[\s\S]*?\n      \})/);
        assert.ok(loaderMatch, 'loadTurnstile() block must exist in index.html');
        let appendedScripts = [];
        let clearedWatchdogs = 0;
        let nextAppendBehavior = null;
        let loadScriptCount = 0;
        const loaderTimers = new Set();
        const loaderCtx = {
            window: {},
            Promise,
            Error,
            document: {
                createElement: () => {
                    const s = {
                        src: '',
                        async: false,
                        defer: false,
                        removed: false,
                        onload: null,
                        onerror: null,
                        remove() {
                            this.removed = true;
                        },
                    };
                    return s;
                },
                head: {
                    appendChild: (s) => {
                        loadScriptCount += 1;
                        appendedScripts.push(s);
                        nextAppendBehavior?.(s);
                    },
                },
            },
            setTimeout: (fn) => {
                const handle = { fn, cleared: false };
                loaderTimers.add(handle);
                return handle;
            },
            clearTimeout: (h) => {
                if (h && typeof h === 'object' && !h.cleared) {
                    h.cleared = true;
                    clearedWatchdogs += 1;
                    loaderTimers.delete(h);
                }
            },
        };
        vm.runInNewContext(loaderMatch[1], loaderCtx);

        // 1. Synchronous onload clears promise so removing window.turnstile reloads api.js
        nextAppendBehavior = (s) => {
            loaderCtx.window.turnstile = { id: 'sync-1', render: () => {} };
            s.onload();
        };
        const apiSync1 = await loaderCtx.loadTurnstile();
        assert.equal(apiSync1.id, 'sync-1');
        assert.equal(loadScriptCount, 1);
        assert.equal(vm.runInNewContext('turnstilePromise', loaderCtx), null, 'Sync onload must not leave turnstilePromise cached');

        // 2. Async onload keeps promise while pending, clears it on resolve, and reloads after window.turnstile removal
        loaderCtx.window.turnstile = undefined;
        let pendingScript = null;
        nextAppendBehavior = (s) => {
            pendingScript = s;
        };
        const pAsync = loaderCtx.loadTurnstile();
        assert.equal(loadScriptCount, 2);
        assert.ok(vm.runInNewContext('turnstilePromise', loaderCtx) !== null, 'Async load must cache turnstilePromise while pending');
        loaderCtx.window.turnstile = { id: 'async-2', render: () => {} };
        pendingScript.onload();
        assert.equal((await pAsync).id, 'async-2');
        assert.equal(vm.runInNewContext('turnstilePromise', loaderCtx), null, 'Async onload must clear turnstilePromise');

        // 3. onload without window.turnstile (or with DOM-clobbered non-API object) rejects, removes script, and clears promise/watchdog
        loaderCtx.window.turnstile = { nodeType: 1 };
        const prevClearedMissing = clearedWatchdogs;
        nextAppendBehavior = (s) => {
            s.onload();
        };
        await assert.rejects(() => loaderCtx.loadTurnstile(), /No turnstile/);
        assert.equal(appendedScripts.at(-1).removed, true);
        assert.equal(vm.runInNewContext('turnstilePromise', loaderCtx), null);
        assert.equal(clearedWatchdogs, prevClearedMissing + 1);
        loaderCtx.window.turnstile = undefined;

        // 4. onerror rejects, removes script, and clears promise
        nextAppendBehavior = (s) => {
            s.onerror();
        };
        await assert.rejects(() => loaderCtx.loadTurnstile(), /Load error/);
        assert.equal(appendedScripts.at(-1).removed, true);
        assert.equal(vm.runInNewContext('turnstilePromise', loaderCtx), null);

        // 5. Watchdog timeout rejects, removes script, and clears promise
        nextAppendBehavior = () => {};
        const pTimeout = loaderCtx.loadTurnstile();
        const timerHandle = [...loaderTimers][0];
        assert.ok(timerHandle, 'Watchdog timer must be scheduled');
        timerHandle.fn();
        await assert.rejects(() => pTimeout, /Load timeout/);
        assert.equal(appendedScripts.at(-1).removed, true);
        assert.equal(vm.runInNewContext('turnstilePromise', loaderCtx), null);

        // 6. Throwing s.src setter rejects cleanly without leaking promise or watchdog
        const prevClearedThrow = clearedWatchdogs;
        loaderCtx.document.createElement = () => ({
            removed: false,
            remove() {
                this.removed = true;
            },
            set src(_v) {
                throw new Error('Trusted Types blocked');
            },
        });
        await assert.rejects(() => loaderCtx.loadTurnstile(), /Trusted Types blocked/);
        assert.equal(vm.runInNewContext('turnstilePromise', loaderCtx), null);
        assert.equal(clearedWatchdogs, prevClearedThrow + 1);
    }

    // (m) Double-submitting #demoForm while an ALTCHA PoW solve is in-flight must NOT trigger a false replay_blocked error
    {
        const beforePass = Number(byId.get('metricPass').textContent || '0');
        const beforeFail = Number(byId.get('metricFail').textContent || '0');
        const checkboxModeBtn = makePgEl('BUTTON');
        checkboxModeBtn.dataset.mode = 'checkbox';
        await byId.get('providerSeg').dispatch('click', { target: altchaProviderBtn });
        await byId.get('modeSeg').dispatch('click', { target: checkboxModeBtn });
        const altchaRoot = byId.get('altchaRoot');
        let releaseSolve;
        const origSolve = altchaRoot._solve;
        altchaRoot._solve = () => {
            if (altchaRoot._solvePromise) return altchaRoot._solvePromise;
            altchaRoot._solvePromise = new Promise((r) => {
                releaseSolve = async () => {
                    altchaRoot._solvePromise = null;
                    r(await origSolve());
                };
            });
            return altchaRoot._solvePromise;
        };
        // Start an in-flight solve and fire two rapid submit events
        void altchaRoot._solve();
        void byId.get('demoForm').dispatch('submit');
        void byId.get('demoForm').dispatch('submit');
        await releaseSolve();
        await waitUntil(() => Number(byId.get('metricPass').textContent) === beforePass + 1);
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(Number(byId.get('metricPass').textContent), beforePass + 1, 'First submit must pass once the in-flight solve finishes');
        assert.equal(Number(byId.get('metricFail').textContent), beforeFail, 'Second rapid submit during in-flight ALTCHA solve must not trigger a false replay_blocked');
    }

    // (n) Clicking #simHoneypotBtn with honeypot toggle OFF and provider disabled must clear #honeypotHint and log "Honeypot disabled"
    {
        await byId.get('providerSeg').dispatch('click', { target: disabledProviderBtn });
        const hpToggle = byId.get('honeypotToggle');
        hpToggle.checked = false;
        await hpToggle.dispatch('change', { target: hpToggle });
        await byId.get('simHoneypotBtn').dispatch('click');
        assert.equal(byId.get('honeypotHint')?.className, 'honeypot-visible-hint', '#simHoneypotBtn must not leave stale bot warning when honeypot is disabled');
        assert.equal(byId.get('honeypotHint')?.textContent, '');
        assert.equal(byId.get('formAlert')?.textContent, 'Passed (CAPTCHA and honeypot disabled).');
        assert.match(playgroundHtml, /state\.honeypotEnabled \? 'Honeypot clean' : 'Honeypot disabled'/);

        // Unchecking #honeypotToggle while a warning is shown must clear #honeypotHint immediately
        hpToggle.checked = true;
        await hpToggle.dispatch('change', { target: hpToggle });
        await byId.get('simHoneypotBtn').dispatch('click');
        assert.equal(byId.get('honeypotHint')?.className.includes('show'), true);
        hpToggle.checked = false;
        await hpToggle.dispatch('change', { target: hpToggle });
        assert.equal(byId.get('honeypotHint')?.className, 'honeypot-visible-hint', 'Unchecking #honeypotToggle must clear stale #honeypotHint');
        assert.equal(byId.get('honeypotHint')?.textContent, '');
    }
});

test('External form_attr rebinds after DOMContentLoaded, theme observer tracks host toggles, and CSS/docs stay aligned', async () => {
    const createClassList = (initial = []) => {
        const set = new Set(initial);
        return {
            add: (...names) => names.forEach((n) => set.add(n)),
            remove: (...names) => names.forEach((n) => set.delete(n)),
            contains: (n) => set.has(n),
            toggle: (n, force) => {
                if (force === undefined) {
                    if (set.has(n)) {
                        set.delete(n);
                        return false;
                    }
                    set.add(n);
                    return true;
                }
                if (force) {
                    set.add(n);
                    return true;
                }
                set.delete(n);
                return false;
            },
        };
    };
    const createEl = (initialClasses = []) => {
        const attrs = new Map();
        const listeners = new Map();
        return {
            attrs,
            listeners,
            dataset: {},
            classList: createClassList(initialClasses),
            parentElement: null,
            style: { setProperty: () => {} },
            hidden: false,
            value: '',
            getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
            hasAttribute: (k) => attrs.has(k),
            setAttribute: (k, v) => attrs.set(k, String(v)),
            removeAttribute: (k) => attrs.delete(k),
            addEventListener: (t, fn) => listeners.set(t, fn),
            removeEventListener: (t) => listeners.delete(t),
            dispatchEvent: () => true,
            closest: () => null,
            contains: () => false,
            replaceChildren: () => {},
            querySelectorAll: () => [],
        };
    };

    const executableCode = sourceCode
        .replace(/import\s+\{\s*Controller\s*\}\s+from\s+['"]@hotwired\/stimulus['"];/, '')
        .replace(/export\s+function\s+sha256FallbackHex/, 'function sha256FallbackHex')
        .replace(/export\s+default\s+class\s+extends\s+Controller/, 'class CaptchaController extends Controller');

    const docListeners = new Map();
    const winListeners = new Map();
    const formsById = new Map();
    let observerCallback = null;
    let observerDisconnected = false;
    const observedTargets = [];
    const docEl = createEl(['dark']);
    let computedBg = '#0f172a';
    const sandbox = {
        Controller: class {
            constructor(el) {
                this.element = el;
            }
        },
        Event: class {
            constructor(type) {
                this.type = type;
            }
        },
        MutationObserver: class {
            constructor(cb) {
                observerCallback = cb;
            }
            observe(target) {
                observedTargets.push(target);
            }
            disconnect() {
                observerDisconnected = true;
            }
        },
        AbortController,
        TextEncoder,
        TextDecoder,
        crypto,
        btoa,
        atob,
        setTimeout: (fn, ms, ...args) => {
            const h = setTimeout(fn, ms, ...args);
            if (Number(ms) >= 1000 && typeof h?.unref === 'function') {
                h.unref();
            }
            return h;
        },
        clearTimeout,
        Date,
        Math,
        Number,
        String,
        Boolean,
        Array,
        Set,
        WeakSet,
        Int32Array,
        Uint8Array,
        Promise,
        Error,
        JSON,
        parseInt,
        queueMicrotask,
        getComputedStyle: () => ({
            getPropertyValue: (prop) => (prop === '--background' ? computedBg : ''),
        }),
        window: {
            addEventListener: (t, fn) => winListeners.set(t, fn),
            removeEventListener: (t) => winListeners.delete(t),
        },
        document: {
            readyState: 'loading',
            visibilityState: 'visible',
            activeElement: null,
            documentElement: docEl,
            getElementById: (id) => formsById.get(id) ?? null,
            addEventListener: (t, fn) => docListeners.set(t, fn),
            removeEventListener: (t) => docListeners.delete(t),
        },
    };

    vm.runInNewContext(`${executableCode}\nthis.CaptchaController = CaptchaController;`, sandbox);

    // 1. External form_attr mounted before <form id="late_checkout"> binds on DOMContentLoaded
    const root = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const token = createEl();
    token.setAttribute('form', 'late_checkout');
    const ctrl = new sandbox.CaptchaController(root);
    ctrl.providerValue = 'altcha';
    ctrl.hasThemeValue = true;
    ctrl.themeValue = 'dark';
    ctrl.modeValue = 'checkbox';
    ctrl.hasTokenInputTarget = true;
    ctrl.tokenInputTarget = token;
    ctrl.connect();

    assert.equal(ctrl._form, null);
    assert.equal(docListeners.has('DOMContentLoaded'), true, 'Must listen for DOMContentLoaded when explicit form_attr target is not parsed yet');
    assert.equal(root.getAttribute('data-liveux-theme-override'), null, 'Dark host matching explicit theme="dark" must keep host brand tokens');
    assert.equal(observedTargets.includes(docEl), true, 'Must observe documentElement for runtime theme toggles on explicit-theme shadcn skin');

    // Host toggles from dark to light at runtime
    docEl.classList.remove('dark');
    computedBg = '#ffffff';
    observerCallback();
    assert.equal(root.getAttribute('data-liveux-theme-override'), 'dark', 'Runtime host toggle to light must apply data-liveux-theme-override="dark"');

    // Late <form id="late_checkout"> arrives before DOMContentLoaded
    const lateForm = createEl();
    lateForm.tagName = 'FORM';
    lateForm.id = 'late_checkout';
    formsById.set('late_checkout', lateForm);
    docListeners.get('DOMContentLoaded')();
    assert.equal(ctrl._form, lateForm, 'DOMContentLoaded must rebind external form_attr target');
    assert.equal(lateForm.listeners.has('submit'), true, 'Rebound form must attach submit listener');
    assert.equal(lateForm.listeners.has('turbo:submit-start'), true);
    assert.equal(lateForm.listeners.has('reset'), true);

    ctrl.disconnect();
    assert.equal(observerDisconnected, true, 'disconnect() must disconnect theme MutationObserver');

    // 2. CSS box-sizing height, compact Turnstile height, and WCAG 2.1 light palette tokens
    assert.match(cssCode, /min-height:\s*calc\(65px \+ 1rem \+ 2px\);/);
    assert.match(cssCode, /min-height:\s*calc\(140px \+ 1rem \+ 2px\);/);
    assert.match(cssCode, /--liveux-captcha-success:\s*#059669;/);
    assert.doesNotMatch(cssCode, /#dc2626/);
    assert.doesNotMatch(cssCode, /--_liveux-(?:fb|inh)-muted:\s*(?:var\([^,]+,\s*)?#64748b/);

    // 3. demo/index.html checks document.readyState !== 'complete'
    const demoHtml = fs.readFileSync(path.resolve(__dirname, '../../demo/index.html'), 'utf8');
    assert.match(demoHtml, /document\.readyState !== 'complete'/);

    // 4. README EN/TR optional package lists match composer.json suggest entries
    for (const rel of ['../../README.md', '../../docs/tr/README.md']) {
        const doc = fs.readFileSync(path.resolve(__dirname, rel), 'utf8');
        for (const pkg of ['ext-intl', 'symfony/asset-mapper', 'symfony/clock', 'symfony/console', 'symfony/form', 'symfony/http-client', 'symfony/lock', 'symfony/rate-limiter', 'symfony/security-http', 'symfony/translation', 'symfony/ux-live-component', 'symfony/web-profiler-bundle', 'symfony/webpack-encore-bundle']) {
            assert.ok(doc.includes(`\`${pkg}\``), `${rel} must list optional package ${pkg}`);
        }
    }

    // 5. External form_attr auto-mode defers eager solve until DOMContentLoaded binds form, and turbo:morph-element does not abort/discard fresh inline challenges
    const morphSalt = '0123456789abcdef01234567?expires=9999999999&';
    const morphChallengeHex = 'a'.repeat(64);
    const morphSigHex = 'b'.repeat(64);
    const morphWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const morphToken = createEl();
    morphToken.setAttribute('form', 'deferred_auto_form');
    const morphCtrl = new sandbox.CaptchaController(morphWidget);
    morphCtrl.providerValue = 'altcha';
    morphCtrl.hasThemeValue = true;
    morphCtrl.themeValue = 'dark';
    morphCtrl.modeValue = 'auto';
    morphCtrl.hasChallengeUrlValue = true;
    morphCtrl.challengeUrlValue = '/_captcha/challenge';
    morphCtrl.hasChallengeValue = true;
    morphCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: morphChallengeHex,
        maxnumber: 10,
        salt: morphSalt,
        signature: morphSigHex,
    });
    morphCtrl.hasTokenInputTarget = true;
    morphCtrl.tokenInputTarget = morphToken;
    morphCtrl.connect();
    assert.equal(morphCtrl._solvePromise, null, 'Auto-mode external form_attr widget must not solve eagerly while awaiting DOMContentLoaded');
    assert.equal(morphCtrl._inlineChallengeUsed, false);
    // Simulate modeValueChanged, providerValueChanged, reset(), and turbo:morph-element while form is still absent and _onDomReady is pending
    morphCtrl.modeValueChanged('auto');
    morphCtrl.providerValueChanged();
    morphCtrl.reset();
    morphWidget.listeners.get('turbo:morph-element')({ target: morphWidget });
    await Promise.resolve();
    assert.equal(morphCtrl._solvePromise, null, 'mode/provider/reset/morph must not auto-solve while _onDomReady is still pending');
    assert.equal(morphCtrl._inlineChallengeUsed, false);

    // Morph removes form attribute and drops widget into an anonymous <form> with a genuine pre-solved canonical ALTCHA payload
    const validPreSolvedToken = Buffer.from(JSON.stringify({
        algorithm: 'SHA-256',
        challenge: morphChallengeHex,
        number: 3,
        salt: morphSalt,
        signature: morphSigHex,
    })).toString('base64');
    const anonForm = createEl();
    anonForm.tagName = 'FORM';
    anonForm.id = '';
    morphToken.removeAttribute('form');
    morphToken.form = anonForm;
    morphCtrl._lastSolvedToken = validPreSolvedToken;
    morphToken.value = validPreSolvedToken;
    morphWidget.classList.add('liveux-captcha--verified');
    const liveContainer = createEl();
    liveContainer.setAttribute('data-controller', 'live');
    morphWidget.parentElement = liveContainer;
    morphWidget.closest = (sel) => (sel.includes('data-controller') ? liveContainer : null);
    anonForm.setAttribute('data-model', '*');
    morphToken.name = 'contact[captcha]';
    const dispatchedOnToken = [];
    morphToken.dispatchEvent = (ev) => {
        dispatchedOnToken.push(ev.type);
        return true;
    };
    morphWidget.listeners.get('turbo:morph-element')({ target: morphWidget });
    assert.equal(morphCtrl._form, anonForm, 'Must bind anonymous form when form attribute is removed during morph');
    assert.equal(morphCtrl._formId, '', 'Removed form attribute must clear stale _explicitFormId');
    assert.equal(morphCtrl._hasExternalFormAttr, false, 'Anonymous form without explicit form attribute must not set _hasExternalFormAttr');
    assert.equal(morphToken.dataset.model, 'norender|contact[captcha]', 'Late bind must sync inherited data-model');
    assert.equal(morphToken.value, validPreSolvedToken, 'Genuine pre-solved token must be preserved during LiveComponent model sync');
    assert.deepEqual(dispatchedOnToken, ['input', 'change'], 'Pre-solved token must sync to newly bound LiveComponent model');
    morphCtrl.disconnect();

    // Separate non-vacuous check: rebinding via turbo:morph-element with empty token + fresh inline challenge must NOT start and discard the inline challenge
    const emptyMorphWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const emptyMorphToken = createEl();
    emptyMorphToken.setAttribute('form', 'empty_rebind_form');
    const emptyMorphCtrl = new sandbox.CaptchaController(emptyMorphWidget);
    emptyMorphCtrl.providerValue = 'altcha';
    emptyMorphCtrl.hasThemeValue = true;
    emptyMorphCtrl.themeValue = 'dark';
    emptyMorphCtrl.modeValue = 'auto';
    emptyMorphCtrl.hasChallengeUrlValue = true;
    emptyMorphCtrl.challengeUrlValue = '/_captcha/challenge';
    emptyMorphCtrl.hasChallengeValue = true;
    emptyMorphCtrl.challengeValue = '{"algorithm":"SHA-256","challenge":"00","maxnumber":10,"salt":"s&expires=9999999999&","signature":"sig"}';
    emptyMorphCtrl.hasTokenInputTarget = true;
    emptyMorphCtrl.tokenInputTarget = emptyMorphToken;
    emptyMorphCtrl.connect();
    const emptyTargetForm = createEl();
    emptyTargetForm.tagName = 'FORM';
    emptyTargetForm.id = 'empty_rebind_form';
    emptyTargetForm.setAttribute('id', 'empty_rebind_form');
    const emptyTargetInput = createEl();
    emptyTargetInput.form = emptyTargetForm;
    emptyTargetForm.contains = (el) => el === emptyTargetInput;
    const prevActiveElement = sandbox.document.activeElement;
    sandbox.document.activeElement = emptyTargetInput;
    try {
        emptyMorphToken.removeAttribute('form');
        emptyMorphToken.form = emptyTargetForm;
        emptyMorphWidget.listeners.get('turbo:morph-element')({ target: emptyMorphWidget });
        assert.equal(emptyMorphCtrl._form, emptyTargetForm);
        assert.equal(emptyMorphCtrl._formId, 'empty_rebind_form');
        assert.equal(emptyMorphCtrl._hasExternalFormAttr, true, 'Rebinding to <form id="empty_rebind_form"> after form attr removal must match connect() parity');
        assert.equal(emptyMorphCtrl._inlineChallengeUsed, false, 'turbo:morph-element rebind with focused form and empty token must not start and immediately discard a fresh inline challenge');
    } finally {
        sandbox.document.activeElement = prevActiveElement;
        emptyMorphCtrl.disconnect();
    }

    // Turnstile late bind into <form data-model="*"> must remove destroyed widget and clear stale token without dispatching it to data-model
    const prevTurnstile = sandbox.window.turnstile;
    let removedTurnstileWid = null;
    try {
    sandbox.window.turnstile = {
        render: () => 'wid-late-ts',
        remove: (wid) => {
            removedTurnstileWid = wid;
        },
        reset: () => {},
    };
    const tsRebindWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn', 'liveux-captcha--verified']);
    const tsRebindToken = createEl();
    const origTsSetAttr = tsRebindToken.setAttribute;
    tsRebindToken.setAttribute = (k, v) => {
        origTsSetAttr(k, v);
        if (k === 'value') {
            tsRebindToken.value = String(v);
        }
    };
    tsRebindToken.setAttribute('form', 'ts_live_form');
    tsRebindToken.name = 'contact[captcha]';
    const tsLiveWrap = createEl();
    tsLiveWrap.setAttribute('data-controller', 'live');
    tsRebindWidget.parentElement = tsLiveWrap;
    tsRebindWidget.closest = (sel) => (sel.includes('live') ? tsLiveWrap : null);
    const tsDispatched = [];
    tsRebindToken.dispatchEvent = (ev) => {
        tsDispatched.push({ type: ev.type, value: tsRebindToken.value });
        return true;
    };
    const tsRebindBox = createEl();
    let tsBoxCleared = false;
    tsRebindBox.replaceChildren = () => {
        tsBoxCleared = true;
    };
    const tsRebindCtrl = new sandbox.CaptchaController(tsRebindWidget);
    tsRebindCtrl.providerValue = 'turnstile';
    tsRebindCtrl.hasSiteKeyValue = true;
    tsRebindCtrl.siteKeyValue = '1x00000000000000000000AA';
    tsRebindCtrl.hasTurnstileBoxTarget = true;
    tsRebindCtrl.turnstileBoxTarget = tsRebindBox;
    tsRebindCtrl.hasTokenInputTarget = true;
    tsRebindCtrl.tokenInputTarget = tsRebindToken;
    tsRebindCtrl.connect();
    tsRebindCtrl._widgetId = 'wid-old-ts';
    tsRebindToken.setAttribute('value', 'stale-turnstile-token');
    const mountGenBeforeRebind = tsRebindCtrl._mountGen || 0;
    tsRebindCtrl._mountingTurnstile = false;
    const tsLiveForm = createEl();
    tsLiveForm.tagName = 'FORM';
    tsLiveForm.id = 'ts_live_form';
    tsLiveForm.setAttribute('id', 'ts_live_form');
    tsLiveForm.setAttribute('data-model', '*');
    formsById.set('ts_live_form', tsLiveForm);
    tsRebindWidget.listeners.get('turbo:morph-element')({ target: tsRebindWidget });
    assert.equal(removedTurnstileWid, 'wid-old-ts', 'Late bind attaching data-model must remove old Turnstile widget');
    assert.equal(tsRebindCtrl._mountGen, mountGenBeforeRebind + 1, 'Late bind tearing down settled Turnstile widget must increment _mountGen');
    assert.equal(tsRebindCtrl._widgetId, null);
    assert.equal(tsRebindCtrl._lastSolvedToken, '');
    assert.equal(tsBoxCleared, true);
    assert.equal(tsRebindToken.value, '', 'Late bind tearing down Turnstile must clear stale token');
    assert.equal(tsRebindToken.getAttribute('value'), '', 'Late bind transitioning _syncValueAttr true->false must clear stale HTML value attribute');
    assert.deepEqual(tsDispatched, [{ type: 'input', value: '' }, { type: 'change', value: '' }], 'Hidden-input reflection must still dispatch input/change clear events on Turnstile teardown');
    assert.equal(tsDispatched.some((e) => e.value === 'stale-turnstile-token'), false, 'Destroyed Turnstile token must never be dispatched to LiveComponent');
    tsRebindCtrl.disconnect();

    // ALTCHA valid pre-solved token with hidden-input value attribute reflection transitioning _syncValueAttr true->false must stay intact and sync
    const altSyncWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const altSyncToken = createEl();
    const origAltSetAttr = altSyncToken.setAttribute;
    altSyncToken.setAttribute = (k, v) => {
        origAltSetAttr(k, v);
        if (k === 'value') {
            altSyncToken.value = String(v);
        }
    };
    altSyncToken.setAttribute('form', 'alt_sync_form');
    altSyncToken.name = 'contact[captcha]';
    const altSyncLive = createEl();
    altSyncLive.setAttribute('data-controller', 'live');
    altSyncWidget.parentElement = altSyncLive;
    altSyncWidget.closest = (sel) => (sel.includes('live') ? altSyncLive : null);
    const altSyncDispatched = [];
    altSyncToken.dispatchEvent = (ev) => {
        altSyncDispatched.push({ type: ev.type, value: altSyncToken.value });
        return true;
    };
    const altSyncCtrl = new sandbox.CaptchaController(altSyncWidget);
    altSyncCtrl.providerValue = 'altcha';
    altSyncCtrl.modeValue = 'checkbox';
    altSyncCtrl.hasChallengeUrlValue = false;
    altSyncCtrl.hasTokenInputTarget = true;
    altSyncCtrl.tokenInputTarget = altSyncToken;
    altSyncCtrl.connect();
    assert.equal(altSyncCtrl._syncValueAttr, true);
    const validPresolvedSalt = `aabbccddeeff001122334455?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    const validPresolvedAltcha = Buffer.from(JSON.stringify({
        algorithm: 'SHA-256',
        challenge: 'a'.repeat(64),
        number: 1,
        salt: validPresolvedSalt,
        signature: 'b'.repeat(64),
    })).toString('base64');
    altSyncCtrl._lastSolvedToken = validPresolvedAltcha;
    altSyncCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) + 300;
    altSyncToken.setAttribute('value', validPresolvedAltcha);
    const altSyncForm = createEl();
    altSyncForm.tagName = 'FORM';
    altSyncForm.id = 'alt_sync_form';
    altSyncForm.setAttribute('id', 'alt_sync_form');
    altSyncForm.setAttribute('data-model', '*');
    formsById.set('alt_sync_form', altSyncForm);
    altSyncWidget.listeners.get('turbo:morph-element')({ target: altSyncWidget });
    assert.equal(altSyncCtrl._syncValueAttr, false);
    assert.equal(altSyncToken.value, validPresolvedAltcha, 'Hidden-input reflection must preserve valid pre-solved ALTCHA token when attaching data-model');
    assert.deepEqual(altSyncDispatched, [{ type: 'input', value: validPresolvedAltcha }, { type: 'change', value: validPresolvedAltcha }]);
    altSyncCtrl.disconnect();

    // Inherited data-model on <form data-model="*"> without tokenInput name (so dataset.model stays unset) must still tear down Turnstile
    let removedInheritedWid = null;
    sandbox.window.turnstile = {
        render: () => 'wid-inherited-ts',
        remove: (wid) => {
            removedInheritedWid = wid;
        },
        reset: () => {},
    };
    const tsInhWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const tsInhToken = createEl();
    tsInhToken.setAttribute('form', 'ts_inh_form');
    tsInhToken.name = '';
    const tsInhBox = createEl();
    tsInhBox.replaceChildren = () => {};
    const tsInhCtrl = new sandbox.CaptchaController(tsInhWidget);
    tsInhCtrl.providerValue = 'turnstile';
    tsInhCtrl.hasSiteKeyValue = true;
    tsInhCtrl.siteKeyValue = '1x00000000000000000000AA';
    tsInhCtrl.hasTurnstileBoxTarget = true;
    tsInhCtrl.turnstileBoxTarget = tsInhBox;
    tsInhCtrl.hasTokenInputTarget = true;
    tsInhCtrl.tokenInputTarget = tsInhToken;
    tsInhCtrl.connect();
    tsInhCtrl._mountingTurnstile = false;
    tsInhCtrl._widgetId = 'wid-old-inh';
    const tsInhForm = createEl();
    tsInhForm.tagName = 'FORM';
    tsInhForm.id = 'ts_inh_form';
    tsInhForm.setAttribute('id', 'ts_inh_form');
    tsInhForm.setAttribute('data-controller', 'live');
    tsInhForm.setAttribute('data-model', '*');
    tsInhWidget.closest = (sel) => (sel.includes('data-controller') ? tsInhForm : null);
    formsById.set('ts_inh_form', tsInhForm);
    tsInhWidget.listeners.get('turbo:morph-element')({ target: tsInhWidget });
    assert.equal(removedInheritedWid, 'wid-old-inh', 'Inherited <form data-model="*"> without dataset.model must still tear down Turnstile');
    assert.equal(tsInhCtrl._widgetId, null);
    tsInhCtrl.disconnect();

    // When tokenInput already had data-model (hadModel === true), binding <form data-model="*"> must NOT tear down Turnstile or lose its solved token
    let removedExistingModelWid = null;
    sandbox.window.turnstile = {
        render: () => 'wid-kept-ts',
        remove: (wid) => {
            removedExistingModelWid = wid;
        },
        reset: () => {},
    };
    const tsKeptWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const tsKeptToken = createEl();
    tsKeptToken.setAttribute('form', 'ts_kept_form');
    tsKeptToken.dataset.model = 'norender|contact[captcha]';
    const tsKeptBox = createEl();
    tsKeptBox.replaceChildren = () => {};
    const tsKeptCtrl = new sandbox.CaptchaController(tsKeptWidget);
    tsKeptCtrl.providerValue = 'turnstile';
    tsKeptCtrl.hasSiteKeyValue = true;
    tsKeptCtrl.siteKeyValue = '1x00000000000000000000AA';
    tsKeptCtrl.hasTurnstileBoxTarget = true;
    tsKeptCtrl.turnstileBoxTarget = tsKeptBox;
    tsKeptCtrl.hasTokenInputTarget = true;
    tsKeptCtrl.tokenInputTarget = tsKeptToken;
    tsKeptCtrl.connect();
    tsKeptCtrl._mountingTurnstile = false;
    tsKeptCtrl._widgetId = 'wid-kept-existing';
    tsKeptToken.value = 'valid-kept-token';
    const tsKeptForm = createEl();
    tsKeptForm.tagName = 'FORM';
    tsKeptForm.id = 'ts_kept_form';
    tsKeptForm.setAttribute('id', 'ts_kept_form');
    tsKeptForm.setAttribute('data-model', '*');
    formsById.set('ts_kept_form', tsKeptForm);
    tsKeptWidget.listeners.get('turbo:morph-element')({ target: tsKeptWidget });
    assert.equal(removedExistingModelWid, null, 'Turnstile with pre-existing dataset.model must not be torn down on late bind');
    assert.equal(tsKeptCtrl._widgetId, 'wid-kept-existing');
    assert.equal(tsKeptToken.value, 'valid-kept-token');
    tsKeptCtrl.disconnect();

    // theme="auto" Turnstile re-renders on a host dark/light toggle while unsolved, and keeps a solved widget
    const themeRenders = [];
    sandbox.window.turnstile = {
        render: (_box, opts) => {
            themeRenders.push(opts.theme);
            return `wid-theme-${themeRenders.length}`;
        },
        remove: () => {},
        reset: () => {},
    };
    docEl.classList.remove('dark');
    docEl.classList.add('light');
    const tsThemeWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-default']);
    const tsThemeToken = createEl();
    const tsThemeBox = createEl();
    const tsThemeCtrl = new sandbox.CaptchaController(tsThemeWidget);
    try {
        tsThemeCtrl.providerValue = 'turnstile';
        tsThemeCtrl.hasSiteKeyValue = true;
        tsThemeCtrl.siteKeyValue = '1x00000000000000000000AA';
        tsThemeCtrl.hasTurnstileBoxTarget = true;
        tsThemeCtrl.turnstileBoxTarget = tsThemeBox;
        tsThemeCtrl.hasTokenInputTarget = true;
        tsThemeCtrl.tokenInputTarget = tsThemeToken;
        tsThemeCtrl.connect();
        await new Promise((r) => setTimeout(r, 10));
        assert.deepEqual(themeRenders, ['light']);
        assert.equal(observedTargets.includes(docEl), true, 'theme="auto" Turnstile must observe documentElement');

        docEl.classList.remove('light');
        docEl.classList.add('dark');
        observerCallback();
        await new Promise((r) => setTimeout(r, 10));
        assert.deepEqual(themeRenders, ['light', 'dark'], 'Unsolved theme="auto" Turnstile must re-render with the new host theme');

        tsThemeToken.value = 'solved-ts-token';
        docEl.classList.remove('dark');
        docEl.classList.add('light');
        observerCallback();
        await new Promise((r) => setTimeout(r, 10));
        assert.deepEqual(themeRenders, ['light', 'dark'], 'Solved Turnstile must not be re-rendered and lose its token');
        assert.equal(tsThemeToken.value, 'solved-ts-token');
    } finally {
        tsThemeCtrl.disconnect();
        docEl.classList.remove('light');
    }
    } finally {
        sandbox.window.turnstile = prevTurnstile;
    }

    // Unfocused remote ALTCHA auto-mode late bind on DOMContentLoaded with expired token must defer solve to focusin instead of eagerly solving
    const expAutoWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const expAutoToken = createEl();
    expAutoToken.setAttribute('form', 'exp_auto_unfocused_form');
    const expAutoCtrl = new sandbox.CaptchaController(expAutoWidget);
    expAutoCtrl.providerValue = 'altcha';
    expAutoCtrl.modeValue = 'auto';
    expAutoCtrl.hasChallengeUrlValue = true;
    expAutoCtrl.challengeUrlValue = '/_captcha/challenge';
    expAutoCtrl.hasTokenInputTarget = true;
    expAutoCtrl.tokenInputTarget = expAutoToken;
    expAutoCtrl.connect();
    expAutoToken.value = 'expired-remote-token';
    expAutoCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 10;
    const expAutoForm = createEl();
    expAutoForm.tagName = 'FORM';
    expAutoForm.id = 'exp_auto_unfocused_form';
    expAutoForm.setAttribute('id', 'exp_auto_unfocused_form');
    formsById.set('exp_auto_unfocused_form', expAutoForm);
    docListeners.get('DOMContentLoaded')();
    assert.equal(expAutoToken.value, '');
    assert.equal(expAutoCtrl._solvePromise, null, 'Unfocused auto-mode late bind on expiry must defer solve to focusin');
    assert.equal(expAutoForm.listeners.has('focusin'), true);
    expAutoCtrl.disconnect();

    // Expired pre-solved token must reset instead of syncing stale value to newly attached data-model
    const expWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const expToken = createEl();
    expToken.setAttribute('form', 'expired_rebind_form');
    expToken.name = 'contact[captcha]';
    const expLive = createEl();
    expLive.setAttribute('data-controller', 'live');
    expWidget.parentElement = expLive;
    const expDispatched = [];
    expToken.dispatchEvent = (ev) => {
        expDispatched.push({ type: ev.type, value: expToken.value });
        return true;
    };
    const expCtrl = new sandbox.CaptchaController(expWidget);
    expCtrl.providerValue = 'altcha';
    expCtrl.modeValue = 'checkbox';
    expCtrl.hasChallengeUrlValue = false;
    expCtrl.hasTokenInputTarget = true;
    expCtrl.tokenInputTarget = expToken;
    expCtrl.connect();
    expToken.value = 'stale-token';
    expCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 10;
    const expForm = createEl();
    expForm.tagName = 'FORM';
    expForm.id = 'expired_rebind_form';
    expForm.setAttribute('id', 'expired_rebind_form');
    expForm.setAttribute('data-model', '*');
    formsById.set('expired_rebind_form', expForm);
    expWidget.listeners.get('turbo:morph-element')({ target: expWidget });
    assert.equal(expToken.value, '', 'Expired pre-solved token must be cleared on late bind');
    assert.equal(expDispatched.some((e) => e.value === 'stale-token'), false, 'Expired pre-solved token must never be dispatched to LiveComponent');
    expCtrl.disconnect();

    // Replaced/detached external <form> rebinds on turbo:morph and removes listeners from detached form
    const oldExtForm = createEl();
    oldExtForm.tagName = 'FORM';
    oldExtForm.id = 'swap_form';
    oldExtForm.setAttribute('id', 'swap_form');
    oldExtForm.isConnected = true;
    const newExtForm = createEl();
    newExtForm.tagName = 'FORM';
    newExtForm.id = 'swap_form';
    newExtForm.setAttribute('id', 'swap_form');
    newExtForm.isConnected = true;
    formsById.set('swap_form', oldExtForm);
    const swapWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const swapToken = createEl();
    swapToken.setAttribute('form', 'swap_form');
    const swapCtrl = new sandbox.CaptchaController(swapWidget);
    swapCtrl.providerValue = 'altcha';
    swapCtrl.modeValue = 'checkbox';
    swapCtrl.hasTokenInputTarget = true;
    swapCtrl.tokenInputTarget = swapToken;
    swapCtrl.connect();
    assert.equal(swapCtrl._form, oldExtForm);
    oldExtForm.isConnected = false;
    // Pending _resetCheckTimer from detached form must be cancelled when rebinding to replacement form
    let swapResetCalls = 0;
    const origSwapReset = swapCtrl.reset.bind(swapCtrl);
    swapCtrl.reset = () => {
        swapResetCalls += 1;
        origSwapReset();
    };
    oldExtForm.listeners.get('reset')({ defaultPrevented: false, currentTarget: oldExtForm });
    formsById.set('swap_form', newExtForm);
    docListeners.get('turbo:morph')();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(swapResetCalls, 0, 'Detached form reset timer must be cancelled on rebind');
    assert.equal(swapCtrl._form, newExtForm, 'Must rebind when previously bound form is detached and replaced');
    assert.equal(oldExtForm.listeners.has('submit'), false, 'Detached form must have listeners removed');
    assert.equal(newExtForm.listeners.has('submit'), true, 'Replacement form must have submit listener bound');
    swapCtrl.disconnect();

    // Detached subtree returning same detached form instance must unbind and null _form instead of rebinding/auto-solving
    const detWidget = createEl(['liveux-captcha']);
    const detForm = createEl();
    detForm.tagName = 'FORM';
    detForm.id = 'det_same_form';
    detForm.setAttribute('id', 'det_same_form');
    detForm.isConnected = true;
    const detToken = createEl();
    detToken.setAttribute('form', 'det_same_form');
    detToken.form = detForm;
    const detCtrl = new sandbox.CaptchaController(detWidget);
    detCtrl.providerValue = 'altcha';
    detCtrl.modeValue = 'auto';
    detCtrl.hasTokenInputTarget = true;
    detCtrl.tokenInputTarget = detToken;
    detCtrl.connect();
    detForm.isConnected = false;
    docListeners.get('turbo:morph')();
    assert.equal(detCtrl._form, null, 'Must unbind and clear _form when resolved form itself is detached');
    assert.equal(detForm.listeners.has('submit'), false);
    detCtrl.disconnect();

    // Explicit theme="light" on shadcn subscribes to matchMedia('(prefers-color-scheme: dark)') changes and cleans up on disconnect
    const prevMatchMedia = sandbox.matchMedia;
    const prevComputedBg = computedBg;
    const mqListeners = new Set();
    const mqWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const mqCtrl = new sandbox.CaptchaController(mqWidget);
    try {
        sandbox.matchMedia = () => ({
            matches: false,
            addEventListener: (_t, fn) => mqListeners.add(fn),
            removeEventListener: (_t, fn) => mqListeners.delete(fn),
        });
        computedBg = '#ffffff';
        mqCtrl.providerValue = 'altcha';
        mqCtrl.hasThemeValue = true;
        mqCtrl.themeValue = 'light';
        mqCtrl.modeValue = 'checkbox';
        mqCtrl.connect();
        assert.equal(mqWidget.getAttribute('data-liveux-theme-override'), null);
        assert.equal(mqListeners.size, 1, 'Must subscribe to prefers-color-scheme change events');
        computedBg = '#09090b';
        for (const fn of mqListeners) {
            fn();
        }
        assert.equal(mqWidget.getAttribute('data-liveux-theme-override'), 'light', 'OS dark mode toggle must add data-liveux-theme-override="light"');
    } finally {
        mqCtrl.disconnect();
        computedBg = prevComputedBg;
        sandbox.matchMedia = prevMatchMedia;
    }
    assert.equal(mqListeners.size, 0, 'disconnect() must unsubscribe matchMedia listener');

    // Pending _resetCheckTimer must be cancelled by explicit reset() and providerValueChanged()
    const timerWidget = createEl(['liveux-captcha']);
    const timerForm = createEl();
    timerForm.tagName = 'FORM';
    timerForm.id = 'timer_form';
    timerForm.setAttribute('id', 'timer_form');
    formsById.set('timer_form', timerForm);
    const timerToken = createEl();
    timerToken.setAttribute('form', 'timer_form');
    const timerCtrl = new sandbox.CaptchaController(timerWidget);
    timerCtrl.providerValue = 'altcha';
    timerCtrl.modeValue = 'checkbox';
    timerCtrl.hasTokenInputTarget = true;
    timerCtrl.tokenInputTarget = timerToken;
    timerCtrl.connect();
    let resetCalls = 0;
    const origReset = timerCtrl.reset.bind(timerCtrl);
    timerCtrl.reset = () => {
        resetCalls += 1;
        origReset();
    };
    timerForm.listeners.get('reset')({ defaultPrevented: false });
    timerCtrl.reset();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(resetCalls, 1, 'Explicit reset() must clear pending _resetCheckTimer');
    timerForm.listeners.get('reset')({ defaultPrevented: false });
    timerCtrl.providerValueChanged();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(resetCalls, 1, 'providerValueChanged() must clear pending _resetCheckTimer');
    timerCtrl.disconnect();

    // Non-ASCII normalizeAction parity with TurnstileService::normalizeAction('iletişim')
    assert.match(sourceCode, /clean\.replace\(\/\[\^a-zA-Z0-9_-\]\/gu, '_'\)/);

    // Compact mode status stays visually hidden (accessible to aria-live) and checkbox borders meet WCAG 1.4.11 contrast
    assert.match(cssCode, /\.liveux-captcha--mode-compact \.liveux-captcha__status\s*\{[^}]*clip-path:\s*inset\(50%\)/);
    assert.match(cssCode, /--_liveux-fb-checkbox-border:\s*var\(--_liveux-inh-checkbox-border,\s*#64748b\)/);
    assert.match(cssCode, /--_liveux-inh-checkbox-border:\s*#94a3b8/);
    assert.match(cssCode, /--liveux-captcha-checkbox-border:\s*var\(--muted-foreground,\s*var\(--_liveux-fb-checkbox-border\)\)/);
    assert.doesNotMatch(cssCode, /--liveux-captcha-checkbox-border:\s*var\(--border/);
    assert.doesNotMatch(cssCode, /--liveux-captcha-checkbox-border:\s*color-mix/);
    assert.match(sourceCode, /getUnclobberedProp\(el,\s*'isConnected',\s*nodeProto\)/);
    const bannerHtml = fs.readFileSync(path.resolve(__dirname, '../../demo/banner.html'), 'utf8');
    assert.match(bannerHtml, /\.ts-brand\s*\{[^}]*color:\s*#c2410c/);
    assert.match(bannerHtml, /\.banner--dark \.ts-brand\s*\{[^}]*color:\s*#f97316/);
    assert.doesNotMatch(bannerHtml, /\.mini-badge\s*\{[^}]*color:\s*#059669/);
    const pgHtml = fs.readFileSync(path.resolve(__dirname, '../../index.html'), 'utf8');
    assert.match(pgHtml, /--pg-muted:\s*#475569/);
    assert.match(pgHtml, /--pg-success:\s*#047857/);
    assert.match(pgHtml, /--pg-warning:\s*#92400e/);
    assert.match(pgHtml, /--pg-danger:\s*#b91c1c/);
    assert.match(cssCode, /--liveux-captcha-error:\s*var\(--bs-danger-text-emphasis,\s*var\(--bs-danger,/);
    assert.match(cssCode, /--liveux-captcha-accent:\s*var\(--bs-primary-text-emphasis,\s*var\(--bs-primary,/);
    assert.match(bannerHtml, /\.ts-circle\s*\{[^}]*background:\s*#047857/);

    // ReDoS guard: 5000-space malformed rgb()/hsl() values must return null quickly in #detectRootComputedTheme()
    const redosStart = Date.now();
    const prevComputedBgRedos = computedBg;
    computedBg = `rgb(1${' '.repeat(5000)}1${' '.repeat(5000)}!)`;
    const redosWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const redosCtrl = new sandbox.CaptchaController(redosWidget);
    redosCtrl.providerValue = 'altcha';
    redosCtrl.hasThemeValue = true;
    redosCtrl.themeValue = 'dark';
    redosCtrl.modeValue = 'checkbox';
    redosCtrl.connect();
    computedBg = `hsl(1${' '.repeat(5000)}1${' '.repeat(5000)}!)`;
    redosCtrl.themeValueChanged('dark');
    redosCtrl.disconnect();
    computedBg = prevComputedBgRedos;
    assert.ok(Date.now() - redosStart < 250, 'Malformed whitespace-padded rgb()/hsl() tokens must not cause ReDoS');

    // Connected form changing form="ext1" -> form="" must unbind old connected form
    const connExtForm = createEl();
    connExtForm.tagName = 'FORM';
    connExtForm.id = 'ext1';
    connExtForm.setAttribute('id', 'ext1');
    connExtForm.isConnected = true;
    formsById.set('ext1', connExtForm);
    const disassocWidget = createEl(['liveux-captcha']);
    const disassocToken = createEl();
    disassocToken.setAttribute('form', 'ext1');
    const disassocCtrl = new sandbox.CaptchaController(disassocWidget);
    disassocCtrl.providerValue = 'altcha';
    disassocCtrl.modeValue = 'checkbox';
    disassocCtrl.hasTokenInputTarget = true;
    disassocCtrl.tokenInputTarget = disassocToken;
    disassocCtrl.connect();
    assert.equal(disassocCtrl._form, connExtForm);
    disassocToken.setAttribute('form', '');
    docListeners.get('turbo:morph')();
    assert.equal(disassocCtrl._form, null, 'Disassociating form="" on a connected form must unbind and clear _form');
    assert.equal(connExtForm.listeners.has('submit'), false);
    disassocCtrl.disconnect();

    // Unfocused mode="auto" widget inside an id-less <form> must re-arm document focusin when turbo:morph adds id="f1" and form="f1" on the same connected <form>
    const sameForm = createEl();
    sameForm.tagName = 'FORM';
    sameForm.isConnected = true;
    const sameFormWidget = createEl(['liveux-captcha']);
    const sameFormToken = createEl();
    sameFormToken.form = sameForm;
    const sameFormCtrl = new sandbox.CaptchaController(sameFormWidget);
    sameFormCtrl.providerValue = 'altcha';
    sameFormCtrl.modeValue = 'auto';
    sameFormCtrl.hasTokenInputTarget = true;
    sameFormCtrl.tokenInputTarget = sameFormToken;
    sameFormCtrl.connect();
    assert.equal(sameFormCtrl._form, sameForm);
    assert.equal(sameFormCtrl._hasExternalFormAttr, false);
    assert.equal(docListeners.has('focusin'), false, 'Id-less nested form must not attach document focusin initially');
    sameForm.id = 'f1';
    sameForm.setAttribute('id', 'f1');
    formsById.set('f1', sameForm);
    sameFormToken.setAttribute('form', 'f1');
    docListeners.get('turbo:morph')();
    assert.equal(sameFormCtrl._form, sameForm);
    assert.equal(sameFormCtrl._formId, 'f1');
    assert.equal(sameFormCtrl._hasExternalFormAttr, true);
    assert.equal(docListeners.has('focusin'), true, 'Adding id="f1" and form="f1" on the same connected form must re-arm document focusin');
    assert.equal(sameForm.listeners.has('focusin'), true);

    // Removing form="f1" and id="f1" must clear _formId/_hasExternalFormAttr and disarm document focusin
    sameForm.id = '';
    sameForm.setAttribute('id', '');
    sameFormToken.removeAttribute('form');
    formsById.delete('f1');
    docListeners.get('turbo:morph')();
    assert.equal(sameFormCtrl._formId, '');
    assert.equal(sameFormCtrl._hasExternalFormAttr, false);
    assert.equal(docListeners.has('focusin'), false, 'Removing id/form on the same connected form must disarm document focusin');
    assert.equal(sameForm.listeners.has('focusin'), true, 'Clean true -> false must keep form focusin armed');

    // Changing form.id without form attribute on tokenInput must still update _formId and arm/disarm document focusin
    sameForm.id = 'f2';
    sameForm.setAttribute('id', 'f2');
    formsById.set('f2', sameForm);
    docListeners.get('turbo:morph')();
    assert.equal(sameFormCtrl._formId, 'f2');
    assert.equal(sameFormCtrl._hasExternalFormAttr, true);
    assert.equal(docListeners.has('focusin'), true, 'Adding id="f2" without tokenInput[form] must arm document focusin');

    // Expired inline challenge, _altchaError, and in-flight _solvePromise must NOT re-arm document focusin on id/form flips
    // Start disarmed so iteration 1 also verifies setup re-arming non-vacuously.
    sameFormCtrl._inlineChallengeExpired = true;
    sameForm.id = '';
    sameForm.setAttribute('id', '');
    formsById.clear();
    docListeners.get('turbo:morph')();
    assert.equal(sameForm.listeners.has('focusin'), false, 'Pre-loop disarm before iteration 1');
    sameFormCtrl._inlineChallengeExpired = false;
    for (const [label, applyState] of [
        ['_inlineChallengeExpired', (c) => { c._inlineChallengeExpired = true; }],
        ['_altchaError', (c) => { c._altchaError = true; }],
        ['_solvePromise', (c) => { c._solvePromise = new Promise(() => {}); }],
    ]) {
        sameFormCtrl._inlineChallengeExpired = false;
        sameFormCtrl._altchaError = false;
        sameFormCtrl._solvePromise = null;
        sameForm.id = 'f_setup';
        sameForm.setAttribute('id', 'f_setup');
        formsById.set('f_setup', sameForm);
        docListeners.get('turbo:morph')();
        assert.equal(sameForm.listeners.has('focusin'), true, `${label}: setup re-armed form focusin`);
        sameForm.id = '';
        sameForm.setAttribute('id', '');
        formsById.clear();
        docListeners.get('turbo:morph')();
        assert.equal(docListeners.has('focusin'), false, `${label}: setup disarmed doc focusin`);
        assert.equal(sameForm.listeners.has('focusin'), true, `${label}: setup keeps form focusin armed`);
        applyState(sameFormCtrl);
        sameForm.id = 'f3';
        sameForm.setAttribute('id', 'f3');
        formsById.set('f3', sameForm);
        docListeners.get('turbo:morph')();
        assert.equal(sameFormCtrl._formId, 'f3');
        assert.equal(docListeners.has('focusin'), false, `${label}: must not re-arm document focusin`);
        assert.equal(sameForm.listeners.has('focusin'), true, `${label}: form focusin still armed before true -> false`);
        // true -> false under blocking guard (even when _focusRoot === null) must disarm form focusin symmetrically
        sameForm.id = '';
        sameForm.setAttribute('id', '');
        formsById.delete('f3');
        docListeners.get('turbo:morph')();
        assert.equal(docListeners.has('focusin'), false, `${label}: true -> false must keep document focusin disarmed`);
        assert.equal(sameForm.listeners.has('focusin'), false, `${label}: true -> false must disarm form focusin even when _focusRoot is null`);
        assert.equal(sameFormCtrl._focusRoot, null);
        sameFormCtrl._inlineChallengeExpired = false;
        sameFormCtrl._altchaError = false;
        sameFormCtrl._solvePromise = null;
    }

    // _altchaError combined with _hasActiveServerError or _preserveResetError must still preserve/re-arm focusin listeners like #rearmAutoAltchaIfNeeded()
    for (const errFlag of ['_hasActiveServerError', '_preserveResetError']) {
        sameForm.id = 'f_srv';
        sameForm.setAttribute('id', 'f_srv');
        formsById.set('f_srv', sameForm);
        sameFormCtrl._altchaError = true;
        sameFormCtrl[errFlag] = true;
        docListeners.get('turbo:morph')();
        assert.equal(docListeners.has('focusin'), true, `_altchaError with ${errFlag} must re-arm document focusin`);
        sameForm.id = '';
        sameForm.setAttribute('id', '');
        formsById.delete('f_srv');
        docListeners.get('turbo:morph')();
        assert.equal(docListeners.has('focusin'), false);
        assert.equal(sameForm.listeners.has('focusin'), true, `_altchaError with ${errFlag} must keep form focusin on true -> false`);
        sameFormCtrl[errFlag] = false;
        sameFormCtrl._altchaError = false;
    }

    // Removing id on true -> false while a blocking guard is active (starting from armed _focusRoot = document) must disarm both document and form focusin
    sameForm.id = 'f_blk';
    sameForm.setAttribute('id', 'f_blk');
    formsById.set('f_blk', sameForm);
    docListeners.get('turbo:morph')();
    assert.equal(docListeners.has('focusin'), true);
    sameFormCtrl._inlineChallengeExpired = true;
    sameForm.id = '';
    sameForm.setAttribute('id', '');
    formsById.delete('f_blk');
    docListeners.get('turbo:morph')();
    assert.equal(docListeners.has('focusin'), false);
    assert.equal(sameForm.listeners.has('focusin'), false, 'Blocking guard on true -> false must disarm form focusin');
    assert.equal(sameFormCtrl._focusRoot, null);
    sameFormCtrl._inlineChallengeExpired = false;
    sameForm.id = 'f_disc';
    sameForm.setAttribute('id', 'f_disc');
    formsById.set('f_disc', sameForm);
    docListeners.get('turbo:morph')();
    assert.equal(docListeners.has('focusin'), true, 'Pre-disconnect armed doc focusin');
    sameFormCtrl.disconnect();
    assert.equal(docListeners.has('focusin'), false, 'sameFormCtrl.disconnect() must clean up armed focusin');
    formsById.delete('f_disc');

    // Replacement form binding must honor #rearmAutoAltchaIfNeeded() _altchaError and _solvePromise guards
    const ext1 = createEl();
    ext1.tagName = 'FORM';
    ext1.id = 'ef';
    ext1.setAttribute('id', 'ef');
    ext1.isConnected = true;
    formsById.set('ef', ext1);
    const replWidget = createEl(['liveux-captcha']);
    const replToken = createEl();
    replToken.setAttribute('form', 'ef');
    const replCtrl = new sandbox.CaptchaController(replWidget);
    replCtrl.providerValue = 'altcha';
    replCtrl.modeValue = 'auto';
    replCtrl.hasTokenInputTarget = true;
    replCtrl.tokenInputTarget = replToken;
    replCtrl.connect();
    replCtrl._altchaError = true;
    ext1.isConnected = false;
    const ext2 = createEl();
    ext2.tagName = 'FORM';
    ext2.id = 'ef';
    ext2.setAttribute('id', 'ef');
    ext2.isConnected = true;
    formsById.set('ef', ext2);
    docListeners.get('turbo:morph')();
    assert.equal(replCtrl._form, ext2);
    assert.equal(ext2.listeners.has('focusin'), false, 'Replacement bind with _altchaError must not arm form focusin');
    assert.equal(docListeners.has('focusin'), false, 'Replacement bind with _altchaError must not arm document focusin');
    replCtrl._altchaError = false;
    replCtrl._solvePromise = new Promise(() => {});
    ext2.isConnected = false;
    const ext3 = createEl();
    ext3.tagName = 'FORM';
    ext3.id = 'ef';
    ext3.setAttribute('id', 'ef');
    ext3.isConnected = true;
    formsById.set('ef', ext3);
    docListeners.get('turbo:morph')();
    assert.equal(replCtrl._form, ext3);
    assert.equal(ext3.listeners.has('focusin'), false, 'Replacement bind with in-flight _solvePromise must not arm form focusin');
    assert.equal(docListeners.has('focusin'), false, 'Replacement bind with in-flight _solvePromise must not arm document focusin');
    replCtrl._hasActiveServerError = true;
    ext3.isConnected = false;
    const ext4 = createEl();
    ext4.tagName = 'FORM';
    ext4.id = 'ef';
    ext4.setAttribute('id', 'ef');
    ext4.isConnected = true;
    formsById.set('ef', ext4);
    docListeners.get('turbo:morph')();
    assert.equal(replCtrl._form, ext4);
    assert.equal(ext4.listeners.has('focusin'), false, 'Replacement bind with _hasActiveServerError and in-flight _solvePromise must not arm form focusin');
    assert.equal(docListeners.has('focusin'), false, 'Replacement bind with _hasActiveServerError and in-flight _solvePromise must not arm document focusin');
    replCtrl._hasActiveServerError = false;
    replCtrl._solvePromise = null;
    replCtrl.disconnect();
    formsById.delete('ef');

    // turbo:morph-element (rearmAutoAltcha=false) must defer arming until the microtask runs (both non-expired and expired cases)
    const morphElWidget = createEl(['liveux-captcha']);
    const morphElForm = createEl();
    morphElForm.tagName = 'FORM';
    morphElForm.isConnected = true;
    const morphElToken = createEl();
    morphElToken.form = morphElForm;
    const morphElCtrl = new sandbox.CaptchaController(morphElWidget);
    morphElCtrl.providerValue = 'altcha';
    morphElCtrl.modeValue = 'auto';
    morphElCtrl.hasTokenInputTarget = true;
    morphElCtrl.tokenInputTarget = morphElToken;
    morphElCtrl.connect();
    assert.equal(docListeners.has('focusin'), false);
    morphElForm.id = 'f4';
    morphElForm.setAttribute('id', 'f4');
    morphElToken.setAttribute('form', 'f4');
    formsById.set('f4', morphElForm);
    morphElWidget.listeners.get('turbo:morph-element')({ target: morphElWidget });
    assert.equal(morphElCtrl._formId, 'f4');
    assert.equal(docListeners.has('focusin'), false, 'turbo:morph-element must defer focusin arming synchronously');
    await Promise.resolve();
    assert.equal(docListeners.has('focusin'), true, 'turbo:morph-element microtask must arm focusin when non-expired');

    morphElForm.id = '';
    morphElForm.setAttribute('id', '');
    morphElToken.removeAttribute('form');
    formsById.delete('f4');
    morphElWidget.listeners.get('turbo:morph-element')({ target: morphElWidget });
    assert.equal(docListeners.has('focusin'), false);
    assert.equal(morphElForm.listeners.has('focusin'), false, 'turbo:morph-element true -> false must disarm form focusin synchronously');
    await Promise.resolve();
    assert.equal(morphElForm.listeners.has('focusin'), true, 'turbo:morph-element microtask must re-arm form focusin when non-expired');
    morphElForm.id = 'f4b';
    morphElForm.setAttribute('id', 'f4b');
    morphElToken.setAttribute('form', 'f4b');
    formsById.set('f4b', morphElForm);
    morphElCtrl._inlineChallengeExpired = true;
    morphElWidget.listeners.get('turbo:morph-element')({ target: morphElWidget });
    assert.equal(morphElCtrl._formId, 'f4b');
    assert.equal(docListeners.has('focusin'), false, 'turbo:morph-element must not arm focusin when _inlineChallengeExpired is true');
    await Promise.resolve();
    assert.equal(docListeners.has('focusin'), false);
    morphElCtrl.disconnect();
    formsById.delete('f4b');

    // Re-entrancy: if #setToken('')'s input listener triggers turbo:before-cache or switches provider away from altcha,
    // #rearmAutoAltchaIfNeeded() must not re-arm focusin listeners.
    for (const [label, mutate] of [
        ['turbo:before-cache', () => docListeners.get('turbo:before-cache')()],
        ['provider=turnstile', (c) => { c.providerValue = 'turnstile'; c.providerValueChanged(); }],
    ]) {
        const reForm = createEl();
        reForm.tagName = 'FORM';
        reForm.id = 're_f';
        reForm.setAttribute('id', 're_f');
        reForm.isConnected = true;
        formsById.set('re_f', reForm);
        const reWidget = createEl(['liveux-captcha']);
        const reToken = createEl();
        reToken.setAttribute('form', 're_f');
        reToken.value = 'stale-token';
        const reCtrl = new sandbox.CaptchaController(reWidget);
        reCtrl.providerValue = 'altcha';
        reCtrl.modeValue = 'auto';
        reCtrl.hasServerErrorValue = true;
        reCtrl.serverErrorValue = 'Server error';
        reCtrl.hasMessageTarget = true;
        const reMsg = createEl();
        reCtrl.messageTarget = reMsg;
        reCtrl.hasTokenInputTarget = true;
        reCtrl.tokenInputTarget = reToken;
        if (label === 'provider=turnstile') {
            reCtrl.hasTurnstileBoxTarget = true;
            reCtrl.turnstileBoxTarget = createEl();
            reCtrl.hasSiteKeyValue = true;
            reCtrl.siteKeyValue = '';
        }
        let mutated = false;
        reToken.dispatchEvent = (ev) => {
            reToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        reToken.addEventListener('input', () => {
            mutated = true;
            mutate(reCtrl);
        });
        reCtrl.connect();
        assert.equal(mutated, true, `${label}: input event must fire synchronously during connect()`);
        if (label === 'provider=turnstile') {
            assert.equal(reWidget.classList.contains('liveux-captcha--error'), true, 'connect() must not strip Turnstile error class after re-entrant provider switch');
            assert.equal(reMsg.textContent, '', 'connect() must not re-apply serverError after re-entrant provider switch');
        } else {
            assert.equal(reWidget.classList.contains('liveux-captcha--error'), false, 'connect() must not re-add error class after re-entrant turbo:before-cache');
            assert.equal(reMsg.textContent, '', 'connect() must not re-apply serverError after re-entrant turbo:before-cache');
        }
        assert.equal(reForm.listeners.has('focusin'), false, `${label}: must not arm form focusin after re-entrant transition`);
        assert.equal(docListeners.has('focusin'), false, `${label}: must not arm document focusin after re-entrant transition`);
        reCtrl.disconnect();
        formsById.delete('re_f');
    }

    // Re-entrancy in providerValueChanged(), solveAltcha(), resetNonceValueChanged(), #mountTurnstile(), and deferral in #tryRebindExternalForm(false)
    {
        const pvForm = createEl();
        pvForm.tagName = 'FORM';
        pvForm.id = 'pv_f';
        pvForm.setAttribute('id', 'pv_f');
        pvForm.isConnected = true;
        formsById.set('pv_f', pvForm);
        const pvWidget = createEl(['liveux-captcha']);
        const pvToken = createEl();
        pvToken.setAttribute('form', 'pv_f');
        pvToken.value = 'stale-token';
        const pvCtrl = new sandbox.CaptchaController(pvWidget);
        pvCtrl.providerValue = 'altcha';
        pvCtrl.modeValue = 'auto';
        pvCtrl.hasTokenInputTarget = true;
        pvCtrl.tokenInputTarget = pvToken;
        pvCtrl.connect();
        let pvSolveCalls = 0;
        pvCtrl.solveAltcha = () => {
            pvSolveCalls += 1;
            return Promise.resolve(false);
        };
        pvToken.value = 'stale-token-2';
        pvToken.dispatchEvent = (ev) => {
            pvToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        pvToken.addEventListener('input', () => docListeners.get('turbo:before-cache')());
        pvCtrl.providerValueChanged();
        assert.equal(pvCtrl._cachedForTurbo, true);
        assert.equal(pvSolveCalls, 0, 'providerValueChanged() must not invoke solveAltcha() after re-entrant turbo:before-cache');
        assert.equal(pvWidget.classList.contains('liveux-captcha--loading'), false);
        pvCtrl.disconnect();

        // Recursive providerValueChanged() must bail out of outer call once _providerChangeSeq advances
        const recWidget = createEl(['liveux-captcha']);
        const recBox = createEl();
        let recReplaceCalls = 0;
        recBox.replaceChildren = () => { recReplaceCalls += 1; };
        const recToken = createEl();
        recToken.value = 'stale-rec';
        const recCtrl = new sandbox.CaptchaController(recWidget);
        recCtrl.providerValue = 'altcha';
        recCtrl.hasSiteKeyValue = true;
        recCtrl.siteKeyValue = '';
        recCtrl.hasTurnstileBoxTarget = true;
        recCtrl.turnstileBoxTarget = recBox;
        recCtrl.hasTokenInputTarget = true;
        recCtrl.tokenInputTarget = recToken;
        recCtrl._disconnected = false;
        let recFired = false;
        recToken.dispatchEvent = (ev) => {
            recToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        recToken.addEventListener('input', () => {
            if (!recFired) {
                recFired = true;
                recCtrl.providerValue = 'turnstile';
                recCtrl.providerValueChanged();
            }
        });
        const prevDocCreateRec = sandbox.document.createElement;
        sandbox.document.createElement = () => createEl();
        try {
            recCtrl.providerValueChanged();
        } finally {
            sandbox.document.createElement = prevDocCreateRec;
        }
        assert.equal(recFired, true);
        assert.equal(recReplaceCalls, 1, 'Outer providerValueChanged() must return after inner recursive call mounts Turnstile');

        // Turnstile empty siteKey with re-entrant disconnect() during #mountTurnstile()'s #setToken('') must not render error DOM
        const tsReWidget = createEl(['liveux-captcha']);
        const tsReBox = createEl();
        let tsReRendered = false;
        tsReBox.replaceChildren = () => { tsReRendered = true; };
        const tsReToken = createEl();
        tsReToken.value = 'stale-ts';
        const tsReCtrl = new sandbox.CaptchaController(tsReWidget);
        tsReCtrl.providerValue = 'turnstile';
        tsReCtrl.hasSiteKeyValue = true;
        tsReCtrl.siteKeyValue = '';
        tsReCtrl.hasTurnstileBoxTarget = true;
        tsReCtrl.turnstileBoxTarget = tsReBox;
        tsReCtrl.hasTokenInputTarget = true;
        tsReCtrl.tokenInputTarget = tsReToken;
        tsReCtrl._disconnected = false;
        let tsInputFired = false;
        tsReToken.dispatchEvent = (ev) => {
            tsReToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        tsReToken.addEventListener('input', () => {
            tsInputFired = true;
            tsReCtrl.disconnect();
        });
        const prevDocCreateTsRe = sandbox.document.createElement;
        sandbox.document.createElement = () => createEl();
        try {
            tsReCtrl.themeValueChanged('dark');
        } finally {
            sandbox.document.createElement = prevDocCreateTsRe;
        }
        assert.equal(tsInputFired, true, 'tsReCtrl input listener must actually fire inside #mountTurnstile()');
        assert.equal(tsReCtrl._disconnected, true);
        assert.equal(tsReToken.value, '');
        assert.equal(tsReRendered, false, '#mountTurnstile() must not render error DOM into a disconnected widget');
        assert.equal(tsReWidget.classList.contains('liveux-captcha--error'), false);

        // #mountTurnstile() post-loadTurnstileScript() #setToken('') re-entrant disconnect() must not call turnstile.render()
        const prevTsLate = sandbox.window.turnstile;
        let lateRenderCalls = 0;
        sandbox.window.turnstile = {
            render: () => { lateRenderCalls += 1; return 'late-wid'; },
            remove: () => {},
            reset: () => {},
        };
        const lateWidget = createEl(['liveux-captcha']);
        const lateBox = createEl();
        const lateToken = createEl();
        lateToken.value = '';
        const lateCtrl = new sandbox.CaptchaController(lateWidget);
        lateCtrl.providerValue = 'turnstile';
        lateCtrl.hasSiteKeyValue = true;
        lateCtrl.siteKeyValue = '1x00000000000000000000AA';
        lateCtrl.hasTurnstileBoxTarget = true;
        lateCtrl.turnstileBoxTarget = lateBox;
        lateCtrl.hasTokenInputTarget = true;
        lateCtrl.tokenInputTarget = lateToken;
        lateCtrl._disconnected = false;
        let lateInputFired = false;
        lateToken.dispatchEvent = (ev) => {
            lateToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        lateToken.addEventListener('input', () => {
            lateInputFired = true;
            lateCtrl.disconnect();
        });
        try {
            lateCtrl.providerValueChanged();
            lateToken.value = 'late-stale';
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(lateInputFired, true, 'Post-load #setToken must trigger late input listener');
            assert.equal(lateRenderCalls, 0, '#mountTurnstile() must not render into a disconnected widget after post-load #setToken');
        } finally {
            sandbox.window.turnstile = prevTsLate;
        }

        // solveAltcha() post-#setToken('', true) re-entrant turbo:before-cache must not fetch or set loading
        const prevFetchRe = sandbox.fetch;
        let reFetchCalls = 0;
        sandbox.fetch = () => {
            reFetchCalls += 1;
            return new Promise(() => {});
        };
        const saWidget = createEl(['liveux-captcha']);
        const saToken = createEl();
        saToken.value = 'expired-tok';
        const saCtrl = new sandbox.CaptchaController(saWidget);
        saCtrl.providerValue = 'altcha';
        saCtrl.modeValue = 'checkbox';
        saCtrl.hasChallengeUrlValue = true;
        saCtrl.challengeUrlValue = '/altcha-challenge';
        saCtrl.hasTokenInputTarget = true;
        saCtrl.tokenInputTarget = saToken;
        saCtrl.connect();
        saToken.value = 'expired-tok';
        saCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 60;
        let saInputFired = false;
        saToken.dispatchEvent = (ev) => {
            saToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        saToken.addEventListener('input', () => {
            saInputFired = true;
            docListeners.get('turbo:before-cache')();
        });
        try {
            assert.equal(await saCtrl.solveAltcha(), false);
            assert.equal(saInputFired, true);
            assert.equal(reFetchCalls, 0, 'solveAltcha() must not fetch after re-entrant turbo:before-cache');
            assert.equal(saWidget.classList.contains('liveux-captcha--loading'), false);
        } finally {
            saCtrl.disconnect();
            sandbox.fetch = prevFetchRe;
        }

        // resetNonceValueChanged() must not re-add error state after re-entrant turbo:before-cache during reset()
        const rnWidget = createEl(['liveux-captcha']);
        const rnMsg = createEl();
        const rnToken = createEl();
        rnToken.value = 'used-tok';
        const rnCtrl = new sandbox.CaptchaController(rnWidget);
        rnCtrl.providerValue = 'altcha';
        rnCtrl.modeValue = 'checkbox';
        rnCtrl.serverErrorValue = 'Bad captcha';
        rnCtrl.hasMessageTarget = true;
        rnCtrl.messageTarget = rnMsg;
        rnCtrl.hasTokenInputTarget = true;
        rnCtrl.tokenInputTarget = rnToken;
        rnCtrl.connect();
        rnToken.value = 'used-tok-2';
        rnToken.dispatchEvent = (ev) => {
            rnToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        rnToken.addEventListener('input', () => docListeners.get('turbo:before-cache')());
        rnCtrl.resetNonceValueChanged('n1');
        assert.equal(rnWidget.classList.contains('liveux-captcha--error'), false);
        assert.equal(rnMsg.textContent, '');
        rnCtrl.disconnect();

        // reset() re-entrant solveAltcha() must preserve loading class, and nested resetNonceValueChanged() must preserve inner clean reset
        const rstWidget = createEl(['liveux-captcha']);
        const rstToken = createEl();
        const rstMsg = createEl();
        const rstCtrl = new sandbox.CaptchaController(rstWidget);
        rstCtrl.providerValue = 'altcha';
        rstCtrl.modeValue = 'checkbox';
        rstCtrl.hasChallengeUrlValue = true;
        rstCtrl.challengeUrlValue = '/altcha-challenge';
        rstCtrl.hasMessageTarget = true;
        rstCtrl.messageTarget = rstMsg;
        rstCtrl.hasTokenInputTarget = true;
        rstCtrl.tokenInputTarget = rstToken;
        rstCtrl.connect();
        const prevFetchRst = sandbox.fetch;
        sandbox.fetch = (_url, init) => new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => reject(new Error('Aborted')), { once: true });
        });
        rstToken.value = 'old-rst';
        rstToken.dispatchEvent = (ev) => {
            rstToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        let rstFired = false;
        rstToken.addEventListener('input', () => {
            if (!rstFired) {
                rstFired = true;
                void rstCtrl.solveAltcha();
            }
        });
        try {
            rstCtrl.reset();
            assert.equal(rstFired, true);
            assert.equal(rstWidget.classList.contains('liveux-captcha--loading'), true, 'reset() must not strip loading class from re-entrant solveAltcha()');
        } finally {
            rstCtrl.disconnect();
            sandbox.fetch = prevFetchRst;
        }

        const nestWidget = createEl(['liveux-captcha']);
        const nestMsg = createEl();
        const nestToken = createEl();
        const nestCtrl = new sandbox.CaptchaController(nestWidget);
        nestCtrl.providerValue = 'altcha';
        nestCtrl.modeValue = 'auto';
        nestCtrl.serverErrorValue = 'Outer err';
        nestCtrl.hasMessageTarget = true;
        nestCtrl.messageTarget = nestMsg;
        nestCtrl.hasTokenInputTarget = true;
        nestCtrl.tokenInputTarget = nestToken;
        nestCtrl.connect();
        nestToken.value = 'outer-tok';
        let nestFired = false;
        nestToken.dispatchEvent = (ev) => {
            nestToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        nestToken.addEventListener('input', () => {
            if (!nestFired) {
                nestFired = true;
                nestCtrl.serverErrorValue = '';
                nestCtrl.resetNonceValueChanged('n2');
            }
        });
        nestCtrl.resetNonceValueChanged('n1');
        assert.equal(nestFired, true);
        assert.equal(nestWidget.classList.contains('liveux-captcha--error'), false, 'Outer resetNonceValueChanged() must not overwrite inner clean reset');
        assert.equal(nestMsg.textContent, '');
        assert.equal(Boolean(nestCtrl._skipResetAutoSolve), false, 'Outer resetNonceValueChanged() must restore _skipResetAutoSolve');
        nestCtrl.disconnect();

        // reset() catch must not orphan a widget remounted re-entrantly inside turnstile.reset()
        const prevTsCatch = sandbox.window.turnstile;
        let orphanRemounted = false;
        sandbox.window.turnstile = {
            render: () => 'w2',
            remove: () => {},
            reset: () => {
                orphanRemounted = true;
                tsOrphanCtrl._widgetId = 'w2';
                tsOrphanCtrl._mountGen = (tsOrphanCtrl._mountGen || 0) + 1;
                throw new Error('reset boom');
            },
        };
        const tsOrphanWidget = createEl(['liveux-captcha']);
        const tsOrphanBox = createEl();
        tsOrphanBox.querySelector = () => null;
        tsOrphanBox.children = [{ tagName: 'IFRAME' }];
        const tsOrphanToken = createEl();
        const tsOrphanCtrl = new sandbox.CaptchaController(tsOrphanWidget);
        tsOrphanCtrl.providerValue = 'turnstile';
        tsOrphanCtrl.hasTurnstileBoxTarget = true;
        tsOrphanCtrl.turnstileBoxTarget = tsOrphanBox;
        tsOrphanCtrl.hasTokenInputTarget = true;
        tsOrphanCtrl.tokenInputTarget = tsOrphanToken;
        tsOrphanCtrl._disconnected = false;
        tsOrphanCtrl._widgetId = 'w1';
        tsOrphanCtrl._mountGen = 1;
        try {
            tsOrphanCtrl.reset();
            assert.equal(orphanRemounted, true);
            assert.equal(tsOrphanCtrl._widgetId, 'w2', 'reset() catch must not clear a re-entrantly mounted widget ID');
        } finally {
            sandbox.window.turnstile = prevTsCatch;
        }

        // Same-ID reuse in re-entrant remount inside turnstile.reset() must keep _widgetId intact,
        // and providerValueChanged() switching to ALTCHA must preserve liveux-captcha--error when serverError fires in turnstile.remove()
        const prevTsReuse = sandbox.window.turnstile;
        sandbox.window.turnstile = {
            render: () => 'w1',
            remove: () => {
                pvErrCtrl.serverErrorValue = 'Server error';
                pvErrCtrl.serverErrorValueChanged('Server error');
            },
            reset: () => {
                tsReuseCtrl._mountGen = (tsReuseCtrl._mountGen || 0) + 1;
                tsReuseCtrl._widgetId = 'w1';
                throw new Error('reset boom');
            },
        };
        const tsReuseWidget = createEl(['liveux-captcha']);
        const tsReuseBox = createEl();
        tsReuseBox.querySelector = () => null;
        tsReuseBox.children = [{ tagName: 'IFRAME' }];
        const tsReuseCtrl = new sandbox.CaptchaController(tsReuseWidget);
        tsReuseCtrl.providerValue = 'turnstile';
        tsReuseCtrl.hasTurnstileBoxTarget = true;
        tsReuseCtrl.turnstileBoxTarget = tsReuseBox;
        tsReuseCtrl._disconnected = false;
        tsReuseCtrl._widgetId = 'w1';
        tsReuseCtrl._mountGen = 1;

        const pvErrWidget = createEl(['liveux-captcha']);
        const pvErrMsg = createEl();
        const pvErrCtrl = new sandbox.CaptchaController(pvErrWidget);
        pvErrCtrl.providerValue = 'altcha';
        pvErrCtrl.modeValue = 'checkbox';
        pvErrCtrl.hasMessageTarget = true;
        pvErrCtrl.messageTarget = pvErrMsg;
        pvErrCtrl._disconnected = false;
        pvErrCtrl._widgetId = 'old-ts';
        try {
            tsReuseCtrl.reset();
            assert.equal(tsReuseCtrl._widgetId, 'w1', 'reset() catch must not null reused widget ID after mountGen changed');
            pvErrCtrl.providerValueChanged();
            assert.equal(pvErrCtrl._hasActiveServerError, true);
            assert.equal(pvErrMsg.textContent, 'Server error');
            assert.equal(pvErrWidget.classList.contains('liveux-captcha--error'), true, 'providerValueChanged() must preserve liveux-captcha--error on active server error');
        } finally {
            sandbox.window.turnstile = prevTsReuse;
        }

        // Transient turnstile.reset() error with no re-entrancy must remove prevWidgetId synchronously before remounting
        const prevTsRm = sandbox.window.turnstile;
        const tsRmCalls = [];
        let widgetIdInsideRemove = 'not-called';
        sandbox.window.turnstile = {
            render: () => {
                tsRmCalls.push('render');
                return 'w-next';
            },
            remove: (id) => {
                widgetIdInsideRemove = tsRmCtrl._widgetId;
                tsRmCalls.push(`remove:${id}`);
            },
            reset: (id) => {
                tsRmCalls.push(`reset:${id}`);
                throw new Error('transient reset error');
            },
        };
        const tsRmWidget = createEl(['liveux-captcha']);
        const tsRmBox = createEl();
        tsRmBox.querySelector = () => null;
        tsRmBox.children = [{ tagName: 'IFRAME' }];
        const tsRmCtrl = new sandbox.CaptchaController(tsRmWidget);
        tsRmCtrl.providerValue = 'turnstile';
        tsRmCtrl.hasSiteKeyValue = true;
        tsRmCtrl.siteKeyValue = '1x00000000000000000000AA';
        tsRmCtrl.hasTurnstileBoxTarget = true;
        tsRmCtrl.turnstileBoxTarget = tsRmBox;
        tsRmCtrl._disconnected = false;
        tsRmCtrl._widgetId = 'w-old';
        tsRmCtrl._mountGen = 1;
        try {
            tsRmCtrl.reset();
            assert.deepEqual(tsRmCalls, ['reset:w-old', 'remove:w-old'], 'reset() catch must call turnstile.remove(prevWidgetId) synchronously before remounting');
            assert.equal(widgetIdInsideRemove, null, 'reset() catch must null _widgetId before calling turnstile.remove(prevWidgetId)');
            assert.equal(tsRmCtrl._widgetId, null);
            await new Promise((r) => setTimeout(r, 0));
            assert.deepEqual(tsRmCalls, ['reset:w-old', 'remove:w-old', 'render']);
            assert.equal(tsRmCtrl._widgetId, 'w-next');
            assert.equal(tsRmCtrl._turnstileFailed, false);
        } finally {
            sandbox.window.turnstile = prevTsRm;
        }

        // #tryRebindExternalForm(false) with expired remote ALTCHA token must not arm focusin synchronously
        const expForm1 = createEl();
        expForm1.tagName = 'FORM';
        expForm1.id = 'exp_f';
        expForm1.setAttribute('id', 'exp_f');
        expForm1.isConnected = true;
        formsById.set('exp_f', expForm1);
        const expWidget = createEl(['liveux-captcha']);
        const expToken = createEl();
        expToken.setAttribute('form', 'exp_f');
        const expPayload = Buffer.from(JSON.stringify({ salt: `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) - 60}&s=1&` })).toString('base64');
        expToken.value = expPayload;
        const expCtrl = new sandbox.CaptchaController(expWidget);
        expCtrl.providerValue = 'altcha';
        expCtrl.modeValue = 'auto';
        expCtrl.hasChallengeUrlValue = true;
        expCtrl.challengeUrlValue = '/altcha-challenge';
        expCtrl.hasTokenInputTarget = true;
        expCtrl.tokenInputTarget = expToken;
        expCtrl.connect();
        expToken.value = expPayload;
        expForm1.isConnected = false;
        const expForm2 = createEl();
        expForm2.tagName = 'FORM';
        expForm2.id = 'exp_f';
        expForm2.setAttribute('id', 'exp_f');
        expForm2.isConnected = true;
        formsById.set('exp_f', expForm2);
        expWidget.listeners.get('turbo:morph-element')({ target: expWidget });
        assert.equal(expCtrl._form, expForm2);
        assert.equal(expForm2.listeners.has('focusin'), false, 'turbo:morph-element with expired remote token must defer form focusin arming');
        assert.equal(docListeners.has('focusin'), false, 'turbo:morph-element with expired remote token must defer document focusin arming');
        await Promise.resolve();
        assert.equal(expForm2.listeners.has('focusin'), true, 'turbo:morph-element microtask must arm form focusin');
        assert.equal(docListeners.has('focusin'), true, 'turbo:morph-element microtask must arm document focusin');
        assert.equal(expToken.value, '');
        expCtrl.disconnect();
        formsById.delete('pv_f');
        formsById.delete('exp_f');
    }

    // modeValueChanged('auto') must preserve active server errors instead of wiping them with solveAltcha()
    {
        const mvWidget = createEl(['liveux-captcha', 'liveux-captcha--mode-checkbox']);
        const mvMsg = createEl();
        const mvToken = createEl();
        const mvCtrl = new sandbox.CaptchaController(mvWidget);
        mvCtrl.providerValue = 'altcha';
        mvCtrl.modeValue = 'checkbox';
        mvCtrl.hasServerErrorValue = true;
        mvCtrl.serverErrorValue = 'Server validation failed';
        mvCtrl.hasMessageTarget = true;
        mvCtrl.messageTarget = mvMsg;
        mvCtrl.hasTokenInputTarget = true;
        mvCtrl.tokenInputTarget = mvToken;
        mvCtrl.connect();
        assert.equal(mvCtrl._hasActiveServerError, true);
        assert.equal(mvWidget.classList.contains('liveux-captcha--error'), true);
        mvCtrl.modeValue = 'auto';
        mvCtrl.modeValueChanged('auto');
        assert.equal(mvCtrl._hasActiveServerError, true, 'modeValueChanged(auto) must preserve _hasActiveServerError');
        assert.equal(mvWidget.classList.contains('liveux-captcha--error'), true, 'modeValueChanged(auto) must preserve liveux-captcha--error');
        assert.equal(mvMsg.textContent, 'Server validation failed');
        assert.equal(mvCtrl._solvePromise, null, 'modeValueChanged(auto) must not start solveAltcha() while server error is active');
        mvCtrl.disconnect();
    }

    // #setToken() must skip change event (and not throw) if input listener removes tokenInputTarget or calls reset()
    {
        const stWidget = createEl(['liveux-captcha']);
        const stToken = createEl();
        const stEvents = [];
        stToken.dispatchEvent = (ev) => {
            stEvents.push(`${ev.type}:${stToken.value}`);
            stToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        const stCtrl = new sandbox.CaptchaController(stWidget);
        stCtrl.providerValue = 'altcha';
        stCtrl.modeValue = 'checkbox';
        stCtrl.hasTokenInputTarget = true;
        stCtrl.tokenInputTarget = stToken;
        stCtrl.connect();
        let triggeredReset = false;
        stToken.addEventListener('input', () => {
            if (!triggeredReset) {
                triggeredReset = true;
                stCtrl.reset();
            }
        });
        stCtrl.resetNonceValueChanged('x'); // ensures clean setup
        stEvents.length = 0;
        triggeredReset = false;
        const setTokenViaCallback = () => {
            const prevTsSt = sandbox.window.turnstile;
            let capturedOpts = null;
            sandbox.window.turnstile = {
                render: (_b, opts) => { capturedOpts = opts; return 'st-w'; },
                remove: () => {},
                reset: () => {},
            };
            stCtrl.providerValue = 'turnstile';
            stCtrl.hasSiteKeyValue = true;
            stCtrl.siteKeyValue = '1x00000000000000000000AA';
            stCtrl.hasTurnstileBoxTarget = true;
            stCtrl.turnstileBoxTarget = createEl();
            return { prevTsSt, getOpts: () => capturedOpts };
        };
        const tsSetup = setTokenViaCallback();
        try {
            stCtrl.providerValueChanged();
            await new Promise((r) => setTimeout(r, 0));
            stEvents.length = 0;
            triggeredReset = false;
            tsSetup.getOpts().callback('tok-1');
            assert.deepEqual(stEvents, ['input:tok-1', 'input:', 'change:'], '#setToken() must not emit stale duplicate change event after re-entrant reset()');

            // Removing tokenInputTarget inside input listener must not throw Missing target element
            stEvents.length = 0;
            const stDropCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
            const stDropToken = createEl();
            Object.defineProperty(stDropCtrl, 'tokenInputTarget', {
                get() {
                    if (!stDropCtrl.hasTokenInputTarget) {
                        throw new Error('Missing target element "tokenInput" for "liveux--captcha" controller');
                    }
                    return stDropToken;
                },
                configurable: true,
            });
            stDropCtrl.providerValue = 'altcha';
            stDropCtrl.modeValue = 'checkbox';
            stDropCtrl.hasTokenInputTarget = true;
            stDropCtrl.connect();
            stDropToken.value = 'old';
            stDropToken.dispatchEvent = (ev) => {
                stEvents.push(ev.type);
                stDropToken.listeners.get(ev.type)?.(ev);
                return true;
            };
            stDropToken.addEventListener('input', () => {
                stDropCtrl.hasTokenInputTarget = false;
            });
            try {
                stDropCtrl.reset();
                assert.deepEqual(stEvents, ['input'], '#setToken() must skip change when tokenInputTarget is removed in input listener');
            } finally {
                stDropCtrl.disconnect();
            }
        } finally {
            sandbox.window.turnstile = tsSetup.prevTsSt;
            stCtrl.disconnect();
        }
    }

    // _onFormSubmit() must re-check provider/disabled after clearing an expired ALTCHA token
    {
        const fsForm = createEl();
        fsForm.tagName = 'FORM';
        fsForm.isConnected = true;
        const fsWidget = createEl(['liveux-captcha']);
        const fsToken = createEl();
        fsToken.form = fsForm;
        const fsCtrl = new sandbox.CaptchaController(fsWidget);
        fsCtrl.providerValue = 'altcha';
        fsCtrl.modeValue = 'checkbox';
        fsCtrl.hasChallengeUrlValue = true;
        fsCtrl.challengeUrlValue = '/altcha-challenge';
        fsCtrl.hasTokenInputTarget = true;
        fsCtrl.tokenInputTarget = fsToken;
        fsCtrl.connect();
        fsToken.value = 'expired-submit-tok';
        fsCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 60;
        let switchedToDisabled = false;
        fsToken.dispatchEvent = (ev) => {
            fsToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        fsToken.addEventListener('input', () => {
            if (!switchedToDisabled) {
                switchedToDisabled = true;
                fsCtrl.providerValue = 'disabled';
                fsCtrl.providerValueChanged();
            }
        });
        let prevented = false;
        let stopped = false;
        fsForm.listeners.get('submit')({
            defaultPrevented: false,
            preventDefault() { prevented = true; this.defaultPrevented = true; },
            stopImmediatePropagation() { stopped = true; },
        });
        assert.equal(switchedToDisabled, true);
        assert.equal(prevented, false, '_onFormSubmit() must not block submission when re-entrant input listener disables provider');
        assert.equal(stopped, false);
        assert.equal(fsWidget.classList.contains('liveux-captcha--error'), false);
        fsCtrl.disconnect();

        // Same-value re-entrant reset() inside expired-token #setToken('', true) must not emit duplicate change
        const dupForm = createEl();
        dupForm.tagName = 'FORM';
        dupForm.isConnected = true;
        const dupWidget = createEl(['liveux-captcha']);
        const dupToken = createEl();
        dupToken.form = dupForm;
        const dupEvents = [];
        const dupCtrl = new sandbox.CaptchaController(dupWidget);
        dupCtrl.providerValue = 'altcha';
        dupCtrl.modeValue = 'checkbox';
        dupCtrl.hasChallengeUrlValue = true;
        dupCtrl.challengeUrlValue = '/altcha-challenge';
        dupCtrl.hasTokenInputTarget = true;
        dupCtrl.tokenInputTarget = dupToken;
        dupCtrl.connect();
        dupToken.value = 'expired-dup-tok';
        dupCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 60;
        let dupResetDone = false;
        dupToken.dispatchEvent = (ev) => {
            dupEvents.push(`${ev.type}:${dupToken.value}`);
            dupToken.listeners.get(ev.type)?.(ev);
            return true;
        };
        dupToken.addEventListener('input', () => {
            if (!dupResetDone) {
                dupResetDone = true;
                dupCtrl.reset();
            }
        });
        try {
            dupForm.listeners.get('submit')({
                defaultPrevented: false,
                preventDefault() { this.defaultPrevented = true; },
                stopImmediatePropagation() {},
            });
            assert.deepEqual(dupEvents, ['input:', 'input:', 'change:'], '#setToken() must not emit duplicate change on same-value re-entrant reset()');
        } finally {
            dupCtrl.disconnect();
        }

        // #setToken() must skip change after re-entrant turbo:before-cache or synchronous disconnect()+connect()
        const cacheTok = createEl();
        const cacheEvents = [];
        const cacheCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
        cacheCtrl.providerValue = 'altcha';
        cacheCtrl.modeValue = 'checkbox';
        cacheCtrl.hasTokenInputTarget = true;
        cacheCtrl.tokenInputTarget = cacheTok;
        cacheCtrl.connect();
        cacheTok.value = 'abc';
        cacheTok.dispatchEvent = (ev) => {
            cacheEvents.push(`${ev.type}:${cacheTok.value}`);
            cacheTok.listeners.get(ev.type)?.(ev);
            return true;
        };
        cacheTok.addEventListener('input', () => {
            docListeners.get('turbo:before-cache')();
        });
        try {
            cacheCtrl.reset();
            assert.equal(cacheCtrl._cachedForTurbo, true);
            assert.deepEqual(cacheEvents, ['input:'], '#setToken() must skip change after re-entrant turbo:before-cache');
        } finally {
            cacheCtrl.disconnect();
        }

        const reconnTok = createEl();
        const reconnEvents = [];
        const reconnCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
        reconnCtrl.providerValue = 'altcha';
        reconnCtrl.modeValue = 'checkbox';
        reconnCtrl.hasTokenInputTarget = true;
        reconnCtrl.tokenInputTarget = reconnTok;
        reconnCtrl.connect();
        reconnTok.value = 'abc';
        reconnTok.dispatchEvent = (ev) => {
            reconnEvents.push(`${ev.type}:${reconnTok.value}`);
            reconnTok.listeners.get(ev.type)?.(ev);
            return true;
        };
        let reconnDone = false;
        reconnTok.addEventListener('input', () => {
            if (!reconnDone) {
                reconnDone = true;
                reconnCtrl.disconnect();
                reconnCtrl.connect();
            }
        });
        try {
            reconnCtrl.reset();
            assert.equal(reconnDone, true);
            assert.deepEqual(reconnEvents, ['input:'], '#setToken() must skip change after synchronous disconnect()+connect()');
        } finally {
            reconnCtrl.disconnect();
        }
    }

    // index.html Turnstile playground must reserve compact height via data-liveux--captcha-turnstile-size-value
    assert.match(pgHtml, /root\.setAttribute\('data-liveux--captcha-turnstile-size-value',\s*state\.tsSize\);/);

    // Regression: LiveComponent render:finished preserves active serverErrorValue without auto-solving ALTCHA,
    // _onReset guards _cachedForTurbo and external formAttr containers, pre-connect theme/mode sync cleanly on clobbered forms,
    // and Turnstile teardown paths null _widgetId before turnstile.remove()
    {
        // 1. _onLiveRenderFinished preserves serverErrorValue across cleared-token resets and repeated identical server errors
        let liveSolveCalls = 0;
        const liveForm = createEl();
        liveForm.tagName = 'FORM';
        liveForm.isConnected = true;
        const liveWidget = createEl(['liveux-captcha', 'liveux-captcha--mode-auto']);
        const liveToken = createEl();
        liveToken.form = liveForm;
        liveToken.dataset.model = 'norender|captchaToken';
        liveToken.setAttribute('data-model', 'norender|captchaToken');
        const liveMsg = createEl();
        liveMsg.hidden = true;
        const liveRoot = createEl();
        liveRoot.setAttribute('data-controller', 'live');
        const liveCallbacks = new Map();
        liveRoot.__component = {
            on: (name, cb) => liveCallbacks.set(name, cb),
            off: (name) => liveCallbacks.delete(name),
            getData: () => '',
        };
        liveWidget.closest = (sel) => {
            if (sel === 'form') {
                return liveForm;
            }
            if (sel === '[data-controller~="live"]') {
                return liveRoot;
            }
            return null;
        };

        const liveCtrl = new sandbox.CaptchaController(liveWidget);
        liveCtrl.providerValue = 'altcha';
        liveCtrl.hasModeValue = true;
        liveCtrl.modeValue = 'auto';
        liveCtrl.hasChallengeUrlValue = true;
        liveCtrl.challengeUrlValue = '/altcha-challenge';
        liveCtrl.hasTokenInputTarget = true;
        liveCtrl.tokenInputTarget = liveToken;
        liveCtrl.hasMessageTarget = true;
        liveCtrl.messageTarget = liveMsg;
        liveCtrl.hasServerErrorValue = true;
        liveCtrl.serverErrorValue = '';
        liveCtrl.solveAltcha = async () => {
            liveSolveCalls += 1;
            return true;
        };
        liveCtrl.connect();

        // Simulate solved state followed by LiveAction clearing token and setting serverError without resetNonce
        liveToken.value = '';
        liveCtrl._lastSolvedToken = 'previously-solved-tok';
        liveWidget.classList.add('liveux-captcha--verified');
        liveCtrl.serverErrorValue = 'Security verification is invalid or expired.';
        liveCtrl.serverErrorValueChanged(liveCtrl.serverErrorValue);
        liveCallbacks.get('render:finished')();
        await new Promise((r) => queueMicrotask(r));

        assert.equal(liveSolveCalls, 0, '_onLiveRenderFinished reset must not auto-solve ALTCHA while serverErrorValue is active');
        assert.equal(liveCtrl._hasActiveServerError, true);
        assert.equal(liveWidget.classList.contains('liveux-captcha--error'), true);
        assert.equal(liveMsg.textContent, 'Security verification is invalid or expired.');
        assert.equal(liveMsg.hidden, false);
        assert.equal(typeof liveForm.listeners.get('focusin'), 'function', 'focusin must remain armed for next user interaction');

        // Simulate repeated identical serverError string after client-side reset cleared _hasActiveServerError without changing attribute
        liveCtrl.reset();
        assert.equal(liveCtrl._hasActiveServerError, false);
        liveSolveCalls = 0;
        liveCtrl._solvePromise = null;
        liveCallbacks.get('render:finished')();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(liveCtrl._hasActiveServerError, true, 'Identical morphed serverErrorValue must still restore error banner');
        assert.equal(liveWidget.classList.contains('liveux-captcha--error'), true);
        assert.equal(liveMsg.textContent, 'Security verification is invalid or expired.');
        liveCtrl.disconnect();

        // 2. _onReset ignores events while _cachedForTurbo is true and matches containers wrapping external formAttr targets
        const extWrapper = createEl();
        const extTargetForm = createEl();
        extTargetForm.tagName = 'FORM';
        extTargetForm.id = 'ext_checkout_form';
        extTargetForm.setAttribute('id', 'ext_checkout_form');
        extTargetForm.parentElement = extWrapper;
        extWrapper.contains = (node) => node === extWrapper || node === extTargetForm;

        const prevGetById = sandbox.document.getElementById;
        sandbox.document.getElementById = (id) => (id === 'ext_checkout_form' ? extTargetForm : null);
        try {
            const extWidget = createEl(['liveux-captcha']);
            const extTok = createEl();
            extTok.setAttribute('form', 'ext_checkout_form');
            extTok.form = extTargetForm;
            const extCtrl = new sandbox.CaptchaController(extWidget);
            extCtrl.providerValue = 'altcha';
            extCtrl.formValue = 'checkout';
            extCtrl.hasTokenInputTarget = true;
            extCtrl.tokenInputTarget = extTok;
            extCtrl.connect();

            extTok.value = 'active-ext-tok';
            let resetCount = 0;
            const origReset = extCtrl.reset.bind(extCtrl);
            extCtrl.reset = () => {
                resetCount += 1;
                origReset();
            };

            // Scoped reset on wrapper containing this._form (widget outside wrapper) must trigger reset
            winListeners.get('liveux:captcha:reset')({ target: extWrapper, composedPath: () => [extWrapper] });
            assert.equal(resetCount, 1, '_onReset must match ancestor containers wrapping external formAttr targets');

            // Trimmed detail.form match
            winListeners.get('liveux:captcha:reset')({ detail: { form: ' checkout ' } });
            assert.equal(resetCount, 2);

            // While _cachedForTurbo is active, liveux:captcha:reset must be ignored
            docListeners.get('turbo:before-cache')();
            assert.equal(extCtrl._cachedForTurbo, true);
            winListeners.get('liveux:captcha:reset')({});
            assert.equal(resetCount, 2, '_onReset must not run while _cachedForTurbo is true');
            assert.equal(extCtrl._cachedForTurbo, true);
            extCtrl.disconnect();
        } finally {
            sandbox.document.getElementById = prevGetById;
        }

        // 3. Pre-connect themeValue & modeValue sync on connect(), and DOM-clobbered <form> controller element does not throw
        const preSyncEl = createEl(['liveux-captcha', 'liveux-captcha--mode-checkbox']);
        const preSyncCtrl = new sandbox.CaptchaController(preSyncEl);
        preSyncCtrl.providerValue = 'disabled';
        preSyncCtrl.hasThemeValue = true;
        preSyncCtrl.themeValue = 'dark';
        preSyncCtrl.hasModeValue = true;
        preSyncCtrl.modeValue = 'invisible';
        // Stimulus invokes *ValueChanged before connect() while _disconnected is undefined
        preSyncCtrl.themeValueChanged('dark');
        preSyncCtrl.modeValueChanged('invisible');
        preSyncCtrl.connect();
        assert.equal(preSyncEl.getAttribute('data-liveux-theme'), 'dark');
        assert.equal(preSyncEl.dataset.liveuxTheme, 'dark');
        assert.equal(preSyncEl.classList.contains('liveux-captcha--mode-invisible'), true);
        assert.equal(preSyncEl.classList.contains('liveux-captcha--mode-checkbox'), false);
        preSyncCtrl.disconnect();

        const clobberedHost = createEl();
        clobberedHost.dataset = { nodeType: 1 };
        clobberedHost.classList = { nodeType: 1, contains: () => { throw new TypeError('Clobbered Node.contains'); } };
        const clobberedCtrl = new sandbox.CaptchaController(clobberedHost);
        clobberedCtrl.providerValue = 'disabled';
        clobberedCtrl.hasThemeValue = true;
        clobberedCtrl.themeValue = 'light';
        clobberedCtrl.hasModeValue = true;
        clobberedCtrl.modeValue = 'compact';
        clobberedCtrl.connect();
        assert.doesNotThrow(() => {
            clobberedCtrl.themeValueChanged('dark');
            clobberedCtrl.modeValueChanged('auto');
        });
        assert.equal(clobberedHost.getAttribute('data-liveux-theme'), 'dark');
        clobberedCtrl.disconnect();

        // 4. Re-entrant turnstile.remove() in disconnect() / #resetForCache() / _onTurboResume() never double-removes the same widget ID
        const prevTurnstile = sandbox.window.turnstile;
        const removedIds = [];
        try {
            const reTsEl = createEl(['liveux-captcha']);
            const reTsBox = createEl();
            const reTsCtrl = new sandbox.CaptchaController(reTsEl);
            reTsCtrl.providerValue = 'turnstile';
            reTsCtrl.hasSiteKeyValue = true;
            reTsCtrl.siteKeyValue = '1x00000000000000000000AA';
            reTsCtrl.hasTurnstileBoxTarget = true;
            reTsCtrl.turnstileBoxTarget = reTsBox;
            sandbox.window.turnstile = {
                render: () => 'wid-reentrant-1',
                remove: (id) => {
                    removedIds.push(id);
                    if (removedIds.length === 1) {
                        reTsCtrl.disconnect();
                    }
                },
            };
            reTsCtrl.connect();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(reTsCtrl._widgetId, 'wid-reentrant-1');
            docListeners.get('turbo:before-cache')();
            assert.deepEqual(removedIds, ['wid-reentrant-1'], 'Re-entrant disconnect() inside turnstile.remove() must not double-remove wid-reentrant-1');
            assert.equal(reTsCtrl._widgetId, null);
        } finally {
            sandbox.window.turnstile = prevTurnstile;
        }

        // 5. formValueChanged() clears solved tokens and remounts Turnstile with the updated action
        const prevTsForForm = sandbox.window.turnstile;
        const renderedActions = [];
        try {
            const formSwitchEl = createEl(['liveux-captcha']);
            const formSwitchBox = createEl();
            const formSwitchTok = createEl();
            const formSwitchCtrl = new sandbox.CaptchaController(formSwitchEl);
            formSwitchCtrl.providerValue = 'turnstile';
            formSwitchCtrl.formValue = 'login';
            formSwitchCtrl.hasSiteKeyValue = true;
            formSwitchCtrl.siteKeyValue = '1x00000000000000000000AA';
            formSwitchCtrl.hasTurnstileBoxTarget = true;
            formSwitchCtrl.turnstileBoxTarget = formSwitchBox;
            formSwitchCtrl.hasTokenInputTarget = true;
            formSwitchCtrl.tokenInputTarget = formSwitchTok;
            sandbox.window.turnstile = {
                render: (_el, opts) => {
                    renderedActions.push(opts.action);
                    opts.callback('tok-' + opts.action);
                    return 'wid-' + opts.action;
                },
                remove: () => {},
            };
            formSwitchCtrl.connect();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(formSwitchTok.value, 'tok-login');
            formSwitchCtrl.formValue = 'register';
            formSwitchCtrl.formValueChanged('register', 'login');
            await new Promise((r) => setTimeout(r, 0));
            assert.deepEqual(renderedActions, ['login', 'register']);
            assert.equal(formSwitchTok.value, 'tok-register');
            formSwitchCtrl.disconnect();
        } finally {
            sandbox.window.turnstile = prevTsForForm;
        }

        // 6. _onLiveRenderFinished restores data-liveux-theme-override, resolves data-model="norender|*" via tokenInput.name, validates ALTCHA expiry, and syncs verified ARIA
        const starLiveCallbacks = new Map();
        const starStore = new Map();
        const starLiveRoot = createEl();
        starLiveRoot.setAttribute('data-controller', 'live');
        starLiveRoot.__component = {
            on: (name, cb) => starLiveCallbacks.set(name, cb),
            off: (name) => starLiveCallbacks.delete(name),
            valueStore: {
                has: (k) => starStore.has(k),
                get: (k) => starStore.get(k),
            },
        };
        const starWidget = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
        starWidget.closest = (sel) => (sel === '[data-controller~="live"]' ? starLiveRoot : null);
        const starTok = createEl();
        starTok.name = 'captchaToken';
        starTok.dataset.model = 'norender|*';
        starTok.setAttribute('data-model', 'norender|*');
        const starBtn = createEl();
        starBtn.setAttribute('aria-pressed', 'false');
        const starLabel = createEl();
        const starStatus = createEl();

        const starCtrl = new sandbox.CaptchaController(starWidget);
        starCtrl.providerValue = 'altcha';
        starCtrl.hasThemeValue = true;
        starCtrl.themeValue = 'dark';
        starCtrl.hasChallengeUrlValue = true;
        starCtrl.challengeUrlValue = '/altcha-challenge';
        starCtrl.hasTokenInputTarget = true;
        starCtrl.tokenInputTarget = starTok;
        starCtrl.hasAltchaButtonTarget = true;
        starCtrl.altchaButtonTarget = starBtn;
        starCtrl.hasAltchaLabelTarget = true;
        starCtrl.altchaLabelTarget = starLabel;
        starCtrl.hasAltchaStatusTarget = true;
        starCtrl.altchaStatusTarget = starStatus;
        starCtrl.labelIdleValue = 'Idle';
        starCtrl.statusIdleValue = 'Click';
        starCtrl.labelVerifiedValue = 'Verified';
        starCtrl.statusVerifiedValue = 'Done';
        starCtrl.connect();
        try {
        // Fresh ALTCHA token in valueStore under 'captchaToken' via data-model="norender|*" must restore verified UI & expiry timer when matching _lastSolvedToken
        const freshExp = Math.floor(Date.now() / 1000) + 120;
        const freshAltchaPayload = btoa(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'a'.repeat(64),
            number: 1,
            salt: `0123456789abcdef01234567?expires=${freshExp}&s=1&`,
            signature: 'b'.repeat(64),
        }));
        starStore.set('captchaToken', freshAltchaPayload);
        starCtrl._lastSolvedToken = freshAltchaPayload;
        starTok.value = '';
        starWidget.removeAttribute('data-liveux-theme-override');
        starLiveCallbacks.get('render:finished')();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(starTok.value, freshAltchaPayload, 'data-model="norender|*" must resolve to tokenInputTarget.name');
        assert.equal(starBtn.getAttribute('aria-pressed'), 'true', 'Restored ALTCHA token must update verified button ARIA');
        assert.equal(starLabel.textContent, 'Verified');
        assert.equal(starCtrl._tokenExpiresAt, freshExp, 'Restored ALTCHA token must schedule _tokenExpiresAt');

        // Dynamic locale / labelVerifiedValue update refreshes <div data-live-ignore> ALTCHA text
        starCtrl.labelVerifiedValue = 'Doğrulandı';
        starCtrl.statusVerifiedValue = 'Tamamlandı';
        starCtrl.localeValue = 'tr';
        starCtrl.localeValueChanged();
        starCtrl.labelVerifiedValueChanged();
        starCtrl.statusVerifiedValueChanged();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(starLabel.textContent, 'Doğrulandı');
        assert.equal(starStatus.textContent, 'Tamamlandı');

        // Forged ALTCHA token in valueStore that does NOT match _lastSolvedToken must be rejected on render:finished
        const forgedPayload = btoa(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'c'.repeat(64),
            number: 2,
            salt: `fedcba9876543210fedcba98?expires=${freshExp}&s=1&`,
            signature: 'd'.repeat(64),
        }));
        starStore.set('captchaToken', forgedPayload);
        starTok.value = '';
        starCtrl._tokenExpiresAt = null;
        starLiveCallbacks.get('render:finished')();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(starTok.value, '', 'Forged valueStore ALTCHA token must not be adopted on render:finished');

        // Expired ALTCHA token in valueStore must NOT be resurrected on remount/render:finished
        const expiredPayload = btoa(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'a'.repeat(64),
            number: 1,
            salt: `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) - 30}&s=1&`,
            signature: 'b'.repeat(64),
        }));
        starStore.set('captchaToken', expiredPayload);
        starTok.value = '';
        starCtrl._tokenExpiresAt = null;
        starCtrl._lastSolvedToken = '';
        starLiveCallbacks.get('render:finished')();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(starTok.value, '', 'Expired valueStore ALTCHA token must not be resurrected');
        assert.equal(starWidget.classList.contains('liveux-captcha--verified'), false);
        } finally {
            starCtrl.disconnect();
        }

        // 7. Clicking a formnovalidate or data-liveux-captcha-skip submit button cancels an in-flight _pendingAutoSubmit
        let autoSubRequests = 0;
        let resolveSlowSolve = null;
        const skipAutoForm = createEl();
        skipAutoForm.tagName = 'FORM';
        skipAutoForm.isConnected = true;
        skipAutoForm.requestSubmit = () => {
            autoSubRequests += 1;
        };
        const skipAutoTok = createEl();
        skipAutoTok.form = skipAutoForm;
        const skipAutoCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
        skipAutoCtrl.providerValue = 'altcha';
        skipAutoCtrl.hasModeValue = true;
        skipAutoCtrl.modeValue = 'invisible';
        skipAutoCtrl.hasTokenInputTarget = true;
        skipAutoCtrl.tokenInputTarget = skipAutoTok;
        skipAutoCtrl.solveAltcha = () => new Promise((res) => {
            resolveSlowSolve = res;
        });
        skipAutoCtrl.connect();

        // Trigger initial auto-submit (blocked while slow solve is in flight)
        const forwardBtn = createEl();
        forwardBtn.type = 'submit';
        forwardBtn.isConnected = true;
        forwardBtn.form = skipAutoForm;
        skipAutoForm.listeners.get('submit')({
            submitter: forwardBtn,
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        });
        assert.equal(skipAutoCtrl._pendingAutoSubmit, true);

        // Click a formnovalidate "Previous" button while solveAltcha is still in flight
        const backBtn = createEl();
        backBtn.type = 'submit';
        backBtn.formNoValidate = true;
        backBtn.setAttribute('formnovalidate', '');
        skipAutoForm.listeners.get('submit')({
            submitter: backBtn,
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        });
        assert.equal(skipAutoCtrl._pendingAutoSubmit, false, 'formnovalidate submitter must cancel pending auto-submit');

        resolveSlowSolve(true);
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(autoSubRequests, 0, 'Cancelled forward auto-submit must not fire requestSubmit when slow solve settles');
        skipAutoCtrl.disconnect();

        // 7b. A second submit button clicked while the solve is in flight becomes the submitter of the deferred requestSubmit()
        const multiSubmitters = [];
        let resolveMultiSolve = null;
        const multiForm = createEl();
        multiForm.tagName = 'FORM';
        multiForm.isConnected = true;
        multiForm.requestSubmit = (btn) => {
            multiSubmitters.push(btn);
        };
        const multiTok = createEl();
        multiTok.form = multiForm;
        const multiCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
        try {
            multiCtrl.providerValue = 'altcha';
            multiCtrl.hasModeValue = true;
            multiCtrl.modeValue = 'invisible';
            multiCtrl.hasTokenInputTarget = true;
            multiCtrl.tokenInputTarget = multiTok;
            multiCtrl.solveAltcha = () => new Promise((res) => {
                resolveMultiSolve = res;
            });
            multiCtrl.connect();
            const makeSubmitBtn = (value) => {
                const btn = createEl();
                btn.type = 'submit';
                btn.value = value;
                btn.isConnected = true;
                btn.form = multiForm;
                return btn;
            };
            const draftBtn = makeSubmitBtn('draft');
            const publishBtn = makeSubmitBtn('publish');
            for (const btn of [draftBtn, publishBtn]) {
                multiForm.listeners.get('submit')({
                    submitter: btn,
                    defaultPrevented: false,
                    preventDefault() { this.defaultPrevented = true; },
                    stopImmediatePropagation() {},
                });
            }
            resolveMultiSolve(true);
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(multiSubmitters.length, 1, 'Only one deferred requestSubmit() may run');
            assert.equal(multiSubmitters[0], publishBtn, 'The last clicked submit button must be used for the deferred submit');
        } finally {
            multiCtrl.disconnect();
        }

        // 8. formValueChanged() rewrites challengeUrl ?form= parameter, invalidates old-scope inline challenges, and handles challengeValueChanged ordering
        const fetchedChallengeUrls = [];
        const prevFetchForForm = sandbox.fetch;
        try {
            const dynSalt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 120}&s=1&`;
            const dynChallengeObj = {
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(dynSalt + '0').digest('hex'),
                maxnumber: 10,
                salt: dynSalt,
                signature: 'c'.repeat(64),
            };
            sandbox.fetch = async (url) => {
                fetchedChallengeUrls.push(String(url));
                return {
                    ok: true,
                    headers: { get: (k) => (k === 'content-type' ? 'application/json' : null) },
                    text: async () => JSON.stringify(dynChallengeObj),
                };
            };
            const dynUrlEl = createEl(['liveux-captcha']);
            const dynUrlTok = createEl();
            const dynUrlCtrl = new sandbox.CaptchaController(dynUrlEl);
            dynUrlCtrl.providerValue = 'altcha';
            dynUrlCtrl.formValue = 'login';
            dynUrlCtrl.hasChallengeUrlValue = true;
            dynUrlCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
            dynUrlCtrl.hasChallengeValue = true;
            dynUrlCtrl.challengeValue = JSON.stringify(dynChallengeObj);
            dynUrlCtrl.hasTokenInputTarget = true;
            dynUrlCtrl.tokenInputTarget = dynUrlTok;
            dynUrlCtrl.connect();

            // Switching formValue to 'register' invalidates login's inline challenge and fetches ?form=register
            dynUrlCtrl.formValue = 'register';
            dynUrlCtrl.formValueChanged('register', 'login');
            assert.equal(await dynUrlCtrl.solveAltcha(), true);
            assert.deepEqual(fetchedChallengeUrls, ['/_captcha/altcha-challenge?form=register']);
            dynUrlCtrl.disconnect();

            // Inline-only widget refuses to reuse old form's HMAC-scoped inline challenge until challengeValue updates
            const inlineOnlyEl = createEl(['liveux-captcha']);
            const inlineOnlyTok = createEl();
            const inlineOnlyCtrl = new sandbox.CaptchaController(inlineOnlyEl);
            inlineOnlyCtrl.providerValue = 'altcha';
            inlineOnlyCtrl.formValue = 'login';
            inlineOnlyCtrl.hasChallengeUrlValue = false;
            inlineOnlyCtrl.hasChallengeValue = true;
            inlineOnlyCtrl.challengeValue = JSON.stringify(dynChallengeObj);
            inlineOnlyCtrl.hasTokenInputTarget = true;
            inlineOnlyCtrl.tokenInputTarget = inlineOnlyTok;
            inlineOnlyCtrl.connect();

            inlineOnlyCtrl.formValue = 'register';
            inlineOnlyCtrl.formValueChanged('register', 'login');
            assert.equal(inlineOnlyCtrl._inlineChallengeExpired, true);
            assert.equal(await inlineOnlyCtrl.solveAltcha(), false, 'Inline-only widget must not solve stale login challenge for register');
            inlineOnlyCtrl.disconnect();
        } finally {
            sandbox.fetch = prevFetchForForm;
        }

        // 9. providerValueChanged() flushes LiveComponent valueStore via #setToken('', true) and _onLiveRenderFinished rejects cross-provider / disabled tokens
        const crossStore = new Map([['captchaToken', 'stale-altcha-tok']]);
        const crossHooks = new Map();
        const crossLiveRoot = createEl();
        crossLiveRoot.setAttribute('data-controller', 'live');
        crossLiveRoot.__component = {
            on: (name, cb) => crossHooks.set(name, cb),
            off: (name) => crossHooks.delete(name),
            valueStore: {
                has: (k) => crossStore.has(k),
                get: (k) => crossStore.get(k),
            },
        };
        const crossWidget = createEl(['liveux-captcha']);
        crossWidget.closest = (sel) => (sel === '[data-controller~="live"]' ? crossLiveRoot : null);
        const crossTok = createEl();
        crossTok.name = 'captchaToken';
        crossTok.dataset.model = 'norender|captchaToken';
        crossTok.setAttribute('data-model', 'norender|captchaToken');
        crossTok.addEventListener('input', () => {
            crossStore.set('captchaToken', crossTok.value);
        });
        crossTok.dispatchEvent = (ev) => {
            crossTok.listeners.get(ev.type)?.(ev);
            return true;
        };
        const crossCtrl = new sandbox.CaptchaController(crossWidget);
        crossCtrl.providerValue = 'altcha';
        crossCtrl.hasTokenInputTarget = true;
        crossCtrl.tokenInputTarget = crossTok;
        crossCtrl.connect();

        // Idiomorph resets crossTok.value = '' before providerValueChanged('disabled') runs
        crossTok.value = '';
        crossCtrl.providerValue = 'disabled';
        crossCtrl.providerValueChanged();
        assert.equal(crossStore.get('captchaToken'), '', 'providerValueChanged must notify LiveComponent valueStore even when DOM input value is already empty');

        // Even if valueStore holds a non-empty token while provider is disabled, render:finished must NOT resurrect it
        crossStore.set('captchaToken', 'ghost-tok');
        crossHooks.get('render:finished')();
        await new Promise((r) => queueMicrotask(r));
        assert.equal(crossTok.value, '', 'Disabled provider must never resurrect a stale token from valueStore');
        assert.equal(crossWidget.classList.contains('liveux-captcha--verified'), false);
        crossCtrl.disconnect();

        // 10. In-place Turbo 8 morph adding data-model="*" onto an already-connected <form> syncs dataset.model and remounts Turnstile with response-field: false
        const prevTsMorph = sandbox.window.turnstile;
        const morphRenderOpts = [];
        try {
            const morphLiveRoot = createEl();
            morphLiveRoot.setAttribute('data-controller', 'live');
            const morphForm = createEl();
            morphForm.tagName = 'FORM';
            morphForm.isConnected = true;
            morphForm.parentElement = morphLiveRoot;
            const morphTsWidget = createEl(['liveux-captcha']);
            morphTsWidget.parentElement = morphForm;
            morphTsWidget.closest = (sel) => {
                if (sel === 'form') return morphForm;
                if (sel === '[data-controller~="live"]') return morphLiveRoot;
                return null;
            };
            const morphTsBox = createEl();
            const morphTsChild = createEl();
            morphTsBox.children = [morphTsChild];
            morphTsBox.replaceChildren = () => {
                morphTsBox.children = [];
            };
            const morphTsTok = createEl();
            morphTsTok.name = 'contact[captcha]';
            morphTsTok.form = morphForm;
            morphTsTok.parentElement = morphTsWidget;

            sandbox.window.turnstile = {
                render: (_el, opts) => {
                    morphRenderOpts.push(opts);
                    morphTsBox.children = [morphTsChild];
                    return 'wid-morph-' + morphRenderOpts.length;
                },
                remove: () => {},
            };

            const morphTsCtrl = new sandbox.CaptchaController(morphTsWidget);
            morphTsCtrl.providerValue = 'turnstile';
            morphTsCtrl.hasSiteKeyValue = true;
            morphTsCtrl.siteKeyValue = '1x00000000000000000000AA';
            morphTsCtrl.hasTurnstileBoxTarget = true;
            morphTsCtrl.turnstileBoxTarget = morphTsBox;
            morphTsCtrl.hasTokenInputTarget = true;
            morphTsCtrl.tokenInputTarget = morphTsTok;
            morphTsCtrl.connect();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(morphRenderOpts.length, 1);
            assert.equal(morphRenderOpts[0]['response-field'], undefined);
            assert.equal(morphTsTok.dataset.model, undefined);

            // In-place Turbo 8 morph adds data-model="*" onto morphForm while morphForm remains connected
            morphForm.setAttribute('data-model', '*');
            morphForm.dataset.model = '*';
            docListeners.get('turbo:morph')();
            await new Promise((r) => setTimeout(r, 0));
            assert.equal(morphTsTok.dataset.model, 'norender|contact[captcha]', 'In-place Turbo morph adding data-model="*" to connected <form> must attach norender model binding');
            assert.equal(morphRenderOpts.length, 2, 'Turnstile must remount to strip extra cf-turnstile-response input when connected <form> acquires data-model="*"');
            assert.equal(morphRenderOpts[1]['response-field'], false);
            morphTsCtrl.disconnect();
        } finally {
            sandbox.window.turnstile = prevTsMorph;
        }

        // 11. _onTurboMorphElement flushes valueStore on cleared token, serverErrorValueChanged('') preserves client errors, _onReset rejects blank detail.form while honoring 0, late <form> wrapper binds without formAttr, and formValueChanged('') clears ?form=
        {
            // (a) _onTurboMorphElement flushes LiveComponent valueStore via #setToken('') when Idiomorph resets input.value to ''
            const morphFlushStore = new Map();
            const morphFlushLive = createEl();
            morphFlushLive.setAttribute('data-controller', 'live');
            morphFlushLive.__component = {
                on: () => {},
                off: () => {},
                valueStore: {
                    has: (k) => morphFlushStore.has(k),
                    get: (k) => morphFlushStore.get(k),
                },
            };
            const morphFlushEl = createEl(['liveux-captcha']);
            morphFlushEl.closest = (sel) => (sel === '[data-controller~="live"]' ? morphFlushLive : null);
            const morphFlushTok = createEl();
            morphFlushTok.name = 'captchaToken';
            morphFlushTok.dataset.model = 'norender|captchaToken';
            morphFlushTok.addEventListener('input', () => morphFlushStore.set('captchaToken', morphFlushTok.value));
            morphFlushTok.dispatchEvent = (ev) => {
                morphFlushTok.listeners.get(ev.type)?.(ev);
                return true;
            };
            const morphFlushCtrl = new sandbox.CaptchaController(morphFlushEl);
            morphFlushCtrl.providerValue = 'altcha';
            morphFlushCtrl.hasTokenInputTarget = true;
            morphFlushCtrl.tokenInputTarget = morphFlushTok;
            morphFlushCtrl.connect();
            morphFlushStore.set('captchaToken', 'spent-morph-tok');
            morphFlushCtrl._lastSolvedToken = 'spent-morph-tok';
            morphFlushTok.value = '';
            morphFlushEl.listeners.get('turbo:morph-element')({ target: morphFlushEl });
            assert.equal(morphFlushStore.get('captchaToken'), '', 'turbo:morph-element with cleared DOM input must flush LiveComponent valueStore');
            morphFlushCtrl.disconnect();

            // (b) Turnstile missing-token submit error survives serverErrorValueChanged(''), LiveComponent render:finished, and dynamic errorMissingValue updates
            const tsErrHooks = new Map();
            const tsErrLive = createEl();
            tsErrLive.setAttribute('data-controller', 'live');
            tsErrLive.__component = {
                on: (n, cb) => tsErrHooks.set(n, cb),
                off: (n) => tsErrHooks.delete(n),
            };
            const tsErrForm = createEl();
            tsErrForm.tagName = 'FORM';
            tsErrForm.isConnected = true;
            const tsErrEl = createEl(['liveux-captcha']);
            tsErrEl.closest = (sel) => {
                if (sel === 'form') return tsErrForm;
                if (sel === '[data-controller~="live"]') return tsErrLive;
                return null;
            };
            const tsErrMsg = createEl();
            const tsErrTok = createEl();
            tsErrTok.form = tsErrForm;
            const tsErrCtrl = new sandbox.CaptchaController(tsErrEl);
            tsErrCtrl.providerValue = 'turnstile';
            tsErrCtrl.errorMissingValue = 'Please verify.';
            tsErrCtrl.hasMessageTarget = true;
            tsErrCtrl.messageTarget = tsErrMsg;
            tsErrCtrl.hasTokenInputTarget = true;
            tsErrCtrl.tokenInputTarget = tsErrTok;
            tsErrCtrl.connect();

            tsErrForm.listeners.get('submit')({
                defaultPrevented: false,
                preventDefault() { this.defaultPrevented = true; },
                stopImmediatePropagation() {},
            });
            assert.equal(tsErrEl.classList.contains('liveux-captcha--error'), true);
            assert.equal(tsErrMsg.textContent, 'Please verify.');

            tsErrCtrl.serverErrorValueChanged('');
            assert.equal(tsErrEl.classList.contains('liveux-captcha--error'), true, 'serverErrorValueChanged("") must preserve Turnstile missing-token error');
            assert.equal(tsErrMsg.textContent, 'Please verify.');

            tsErrEl.classList.remove('liveux-captcha--error');
            tsErrHooks.get('render:finished')();
            await new Promise((r) => queueMicrotask(r));
            assert.equal(tsErrEl.classList.contains('liveux-captcha--error'), true, 'render:finished must restore liveux-captcha--error for Turnstile missing-token error');

            tsErrCtrl.errorMissingValue = 'Lütfen doğrulayın.';
            tsErrCtrl.errorMissingValueChanged();
            await new Promise((r) => queueMicrotask(r));
            assert.equal(tsErrMsg.textContent, 'Lütfen doğrulayın.');
            tsErrCtrl.disconnect();

            // (c) _onReset ignores blank detail.form while selectively matching numeric detail.form = 0
            const zeroFormEl = createEl(['liveux-captcha']);
            const zeroFormCtrl = new sandbox.CaptchaController(zeroFormEl);
            zeroFormCtrl.providerValue = 'altcha';
            zeroFormCtrl.formValue = '0';
            zeroFormCtrl.connect();
            let zeroResets = 0;
            zeroFormCtrl.reset = () => { zeroResets += 1; };

            winListeners.get('liveux:captcha:reset')({ detail: { form: '' } });
            winListeners.get('liveux:captcha:reset')({ detail: { form: '   ' } });
            assert.equal(zeroResets, 0, 'Blank detail.form must not trigger a global reset');
            winListeners.get('liveux:captcha:reset')({ detail: { form: 0 } });
            assert.equal(zeroResets, 1, 'Numeric detail.form = 0 must reset form="0"');
            zeroFormCtrl.disconnect();

            const loginFormEl = createEl(['liveux-captcha']);
            const loginFormCtrl = new sandbox.CaptchaController(loginFormEl);
            loginFormCtrl.providerValue = 'altcha';
            loginFormCtrl.formValue = 'login';
            loginFormCtrl.connect();
            let loginResets = 0;
            loginFormCtrl.reset = () => { loginResets += 1; };

            winListeners.get('liveux:captcha:reset')({ detail: { form: '' } });
            winListeners.get('liveux:captcha:reset')({ detail: { form: '   ' } });
            winListeners.get('liveux:captcha:reset')({ detail: { form: 0 } });
            assert.equal(loginResets, 0, 'Blank or numeric 0 detail.form must not reset form="login"');
            loginFormCtrl.disconnect();

            // (d) Late <form> wrapper added around a widget without form="..." binds submit listeners on morph
            let lateWrapForm = null;
            const lateWrapEl = createEl(['liveux-captcha']);
            lateWrapEl.closest = (sel) => (sel === 'form' ? lateWrapForm : null);
            const lateWrapTok = createEl();
            const lateWrapCtrl = new sandbox.CaptchaController(lateWrapEl);
            lateWrapCtrl.providerValue = 'altcha';
            lateWrapCtrl.hasTokenInputTarget = true;
            lateWrapCtrl.tokenInputTarget = lateWrapTok;
            lateWrapCtrl.connect();
            assert.equal(lateWrapCtrl._form, null);

            lateWrapForm = createEl();
            lateWrapForm.tagName = 'FORM';
            lateWrapForm.isConnected = true;
            docListeners.get('turbo:morph')();
            assert.equal(lateWrapCtrl._form, lateWrapForm, 'Late <form> wrapper must bind _form on morph even without form="..."');
            assert.equal(lateWrapForm.listeners.has('submit'), true);
            lateWrapCtrl.disconnect();

            // (e) formValueChanged('') rewrites existing ?form=login to ?form= and challengeUrlValueChanged clears _inlineChallengeExpired
            const clearedFormFetches = [];
            const prevFetchClear = sandbox.fetch;
            try {
                sandbox.fetch = async (u) => {
                    clearedFormFetches.push(String(u));
                    return { ok: false };
                };
                const clearFormEl = createEl(['liveux-captcha']);
                const clearFormCtrl = new sandbox.CaptchaController(clearFormEl);
                clearFormCtrl.providerValue = 'altcha';
                clearFormCtrl.formValue = 'login';
                clearFormCtrl.hasChallengeUrlValue = false;
                clearFormCtrl.challengeUrlValue = '   ';
                clearFormCtrl.hasTokenInputTarget = true;
                clearFormCtrl.tokenInputTarget = createEl();
                clearFormCtrl.connect();
                clearFormCtrl._inlineChallengeExpired = true;

                clearFormCtrl.hasChallengeUrlValue = true;
                clearFormCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
                clearFormCtrl.challengeUrlValueChanged();
                assert.equal(clearFormCtrl._inlineChallengeExpired, false, 'Adding non-empty challengeUrl must clear _inlineChallengeExpired');

                clearFormCtrl.formValue = '';
                clearFormCtrl.formValueChanged('', 'login');
                assert.equal(await clearFormCtrl.solveAltcha(), false);
                assert.deepEqual(clearedFormFetches, ['/_captcha/altcha-challenge?form=']);
                clearFormCtrl.disconnect();
            } finally {
                sandbox.fetch = prevFetchClear;
            }

            // (f) Inline-only #resetAfterExpiry auto-solves a fresh unused inline challenge received on an earlier LiveComponent re-render
            {
                const nowSec = Math.floor(Date.now() / 1000);
                const salt1 = `abcd1234abcd1234abcd1234?expires=${nowSec + 60}&`;
                const chal1 = crypto.createHash('sha256').update(`${salt1}3`, 'utf8').digest('hex');
                const inline1 = JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: chal1,
                    maxnumber: 100,
                    salt: salt1,
                    signature: 'a'.repeat(64),
                });
                const salt2 = `ef567890ef567890ef567890?expires=${nowSec + 300}&`;
                const chal2 = crypto.createHash('sha256').update(`${salt2}5`, 'utf8').digest('hex');
                const inline2 = JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: chal2,
                    maxnumber: 100,
                    salt: salt2,
                    signature: 'b'.repeat(64),
                });

                const expEl = createEl(['liveux-captcha', 'liveux-captcha--mode-auto']);
                const expTok = createEl();
                const expCtrl = new sandbox.CaptchaController(expEl);
                expCtrl.providerValue = 'altcha';
                expCtrl.modeValue = 'auto';
                expCtrl.hasChallengeUrlValue = false;
                expCtrl.challengeUrlValue = '';
                expCtrl.hasChallengeValue = true;
                expCtrl.challengeValue = inline1;
                expCtrl.hasTokenInputTarget = true;
                expCtrl.tokenInputTarget = expTok;
                expCtrl.connect();
                await expCtrl._solvePromise;
                assert.notEqual(expTok.value, '', 'Initial inline challenge must auto-solve');
                const solvedTok1 = expTok.value;
                assert.equal(expCtrl._inlineChallengeUsed, true);

                // Intermediate re-render delivers a fresh unused inline challenge while solvedTok1 is still valid
                expCtrl.challengeValue = inline2;
                expCtrl.challengeValueChanged();
                assert.equal(expCtrl._inlineChallengeUsed, false);

                // Expire solvedTok1 and trigger visibility wakeup (#resetAfterExpiry)
                expCtrl._tokenExpiresAt = nowSec - 1;
                docListeners.get('visibilitychange')();
                if (expCtrl._solvePromise) {
                    await expCtrl._solvePromise;
                }
                assert.equal(expCtrl._inlineChallengeExpired, false, 'Fresh unused inline challenge must not be marked expired');
                assert.notEqual(expTok.value, '', 'Fresh unused inline challenge must auto-solve after prior token expires');
                assert.notEqual(expTok.value, solvedTok1);
                expCtrl.disconnect();
            }

            // (g) _onTurboMorphElement resets surviving Turnstile widgets when tokenInput clears, restores verified state when kept, and clears non-ALTCHA tokens on ALTCHA morphs
            {
                const prevTurnstile = sandbox.window.turnstile;
                try {
                    const tsResetCalls = [];
                    sandbox.window.turnstile = {
                        render: (box) => {
                            box.childNodes = [{ nodeType: 1 }];
                            return 'ts-morph-w1';
                        },
                        reset: (id) => {
                            tsResetCalls.push(id);
                        },
                        remove: () => {},
                    };

                    const tsMorphEl = createEl(['liveux-captcha']);
                    const tsMorphBox = createEl();
                    const tsMorphTok = createEl();
                    const tsMorphCtrl = new sandbox.CaptchaController(tsMorphEl);
                    tsMorphCtrl.providerValue = 'turnstile';
                    tsMorphCtrl.hasSiteKeyValue = true;
                    tsMorphCtrl.siteKeyValue = '1x00000000000000000000AA';
                    tsMorphCtrl.hasTurnstileBoxTarget = true;
                    tsMorphCtrl.turnstileBoxTarget = tsMorphBox;
                    tsMorphCtrl.hasTokenInputTarget = true;
                    tsMorphCtrl.tokenInputTarget = tsMorphTok;
                    tsMorphCtrl.connect();
                    await new Promise((r) => setTimeout(r, 0));
                    assert.equal(tsMorphCtrl._widgetId, 'ts-morph-w1');

                    // Simulate solved Turnstile token preserved across morph while root class was stripped
                    tsMorphTok.value = '0.turnstile-kept';
                    tsMorphCtrl._lastSolvedToken = '0.turnstile-kept';
                    tsMorphEl.classList.remove('liveux-captcha--verified');
                    tsMorphEl.listeners.get('turbo:morph-element')({ target: tsMorphEl });
                    await new Promise((r) => queueMicrotask(r));
                    assert.equal(tsMorphEl.classList.contains('liveux-captcha--verified'), true, 'Surviving solved Turnstile widget must restore verified class on morph');
                    assert.equal(tsResetCalls.length, 0);

                    // Simulate HTTP 422 morph clearing tokenInput while turnstileBox keeps its mounted iframe
                    tsMorphTok.value = '';
                    tsMorphEl.classList.remove('liveux-captcha--verified');
                    tsMorphEl.listeners.get('turbo:morph-element')({ target: tsMorphEl });
                    await new Promise((r) => queueMicrotask(r));
                    assert.deepEqual(tsResetCalls, ['ts-morph-w1'], 'Surviving solved Turnstile widget must call turnstile.reset() when tokenInput clears on morph');
                    tsMorphCtrl.disconnect();
                } finally {
                    sandbox.window.turnstile = prevTurnstile;
                }

                // ALTCHA morph with leftover non-ALTCHA token clears tokenInput and restores verified button ARIA when button was morphed
                const nonAltchaEl = createEl(['liveux-captcha']);
                const nonAltchaTok = createEl();
                const nonAltchaBtn = createEl();
                const nonAltchaCtrl = new sandbox.CaptchaController(nonAltchaEl);
                nonAltchaCtrl.providerValue = 'altcha';
                nonAltchaCtrl.modeValue = 'checkbox';
                nonAltchaCtrl.labelIdleValue = 'Idle';
                nonAltchaCtrl.statusIdleValue = 'Ready';
                nonAltchaCtrl.labelVerifiedValue = 'Verified';
                nonAltchaCtrl.statusVerifiedValue = 'Done';
                nonAltchaCtrl.hasTokenInputTarget = true;
                nonAltchaCtrl.tokenInputTarget = nonAltchaTok;
                nonAltchaCtrl.hasAltchaButtonTarget = true;
                nonAltchaCtrl.altchaButtonTarget = nonAltchaBtn;
                nonAltchaCtrl.connect();

                nonAltchaTok.value = '0.leftover-turnstile-token';
                nonAltchaEl.listeners.get('turbo:morph-element')({ target: nonAltchaEl });
                await new Promise((r) => queueMicrotask(r));
                assert.equal(nonAltchaTok.value, '', 'Non-ALTCHA leftover token must be cleared on ALTCHA morph');

                const freshSalt = `abcd1234abcd1234abcd1234?expires=${Math.floor(Date.now() / 1000) + 120}&`;
                const freshPayload = Buffer.from(JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: 'a'.repeat(64),
                    number: 1,
                    salt: freshSalt,
                    signature: 'b'.repeat(64),
                })).toString('base64');
                nonAltchaTok.value = freshPayload;
                nonAltchaCtrl._lastSolvedToken = freshPayload;
                nonAltchaEl.classList.add('liveux-captcha--verified');
                nonAltchaBtn.setAttribute('aria-pressed', 'false');
                nonAltchaEl.listeners.get('turbo:morph-element')({ target: nonAltchaEl });
                await new Promise((r) => queueMicrotask(r));
                assert.equal(nonAltchaBtn.getAttribute('aria-pressed'), 'true', 'ALTCHA morph must restore aria-pressed="true" when button was morphed');
                // Forged morphed token not matching _lastSolvedToken must be cleared on turbo:morph-element
                nonAltchaTok.value = Buffer.from(JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: 'f'.repeat(64),
                    number: 3,
                    salt: `11223344556677889900aabb?expires=${Math.floor(Date.now() / 1000) + 120}&`,
                    signature: 'e'.repeat(64),
                })).toString('base64');
                nonAltchaEl.listeners.get('turbo:morph-element')({ target: nonAltchaEl });
                await new Promise((r) => queueMicrotask(r));
                assert.equal(nonAltchaTok.value, '', 'Forged morphed ALTCHA token must be cleared');
                nonAltchaCtrl.disconnect();
            }

            // (h) Pending <link rel="stylesheet"> load re-runs #syncSkinThemeOverride() for forced theme="light" on dark :root tokens
            {
                const pendingCssLink = createEl();
                pendingCssLink.tagName = 'LINK';
                pendingCssLink.rel = 'stylesheet';
                pendingCssLink.setAttribute('rel', 'stylesheet');
                pendingCssLink.href = '/assets/styles/app.css';
                pendingCssLink.setAttribute('href', '/assets/styles/app.css');
                pendingCssLink.sheet = null;

                let rootBg = '';
                const prevQsa = sandbox.document.querySelectorAll;
                const prevGcs = sandbox.getComputedStyle;
                try {
                    sandbox.document.querySelectorAll = (sel) => (sel === 'link[rel]' ? [pendingCssLink] : []);
                    sandbox.getComputedStyle = () => ({
                        getPropertyValue: (prop) => {
                            if (prop === '--liveux-captcha-styled') {
                                return '1';
                            }
                            if (prop === '--background') {
                                return rootBg;
                            }
                            return '';
                        },
                    });

                    const lateThemeEl = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
                    const lateThemeCtrl = new sandbox.CaptchaController(lateThemeEl);
                    lateThemeCtrl.providerValue = 'altcha';
                    lateThemeCtrl.hasThemeValue = true;
                    lateThemeCtrl.themeValue = 'light';
                    lateThemeCtrl.connect();
                    assert.equal(lateThemeEl.getAttribute('data-liveux-theme-override'), null);
                    assert.equal(pendingCssLink.listeners.has('load'), true);

                    // Late app.css finishes loading and defines dark :root --background without mutating classes
                    rootBg = 'oklch(0.145 0 0)';
                    pendingCssLink.sheet = {};
                    pendingCssLink.listeners.get('load')();
                    assert.equal(lateThemeEl.getAttribute('data-liveux-theme-override'), 'light', 'Late stylesheet load must re-sync data-liveux-theme-override="light"');
                    assert.equal(pendingCssLink.listeners.has('load'), false, 'Settled stylesheet link listener must be cleaned up');
                    assert.equal(pendingCssLink.listeners.has('error'), false, 'Settled stylesheet link error listener must be cleaned up');
                    lateThemeCtrl.disconnect();
                } finally {
                    sandbox.document.querySelectorAll = prevQsa;
                    sandbox.getComputedStyle = prevGcs;
                }
            }

            // (i) LiveComponent render:finished remounts Turnstile after #syncLiveModelOnRebind(false) destroys widget to attach data-model
            {
                const prevTurnstile = sandbox.window.turnstile;
                try {
                    const renderCalls = [];
                    sandbox.window.turnstile = {
                        render: (box, opts) => {
                            box.childNodes = [{ nodeType: 1 }];
                            renderCalls.push(opts);
                            return `ts-live-w${renderCalls.length}`;
                        },
                        reset: () => {},
                        remove: (_id) => {},
                    };
                    let liveFormRef = null;
                    const liveCompRoot = createEl();
                    liveCompRoot.setAttribute('data-controller', 'live');
                    const liveHooks = new Map();
                    liveCompRoot.__component = {
                        on: (ev, cb) => liveHooks.set(ev, cb),
                        off: (ev) => liveHooks.delete(ev),
                    };
                    const tsLiveEl = createEl(['liveux-captcha']);
                    tsLiveEl.closest = (sel) => {
                        if (sel === '[data-controller~="live"]') {
                            return liveCompRoot;
                        }
                        if (sel === 'form') {
                            return liveFormRef;
                        }
                        return null;
                    };
                    const tsLiveBox = createEl();
                    const tsLiveTok = createEl();
                    tsLiveTok.name = '_captcha_token';
                    const tsLiveCtrl = new sandbox.CaptchaController(tsLiveEl);
                    tsLiveCtrl.providerValue = 'turnstile';
                    tsLiveCtrl.hasSiteKeyValue = true;
                    tsLiveCtrl.siteKeyValue = '1x00000000000000000000AA';
                    tsLiveCtrl.hasTurnstileBoxTarget = true;
                    tsLiveCtrl.turnstileBoxTarget = tsLiveBox;
                    tsLiveCtrl.hasTokenInputTarget = true;
                    tsLiveCtrl.tokenInputTarget = tsLiveTok;
                    tsLiveCtrl.connect();
                    await new Promise((r) => setTimeout(r, 0));
                    assert.equal(renderCalls.length, 1);
                    assert.equal(renderCalls[0]['response-field'], undefined);

                    // LiveComponent re-render wraps widget in <form data-model="*"> and triggers render:finished
                    liveFormRef = createEl();
                    liveFormRef.tagName = 'FORM';
                    liveFormRef.isConnected = true;
                    liveFormRef.setAttribute('data-model', '*');
                    liveFormRef.dataset.model = '*';
                    liveHooks.get('render:finished')();
                    await new Promise((r) => setTimeout(r, 0));
                    assert.equal(renderCalls.length, 2, 'Turnstile must remount after acquiring inherited data-model during render:finished');
                    assert.equal(renderCalls[1]['response-field'], false);
                    assert.equal(tsLiveCtrl._widgetId, 'ts-live-w2');
                    tsLiveCtrl.disconnect();
                } finally {
                    sandbox.window.turnstile = prevTurnstile;
                }
            }

            // (j) Pre-consumed inline challenge updates _boundInlineChallenge so subsequent formValueChanged invalidates old-scope challenge
            {
                const prevFetchBound = sandbox.fetch;
                const boundFetches = [];
                try {
                    sandbox.fetch = async (u) => {
                        boundFetches.push(String(u));
                        return { ok: false };
                    };
                    const nowSec = Math.floor(Date.now() / 1000);
                    const mkInline = (seed, num) => {
                        const s = `${seed}?expires=${nowSec + 300}&s=1&`;
                        const c = crypto.createHash('sha256').update(`${s}${num}`, 'utf8').digest('hex');
                        return JSON.stringify({ algorithm: 'SHA-256', challenge: c, maxnumber: 50, salt: s, signature: 'c'.repeat(64) });
                    };
                    const c1 = mkInline('111111111111111111111111', 2);
                    const c2 = mkInline('222222222222222222222222', 4);
                    const bEl = createEl(['liveux-captcha', 'liveux-captcha--mode-auto']);
                    const bTok = createEl();
                    const bCtrl = new sandbox.CaptchaController(bEl);
                    bCtrl.providerValue = 'altcha';
                    bCtrl.modeValue = 'auto';
                    bCtrl.formValue = 'login';
                    bCtrl.hasChallengeValue = true;
                    bCtrl.challengeValue = c1;
                    bCtrl.hasChallengeUrlValue = true;
                    bCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
                    bCtrl.hasTokenInputTarget = true;
                    bCtrl.tokenInputTarget = bTok;
                    bCtrl.connect();
                    await bCtrl._solvePromise;

                    // Morph updates challengeValue in DOM before resetNonceValueChanged fires first
                    bCtrl.challengeValue = c2;
                    bCtrl.resetNonceValueChanged('nonce-1');
                    if (bCtrl._solvePromise) {
                        await bCtrl._solvePromise;
                    }
                    bCtrl.challengeValueChanged();
                    assert.equal(bCtrl._boundInlineChallenge, c2, '_boundInlineChallenge must update when resetNonceValueChanged pre-consumes c2');

                    // Switching formValue from login -> register without replacing c2 must NOT reuse login-scoped c2
                    bCtrl.formValue = 'register';
                    bCtrl.formValueChanged('register', 'login');
                    if (bCtrl._solvePromise) {
                        await bCtrl._solvePromise;
                    }
                    assert.deepEqual(boundFetches, ['/_captcha/altcha-challenge?form=register']);
                    bCtrl.disconnect();
                } finally {
                    sandbox.fetch = prevFetchBound;
                }
            }

            // (k) formValueChanged clears Turnstile client error banners/_turnstileFailed, and expired ALTCHA clearing resets verified UI before #setToken events
            {
                const tsFormErrEl = createEl(['liveux-captcha', 'liveux-captcha--error']);
                const tsFormErrMsg = createEl();
                tsFormErrMsg.textContent = 'Old Turnstile error';
                tsFormErrMsg.hidden = false;
                const tsFormErrCtrl = new sandbox.CaptchaController(tsFormErrEl);
                tsFormErrCtrl.providerValue = 'turnstile';
                tsFormErrCtrl.formValue = 'login';
                tsFormErrCtrl.hasMessageTarget = true;
                tsFormErrCtrl.messageTarget = tsFormErrMsg;
                tsFormErrCtrl.hasTokenInputTarget = true;
                tsFormErrCtrl.tokenInputTarget = createEl();
                tsFormErrCtrl.connect();
                tsFormErrCtrl._turnstileFailed = true;
                tsFormErrCtrl._turnstileMissingError = true;
                tsFormErrEl.classList.add('liveux-captcha--error');
                tsFormErrMsg.textContent = 'Old Turnstile error';
                tsFormErrMsg.hidden = false;

                tsFormErrCtrl.formValue = 'register';
                tsFormErrCtrl.formValueChanged('register', 'login');
                assert.equal(tsFormErrCtrl._turnstileFailed, false);
                assert.equal(tsFormErrEl.classList.contains('liveux-captcha--error'), false, 'formValueChanged must clear client Turnstile error class');
                assert.equal(tsFormErrMsg.textContent, '');
                tsFormErrCtrl.disconnect();

                const expUiEl = createEl(['liveux-captcha']);
                const expUiBtn = createEl();
                const expUiTok = createEl();
                const expUiCtrl = new sandbox.CaptchaController(expUiEl);
                expUiCtrl.providerValue = 'altcha';
                expUiCtrl.modeValue = 'checkbox';
                expUiCtrl.labelIdleValue = 'Verify';
                expUiCtrl.statusIdleValue = 'Idle';
                expUiCtrl.labelVerifiedValue = 'Verified';
                expUiCtrl.statusVerifiedValue = 'OK';
                expUiCtrl.hasChallengeUrlValue = true;
                expUiCtrl.challengeUrlValue = '/_captcha/altcha-challenge';
                expUiCtrl.hasAltchaButtonTarget = true;
                expUiCtrl.altchaButtonTarget = expUiBtn;
                expUiCtrl.hasTokenInputTarget = true;
                expUiCtrl.tokenInputTarget = expUiTok;
                expUiCtrl.connect();
                expUiEl.classList.add('liveux-captcha--verified');
                expUiBtn.setAttribute('aria-pressed', 'true');
                expUiTok.value = 'expired-tok';
                expUiCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 30;

                let verifiedDuringChange = null;
                let pressedDuringChange = null;
                expUiTok.dispatchEvent = (ev) => {
                    expUiTok.listeners.get(ev.type)?.(ev);
                    return true;
                };
                expUiTok.addEventListener('change', () => {
                    verifiedDuringChange = expUiEl.classList.contains('liveux-captcha--verified');
                    pressedDuringChange = expUiBtn.getAttribute('aria-pressed');
                    expUiTok.disabled = true;
                });
                assert.equal(await expUiCtrl.solveAltcha(), false);
                assert.equal(verifiedDuringChange, false, 'Expired ALTCHA token clear must reset verified class before dispatching change');
                assert.equal(pressedDuringChange, 'false', 'Expired ALTCHA token clear must reset aria-pressed before dispatching change');
                assert.equal(expUiEl.classList.contains('liveux-captcha--verified'), false);
                expUiCtrl.disconnect();
            }

            // (l) Modifier-only/pipe-padded/valueless data-model valueStore resolution, inline-only expired submit passthrough when no fresh challenge exists, and providerValueChanged turnstileBox cleanup
            {
                const modLiveRoot = createEl();
                modLiveRoot.setAttribute('data-controller', 'live');
                const modHooks = new Map();
                const validPayload = Buffer.from(JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: 'a'.repeat(64),
                    number: 1,
                    salt: `abcd1234abcd1234abcd1234?expires=${Math.floor(Date.now() / 1000) + 120}&`,
                    signature: 'b'.repeat(64),
                })).toString('base64');
                const modStore = new Map([['contact.captcha', validPayload]]);
                modLiveRoot.__component = {
                    on: (ev, cb) => modHooks.set(ev, cb),
                    off: (ev) => modHooks.delete(ev),
                    valueStore: {
                        has: (k) => modStore.has(k),
                        get: (k) => modStore.get(k),
                    },
                };
                const modEl = createEl(['liveux-captcha']);
                modEl.closest = (sel) => (sel === '[data-controller~="live"]' ? modLiveRoot : null);
                const modTok = createEl();
                modTok.name = 'contact[captcha]';
                modTok.setAttribute('data-model', 'debounce(300) | norender');
                modTok.dataset.model = 'debounce(300) | norender';
                const modCtrl = new sandbox.CaptchaController(modEl);
                modCtrl.providerValue = 'altcha';
                modCtrl.modeValue = 'checkbox';
                modCtrl.hasTokenInputTarget = true;
                modCtrl.tokenInputTarget = modTok;
                modCtrl.connect();
                modCtrl._lastSolvedToken = validPayload;
                modTok.value = '';
                modHooks.get('render:finished')();
                await new Promise((r) => queueMicrotask(r));
                assert.equal(modTok.value, validPayload, '#readLiveModelValue must resolve modifier-only pipe-padded data-model to tokenInputTarget.name');
                modCtrl.disconnect();

                // Inline-only ALTCHA with cleared challengeValue must not deadlock form submit when _tokenExpiresAt passes
                const noDeadlockForm = createEl();
                noDeadlockForm.tagName = 'FORM';
                noDeadlockForm.isConnected = true;
                const noDeadlockEl = createEl(['liveux-captcha', 'liveux-captcha--mode-auto', 'liveux-captcha--verified']);
                const noDeadlockTok = createEl();
                noDeadlockTok.form = noDeadlockForm;
                const noDeadlockCtrl = new sandbox.CaptchaController(noDeadlockEl);
                noDeadlockCtrl.providerValue = 'altcha';
                noDeadlockCtrl.modeValue = 'auto';
                noDeadlockCtrl.hasChallengeUrlValue = false;
                noDeadlockCtrl.challengeUrlValue = '';
                noDeadlockCtrl.hasChallengeValue = false;
                noDeadlockCtrl.challengeValue = '';
                noDeadlockCtrl.hasTokenInputTarget = true;
                noDeadlockCtrl.tokenInputTarget = noDeadlockTok;
                noDeadlockCtrl.connect();
                noDeadlockTok.value = validPayload;
                noDeadlockCtrl._inlineChallengeUsed = false;
                noDeadlockCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) - 10;
                let blockedInlineSubmit = false;
                noDeadlockForm.listeners.get('submit')({
                    defaultPrevented: false,
                    preventDefault() { blockedInlineSubmit = true; this.defaultPrevented = true; },
                    stopImmediatePropagation() {},
                });
                assert.equal(blockedInlineSubmit, false, 'Inline-only ALTCHA without a fresh unused challenge must allow server-side expiry check instead of deadlocking client submit');
                assert.equal(noDeadlockTok.value, validPayload);
                noDeadlockCtrl.disconnect();

                // providerValueChanged away from failed Turnstile clears turnstileBoxTarget children
                let tsFailNodes = [];
                const tsFailBox = createEl();
                tsFailBox.replaceChildren = (...nodes) => { tsFailNodes = nodes; };
                const tsFailEl = createEl(['liveux-captcha']);
                const prevDocCreateFail = sandbox.document.createElement;
                sandbox.document.createElement = () => createEl();
                try {
                    const tsFailCtrl = new sandbox.CaptchaController(tsFailEl);
                    tsFailCtrl.providerValue = 'turnstile';
                    tsFailCtrl.hasSiteKeyValue = false;
                    tsFailCtrl.siteKeyValue = '';
                    tsFailCtrl.turnstileErrorValue = 'Failed to load Turnstile';
                    tsFailCtrl.hasTurnstileBoxTarget = true;
                    tsFailCtrl.turnstileBoxTarget = tsFailBox;
                    tsFailCtrl.connect();
                    assert.equal(tsFailNodes.length, 1);
                    tsFailCtrl.providerValue = 'disabled';
                    tsFailCtrl.providerValueChanged();
                    assert.equal(tsFailNodes.length, 0, 'providerValueChanged must clear turnstileBoxTarget when switching away from turnstile');
                    tsFailCtrl.disconnect();
                } finally {
                    sandbox.document.createElement = prevDocCreateFail;
                }

                // solveAltcha() refuses to run under non-altcha providers without erasing Turnstile tokens, and providerValueChanged() resets ALTCHA ARIA/targets + strips spent challenges on cache
                const guardEl = createEl(['liveux-captcha']);
                const guardTok = createEl();
                guardTok.value = '0.active-turnstile-token';
                const guardBtn = createEl();
                const guardLbl = createEl();
                const guardCtrl = new sandbox.CaptchaController(guardEl);
                guardCtrl.providerValue = 'turnstile';
                guardCtrl.labelIdleValue = 'Verify';
                guardCtrl.statusIdleValue = 'Idle';
                guardCtrl.labelVerifiedValue = 'Verified';
                guardCtrl.statusVerifiedValue = 'OK';
                guardCtrl.hasTokenInputTarget = true;
                guardCtrl.tokenInputTarget = guardTok;
                guardCtrl.hasAltchaButtonTarget = true;
                guardCtrl.altchaButtonTarget = guardBtn;
                guardCtrl.hasAltchaLabelTarget = true;
                guardCtrl.altchaLabelTarget = guardLbl;
                guardCtrl.connect();
                guardTok.value = '0.active-turnstile-token';
                assert.equal(await guardCtrl.solveAltcha(), false, 'solveAltcha() must return false when provider !== altcha');
                assert.equal(guardTok.value, '0.active-turnstile-token', 'solveAltcha() under turnstile must not erase active Turnstile token');

                guardCtrl.providerValue = 'altcha';
                guardCtrl.hasChallengeValue = true;
                guardCtrl.challengeValue = '{"salt":"x","challenge":"y"}';
                guardEl.setAttribute('data-liveux--captcha-challenge-value', '{"salt":"x","challenge":"y"}');
                guardBtn.setAttribute('aria-pressed', 'true');
                guardLbl.textContent = 'Verified';
                guardCtrl._inlineChallengeSubmitted = true;
                guardCtrl.providerValue = 'disabled';
                guardCtrl.providerValueChanged();
                assert.equal(guardBtn.getAttribute('aria-pressed'), 'false', 'Switching away from altcha must reset altchaButtonTarget aria-pressed');
                assert.equal(guardLbl.textContent, 'Verify');
                docListeners.get('turbo:before-cache')();
                assert.equal(guardCtrl.challengeValue, '', 'Spent inline challenge must be stripped on turbo:before-cache even after provider changed');
                assert.equal(guardEl.getAttribute('data-liveux--captcha-challenge-value'), null);
                guardCtrl.disconnect();

                // Unverified hydrated LiveProp on live:connect is cleared instead of deadlocking solveAltcha, and cross-form rebind cancels in-flight _pendingAutoSubmit
                const hydRoot = createEl();
                hydRoot.setAttribute('data-controller', 'live');
                const hydStore = new Map([['captchaToken', 'forged-url-param']]);
                const hydComp = {
                    on: () => {},
                    off: () => {},
                    valueStore: { has: (k) => hydStore.has(k), get: (k) => hydStore.get(k) },
                };
                const hydEl = createEl(['liveux-captcha']);
                hydEl.closest = (sel) => (sel === '[data-controller~="live"]' ? hydRoot : null);
                const hydTok = createEl();
                hydTok.name = 'captchaToken';
                hydTok.dataset.model = 'norender|captchaToken';
                hydTok.setAttribute('data-model', 'norender|captchaToken');
                hydTok.dispatchEvent = (ev) => {
                    if (ev.type === 'input') {
                        hydStore.set('captchaToken', hydTok.value);
                    }
                    return true;
                };
                const hydCtrl = new sandbox.CaptchaController(hydEl);
                hydCtrl.providerValue = 'altcha';
                hydCtrl.modeValue = 'checkbox';
                hydCtrl.hasTokenInputTarget = true;
                hydCtrl.tokenInputTarget = hydTok;
                hydCtrl.connect();
                // SetValueOntoModelFieldsPlugin writes URL-hydrated value before firing live:connect
                hydTok.value = 'forged-url-param';
                hydRoot.__component = hydComp;
                hydRoot.listeners.get('live:connect')({ target: hydRoot, detail: { component: hydComp } });
                assert.equal(hydTok.value, '', 'live:connect must flush unverified hydrated tokenInput value when _lastSolvedToken is empty');
                assert.equal(hydStore.get('captchaToken'), '', 'live:connect must flush unverified hydrated valueStore entry');
                hydCtrl.disconnect();

                // Rebinding formAttr from form-a to form-b during in-flight solveAltcha must never auto-submit form-b
                const formA = createEl();
                formA.tagName = 'FORM';
                formA.isConnected = true;
                formA.setAttribute('id', 'form-a');
                const formB = createEl();
                formB.tagName = 'FORM';
                formB.isConnected = true;
                formB.setAttribute('id', 'form-b');
                let formBSubmits = 0;
                formB.requestSubmit = () => { formBSubmits += 1; };
                formsById.set('form-a', formA);
                formsById.set('form-b', formB);
                try {
                    let finishInFlightSolve = null;
                    const rbEl = createEl(['liveux-captcha', 'liveux-captcha--mode-invisible']);
                    const rbTok = createEl();
                    rbTok.setAttribute('form', 'form-a');
                    const rbCtrl = new sandbox.CaptchaController(rbEl);
                    rbCtrl.providerValue = 'altcha';
                    rbCtrl.modeValue = 'invisible';
                    rbCtrl.hasTokenInputTarget = true;
                    rbCtrl.tokenInputTarget = rbTok;
                    rbCtrl.solveAltcha = () => new Promise((res) => { finishInFlightSolve = res; });
                    rbCtrl.connect();
                    assert.equal(rbCtrl._form, formA);

                    formA.listeners.get('submit')({
                        defaultPrevented: false,
                        preventDefault() { this.defaultPrevented = true; },
                        stopImmediatePropagation() {},
                    });
                    assert.equal(rbCtrl._pendingAutoSubmit, true);

                    // Rebind to form-b while solveAltcha is still in flight
                    rbTok.setAttribute('form', 'form-b');
                    docListeners.get('turbo:morph')();
                    assert.equal(rbCtrl._form, formB);
                    assert.equal(rbCtrl._pendingAutoSubmit, false, 'Rebinding to a different form must cancel _pendingAutoSubmit');
                    finishInFlightSolve(true);
                    await new Promise((r) => setTimeout(r, 0));
                    assert.equal(formBSubmits, 0, 'form-b must never be auto-submitted after form-a initiated solveAltcha');
                    rbCtrl.disconnect();
                } finally {
                    formsById.delete('form-a');
                    formsById.delete('form-b');
                }

                // _onTurboMorphElement restores idle ALTCHA label/status when hadAltchaError was active on surviving permanent body
                const permAltEl = createEl(['liveux-captcha', 'liveux-captcha--error']);
                const permAltLbl = createEl();
                const permAltSt = createEl();
                const permAltCtrl = new sandbox.CaptchaController(permAltEl);
                permAltCtrl.providerValue = 'altcha';
                permAltCtrl.modeValue = 'checkbox';
                permAltCtrl.labelIdleValue = 'Verify';
                permAltCtrl.statusIdleValue = 'Ready';
                permAltCtrl.labelErrorValue = 'Failed - Retry';
                permAltCtrl.statusErrorValue = 'Network error';
                permAltCtrl.hasAltchaLabelTarget = true;
                permAltCtrl.altchaLabelTarget = permAltLbl;
                permAltCtrl.hasAltchaStatusTarget = true;
                permAltCtrl.altchaStatusTarget = permAltSt;
                permAltCtrl.hasTokenInputTarget = true;
                permAltCtrl.tokenInputTarget = createEl();
                permAltCtrl.connect();
                permAltCtrl._altchaError = true;
                permAltLbl.textContent = 'Failed - Retry';
                permAltSt.textContent = 'Network error';
                permAltEl.listeners.get('turbo:morph-element')({ target: permAltEl });
                await new Promise((r) => queueMicrotask(r));
                assert.equal(permAltLbl.textContent, 'Verify', 'Clean turbo:morph-element must reset surviving ALTCHA error label to idle');
                assert.equal(permAltSt.textContent, 'Ready', 'Clean turbo:morph-element must reset surviving ALTCHA error status to idle');
                permAltCtrl.disconnect();

                // formValueChanged() cancels a pending _resetCheckTimer so a same-tick form scope change is not aborted by reset()
                const rcForm = createEl();
                rcForm.tagName = 'FORM';
                rcForm.isConnected = true;
                const rcEl = createEl(['liveux-captcha']);
                const rcTok = createEl();
                rcTok.form = rcForm;
                const rcCtrl = new sandbox.CaptchaController(rcEl);
                rcCtrl.providerValue = 'altcha';
                rcCtrl.modeValue = 'checkbox';
                rcCtrl.formValue = 'login';
                rcCtrl.hasTokenInputTarget = true;
                rcCtrl.tokenInputTarget = rcTok;
                rcCtrl.connect();
                let lateResetCalls = 0;
                const origReset = rcCtrl.reset.bind(rcCtrl);
                rcCtrl.reset = () => {
                    lateResetCalls += 1;
                    origReset();
                };
                rcForm.listeners.get('reset')({ currentTarget: rcForm, defaultPrevented: false });
                assert.notEqual(rcCtrl._resetCheckTimer, null, 'Form reset event must schedule _resetCheckTimer');
                rcCtrl.formValue = 'register';
                rcCtrl.formValueChanged('register', 'login');
                assert.equal(rcCtrl._resetCheckTimer, null, 'formValueChanged() must clear pending _resetCheckTimer');
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(lateResetCalls, 0, 'Cleared _resetCheckTimer must not invoke reset() after formValueChanged()');
                rcCtrl.disconnect();

                // formValueChanged() clears _preserveResetError and _hasActiveServerError
                const errFormEl = createEl(['liveux-captcha']);
                const errFormMsg = createEl();
                const errFormCtrl = new sandbox.CaptchaController(errFormEl);
                errFormCtrl.providerValue = 'altcha';
                errFormCtrl.modeValue = 'checkbox';
                errFormCtrl.formValue = 'login';
                errFormCtrl.hasMessageTarget = true;
                errFormCtrl.messageTarget = errFormMsg;
                errFormCtrl.connect();
                errFormCtrl._preserveResetError = true;
                errFormCtrl._hasActiveServerError = true;
                errFormCtrl.formValue = 'register';
                errFormCtrl.formValueChanged('register', 'login');
                assert.equal(errFormCtrl._preserveResetError, false, 'formValueChanged() must clear _preserveResetError');
                assert.equal(errFormCtrl._hasActiveServerError, false, 'formValueChanged() must clear _hasActiveServerError');
                errFormCtrl.disconnect();

                // resetNonceValueChanged() aborts error restoration if reset() triggers a re-entrant formValueChanged()
                const rnEl = createEl(['liveux-captcha']);
                const rnMsg = createEl();
                const rnCtrl = new sandbox.CaptchaController(rnEl);
                rnCtrl.providerValue = 'altcha';
                rnCtrl.modeValue = 'checkbox';
                rnCtrl.formValue = 'login';
                rnCtrl.serverErrorValue = 'Old scope error';
                rnCtrl.hasMessageTarget = true;
                rnCtrl.messageTarget = rnMsg;
                rnCtrl.connect();
                rnCtrl._hasActiveServerError = false;
                const origRnReset = rnCtrl.reset.bind(rnCtrl);
                rnCtrl.reset = () => {
                    origRnReset();
                    rnCtrl.formValue = 'register';
                    rnCtrl.formValueChanged('register', 'login');
                };
                rnCtrl.resetNonceValueChanged('rn-reentrant-1');
                assert.equal(rnCtrl._preserveResetError, false, 'Re-entrant formValueChanged() during resetNonceValueChanged() must prevent restoring old error');
                assert.equal(rnMsg.textContent, '', 'Re-entrant formValueChanged() during resetNonceValueChanged() must leave message cleared');
                rnCtrl.disconnect();

                // #acquireAltchaChallenge() handles non-Uint8Array ArrayBufferView chunks (Uint16Array, DataView) and UTF-8 byte length on response.text()
                const prevFetchViews = sandbox.fetch;
                try {
                    const viewSalt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 120}&`;
                    const smallPayload = JSON.stringify({
                        algorithm: 'SHA-256',
                        challenge: crypto.createHash('sha256').update(`${viewSalt}3`, 'utf8').digest('hex'),
                        maxnumber: 10,
                        salt: viewSalt,
                        signature: 'b'.repeat(64),
                    });
                    const smallBytes = new TextEncoder().encode(smallPayload);
                    const dvCopy = new ArrayBuffer(smallBytes.byteLength);
                    new Uint8Array(dvCopy).set(smallBytes);
                    const dvView = new DataView(dvCopy);
                    const vwEl = createEl(['liveux-captcha']);
                    const vwTok = createEl();
                    const vwCtrl = new sandbox.CaptchaController(vwEl);
                    vwCtrl.providerValue = 'altcha';
                    vwCtrl.hasChallengeUrlValue = true;
                    vwCtrl.challengeUrlValue = '/_captcha/altcha-challenge?form=login';
                    vwCtrl.hasTokenInputTarget = true;
                    vwCtrl.tokenInputTarget = vwTok;
                    vwCtrl.connect();
                    sandbox.fetch = async () => ({
                        ok: true,
                        headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
                        body: {
                            getReader: () => {
                                let sent = false;
                                return {
                                    read: async () => {
                                        if (sent) return { done: true, value: undefined };
                                        sent = true;
                                        return { done: false, value: dvView };
                                    },
                                    cancel: async () => {},
                                };
                            },
                        },
                    });
                    assert.equal(await vwCtrl.solveAltcha(), true, 'Solvable DataView chunk must decode and solve cleanly');
                    // Also test Uint16Array chunk (pad JSON with one trailing space if odd byte length)
                    const evenPayload = smallBytes.byteLength % 2 === 0 ? smallPayload : `${smallPayload} `;
                    const evenBytes = new TextEncoder().encode(evenPayload);
                    const u16Copy = new ArrayBuffer(evenBytes.byteLength);
                    new Uint8Array(u16Copy).set(evenBytes);
                    const u16View = new Uint16Array(u16Copy);
                    vwCtrl.reset();
                    sandbox.fetch = async () => ({
                        ok: true,
                        headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
                        body: {
                            getReader: () => {
                                let sent = false;
                                return {
                                    read: async () => {
                                        if (sent) return { done: true, value: undefined };
                                        sent = true;
                                        return { done: false, value: u16View };
                                    },
                                    cancel: async () => {},
                                };
                            },
                        },
                    });
                    assert.equal(await vwCtrl.solveAltcha(), true, 'Solvable Uint16Array chunk must decode and solve cleanly');
                    // Multi-byte UTF-8 response.text(): valid solvable challenge padded with '€' so JS length < 16384 but UTF-8 byteLength > 16384
                    const paddedValid = JSON.stringify({
                        algorithm: 'SHA-256',
                        challenge: crypto.createHash('sha256').update(`${viewSalt}3`, 'utf8').digest('hex'),
                        maxnumber: 10,
                        salt: viewSalt,
                        signature: 'b'.repeat(64),
                        pad: '€'.repeat(6000),
                    });
                    assert.ok(paddedValid.length < 16384, 'Padded JSON must stay below 16384 JS UTF-16 code units');
                    assert.ok(new TextEncoder().encode(paddedValid).byteLength > 16384, 'Padded JSON must exceed 16384 UTF-8 bytes');
                    vwCtrl.reset();
                    sandbox.fetch = async () => ({
                        ok: true,
                        headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
                        text: async () => paddedValid,
                    });
                    assert.equal(await vwCtrl.solveAltcha(), false, 'Multi-byte UTF-8 text() response exceeding 16384 bytes must be rejected');
                    vwCtrl.disconnect();

                    // formValueChanged() aborts if #setToken('', true) triggers a re-entrant resetNonceValueChanged()
                    const reEl = createEl(['liveux-captcha', 'liveux-captcha--mode-auto']);
                    const reBox = createEl();
                    let reBoxCleared = 0;
                    reBox.replaceChildren = () => { reBoxCleared += 1; };
                    const reTok = createEl();
                    const reCtrl = new sandbox.CaptchaController(reEl);
                    reCtrl.providerValue = 'altcha';
                    reCtrl.modeValue = 'auto';
                    reCtrl.formValue = 'form_a';
                    reCtrl.hasTurnstileBoxTarget = true;
                    reCtrl.turnstileBoxTarget = reBox;
                    reCtrl.hasTokenInputTarget = true;
                    reCtrl.tokenInputTarget = reTok;
                    reCtrl.connect();
                    reBoxCleared = 0;
                    let reentrantFired = false;
                    reTok.value = 'old-tok';
                    let clearsAfterReentrant = 0;
                    reTok.dispatchEvent = (ev) => {
                        if (ev?.type === 'input' && !reentrantFired) {
                            reentrantFired = true;
                            reCtrl.resetNonceValueChanged('nonce-reentrant-form');
                            clearsAfterReentrant = reBoxCleared;
                        }
                        return true;
                    };
                    reCtrl.formValue = 'form_b';
                    reCtrl.formValueChanged('form_b', 'form_a');
                    assert.equal(reentrantFired, true, 'input listener must have fired re-entrant resetNonceValueChanged()');
                    assert.equal(reBoxCleared, clearsAfterReentrant, 'formValueChanged() must bail out after re-entrant _resetSeq increment without calling replaceChildren again');
                    reCtrl.disconnect();
                } finally {
                    sandbox.fetch = prevFetchViews;
                }
            }
        }
    }
});

test('Isolated regression tests for dataset throws, prototype chains, and CSP blob worker memoization', async () => {
    const controllerCode = fs.readFileSync(controllerPath, 'utf8')
        .replace(/^import\s+\{\s*Controller\s*\}\s+from\s+['"]@hotwired\/stimulus['"];?\s*/m, '')
        .replace(/^export\s+default\s+class\s+extends\s+Controller/m, 'class CaptchaController extends Controller')
        .replace(/^export\s+/gm, '');
    const createEl = (classes = []) => {
        const set = new Set(classes);
        const attrs = new Map();
        return {
            tagName: 'DIV',
            isConnected: true,
            dataset: {},
            style: {},
            textContent: '',
            hidden: false,
            classList: {
                add: (...c) => c.forEach((x) => set.add(x)),
                remove: (...c) => c.forEach((x) => set.delete(x)),
                contains: (c) => set.has(c),
                toggle: (c, force) => {
                    const shouldHave = force === undefined ? !set.has(c) : Boolean(force);
                    if (shouldHave) {
                        set.add(c);
                    } else {
                        set.delete(c);
                    }
                    return shouldHave;
                },
            },
            setAttribute: (k, v) => attrs.set(k, String(v)),
            getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
            removeAttribute: (k) => attrs.delete(k),
            hasAttribute: (k) => attrs.has(k),
            addEventListener: () => {},
            removeEventListener: () => {},
            dispatchEvent: () => true,
            replaceChildren: () => {},
            querySelector: () => null,
            querySelectorAll: () => [],
            closest: () => null,
            contains: () => false,
            matches: () => false,
        };
    };
    class BaseController {
        constructor(element) {
            this.element = element;
        }
    }
    const sandbox = {
        Controller: BaseController,
        window: {
            addEventListener: () => {},
            removeEventListener: () => {},
            location: { href: 'https://example.test/login', origin: 'https://example.test' },
            turnstile: undefined,
            __liveuxCaptchaTurnstilePromise: null,
        },
        document: {
            readyState: 'complete',
            documentElement: createEl(),
            head: { appendChild: () => {} },
            activeElement: null,
            addEventListener: () => {},
            removeEventListener: () => {},
            querySelector: () => null,
            querySelectorAll: () => [],
            createElement: () => createEl(),
        },
        MutationObserver: class {
            observe() {}
            disconnect() {}
        },
        Blob: class {},
        URL: { createObjectURL: () => 'blob:test', revokeObjectURL: () => {} },
        TextEncoder,
        TextDecoder,
        AbortController,
        Worker: class {
            constructor() {
                sandbox._workerAttempts += 1;
                throw new Error('SecurityError: Failed to construct Worker');
            }
        },
        _workerAttempts: 0,
        setTimeout: (fn, ms, ...args) => {
            const h = setTimeout(fn, ms, ...args);
            if (Number(ms) >= 1000 && typeof h?.unref === 'function') {
                h.unref();
            }
            return h;
        },
        clearTimeout,
        queueMicrotask,
        console,
        crypto,
        btoa,
        atob,
        fetch: async () => ({ ok: false }),
        CustomEvent: class {
            constructor(type, init = {}) {
                this.type = type;
                this.detail = init.detail;
            }
        },
        Event: class {
            constructor(type) {
                this.type = type;
            }
        },
    };
    vm.createContext(sandbox);
    vm.runInContext(
        `${controllerCode}\nthis.CaptchaController = CaptchaController;\nthis.getUnclobberedMethod = getUnclobberedMethod;`,
        sandbox,
    );

    // 1. getUnclobberedMethod() walks multi-level prototype chain via property descriptors (skips non-function shadows and throwing getters)
    const grandProto = { ping() { return 'from-grand-proto'; } };
    const parentProto = Object.create(grandProto);
    parentProto.ping = 'clobbered-non-fn';
    const midGetterProto = Object.create(parentProto);
    Object.defineProperty(midGetterProto, 'ping', {
        get() {
            throw new Error('intermediate getter must not be invoked');
        },
    });
    const inst = Object.create(midGetterProto);
    Object.defineProperty(inst, 'ping', { value: () => 'clobbered' });
    assert.equal(sandbox.getUnclobberedMethod(inst, 'ping')(), 'from-grand-proto', 'getUnclobberedMethod must walk past shadowed non-functions and throwing getters');

    // 2. loadTurnstileScript() resolves even when targetScript.dataset throws
    const throwingScript = createEl();
    throwingScript.tagName = 'SCRIPT';
    throwingScript.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    Object.defineProperty(throwingScript, 'dataset', {
        get() {
            throw new Error('dataset denied');
        },
    });
    const prevQsDs = sandbox.document.querySelector;
    const prevCreateDs = sandbox.document.createElement;
    const prevHeadDs = sandbox.document.head;
    const prevReadyDs = sandbox.document.readyState;
    const prevTsDs = sandbox.window.turnstile;
    const prevPromDs = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const dsEl = createEl(['liveux-captcha']);
    const dsBox = createEl();
    const dsCtrl = new sandbox.CaptchaController(dsEl);
    const preEl = createEl(['liveux-captcha']);
    const preBox = createEl();
    const preCtrl = new sandbox.CaptchaController(preEl);
    try {
        sandbox.document.querySelector = () => null;
        sandbox.document.createElement = () => throwingScript;
        sandbox.document.head = {
            appendChild: (s) => {
                sandbox.window.turnstile = {
                    render: () => 'ts-throwing-ds',
                    remove: () => {},
                };
                s.onload?.();
            },
        };
        dsCtrl.providerValue = 'turnstile';
        dsCtrl.hasSiteKeyValue = true;
        dsCtrl.siteKeyValue = '1x00000000000000000000AA';
        dsCtrl.hasTurnstileBoxTarget = true;
        dsCtrl.turnstileBoxTarget = dsBox;
        dsCtrl.connect();
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(dsCtrl._widgetId, 'ts-throwing-ds', 'Throwing script.dataset must not prevent loadTurnstileScript() from resolving');

        // 2b. loadTurnstileScript() reuses a pre-existing <script> with a throwing dataset getter without removing it
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.readyState = 'loading';
        let removedExisting = false;
        const preLoadListeners = new Map();
        const existingThrowScript = createEl();
        existingThrowScript.tagName = 'SCRIPT';
        existingThrowScript.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        existingThrowScript.parentNode = {
            removeChild: () => { removedExisting = true; },
        };
        existingThrowScript.addEventListener = (type, fn) => preLoadListeners.set(type, fn);
        Object.defineProperty(existingThrowScript, 'dataset', {
            get() {
                throw new Error('dataset getter blocked');
            },
        });
        sandbox.document.querySelector = (sel) => (sel.includes('challenges.cloudflare.com/turnstile') ? existingThrowScript : null);
        preCtrl.providerValue = 'turnstile';
        preCtrl.hasSiteKeyValue = true;
        preCtrl.siteKeyValue = '1x00000000000000000000AA';
        preCtrl.hasTurnstileBoxTarget = true;
        preCtrl.turnstileBoxTarget = preBox;
        preCtrl.connect();
        sandbox.window.turnstile = {
            render: () => 'ts-existing-throw-ds',
            remove: () => {},
        };
        preLoadListeners.get('load')?.();
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(removedExisting, false, 'Pre-existing script with throwing dataset getter must not be removed');
        assert.equal(preCtrl._widgetId, 'ts-existing-throw-ds', 'Pre-existing script with throwing dataset getter must still resolve');
    } finally {
        dsCtrl.disconnect();
        preCtrl.disconnect();
        sandbox.document.readyState = prevReadyDs;
        sandbox.document.querySelector = prevQsDs;
        sandbox.document.createElement = prevCreateDs;
        sandbox.document.head = prevHeadDs;
        sandbox.window.turnstile = prevTsDs;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromDs;
    }

    // 2g. Stale/errored Turnstile <script> carrying an outdated nonce must NOT poison live-DOM nonce lookup or cache
    const prevReadySt = sandbox.document.readyState;
    const prevQsSt = sandbox.document.querySelector;
    const prevCreateSt = sandbox.document.createElement;
    const prevHeadSt = sandbox.document.head;
    const prevTsSt = sandbox.window.turnstile;
    const prevPromSt = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const stEl = createEl(['liveux-captcha']);
    const stBox = createEl();
    const stCtrl = new sandbox.CaptchaController(stEl);
    try {
        const staleBadScript = createEl();
        staleBadScript.tagName = 'SCRIPT';
        staleBadScript.nonce = 'stale-bad-nonce';
        staleBadScript.dataset = { liveuxTurnstile: 'error' };
        let usedNonce = '';
        sandbox.document.readyState = 'complete';
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.querySelector = (sel) => {
            if (sel.includes('challenges.cloudflare.com/turnstile')) return staleBadScript;
            if (sel.includes('meta[name="csp-nonce"]')) return { getAttribute: () => 'fresh-good-nonce' };
            return null;
        };
        const freshEl = createEl();
        freshEl.tagName = 'SCRIPT';
        sandbox.document.createElement = () => freshEl;
        sandbox.document.head = {
            appendChild: (s) => {
                usedNonce = s.nonce || '';
                sandbox.window.turnstile = { render: () => 'ts-fresh-nonce', remove: () => {} };
                s.onload?.();
            },
        };
        stCtrl.providerValue = 'turnstile';
        stCtrl.hasSiteKeyValue = true;
        stCtrl.siteKeyValue = '1x00000000000000000000AA';
        stCtrl.hasTurnstileBoxTarget = true;
        stCtrl.turnstileBoxTarget = stBox;
        stCtrl.connect();
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(usedNonce, 'fresh-good-nonce', 'Stale Turnstile script nonce must not override live-DOM meta nonce');
    } finally {
        stCtrl.disconnect();
        sandbox.document.readyState = prevReadySt;
        sandbox.document.querySelector = prevQsSt;
        sandbox.document.createElement = prevCreateSt;
        sandbox.document.head = prevHeadSt;
        sandbox.window.turnstile = prevTsSt;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromSt;
    }

    // 2h. #syncSkinThemeOverride() keeps explicit theme="dark" on unthemed :root even when OS prefers dark mode, and never throws when matchMedia is restricted
    const prevMmDark = sandbox.matchMedia;
    const prevGetCs = sandbox.getComputedStyle;
    const osEl = createEl(['liveux-captcha', 'liveux-captcha--skin-shadcn']);
    const osCtrl = new sandbox.CaptchaController(osEl);
    try {
        sandbox.matchMedia = () => { throw new Error('matchMedia restricted'); };
        sandbox.getComputedStyle = () => ({ getPropertyValue: () => '' });
        osCtrl.providerValue = 'altcha';
        osCtrl.hasThemeValue = true;
        osCtrl.themeValue = 'dark';
        assert.doesNotThrow(() => osCtrl.connect(), 'Restricted matchMedia must not abort connect()');
        assert.equal(osEl.getAttribute('data-liveux-theme-override'), 'dark', 'Explicit theme="dark" on unthemed :root must set data-liveux-theme-override="dark" regardless of OS dark mode');
    } finally {
        osCtrl.disconnect();
        sandbox.matchMedia = prevMmDark;
        sandbox.getComputedStyle = prevGetCs;
    }

    // 2i. #mountTurnstile() preserves queued remount when reset() runs during await loadTurnstileScript() (no blank stranded widget)
    const prevTsRaceMount = sandbox.window.turnstile;
    const prevPromRaceMount = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const rmEl = createEl(['liveux-captcha']);
    const rmBox = createEl();
    const rmCtrl = new sandbox.CaptchaController(rmEl);
    try {
        let resolveScript = null;
        let renderCalls = 0;
        let removeCalls = 0;
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = new Promise((resolve) => {
            resolveScript = resolve;
        });
        rmCtrl.providerValue = 'turnstile';
        rmCtrl.hasSiteKeyValue = true;
        rmCtrl.siteKeyValue = '1x00000000000000000000AA';
        rmCtrl.hasTurnstileBoxTarget = true;
        rmCtrl.turnstileBoxTarget = rmBox;
        rmCtrl.connect();
        rmCtrl.reset();
        const api = {
            render: () => {
                renderCalls += 1;
                return `ts-rm-${renderCalls}`;
            },
            remove: () => {
                removeCalls += 1;
            },
            reset: () => {},
        };
        sandbox.window.turnstile = api;
        resolveScript(api);
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(renderCalls, 1, 'Queued remount after reset() during loadTurnstileScript() must render the widget');
        assert.equal(rmCtrl._widgetId, 'ts-rm-1', 'Widget must not remain stranded null after reset() during loadTurnstileScript()');

        // Path 2: existing widget 'ts-rm-1' with config change + reset() before microtask resumes must still remount cleanly
        rmCtrl.themeValue = 'dark';
        rmCtrl.themeValueChanged();
        rmCtrl.reset();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(rmCtrl._widgetId, 'ts-rm-2', 'Widget must remount cleanly instead of destroying w1 and leaving widgetId null');
        assert.equal(removeCalls, 1);

        // Path 3: loadTurnstileScript() rejecting after reset() must not render load error on stale mount attempt
        let rejectScript = null;
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = new Promise((_res, rej) => {
            rejectScript = rej;
        });
        const errRmEl = createEl(['liveux-captcha']);
        const errRmBox = createEl();
        const errRmCtrl = new sandbox.CaptchaController(errRmEl);
        try {
            errRmCtrl.providerValue = 'turnstile';
            errRmCtrl.hasSiteKeyValue = true;
            errRmCtrl.siteKeyValue = '1x00000000000000000000AA';
            errRmCtrl.hasTurnstileBoxTarget = true;
            errRmCtrl.turnstileBoxTarget = errRmBox;
            errRmCtrl.connect();
            errRmCtrl._resetSeq = (errRmCtrl._resetSeq || 0) + 1;
            rejectScript(new Error('network error'));
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(errRmCtrl._turnstileFailed, false, 'Stale loadTurnstileScript() rejection after resetSeq change must not trigger #renderTurnstileLoadError()');
        } finally {
            errRmCtrl.disconnect();
        }
    } finally {
        rmCtrl.disconnect();
        sandbox.window.turnstile = prevTsRaceMount;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromRaceMount;
    }

    // 2j. #renderTurnstileLoadError() guards against reset() triggered during its own turnstile.remove() or #setToken('')
    const prevTsErrReset = sandbox.window.turnstile;
    const prevPromErrReset = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const errResetEl = createEl(['liveux-captcha']);
    const errResetBox = createEl();
    let errResetBoxChildren = [];
    let errResetErrorAppendsAfterReset = 0;
    let errResetArmed = false;
    errResetBox.replaceChildren = (...nodes) => {
        errResetBoxChildren = nodes;
        if (errResetArmed && nodes.some((n) => n && n.className === 'liveux-captcha__turnstile-error')) {
            errResetErrorAppendsAfterReset += 1;
        }
    };
    const errResetTok = createEl();
    errResetTok.value = '';
    const errResetCtrl = new sandbox.CaptchaController(errResetEl);
    try {
        let didTriggerRemoveReset = false;
        let removeResetWidgetId = null;
        let removeResetRenders = 0;
        let removeResetSpuriousTokenClear = 0;
        const apiRemoveReset = {
            render: () => {
                if (!didTriggerRemoveReset) {
                    // Populate _widgetId after #mountTurnstile() passed its own remove() step so #renderTurnstileLoadError() calls remove()
                    errResetCtrl._widgetId = 'ts-err-inside-load-error';
                    throw new Error('render failed');
                }
                removeResetRenders += 1;
                return `ts-recovered-after-remove-reset-${removeResetRenders}`;
            },
            remove: (id) => {
                if (id === 'ts-err-inside-load-error' && !didTriggerRemoveReset) {
                    removeResetWidgetId = id;
                    didTriggerRemoveReset = true;
                    errResetArmed = true;
                    assert.equal(errResetCtrl._mountingTurnstile, true, 'reset() must run from inside #renderTurnstileLoadError() during #mountTurnstile()');
                    errResetCtrl.reset();
                    // Simulate a token/message written by the reset listener; without the post-remove resetSeq guard, #renderTurnstileLoadError() clears it
                    errResetTok.value = 'tok-set-by-reset';
                }
            },
            reset: () => {},
        };
        errResetTok.dispatchEvent = (evt) => {
            if (evt?.type === 'input' && errResetArmed && errResetCtrl._turnstileFailed) {
                removeResetSpuriousTokenClear += 1;
            }
        };
        sandbox.window.turnstile = apiRemoveReset;
        errResetCtrl.providerValue = 'turnstile';
        errResetCtrl.hasSiteKeyValue = true;
        errResetCtrl.siteKeyValue = '1x00000000000000000000AA';
        errResetCtrl.hasTurnstileBoxTarget = true;
        errResetCtrl.turnstileBoxTarget = errResetBox;
        errResetCtrl.hasTokenInputTarget = true;
        errResetCtrl.tokenInputTarget = errResetTok;
        errResetCtrl.connect();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(removeResetWidgetId, 'ts-err-inside-load-error', '#renderTurnstileLoadError() must have called remove() with the injected widgetId');
        assert.equal(didTriggerRemoveReset, true, 'remove() inside #renderTurnstileLoadError() must have triggered reset()');
        assert.equal(removeResetRenders, 1, 'Queued remount after reset() in #renderTurnstileLoadError() remove() must render');
        assert.equal(removeResetSpuriousTokenClear, 0, '#renderTurnstileLoadError() must return immediately after reset() in turnstile.remove() without calling #setToken("")');
        assert.equal(errResetCtrl._turnstileFailed, false, '#renderTurnstileLoadError() must not overwrite reset() triggered in turnstile.remove()');
        assert.equal(errResetErrorAppendsAfterReset, 0, '#renderTurnstileLoadError() must never append an error paragraph after reset() in turnstile.remove()');
        assert.equal(errResetBoxChildren.length, 0, 'Error paragraph must not be appended after reset() during turnstile.remove()');

        // Path 2: reset() triggered by input event listener during #setToken('') inside #renderTurnstileLoadError()
        let didTriggerInputReset = false;
        let inputResetRenders = 0;
        let tokenClears = 0;
        errResetArmed = false;
        errResetErrorAppendsAfterReset = 0;
        errResetTok.value = '';
        errResetTok.dispatchEvent = (evt) => {
            if (evt?.type === 'input') {
                tokenClears += 1;
                if (!didTriggerInputReset && errResetCtrl._mountingTurnstile) {
                    didTriggerInputReset = true;
                    errResetArmed = true;
                    errResetCtrl.reset();
                }
            }
        };
        sandbox.window.turnstile = {
            render: () => {
                if (!didTriggerInputReset) {
                    // Inject a stale token after #mountTurnstile() already cleared token at entry so #renderTurnstileLoadError() dispatches input
                    errResetTok.value = 'stale-tok-inside-err';
                    throw new Error('render failed again');
                }
                inputResetRenders += 1;
                return `ts-recovered-after-input-reset-${inputResetRenders}`;
            },
            remove: () => {},
            reset: () => {},
        };
        errResetCtrl._widgetId = null;
        errResetCtrl._turnstileFailed = false;
        errResetBox.replaceChildren();
        errResetCtrl.themeValue = 'light';
        errResetCtrl.themeValueChanged();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(didTriggerInputReset, true, '#setToken("") inside #renderTurnstileLoadError() must have triggered reset()');
        assert.ok(tokenClears >= 1);
        assert.equal(inputResetRenders, 1, 'Queued remount after reset() in #renderTurnstileLoadError() #setToken("") must render');
        assert.equal(errResetCtrl._turnstileFailed, false, '#renderTurnstileLoadError() must not overwrite reset() triggered in #setToken("")');
        assert.equal(errResetErrorAppendsAfterReset, 0, '#renderTurnstileLoadError() must never append an error paragraph after reset() in #setToken("")');
        assert.equal(errResetBoxChildren.length, 0, 'Error paragraph must not be appended after reset() during #setToken("")');
    } finally {
        errResetCtrl.disconnect();
        sandbox.window.turnstile = prevTsErrReset;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromErrReset;
    }

    // 2k. #syncLiveModelOnRebind() clears _turnstileFailed/_turnstileMissingError when LiveComponent attaches data-model during render:finished
    const prevTsRebind = sandbox.window.turnstile;
    const prevPromRebind = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const liveRoot = createEl();
    const liveRebindEl = createEl(['liveux-captcha']);
    const liveRebindBox = createEl();
    const liveRebindMsg = createEl();
    let liveRebindMsgText = '';
    const liveRebindMsgWrites = [];
    Object.defineProperty(liveRebindMsg, 'textContent', {
        get: () => liveRebindMsgText,
        set: (v) => {
            liveRebindMsgText = String(v);
            liveRebindMsgWrites.push(liveRebindMsgText);
        },
    });
    let liveRebindBoxChildren = [];
    liveRebindBox.replaceChildren = (...nodes) => {
        liveRebindBoxChildren = nodes;
    };
    const liveRebindTok = createEl();
    liveRoot.setAttribute('data-controller', 'live');
    liveRebindEl.closest = (sel) => (sel.includes('data-controller') ? liveRoot : null);
    liveRebindTok.closest = (sel) => (sel.includes('data-controller') ? liveRoot : null);
    const liveEvtMap = new Map();
    liveRoot.__component = {
        valueStore: { set: () => {}, get: () => '' },
        on: (t, fn) => liveEvtMap.set(t, fn),
        off: (t) => liveEvtMap.delete(t),
    };
    const liveRebindCtrl = new sandbox.CaptchaController(liveRebindEl);
    try {
        let shouldFailRender = true;
        let remounted = 0;
        sandbox.window.turnstile = {
            render: () => {
                if (shouldFailRender) {
                    throw new Error('initial failure');
                }
                remounted += 1;
                return `ts-rebind-${remounted}`;
            },
            remove: () => {},
            reset: () => {},
        };
        liveRebindCtrl.providerValue = 'turnstile';
        liveRebindCtrl.hasSiteKeyValue = true;
        liveRebindCtrl.siteKeyValue = '1x00000000000000000000AA';
        liveRebindCtrl.errorMissingValue = 'Please complete captcha';
        liveRebindCtrl.hasTurnstileBoxTarget = true;
        liveRebindCtrl.turnstileBoxTarget = liveRebindBox;
        liveRebindCtrl.hasTokenInputTarget = true;
        liveRebindCtrl.tokenInputTarget = liveRebindTok;
        liveRebindCtrl.hasMessageTarget = true;
        liveRebindCtrl.messageTarget = liveRebindMsg;
        liveRebindCtrl.connect();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(liveRebindCtrl._turnstileFailed, true, 'Initial mount failure must set _turnstileFailed');
        assert.equal(liveRebindBoxChildren.length, 1, 'Initial mount failure must render error element');

        // LiveComponent re-render attaches data-model on the ancestor component and clears both failure flags before _onLiveRenderFinished renders messages
        shouldFailRender = false;
        liveRebindCtrl._turnstileMissingError = true;
        liveRoot.setAttribute('data-model', 'on(change)|*');
        const renderFinished = liveEvtMap.get('render:finished');
        assert.equal(typeof renderFinished, 'function');
        renderFinished();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(liveRebindCtrl._turnstileFailed, false, '#syncLiveModelOnRebind() must clear _turnstileFailed on LiveComponent data-model attach');
        assert.equal(liveRebindCtrl._turnstileMissingError, false, '#syncLiveModelOnRebind() must clear _turnstileMissingError on LiveComponent data-model attach');
        assert.equal(liveRebindMsgWrites.includes('Please complete captcha'), false, '#syncLiveModelOnRebind() must clear _turnstileMissingError before _onLiveRenderFinished displays errorMissingValue');
        assert.equal(liveRebindMsg.textContent, '', '#syncLiveModelOnRebind() must clear _turnstileMissingError before _onLiveRenderFinished displays errorMissingValue');
        assert.equal(remounted, 1, 'render:finished after attaching data-model must remount Turnstile instead of stranding a blank box');
        assert.equal(liveRebindCtrl._widgetId, 'ts-rebind-1');

        // 2m. #syncLiveModelOnRebind() guards against reset() triggered during turnstile.remove() while _mountingTurnstile is true
        const raceRoot = createEl();
        const raceEl = createEl(['liveux-captcha']);
        const raceBox = createEl();
        const raceTok = createEl();
        let raceBoxClears = 0;
        let raceTokenInputs = 0;
        raceBox.replaceChildren = () => {
            raceBoxClears += 1;
        };
        raceTok.value = 'tok-before-rebind';
        raceTok.dispatchEvent = (evt) => {
            if (evt?.type === 'input') {
                raceTokenInputs += 1;
            }
        };
        raceRoot.setAttribute('data-controller', 'live');
        raceEl.closest = (sel) => (sel.includes('data-controller') ? raceRoot : null);
        raceTok.closest = (sel) => (sel.includes('data-controller') ? raceRoot : null);
        const raceEvtMap = new Map();
        raceRoot.__component = {
            valueStore: { set: () => {}, get: () => '' },
            on: (t, fn) => raceEvtMap.set(t, fn),
            off: (t) => raceEvtMap.delete(t),
        };
        const raceCtrl = new sandbox.CaptchaController(raceEl);
        try {
            let triggeredRebindReset = false;
            sandbox.window.turnstile = {
                render: () => 'ts-rebind-race-new',
                remove: (id) => {
                    if (id === 'ts-rebind-race-old' && !triggeredRebindReset) {
                        triggeredRebindReset = true;
                        raceCtrl.reset();
                    }
                },
                reset: () => {},
            };
            raceCtrl.providerValue = 'turnstile';
            raceCtrl.hasSiteKeyValue = true;
            raceCtrl.siteKeyValue = '1x00000000000000000000AA';
            raceCtrl.hasTurnstileBoxTarget = true;
            raceCtrl.turnstileBoxTarget = raceBox;
            raceCtrl.hasTokenInputTarget = true;
            raceCtrl.tokenInputTarget = raceTok;
            raceCtrl.connect();
            await new Promise((r) => setTimeout(r, 15));
            raceCtrl._mountingTurnstile = true;
            raceCtrl._widgetId = 'ts-rebind-race-old';
            raceBoxClears = 0;
            raceTokenInputs = 0;
            raceTok.value = 'tok-before-rebind';
            raceRoot.setAttribute('data-model', 'on(change)|*');
            raceEvtMap.get('render:finished')?.();
            await new Promise((r) => queueMicrotask(r));
            assert.equal(triggeredRebindReset, true, 'turnstile.remove() in #syncLiveModelOnRebind() must trigger reset()');
            assert.equal(raceBoxClears, 0, '#syncLiveModelOnRebind() must bail out after reset() in turnstile.remove() instead of clearing turnstileBoxTarget again');
            assert.equal(raceTokenInputs, 1, '#syncLiveModelOnRebind() must not fire a duplicate input event after reset()');

            // Path 2: reset() triggered during #setToken('', false) inside #syncLiveModelOnRebind() while _mountingTurnstile is true must bail out before re-queueing remount
            let triggeredSetTokenReset = false;
            raceTok.dispatchEvent = (evt) => {
                if (evt?.type === 'input' && !triggeredSetTokenReset) {
                    triggeredSetTokenReset = true;
                    raceCtrl.reset();
                    // Clear the queue flag set by reset() so only a missing post-#setToken resetSeq guard would re-set it to true
                    raceCtrl._remountTurnstileQueued = false;
                }
            };
            raceCtrl._hadInheritedDataModel = false;
            raceCtrl._mountingTurnstile = true;
            raceCtrl._widgetId = null;
            raceTok.removeAttribute('data-model');
            raceTok.value = 'tok-for-set-reset';
            raceRoot.setAttribute('data-model', 'on(change)|*');
            raceEvtMap.get('render:finished')?.();
            await new Promise((r) => queueMicrotask(r));
            assert.equal(triggeredSetTokenReset, true, '#setToken("", false) in #syncLiveModelOnRebind() must trigger reset()');
            assert.equal(raceCtrl._remountTurnstileQueued, false, '#syncLiveModelOnRebind() must bail out after reset() in #setToken("", false) instead of falling through');
        } finally {
            raceCtrl.disconnect();
        }
    } finally {
        liveRebindCtrl.disconnect();
        sandbox.window.turnstile = prevTsRebind;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromRebind;
    }

    // 2l. loadTurnstileScript() clears cached promise after resolve (including sync onload)
    const prevTsClear = sandbox.window.turnstile;
    const prevPromClear = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const prevCreateClear = sandbox.document.createElement;
    const prevHeadClear = sandbox.document.head;
    const prevQsClear = sandbox.document.querySelector;
    const clearEl = createEl(['liveux-captcha']);
    const clearBox = createEl();
    const clearCtrl = new sandbox.CaptchaController(clearEl);
    try {
        let scriptLoads = 0;
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.querySelector = () => null;
        sandbox.document.createElement = () => {
            const s = createEl();
            s.tagName = 'SCRIPT';
            return s;
        };
        sandbox.document.head = {
            appendChild: (s) => {
                scriptLoads += 1;
                sandbox.window.turnstile = { render: () => `ts-clr-${scriptLoads}`, remove: () => {} };
                s.onload?.();
            },
        };
        clearCtrl.providerValue = 'turnstile';
        clearCtrl.hasSiteKeyValue = true;
        clearCtrl.siteKeyValue = '1x00000000000000000000AA';
        clearCtrl.hasTurnstileBoxTarget = true;
        clearCtrl.turnstileBoxTarget = clearBox;
        clearCtrl.connect();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(scriptLoads, 1);
        assert.equal(sandbox.window.__liveuxCaptchaTurnstilePromise, null, 'Resolved Turnstile promise must be cleared even on synchronous onload');
        // Removing window.turnstile must trigger a fresh script load instead of returning a stale resolved promise
        sandbox.window.turnstile = undefined;
        clearCtrl.reset();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(scriptLoads, 2, 'Removing window.turnstile after load must reload api.js instead of reusing a stale resolved promise');

        // Async onload path must also clear window.__liveuxCaptchaTurnstilePromise in finishResolve()
        let asyncOnload = null;
        sandbox.window.turnstile = undefined;
        sandbox.document.head = {
            appendChild: (s) => {
                scriptLoads += 1;
                asyncOnload = () => {
                    sandbox.window.turnstile = { render: () => `ts-clr-${scriptLoads}`, remove: () => {} };
                    s.onload?.();
                };
            },
        };
        clearCtrl.reset();
        assert.ok(sandbox.window.__liveuxCaptchaTurnstilePromise !== null, 'Promise must remain cached while async Turnstile script load is pending');
        asyncOnload();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(scriptLoads, 3);
        assert.equal(sandbox.window.__liveuxCaptchaTurnstilePromise, null, 'finishResolve() must clear window.__liveuxCaptchaTurnstilePromise on async onload');
        sandbox.window.turnstile = undefined;
        clearCtrl.reset();
        assert.ok(sandbox.window.__liveuxCaptchaTurnstilePromise !== null);
        asyncOnload();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(scriptLoads, 4, 'Removing window.turnstile after async load must reload api.js instead of reusing a stale resolved promise');
    } finally {
        clearCtrl.disconnect();
        sandbox.window.turnstile = prevTsClear;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromClear;
        sandbox.document.createElement = prevCreateClear;
        sandbox.document.head = prevHeadClear;
        sandbox.document.querySelector = prevQsClear;
    }

    // 2n. Clearing a spent or expired inline-only ALTCHA challenge preserves _inlineChallengeExpired so _onTurboResume() does not throw immediately
    const prevDocAddExp = sandbox.document.addEventListener;
    const prevDocRemExp = sandbox.document.removeEventListener;
    const expDocListeners = new Map();
    sandbox.document.addEventListener = (t, fn) => expDocListeners.set(t, fn);
    sandbox.document.removeEventListener = (t) => expDocListeners.delete(t);
    const expEl = createEl(['liveux-captcha']);
    const expMsg = createEl();
    const expCtrl = new sandbox.CaptchaController(expEl);
    try {
        expCtrl.providerValue = 'altcha';
        expCtrl.modeValue = 'auto';
        expCtrl.hasChallengeUrlValue = false;
        expCtrl.hasChallengeValue = true;
        expCtrl.challengeValue = '{"salt":"spent"}';
        expCtrl.hasMessageTarget = true;
        expCtrl.messageTarget = expMsg;
        expCtrl.connect();
        // Case A: spent inline-only challenge cleared by turbo:before-cache must stay expired across challengeValueChanged('') and turbo:render
        expCtrl._inlineChallengeSubmitted = true;
        expDocListeners.get('turbo:before-cache')?.();
        assert.equal(expCtrl.challengeValue, '');
        assert.equal(expCtrl._inlineChallengeExpired, true, '#resetForCache() must mark spent inline-only challenge as expired');
        expCtrl.challengeValueChanged();
        assert.equal(expCtrl._inlineChallengeExpired, true, 'challengeValueChanged("") must preserve _inlineChallengeExpired');
        expDocListeners.get('turbo:render')?.();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(expCtrl._altchaError, false, '_onTurboResume() must not auto-solve a cleared spent inline challenge into an error state');
        assert.equal(expMsg.textContent, '');

        // Case B: pre-existing expired inline-only challenge stays expired when attribute is cleared/removed
        expCtrl.challengeValue = '';
        expCtrl.challengeValueChanged();
        assert.equal(expCtrl._inlineChallengeExpired, true, 'challengeValueChanged("") must keep a pre-existing _inlineChallengeExpired flag set');

        // Case C: a fresh non-empty inline challenge clears _inlineChallengeExpired back to false
        expCtrl.challengeValue = '{"salt":"fresh"}';
        expCtrl.challengeValueChanged();
        assert.equal(expCtrl._inlineChallengeExpired, false, 'Fresh non-empty inline challenge must clear _inlineChallengeExpired');
    } finally {
        expCtrl.disconnect();
        sandbox.document.addEventListener = prevDocAddExp;
        sandbox.document.removeEventListener = prevDocRemExp;
    }

    // 2o. Turnstile modeValueChanged() skips redundant remount between checkbox/compact/auto, remounts on invisible toggle;
    //     _onFormSubmit ignores events while _cachedForTurbo is true; Shadcn color-mix hover matches --accent.
    const prevTsMode = sandbox.window.turnstile;
    const modeEl = createEl(['liveux-captcha']);
    const modeBox = createEl();
    const modeTok = createEl();
    const modeCtrl = new sandbox.CaptchaController(modeEl);
    try {
        let modeRenderCount = 0;
        modeBox.querySelector = (sel) => (sel === 'iframe' && modeRenderCount > 0 ? { tagName: 'IFRAME' } : null);
        sandbox.window.turnstile = {
            render: () => {
                modeRenderCount += 1;
                return `ts-mode-${modeRenderCount}`;
            },
            remove: () => {},
            reset: () => {},
        };
        modeCtrl.providerValue = 'turnstile';
        modeCtrl.hasSiteKeyValue = true;
        modeCtrl.siteKeyValue = '1x00000000000000000000AA';
        modeCtrl.modeValue = 'checkbox';
        modeCtrl.hasTurnstileBoxTarget = true;
        modeCtrl.turnstileBoxTarget = modeBox;
        modeCtrl.hasTokenInputTarget = true;
        modeCtrl.tokenInputTarget = modeTok;
        modeCtrl.connect();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(modeRenderCount, 1);
        modeTok.value = 'solved-ts-tok';
        modeCtrl.modeValue = 'compact';
        modeCtrl.modeValueChanged('compact', 'checkbox');
        modeCtrl.modeValue = 'auto';
        modeCtrl.modeValueChanged('auto', 'compact');
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(modeRenderCount, 1, 'Switching between checkbox/compact/auto must not destroy a mounted Turnstile widget');
        assert.equal(modeTok.value, 'solved-ts-tok', 'Solved Turnstile token must survive checkbox/compact/auto mode change');
        modeCtrl.modeValue = 'invisible';
        modeCtrl.modeValueChanged('invisible', 'auto');
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(modeRenderCount, 2, 'Toggling into invisible mode must remount Turnstile with interaction-only appearance');
    } finally {
        modeCtrl.disconnect();
        sandbox.window.turnstile = prevTsMode;
    }

    const cacheFormEl = createEl(['liveux-captcha']);
    const cacheFormMsg = createEl();
    const cacheFormTok = createEl();
    cacheFormTok.value = '';
    const cacheForm = createEl();
    const cacheFormListeners = new Map();
    cacheForm.addEventListener = (t, fn) => cacheFormListeners.set(t, fn);
    cacheForm.removeEventListener = (t) => cacheFormListeners.delete(t);
    cacheFormEl.closest = (sel) => (sel === 'form' ? cacheForm : null);
    const cacheFormCtrl = new sandbox.CaptchaController(cacheFormEl);
    try {
        cacheFormCtrl.providerValue = 'altcha';
        cacheFormCtrl.modeValue = 'checkbox';
        cacheFormCtrl.hasTokenInputTarget = true;
        cacheFormCtrl.tokenInputTarget = cacheFormTok;
        cacheFormCtrl.hasMessageTarget = true;
        cacheFormCtrl.messageTarget = cacheFormMsg;
        cacheFormCtrl.errorMissingValue = 'Missing captcha';
        cacheFormCtrl.connect();
        cacheFormCtrl._cachedForTurbo = true;
        let prevented = false;
        cacheFormListeners.get('submit')?.({
            defaultPrevented: false,
            preventDefault: () => {
                prevented = true;
            },
            stopImmediatePropagation: () => {},
        });
        assert.equal(prevented, false, '_onFormSubmit must return early while _cachedForTurbo is true');
        assert.equal(cacheFormEl.classList.contains('liveux-captcha--error'), false);
        assert.equal(cacheFormMsg.textContent, '');
    } finally {
        cacheFormCtrl.disconnect();
    }

    const cssText = fs.readFileSync(path.join(path.dirname(controllerPath), '../styles/captcha.css'), 'utf8');
    assert.match(
        cssText,
        /@supports \(background: color-mix\(in oklab, #000 50%, transparent\)\)[\s\S]*?--liveux-captcha-bg-hover:\s*color-mix\(in oklab,\s*var\(--accent,/,
        'Shadcn color-mix hover rule must use --accent to match the base fallback rule',
    );

    // 2c. resetNonceValueChanged() preserves serverErrorValue even when reset() triggers #mountTurnstile() on Turnstile
    const prevTsRn = sandbox.window.turnstile;
    const rnTsEl = createEl(['liveux-captcha']);
    const rnTsBox = createEl();
    const rnTsMsg = createEl();
    const rnTsCtrl = new sandbox.CaptchaController(rnTsEl);
    rnTsCtrl.providerValue = 'turnstile';
    rnTsCtrl.hasSiteKeyValue = true;
    rnTsCtrl.siteKeyValue = '1x00000000000000000000AA';
    rnTsCtrl.hasTurnstileBoxTarget = true;
    rnTsCtrl.turnstileBoxTarget = rnTsBox;
    rnTsCtrl.hasMessageTarget = true;
    rnTsCtrl.messageTarget = rnTsMsg;
    rnTsCtrl.serverErrorValue = 'Turnstile verification failed';
    try {
        sandbox.window.turnstile = {
            render: () => 'ts-rn-remount',
            remove: () => {},
        };
        rnTsCtrl.connect();
        rnTsCtrl._widgetId = null;
        rnTsCtrl._hasActiveServerError = false;
        rnTsCtrl.resetNonceValueChanged('nonce-ts-remount-1');
        assert.equal(rnTsCtrl._preserveResetError, true, 'resetNonceValueChanged() must preserve serverErrorValue when reset() remounts Turnstile');
        assert.equal(rnTsMsg.textContent, 'Turnstile verification failed');
    } finally {
        rnTsCtrl.disconnect();
        sandbox.window.turnstile = prevTsRn;
    }

    // 2d. #resetForCache() tolerates clobbered element.removeAttribute and element.classList without throwing
    const prevDocAdd = sandbox.document.addEventListener;
    const prevDocRem = sandbox.document.removeEventListener;
    const isoDocListeners = new Map();
    sandbox.document.addEventListener = (t, fn) => isoDocListeners.set(t, fn);
    sandbox.document.removeEventListener = (t) => isoDocListeners.delete(t);
    const clobCacheEl = createEl(['liveux-captcha']);
    Object.defineProperty(clobCacheEl, 'removeAttribute', { value: { tagName: 'INPUT' } });
    Object.defineProperty(clobCacheEl, 'classList', { value: { tagName: 'INPUT' } });
    const clobCacheCtrl = new sandbox.CaptchaController(clobCacheEl);
    try {
        clobCacheCtrl.providerValue = 'altcha';
        clobCacheCtrl.challengeValue = '{"salt":"x"}';
        clobCacheCtrl.connect();
        clobCacheCtrl._inlineChallengeSubmitted = true;
        assert.equal(typeof isoDocListeners.get('turbo:before-cache'), 'function');
        assert.doesNotThrow(() => isoDocListeners.get('turbo:before-cache')());
        assert.equal(clobCacheCtrl._cachedForTurbo, true, 'turbo:before-cache must set _cachedForTurbo even with clobbered DOM props');
        assert.equal(clobCacheCtrl.challengeValue, '', '#resetForCache() must clear spent challengeValue even with clobbered removeAttribute');
    } finally {
        clobCacheCtrl.disconnect();
        sandbox.document.addEventListener = prevDocAdd;
        sandbox.document.removeEventListener = prevDocRem;
    }

    // 2e. _onTurboMorphElement() microtask skips clearing newer resetNonce error set before microtask flush
    const morphRaceEl = createEl(['liveux-captcha']);
    const morphRaceMsg = createEl();
    const morphRaceCtrl = new sandbox.CaptchaController(morphRaceEl);
    morphRaceCtrl.providerValue = 'altcha';
    morphRaceCtrl.modeValue = 'checkbox';
    morphRaceCtrl.serverErrorValue = '';
    morphRaceCtrl.hasMessageTarget = true;
    morphRaceCtrl.messageTarget = morphRaceMsg;
    morphRaceCtrl.connect();
    try {
        morphRaceCtrl._onTurboMorphElement({ target: morphRaceEl });
        morphRaceCtrl.serverErrorValue = 'New nonce error';
        morphRaceCtrl.resetNonceValueChanged('nonce-after-morph-1');
        await new Promise((r) => queueMicrotask(r));
        assert.equal(morphRaceCtrl._preserveResetError, true, 'Stale morph microtask must not clear newer resetNonce error');
        assert.equal(morphRaceMsg.textContent, 'New nonce error');
    } finally {
        morphRaceCtrl.disconnect();
    }

    // 2f. Cached CSP nonce survives removal of the sole server-rendered Turnstile script on retry,
    //     and a fresh rotated live-DOM nonce (Turbo Drive navigation) takes precedence over the cached nonce
    const prevReadyN = sandbox.document.readyState;
    const prevQsN = sandbox.document.querySelector;
    const prevCreateN = sandbox.document.createElement;
    const prevHeadN = sandbox.document.head;
    const prevTsN = sandbox.window.turnstile;
    const prevPromN = sandbox.window.__liveuxCaptchaTurnstilePromise;
    const nEl = createEl(['liveux-captcha']);
    const nBox = createEl();
    const nCtrl = new sandbox.CaptchaController(nEl);
    nCtrl.providerValue = 'turnstile';
    nCtrl.hasSiteKeyValue = true;
    nCtrl.siteKeyValue = '1x00000000000000000000AA';
    nCtrl.hasTurnstileBoxTarget = true;
    nCtrl.turnstileBoxTarget = nBox;
    try {
        const nonceScript = createEl();
        nonceScript.tagName = 'SCRIPT';
        nonceScript.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        nonceScript.nonce = 'sole-csp-nonce-123';
        nonceScript.parentNode = { removeChild: () => {} };
        const scriptLoadListeners = new Map();
        nonceScript.addEventListener = (t, fn) => scriptLoadListeners.set(t, fn);
        sandbox.document.readyState = 'loading';
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.querySelector = (sel) => (sel.includes('challenges.cloudflare.com/turnstile') ? nonceScript : null);
        nCtrl.connect();
        scriptLoadListeners.get('error')?.();
        await new Promise((r) => setTimeout(r, 10));
        let retriedNonce = '';
        sandbox.document.readyState = 'complete';
        sandbox.document.querySelector = () => null;
        const retryScript = createEl();
        retryScript.tagName = 'SCRIPT';
        sandbox.document.createElement = () => retryScript;
        sandbox.document.head = {
            appendChild: (s) => {
                retriedNonce = s.nonce || '';
                sandbox.window.turnstile = { render: () => 'ts-retried-nonce', remove: () => {} };
                s.onload?.();
            },
        };
        nCtrl.reset();
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(retriedNonce, 'sole-csp-nonce-123', 'Turnstile retry must reuse cached CSP nonce after sole script removal');

        // Rotated nonce on a new Turbo Drive page must win over cached sole-csp-nonce-123
        let rotatedNonce = '';
        sandbox.window.turnstile = undefined;
        sandbox.window.__liveuxCaptchaTurnstilePromise = null;
        sandbox.document.querySelector = (sel) => (sel.includes('meta[name="csp-nonce"]') ? { getAttribute: () => 'rotated-live-nonce-456' } : null);
        const rotScript = createEl();
        rotScript.tagName = 'SCRIPT';
        sandbox.document.createElement = () => rotScript;
        sandbox.document.head = {
            appendChild: (s) => {
                rotatedNonce = s.nonce || '';
                sandbox.window.turnstile = { render: () => 'ts-rotated-nonce', remove: () => {} };
                s.onload?.();
            },
        };
        nCtrl.reset();
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(rotatedNonce, 'rotated-live-nonce-456', 'Fresh live-DOM CSP nonce must override cached lastTurnstileNonce');
    } finally {
        nCtrl.disconnect();
        sandbox.document.readyState = prevReadyN;
        sandbox.document.querySelector = prevQsN;
        sandbox.document.createElement = prevCreateN;
        sandbox.document.head = prevHeadN;
        sandbox.window.turnstile = prevTsN;
        sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromN;
    }

    // 4. #syncLiveModelOnRebind() rejects malformed/foreign tokens; _onLiveConnect ignores _cachedForTurbo;
    //    Turnstile callback rejects whitespace/non-string tokens; load-error elements set role="alert".
    {
        // (a) #syncLiveModelOnRebind() rejects garbage/unverified token when data-model attaches
        const gRoot = createEl();
        const gEl = createEl(['liveux-captcha']);
        const gTok = createEl();
        gTok.value = 'garbage';
        gRoot.setAttribute('data-controller', 'live');
        gEl.closest = (sel) => (sel.includes('data-controller') ? gRoot : null);
        gTok.closest = (sel) => (sel.includes('data-controller') ? gRoot : null);
        const gEvtMap = new Map();
        const gStoreSets = [];
        gRoot.__component = {
            valueStore: { set: (k, v) => gStoreSets.push([k, v]), get: () => '' },
            on: (t, fn) => gEvtMap.set(t, fn),
            off: (t) => gEvtMap.delete(t),
        };
        const gCtrl = new sandbox.CaptchaController(gEl);
        try {
            gCtrl.providerValue = 'altcha';
            gCtrl.modeValue = 'checkbox';
            gCtrl.hasTokenInputTarget = true;
            gCtrl.tokenInputTarget = gTok;
            gCtrl.connect();
            gCtrl._lastSolvedToken = '';
            gTok.value = 'garbage';
            gRoot.setAttribute('data-model', 'on(change)|*');
            gEvtMap.get('render:finished')?.();
            await new Promise((r) => queueMicrotask(r));
            assert.equal(gCtrl._lastSolvedToken, '', '#syncLiveModelOnRebind() must not promote unverified/garbage token into _lastSolvedToken');
            assert.equal(gTok.value, '', '#syncLiveModelOnRebind() must clear unverified/garbage token on LiveComponent bind');
            assert.equal(gStoreSets.some(([, v]) => v === 'garbage'), false);
        } finally {
            gCtrl.disconnect();
        }

        // (b) _onLiveConnect ignores events while _cachedForTurbo is true
        const lcRoot = createEl();
        const lcEl = createEl(['liveux-captcha']);
        const lcTok = createEl();
        lcTok.value = 'stale-cached-tok';
        const lcListeners = new Map();
        lcRoot.setAttribute('data-controller', 'live');
        lcRoot.addEventListener = (t, fn) => lcListeners.set(t, fn);
        lcRoot.removeEventListener = (t) => lcListeners.delete(t);
        lcEl.closest = (sel) => (sel.includes('data-controller') ? lcRoot : null);
        let lcDispatched = 0;
        lcTok.dispatchEvent = () => {
            lcDispatched += 1;
        };
        const lcCtrl = new sandbox.CaptchaController(lcEl);
        try {
            lcCtrl.providerValue = 'altcha';
            lcCtrl.modeValue = 'checkbox';
            lcCtrl.hasTokenInputTarget = true;
            lcCtrl.tokenInputTarget = lcTok;
            lcCtrl.connect();
            lcCtrl._cachedForTurbo = true;
            lcCtrl._lastSolvedToken = 'stale-cached-tok';
            lcCtrl._tokenExpiresAt = Math.floor(Date.now() / 1000) + 60;
            lcDispatched = 0;
            lcListeners.get('live:connect')?.({ target: lcRoot, detail: { component: { on: () => {}, off: () => {} } } });
            assert.equal(lcDispatched, 0, '_onLiveConnect must return early while _cachedForTurbo is true');
        } finally {
            lcCtrl.disconnect();
        }

        // (c) Turnstile callback rejects whitespace-only and non-string truthy tokens; #renderTurnstileLoadError() sets role="alert"
        const prevTsCb = sandbox.window.turnstile;
        const cbEl = createEl(['liveux-captcha']);
        const cbBox = createEl();
        const cbTok = createEl();
        let cbBoxNodes = [];
        cbBox.replaceChildren = (...nodes) => {
            cbBoxNodes = nodes;
        };
        let capturedTsCallback = null;
        let shouldThrowTsCb = false;
        const cbCtrl = new sandbox.CaptchaController(cbEl);
        try {
            sandbox.window.turnstile = {
                render: (_box, opts) => {
                    if (shouldThrowTsCb) {
                        throw new Error('boom');
                    }
                    capturedTsCallback = opts.callback;
                    return 'ts-cb-1';
                },
                remove: () => {},
                reset: () => {},
            };
            cbCtrl.providerValue = 'turnstile';
            cbCtrl.hasSiteKeyValue = true;
            cbCtrl.siteKeyValue = '1x00000000000000000000AA';
            cbCtrl.turnstileErrorValue = 'Turnstile failed';
            cbCtrl.hasTurnstileBoxTarget = true;
            cbCtrl.turnstileBoxTarget = cbBox;
            cbCtrl.hasTokenInputTarget = true;
            cbCtrl.tokenInputTarget = cbTok;
            cbCtrl.connect();
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(typeof capturedTsCallback, 'function');
            capturedTsCallback('   ');
            assert.equal(cbTok.value, '', 'Whitespace-only Turnstile token must be rejected');
            assert.equal(cbEl.classList.contains('liveux-captcha--verified'), false);
            capturedTsCallback(true);
            assert.equal(cbTok.value, '', 'Non-string truthy Turnstile token must be rejected');
            assert.equal(cbEl.classList.contains('liveux-captcha--verified'), false);
            capturedTsCallback('  tok\r\n  ');
            assert.equal(cbTok.value, '', 'Turnstile token with whitespace/control chars must be rejected');
            assert.equal(cbEl.classList.contains('liveux-captcha--verified'), false);
            capturedTsCallback('a'.repeat(4097));
            assert.equal(cbTok.value, '', 'Oversized Turnstile token (>4096) must be rejected');
            assert.equal(cbEl.classList.contains('liveux-captcha--verified'), false);
            capturedTsCallback('valid-ts-token');
            assert.equal(cbTok.value, 'valid-ts-token');
            assert.equal(cbEl.classList.contains('liveux-captcha--verified'), true);

            shouldThrowTsCb = true;
            cbCtrl._widgetId = null;
            cbCtrl.reset();
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(cbBoxNodes[0]?.getAttribute('role'), 'alert', '#renderTurnstileLoadError() must set role="alert" on error paragraph');
        } finally {
            cbCtrl.disconnect();
            sandbox.window.turnstile = prevTsCb;
        }

        // (d) Static checks for index.html and demo/index.html Turnstile callback validation & role="alert"
        const pgHtml = fs.readFileSync(path.join(path.dirname(controllerPath), '../../index.html'), 'utf8');
        const demoHtml = fs.readFileSync(path.join(path.dirname(controllerPath), '../../demo/index.html'), 'utf8');
        assert.match(pgHtml, /callback:\s*\(token\)\s*=>\s*\{[\s\S]{0,180}typeof token !== 'string' \|\| token\.trim\(\) === ''/);
        assert.match(pgHtml, /p\.className = 'liveux-captcha__turnstile-error';\s*p\.setAttribute\('role', 'alert'\);/);
        assert.match(demoHtml, /msg\.className = 'liveux-captcha__turnstile-error';\s*msg\.setAttribute\('role', 'alert'\);/);

        // (e) #acquireAltchaChallenge rejects protocol-relative, backslash-relative, authority-less, and cross-origin challenge URLs
        const urlEl = createEl(['liveux-captcha']);
        const urlCtrl = new sandbox.CaptchaController(urlEl);
        const prevFetchUrl = sandbox.fetch;
        const prevUrlCtor = sandbox.URL;
        try {
            const TestUrl = class extends URL {};
            TestUrl.createObjectURL = () => 'blob:test';
            TestUrl.revokeObjectURL = () => {};
            sandbox.URL = TestUrl;
            let fetchHit = false;
            sandbox.fetch = async () => {
                fetchHit = true;
                return { ok: true, json: async () => ({}) };
            };
            urlCtrl.providerValue = 'altcha';
            urlCtrl.modeValue = 'checkbox';
            urlCtrl.hasChallengeUrlValue = true;
            urlCtrl.connect();
            for (const badUrl of [
                '//attacker.example/challenge',
                '/\\attacker.example/challenge',
                'https:attacker.example/challenge',
                'https://attacker.example/challenge',
            ]) {
                urlCtrl.reset();
                urlCtrl.challengeUrlValue = badUrl;
                assert.equal(await urlCtrl.solveAltcha(), false, `Must reject unsafe challengeUrl: ${badUrl}`);
            }
            assert.equal(fetchHit, false);
        } finally {
            urlCtrl.disconnect();
            sandbox.fetch = prevFetchUrl;
            sandbox.URL = prevUrlCtor;
        }

        // (f) Non-LiveComponent <form data-model="..."> must not be mutated into a LiveComponent token binding
        const nonLiveForm = createEl();
        nonLiveForm.tagName = 'FORM';
        nonLiveForm.setAttribute('data-model', 'vueModel');
        const nonLiveEl = createEl(['liveux-captcha']);
        const nonLiveTok = createEl();
        nonLiveTok.name = 'contact[captcha]';
        nonLiveEl.closest = (sel) => (sel === 'form' ? nonLiveForm : null);
        const nonLiveCtrl = new sandbox.CaptchaController(nonLiveEl);
        try {
            nonLiveCtrl.providerValue = 'altcha';
            nonLiveCtrl.modeValue = 'checkbox';
            nonLiveCtrl.hasTokenInputTarget = true;
            nonLiveCtrl.tokenInputTarget = nonLiveTok;
            nonLiveCtrl.connect();
            assert.equal(nonLiveTok.hasAttribute('data-model'), false, 'Non-LiveComponent form with data-model must not receive LiveComponent data-model mutation');
            assert.equal(nonLiveTok.dataset.model, undefined, 'Non-LiveComponent form must not set dataset.model');
        } finally {
            nonLiveCtrl.disconnect();
        }

        // (g) Strict base64 check rejects whitespace-padded / unpadded ALTCHA tokens on connect()
        const b64Salt = `aabbccddeeff001122334455?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const validB64 = Buffer.from(JSON.stringify({
            algorithm: 'SHA-256',
            challenge: 'a'.repeat(64),
            number: 1,
            salt: b64Salt,
            signature: 'b'.repeat(64),
        })).toString('base64');
        const b64El = createEl(['liveux-captcha', 'liveux-captcha--verified']);
        const b64Tok = createEl();
        b64Tok.value = `  ${validB64}\n`;
        const b64Ctrl = new sandbox.CaptchaController(b64El);
        try {
            b64Ctrl.providerValue = 'altcha';
            b64Ctrl.modeValue = 'checkbox';
            b64Ctrl.hasTokenInputTarget = true;
            b64Ctrl.tokenInputTarget = b64Tok;
            b64Ctrl.connect();
            assert.equal(b64Ctrl._lastSolvedToken, '', 'Whitespace-padded non-canonical base64 ALTCHA token must not be accepted on connect()');
        } finally {
            b64Ctrl.disconnect();
        }

        // (h) #acquireAltchaChallenge ignores cross-origin <base href>, canonicalizes fetchUrl to absolute href after ?form= rewrite, rejects \\, and handles about:srcdoc
        const baseTestEl = createEl(['liveux-captcha']);
        const baseTestTok = createEl();
        const baseTestCtrl = new sandbox.CaptchaController(baseTestEl);
        const prevFetchBase = sandbox.fetch;
        const prevUrlBase = sandbox.URL;
        const prevLocBase = sandbox.window.location;
        const prevWinOrigin = sandbox.window.origin;
        const prevDocBaseUri = sandbox.document.baseURI;
        try {
            const TestUrl = class extends URL {};
            TestUrl.createObjectURL = () => 'blob:https://example.test/1';
            TestUrl.revokeObjectURL = () => {};
            sandbox.URL = TestUrl;
            const fetchedAbsoluteUrls = [];
            const baseSalt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 120}&s=1&`;
            const baseChal = {
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(baseSalt + '1').digest('hex'),
                maxnumber: 10,
                salt: baseSalt,
                signature: 'd'.repeat(64),
            };
            sandbox.fetch = async (u) => {
                fetchedAbsoluteUrls.push(String(u));
                return {
                    ok: true,
                    headers: { get: (k) => (k === 'content-type' ? 'application/json' : null) },
                    text: async () => JSON.stringify(baseChal),
                };
            };
            sandbox.document.baseURI = 'https://attacker.example/hijack/';
            baseTestCtrl.providerValue = 'altcha';
            baseTestCtrl.modeValue = 'checkbox';
            baseTestCtrl.formValue = 'login';
            baseTestCtrl.hasChallengeUrlValue = true;
            baseTestCtrl.challengeUrlValue = 'altcha-challenge';
            baseTestCtrl.hasTokenInputTarget = true;
            baseTestCtrl.tokenInputTarget = baseTestTok;
            baseTestCtrl.connect();
            baseTestCtrl.formValue = 'checkout';
            baseTestCtrl.formValueChanged('checkout', 'login');
            assert.equal(await baseTestCtrl.solveAltcha(), true);
            assert.deepEqual(
                fetchedAbsoluteUrls,
                ['https://example.test/altcha-challenge?form=checkout'],
                'Cross-origin <base href> must be ignored and fetch() must receive an absolute canonical same-origin URL',
            );

            // Rejects backslash-leading scheme-relative URL
            baseTestCtrl.reset();
            baseTestCtrl.challengeUrlValue = '\\\\attacker.example/challenge';
            assert.equal(await baseTestCtrl.solveAltcha(), false, 'Must reject \\\\ scheme-relative challengeUrl');

            // Supports about:srcdoc (window.location.origin === 'null', window.origin === 'https://example.test')
            fetchedAbsoluteUrls.length = 0;
            sandbox.window.location = { href: 'about:srcdoc', origin: 'null' };
            sandbox.window.origin = 'https://example.test';
            baseTestCtrl.reset();
            baseTestCtrl.challengeUrlValue = '/_captcha/altcha-challenge';
            assert.equal(await baseTestCtrl.solveAltcha(), true, 'Same-origin about:srcdoc iframe must resolve via window.origin');
            assert.deepEqual(fetchedAbsoluteUrls, ['https://example.test/_captcha/altcha-challenge?form=checkout']);

            // Fails closed in opaque sandboxed origin where both origins are 'null'
            sandbox.window.origin = 'null';
            baseTestCtrl.reset();
            assert.equal(await baseTestCtrl.solveAltcha(), false, 'Opaque null origin must fail closed');
        } finally {
            baseTestCtrl.disconnect();
            sandbox.fetch = prevFetchBase;
            sandbox.URL = prevUrlBase;
            sandbox.window.location = prevLocBase;
            sandbox.window.origin = prevWinOrigin;
            sandbox.document.baseURI = prevDocBaseUri;
        }

        // (i) Trusted Types policy 'liveux-captcha' wraps Turnstile <script> src, rejects untrusted URLs, and ignores DOM-clobbered trustedTypes
        const prevTt = sandbox.window.trustedTypes;
        const prevCreateTt = sandbox.document.createElement;
        const prevHeadTt = sandbox.document.head;
        const prevQsTt = sandbox.document.querySelector;
        const prevTsTt = sandbox.window.turnstile;
        const prevPromTt = sandbox.window.__liveuxCaptchaTurnstilePromise;
        const ttEl = createEl(['liveux-captcha']);
        const ttBox = createEl();
        const ttCtrl = new sandbox.CaptchaController(ttEl);
        try {
            let createdPolicyDef = null;
            let assignedRawSrc = null;
            class MockTrustedScriptURL {
                constructor(val) {
                    this._val = val;
                }
                toString() {
                    return this._val;
                }
            }
            sandbox.window.trustedTypes = {
                createPolicy: (name, rules) => {
                    assert.equal(name, 'liveux-captcha');
                    createdPolicyDef = rules;
                    return {
                        createScriptURL: (u) => new MockTrustedScriptURL(rules.createScriptURL(u)),
                    };
                },
            };
            sandbox.window.turnstile = undefined;
            sandbox.window.__liveuxCaptchaTurnstilePromise = null;
            sandbox.document.querySelector = () => null;
            sandbox.document.createElement = () => {
                const s = createEl();
                s.tagName = 'SCRIPT';
                Object.defineProperty(s, 'src', {
                    get() {
                        return assignedRawSrc ? String(assignedRawSrc) : '';
                    },
                    set(v) {
                        if (!(v instanceof MockTrustedScriptURL)) {
                            throw new TypeError('TrustedScriptURL required');
                        }
                        assignedRawSrc = v;
                    },
                });
                return s;
            };
            sandbox.document.head = {
                tagName: 'HEAD',
                appendChild: (s) => {
                    sandbox.window.turnstile = { render: () => 'tt-wid-1', remove: () => {} };
                    s.onload?.();
                },
            };
            ttCtrl.providerValue = 'turnstile';
            ttCtrl.hasSiteKeyValue = true;
            ttCtrl.siteKeyValue = '1x00000000000000000000AA';
            ttCtrl.hasTurnstileBoxTarget = true;
            ttCtrl.turnstileBoxTarget = ttBox;
            ttCtrl.connect();
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(ttCtrl._widgetId, 'tt-wid-1', 'Turnstile must mount cleanly when TrustedScriptURL is enforced');
            assert.ok(assignedRawSrc instanceof MockTrustedScriptURL);
            assert.throws(
                () => createdPolicyDef.createScriptURL('https://evil.example/x.js'),
                /Blocked script URL/,
                'Trusted Types policy must block non-allowlisted script URLs',
            );

            // DOM-clobbered window.trustedTypes (nodeType === 1) must be ignored cleanly without invoking createPolicy
            let clobberCalled = false;
            let rawStringSrc = null;
            sandbox.window.trustedTypes = {
                nodeType: 1,
                createPolicy: () => {
                    clobberCalled = true;
                    throw new Error('clobbered trustedTypes must not be called');
                },
            };
            sandbox.window.turnstile = undefined;
            sandbox.window.__liveuxCaptchaTurnstilePromise = null;
            sandbox.document.createElement = () => {
                const s = createEl();
                s.tagName = 'SCRIPT';
                Object.defineProperty(s, 'src', {
                    get() {
                        return rawStringSrc || '';
                    },
                    set(v) {
                        rawStringSrc = v;
                    },
                });
                return s;
            };
            const clobberTtCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
            try {
                clobberTtCtrl.providerValue = 'turnstile';
                clobberTtCtrl.hasSiteKeyValue = true;
                clobberTtCtrl.siteKeyValue = '1x00000000000000000000AA';
                clobberTtCtrl.hasTurnstileBoxTarget = true;
                clobberTtCtrl.turnstileBoxTarget = createEl();
                clobberTtCtrl.connect();
                await new Promise((r) => setTimeout(r, 15));
                assert.equal(clobberCalled, false, 'DOM-clobbered window.trustedTypes must not be invoked');
                assert.equal(rawStringSrc, 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit');
                assert.equal(clobberTtCtrl._widgetId, 'tt-wid-1');
            } finally {
                clobberTtCtrl.disconnect();
            }
        } finally {
            ttCtrl.disconnect();
            sandbox.window.trustedTypes = prevTt;
            sandbox.document.createElement = prevCreateTt;
            sandbox.document.head = prevHeadTt;
            sandbox.document.querySelector = prevQsTt;
            sandbox.window.turnstile = prevTsTt;
            sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromTt;
        }

        // (j) DOM reparenting (disconnect -> connect) purges already-submitted inline ALTCHA tokens and preserves scope change flags
        const repSubSalt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        const repSubChal = JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(repSubSalt + '3').digest('hex'),
            maxnumber: 20,
            salt: repSubSalt,
            signature: 'e'.repeat(64),
        });
        const repSubEl = createEl(['liveux-captcha']);
        const repSubTok = createEl();
        const repSubCtrl = new sandbox.CaptchaController(repSubEl);
        try {
            repSubCtrl.providerValue = 'altcha';
            repSubCtrl.modeValue = 'checkbox';
            repSubCtrl.formValue = 'login';
            repSubCtrl.hasChallengeValue = true;
            repSubCtrl.challengeValue = repSubChal;
            repSubCtrl.hasChallengeUrlValue = false;
            repSubCtrl.hasTokenInputTarget = true;
            repSubCtrl.tokenInputTarget = repSubTok;
            repSubCtrl.connect();
            assert.equal(await repSubCtrl.solveAltcha(), true);
            assert.ok(repSubTok.value !== '');
            repSubCtrl._inlineChallengeSubmitted = true;
            repSubCtrl.disconnect();
            repSubCtrl.connect();
            assert.equal(repSubTok.value, '', 'Already-submitted single-use inline ALTCHA token must be purged on reconnect');
            assert.equal(repSubCtrl._inlineChallengeSubmitted, true, '_inlineChallengeSubmitted must survive disconnect/connect for the same inline challenge');
            assert.equal(await repSubCtrl.solveAltcha(), false, 'Submitted inline-only challenge must stay unsolvable after reconnect');
        } finally {
            repSubCtrl.disconnect();
        }

        // (k) Outer non-LiveComponent <form data-model="vueModel"> wrapping <div data-controller="live"> must not leak inherited data-model
        const outerVueForm = createEl();
        outerVueForm.tagName = 'FORM';
        outerVueForm.setAttribute('data-model', 'vueOuter');
        const innerLiveWrap = createEl();
        innerLiveWrap.setAttribute('data-controller', 'live');
        innerLiveWrap.parentElement = outerVueForm;
        const innerWidgetEl = createEl(['liveux-captcha']);
        innerWidgetEl.parentElement = innerLiveWrap;
        innerWidgetEl.closest = (sel) => {
            if (sel.includes('live')) return innerLiveWrap;
            if (sel === 'form') return outerVueForm;
            return null;
        };
        const innerTokEl = createEl();
        innerTokEl.name = 'unmapped_field';
        innerTokEl.parentElement = innerWidgetEl;
        innerTokEl.form = outerVueForm;
        const outerLeakCtrl = new sandbox.CaptchaController(innerWidgetEl);
        try {
            outerLeakCtrl.providerValue = 'altcha';
            outerLeakCtrl.modeValue = 'checkbox';
            outerLeakCtrl.hasTokenInputTarget = true;
            outerLeakCtrl.tokenInputTarget = innerTokEl;
            outerLeakCtrl.connect();
            assert.equal(innerTokEl.hasAttribute('data-model'), false, 'Outer non-LiveComponent <form data-model> wrapping liveEl must not mutate inner token input');
            assert.equal(innerTokEl.dataset.model, undefined);
        } finally {
            outerLeakCtrl.disconnect();
        }

        // (l) A same-origin challenge URL that redirects to another origin must be rejected after fetch()
        const redirEl = createEl(['liveux-captcha']);
        const redirTok = createEl();
        const redirCtrl = new sandbox.CaptchaController(redirEl);
        const prevFetchRedir = sandbox.fetch;
        const prevUrlRedir = sandbox.URL;
        try {
            const TestUrl = class extends URL {};
            TestUrl.createObjectURL = () => 'blob:https://example.test/2';
            TestUrl.revokeObjectURL = () => {};
            sandbox.URL = TestUrl;
            const redirSalt = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 120}&s=1&`;
            let redirBodyRead = false;
            sandbox.fetch = async () => ({
                ok: true,
                url: 'https://attacker.example/pow',
                headers: { get: (k) => (k === 'content-type' ? 'application/json' : null) },
                text: async () => {
                    redirBodyRead = true;
                    return JSON.stringify({
                        algorithm: 'SHA-256',
                        challenge: crypto.createHash('sha256').update(redirSalt + '1').digest('hex'),
                        maxnumber: 10,
                        salt: redirSalt,
                        signature: 'f'.repeat(64),
                    });
                },
            });
            redirCtrl.providerValue = 'altcha';
            redirCtrl.modeValue = 'checkbox';
            redirCtrl.hasChallengeUrlValue = true;
            redirCtrl.challengeUrlValue = '/_captcha/altcha-challenge';
            redirCtrl.hasTokenInputTarget = true;
            redirCtrl.tokenInputTarget = redirTok;
            redirCtrl.connect();
            assert.equal(await redirCtrl.solveAltcha(), false, 'Cross-origin redirect target must be rejected');
            assert.equal(redirBodyRead, false, 'Redirected challenge body must not be read');
            assert.equal(redirTok.value, '');
        } finally {
            redirCtrl.disconnect();
            sandbox.fetch = prevFetchRedir;
            sandbox.URL = prevUrlRedir;
        }

        // (m) A frozen TrustedTypePolicy is created once and reused on later script loads (createPolicy throws on duplicate names)
        const prevTtFrozen = sandbox.window.trustedTypes;
        const prevCreateFrozen = sandbox.document.createElement;
        const prevHeadFrozen = sandbox.document.head;
        const prevQsFrozen = sandbox.document.querySelector;
        const prevTsFrozen = sandbox.window.turnstile;
        const prevPromFrozen = sandbox.window.__liveuxCaptchaTurnstilePromise;
        const frozenCtrls = [];
        try {
            class FrozenTrustedScriptURL {
                constructor(val) {
                    this._val = val;
                }
                toString() {
                    return this._val;
                }
            }
            let createPolicyCalls = 0;
            sandbox.window.trustedTypes = {
                createPolicy: (name, rules) => {
                    createPolicyCalls += 1;
                    if (createPolicyCalls > 1) {
                        throw new TypeError(`Policy ${name} already exists`);
                    }
                    return Object.freeze({ createScriptURL: (u) => new FrozenTrustedScriptURL(rules.createScriptURL(u)) });
                },
            };
            const assignedSrcs = [];
            sandbox.document.querySelector = () => null;
            sandbox.document.createElement = () => {
                const s = createEl();
                s.tagName = 'SCRIPT';
                Object.defineProperty(s, 'src', {
                    get() {
                        return '';
                    },
                    set(v) {
                        if (!(v instanceof FrozenTrustedScriptURL)) {
                            throw new TypeError('TrustedScriptURL required');
                        }
                        assignedSrcs.push(v);
                    },
                });
                return s;
            };
            sandbox.document.head = {
                tagName: 'HEAD',
                appendChild: (s) => {
                    sandbox.window.turnstile = { render: () => `frozen-wid-${assignedSrcs.length}`, remove: () => {} };
                    s.onload?.();
                },
            };
            for (let round = 0; round < 2; round += 1) {
                sandbox.window.turnstile = undefined;
                sandbox.window.__liveuxCaptchaTurnstilePromise = null;
                const frozenCtrl = new sandbox.CaptchaController(createEl(['liveux-captcha']));
                frozenCtrls.push(frozenCtrl);
                frozenCtrl.providerValue = 'turnstile';
                frozenCtrl.hasSiteKeyValue = true;
                frozenCtrl.siteKeyValue = '1x00000000000000000000AA';
                frozenCtrl.hasTurnstileBoxTarget = true;
                frozenCtrl.turnstileBoxTarget = createEl();
                frozenCtrl.connect();
                await new Promise((r) => setTimeout(r, 15));
                assert.equal(frozenCtrl._widgetId, `frozen-wid-${round + 1}`, `Turnstile load #${round + 1} must succeed with a frozen policy`);
            }
            assert.equal(createPolicyCalls, 1, 'createPolicy() must be called once per Trusted Types factory');
            assert.equal(assignedSrcs.length, 2);
        } finally {
            frozenCtrls.forEach((c) => c.disconnect());
            sandbox.window.trustedTypes = prevTtFrozen;
            sandbox.document.createElement = prevCreateFrozen;
            sandbox.document.head = prevHeadFrozen;
            sandbox.document.querySelector = prevQsFrozen;
            sandbox.window.turnstile = prevTsFrozen;
            sandbox.window.__liveuxCaptchaTurnstilePromise = prevPromFrozen;
        }

        // (n) Stimulus ValueObserver pre-connect challengeValueChanged guard, connect() salt/token/short-TTL checks,
        //     _pendingSubmitter cleanup, late external form _onReset rebind, OS matchMedia & post-expiry Turnstile theme drift,
        //     and #syncLiveModelOnRebind error banner cleanup
        {
            // 1. challengeValueChanged() firing while _disconnected !== false (Stimulus ValueObserver.start() before connect())
            const voSalt1 = `11223344556677889900aabb?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
            const voChal1 = JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(`${voSalt1}2`).digest('hex'),
                maxnumber: 20,
                salt: voSalt1,
                signature: 'a'.repeat(64),
            });
            const voSalt2 = `bb0099887766554433221100?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
            const voChal2 = JSON.stringify({
                algorithm: 'SHA-256',
                challenge: crypto.createHash('sha256').update(`${voSalt2}3`).digest('hex'),
                maxnumber: 20,
                salt: voSalt2,
                signature: 'b'.repeat(64),
            });
            const voEl = createEl(['liveux-captcha']);
            const voTok = createEl();
            const voCtrl = new sandbox.CaptchaController(voEl);
            try {
                voCtrl.providerValue = 'altcha';
                voCtrl.modeValue = 'checkbox';
                voCtrl.formValue = 'login';
                voCtrl.hasChallengeValue = true;
                voCtrl.challengeValue = voChal1;
                voCtrl.hasChallengeUrlValue = false;
                voCtrl.hasTokenInputTarget = true;
                voCtrl.tokenInputTarget = voTok;
                voCtrl.challengeValueChanged();
                voCtrl.connect();
                assert.equal(await voCtrl.solveAltcha(), true);
                const spentVoToken = voTok.value;
                assert.ok(spentVoToken !== '');
                voCtrl._inlineChallengeSubmitted = true;
                voCtrl._solvedTokenSubmitted = true;
                voCtrl.disconnect();
                // Stimulus ValueObserver.start() runs challengeValueChanged() BEFORE connect() on reconnect
                voCtrl.challengeValueChanged();
                voCtrl.connect();
                assert.equal(voTok.value, '', 'Pre-connect challengeValueChanged() must not resurrect a spent single-use token');
                assert.equal(voCtrl._inlineChallengeSubmitted, true);

                // Cross-scope reconnect with a fresh challenge C2 must stay solvable even when challengeValueChanged() fires before connect()
                voCtrl.disconnect();
                voCtrl.formValue = 'contact';
                voCtrl.challengeValue = voChal2;
                voCtrl.challengeValueChanged();
                voCtrl.connect();
                assert.equal(voCtrl._inlineChallengeExpired, false, 'Fresh cross-scope challenge must not be expired on reconnect');
                assert.equal(await voCtrl.solveAltcha(), true, 'Fresh cross-scope challenge must solve cleanly after reconnect');

                // Foreign/mutated DOM token on reconnect or mismatched inline salt must be rejected without burning fresh inline challenge
                const voSalt3 = `ccddeeff0011223344556677?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
                const voChal3 = JSON.stringify({
                    algorithm: 'SHA-256',
                    challenge: crypto.createHash('sha256').update(`${voSalt3}1`).digest('hex'),
                    maxnumber: 20,
                    salt: voSalt3,
                    signature: 'c'.repeat(64),
                });
                voCtrl.disconnect();
                voCtrl.challengeValue = voChal3;
                voEl.classList.add('liveux-captcha--verified');
                voCtrl.connect();
                assert.equal(voTok.value, '', 'Mismatched token from earlier inline challenge must be purged on reconnect');
                assert.equal(voCtrl._inlineChallengeUsed, false, 'Fresh inline challenge C3 must not be burned by mismatched DOM token');
                assert.equal(await voCtrl.solveAltcha(), true);
            } finally {
                voCtrl.disconnect();
            }

            // 2. Short-TTL (3s) remote ALTCHA token (_tokenExpiryLeadOverride === 0) survives disconnect -> connect, while submitted remote token is purged
            const prevFetchShort = sandbox.fetch;
            const shortEl = createEl(['liveux-captcha']);
            const shortTok = createEl();
            const shortCtrl = new sandbox.CaptchaController(shortEl);
            try {
                const shortSalt = `00112233445566778899aabb?expires=${Math.floor(Date.now() / 1000) + 3}&s=1&`;
                sandbox.fetch = async () => ({
                    ok: true,
                    url: 'https://example.test/_captcha/altcha-challenge',
                    headers: { get: (k) => (k === 'content-type' ? 'application/json' : null) },
                    text: async () => JSON.stringify({
                        algorithm: 'SHA-256',
                        challenge: crypto.createHash('sha256').update(`${shortSalt}2`).digest('hex'),
                        maxnumber: 10,
                        salt: shortSalt,
                        signature: 'd'.repeat(64),
                    }),
                });
                shortCtrl.providerValue = 'altcha';
                shortCtrl.modeValue = 'checkbox';
                shortCtrl.hasChallengeUrlValue = true;
                shortCtrl.challengeUrlValue = '/_captcha/altcha-challenge';
                shortCtrl.hasChallengeValue = false;
                shortCtrl.hasTokenInputTarget = true;
                shortCtrl.tokenInputTarget = shortTok;
                shortCtrl.connect();
                assert.equal(await shortCtrl.solveAltcha(), true);
                const shortSolved = shortTok.value;
                assert.equal(shortCtrl._tokenExpiryLeadOverride, 0);
                shortCtrl.disconnect();
                shortCtrl.connect();
                assert.equal(shortTok.value, shortSolved, 'Unsubmitted short-TTL (3s) remote token must survive DOM reparenting');
                assert.equal(shortCtrl._tokenExpiryLeadOverride, 0);
                // Once submitted, reparenting must purge the spent remote token
                shortCtrl._onTurboSubmitStart({});
                assert.equal(shortCtrl._solvedTokenSubmitted, true);
                shortCtrl.disconnect();
                shortCtrl.connect();
                assert.equal(shortTok.value, '', 'Submitted remote ALTCHA token must be purged on reconnect');
                assert.equal(shortCtrl._tokenExpiryLeadOverride, null, '#setToken("") must clear _tokenExpiryLeadOverride');
            } finally {
                shortCtrl.disconnect();
                sandbox.fetch = prevFetchShort;
            }

            // 3. _pendingSubmitter cleared on formnovalidate skip and reset; late-mounted external <form id="..."> rebinds on liveux:captcha:reset
            const lateForm = createEl();
            lateForm.tagName = 'FORM';
            lateForm.id = 'late-ext-form';
            lateForm.isConnected = true;
            const prevGetById = sandbox.document.getElementById;
            let lateFormMounted = false;
            const extEl = createEl(['liveux-captcha']);
            const extTok = createEl();
            extTok.setAttribute('form', 'late-ext-form');
            const extCtrl = new sandbox.CaptchaController(extEl);
            try {
                sandbox.document.getElementById = (id) => (lateFormMounted && id === 'late-ext-form' ? lateForm : null);
                extCtrl.providerValue = 'altcha';
                extCtrl.modeValue = 'checkbox';
                extCtrl.hasTokenInputTarget = true;
                extCtrl.tokenInputTarget = extTok;
                extCtrl.connect();
                assert.equal(extCtrl._form, null);
                extTok.value = 'to-be-reset';
                lateFormMounted = true;
                extCtrl._onReset({ target: lateForm });
                assert.equal(extCtrl._form, lateForm, '_onReset must lazily rebind a late-mounted external <form id="...">');
                assert.equal(extTok.value, '', '_onReset dispatched on late-mounted external form must reset the widget');

                extCtrl._pendingAutoSubmit = true;
                extCtrl._pendingSubmitter = { tagName: 'BUTTON', type: 'submit' };
                extCtrl._onFormSubmit({
                    defaultPrevented: false,
                    submitter: { formNoValidate: true },
                });
                assert.equal(extCtrl._pendingAutoSubmit, false);
                assert.equal(extCtrl._pendingSubmitter, null, 'formnovalidate skip must release _pendingSubmitter reference');
            } finally {
                extCtrl.disconnect();
                sandbox.document.getElementById = prevGetById;
            }

            // 4. Turnstile theme="auto" OS matchMedia switch, _turnstileFailed guard, post-expiry theme drift remount, and post-cache observer revival
            const prevMatchMedia = sandbox.matchMedia;
            const prevTsTheme = sandbox.window.turnstile;
            const tsThemeEl = createEl(['liveux-captcha']);
            const tsThemeBox = createEl();
            tsThemeBox.children = [];
            tsThemeBox.replaceChildren = (...nodes) => {
                tsThemeBox.children = nodes;
            };
            const tsThemeTok = createEl();
            const tsThemeMsg = createEl();
            const tsThemeCtrl = new sandbox.CaptchaController(tsThemeEl);
            try {
                let osDark = false;
                let mediaListener = null;
                sandbox.matchMedia = () => ({
                    get matches() {
                        return osDark;
                    },
                    addEventListener: (_ev, fn) => {
                        mediaListener = fn;
                    },
                    removeEventListener: () => {
                        mediaListener = null;
                    },
                });
                const renderedThemes = [];
                let lastCallbacks = null;
                sandbox.window.turnstile = {
                    render: (box, opts) => {
                        renderedThemes.push({ theme: opts.theme, osDark });
                        lastCallbacks = opts;
                        box.children = [createEl()];
                        return `wid-theme-${renderedThemes.length}`;
                    },
                    reset: () => {},
                    remove: () => {},
                };
                tsThemeCtrl.providerValue = 'turnstile';
                tsThemeCtrl.hasThemeValue = true;
                tsThemeCtrl.themeValue = 'auto';
                tsThemeCtrl.hasSiteKeyValue = true;
                tsThemeCtrl.siteKeyValue = '1x00000000000000000000AA';
                tsThemeCtrl.hasTurnstileBoxTarget = true;
                tsThemeCtrl.turnstileBoxTarget = tsThemeBox;
                tsThemeCtrl.hasTokenInputTarget = true;
                tsThemeCtrl.tokenInputTarget = tsThemeTok;
                tsThemeCtrl.hasMessageTarget = true;
                tsThemeCtrl.messageTarget = tsThemeMsg;
                tsThemeCtrl.turnstileErrorValue = 'Turnstile error';
                tsThemeCtrl.connect();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(renderedThemes.length, 1);
                assert.equal(typeof mediaListener, 'function');

                // Unsolved OS dark-mode toggle re-renders Turnstile
                osDark = true;
                mediaListener();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(renderedThemes.length, 2, 'OS prefers-color-scheme change must re-render unsolved theme="auto" Turnstile');

                // When _turnstileFailed is true, theme toggle must NOT wipe error alert or spam retries
                lastCallbacks['error-callback']();
                assert.equal(tsThemeCtrl._turnstileFailed, true);
                assert.equal(tsThemeMsg.textContent, 'Turnstile error');
                osDark = false;
                mediaListener();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(renderedThemes.length, 2, '_turnstileFailed widget must not retry on theme change');
                assert.equal(tsThemeMsg.textContent, 'Turnstile error');

                // Solve in light mode, switch OS to dark while solved (kept), then expire -> must remount in dark mode
                tsThemeCtrl.reset();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(renderedThemes.length, 3);
                lastCallbacks.callback('valid-ts-tok');
                assert.equal(tsThemeTok.value, 'valid-ts-tok');
                osDark = true;
                mediaListener();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(renderedThemes.length, 3, 'Solved Turnstile widget must not discard its token on theme switch');
                lastCallbacks['expired-callback']();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(renderedThemes.length, 4, 'Expired Turnstile widget whose theme drifted while solved must re-render');

                // Waking from turbo:before-cache via reset() (bfcache pageshow) must re-establish theme observer
                tsThemeCtrl._onTurboBeforeCache();
                assert.equal(mediaListener, null);
                tsThemeCtrl.reset();
                await new Promise((r) => setTimeout(r, 10));
                assert.equal(typeof mediaListener, 'function', 'reset() after turbo:before-cache must restore theme observer');
            } finally {
                tsThemeCtrl.disconnect();
                sandbox.matchMedia = prevMatchMedia;
                sandbox.window.turnstile = prevTsTheme;
            }

            // 5. hasAttribute-only mock symmetry between readElementDataModel and elementHasDataModel
            const hasOnlyMock = {
                hasAttribute: (k) => k === 'data-model',
            };
            assert.equal(sandbox.readElementDataModel(hasOnlyMock), '');
            assert.equal(sandbox.elementHasDataModel(hasOnlyMock), true);
        }
    }

    // 3. CSP blob: worker block is isolated at the end of this VM context and memoized across solves
    const salt = `aabbccddeeff001122334455?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
    const cspEl = createEl(['liveux-captcha']);
    const cspTok = createEl();
    const cspCtrl = new sandbox.CaptchaController(cspEl);
    cspCtrl.providerValue = 'altcha';
    cspCtrl.modeValue = 'checkbox';
    cspCtrl.hasChallengeUrlValue = false;
    cspCtrl.hasChallengeValue = true;
    cspCtrl.challengeValue = JSON.stringify({
        algorithm: 'SHA-256',
        challenge: crypto.createHash('sha256').update(`${salt}4`).digest('hex'),
        maxnumber: 50,
        salt,
        signature: 'a'.repeat(64),
    });
    cspCtrl.hasTokenInputTarget = true;
    cspCtrl.tokenInputTarget = cspTok;
    cspCtrl.connect();
    assert.equal(await cspCtrl.solveAltcha(), true);
    assert.equal(sandbox._workerAttempts, 1);
    cspCtrl.reset();
    assert.equal(await cspCtrl.solveAltcha(), true);
    assert.equal(sandbox._workerAttempts, 1);
    cspCtrl.disconnect();
});

test('CaptchaController Web Worker PoW, Trusted Types blob URL scoping, and silent timeout memoization', async () => {
    const transformed = sourceCode
        .replace(/^import\s+\{\s*Controller\s*\}\s+from\s+['"]@hotwired\/stimulus['"];?\s*/m, '')
        .replace(/^export\s+default\s+class\s+extends\s+Controller/m, 'class CaptchaController extends Controller')
        .replace(/^export\s+/gm, '');

    class MockTrustedScriptURL {
        constructor(val) {
            this._val = val;
        }
        toString() {
            return this._val;
        }
    }

    let workerMode = 'solve';
    let workerConstructCount = 0;
    let lastWorkerUrlArg = null;
    let activePolicy = null;
    let revokeShouldThrow = false;
    let blobSeq = 0;

    class WorkerUrl extends URL {
        static createObjectURL(_blob) {
            blobSeq += 1;
            return `blob:https://example.test/pow-${blobSeq}`;
        }
        static revokeObjectURL(_u) {
            if (revokeShouldThrow) {
                throw new Error('revoke failed');
            }
        }
    }

    const sandbox = {
        Controller: class BaseWorkerController {
            constructor(el) {
                this.element = el;
            }
        },
        window: {
            location: { href: 'https://example.test/form', origin: 'https://example.test' },
            addEventListener: () => {},
            removeEventListener: () => {},
            trustedTypes: {
                createPolicy: (_name, rules) => {
                    activePolicy = {
                        createScriptURL: (u) => new MockTrustedScriptURL(rules.createScriptURL(u)),
                    };
                    return activePolicy;
                },
            },
        },
        document: {
            readyState: 'complete',
            visibilityState: 'visible',
            documentElement: { classList: { contains: () => false }, getAttribute: () => null },
            addEventListener: () => {},
            removeEventListener: () => {},
            querySelectorAll: () => [],
        },
        location: { href: 'https://example.test/form', origin: 'https://example.test' },
        Blob: class MockBlob {
            constructor(parts, opts) {
                this.parts = parts;
                this.type = opts?.type || '';
            }
        },
        URL: WorkerUrl,
        Worker: class MockWorker {
            constructor(scriptUrl) {
                workerConstructCount += 1;
                lastWorkerUrlArg = scriptUrl;
                if (!(scriptUrl instanceof MockTrustedScriptURL)) {
                    throw new TypeError('TrustedScriptURL required for Worker');
                }
                this.terminated = false;
            }
            postMessage(data) {
                if (workerMode === 'silent-timeout') {
                    return;
                }
                queueMicrotask(() => {
                    if (this.terminated) {
                        return;
                    }
                    this.onmessage?.({ data: { ready: true } });
                    this.onmessage?.({ data: { progress: true } });
                    let found = -1;
                    for (let n = 0; n <= data.max; n += 1) {
                        if (crypto.createHash('sha256').update(`${data.salt}${n}`).digest('hex') === data.challenge) {
                            found = n;
                            break;
                        }
                    }
                    this.onmessage?.({ data: { found } });
                });
            }
            terminate() {
                this.terminated = true;
            }
        },
        crypto: globalThis.crypto,
        TextEncoder,
        Uint8Array,
        AbortController,
        Event: class MockEvent {
            constructor(type, init) {
                this.type = type;
                this.bubbles = Boolean(init?.bubbles);
            }
        },
        CustomEvent: class MockCustomEvent {
            constructor(type, init) {
                this.type = type;
                this.detail = init?.detail;
            }
        },
        setTimeout: (fn, ms) => setTimeout(fn, ms === 1500 ? 15 : ms),
        clearTimeout,
        queueMicrotask,
        Date,
        Math,
        JSON,
        Number,
        String,
        Boolean,
        Array,
        Object,
        Map,
        Set,
        WeakSet,
        Promise,
        RegExp,
        Error,
        TypeError,
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    };
    vm.createContext(sandbox);
    vm.runInContext(`${transformed}\nthis.CaptchaController = CaptchaController;`, sandbox);

    const makeEl = () => {
        const attrs = new Map();
        const classes = new Set(['liveux-captcha']);
        return {
            dataset: {},
            classList: {
                add: (...c) => c.forEach((x) => classes.add(x)),
                remove: (...c) => c.forEach((x) => classes.delete(x)),
                toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
                contains: (c) => classes.has(c),
            },
            setAttribute: (k, v) => attrs.set(k, String(v)),
            getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
            hasAttribute: (k) => attrs.has(k),
            removeAttribute: (k) => attrs.delete(k),
            addEventListener: () => {},
            removeEventListener: () => {},
            dispatchEvent: () => true,
            closest: () => null,
            value: '',
        };
    };

    const makeChallenge = (num) => {
        const s = `0123456789abcdef01234567?expires=${Math.floor(Date.now() / 1000) + 300}&s=1&`;
        return JSON.stringify({
            algorithm: 'SHA-256',
            challenge: crypto.createHash('sha256').update(`${s}${num}`).digest('hex'),
            maxnumber: 25,
            salt: s,
            signature: 'a'.repeat(64),
        });
    };

    const el = makeEl();
    const tok = makeEl();
    const ctrl = new sandbox.CaptchaController(el);
    try {
        ctrl.providerValue = 'altcha';
        ctrl.modeValue = 'checkbox';
        ctrl.hasChallengeUrlValue = false;
        ctrl.hasChallengeValue = true;
        ctrl.challengeValue = makeChallenge(7);
        ctrl.hasTokenInputTarget = true;
        ctrl.tokenInputTarget = tok;
        ctrl.connect();

        // 1. Worker solve under Trusted Types + revokeObjectURL throwing inside finish()
        revokeShouldThrow = true;
        assert.equal(await ctrl.solveAltcha(), true, 'Web Worker PoW must succeed with TrustedScriptURL even if revokeObjectURL throws');
        revokeShouldThrow = false;
        assert.equal(workerConstructCount, 1);
        assert.ok(lastWorkerUrlArg instanceof MockTrustedScriptURL);
        const solvedJson = JSON.parse(Buffer.from(tok.value, 'base64').toString('utf8'));
        assert.equal(solvedJson.number, 7);
        assert.throws(
            () => activePolicy.createScriptURL('blob:https://example.test/pow-1'),
            /Blocked script URL/,
            'Worker blob URL must be revoked from Trusted Types allowlist immediately after construction',
        );

        // 2. Two consecutive silent startup timeouts flip blobWorkerBlocked=true; third solve skips Worker construction
        workerMode = 'silent-timeout';
        ctrl.reset();
        ctrl.challengeValue = makeChallenge(5);
        ctrl.challengeValueChanged();
        assert.equal(await ctrl.solveAltcha(), true, 'First silent worker timeout must fall back cleanly to main-thread PoW');
        assert.equal(workerConstructCount, 2);

        ctrl.reset();
        ctrl.challengeValue = makeChallenge(6);
        ctrl.challengeValueChanged();
        assert.equal(await ctrl.solveAltcha(), true, 'Second silent worker timeout must fall back cleanly and memoize blobWorkerBlocked');
        assert.equal(workerConstructCount, 3);

        ctrl.reset();
        ctrl.challengeValue = makeChallenge(8);
        ctrl.challengeValueChanged();
        assert.equal(await ctrl.solveAltcha(), true, 'Third solve after 2 silent timeouts must skip Worker construction');
        assert.equal(workerConstructCount, 3, 'Worker must not be constructed once silentWorkerTimeouts >= 2');
    } finally {
        ctrl.disconnect();
    }

    // 3. Turbo preview deferral, inline-only post-submit reset(), submitter formaction preservation, and WebCrypto runtime throw fallback
    const docAttrs = new Map();
    const docListeners = new Map();
    const makeDomEl = (initialClasses = []) => {
        const attrs = new Map();
        const classes = new Set(initialClasses);
        const listeners = new Map();
        return {
            tagName: 'DIV',
            dataset: {},
            listeners,
            isConnected: true,
            disabled: false,
            value: '',
            classList: {
                add: (...c) => c.forEach((x) => classes.add(x)),
                remove: (...c) => c.forEach((x) => classes.delete(x)),
                toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
                contains: (c) => classes.has(c),
            },
            setAttribute: (k, v) => attrs.set(k, String(v)),
            getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
            hasAttribute: (k) => attrs.has(k),
            removeAttribute: (k) => attrs.delete(k),
            addEventListener: (t, fn) => listeners.set(t, fn),
            removeEventListener: (t) => listeners.delete(t),
            dispatchEvent: () => true,
            matches: () => false,
            closest: () => null,
        };
    };
    const previewSandbox = {
        Controller: class BasePreviewController {
            constructor(el) {
                this.element = el;
            }
        },
        window: {
            location: { href: 'https://example.test/form', origin: 'https://example.test' },
            addEventListener: () => {},
            removeEventListener: () => {},
        },
        document: {
            readyState: 'complete',
            visibilityState: 'visible',
            listeners: docListeners,
            documentElement: {
                classList: { contains: () => false },
                getAttribute: (k) => (docAttrs.has(k) ? docAttrs.get(k) : null),
                hasAttribute: (k) => docAttrs.has(k),
                setAttribute: (k, v) => docAttrs.set(k, String(v)),
                removeAttribute: (k) => docAttrs.delete(k),
            },
            addEventListener: (t, fn) => docListeners.set(t, fn),
            removeEventListener: (t) => docListeners.delete(t),
            querySelectorAll: () => [],
            getElementById: () => null,
        },
        location: { href: 'https://example.test/form', origin: 'https://example.test' },
        crypto: {
            subtle: {
                digest() {
                    throw new Error('SubtleCrypto disabled at runtime');
                },
            },
        },
        TextEncoder: undefined,
        Uint8Array,
        Int32Array,
        AbortController,
        Event: class MockEvent {
            constructor(type, init) {
                this.type = type;
                this.bubbles = Boolean(init?.bubbles);
            }
        },
        CustomEvent: class MockCustomEvent {
            constructor(type, init) {
                this.type = type;
                this.detail = init?.detail;
            }
        },
        setTimeout,
        clearTimeout,
        queueMicrotask,
        Date,
        Math,
        JSON,
        Number,
        String,
        Boolean,
        Array,
        Object,
        Map,
        Set,
        WeakSet,
        Promise,
        RegExp,
        Error,
        TypeError,
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    };
    vm.createContext(previewSandbox);
    vm.runInContext(`${transformed}\nthis.CaptchaController = CaptchaController;\nthis.sha256FallbackHex = sha256FallbackHex;`, previewSandbox);
    const previewEnv = {
        sandbox: previewSandbox,
        createEl: makeDomEl,
        CaptchaController: previewSandbox.CaptchaController,
        sha256FallbackHex: previewSandbox.sha256FallbackHex,
    };
    // Non-ASCII + surrogate pair pure-JS SHA-256 without TextEncoder matches node:crypto UTF-8
    const nonAsciiSample = 'Türkçe 🚀 ALTCHA şğüöçı';
    assert.equal(
        previewEnv.sha256FallbackHex(nonAsciiSample),
        crypto.createHash('sha256').update(nonAsciiSample, 'utf8').digest('hex'),
        'sha256FallbackHex without TextEncoder must encode multi-byte UTF-8 and surrogate pairs identically to node:crypto',
    );

    // Turbo preview (<html data-turbo-preview>) defers auto-ALTCHA solve until turbo:load removes data-turbo-preview
    previewEnv.sandbox.document.documentElement.setAttribute('data-turbo-preview', '');
    const previewEl = previewEnv.createEl(['liveux-captcha']);
    const previewTok = previewEnv.createEl();
    const previewCtrl = new previewEnv.CaptchaController(previewEl);
    previewCtrl.providerValue = 'altcha';
    previewCtrl.modeValue = 'auto';
    previewCtrl.hasChallengeUrlValue = false;
    previewCtrl.hasChallengeValue = true;
    previewCtrl.challengeValue = makeChallenge(4);
    previewCtrl.hasTokenInputTarget = true;
    previewCtrl.tokenInputTarget = previewTok;
    previewCtrl.connect();
    assert.equal(previewCtrl._deferredForTurboPreview, true, 'connect() must defer auto-solve during data-turbo-preview');
    assert.equal(previewTok.value, '', 'Preview snapshot must not solve ALTCHA eagerly');

    // Removing data-turbo-preview and firing turbo:load resumes and solves via pure-JS fallback (even when crypto.subtle.digest throws!)
    previewEnv.sandbox.document.documentElement.removeAttribute('data-turbo-preview');
    previewEnv.sandbox.document.listeners.get('turbo:load')();
    await new Promise((r) => setTimeout(r, 20));
    assert.notEqual(previewTok.value, '', 'Removing data-turbo-preview on turbo:load must solve ALTCHA via pure-JS fallback');

    // Inline-only auto-mode submit followed by synchronous reset() drains _pendingSubmits and stays idle without error
    const inlineForm = previewEnv.createEl();
    inlineForm.tagName = 'FORM';
    inlineForm.contains = () => true;
    previewEl.closest = (sel) => (sel === 'form' ? inlineForm : null);
    previewCtrl.disconnect();
    previewCtrl.challengeValue = makeChallenge(2);
    previewTok.value = '';
    previewCtrl.connect();
    inlineForm.listeners.get('focusin')({ target: previewEl });
    await new Promise((r) => setTimeout(r, 20));
    assert.notEqual(previewTok.value, '', 'Auto-mode inline-only widget must solve initial challenge on form focusin');
    const submitEv = { type: 'submit', defaultPrevented: false, eventPhase: 0, preventDefault() { this.defaultPrevented = true; }, stopImmediatePropagation() {} };
    inlineForm.listeners.get('submit')(submitEv);
    assert.equal(submitEv.defaultPrevented, false);
    // Synchronous reset() before 0ms _submitCheckTimer fires must drain completed submit and stay idle (no liveux-captcha--error)
    previewCtrl.reset();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(previewEl.classList.contains('liveux-captcha--error'), false, 'Inline-only post-submit reset() must stay idle instead of entering error state');
    previewCtrl.disconnect();

    // Deferred _onFormSubmit must NOT strip submitter formaction when button disconnects without replacement
    const subForm = previewEnv.createEl();
    subForm.tagName = 'FORM';
    let bareRequestSubmitCount = 0;
    subForm.requestSubmit = (sub) => {
        if (sub === undefined) {
            bareRequestSubmitCount += 1;
        }
    };
    const subWidget = previewEnv.createEl(['liveux-captcha']);
    subWidget.closest = (sel) => (sel === 'form' ? subForm : null);
    const subTok = previewEnv.createEl();
    const subCtrl = new previewEnv.CaptchaController(subWidget);
    subCtrl.providerValue = 'altcha';
    subCtrl.modeValue = 'invisible';
    subCtrl.hasChallengeUrlValue = false;
    subCtrl.hasChallengeValue = true;
    subCtrl.challengeValue = makeChallenge(3);
    subCtrl.hasTokenInputTarget = true;
    subCtrl.tokenInputTarget = subTok;
    subCtrl.connect();
    const draftBtn = previewEnv.createEl();
    draftBtn.type = 'submit';
    draftBtn.form = subForm;
    draftBtn.setAttribute('formaction', '/save-draft');
    draftBtn.isConnected = false; // disconnected during async solve
    const draftSubmitEv = {
        type: 'submit',
        submitter: draftBtn,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    };
    subForm.listeners.get('submit')(draftSubmitEv);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(bareRequestSubmitCount, 0, 'Disconnected submitter with formaction override must not fall back to bare form.requestSubmit()');
    subCtrl.disconnect();

    // Trailing lone high surrogate in pure-JS sha256FallbackHex matches TextEncoder UTF-8 replacement (U+FFFD)
    const loneHighTail = 'prefix-\ud800';
    assert.equal(
        previewEnv.sha256FallbackHex(loneHighTail),
        crypto.createHash('sha256').update(new TextEncoder().encode(loneHighTail)).digest('hex'),
        'encodeUtf8Fallback must encode trailing lone high surrogate as U+FFFD (EF BF BD), matching TextEncoder'
    );

    // Morphed submitter inside ShadowRoot that mutated formaction is rejected on deferred auto-submit
    const shadowSubmittedActions = [];
    const shadowRootMock = {
        host: previewEnv.createEl(),
        getElementById: (id) => (id === 'btn-pay' ? hijackedReplacementBtn : null),
    };
    const shadowForm = previewEnv.createEl();
    shadowForm.tagName = 'FORM';
    shadowForm.getRootNode = () => shadowRootMock;
    shadowForm.requestSubmit = (sub) => {
        shadowSubmittedActions.push(sub ? sub.getAttribute('formaction') : 'default');
    };
    const origPayBtn = previewEnv.createEl();
    origPayBtn.type = 'submit';
    origPayBtn.form = shadowForm;
    origPayBtn.setAttribute('id', 'btn-pay');
    origPayBtn.setAttribute('formaction', '/checkout/pay');
    origPayBtn.isConnected = false;

    const hijackedReplacementBtn = previewEnv.createEl();
    hijackedReplacementBtn.type = 'submit';
    hijackedReplacementBtn.form = shadowForm;
    hijackedReplacementBtn.setAttribute('id', 'btn-pay');
    hijackedReplacementBtn.setAttribute('formaction', '/checkout/delete-account');
    hijackedReplacementBtn.isConnected = true;

    const shadowWidget = previewEnv.createEl(['liveux-captcha']);
    shadowWidget.getRootNode = () => shadowRootMock;
    shadowWidget.closest = (sel) => (sel === 'form' ? shadowForm : null);
    const shadowTok = previewEnv.createEl();
    shadowTok.getRootNode = () => shadowRootMock;
    const shadowCtrl = new previewEnv.CaptchaController(shadowWidget);
    shadowCtrl.providerValue = 'altcha';
    shadowCtrl.modeValue = 'invisible';
    shadowCtrl.hasChallengeUrlValue = false;
    shadowCtrl.hasChallengeValue = true;
    shadowCtrl.challengeValue = makeChallenge(4);
    shadowCtrl.hasTokenInputTarget = true;
    shadowCtrl.tokenInputTarget = shadowTok;
    shadowCtrl.connect();
    shadowForm.listeners.get('submit')({
        type: 'submit',
        submitter: origPayBtn,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(shadowSubmittedActions.length, 0, 'Replacement submitter whose formaction changed during morph must not be auto-submitted');
    shadowCtrl.disconnect();

    // Synchronous reset() DURING bubbling submit (eventPhase = 2) on inline-only auto mode must not wastefully re-solve spent inline challenge
    const bubbleForm = previewEnv.createEl();
    bubbleForm.tagName = 'FORM';
    bubbleForm.contains = () => true;
    const bubbleWidget = previewEnv.createEl(['liveux-captcha']);
    bubbleWidget.closest = (sel) => (sel === 'form' ? bubbleForm : null);
    const bubbleTok = previewEnv.createEl();
    const bubbleCtrl = new previewEnv.CaptchaController(bubbleWidget);
    bubbleCtrl.providerValue = 'altcha';
    bubbleCtrl.modeValue = 'auto';
    bubbleCtrl.hasChallengeUrlValue = false;
    bubbleCtrl.hasChallengeValue = true;
    bubbleCtrl.challengeValue = makeChallenge(5);
    bubbleCtrl.hasTokenInputTarget = true;
    bubbleCtrl.tokenInputTarget = bubbleTok;
    bubbleCtrl.connect();
    bubbleForm.listeners.get('focusin')({ target: bubbleWidget });
    await new Promise((r) => setTimeout(r, 20));
    assert.notEqual(bubbleTok.value, '');
    const bubblingEv = {
        type: 'submit',
        defaultPrevented: false,
        eventPhase: 2,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    };
    bubbleForm.listeners.get('submit')(bubblingEv);
    bubbleCtrl.reset(); // called synchronously by downstream submit listener while eventPhase === 2
    bubblingEv.eventPhase = 0;
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(bubbleTok.value, '', 'Spent inline-only challenge must remain idle after bubbling submit completes');
    assert.equal(bubbleWidget.classList.contains('liveux-captcha--error'), false);
    bubbleCtrl.disconnect();

    // Round 3 JS regressions:
    // (a) <dialog> close submission (formmethod="dialog" or <form method="dialog">) must neither block unsolved close nor burn a solved inline-only token
    const dialogForm = previewEnv.createEl();
    dialogForm.tagName = 'FORM';
    dialogForm.contains = () => true;
    const dialogWidget = previewEnv.createEl(['liveux-captcha']);
    dialogWidget.closest = (sel) => (sel === 'form' ? dialogForm : null);
    const dialogTok = previewEnv.createEl();
    const dialogCtrl = new previewEnv.CaptchaController(dialogWidget);
    dialogCtrl.providerValue = 'altcha';
    dialogCtrl.modeValue = 'checkbox';
    dialogCtrl.hasChallengeUrlValue = false;
    dialogCtrl.hasChallengeValue = true;
    dialogCtrl.challengeValue = makeChallenge(6);
    dialogCtrl.hasTokenInputTarget = true;
    dialogCtrl.tokenInputTarget = dialogTok;
    dialogCtrl.connect();

    const cancelDialogBtn = previewEnv.createEl();
    cancelDialogBtn.type = 'submit';
    cancelDialogBtn.setAttribute('formmethod', 'dialog');
    const unsolvedDialogEv = {
        type: 'submit',
        submitter: cancelDialogBtn,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    };
    dialogForm.listeners.get('submit')(unsolvedDialogEv);
    assert.equal(unsolvedDialogEv.defaultPrevented, false, 'formmethod="dialog" button must close <dialog> without CAPTCHA blocking');

    await dialogCtrl.solveAltcha();
    const solvedDialogTok = dialogTok.value;
    assert.notEqual(solvedDialogTok, '');
    const solvedDialogEv = {
        type: 'submit',
        submitter: cancelDialogBtn,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    };
    dialogForm.listeners.get('submit')(solvedDialogEv);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(dialogCtrl._solvedTokenSubmitted, false, 'Closing <dialog> via formmethod="dialog" must not consume solved token');
    dialogCtrl.disconnect();

    // (b) Plain submitter disabled during async solve must abort deferred requestSubmit() instead of falling back to bare form.requestSubmit()
    let disabledSubRequests = 0;
    const disForm = previewEnv.createEl();
    disForm.tagName = 'FORM';
    disForm.requestSubmit = () => {
        disabledSubRequests += 1;
    };
    const disWidget = previewEnv.createEl(['liveux-captcha']);
    disWidget.closest = (sel) => (sel === 'form' ? disForm : null);
    const disTok = previewEnv.createEl();
    const disCtrl = new previewEnv.CaptchaController(disWidget);
    disCtrl.providerValue = 'altcha';
    disCtrl.modeValue = 'invisible';
    disCtrl.hasChallengeUrlValue = false;
    disCtrl.hasChallengeValue = true;
    disCtrl.challengeValue = makeChallenge(7);
    disCtrl.hasTokenInputTarget = true;
    disCtrl.tokenInputTarget = disTok;
    disCtrl.connect();
    const plainSubmitBtn = previewEnv.createEl();
    plainSubmitBtn.type = 'submit';
    plainSubmitBtn.form = disForm;
    plainSubmitBtn.isConnected = true;
    const disEv = {
        type: 'submit',
        submitter: plainSubmitBtn,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() {},
    };
    disForm.listeners.get('submit')(disEv);
    plainSubmitBtn.disabled = true; // disabled in place while PoW is in-flight
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(disabledSubRequests, 0, 'Plain submitter disabled during async solve must abort deferred submission');
    disCtrl.disconnect();

    // (c) Morphed same-id submitter that adds empty formmethod="" (GET downgrade from POST form) must be rejected
    let downgradedSubmits = 0;
    const postForm = previewEnv.createEl();
    postForm.tagName = 'FORM';
    postForm.setAttribute('method', 'post');
    postForm.requestSubmit = () => {
        downgradedSubmits += 1;
    };
    const morphGetBtn = previewEnv.createEl();
    morphGetBtn.type = 'submit';
    morphGetBtn.form = postForm;
    morphGetBtn.setAttribute('id', 'btn-post-submit');
    morphGetBtn.setAttribute('formmethod', '');
    morphGetBtn.isConnected = true;
    const prevDocGetById = previewEnv.sandbox.document.getElementById;
    previewEnv.sandbox.document.getElementById = (id) => (id === 'btn-post-submit' ? morphGetBtn : null);
    try {
        const origPostBtn = previewEnv.createEl();
        origPostBtn.type = 'submit';
        origPostBtn.form = postForm;
        origPostBtn.setAttribute('id', 'btn-post-submit');
        origPostBtn.isConnected = false; // replaced during morph by morphGetBtn with formmethod=""

        const dgWidget = previewEnv.createEl(['liveux-captcha']);
        dgWidget.closest = (sel) => (sel === 'form' ? postForm : null);
        const dgTok = previewEnv.createEl();
        const dgCtrl = new previewEnv.CaptchaController(dgWidget);
        dgCtrl.providerValue = 'altcha';
        dgCtrl.modeValue = 'invisible';
        dgCtrl.hasChallengeUrlValue = false;
        dgCtrl.hasChallengeValue = true;
        dgCtrl.challengeValue = makeChallenge(3);
        dgCtrl.hasTokenInputTarget = true;
        dgCtrl.tokenInputTarget = dgTok;
        dgCtrl.connect();
        postForm.listeners.get('submit')({
            type: 'submit',
            submitter: origPostBtn,
            defaultPrevented: false,
            preventDefault() { this.defaultPrevented = true; },
            stopImmediatePropagation() {},
        });
        await new Promise((r) => setTimeout(r, 30));
        assert.equal(downgradedSubmits, 0, 'Replacement submitter adding formmethod="" must not downgrade POST submission to GET');
        dgCtrl.disconnect();
    } finally {
        previewEnv.sandbox.document.getElementById = prevDocGetById;
    }

    // (d) Invisible Turnstile _turnstileInteractive state survives turbo:morph-element class wipe
    let interactiveOpts = null;
    previewEnv.sandbox.window.turnstile = {
        render: (_el, opts) => {
            interactiveOpts = opts;
            return 'ts-interactive-1';
        },
        reset: () => {},
        remove: () => {},
    };
    try {
        const tsMorphEl = previewEnv.createEl(['liveux-captcha']);
        const tsMorphBox = previewEnv.createEl();
        tsMorphBox.replaceChildren = () => {};
        const tsMorphTok = previewEnv.createEl();
        tsMorphBox.contains = () => true;
        const tsMorphIframe = previewEnv.createEl();
        tsMorphBox.querySelector = (sel) => (sel === 'iframe' ? tsMorphIframe : null);
        const tsMorphCtrl = new previewEnv.CaptchaController(tsMorphEl);
        tsMorphCtrl.providerValue = 'turnstile';
        tsMorphCtrl.modeValue = 'invisible';
        tsMorphCtrl.themeValue = 'light';
        tsMorphCtrl.turnstileSizeValue = 'normal';
        tsMorphCtrl.hasSiteKeyValue = true;
        tsMorphCtrl.siteKeyValue = '3x00000000000000000000FF';
        tsMorphCtrl.hasTurnstileBoxTarget = true;
        tsMorphCtrl.turnstileBoxTarget = tsMorphBox;
        tsMorphCtrl.hasTokenInputTarget = true;
        tsMorphCtrl.tokenInputTarget = tsMorphTok;
        tsMorphCtrl.connect();
        await new Promise((r) => setTimeout(r, 15));
        assert.notEqual(interactiveOpts, null);
        interactiveOpts['before-interactive-callback']();
        assert.equal(tsMorphEl.classList.contains('liveux-captcha--turnstile-interactive'), true);

        // Simulate Turbo morph wiping server-absent class from root element
        tsMorphEl.classList.remove('liveux-captcha--turnstile-interactive');
        tsMorphEl.listeners.get('turbo:morph-element')({ target: tsMorphEl });
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(
            tsMorphEl.classList.contains('liveux-captcha--turnstile-interactive'),
            true,
            'Active Turnstile interactive challenge class must be restored across turbo:morph-element',
        );
        tsMorphCtrl.disconnect();
    } finally {
        delete previewEnv.sandbox.window.turnstile;
    }
});
