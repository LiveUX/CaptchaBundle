/* stimulusFetch: 'lazy' */
import { Controller } from '@hotwired/stimulus';

const TURNSTILE_SCRIPT_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
const TEXT_ENCODER = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
const BLOCKED_SUBMIT_EVENTS = new WeakSet();
const BATCH_SIZE = 64;
let blobWorkerBlocked = false;
let silentWorkerTimeouts = 0;
let lastTurnstileNonce = '';
let trustedTypesFactory = undefined;
let trustedTypesPolicy = undefined;
let allowedWorkerBlobUrl = null;

// Precomputed SHA-256 initial hash values and round constants (avoids recomputing primes per iteration).
const SHA256_INIT_HASH = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function getTurnstileApi() {
    const api = window.turnstile;
    return api && typeof api.render === 'function' ? api : null;
}

function getUnclobberedMethod(target, methodName, NativeProto = null) {
    if (!target) {
        return null;
    }
    if (NativeProto && NativeProto.prototype && typeof NativeProto.prototype[methodName] === 'function' && target instanceof NativeProto) {
        return NativeProto.prototype[methodName];
    }
    for (let proto = Object.getPrototypeOf(target); proto; proto = Object.getPrototypeOf(proto)) {
        const desc = Object.getOwnPropertyDescriptor(proto, methodName);
        if (desc && typeof desc.value === 'function') {
            return desc.value;
        }
    }
    return typeof target[methodName] === 'function' ? target[methodName] : null;
}

function getDocProp(propName) {
    if (typeof Document !== 'undefined' && Document.prototype && document instanceof Document) {
        const getter = Object.getOwnPropertyDescriptor(Document.prototype, propName)?.get;
        if (typeof getter === 'function') {
            return getter.call(document);
        }
    }
    return document[propName];
}

function docCall(methodName, NativeProto, ...args) {
    const fn = getUnclobberedMethod(document, methodName, NativeProto);
    return fn ? fn.apply(document, args) : null;
}

function nodeContains(container, child) {
    if (!container || !child) {
        return false;
    }
    const fn = getUnclobberedMethod(container, 'contains', typeof Node !== 'undefined' ? Node : null);
    if (!fn) {
        return false;
    }
    if (typeof Node !== 'undefined' && container instanceof Node && !(child instanceof Node)) {
        return false;
    }
    return Boolean(fn.call(container, child));
}

function getUnclobberedProp(target, propName, NativeProto = null) {
    if (!target) {
        return undefined;
    }
    if (NativeProto && NativeProto.prototype && target instanceof NativeProto) {
        const getter = Object.getOwnPropertyDescriptor(NativeProto.prototype, propName)?.get;
        if (typeof getter === 'function') {
            return getter.call(target);
        }
    }
    for (let proto = Object.getPrototypeOf(target); proto; proto = Object.getPrototypeOf(proto)) {
        const protoDesc = Object.getOwnPropertyDescriptor(proto, propName);
        if (protoDesc) {
            if (typeof protoDesc.get === 'function') {
                return protoDesc.get.call(target);
            }
            if ('value' in protoDesc && proto !== Object.prototype) {
                return protoDesc.value;
            }
        }
    }
    return target[propName];
}

function getSafeTrustedTypesFactory() {
    const tt = typeof window !== 'undefined' && window.trustedTypes
        ? window.trustedTypes
        : (typeof trustedTypes !== 'undefined' ? trustedTypes : null);
    if (
        !tt
        || typeof tt !== 'object'
        || typeof tt.createPolicy !== 'function'
        || typeof tt.nodeType === 'number'
        || (typeof Node !== 'undefined' && tt instanceof Node)
        || (typeof HTMLCollection !== 'undefined' && tt instanceof HTMLCollection)
        || (typeof NodeList !== 'undefined' && tt instanceof NodeList)
    ) {
        return null;
    }
    return tt;
}

function toTrustedScriptUrl(url, workerBlobUrl = null) {
    const tt = getSafeTrustedTypesFactory();
    if (!tt) {
        trustedTypesFactory = undefined;
        trustedTypesPolicy = undefined;
        return url;
    }
    // Track the factory in module scope: real TrustedTypePolicy objects are frozen, and createPolicy() throws on duplicate names.
    if (trustedTypesFactory !== tt) {
        trustedTypesFactory = tt;
        trustedTypesPolicy = null;
        try {
            const policy = tt.createPolicy('liveux-captcha', {
                createScriptURL(input) {
                    const candidate = String(input);
                    if (candidate === TURNSTILE_SCRIPT_SRC || (allowedWorkerBlobUrl !== null && candidate === allowedWorkerBlobUrl)) {
                        return candidate;
                    }
                    throw new TypeError('Blocked script URL in liveux-captcha Trusted Types policy.');
                },
            });
            if (policy && typeof policy.createScriptURL === 'function') {
                trustedTypesPolicy = policy;
            }
        } catch {
            trustedTypesPolicy = null;
        }
    }
    if (!trustedTypesPolicy) {
        return url;
    }
    const prevAllowedBlob = allowedWorkerBlobUrl;
    allowedWorkerBlobUrl = typeof workerBlobUrl === 'string' && workerBlobUrl.startsWith('blob:') ? workerBlobUrl : null;
    try {
        return trustedTypesPolicy.createScriptURL(url);
    } catch {
        return url;
    } finally {
        allowedWorkerBlobUrl = prevAllowedBlob;
    }
}

function getSafeDataset(el) {
    const ds = getUnclobberedProp(el, 'dataset', typeof HTMLElement !== 'undefined' ? HTMLElement : null);
    if (
        !ds
        || typeof ds !== 'object'
        || typeof ds.nodeType === 'number'
        || typeof ds.item === 'function'
        || (typeof Node !== 'undefined' && ds instanceof Node)
        || (typeof HTMLCollection !== 'undefined' && ds instanceof HTMLCollection)
        || (typeof NodeList !== 'undefined' && ds instanceof NodeList)
    ) {
        return null;
    }
    return ds;
}

function getSafeClassList(el) {
    const cl = getUnclobberedProp(el, 'classList', typeof Element !== 'undefined' ? Element : null);
    if (
        !cl
        || typeof cl !== 'object'
        || typeof cl.nodeType === 'number'
        || (typeof Node !== 'undefined' && cl instanceof Node)
        || (typeof HTMLCollection !== 'undefined' && cl instanceof HTMLCollection)
        || (typeof NodeList !== 'undefined' && cl instanceof NodeList)
    ) {
        return null;
    }
    return cl;
}

function elementHasClass(el, className) {
    const cl = getSafeClassList(el);
    if (
        !cl
        || typeof cl.contains !== 'function'
        || (typeof Node !== 'undefined' && Node.prototype?.contains && cl.contains === Node.prototype.contains)
    ) {
        return false;
    }
    return Boolean(cl.contains(className));
}

function elAddClass(el, ...classNames) {
    const cl = getSafeClassList(el);
    if (cl && typeof cl.add === 'function') {
        cl.add(...classNames);
    }
}

function elRemoveClass(el, ...classNames) {
    const cl = getSafeClassList(el);
    if (cl && typeof cl.remove === 'function') {
        cl.remove(...classNames);
    }
}

function elToggleClass(el, className, force) {
    const cl = getSafeClassList(el);
    if (cl && typeof cl.toggle === 'function') {
        cl.toggle(className, force);
    }
}

function elSetAttr(el, name, value) {
    const fn = getUnclobberedMethod(el, 'setAttribute', typeof Element !== 'undefined' ? Element : null);
    if (fn) {
        fn.call(el, name, value);
    }
}

function elRemoveAttr(el, name) {
    const fn = getUnclobberedMethod(el, 'removeAttribute', typeof Element !== 'undefined' ? Element : null);
    if (fn) {
        fn.call(el, name);
    }
}

function getParentElement(el) {
    const parent = getUnclobberedProp(el, 'parentElement', typeof Node !== 'undefined' ? Node : null);
    if (!parent || parent === el || nodeContains(el, parent)) {
        return null;
    }
    return parent;
}

function getCustomRootNode(el) {
    const getRoot = getUnclobberedMethod(el, 'getRootNode', typeof Node !== 'undefined' ? Node : null);
    if (getRoot) {
        try {
            const root = getRoot.call(el);
            if (root && root !== document) {
                return root;
            }
        } catch {
            // Fall back to document
        }
    }
    return null;
}

function getActiveElementFor(el) {
    const customRoot = getCustomRootNode(el);
    if (customRoot && customRoot.activeElement) {
        return customRoot.activeElement;
    }
    return getDocProp('activeElement');
}

function readElementDataModel(el) {
    if (!el) {
        return null;
    }
    const elemProto = typeof Element !== 'undefined' ? Element : null;
    const getAttrFn = getUnclobberedMethod(el, 'getAttribute', elemProto);
    if (getAttrFn) {
        const attrVal = getAttrFn.call(el, 'data-model');
        if (attrVal !== null && attrVal !== undefined) {
            return String(attrVal);
        }
    }
    const hasAttrFn = getUnclobberedMethod(el, 'hasAttribute', elemProto);
    if (hasAttrFn) {
        if (hasAttrFn.call(el, 'data-model')) {
            return '';
        }
        if (elemProto && el instanceof elemProto) {
            return null;
        }
    } else if (getAttrFn && elemProto && el instanceof elemProto) {
        return null;
    }
    const ds = getSafeDataset(el);
    return ds && 'model' in ds && ds.model !== undefined ? String(ds.model) : null;
}

function elementHasDataModel(el) {
    return readElementDataModel(el) !== null;
}

function loadTurnstileScript() {
    const existingApi = getTurnstileApi();
    if (existingApi) {
        return Promise.resolve(existingApi);
    }

    if (window.__liveuxCaptchaTurnstilePromise && typeof window.__liveuxCaptchaTurnstilePromise.then === 'function') {
        return window.__liveuxCaptchaTurnstilePromise;
    }

    let settledRejected = false;
    let settledResolved = false;
    const promise = new Promise((resolve, reject) => {
        let settled = false;
        let timer = null;
        let targetScript = null;
        let onScriptError = null;
        let onWindowLoadCheck = null;
        const clearWatchers = () => {
            if (timer !== null) {
                clearTimeout(timer);
                timer = null;
            }
            if (targetScript && onScriptError !== null) {
                const removeEvt = getUnclobberedMethod(targetScript, 'removeEventListener', typeof EventTarget !== 'undefined' ? EventTarget : null);
                removeEvt?.call(targetScript, 'load', finishResolve);
                removeEvt?.call(targetScript, 'error', onScriptError);
                onScriptError = null;
            }
            if (onWindowLoadCheck !== null) {
                window.removeEventListener('load', onWindowLoadCheck);
                onWindowLoadCheck = null;
            }
        };
        const finishResolve = () => {
            if (settled) {
                return;
            }
            const loadedApi = getTurnstileApi();
            if (!loadedApi) {
                finishReject(targetScript);
                return;
            }
            settled = true;
            settledResolved = true;
            clearWatchers();
            window.__liveuxCaptchaTurnstilePromise = null;
            try {
                const ds = getSafeDataset(targetScript);
                if (ds) {
                    ds.liveuxTurnstile = 'ready';
                }
            } catch {
                // ignore dataset errors so resolve still runs
            }
            resolve(loadedApi);
        };
        const finishReject = (scriptEl) => {
            if (settled) {
                return;
            }
            settled = true;
            settledRejected = true;
            clearWatchers();
            window.__liveuxCaptchaTurnstilePromise = null;
            try {
                const ds = getSafeDataset(scriptEl);
                if (ds) {
                    ds.liveuxTurnstile = 'error';
                }
            } catch {
                // ignore dataset errors so cleanup and rejection still run
            }
            try {
                const scriptParent = getUnclobberedProp(scriptEl, 'parentNode', typeof Node !== 'undefined' ? Node : null);
                if (scriptParent) {
                    getUnclobberedMethod(scriptParent, 'removeChild', typeof Node !== 'undefined' ? Node : null)?.call(scriptParent, scriptEl);
                }
            } catch {
                // ignore cleanup errors so rejection always settles
            }
            reject(new Error('Failed to load Turnstile script.'));
        };

        try {
            const docProto = typeof Document !== 'undefined' ? Document : null;
            const nodeProto = typeof Node !== 'undefined' ? Node : null;
            const elemProto = typeof Element !== 'undefined' ? Element : null;
            const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
            targetScript = docCall('querySelector', docProto, `script[src="${TURNSTILE_SCRIPT_SRC}"]`);
            let inheritedNonce = '';
            let staleScript = null;
            if (targetScript) {
                const rawTargetNonce = (typeof targetScript.nonce === 'string' && targetScript.nonce !== '')
                    ? targetScript.nonce
                    : (getUnclobberedMethod(targetScript, 'getAttribute', elemProto)?.call(targetScript, 'nonce') || '');
                let targetState;
                try {
                    targetState = getSafeDataset(targetScript)?.liveuxTurnstile;
                } catch {
                    targetState = undefined;
                }
                const docReadyState = getDocProp('readyState');
                const stillLoadingServerScript = targetState !== 'error' && targetState !== 'ready'
                    && typeof docReadyState === 'string'
                    && docReadyState !== ''
                    && docReadyState !== 'complete';
                if (targetState !== 'loading' && !stillLoadingServerScript) {
                    staleScript = targetScript;
                    targetScript = null;
                    if (targetState !== 'error' && typeof rawTargetNonce === 'string' && rawTargetNonce !== '') {
                        inheritedNonce = rawTargetNonce;
                    }
                } else if (typeof rawTargetNonce === 'string' && rawTargetNonce !== '') {
                    inheritedNonce = rawTargetNonce;
                    lastTurnstileNonce = rawTargetNonce;
                }
            }

            timer = setTimeout(() => finishReject(targetScript), 15000);

            if (targetScript) {
                onScriptError = () => finishReject(targetScript);
                getUnclobberedMethod(targetScript, 'addEventListener', evtProto)?.call(targetScript, 'load', finishResolve, { once: true });
                getUnclobberedMethod(targetScript, 'addEventListener', evtProto)?.call(targetScript, 'error', onScriptError, { once: true });
                let existingState;
                try {
                    existingState = getSafeDataset(targetScript)?.liveuxTurnstile;
                } catch {
                    existingState = undefined;
                }
                if (existingState !== 'loading') {
                    onWindowLoadCheck = () => {
                        if (!settled) {
                            if (getTurnstileApi()) {
                                finishResolve();
                            } else {
                                finishReject(targetScript);
                            }
                        }
                    };
                    window.addEventListener('load', onWindowLoadCheck, { once: true });
                }
                return;
            }

            const script = docCall('createElement', docProto, 'script');
            if (!script) {
                finishReject(null);
                return;
            }
            try {
                script.src = toTrustedScriptUrl(TURNSTILE_SCRIPT_SRC);
            } catch {
                finishReject(null);
                return;
            }
            targetScript = script;
            script.async = true;
            script.defer = true;
            try {
                const ds = getSafeDataset(script);
                if (ds) {
                    ds.liveuxTurnstile = 'loading';
                }
            } catch {
                // ignore dataset errors so script loading still proceeds
            }
            let cspNonce = inheritedNonce;
            const isErroredTurnstileScript = (candidate) => {
                if (!candidate || candidate === staleScript) {
                    return true;
                }
                try {
                    return getSafeDataset(candidate)?.liveuxTurnstile === 'error';
                } catch {
                    return false;
                }
            };
            if (!cspNonce) {
                const queriedScripts = docCall('querySelectorAll', docProto, 'script');
                const rawScripts = (queriedScripts && (typeof queriedScripts.length !== 'number' || queriedScripts.length > 0))
                    ? queriedScripts
                    : getDocProp('scripts');
                if (rawScripts && typeof rawScripts[Symbol.iterator] === 'function') {
                    for (const existingScript of rawScripts) {
                        if (
                            existingScript
                            && !isErroredTurnstileScript(existingScript)
                            && (!existingScript.tagName || String(existingScript.tagName).toUpperCase() === 'SCRIPT')
                            && typeof existingScript.nonce === 'string'
                            && existingScript.nonce !== ''
                        ) {
                            cspNonce = existingScript.nonce;
                            break;
                        }
                    }
                }
            }
            if (!cspNonce) {
                let scriptNonce = '';
                const nonceScripts = docCall('querySelectorAll', docProto, 'script[nonce]');
                if (nonceScripts && typeof nonceScripts[Symbol.iterator] === 'function' && (typeof nonceScripts.length !== 'number' || nonceScripts.length > 0)) {
                    for (const candidate of nonceScripts) {
                        if (isErroredTurnstileScript(candidate)) {
                            continue;
                        }
                        const val = (typeof candidate.nonce === 'string' && candidate.nonce !== '')
                            ? candidate.nonce
                            : (getUnclobberedMethod(candidate, 'getAttribute', elemProto)?.call(candidate, 'nonce') || '');
                        if (typeof val === 'string' && val !== '') {
                            scriptNonce = val;
                            break;
                        }
                    }
                } else {
                    const nonceScript = docCall('querySelector', docProto, 'script[nonce]');
                    if (nonceScript && !isErroredTurnstileScript(nonceScript)) {
                        scriptNonce = (typeof nonceScript.nonce === 'string' && nonceScript.nonce !== '')
                            ? nonceScript.nonce
                            : (getUnclobberedMethod(nonceScript, 'getAttribute', elemProto)?.call(nonceScript, 'nonce') || '');
                    }
                }
                const metaEl = !scriptNonce ? docCall('querySelector', docProto, 'meta[name="csp-nonce"], meta[property="csp-nonce"]') : null;
                const metaNonce = getUnclobberedMethod(metaEl, 'getAttribute', elemProto)?.call(metaEl, 'content') || '';
                cspNonce = (typeof scriptNonce === 'string' && scriptNonce !== '')
                    ? scriptNonce
                    : (typeof metaNonce === 'string' ? metaNonce : '');
            }
            if (!cspNonce) {
                cspNonce = lastTurnstileNonce;
            }
            if (cspNonce) {
                lastTurnstileNonce = cspNonce;
                script.nonce = cspNonce;
            }
            script.onload = finishResolve;
            script.onerror = () => finishReject(script);
            const rawHead = docCall('querySelector', docProto, 'head') || getDocProp('head');
            const safeHead = rawHead && (!rawHead.tagName || String(rawHead.tagName).toUpperCase() === 'HEAD') ? rawHead : null;
            const rawDocEl = docCall('querySelector', docProto, 'html') || getDocProp('documentElement');
            const safeDocEl = rawDocEl && (!rawDocEl.tagName || String(rawDocEl.tagName).toUpperCase() === 'HTML') ? rawDocEl : null;
            const parent = safeHead || safeDocEl;
            const appendFn = getUnclobberedMethod(parent, 'appendChild', nodeProto);
            if (!parent || !appendFn) {
                finishReject(script);
                return;
            }
            appendFn.call(parent, script);
            if (staleScript && !settledRejected) {
                try {
                    const staleParent = getUnclobberedProp(staleScript, 'parentNode', nodeProto);
                    if (staleParent) {
                        getUnclobberedMethod(staleParent, 'removeChild', nodeProto)?.call(staleParent, staleScript);
                    }
                } catch {
                    // ignore stale cleanup errors
                }
            }
        } catch {
            finishReject(targetScript);
        }
    });

    if (!settledRejected && !settledResolved) {
        window.__liveuxCaptchaTurnstilePromise = promise;
    }

    return promise;
}

function hexToBytes(hex) {
    const out = new Uint8Array(hex.length >> 1);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

function bufferMatchesBytes(buffer, targetBytes) {
    const b = new Uint8Array(buffer);
    if (b.length !== targetBytes.length || b[0] !== targetBytes[0]) {
        return false;
    }
    for (let i = 1; i < b.length; i++) {
        if (b[i] !== targetBytes[i]) {
            return false;
        }
    }
    return true;
}

const SHA256_W = new Int32Array(64);
const SHA256_MSG_BUF = new Int32Array(32);
const SHA256_HEX_LUT = Array.from({ length: 256 }, (_, i) => (i < 16 ? '0' : '') + i.toString(16));

function rotr32(value, amount) {
    return (value >>> amount) | (value << (32 - amount));
}

function wordToHex(word) {
    return (
        SHA256_HEX_LUT[(word >>> 24) & 255]
        + SHA256_HEX_LUT[(word >>> 16) & 255]
        + SHA256_HEX_LUT[(word >>> 8) & 255]
        + SHA256_HEX_LUT[word & 255]
    );
}

// Fast pure-JS SHA-256 fallback for non-secure HTTP contexts (e.g. local LAN testing)
function encodeUtf8Fallback(str) {
    const bytes = [];
    for (let i = 0; i < str.length; i++) {
        let code = str.charCodeAt(i);
        if (code < 0x80) {
            bytes.push(code);
        } else if (code < 0x800) {
            bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
        } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
            const next = str.charCodeAt(i + 1);
            if (next >= 0xdc00 && next <= 0xdfff) {
                code = 0x10000 + (((code - 0xd800) << 10) | (next - 0xdc00));
                i++;
                bytes.push(
                    0xf0 | (code >> 18),
                    0x80 | ((code >> 12) & 0x3f),
                    0x80 | ((code >> 6) & 0x3f),
                    0x80 | (code & 0x3f)
                );
            } else {
                bytes.push(0xef, 0xbf, 0xbd);
            }
        } else if (code >= 0xd800 && code <= 0xdfff) {
            bytes.push(0xef, 0xbf, 0xbd);
        } else {
            bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
        }
    }
    return Uint8Array.from(bytes);
}

export function sha256FallbackHex(input) {
    const maxWord = 4294967296;
    let isAscii = true;
    for (let i = 0; i < input.length; i++) {
        if (input.charCodeAt(i) >= 0x80) {
            isAscii = false;
            break;
        }
    }

    let byteLen;
    let wordLen;
    let words;
    if (isAscii) {
        byteLen = input.length;
        const paddedLen = byteLen + 1 + ((119 - (byteLen % 64)) % 64);
        wordLen = (paddedLen >> 2) + 2;
        words = wordLen <= 32 ? SHA256_MSG_BUF.fill(0, 0, wordLen) : new Int32Array(wordLen);
        for (let i = 0; i < byteLen; i++) {
            words[i >> 2] |= (input.charCodeAt(i) & 0xff) << ((3 - (i & 3)) << 3);
        }
        words[byteLen >> 2] |= 0x80 << ((3 - (byteLen & 3)) << 3);
    } else {
        const utf8 = TEXT_ENCODER ? TEXT_ENCODER.encode(input) : encodeUtf8Fallback(input);
        byteLen = utf8.length;
        const paddedLen = byteLen + 1 + ((119 - (byteLen % 64)) % 64);
        wordLen = (paddedLen >> 2) + 2;
        words = wordLen <= 32 ? SHA256_MSG_BUF.fill(0, 0, wordLen) : new Int32Array(wordLen);
        for (let i = 0; i < byteLen; i++) {
            words[i >> 2] |= utf8[i] << ((3 - (i & 3)) << 3);
        }
        words[byteLen >> 2] |= 0x80 << ((3 - (byteLen & 3)) << 3);
    }

    const bitLength = byteLen * 8;
    words[wordLen - 2] = (bitLength / maxWord) | 0;
    words[wordLen - 1] = bitLength | 0;

    const w = SHA256_W;
    let h0 = SHA256_INIT_HASH[0];
    let h1 = SHA256_INIT_HASH[1];
    let h2 = SHA256_INIT_HASH[2];
    let h3 = SHA256_INIT_HASH[3];
    let h4 = SHA256_INIT_HASH[4];
    let h5 = SHA256_INIT_HASH[5];
    let h6 = SHA256_INIT_HASH[6];
    let h7 = SHA256_INIT_HASH[7];

    for (let j = 0; j < wordLen;) {
        let a = h0;
        let b = h1;
        let c = h2;
        let d = h3;
        let e = h4;
        let f = h5;
        let g = h6;
        let h = h7;

        for (let i = 0; i < 64; i++) {
            let wi;
            if (i < 16) {
                wi = words[j++] | 0;
            } else {
                const w15 = w[i - 15];
                const w2 = w[i - 2];
                const s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >>> 3);
                const s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >>> 10);
                wi = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
            }
            w[i] = wi;

            const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const ch = (e & f) ^ (~e & g);
            const temp1 = (h + S1 + ch + SHA256_K[i] + wi) | 0;
            const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) | 0;

            h = g;
            g = f;
            f = e;
            e = (d + temp1) | 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) | 0;
        }

        h0 = (h0 + a) | 0;
        h1 = (h1 + b) | 0;
        h2 = (h2 + c) | 0;
        h3 = (h3 + d) | 0;
        h4 = (h4 + e) | 0;
        h5 = (h5 + f) | 0;
        h6 = (h6 + g) | 0;
        h7 = (h7 + h) | 0;
    }

    return (
        wordToHex(h0)
        + wordToHex(h1)
        + wordToHex(h2)
        + wordToHex(h3)
        + wordToHex(h4)
        + wordToHex(h5)
        + wordToHex(h6)
        + wordToHex(h7)
    );
}

function writeUintAscii(buf, offset, n) {
    if (n === 0) {
        buf[offset] = 48;
        return offset + 1;
    }
    let digits = 0;
    let tmp = n;
    while (tmp > 0) {
        digits++;
        tmp = (tmp / 10) | 0;
    }
    let pos = offset + digits - 1;
    tmp = n;
    while (tmp > 0) {
        buf[pos--] = 48 + (tmp % 10);
        tmp = (tmp / 10) | 0;
    }
    return offset + digits;
}

// Inline Web Worker source for off-main-thread batched SHA-256 Proof-of-Work solving.
const WORKER_SOURCE = `
const enc = new TextEncoder();
const hexToBytes = (hex) => {
    const out = new Uint8Array(hex.length >> 1);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
};
const matches = (buf, target) => {
    const b = new Uint8Array(buf);
    if (b.length !== target.length || b[0] !== target[0]) return false;
    for (let i = 1; i < b.length; i++) if (b[i] !== target[i]) return false;
    return true;
};
const writeUint = (buf, offset, n) => {
    if (n === 0) { buf[offset] = 48; return offset + 1; }
    let digits = 0, tmp = n;
    while (tmp > 0) { digits++; tmp = (tmp / 10) | 0; }
    let pos = offset + digits - 1;
    tmp = n;
    while (tmp > 0) { buf[pos--] = 48 + (tmp % 10); tmp = (tmp / 10) | 0; }
    return offset + digits;
};
self.onmessage = async (e) => {
    self.postMessage({ ready: true });
    const { salt, challenge, max } = e.data;
    if (!self.crypto || !self.crypto.subtle) {
        self.postMessage({ fallback: true });
        return;
    }
    try {
        const target = hexToBytes(challenge);
        const batch = ${BATCH_SIZE};
        const saltBytes = enc.encode(salt);
        const saltLen = saltBytes.length;
        const slots = Array.from({ length: batch }, () => {
            const b = new Uint8Array(saltLen + 10);
            b.set(saltBytes);
            return b;
        });
        for (let start = 0, round = 1; start <= max; start += batch, round++) {
            const end = Math.min(max, start + batch - 1);
            const promises = [];
            for (let n = start, slot = 0; n <= end; n++, slot++) {
                const buf = slots[slot];
                const len = writeUint(buf, saltLen, n);
                promises.push(self.crypto.subtle.digest('SHA-256', buf.subarray(0, len)));
            }
            const results = await Promise.all(promises);
            for (let i = 0; i < results.length; i++) {
                if (matches(results[i], target)) {
                    self.postMessage({ found: start + i });
                    return;
                }
            }
            if (round % 64 === 0) self.postMessage({ progress: true });
        }
        self.postMessage({ found: -1 });
    } catch {
        self.postMessage({ fallback: true });
    }
};
`;

async function solvePowInMainThread(salt, targetChallenge, max, signal) {
    if (typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.digest === 'function' && TEXT_ENCODER) {
        try {
            const targetBytes = hexToBytes(targetChallenge);
            const saltBytes = TEXT_ENCODER.encode(salt);
            const saltLen = saltBytes.length;
            const slots = Array.from({ length: BATCH_SIZE }, () => {
                const b = new Uint8Array(saltLen + 10);
                b.set(saltBytes);
                return b;
            });
            for (let start = 0; start <= max; start += BATCH_SIZE) {
                if (signal?.aborted) {
                    return -1;
                }
                const end = Math.min(max, start + BATCH_SIZE - 1);
                const promises = [];
                for (let n = start, slot = 0; n <= end; n++, slot++) {
                    const buf = slots[slot];
                    const len = writeUintAscii(buf, saltLen, n);
                    promises.push(crypto.subtle.digest('SHA-256', buf.subarray(0, len)));
                }
                const buffers = await Promise.all(promises);
                for (let i = 0; i < buffers.length; i++) {
                    if (bufferMatchesBytes(buffers[i], targetBytes)) {
                        return start + i;
                    }
                }
                if (start > 0 && (start / BATCH_SIZE) % 8 === 0) {
                    await new Promise((r) => setTimeout(r, 0));
                }
            }
            return -1;
        } catch {
            // Fall through to pure-JS SHA-256 when SubtleCrypto throws or rejects at runtime
        }
    }

    for (let n = 0; n <= max; n++) {
        if (signal?.aborted) {
            return -1;
        }
        if (sha256FallbackHex(salt + n) === targetChallenge) {
            return n;
        }
        if (n > 0 && (n & 4095) === 0) {
            await new Promise((r) => setTimeout(r, 0));
        }
    }
    return -1;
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
        resetNonce: { type: String, default: '' },
        serverError: { type: String, default: '' },
    };

    static targets = [
        'body',
        'tokenInput',
        'turnstileBox',
        'altchaButton',
        'altchaIconIdle',
        'altchaIconSpin',
        'altchaIconOk',
        'altchaLabel',
        'altchaStatus',
        'message',
    ];

    providerValueChanged() {
        if (this._disconnected === false) {
            this._cachedForTurbo = false;
            this._pendingAutoSubmit = false;
            this._pendingSubmitter = null;
            this._preserveResetError = false;
            this._hasActiveServerError = false;
            this.#disarmAutoFocusListeners();
            this._mountGen = (this._mountGen || 0) + 1;
            this._mountingTurnstile = false;
            this._remountTurnstileQueued = false;
            if (this._submitCheckTimer !== null) {
                clearTimeout(this._submitCheckTimer);
                this._submitCheckTimer = null;
            }
            if (this._resetCheckTimer !== null) {
                clearTimeout(this._resetCheckTimer);
                this._resetCheckTimer = null;
            }
            this._pendingSubmits = [];
            this.#abortInFlight();
            this._solvePromise = null;
            this._turnstileFailed = false;
            this._turnstileMissingError = false;
            this._turnstileInteractive = false;
            this._altchaError = false;
            this._altchaErrorKind = null;
            const mountGen = this._mountGen;
            const resetSeq = this._resetSeq || 0;
            const seq = (this._providerChangeSeq = (this._providerChangeSeq || 0) + 1);
            const prevWidgetId = this._widgetId;
            this._widgetId = null;
            const turnstile = getTurnstileApi();
            if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                try {
                    turnstile.remove(prevWidgetId);
                } catch {
                    // ignore cleanup errors
                }
                if (
                    this._disconnected
                    || this._cachedForTurbo
                    || this._providerChangeSeq !== seq
                    || this._mountGen !== mountGen
                    || (this._resetSeq || 0) !== resetSeq
                    || this._solvePromise !== null
                    || this._altchaError
                ) {
                    return;
                }
            }
            if (!this._hasActiveServerError) {
                this.#showMessage('');
                elRemoveClass(this.element, 'liveux-captcha--error');
            }
            elRemoveClass(this.element, 
                'liveux-captcha--loading',
                'liveux-captcha--verified',
                'liveux-captcha--turnstile-interactive'
            );
            if (this.#resolvedProvider() === 'altcha' || this.#hasAltchaTargets()) {
                const preserveError = this._hasActiveServerError;
                this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                if (preserveError) {
                    elAddClass(this.element, 'liveux-captcha--error');
                }
            }
            this.#setToken('');
            if (
                this._disconnected
                || this._cachedForTurbo
                || this._providerChangeSeq !== seq
                || this._mountGen !== mountGen
                || (this._resetSeq || 0) !== resetSeq
            ) {
                return;
            }
            const provider = this.#resolvedProvider();
            this.#syncThemeObserver();
            if (provider === 'turnstile') {
                void this.#mountTurnstile();
            } else {
                if (this.hasTurnstileBoxTarget) {
                    this.turnstileBoxTarget.replaceChildren();
                }
                if (provider === 'altcha') {
                    const mode = this.#resolvedMode();
                    if (mode === 'auto' || mode === 'invisible') {
                        if (
                            this.#isTurboPreview()
                            || this._onDomReady !== null
                            || this.#isDisabled()
                            || this.#isInlineOnlyChallengeSpent()
                            || this._hasActiveServerError
                            || this._altchaError
                            || this._solvePromise !== null
                        ) {
                            this.#rearmAutoAltchaIfNeeded();
                        } else {
                            void this.solveAltcha();
                        }
                    }
                }
            }
        }
    }

    formValueChanged(value, previousValue) {
        if (this._disconnected === false) {
            const nextForm = typeof value === 'string' ? value.trim() : '';
            const prevForm = typeof previousValue === 'string' ? previousValue.trim() : null;
            if (prevForm !== null && nextForm === prevForm) {
                return;
            }
            this._activeFormScope = nextForm;
            this._formDynamicChanged = true;
            const wasCached = Boolean(this._cachedForTurbo);
            this._cachedForTurbo = false;
            this._pendingAutoSubmit = false;
            this._pendingSubmitter = null;
            this._preserveResetError = false;
            this._hasActiveServerError = false;
            this.#disarmAutoFocusListeners();
            this._mountGen = (this._mountGen || 0) + 1;
            this._mountingTurnstile = false;
            this._remountTurnstileQueued = false;
            if (this._submitCheckTimer !== null) {
                clearTimeout(this._submitCheckTimer);
                this._submitCheckTimer = null;
            }
            if (this._resetCheckTimer !== null) {
                clearTimeout(this._resetCheckTimer);
                this._resetCheckTimer = null;
            }
            this._pendingSubmits = [];
            this.#abortInFlight();
            this._solvePromise = null;
            const hadFailedWithoutWidget = Boolean(this._turnstileFailed && this._widgetId === null);
            this._turnstileFailed = false;
            this._turnstileMissingError = false;
            this._turnstileInteractive = false;
            this._altchaError = false;
            this._altchaErrorKind = null;
            this._lastSolvedToken = '';
            const hasEndpoint = this.#hasChallengeEndpoint();
            if (this.hasChallengeValue && this.challengeValue) {
                if (this.challengeValue !== this._boundInlineChallenge) {
                    this._boundInlineChallenge = this.challengeValue;
                    if (this.challengeValue !== this._lastInlineChallenge) {
                        this._preConsumedInlineChallenge = this.challengeValue;
                        this._lastInlineChallenge = this.challengeValue;
                    }
                    this._inlineChallengeUsed = false;
                    this._inlineChallengeSubmitted = false;
                    this._inlineChallengeExpired = false;
                } else {
                    this._inlineChallengeUsed = true;
                    this._inlineChallengeSubmitted = true;
                    if (!hasEndpoint) {
                        this._inlineChallengeExpired = true;
                    }
                }
            }
            const mountGen = this._mountGen;
            const resetSeq = this._resetSeq || 0;
            const seq = (this._formChangeSeq = (this._formChangeSeq || 0) + 1);
            const prevWidgetId = this._widgetId;
            this._widgetId = null;
            const turnstile = getTurnstileApi();
            if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                try {
                    turnstile.remove(prevWidgetId);
                } catch {
                    // ignore cleanup errors
                }
                if (
                    this._disconnected
                    || this._cachedForTurbo
                    || this._formChangeSeq !== seq
                    || this._mountGen !== mountGen
                    || (this._resetSeq || 0) !== resetSeq
                    || this._solvePromise !== null
                    || this._altchaError
                ) {
                    return;
                }
            }
            if ((prevWidgetId !== null || hadFailedWithoutWidget) && this.hasTurnstileBoxTarget) {
                this.turnstileBoxTarget.replaceChildren();
            }
            if (!this._hasActiveServerError) {
                this.#showMessage('');
                elRemoveClass(this.element, 'liveux-captcha--error');
            }
            elRemoveClass(this.element, 
                'liveux-captcha--loading',
                'liveux-captcha--verified',
                'liveux-captcha--turnstile-interactive'
            );
            const initialProvider = this.#resolvedProvider();
            if (initialProvider === 'altcha' || this.#hasAltchaTargets()) {
                const preserveErr = this._hasActiveServerError;
                this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                if (preserveErr) {
                    elAddClass(this.element, 'liveux-captcha--error');
                }
            }
            this.#setToken('', true);
            if (
                this._disconnected
                || this._cachedForTurbo
                || this._formChangeSeq !== seq
                || this._mountGen !== mountGen
                || (this._resetSeq || 0) !== resetSeq
            ) {
                return;
            }
            if (wasCached) {
                this.#syncThemeObserver();
            }
            const provider = this.#resolvedProvider();
            if (provider === 'turnstile') {
                void this.#mountTurnstile();
            } else {
                if (this.hasTurnstileBoxTarget) {
                    this.turnstileBoxTarget.replaceChildren();
                }
                if (provider === 'altcha' && this._onDomReady === null) {
                    this.#rearmAutoAltchaIfNeeded();
                }
            }
        }
    }

    challengeValueChanged() {
        if (this._disconnected !== false) {
            return;
        }
        const wasInlineExpired = Boolean(this._inlineChallengeExpired);
        const nextChallenge = this.hasChallengeValue ? this.challengeValue : '';
        if (this._preConsumedInlineChallenge !== undefined && nextChallenge === this._preConsumedInlineChallenge) {
            this._preConsumedInlineChallenge = undefined;
            if (this._disconnected === false && (this.formValue || '').trim() === this._activeFormScope) {
                this._boundInlineChallenge = nextChallenge;
            }
        } else {
            this._preConsumedInlineChallenge = undefined;
            this._lastInlineChallenge = nextChallenge;
            this._inlineChallengeUsed = false;
            this._inlineChallengeSubmitted = false;
            this._inlineChallengeExpired = nextChallenge === '' ? wasInlineExpired : false;
            if (this._disconnected === false && (this.formValue || '').trim() === this._activeFormScope) {
                this._boundInlineChallenge = nextChallenge;
            }
        }
        if (this._disconnected === false && this._lastInlineChallenge !== '') {
            if (this._cachedForTurbo) {
                this._cachedForTurbo = false;
                this.#syncThemeObserver();
                if (this.#resolvedProvider() === 'altcha') {
                    this.#rearmAutoAltchaIfNeeded();
                }
            } else if (wasInlineExpired && !this._inlineChallengeExpired && this.#resolvedProvider() === 'altcha' && this._onDomReady === null) {
                this.#rearmAutoAltchaIfNeeded();
            }
        }
    }

    challengeUrlValueChanged() {
        if (this._disconnected === false && this.#hasChallengeEndpoint()) {
            const wasInlineExpired = Boolean(this._inlineChallengeExpired);
            this._inlineChallengeExpired = false;
            if (this._cachedForTurbo) {
                this._cachedForTurbo = false;
                this.#syncThemeObserver();
                if (this.#resolvedProvider() === 'altcha' && this._onDomReady === null) {
                    this.#rearmAutoAltchaIfNeeded();
                }
            } else if (wasInlineExpired && this.#resolvedProvider() === 'altcha' && this._onDomReady === null) {
                this.#rearmAutoAltchaIfNeeded();
            }
        }
    }

    themeValueChanged(value) {
        if (this._disconnected === false) {
            this._cachedForTurbo = false;
            this.#syncRootThemeAttribute(value);
            this.#syncSkinThemeOverride();
            this.#syncThemeObserver();
            if (this.#resolvedProvider() === 'turnstile') {
                void this.#mountTurnstile();
            }
        }
    }

    siteKeyValueChanged() {
        if (this._disconnected === false && this.#resolvedProvider() === 'turnstile') {
            const wasCached = Boolean(this._cachedForTurbo);
            this._cachedForTurbo = false;
            if (wasCached) {
                this.#syncThemeObserver();
            }
            elRemoveClass(this.element, 'liveux-captcha--verified');
            this.#setToken('');
            void this.#mountTurnstile();
        }
    }

    localeValueChanged() {
        if (this._disconnected === false) {
            const provider = this.#resolvedProvider();
            if (provider === 'turnstile') {
                const wasCached = Boolean(this._cachedForTurbo);
                this._cachedForTurbo = false;
                if (wasCached) {
                    this.#syncThemeObserver();
                }
                void this.#mountTurnstile();
            } else if (provider === 'altcha') {
                this.#scheduleAltchaTextRefresh();
            }
        }
    }

    errorMissingValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    turnstileErrorValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    labelIdleValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    statusIdleValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    labelLoadingValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    statusLoadingValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    labelVerifiedValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    statusVerifiedValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    labelErrorValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    statusErrorValueChanged() {
        this.#scheduleAltchaTextRefresh();
    }

    turnstileSizeValueChanged() {
        if (this._disconnected === false && this.#resolvedProvider() === 'turnstile') {
            const wasCached = Boolean(this._cachedForTurbo);
            this._cachedForTurbo = false;
            if (wasCached) {
                this.#syncThemeObserver();
            }
            void this.#mountTurnstile();
        }
    }

    modeValueChanged(value, previousValue) {
        if (this._disconnected === false) {
            const wasCached = Boolean(this._cachedForTurbo);
            this._cachedForTurbo = false;
            if (wasCached) {
                this.#syncThemeObserver();
            }
            this.#disarmAutoFocusListeners();
            const prevMode = previousValue !== undefined ? this.#resolvedMode(previousValue) : this._lastResolvedMode;
            const resolvedMode = this.#syncRootModeClasses(value);
            const provider = this.#resolvedProvider();
            if (provider === 'turnstile') {
                if (
                    this._widgetId === null
                    || !this.#turnstileBoxHasMountedWidget()
                    || (prevMode === 'invisible') !== (resolvedMode === 'invisible')
                ) {
                    void this.#mountTurnstile();
                }
            } else if (
                provider === 'altcha'
                && (resolvedMode === 'auto' || resolvedMode === 'invisible')
                && (!this.hasTokenInputTarget || this.tokenInputTarget.value === '')
            ) {
                if (
                    this.#isTurboPreview()
                    || this._onDomReady !== null
                    || this.#isDisabled()
                    || this.#isInlineOnlyChallengeSpent()
                    || this._hasActiveServerError
                    || this._preserveResetError
                    || this._altchaError
                    || this._solvePromise !== null
                ) {
                    this.#rearmAutoAltchaIfNeeded();
                } else {
                    void this.solveAltcha();
                }
            }
        }
    }

    // The server renders a new nonce after it checked (and so used up) the token, e.g. after a failed LiveAction save.
    // Stimulus also reports the initial value before connect(); a fresh page has no used token, so that call is ignored.
    resetNonceValueChanged(value) {
        if (this._disconnected === false && value) {
            if (this.hasChallengeValue && this.challengeValue && this.challengeValue !== this._lastInlineChallenge) {
                this._inlineChallengeExpired = false;
            }
            const seq = (this._resetNonceSeq = (this._resetNonceSeq || 0) + 1);
            const expectedResetSeq = (this._resetSeq || 0) + 1;
            const prevProviderChangeSeq = this._providerChangeSeq || 0;
            const prevFormChangeSeq = this._formChangeSeq || 0;
            const prevLifecycleGen = this._lifecycleGen || 0;
            const message = this.serverErrorValue || '';
            const prevSkip = this._skipResetAutoSolve;
            this._skipResetAutoSolve = prevSkip || Boolean(message);
            try {
                this.reset();
            } finally {
                this._skipResetAutoSolve = prevSkip;
            }
            if (
                message
                && !this._disconnected
                && !this._cachedForTurbo
                && this._resetNonceSeq === seq
                && this._resetSeq === expectedResetSeq
                && (this._providerChangeSeq || 0) === prevProviderChangeSeq
                && (this._formChangeSeq || 0) === prevFormChangeSeq
                && (this._lifecycleGen || 0) === prevLifecycleGen
                && this._solvePromise === null
                && !this._hasActiveServerError
                && (this.serverErrorValue || '') === message
            ) {
                this._preserveResetError = true;
                elAddClass(this.element, 'liveux-captcha--error');
                this.#showMessage(message);
            }
        }
    }

    serverErrorValueChanged(value) {
        if (this._disconnected === false) {
            this._hasActiveServerError = Boolean(value);
            if (value) {
                this._turnstileMissingError = false;
                elAddClass(this.element, 'liveux-captcha--error');
                this.#showMessage(value);
            } else if (!this._preserveResetError) {
                if (this._turnstileFailed) {
                    elAddClass(this.element, 'liveux-captcha--error');
                    this.#showMessage(this._widgetId !== null ? this.turnstileErrorValue : '');
                } else if (this._turnstileMissingError) {
                    elAddClass(this.element, 'liveux-captcha--error');
                    this.#showMessage(this.errorMissingValue);
                } else {
                    this.#showMessage('');
                    if (!this._altchaError) {
                        elRemoveClass(this.element, 'liveux-captcha--error');
                    }
                }
            }
        }
    }

    #showMessage(text) {
        if (!this.hasMessageTarget) {
            return;
        }
        this.messageTarget.textContent = text;
        this.messageTarget.hidden = text === '';
    }

    #syncRootThemeAttribute(value = undefined) {
        if (!this.hasThemeValue && value === undefined) {
            return;
        }
        const resolved = this.#resolvedTheme(value);
        const ds = getSafeDataset(this.element);
        if (ds) {
            ds.liveuxTheme = resolved;
        }
        const setAttr = getUnclobberedMethod(this.element, 'setAttribute', typeof Element !== 'undefined' ? Element : null);
        if (setAttr) {
            setAttr.call(this.element, 'data-liveux-theme', resolved);
        }
    }

    #syncRootModeClasses(value = undefined) {
        const resolvedMode = this.#resolvedMode(value);
        this._lastResolvedMode = resolvedMode;
        if (!this.hasModeValue && value === undefined) {
            return resolvedMode;
        }
        if (elementHasClass(this.element, 'liveux-captcha')) {
            for (const m of ['checkbox', 'compact', 'auto', 'invisible']) {
                elToggleClass(this.element, `liveux-captcha--mode-${m}`, m === resolvedMode);
            }
        }
        return resolvedMode;
    }

    #scheduleAltchaTextRefresh() {
        if (this._disconnected !== false || this._altchaTextRefreshQueued) {
            return;
        }
        const lifecycleGen = this._lifecycleGen || 0;
        this._altchaTextRefreshQueued = true;
        queueMicrotask(() => {
            if ((this._lifecycleGen || 0) !== lifecycleGen) {
                return;
            }
            this._altchaTextRefreshQueued = false;
            if (this._disconnected || this._cachedForTurbo) {
                return;
            }
            const provider = this.#resolvedProvider();
            if (provider === 'altcha') {
                this.#refreshAltchaLocalizedText();
            } else if (provider === 'turnstile' && !this._hasActiveServerError && !this._preserveResetError) {
                if (this._turnstileFailed) {
                    if (this._widgetId !== null) {
                        this.#showMessage(this.turnstileErrorValue);
                    } else if (this.hasTurnstileBoxTarget) {
                        const elemProto = typeof Element !== 'undefined' ? Element : null;
                        const errNode = getUnclobberedMethod(this.turnstileBoxTarget, 'querySelector', elemProto)?.call(
                            this.turnstileBoxTarget,
                            '.liveux-captcha__turnstile-error'
                        );
                        if (errNode) {
                            errNode.textContent = this.turnstileErrorValue;
                        }
                    }
                } else if (this._turnstileMissingError) {
                    this.#showMessage(this.errorMissingValue);
                }
            }
        });
    }

    #refreshAltchaLocalizedText() {
        let label = this.labelIdleValue;
        let status = this.statusIdleValue;
        if (elementHasClass(this.element, 'liveux-captcha--loading') || this._solvePromise !== null) {
            label = this.labelLoadingValue;
            status = this.statusLoadingValue;
        } else if (elementHasClass(this.element, 'liveux-captcha--verified')) {
            label = this.labelVerifiedValue;
            status = this.statusVerifiedValue;
        } else if (this._altchaError) {
            if (this._altchaErrorKind === 'missing') {
                label = this.labelIdleValue;
                status = this.errorMissingValue;
            } else {
                label = this.labelErrorValue;
                status = this.statusErrorValue;
            }
        }
        if (this.hasAltchaLabelTarget) {
            this.altchaLabelTarget.textContent = label;
        }
        if (this.hasAltchaStatusTarget) {
            this.altchaStatusTarget.textContent = status;
        }
    }

    #clearBodyRevealWatchers() {
        if (this._revealTimer !== null && this._revealTimer !== undefined) {
            clearTimeout(this._revealTimer);
            this._revealTimer = null;
        }
        if (this._revealBodyMatchCleanup) {
            this._revealBodyMatchCleanup();
            this._revealBodyMatchCleanup = null;
        }
        if (this._revealLinks && this._revealLinks.length > 0) {
            const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
            for (const entry of this._revealLinks) {
                const rm = getUnclobberedMethod(entry.link, 'removeEventListener', evtProto);
                if (rm) {
                    rm.call(entry.link, 'load', entry.onSettled);
                    rm.call(entry.link, 'error', entry.onSettled);
                } else if (typeof entry.link.removeEventListener === 'function') {
                    entry.link.removeEventListener('load', entry.onSettled);
                    entry.link.removeEventListener('error', entry.onSettled);
                }
            }
            this._revealLinks = [];
        }
    }

    #isCaptchaStylesheetApplied() {
        if (typeof getComputedStyle !== 'function') {
            return true;
        }
        try {
            return getComputedStyle(this.element).getPropertyValue('--liveux-captcha-styled').trim() === '1';
        } catch {
            return true;
        }
    }

    #findPendingStylesheetLinks() {
        const docProto = typeof Document !== 'undefined' ? Document : null;
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const linkProto = typeof HTMLLinkElement !== 'undefined' ? HTMLLinkElement : null;
        const nodeProto = typeof Node !== 'undefined' ? Node : null;
        const seen = new Set();
        const pending = [];

        const inspectList = (list) => {
            if (!list || typeof list[Symbol.iterator] !== 'function') {
                return;
            }
            for (const link of list) {
                if (!link || seen.has(link)) {
                    continue;
                }
                seen.add(link);
                if (link.tagName && String(link.tagName).toUpperCase() !== 'LINK') {
                    continue;
                }
                const relRaw = getUnclobberedMethod(link, 'getAttribute', elemProto)?.call(link, 'rel') ?? link.rel;
                if (typeof relRaw !== 'string') {
                    continue;
                }
                const relTokens = relRaw.toLowerCase().trim().split(/\s+/);
                if (!relTokens.includes('stylesheet') || relTokens.includes('alternate')) {
                    continue;
                }
                if (Boolean(getUnclobberedProp(link, 'disabled', linkProto))) {
                    continue;
                }
                const hrefRaw = getUnclobberedMethod(link, 'getAttribute', elemProto)?.call(link, 'href') ?? link.href;
                if (typeof hrefRaw !== 'string' || hrefRaw.trim() === '') {
                    continue;
                }
                const mediaRaw = getUnclobberedMethod(link, 'getAttribute', elemProto)?.call(link, 'media') ?? link.media;
                if (typeof mediaRaw === 'string') {
                    const media = mediaRaw.trim();
                    const lowerMedia = media.toLowerCase();
                    if (media !== '' && lowerMedia !== 'all' && lowerMedia !== 'screen') {
                        if (typeof matchMedia !== 'function') {
                            continue;
                        }
                        try {
                            if (!matchMedia(media).matches) {
                                continue;
                            }
                        } catch {
                            continue;
                        }
                    }
                }
                const sheet = getUnclobberedProp(link, 'sheet', linkProto);
                if (sheet !== null && sheet !== undefined) {
                    continue;
                }
                pending.push(link);
            }
        };

        inspectList(docCall('querySelectorAll', docProto, 'link[rel]'));

        const root = getUnclobberedMethod(this.element, 'getRootNode', nodeProto)?.call(this.element);
        if (root && root !== document) {
            const rootProto = typeof ShadowRoot !== 'undefined' ? ShadowRoot : null;
            const rootQsa = getUnclobberedMethod(root, 'querySelectorAll', rootProto);
            if (rootQsa) {
                inspectList(rootQsa.call(root, 'link[rel]'));
            }
        }

        return pending;
    }

    #revealBody(allowDeferredRescan = true) {
        if (!this.hasBodyTarget) {
            return;
        }
        const body = this.bodyTarget;
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const hasHiddenAttr = Boolean(
            body.hidden
            || getUnclobberedMethod(body, 'hasAttribute', elemProto)?.call(body, 'hidden')
        );
        if (!hasHiddenAttr) {
            this.#clearBodyRevealWatchers();
            return;
        }

        const unhide = () => {
            this.#clearBodyRevealWatchers();
            if (!this._disconnected) {
                if (this.hasBodyTarget) {
                    this.bodyTarget.hidden = false;
                    getUnclobberedMethod(this.bodyTarget, 'removeAttribute', elemProto)?.call(this.bodyTarget, 'hidden');
                }
                if (!this._cachedForTurbo) {
                    this.#syncSkinThemeOverride();
                }
            }
        };

        if (this.#isCaptchaStylesheetApplied()) {
            unhide();
            return;
        }

        this.#clearBodyRevealWatchers();
        const pendingLinks = this.#findPendingStylesheetLinks();
        const captchaLinks = pendingLinks.filter((link) => {
            const hrefRaw = getUnclobberedMethod(link, 'getAttribute', elemProto)?.call(link, 'href') ?? link.href;
            return typeof hrefRaw === 'string' && /captcha/i.test(hrefRaw);
        });
        const watchedLinks = captchaLinks.length > 0 ? captchaLinks : pendingLinks;
        if (watchedLinks.length === 0) {
            if (allowDeferredRescan) {
                this._revealTimer = setTimeout(() => {
                    this._revealTimer = null;
                    if (!this._disconnected) {
                        this.#revealBody(false);
                    }
                }, 0);
                return;
            }
            unhide();
            return;
        }

        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        const linkProto = typeof HTMLLinkElement !== 'undefined' ? HTMLLinkElement : null;
        const onBeforeMatch = () => {
            this.#clearBodyRevealWatchers();
        };
        const bodyAddFn = getUnclobberedMethod(body, 'addEventListener', evtProto);
        if (bodyAddFn) {
            bodyAddFn.call(body, 'beforematch', onBeforeMatch, { once: true });
            this._revealBodyMatchCleanup = () => {
                getUnclobberedMethod(body, 'removeEventListener', evtProto)?.call(body, 'beforematch', onBeforeMatch);
            };
        }
        const remaining = new Set(watchedLinks);
        for (const link of watchedLinks) {
            const onSettled = () => {
                remaining.delete(link);
                if (this._disconnected) {
                    this.#clearBodyRevealWatchers();
                    return;
                }
                if (this.#isCaptchaStylesheetApplied() || remaining.size === 0) {
                    unhide();
                }
            };
            const addFn = getUnclobberedMethod(link, 'addEventListener', evtProto);
            if (addFn) {
                addFn.call(link, 'load', onSettled, { once: true });
                addFn.call(link, 'error', onSettled, { once: true });
            } else if (typeof link.addEventListener === 'function') {
                link.addEventListener('load', onSettled, { once: true });
                link.addEventListener('error', onSettled, { once: true });
            } else {
                remaining.delete(link);
                continue;
            }
            this._revealLinks.push({ link, onSettled });
        }

        for (const link of [...remaining]) {
            const sheet = getUnclobberedProp(link, 'sheet', linkProto);
            if (sheet !== null && sheet !== undefined) {
                remaining.delete(link);
            }
        }
        if (this.#isCaptchaStylesheetApplied() || remaining.size === 0) {
            unhide();
            return;
        }

        // Fail-safe so the widget never stays hidden if a stylesheet fails silently or is omitted.
        this._revealTimer = setTimeout(() => {
            this._revealTimer = null;
            unhide();
        }, 2000);
    }

    connect() {
        const isReconnect = this._disconnected === true;
        const prevActiveFormScope = this._activeFormScope;
        const prevFormDynamicChanged = Boolean(this._formDynamicChanged);
        const prevLastInlineChallenge = this._lastInlineChallenge;
        const prevBoundInlineChallenge = this._boundInlineChallenge;
        const prevInlineChallengeUsed = Boolean(this._inlineChallengeUsed);
        const prevInlineChallengeSubmitted = Boolean(this._inlineChallengeSubmitted);
        const prevInlineChallengeExpired = Boolean(this._inlineChallengeExpired);
        const prevLastSolvedToken = isReconnect ? (this._lastSolvedToken || '') : '';
        const prevSolvedTokenSubmitted = isReconnect && Boolean(this._solvedTokenSubmitted);
        const prevTokenExpiryLeadOverride = (
            isReconnect
            && prevLastSolvedToken !== ''
            && this.hasTokenInputTarget
            && this.tokenInputTarget.value === prevLastSolvedToken
        )
            ? this._tokenExpiryLeadOverride
            : null;
        this._lifecycleGen = (this._lifecycleGen || 0) + 1;
        this._mountGen = (this._mountGen || 0) + 1;
        this._disconnected = false;
        this._cachedForTurbo = false;
        this._pendingAutoSubmit = false;
        this._pendingSubmitter = null;
        this._mountingTurnstile = false;
        this._remountTurnstileQueued = false;
        this._turnstileFailed = false;
        this._turnstileMissingError = false;
        this._preserveResetError = false;
        this._hasActiveServerError = false;
        this._widgetId = null;
        this._solvePromise = null;
        this._activeWorker = null;
        this._abortController = null;
        this._expiryTimer = null;
        this._tokenExpiresAt = null;
        this._lastSolvedToken = '';
        this._solvedTokenSubmitted = false;
        this._preConsumedInlineChallenge = undefined;
        const nextFormScope = (this.formValue || '').trim();
        const nextInlineChallenge = this.hasChallengeValue ? this.challengeValue : '';
        const sameInlineChallenge = isReconnect && nextInlineChallenge !== '' && nextInlineChallenge === prevLastInlineChallenge;
        const scopeChangedAcrossDisconnect = isReconnect && prevActiveFormScope !== undefined && nextFormScope !== prevActiveFormScope;
        this._activeFormScope = nextFormScope;
        this._formDynamicChanged = isReconnect && (prevFormDynamicChanged || scopeChangedAcrossDisconnect);
        this._lastInlineChallenge = nextInlineChallenge;
        if (sameInlineChallenge) {
            this._boundInlineChallenge = prevBoundInlineChallenge !== undefined ? prevBoundInlineChallenge : nextInlineChallenge;
            if (scopeChangedAcrossDisconnect) {
                this._inlineChallengeUsed = true;
                this._inlineChallengeSubmitted = true;
                this._inlineChallengeExpired = true;
            } else {
                this._inlineChallengeUsed = prevInlineChallengeUsed;
                this._inlineChallengeSubmitted = prevInlineChallengeSubmitted;
                this._inlineChallengeExpired = prevInlineChallengeExpired;
            }
        } else {
            this._boundInlineChallenge = this._lastInlineChallenge;
            this._inlineChallengeUsed = false;
            this._inlineChallengeSubmitted = false;
        }
        this._unboundInLiveForm = false;
        this._syncValueAttr = false;
        this._hadInheritedDataModel = false;
        this._liveElement = null;
        this._liveComponent = null;
        this._focusRoot = null;
        this._altchaError = false;
        this._altchaErrorKind = null;
        this._turnstileInteractive = false;
        this._altchaTextRefreshQueued = false;
        this._submitCheckTimer = null;
        this._pendingSubmits = [];
        this._resetCheckTimer = null;
        this._revealTimer = null;
        this._revealLinks = [];
        this._revealBodyMatchCleanup = null;
        this._themeObserver = null;
        this._themeMediaQuery = null;
        this._onThemeMediaChange = null;
        this._themeLinks = [];
        this._pendingMorphTurnstileReset = false;
        this._onDomReady = null;
        this._tokenExpiryLeadOverride = prevTokenExpiryLeadOverride;
        if (!sameInlineChallenge) {
            this._inlineChallengeExpired = isReconnect && nextInlineChallenge === '' && !this.#hasChallengeEndpoint()
                ? prevInlineChallengeExpired
                : false;
        }
        this.#revealBody();
        this.#syncRootThemeAttribute();
        this.#syncRootModeClasses();
        this.#syncSkinThemeOverride();
        this.#syncThemeObserver();
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const tokenHasAttrFn = this.hasTokenInputTarget ? getUnclobberedMethod(this.tokenInputTarget, 'hasAttribute', elemProto) : null;
        const tokenGetAttrFn = this.hasTokenInputTarget ? getUnclobberedMethod(this.tokenInputTarget, 'getAttribute', elemProto) : null;
        const rawInputFormAttr = tokenGetAttrFn ? tokenGetAttrFn.call(this.tokenInputTarget, 'form') : null;
        const hasExplicitFormAttr = this.hasTokenInputTarget
            && (tokenHasAttrFn ? Boolean(tokenHasAttrFn.call(this.tokenInputTarget, 'form')) : (rawInputFormAttr !== null && rawInputFormAttr !== undefined));
        const explicitFormId = typeof rawInputFormAttr === 'string' ? rawInputFormAttr.trim() : '';
        this._hasExplicitFormAttr = hasExplicitFormAttr;
        this._explicitFormId = explicitFormId;
        this._form = this.#resolveFormElement(elemProto, explicitFormId, hasExplicitFormAttr);
        const formGetAttr = this._form ? getUnclobberedMethod(this._form, 'getAttribute', elemProto) : null;
        const rawFormId = this._form
            ? (formGetAttr ? formGetAttr.call(this._form, 'id') : getUnclobberedProp(this._form, 'id', elemProto))
            : '';
        const resolvedFormId = typeof rawFormId === 'string' ? rawFormId.trim() : '';
        this._formId = explicitFormId || resolvedFormId;
        this._hasExternalFormAttr = Boolean(this._form && (explicitFormId !== '' || resolvedFormId !== ''));
        this._hadInheritedDataModel = this.#hasInheritedDataModel();
        this.#syncLiveModelBinding();
        const liveEl = this.#findLiveElement();
        this._onLiveRenderFinished = () => {
            if (this._disconnected || this._cachedForTurbo) {
                return;
            }
            const liveLifecycleGen = this._lifecycleGen || 0;
            const liveResetSeq = this._resetSeq || 0;
            const liveProviderChangeSeq = this._providerChangeSeq || 0;
            const liveFormChangeSeq = this._formChangeSeq || 0;
            const isLiveRenderStale = () => (
                this._disconnected
                || this._cachedForTurbo
                || (this._lifecycleGen || 0) !== liveLifecycleGen
                || (this._resetSeq || 0) !== liveResetSeq
                || (this._providerChangeSeq || 0) !== liveProviderChangeSeq
                || (this._formChangeSeq || 0) !== liveFormChangeSeq
            );
            queueMicrotask(() => {
                if (isLiveRenderStale()) {
                    return;
                }
                this.#revealBody();
                this.#syncRootThemeAttribute();
                this.#syncRootModeClasses();
                this.#syncSkinThemeOverride();
                this.#syncThemeObserver();
                this.#tryRebindExternalForm(false);
                if (isLiveRenderStale()) {
                    return;
                }
                this.#syncLiveModelBinding();
                const serverMessage = this.hasServerErrorValue ? (this.serverErrorValue || '') : '';
                const restoreServerErrorIfNeeded = () => {
                    if (
                        serverMessage !== ''
                        && !this._disconnected
                        && !this._cachedForTurbo
                        && this._solvePromise === null
                        && (this.hasServerErrorValue ? (this.serverErrorValue || '') : '') === serverMessage
                    ) {
                        this._hasActiveServerError = true;
                        elAddClass(this.element, 'liveux-captcha--error');
                        this.#showMessage(serverMessage);
                        return true;
                    }
                    return false;
                };
                const adoptRestoredLiveToken = (candidateToken, writeToInput) => {
                    const currentProvider = this.#resolvedProvider();
                    if (currentProvider === 'altcha') {
                        if (
                            this._solvePromise !== null
                            || this._altchaError
                            || this._lastSolvedToken === ''
                            || candidateToken !== this._lastSolvedToken
                        ) {
                            return false;
                        }
                        const existingSalt = this.#extractSaltFromPayload(candidateToken);
                        if (!this.#isRestoredAltchaSaltAcceptable(existingSalt)) {
                            return false;
                        }
                        if (writeToInput && this.hasTokenInputTarget) {
                            this.tokenInputTarget.value = candidateToken;
                            if (this._unboundInLiveForm || this._syncValueAttr) {
                                const setAttr = getUnclobberedMethod(this.tokenInputTarget, 'setAttribute', typeof Element !== 'undefined' ? Element : null);
                                if (setAttr) {
                                    setAttr.call(this.tokenInputTarget, 'value', candidateToken);
                                }
                            }
                        }
                        const btnGetAttr = this.hasAltchaButtonTarget
                            ? getUnclobberedMethod(this.altchaButtonTarget, 'getAttribute', typeof Element !== 'undefined' ? Element : null)
                            : null;
                        if (
                            !elementHasClass(this.element, 'liveux-captcha--verified')
                            || Boolean(btnGetAttr && btnGetAttr.call(this.altchaButtonTarget, 'aria-pressed') !== 'true')
                        ) {
                            const preserveErr = this._hasActiveServerError || this._preserveResetError;
                            this.#setAltchaState('verified', this.labelVerifiedValue, this.statusVerifiedValue);
                            if (preserveErr) {
                                elAddClass(this.element, 'liveux-captcha--error');
                            }
                        }
                        if (this._tokenExpiresAt === null) {
                            this.#scheduleTokenExpiry(existingSalt);
                        }
                        return true;
                    }
                    if (
                        currentProvider !== 'turnstile'
                        || this._mountingTurnstile
                        || this._turnstileFailed
                        || this._widgetId === null
                        || !this.#turnstileBoxHasMountedWidget()
                        || this._lastSolvedToken === ''
                        || candidateToken !== this._lastSolvedToken
                    ) {
                        return false;
                    }
                    if (writeToInput && this.hasTokenInputTarget) {
                        this.tokenInputTarget.value = candidateToken;
                        if (this._unboundInLiveForm || this._syncValueAttr) {
                            const setAttr = getUnclobberedMethod(this.tokenInputTarget, 'setAttribute', typeof Element !== 'undefined' ? Element : null);
                            if (setAttr) {
                                setAttr.call(this.tokenInputTarget, 'value', candidateToken);
                            }
                        }
                    }
                    this._lastSolvedToken = candidateToken;
                    elAddClass(this.element, 'liveux-captcha--verified');
                    return true;
                };
                if (this.#isSolvedTokenExpired()) {
                    const prevSkip = this._skipResetAutoSolve;
                    this._skipResetAutoSolve = prevSkip || Boolean(serverMessage);
                    try {
                        this.#resetAfterExpiry();
                    } finally {
                        this._skipResetAutoSolve = prevSkip;
                    }
                    if (
                        this._disconnected
                        || this._cachedForTurbo
                        || (this._lifecycleGen || 0) !== liveLifecycleGen
                        || (this._providerChangeSeq || 0) !== liveProviderChangeSeq
                        || (this._formChangeSeq || 0) !== liveFormChangeSeq
                        || (this._resetSeq || 0) > liveResetSeq + 1
                    ) {
                        return;
                    }
                    if (restoreServerErrorIfNeeded() && this.#resolvedProvider() === 'altcha' && this._onDomReady === null) {
                        this.#rearmAutoAltchaIfNeeded();
                    }
                    return;
                }
                if (this.hasTokenInputTarget) {
                    if (this.tokenInputTarget.value === '') {
                        const storedLiveToken = this.#readLiveModelValue();
                        let staleCandidateExpired = false;
                        if (storedLiveToken !== '') {
                            if (adoptRestoredLiveToken(storedLiveToken, true)) {
                                if (this._hasActiveServerError || this._preserveResetError) {
                                    restoreServerErrorIfNeeded();
                                }
                                return;
                            }
                            staleCandidateExpired = true;
                        }
                        if (
                            !staleCandidateExpired
                            && this._syncValueAttr
                            && !elementHasDataModel(this.tokenInputTarget)
                            && this._lastSolvedToken !== ''
                        ) {
                            if (adoptRestoredLiveToken(this._lastSolvedToken, true)) {
                                if (this._hasActiveServerError || this._preserveResetError) {
                                    restoreServerErrorIfNeeded();
                                }
                                return;
                            }
                            staleCandidateExpired = true;
                        }
                        if (
                            staleCandidateExpired
                            || elementHasClass(this.element, 'liveux-captcha--verified')
                            || this._tokenExpiresAt !== null
                            || this._lastSolvedToken !== ''
                        ) {
                            if (this._solvePromise !== null || this._mountingTurnstile) {
                                if (staleCandidateExpired) {
                                    this.#setToken('', true);
                                    if (isLiveRenderStale()) {
                                        return;
                                    }
                                }
                                if (this._solvePromise !== null) {
                                    elAddClass(this.element, 'liveux-captcha--loading');
                                }
                                restoreServerErrorIfNeeded();
                            } else {
                                const expectedReset = liveResetSeq + 1;
                                const prevSkip = this._skipResetAutoSolve;
                                this._skipResetAutoSolve = prevSkip || Boolean(serverMessage);
                                try {
                                    this.reset();
                                } finally {
                                    this._skipResetAutoSolve = prevSkip;
                                }
                                if (
                                    this._disconnected
                                    || this._cachedForTurbo
                                    || (this._lifecycleGen || 0) !== liveLifecycleGen
                                    || (this._resetSeq || 0) !== expectedReset
                                    || (this._providerChangeSeq || 0) !== liveProviderChangeSeq
                                    || (this._formChangeSeq || 0) !== liveFormChangeSeq
                                ) {
                                    return;
                                }
                                restoreServerErrorIfNeeded();
                            }
                        } else {
                            if (this._solvePromise !== null) {
                                elAddClass(this.element, 'liveux-captcha--loading');
                            } else if (
                                restoreServerErrorIfNeeded()
                                || this._preserveResetError
                                || this._hasActiveServerError
                                || this._turnstileFailed
                                || this._turnstileMissingError
                                || this._altchaError
                            ) {
                                elAddClass(this.element, 'liveux-captcha--error');
                                if (!this._hasActiveServerError && !this._preserveResetError && this.#resolvedProvider() === 'turnstile') {
                                    if (this._turnstileFailed) {
                                        this.#showMessage(this._widgetId !== null ? this.turnstileErrorValue : '');
                                    } else if (this._turnstileMissingError) {
                                        this.#showMessage(this.errorMissingValue);
                                    }
                                }
                                if (this.#resolvedProvider() === 'altcha' && this._onDomReady === null && (this._hasActiveServerError || this._preserveResetError)) {
                                    this.#rearmAutoAltchaIfNeeded();
                                }
                            } else if (
                                this.#resolvedProvider() === 'altcha'
                                && this._solvePromise === null
                                && !elementHasClass(this.element, 'liveux-captcha--error')
                            ) {
                                this.#rearmAutoAltchaIfNeeded();
                            }
                        }
                    } else if (adoptRestoredLiveToken(this.tokenInputTarget.value, false)) {
                        if (this._hasActiveServerError || this._preserveResetError) {
                            restoreServerErrorIfNeeded();
                        }
                    } else {
                        const expectedReset = liveResetSeq + 1;
                        const prevSkip = this._skipResetAutoSolve;
                        this._skipResetAutoSolve = prevSkip || Boolean(serverMessage);
                        try {
                            this.reset();
                        } finally {
                            this._skipResetAutoSolve = prevSkip;
                        }
                        if (
                            this._disconnected
                            || this._cachedForTurbo
                            || (this._lifecycleGen || 0) !== liveLifecycleGen
                            || (this._resetSeq || 0) !== expectedReset
                            || (this._providerChangeSeq || 0) !== liveProviderChangeSeq
                            || (this._formChangeSeq || 0) !== liveFormChangeSeq
                        ) {
                            return;
                        }
                        restoreServerErrorIfNeeded();
                    }
                } else if (this._solvePromise !== null) {
                    elAddClass(this.element, 'liveux-captcha--loading');
                } else if (
                    restoreServerErrorIfNeeded()
                    || this._preserveResetError
                    || this._hasActiveServerError
                    || this._turnstileFailed
                    || this._turnstileMissingError
                    || this._altchaError
                ) {
                    elAddClass(this.element, 'liveux-captcha--error');
                    if (!this._hasActiveServerError && !this._preserveResetError && this.#resolvedProvider() === 'turnstile') {
                        if (this._turnstileFailed) {
                            this.#showMessage(this._widgetId !== null ? this.turnstileErrorValue : '');
                        } else if (this._turnstileMissingError) {
                            this.#showMessage(this.errorMissingValue);
                        }
                    }
                }
                if (
                    !this._disconnected
                    && !this._cachedForTurbo
                    && this.#resolvedProvider() === 'turnstile'
                    && !this._turnstileFailed
                    && !this._mountingTurnstile
                ) {
                    if (this._widgetId === null || !this.#turnstileBoxHasMountedWidget()) {
                        void this.#mountTurnstile();
                    } else if (this._turnstileInteractive) {
                        elAddClass(this.element, 'liveux-captcha--turnstile-interactive');
                    }
                }
            });
        };
        this._onLiveConnect = (event) => {
            if (this._disconnected || this._cachedForTurbo || (event?.target && event.target !== this._liveElement)) {
                return;
            }
            this.#bindLiveComponentInstance(event?.detail?.component || this._liveElement?.__component);
            this.#syncLiveModelBinding();
            if (this.#isSolvedTokenExpired()) {
                this.#resetAfterExpiry();
                return;
            }
            const preSolvedToken = this._lastSolvedToken;
            if (preSolvedToken !== '') {
                if (
                    !this._unboundInLiveForm
                    && this.hasTokenInputTarget
                    && Boolean(elementHasDataModel(this.tokenInputTarget) || this.#hasInheritedDataModel())
                ) {
                    this.#setToken(preSolvedToken, true);
                }
            } else if (this.hasTokenInputTarget && this.tokenInputTarget.value !== '') {
                this.#setToken('', true);
                if (!this._disconnected && !this._cachedForTurbo && this.#resolvedProvider() === 'altcha' && this._onDomReady === null) {
                    this.#rearmAutoAltchaIfNeeded();
                }
            }
        };
        this._onReset = (event) => {
            if (this._disconnected || this._cachedForTurbo) {
                return;
            }
            const rawTargetForm = event?.detail?.form;
            if (rawTargetForm !== undefined && rawTargetForm !== null) {
                const targetForm = String(rawTargetForm).trim();
                if (targetForm === '' || targetForm !== (this.formValue || '').trim()) {
                    return;
                }
            } else {
                const nodeProto = typeof Node !== 'undefined' ? Node : null;
                if (
                    (this._hasExplicitFormAttr || this.hasTokenInputTarget)
                    && (!this._form || getUnclobberedProp(this._form, 'isConnected', nodeProto) === false)
                ) {
                    this.#tryRebindExternalForm(false);
                    if (this._disconnected || this._cachedForTurbo) {
                        return;
                    }
                }
                const target = (typeof event?.composedPath === 'function' ? event.composedPath()[0] : null) || event?.target;
                if (
                    target
                    && target !== window
                    && target !== document
                    && !nodeContains(target, this.element)
                    && !nodeContains(this.element, target)
                    && !nodeContains(target, this._form)
                    && !nodeContains(this._form, target)
                    && !this.#belongsToForm(target)
                ) {
                    return;
                }
            }
            this.reset();
        };
        this._onTurboBeforeCache = () => this.#resetForCache();
        this._onTurboResume = () => {
            if (this._disconnected || this.#isTurboPreview()) {
                return;
            }
            this.#revealBody();
            const wasCached = Boolean(this._cachedForTurbo || this._deferredForTurboPreview);
            this._cachedForTurbo = false;
            this._deferredForTurboPreview = false;
            this.#syncSkinThemeOverride();
            this.#syncThemeObserver();
            const initialProvider = this.#resolvedProvider();
            this.#tryRebindExternalForm(!(wasCached && initialProvider === 'altcha'));
            if (this._disconnected || this._cachedForTurbo) {
                return;
            }
            const activeProvider = this.#resolvedProvider();
            if (activeProvider === 'turnstile') {
                if (!this._turnstileFailed && (this._widgetId === null || !this.#turnstileBoxHasMountedWidget()) && !this._mountingTurnstile) {
                    const mountGen = this._mountGen;
                    const prevWidgetId = this._widgetId;
                    this._widgetId = null;
                    if (prevWidgetId !== null) {
                        const turnstile = getTurnstileApi();
                        if (turnstile && typeof turnstile.remove === 'function') {
                            try {
                                turnstile.remove(prevWidgetId);
                            } catch {
                                // ignore cleanup errors
                            }
                        }
                        if (this._disconnected || this._cachedForTurbo || this._mountGen !== mountGen || this.#resolvedProvider() !== 'turnstile') {
                            return;
                        }
                    }
                    void this.#mountTurnstile();
                }
            } else if (wasCached && activeProvider === 'altcha' && this._onDomReady === null) {
                this.#rearmAutoAltchaIfNeeded();
            }
        };
        this._onTurboMorphElement = (event) => {
            if (this._disconnected) {
                return;
            }
            if (this.hasBodyTarget && event?.target === this.bodyTarget) {
                this.#revealBody();
                return;
            }
            if (event?.target && event.target !== this.element) {
                return;
            }
            this.#revealBody();
            this.#syncRootThemeAttribute();
            this.#syncRootModeClasses();
            this.#syncSkinThemeOverride();
            this.#syncThemeObserver();
            this._cachedForTurbo = false;
            this._deferredForTurboPreview = false;
            this.#tryRebindExternalForm(false);
            if (this._disconnected || this._cachedForTurbo) {
                return;
            }
            const morphMountGen = this._mountGen || 0;
            const morphResetSeq = this._resetSeq || 0;
            const morphProviderChangeSeq = this._providerChangeSeq || 0;
            const morphFormChangeSeq = this._formChangeSeq || 0;
            const isMorphStale = () => (
                this._disconnected
                || this._cachedForTurbo
                || (this._mountGen || 0) !== morphMountGen
                || (this._resetSeq || 0) !== morphResetSeq
                || (this._providerChangeSeq || 0) !== morphProviderChangeSeq
                || (this._formChangeSeq || 0) !== morphFormChangeSeq
            );
            this._pendingAutoSubmit = false;
            this._pendingSubmitter = null;
            const hadTurnstileFailed = Boolean(this._turnstileFailed);
            const hadAltchaError = Boolean(this._altchaError);
            const wasSolvedTokenExpired = this.#isSolvedTokenExpired();
            this._turnstileFailed = false;
            this._turnstileMissingError = false;
            this._altchaError = false;
            this._altchaErrorKind = null;
            const hadSolvedState = Boolean(this._lastSolvedToken) || elementHasClass(this.element, 'liveux-captcha--verified');
            const abortedSolve = this._solvePromise !== null;
            this.#abortInFlight();
            this._solvePromise = null;
            if (!this.hasTokenInputTarget || this.tokenInputTarget.value === '') {
                if (hadSolvedState || hadTurnstileFailed) {
                    this._pendingMorphTurnstileReset = true;
                }
                this.#setToken('');
                if (isMorphStale()) {
                    return;
                }
            } else if (hadTurnstileFailed) {
                this._pendingMorphTurnstileReset = true;
            }
            if (this.#resolvedProvider() === 'turnstile') {
                if (this._widgetId !== null && !this.#turnstileBoxHasMountedWidget()) {
                    this._pendingMorphTurnstileReset = false;
                    const prevWidgetId = this._widgetId;
                    this._widgetId = null;
                    const turnstile = getTurnstileApi();
                    if (turnstile && typeof turnstile.remove === 'function') {
                        try {
                            turnstile.remove(prevWidgetId);
                        } catch {
                            // ignore cleanup errors
                        }
                    }
                    if (isMorphStale()) {
                        return;
                    }
                }
                if (this.#resolvedProvider() === 'turnstile' && this._mountingTurnstile) {
                    this._pendingMorphTurnstileReset = false;
                    this._remountTurnstileQueued = true;
                }
            }
            queueMicrotask(() => {
                if (isMorphStale()) {
                    return;
                }
                const needsSolvedTurnstileReset = Boolean(this._pendingMorphTurnstileReset);
                this._pendingMorphTurnstileReset = false;
                this.#revealBody();
                if (this.hasServerErrorValue && this.serverErrorValue) {
                    this._hasActiveServerError = true;
                    elAddClass(this.element, 'liveux-captcha--error');
                    this.#showMessage(this.serverErrorValue);
                } else {
                    this._preserveResetError = false;
                    this._hasActiveServerError = false;
                    elRemoveClass(this.element, 'liveux-captcha--error');
                    this.#showMessage('');
                }
                const activeProvider = this.#resolvedProvider();
                if (activeProvider === 'turnstile') {
                    if (this._widgetId === null || !this.#turnstileBoxHasMountedWidget()) {
                        if (!this._mountingTurnstile) {
                            void this.#mountTurnstile();
                        }
                    } else if (!this._mountingTurnstile) {
                        if (
                            this.hasTokenInputTarget
                            && this.tokenInputTarget.value !== ''
                            && this._lastSolvedToken !== ''
                            && this.tokenInputTarget.value === this._lastSolvedToken
                            && !this._turnstileFailed
                        ) {
                            elAddClass(this.element, 'liveux-captcha--verified');
                        } else {
                            let clearedForeignToken = false;
                            if (this.hasTokenInputTarget && this.tokenInputTarget.value !== '') {
                                clearedForeignToken = true;
                                elRemoveClass(this.element, 'liveux-captcha--verified');
                                this.#setToken('');
                                if (isMorphStale() || this.#resolvedProvider() !== 'turnstile') {
                                    return;
                                }
                            }
                            if (((!this.hasTokenInputTarget || this.tokenInputTarget.value === '') && needsSolvedTurnstileReset) || clearedForeignToken) {
                                this._turnstileInteractive = false;
                                elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
                                const turnstile = getTurnstileApi();
                                const prevWidgetId = this._widgetId;
                                if (turnstile && typeof turnstile.reset === 'function' && !this.#hasTurnstileThemeDrifted()) {
                                    const mountGen = this._mountGen;
                                    try {
                                        turnstile.reset(prevWidgetId);
                                    } catch {
                                        if (!isMorphStale() && this._mountGen === mountGen && this.#resolvedProvider() === 'turnstile') {
                                            if (this._widgetId === prevWidgetId) {
                                                this._widgetId = null;
                                                if (typeof turnstile.remove === 'function') {
                                                    try {
                                                        turnstile.remove(prevWidgetId);
                                                    } catch {
                                                        // ignore cleanup errors
                                                    }
                                                }
                                            }
                                            if (!isMorphStale() && this._mountGen === mountGen && this.#resolvedProvider() === 'turnstile') {
                                                void this.#mountTurnstile();
                                            }
                                        }
                                    }
                                } else {
                                    this._widgetId = null;
                                    if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                                        try {
                                            turnstile.remove(prevWidgetId);
                                        } catch {
                                            // ignore cleanup errors
                                        }
                                    }
                                    if (!isMorphStale() && this.#resolvedProvider() === 'turnstile') {
                                        void this.#mountTurnstile();
                                    }
                                }
                            } else if (this._turnstileInteractive) {
                                elAddClass(this.element, 'liveux-captcha--turnstile-interactive');
                            }
                        }
                    }
                } else if (
                    activeProvider === 'altcha'
                    && this._solvePromise === null
                    && (!this.hasTokenInputTarget || this.tokenInputTarget.value === '')
                ) {
                    const btnGetAttr = this.hasAltchaButtonTarget
                        ? getUnclobberedMethod(this.altchaButtonTarget, 'getAttribute', typeof Element !== 'undefined' ? Element : null)
                        : null;
                    const buttonStuck = Boolean(
                        btnGetAttr && (
                            btnGetAttr.call(this.altchaButtonTarget, 'aria-busy') === 'true'
                            || btnGetAttr.call(this.altchaButtonTarget, 'aria-pressed') === 'true'
                        )
                    );
                    if (
                        abortedSolve
                        || hadAltchaError
                        || buttonStuck
                        || elementHasClass(this.element, 'liveux-captcha--loading')
                        || elementHasClass(this.element, 'liveux-captcha--verified')
                    ) {
                        const preservedError = this.hasServerErrorValue && this.serverErrorValue ? this.serverErrorValue : '';
                        this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                        if (preservedError) {
                            this._hasActiveServerError = true;
                            elAddClass(this.element, 'liveux-captcha--error');
                            this.#showMessage(preservedError);
                        }
                    }
                    if (this._onDomReady === null) {
                        this.#rearmAutoAltchaIfNeeded();
                    }
                } else if (
                    activeProvider === 'altcha'
                    && this.hasTokenInputTarget
                    && this.tokenInputTarget.value !== ''
                ) {
                    const candidateToken = this.tokenInputTarget.value;
                    const tokenMatchesSolved = this._lastSolvedToken !== '' && candidateToken === this._lastSolvedToken;
                    const existingSalt = tokenMatchesSolved ? this.#extractSaltFromPayload(candidateToken) : null;
                    const hasEndpoint = this.#hasChallengeEndpoint();
                    if (tokenMatchesSolved && this.#isRestoredAltchaSaltAcceptable(existingSalt, wasSolvedTokenExpired)) {
                        const btnGetAttr = this.hasAltchaButtonTarget
                            ? getUnclobberedMethod(this.altchaButtonTarget, 'getAttribute', typeof Element !== 'undefined' ? Element : null)
                            : null;
                        if (
                            !elementHasClass(this.element, 'liveux-captcha--verified')
                            || Boolean(btnGetAttr && btnGetAttr.call(this.altchaButtonTarget, 'aria-pressed') !== 'true')
                        ) {
                            const preserveErr = this._hasActiveServerError;
                            this.#setAltchaState('verified', this.labelVerifiedValue, this.statusVerifiedValue);
                            if (preserveErr) {
                                elAddClass(this.element, 'liveux-captcha--error');
                            }
                        }
                        if (this._tokenExpiresAt === null) {
                            this.#scheduleTokenExpiry(existingSalt);
                        }
                    } else {
                        if (existingSalt && !hasEndpoint && !this.#hasFreshUnusedInlineChallenge()) {
                            this._inlineChallengeExpired = true;
                        }
                        const preserveErr = this._hasActiveServerError;
                        this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                        if (preserveErr) {
                            elAddClass(this.element, 'liveux-captcha--error');
                        }
                        this.#setToken('');
                        if (isMorphStale() || this.#resolvedProvider() !== 'altcha') {
                            return;
                        }
                        if (this._onDomReady === null) {
                            this.#rearmAutoAltchaIfNeeded();
                        }
                    }
                }
            });
        };
        this._onPageShow = (event) => {
            // Reset single-use tokens when restored from browser back-forward cache (bfcache).
            if (event?.persisted) {
                this.reset();
            }
        };
        this._onVisibilityChange = () => {
            // Timers pause while a tab or laptop sleeps; reset immediately if a solved ALTCHA token expired meanwhile.
            if (getDocProp('visibilityState') !== 'hidden' && this.#isSolvedTokenExpired()) {
                this.#resetAfterExpiry();
            }
        };
        this._onFormReset = (event) => {
            if (this._disconnected || this._cachedForTurbo) {
                return;
            }
            if (this._resetCheckTimer !== null) {
                clearTimeout(this._resetCheckTimer);
            }
            const resetForm = event?.currentTarget || null;
            this._resetCheckTimer = setTimeout(() => {
                this._resetCheckTimer = null;
                if (!this._disconnected && !this._cachedForTurbo && !event.defaultPrevented && (!resetForm || resetForm === this._form)) {
                    this.reset();
                }
            }, 0);
        };
        this._onFormFocus = () => {
            const activeMode = this.#resolvedMode();
            if (
                this._disconnected
                || this._cachedForTurbo
                || this.#resolvedProvider() !== 'altcha'
                || (activeMode !== 'auto' && activeMode !== 'invisible')
                || this.#isInlineOnlyChallengeSpent()
            ) {
                this.#disarmAutoFocusListeners();
                return;
            }
            if (this.#isDisabled()) {
                return;
            }
            this.#disarmAutoFocusListeners();
            if (!this.hasTokenInputTarget || this.tokenInputTarget.value === '') {
                void this.solveAltcha();
            }
        };
        this._onDocFocus = (event) => {
            if (this._disconnected || this.#isDisabled()) {
                return;
            }
            let matched = this.#belongsToForm(event?.target);
            if (!matched && typeof event?.composedPath === 'function') {
                for (const node of event.composedPath()) {
                    if (node === document || node === window || node === this._focusRoot) {
                        break;
                    }
                    if (this.#belongsToForm(node)) {
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                return;
            }
            this._onFormFocus();
        };
        this._onFormSubmit = (event) => {
            const submitter = event?.submitter || null;
            if (event.defaultPrevented || this._disconnected || this._cachedForTurbo || this.#isDisabled()) {
                return;
            }
            const skipSubmitter = this.#isDialogSubmission(submitter, this._form, elemProto) || Boolean(
                submitter
                && (
                    submitter.formNoValidate === true
                    || Boolean(getUnclobberedMethod(submitter, 'hasAttribute', elemProto)?.call(submitter, 'formnovalidate'))
                    || Boolean(getUnclobberedMethod(submitter, 'hasAttribute', elemProto)?.call(submitter, 'data-liveux-captcha-skip'))
                )
            );
            if (skipSubmitter) {
                if (this._pendingAutoSubmit) {
                    this._pendingAutoSubmit = false;
                    this._pendingSubmitter = null;
                    this._autoSubmitSeq = (this._autoSubmitSeq || 0) + 1;
                }
                return;
            }
            let provider = this.#resolvedProvider();
            if (provider !== 'altcha' && provider !== 'turnstile') {
                return;
            }
            this._preserveResetError = false;
            this._hasActiveServerError = false;
            this._turnstileMissingError = false;
            this.#showMessage('');
            if (!this._altchaError && !this._turnstileFailed) {
                elRemoveClass(this.element, 'liveux-captcha--error');
            }
            let mode = this.#resolvedMode();
            if (
                provider === 'altcha'
                && this.#isSolvedTokenExpired()
                && (this.#hasChallengeEndpoint() || this.#hasFreshUnusedInlineChallenge())
            ) {
                this.#abortInFlight();
                this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                this.#setToken('', true);
                if (this._disconnected || this._cachedForTurbo || this.#isDisabled()) {
                    return;
                }
                provider = this.#resolvedProvider();
                if (provider !== 'altcha' && provider !== 'turnstile') {
                    return;
                }
                mode = this.#resolvedMode();
            }
            if (!this.hasTokenInputTarget || this.tokenInputTarget.value !== '') {
                if (provider === 'altcha') {
                    const submittedChallenge = this._inlineChallengeUsed ? this._lastInlineChallenge : null;
                    const submittedToken = this.hasTokenInputTarget ? this.tokenInputTarget.value : '';
                    this._pendingSubmits.push({ event, challenge: submittedChallenge, token: submittedToken });
                    if (this._submitCheckTimer === null) {
                        this._submitCheckTimer = setTimeout(() => {
                            this._submitCheckTimer = null;
                            const pending = this._pendingSubmits.splice(0);
                            if (this._disconnected || this._cachedForTurbo || this.#resolvedProvider() !== 'altcha') {
                                return;
                            }
                            this.#commitPendingSubmits(pending);
                        }, 0);
                    }
                }
                return;
            }

            if (provider === 'altcha' && (mode === 'invisible' || mode === 'auto' || this._solvePromise !== null)) {
                BLOCKED_SUBMIT_EVENTS.add(event);
                event.preventDefault();
                event.stopImmediatePropagation();
                if (this._pendingAutoSubmit) {
                    // Submit with the button the user clicked last once the in-flight solve finishes.
                    this._pendingSubmitter = submitter;
                    return;
                }
                const submitSeq = (this._autoSubmitSeq = (this._autoSubmitSeq || 0) + 1);
                const submittedForm = this._form;
                this._pendingAutoSubmit = true;
                this._pendingSubmitter = submitter;
                this.solveAltcha()
                    .then((ok) => {
                        if (!this._pendingAutoSubmit || this._autoSubmitSeq !== submitSeq || this._cachedForTurbo || this._disconnected || this.#isDisabled() || this.#resolvedProvider() !== 'altcha') {
                            return;
                        }
                        this._pendingAutoSubmit = false;
                        const activeSubmitter = this._pendingSubmitter;
                        this._pendingSubmitter = null;
                        const nodeProto = typeof Node !== 'undefined' ? Node : null;
                        if (ok && submittedForm && this._form === submittedForm && getUnclobberedProp(submittedForm, 'isConnected', nodeProto) !== false) {
                            const elemGetAttr = activeSubmitter ? getUnclobberedMethod(activeSubmitter, 'getAttribute', elemProto) : null;
                            const elemHasAttr = activeSubmitter ? getUnclobberedMethod(activeSubmitter, 'hasAttribute', elemProto) : null;
                            const submitterType = typeof activeSubmitter?.type === 'string' ? activeSubmitter.type.toLowerCase() : '';
                            const submitterName = activeSubmitter
                                ? ((elemGetAttr ? elemGetAttr.call(activeSubmitter, 'name') : null) ?? (typeof activeSubmitter.name === 'string' ? activeSubmitter.name : ''))
                                : '';
                            const hasSubmitterOverrides = Boolean(
                                activeSubmitter
                                && (
                                    submitterType === 'image'
                                    || (typeof submitterName === 'string' && submitterName !== '')
                                    || (elemHasAttr && (
                                        elemHasAttr.call(activeSubmitter, 'formaction')
                                        || elemHasAttr.call(activeSubmitter, 'formmethod')
                                        || elemHasAttr.call(activeSubmitter, 'formenctype')
                                        || elemHasAttr.call(activeSubmitter, 'formtarget')
                                    ))
                                )
                            );
                            let candidateSubmitter = activeSubmitter;
                            let hadFormReplacement = false;
                            const submitterDisconnected = Boolean(
                                candidateSubmitter
                                && getUnclobberedProp(candidateSubmitter, 'isConnected', nodeProto) === false
                            );
                            if (submitterDisconnected) {
                                const subId = elemGetAttr ? elemGetAttr.call(candidateSubmitter, 'id') : null;
                                if (typeof subId === 'string' && subId !== '') {
                                    const customRoot = getCustomRootNode(submittedForm);
                                    const fragProto = typeof DocumentFragment !== 'undefined' ? DocumentFragment : null;
                                    const docProto = typeof Document !== 'undefined' ? Document : null;
                                    const rootGetById = customRoot ? getUnclobberedMethod(customRoot, 'getElementById', fragProto) : null;
                                    const replacement = customRoot
                                        ? (rootGetById
                                            ? rootGetById.call(customRoot, subId)
                                            : (typeof customRoot.getElementById === 'function' ? customRoot.getElementById(subId) : null))
                                        : docCall('getElementById', docProto, subId);
                                    if (replacement && replacement.form === submittedForm) {
                                        hadFormReplacement = true;
                                        if (this.#matchesSubmitterSemantics(activeSubmitter, replacement, elemProto)) {
                                            candidateSubmitter = replacement;
                                        }
                                    }
                                }
                            }
                            const candMatches = candidateSubmitter ? getUnclobberedMethod(candidateSubmitter, 'matches', elemProto) : null;
                            let candidateMatchesDisabled = false;
                            if (candMatches) {
                                try {
                                    candidateMatchesDisabled = Boolean(candMatches.call(candidateSubmitter, ':disabled'));
                                } catch {
                                    candidateMatchesDisabled = false;
                                }
                            }
                            const isCandidateSubmitterValid = Boolean(
                                candidateSubmitter
                                && getUnclobberedProp(candidateSubmitter, 'isConnected', nodeProto) !== false
                                && !candidateSubmitter.disabled
                                && !candidateMatchesDisabled
                                && candidateSubmitter.form === submittedForm
                                && (candidateSubmitter.type === 'submit' || candidateSubmitter.type === 'image')
                            );
                            const allowBareFallback = submitterDisconnected && !hasSubmitterOverrides && !hadFormReplacement;
                            if (activeSubmitter && !isCandidateSubmitterValid && !allowBareFallback) {
                                return;
                            }
                            const validSubmitter = isCandidateSubmitterValid ? candidateSubmitter : undefined;
                            const formProto = typeof HTMLFormElement !== 'undefined' ? HTMLFormElement : null;
                            const htmlProto = typeof HTMLElement !== 'undefined' ? HTMLElement : null;
                            const reqSubmitFn = getUnclobberedMethod(submittedForm, 'requestSubmit', formProto);
                            const submitFn = getUnclobberedMethod(submittedForm, 'submit', formProto);
                            if (reqSubmitFn) {
                                // requestSubmit() runs HTML5 constraint validation first and only fires submit if valid.
                                try {
                                    reqSubmitFn.call(submittedForm, validSubmitter);
                                } catch {
                                    if (validSubmitter !== undefined && !hasSubmitterOverrides) {
                                        try {
                                            reqSubmitFn.call(submittedForm);
                                        } catch {
                                            // ignore detached form submission errors
                                        }
                                    }
                                }
                            } else if (activeSubmitter && hasSubmitterOverrides) {
                                const clickFn = validSubmitter ? getUnclobberedMethod(validSubmitter, 'click', htmlProto) : null;
                                if (clickFn) {
                                    try {
                                        clickFn.call(validSubmitter);
                                    } catch {
                                        // ignore detached submitter click errors
                                    }
                                }
                            } else if (submitFn) {
                                const formHasAttr = getUnclobberedMethod(submittedForm, 'hasAttribute', elemProto);
                                const skipValidation = getUnclobberedProp(submittedForm, 'noValidate', formProto) === true
                                    || Boolean(formHasAttr && formHasAttr.call(submittedForm, 'novalidate'));
                                if (!skipValidation) {
                                    const reportValidityFn = getUnclobberedMethod(submittedForm, 'reportValidity', formProto)
                                        || getUnclobberedMethod(submittedForm, 'checkValidity', formProto);
                                    if (reportValidityFn && reportValidityFn.call(submittedForm) === false) {
                                        return;
                                    }
                                }
                                if (this.#resolvedProvider() === 'altcha') {
                                    if (this._inlineChallengeUsed) {
                                        this._inlineChallengeSubmitted = true;
                                        if (!this.#hasChallengeEndpoint()) {
                                            this._inlineChallengeExpired = true;
                                        }
                                    }
                                    if (this._lastSolvedToken !== '') {
                                        this._solvedTokenSubmitted = true;
                                    }
                                }
                                try {
                                    submitFn.call(submittedForm);
                                } catch {
                                    // ignore detached form submission errors
                                }
                            }
                        } else if (!ok && !this.#isDisabled() && this.hasAltchaButtonTarget) {
                            this.#forceRevealBody();
                            this.#focusAltchaButton();
                        }
                    })
                    .finally(() => {
                        if (this._autoSubmitSeq === submitSeq) {
                            this._pendingAutoSubmit = false;
                            this._pendingSubmitter = null;
                        }
                    });
                return;
            }

            // Block submission client-side until the user completes the CAPTCHA widget.
            BLOCKED_SUBMIT_EVENTS.add(event);
            event.preventDefault();
            event.stopImmediatePropagation();

            if (provider === 'altcha') {
                this.#forceRevealBody();
                this.#setAltchaState('error', this.labelIdleValue, this.errorMissingValue, 'missing');
                if (this.hasAltchaButtonTarget) {
                    this.#focusAltchaButton();
                }
            } else if (provider === 'turnstile') {
                this.#forceRevealBody();
                elAddClass(this.element, 'liveux-captcha--error');
                if (this._turnstileFailed) {
                    this._turnstileMissingError = false;
                    this.#showMessage(this._widgetId !== null ? this.turnstileErrorValue : '');
                } else {
                    this._turnstileMissingError = true;
                    this.#showMessage(this.errorMissingValue);
                }
            }
        };

        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        window.addEventListener('liveux:captcha:reset', this._onReset);
        window.addEventListener('captcha:reset', this._onReset);
        window.addEventListener('pageshow', this._onPageShow);
        window.addEventListener('focus', this._onVisibilityChange);
        docCall('addEventListener', evtProto, 'visibilitychange', this._onVisibilityChange);
        docCall('addEventListener', evtProto, 'turbo:before-cache', this._onTurboBeforeCache);
        docCall('addEventListener', evtProto, 'turbo:morph', this._onTurboResume);
        docCall('addEventListener', evtProto, 'turbo:render', this._onTurboResume);
        docCall('addEventListener', evtProto, 'turbo:load', this._onTurboResume);
        const elAdd = getUnclobberedMethod(this.element, 'addEventListener', evtProto);
        if (elAdd) {
            elAdd.call(this.element, 'turbo:morph-element', this._onTurboMorphElement);
        }
        if (liveEl) {
            this._liveElement = liveEl;
            getUnclobberedMethod(liveEl, 'addEventListener', evtProto)?.call(liveEl, 'live:connect', this._onLiveConnect);
            this.#bindLiveComponentInstance(liveEl.__component);
        }

        this._onTurboSubmitStart = (event) => {
            const submitter = event?.detail?.formSubmission?.submitter || null;
            if (
                this.#isDisabled()
                || this.#isDialogSubmission(submitter, this._form, elemProto)
                || Boolean(
                    submitter
                    && (
                        submitter.formNoValidate === true
                        || Boolean(getUnclobberedMethod(submitter, 'hasAttribute', elemProto)?.call(submitter, 'formnovalidate'))
                        || Boolean(getUnclobberedMethod(submitter, 'hasAttribute', elemProto)?.call(submitter, 'data-liveux-captcha-skip'))
                    )
                )
            ) {
                return;
            }
            if (this.#resolvedProvider() === 'altcha' && (!this.hasTokenInputTarget || this.tokenInputTarget.value !== '')) {
                if (this._inlineChallengeUsed) {
                    this._inlineChallengeSubmitted = true;
                    if (!this.#hasChallengeEndpoint()) {
                        this._inlineChallengeExpired = true;
                    }
                }
                if (this._lastSolvedToken !== '') {
                    this._solvedTokenSubmitted = true;
                }
            }
        };
        if (this._form) {
            this.#bindFormListeners();
        } else if (this._hasExplicitFormAttr && getDocProp('readyState') === 'loading') {
            this._onDomReady = () => {
                this._onDomReady = null;
                if (!this._disconnected && !this._cachedForTurbo) {
                    this.#tryRebindExternalForm(true);
                    if (!this._form && this.#resolvedProvider() === 'altcha') {
                        this.#rearmAutoAltchaIfNeeded();
                    }
                }
            };
            docCall('addEventListener', evtProto, 'DOMContentLoaded', this._onDomReady, { once: true });
        }

        this._hasActiveServerError = Boolean(this.hasServerErrorValue && this.serverErrorValue);
        this._deferredForTurboPreview = false;

        const provider = this.#resolvedProvider();
        if (provider === 'turnstile') {
            if (this.#isTurboPreview()) {
                this._deferredForTurboPreview = true;
            } else {
                this.#mountTurnstile();
            }
        } else if (provider === 'altcha') {
            if (this.hasTokenInputTarget && this.tokenInputTarget.value !== '') {
                const candidateToken = this.tokenInputTarget.value;
                const existingSalt = elementHasClass(this.element, 'liveux-captcha--verified')
                    ? this.#extractSaltFromPayload(candidateToken)
                    : null;
                const hasEndpoint = this.#hasChallengeEndpoint();
                const currentInlineSalt = this.#extractInlineChallengeSalt(this._lastInlineChallenge);
                const prevInlineSalt = isReconnect ? this.#extractInlineChallengeSalt(prevLastInlineChallenge) : null;
                const matchesCurrentInline = currentInlineSalt !== null && existingSalt === currentInlineSalt;
                const matchesPrevInline = prevInlineSalt !== null && existingSalt === prevInlineSalt;
                const matchesReconnectToken = !isReconnect || (prevLastSolvedToken !== '' && candidateToken === prevLastSolvedToken);
                const isSpentToken = prevSolvedTokenSubmitted
                    || (this._inlineChallengeSubmitted && matchesCurrentInline)
                    || (prevInlineChallengeSubmitted && matchesPrevInline);
                const inlineSourceValid = hasEndpoint
                    ? (isReconnect
                        ? !(nextInlineChallenge !== prevLastInlineChallenge && matchesPrevInline)
                        : (this._lastInlineChallenge === '' || matchesCurrentInline))
                    : (this._lastInlineChallenge !== ''
                        ? matchesCurrentInline
                        : (isReconnect && !prevInlineChallengeSubmitted && !prevInlineChallengeExpired));
                if (
                    existingSalt !== null
                    && matchesReconnectToken
                    && !isSpentToken
                    && !scopeChangedAcrossDisconnect
                    && inlineSourceValid
                    && this.#isRestoredAltchaSaltAcceptable(existingSalt)
                ) {
                    this._lastSolvedToken = candidateToken;
                    if (matchesCurrentInline) {
                        this._inlineChallengeUsed = true;
                    }
                    this.#scheduleTokenExpiry(existingSalt);
                } else {
                    const connectLifecycleGen = this._lifecycleGen || 0;
                    const connectMountGen = this._mountGen || 0;
                    const connectResetSeq = this._resetSeq || 0;
                    const connectProviderSeq = this._providerChangeSeq || 0;
                    const connectFormSeq = this._formChangeSeq || 0;
                    this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                    this.#setToken('');
                    if (
                        this._disconnected
                        || this._cachedForTurbo
                        || (this._lifecycleGen || 0) !== connectLifecycleGen
                        || (this._mountGen || 0) !== connectMountGen
                        || (this._resetSeq || 0) !== connectResetSeq
                        || (this._providerChangeSeq || 0) !== connectProviderSeq
                        || (this._formChangeSeq || 0) !== connectFormSeq
                        || this.#resolvedProvider() !== 'altcha'
                    ) {
                        return;
                    }
                }
            } else if (
                elementHasClass(this.element, 'liveux-captcha--loading')
                || elementHasClass(this.element, 'liveux-captcha--verified')
            ) {
                this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
            }
            if (this._onDomReady === null) {
                if (this.#isTurboPreview()) {
                    this._deferredForTurboPreview = true;
                } else {
                    this.#rearmAutoAltchaIfNeeded();
                }
            }
        }

        if (!this._disconnected && !this._cachedForTurbo && this.#resolvedProvider() === provider && this.hasServerErrorValue && this.serverErrorValue) {
            this._hasActiveServerError = true;
            elAddClass(this.element, 'liveux-captcha--error');
            this.#showMessage(this.serverErrorValue);
        }
    }

    disconnect() {
        this._lifecycleGen = (this._lifecycleGen || 0) + 1;
        this._mountGen = (this._mountGen || 0) + 1;
        this._tokenSeq = (this._tokenSeq || 0) + 1;
        this._disconnected = true;
        this._pendingAutoSubmit = false;
        this._pendingSubmitter = null;
        this._remountTurnstileQueued = false;
        if (this._submitCheckTimer !== null) {
            clearTimeout(this._submitCheckTimer);
            this._submitCheckTimer = null;
        }
        this._pendingSubmits = [];
        if (this._resetCheckTimer !== null) {
            clearTimeout(this._resetCheckTimer);
            this._resetCheckTimer = null;
        }
        this.#clearBodyRevealWatchers();
        this.#clearThemeObserver();
        this.#abortInFlight();
        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        window.removeEventListener('liveux:captcha:reset', this._onReset);
        window.removeEventListener('captcha:reset', this._onReset);
        window.removeEventListener('pageshow', this._onPageShow);
        window.removeEventListener('focus', this._onVisibilityChange);
        if (this._onDomReady) {
            docCall('removeEventListener', evtProto, 'DOMContentLoaded', this._onDomReady);
            this._onDomReady = null;
        }
        if (this._focusRoot && this._focusRoot !== document) {
            const rootRm = getUnclobberedMethod(this._focusRoot, 'removeEventListener', evtProto);
            if (rootRm) {
                rootRm.call(this._focusRoot, 'focusin', this._onDocFocus);
            } else if (typeof this._focusRoot.removeEventListener === 'function') {
                this._focusRoot.removeEventListener('focusin', this._onDocFocus);
            }
        }
        this._focusRoot = null;
        const docRm = getUnclobberedMethod(document, 'removeEventListener', evtProto);
        if (docRm) {
            docRm.call(document, 'focusin', this._onDocFocus);
            docRm.call(document, 'visibilitychange', this._onVisibilityChange);
            docRm.call(document, 'turbo:before-cache', this._onTurboBeforeCache);
            docRm.call(document, 'turbo:morph', this._onTurboResume);
            docRm.call(document, 'turbo:render', this._onTurboResume);
            docRm.call(document, 'turbo:load', this._onTurboResume);
        } else if (typeof document.removeEventListener === 'function') {
            document.removeEventListener('focusin', this._onDocFocus);
            document.removeEventListener('visibilitychange', this._onVisibilityChange);
            document.removeEventListener('turbo:before-cache', this._onTurboBeforeCache);
            document.removeEventListener('turbo:morph', this._onTurboResume);
            document.removeEventListener('turbo:render', this._onTurboResume);
            document.removeEventListener('turbo:load', this._onTurboResume);
        }
        const elRm = getUnclobberedMethod(this.element, 'removeEventListener', evtProto);
        if (elRm) {
            elRm.call(this.element, 'turbo:morph-element', this._onTurboMorphElement);
        } else if (typeof this.element.removeEventListener === 'function') {
            this.element.removeEventListener('turbo:morph-element', this._onTurboMorphElement);
        }
        if (this._liveComponent && typeof this._liveComponent.off === 'function') {
            try {
                this._liveComponent.off('render:finished', this._onLiveRenderFinished);
            } catch {
                // ignore cleanup errors
            }
        }
        this._liveComponent = null;
        if (this._liveElement) {
            const liveRm = getUnclobberedMethod(this._liveElement, 'removeEventListener', evtProto);
            if (liveRm) {
                liveRm.call(this._liveElement, 'live:connect', this._onLiveConnect);
            } else if (typeof this._liveElement.removeEventListener === 'function') {
                this._liveElement.removeEventListener('live:connect', this._onLiveConnect);
            }
            this._liveElement = null;
        }
        if (this._form) {
            const formRm = getUnclobberedMethod(this._form, 'removeEventListener', evtProto);
            if (formRm) {
                formRm.call(this._form, 'focusin', this._onFormFocus);
                formRm.call(this._form, 'submit', this._onFormSubmit, { capture: true });
                formRm.call(this._form, 'turbo:submit-start', this._onTurboSubmitStart);
                formRm.call(this._form, 'reset', this._onFormReset);
            } else if (typeof this._form.removeEventListener === 'function') {
                this._form.removeEventListener('focusin', this._onFormFocus);
                this._form.removeEventListener('submit', this._onFormSubmit, { capture: true });
                this._form.removeEventListener('turbo:submit-start', this._onTurboSubmitStart);
                this._form.removeEventListener('reset', this._onFormReset);
            }
            this._form = null;
        }
        const prevWidgetId = this._widgetId;
        this._widgetId = null;
        const turnstile = getTurnstileApi();
        if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
            try {
                turnstile.remove(prevWidgetId);
            } catch {
                // ignore cleanup errors
            }
        }
    }

    reset() {
        const resetSeq = (this._resetSeq = (this._resetSeq || 0) + 1);
        const wasCached = Boolean(this._cachedForTurbo);
        this._cachedForTurbo = false;
        this._deferredForTurboPreview = false;
        if (this._submitCheckTimer !== null) {
            clearTimeout(this._submitCheckTimer);
            this._submitCheckTimer = null;
        }
        let hasDispatchingInlineOnlySubmit = false;
        if (this._pendingSubmits && this._pendingSubmits.length > 0) {
            const pendingSubmits = this._pendingSubmits.splice(0);
            const settledSubmits = [];
            const stillDispatching = [];
            for (const entry of pendingSubmits) {
                const phase = typeof entry.event?.eventPhase === 'number' ? entry.event.eventPhase : 0;
                if (phase !== 0 && !entry.event.defaultPrevented && !BLOCKED_SUBMIT_EVENTS.has(entry.event)) {
                    stillDispatching.push(entry);
                    continue;
                }
                settledSubmits.push(entry);
            }
            if (settledSubmits.length > 0 && this.#resolvedProvider() === 'altcha') {
                this.#commitPendingSubmits(settledSubmits);
            }
            if (stillDispatching.length > 0) {
                hasDispatchingInlineOnlySubmit = !this.#hasChallengeEndpoint();
                const deferredSkipAutoSolve = Boolean(this._skipResetAutoSolve);
                const deferredSuppressFocusArm = Boolean(this._suppressResetFocusArm);
                this._pendingSubmits.push(...stillDispatching);
                this._submitCheckTimer = setTimeout(() => {
                    this._submitCheckTimer = null;
                    const rest = this._pendingSubmits.splice(0);
                    if (this._disconnected || this._cachedForTurbo) {
                        return;
                    }
                    if (this.#resolvedProvider() === 'altcha') {
                        this.#commitPendingSubmits(rest, true);
                    }
                    if (
                        hasDispatchingInlineOnlySubmit
                        && this._resetSeq === resetSeq
                        && !this._disconnected
                        && !this._cachedForTurbo
                        && this.#resolvedProvider() === 'altcha'
                    ) {
                        const activeMode = this.#resolvedMode();
                        if (
                            this._solvePromise === null
                            && !this._hasActiveServerError
                            && !this._preserveResetError
                            && !this._altchaError
                            && (activeMode === 'auto' || activeMode === 'invisible')
                            && (!this.hasTokenInputTarget || this.tokenInputTarget.value === '')
                        ) {
                            if (this.#isTurboPreview()) {
                                this._deferredForTurboPreview = true;
                                return;
                            }
                            if (this.#isInlineOnlyChallengeSpent() || this._onDomReady !== null) {
                                return;
                            }
                            if (deferredSkipAutoSolve || this.#isDisabled()) {
                                if (!deferredSuppressFocusArm) {
                                    this.#armAutoFocusListeners();
                                }
                            } else {
                                void this.solveAltcha();
                            }
                        }
                    }
                }, 0);
            }
        }
        this._pendingAutoSubmit = false;
        this._pendingSubmitter = null;
        this._pendingMorphTurnstileReset = false;
        this._preserveResetError = false;
        this._hasActiveServerError = false;
        this._turnstileFailed = false;
        this._turnstileMissingError = false;
        this._turnstileInteractive = false;
        this._altchaError = false;
        this._altchaErrorKind = null;
        if (this._resetCheckTimer !== null) {
            clearTimeout(this._resetCheckTimer);
            this._resetCheckTimer = null;
        }
        this.#disarmAutoFocusListeners();
        this.#abortInFlight();
        if (wasCached && !this._disconnected) {
            this.#syncThemeObserver();
        }
        const initialProvider = this.#resolvedProvider();
        const initialMountGen = this._mountGen;
        const initialProviderChangeSeq = this._providerChangeSeq || 0;
        this.#showMessage('');
        elRemoveClass(this.element, 
            'liveux-captcha--loading',
            'liveux-captcha--verified',
            'liveux-captcha--error',
            'liveux-captcha--turnstile-interactive'
        );
        this._solvePromise = null;
        if (initialProvider === 'altcha' || this.#hasAltchaTargets()) {
            this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
        }
        this.#setToken('', true);
        if (
            this._disconnected
            || this._cachedForTurbo
            || this._resetSeq !== resetSeq
            || this._mountGen !== initialMountGen
            || (this._providerChangeSeq || 0) !== initialProviderChangeSeq
            || this.#resolvedProvider() !== initialProvider
        ) {
            return;
        }

        if (initialProvider === 'turnstile') {
            const turnstile = getTurnstileApi();
            if (this.#isTurboPreview()) {
                const prevWidgetId = this._widgetId;
                this._widgetId = null;
                if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                    try {
                        turnstile.remove(prevWidgetId);
                    } catch {
                        // ignore cleanup errors
                    }
                }
                if (this.hasTurnstileBoxTarget) {
                    this.turnstileBoxTarget.replaceChildren();
                }
                this._deferredForTurboPreview = true;
                return;
            }
            const boxMounted = this.#turnstileBoxHasMountedWidget();
            if (this._widgetId !== null && boxMounted && turnstile && typeof turnstile.reset === 'function' && !this.#hasTurnstileThemeDrifted()) {
                const prevWidgetId = this._widgetId;
                try {
                    turnstile.reset(prevWidgetId);
                } catch {
                    const isCurrent = () => !this._disconnected
                        && !this._cachedForTurbo
                        && this._resetSeq === resetSeq
                        && this._mountGen === initialMountGen
                        && (this._providerChangeSeq || 0) === initialProviderChangeSeq
                        && this.#resolvedProvider() === 'turnstile';
                    if (isCurrent()) {
                        if (this._widgetId === prevWidgetId) {
                            this._widgetId = null;
                            if (typeof turnstile.remove === 'function') {
                                try {
                                    turnstile.remove(prevWidgetId);
                                } catch {
                                    // ignore cleanup errors
                                }
                            }
                        }
                        if (isCurrent()) {
                            void this.#mountTurnstile();
                        }
                    }
                }
            } else {
                const prevWidgetId = this._widgetId;
                this._widgetId = null;
                if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                    try {
                        turnstile.remove(prevWidgetId);
                    } catch {
                        // ignore cleanup errors
                    }
                }
                if (
                    !this._disconnected
                    && !this._cachedForTurbo
                    && this._resetSeq === resetSeq
                    && this._mountGen === initialMountGen
                    && (this._providerChangeSeq || 0) === initialProviderChangeSeq
                    && this.#resolvedProvider() === 'turnstile'
                ) {
                    void this.#mountTurnstile();
                }
            }
        }

        if (initialProvider === 'altcha') {
            const mode = this.#resolvedMode();
            if (
                !this._disconnected
                && !this._cachedForTurbo
                && this._solvePromise === null
                && !this._hasActiveServerError
                && !this._preserveResetError
                && !this._altchaError
                && (mode === 'auto' || mode === 'invisible')
            ) {
                if (this.#isTurboPreview()) {
                    this._deferredForTurboPreview = true;
                    return;
                }
                if (hasDispatchingInlineOnlySubmit || this.#isInlineOnlyChallengeSpent() || this._onDomReady !== null) {
                    return;
                }
                if (this._skipResetAutoSolve || this.#isDisabled()) {
                    if (!this._suppressResetFocusArm) {
                        this.#armAutoFocusListeners();
                    }
                } else {
                    void this.solveAltcha();
                }
            }
        }
    }

    #resetForCache() {
        this._cachedForTurbo = true;
        if (this._submitCheckTimer !== null) {
            clearTimeout(this._submitCheckTimer);
            this._submitCheckTimer = null;
        }
        const pendingSubmits = this._pendingSubmits ? this._pendingSubmits.splice(0) : [];
        if (this.#resolvedProvider() === 'altcha') {
            for (const entry of pendingSubmits) {
                if (!entry.event.defaultPrevented && !BLOCKED_SUBMIT_EVENTS.has(entry.event)) {
                    if (entry.challenge !== null && this._inlineChallengeUsed && this._lastInlineChallenge === entry.challenge) {
                        this._inlineChallengeSubmitted = true;
                    }
                    if (entry.token !== '' && this._lastSolvedToken === entry.token) {
                        this._solvedTokenSubmitted = true;
                    }
                }
            }
        }
        if (this._resetCheckTimer !== null) {
            clearTimeout(this._resetCheckTimer);
            this._resetCheckTimer = null;
        }
        this.#disarmAutoFocusListeners();
        this.#clearThemeObserver();
        const cacheGen = (this._mountGen = (this._mountGen || 0) + 1);
        this._mountingTurnstile = false;
        this._pendingAutoSubmit = false;
        this._pendingSubmitter = null;
        this._pendingMorphTurnstileReset = false;
        this._remountTurnstileQueued = false;
        this._preserveResetError = false;
        this._hasActiveServerError = false;
        this._turnstileFailed = false;
        this._turnstileMissingError = false;
        this._turnstileInteractive = false;
        this._altchaError = false;
        this._altchaErrorKind = null;
        this._solvePromise = null;
        this.#abortInFlight();
        this.#setToken('');
        if (this._disconnected || !this._cachedForTurbo || this._mountGen !== cacheGen) {
            return;
        }
        this.#showMessage('');
        elRemoveClass(
            this.element,
            'liveux-captcha--loading',
            'liveux-captcha--verified',
            'liveux-captcha--error',
            'liveux-captcha--turnstile-interactive'
        );

        const provider = this.#resolvedProvider();
        if (provider === 'turnstile') {
            const prevWidgetId = this._widgetId;
            this._widgetId = null;
            const turnstile = getTurnstileApi();
            if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                try {
                    turnstile.remove(prevWidgetId);
                } catch {
                    // ignore cleanup errors
                }
            }
            if (this._disconnected || !this._cachedForTurbo || this._mountGen !== cacheGen) {
                return;
            }
            if (this.hasTurnstileBoxTarget) {
                this.turnstileBoxTarget.replaceChildren();
            }
        }

        const shouldExpireInline = this._inlineChallengeSubmitted && !this.#hasChallengeEndpoint();
        if (this._inlineChallengeSubmitted || (provider === 'altcha' && this.#hasChallengeEndpoint())) {
            // Prevent Turbo Drive back-button snapshots from re-solving an already-spent inline challenge.
            this.challengeValue = '';
            elRemoveAttr(this.element, 'data-liveux--captcha-challenge-value');
            if (shouldExpireInline) {
                this._inlineChallengeExpired = true;
            }
        }
        if (provider === 'altcha' || this.#hasAltchaTargets()) {
            this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
        }
    }

    #hasAltchaTargets() {
        return (
            this.hasAltchaButtonTarget
            || this.hasAltchaLabelTarget
            || this.hasAltchaStatusTarget
            || this.hasAltchaIconIdleTarget
            || this.hasAltchaIconSpinTarget
            || this.hasAltchaIconOkTarget
        );
    }

    #abortInFlight() {
        this._tokenExpiresAt = null;
        if (this._expiryTimer !== null) {
            clearTimeout(this._expiryTimer);
            this._expiryTimer = null;
        }
        if (this._abortController) {
            this._abortController.abort();
            this._abortController = null;
        }
        if (this._activeWorker) {
            try {
                this._activeWorker.terminate();
            } catch {
                // ignore worker cleanup errors
            }
            this._activeWorker = null;
        }
    }

    #forceRevealBody() {
        this.#clearBodyRevealWatchers();
        if (!this._disconnected && this.hasBodyTarget) {
            const elemProto = typeof Element !== 'undefined' ? Element : null;
            this.bodyTarget.hidden = false;
            getUnclobberedMethod(this.bodyTarget, 'removeAttribute', elemProto)?.call(this.bodyTarget, 'hidden');
        }
    }

    #isRestoredAltchaSaltAcceptable(existingSalt, wasExpired = false) {
        if (!existingSalt || wasExpired) {
            return false;
        }
        if (this.#hasChallengeEndpoint()) {
            // #scheduleTokenExpiry() sets a 0-second lead for short-TTL remote tokens; keep them until their real expiry.
            return this.#isChallengeFresh(existingSalt, this._tokenExpiryLeadOverride === 0 ? 0 : 5);
        }
        return this.#isChallengeFresh(existingSalt, 0) || !this.#hasFreshUnusedInlineChallenge();
    }

    #extractInlineChallengeSalt(rawChallenge) {
        if (typeof rawChallenge !== 'string' || rawChallenge === '') {
            return null;
        }
        try {
            const parsed = JSON.parse(rawChallenge);
            return parsed && typeof parsed.salt === 'string' && parsed.salt !== '' ? parsed.salt : null;
        } catch {
            return null;
        }
    }

    #hasFreshUnusedInlineChallenge() {
        const hasNewInline = Boolean(this.hasChallengeValue && this.challengeValue && this.challengeValue !== this._lastInlineChallenge);
        if ((!hasNewInline && (this._inlineChallengeUsed || this._inlineChallengeSubmitted)) || !this.hasChallengeValue || !this.challengeValue) {
            return false;
        }
        try {
            const parsed = JSON.parse(this.challengeValue);
            return Boolean(
                parsed
                && typeof parsed.salt === 'string'
                && typeof parsed.challenge === 'string'
                && this.#isChallengeFresh(parsed.salt, 0)
            );
        } catch {
            return false;
        }
    }

    #resetAfterExpiry() {
        const hasEndpoint = this.#hasChallengeEndpoint();
        if (!hasEndpoint && !this.#hasFreshUnusedInlineChallenge()) {
            this._inlineChallengeExpired = true;
            const prevSkip = this._skipResetAutoSolve;
            this._skipResetAutoSolve = true;
            try {
                this.reset();
            } finally {
                this._skipResetAutoSolve = prevSkip;
            }
            return;
        }
        this.reset();
    }

    #scheduleTokenExpiry(salt, nowSeconds = Math.floor(Date.now() / 1000)) {
        this._tokenExpiresAt = null;
        this._tokenExpiryLeadOverride = null;
        if (this._expiryTimer !== null) {
            clearTimeout(this._expiryTimer);
            this._expiryTimer = null;
        }
        const expiresAt = this.#extractExpiresAt(salt);
        if (expiresAt === null) {
            return;
        }
        const hasEndpoint = this.#hasChallengeEndpoint();
        const leadMs = hasEndpoint ? 5000 : 0;
        const remainingMs = (expiresAt - nowSeconds) * 1000;
        if (remainingMs <= 0) {
            return;
        }
        // If a remote challenge finishes inside the 5s lead window due to slight clock skew,
        // keep it valid for immediate submission and expire it once the actual timestamp passes.
        const insideLeadWindow = hasEndpoint && remainingMs <= leadMs;
        const effectiveLeadMs = insideLeadWindow ? 0 : leadMs;
        this._tokenExpiresAt = expiresAt;
        this._tokenExpiryLeadOverride = insideLeadWindow ? 0 : null;
        const targetExpireSec = expiresAt - (effectiveLeadMs / 1000);
        const delayMs = remainingMs - effectiveLeadMs;
        // Chain timeouts above the 32-bit signed int limit (24.8 days) while preserving _tokenExpiresAt and targetExpireSec across hops.
        const maxTimeoutMs = 2147483647;
        const hasActiveSolvedToken = () => (
            !this._disconnected
            && !this._cachedForTurbo
            && ((this.hasTokenInputTarget && this.tokenInputTarget.value !== '') || Boolean(this._lastSolvedToken))
        );
        const armTimer = (nextDelayMs) => {
            if (nextDelayMs > maxTimeoutMs) {
                this._expiryTimer = setTimeout(() => {
                    this._expiryTimer = null;
                    if (!hasActiveSolvedToken()) {
                        return;
                    }
                    const remMs = (targetExpireSec - Math.floor(Date.now() / 1000)) * 1000;
                    if (remMs <= 0) {
                        this.#resetAfterExpiry();
                    } else {
                        armTimer(remMs);
                    }
                }, maxTimeoutMs);
                return;
            }
            this._expiryTimer = setTimeout(() => {
                this._expiryTimer = null;
                if (hasActiveSolvedToken()) {
                    this.#resetAfterExpiry();
                }
            }, nextDelayMs);
        };
        armTimer(delayMs);
    }

    #isSolvedTokenExpired() {
        const leadSeconds = this._tokenExpiryLeadOverride !== null && this._tokenExpiryLeadOverride !== undefined
            ? this._tokenExpiryLeadOverride
            : (this.#hasChallengeEndpoint() ? 5 : 0);
        return (
            this._tokenExpiresAt !== null
            && Math.floor(Date.now() / 1000) >= this._tokenExpiresAt - leadSeconds
            && ((this.hasTokenInputTarget && this.tokenInputTarget.value !== '') || Boolean(this._lastSolvedToken))
        );
    }

    async solveAltcha(event) {
        if (event) {
            event.preventDefault();
        }
        if (this._disconnected || this._cachedForTurbo || this.#isDisabled() || this.#resolvedProvider() !== 'altcha') {
            return false;
        }
        if (this._solvePromise) {
            return this._solvePromise;
        }
        if (
            this.#isSolvedTokenExpired()
            && (this.#hasChallengeEndpoint() || this.#hasFreshUnusedInlineChallenge())
        ) {
            this.#abortInFlight();
            const preserveErr = this._hasActiveServerError || this._preserveResetError;
            this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
            if (preserveErr) {
                elAddClass(this.element, 'liveux-captcha--error');
            }
            this.#setToken('', true);
            if (this._disconnected || this._cachedForTurbo || this.#isDisabled() || this.#resolvedProvider() !== 'altcha') {
                return false;
            }
            if (this._solvePromise) {
                return this._solvePromise;
            }
        }
        if (this.hasTokenInputTarget && this.tokenInputTarget.value !== '') {
            return true;
        }

        this._preserveResetError = false;
        this._hasActiveServerError = false;
        this.#showMessage('');
        this.#setAltchaState('loading', this.labelLoadingValue, this.statusLoadingValue);
        const controller = new AbortController();
        this._abortController = controller;

        let solvePromise = null;
        solvePromise = (async () => {
            try {
                const data = await this.#acquireAltchaChallenge(controller.signal);
                if (this._disconnected || controller.signal.aborted || this.#resolvedProvider() !== 'altcha') {
                    return false;
                }
                if (this.#isDisabled()) {
                    const preserveErr = this._hasActiveServerError || this._preserveResetError;
                    this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                    if (preserveErr) {
                        elAddClass(this.element, 'liveux-captcha--error');
                    }
                    return false;
                }

                const algorithm = data?.algorithm === undefined
                    ? 'SHA-256'
                    : (typeof data?.algorithm === 'string' ? data.algorithm.trim().toUpperCase() : '');
                const parsedMax = Math.floor(Number(data?.maxnumber));
                const max = Number.isFinite(parsedMax) && parsedMax > 0
                    ? Math.min(200000, Math.max(100, parsedMax))
                    : 20000;
                const salt = typeof data?.salt === 'string' ? data.salt : '';
                const rawChallenge = typeof data?.challenge === 'string' ? data.challenge.trim() : '';
                const rawSignature = typeof data?.signature === 'string' ? data.signature.trim() : '';
                if (
                    algorithm !== 'SHA-256'
                    || salt === ''
                    || salt.length > 512
                    || !/^[\x20-\x7e]+$/.test(salt)
                    || !/^[0-9a-f]{64}$/i.test(rawChallenge)
                    || !/^[0-9a-f]{64}$/i.test(rawSignature)
                ) {
                    throw new Error('Invalid challenge payload.');
                }
                const targetChallenge = rawChallenge.toLowerCase();
                const signature = rawSignature.toLowerCase();
                const foundNumber = await this.#solvePow(salt, targetChallenge, max, controller.signal);

                if (this._disconnected || controller.signal.aborted || this.#resolvedProvider() !== 'altcha') {
                    return false;
                }
                if (this.#isDisabled()) {
                    const preserveErr = this._hasActiveServerError || this._preserveResetError;
                    this.#setAltchaState('idle', this.labelIdleValue, this.statusIdleValue);
                    if (preserveErr) {
                        elAddClass(this.element, 'liveux-captcha--error');
                    }
                    return false;
                }

                if (!Number.isInteger(foundNumber) || foundNumber < 0 || foundNumber > max) {
                    throw new Error('Challenge could not be solved.');
                }

                const hasEndpoint = this.#hasChallengeEndpoint();
                const expiresAt = this.#extractExpiresAt(salt);
                const nowSeconds = Math.floor(Date.now() / 1000);
                if (hasEndpoint && expiresAt !== null && nowSeconds >= expiresAt) {
                    throw new Error('Challenge expired before verification completed.');
                }

                const payload = btoa(
                    JSON.stringify({
                        algorithm,
                        challenge: targetChallenge,
                        number: foundNumber,
                        salt,
                        signature,
                    })
                );

                this.#setAltchaState('verified', this.labelVerifiedValue, this.statusVerifiedValue);
                this.#scheduleTokenExpiry(salt, nowSeconds);
                this.#setToken(payload);
                // An input/change listener may reset the widget, clear the token, or switch provider synchronously.
                if (this.#resolvedProvider() !== 'altcha' || (this.hasTokenInputTarget && this.tokenInputTarget.value !== payload)) {
                    return false;
                }

                return true;
            } catch {
                if (!this._disconnected && !controller.signal.aborted && this.#resolvedProvider() === 'altcha') {
                    this.#setAltchaState('error', this.labelErrorValue, this.statusErrorValue);
                    this.#setToken('');
                }

                return false;
            } finally {
                if (this._abortController === controller) {
                    this._abortController = null;
                }
                if (this._solvePromise === solvePromise) {
                    this._solvePromise = null;
                }
            }
        })();

        this._solvePromise = solvePromise;

        return solvePromise;
    }

    async #solvePow(salt, targetChallenge, max, signal) {
        if (signal?.aborted) {
            return -1;
        }

        // Prefer an inline Web Worker when crypto.subtle and Blob Workers are available (0 ms UI jank).
        if (!blobWorkerBlocked && typeof Worker !== 'undefined' && typeof Blob !== 'undefined' && typeof URL !== 'undefined' && typeof crypto !== 'undefined' && crypto.subtle) {
            const workerResult = await new Promise((resolve) => {
                let rawBlobUrl = null;
                let worker = null;
                let settled = false;
                let workerAcked = false;
                let watchdog = null;

                const onAbort = () => {
                    finish(-1);
                };

                const finish = (value, isWorkerError = false) => {
                    if (settled) {
                        return;
                    }
                    settled = true;
                    if (isWorkerError && value === null && !workerAcked && !signal?.aborted) {
                        blobWorkerBlocked = true;
                    } else if (!isWorkerError && value === null && !workerAcked && !signal?.aborted) {
                        silentWorkerTimeouts += 1;
                        if (silentWorkerTimeouts >= 2) {
                            blobWorkerBlocked = true;
                        }
                    }
                    if (watchdog !== null) {
                        clearTimeout(watchdog);
                        watchdog = null;
                    }
                    if (signal) {
                        signal.removeEventListener('abort', onAbort);
                    }
                    if (worker) {
                        try {
                            worker.terminate();
                        } catch {
                            // ignore
                        }
                        if (this._activeWorker === worker) {
                            this._activeWorker = null;
                        }
                        worker = null;
                    }
                    if (rawBlobUrl) {
                        try {
                            URL.revokeObjectURL(rawBlobUrl);
                        } catch {
                            // ignore
                        }
                        rawBlobUrl = null;
                    }
                    resolve(value);
                };

                try {
                    const blob = new Blob([WORKER_SOURCE], { type: 'application/javascript' });
                    rawBlobUrl = URL.createObjectURL(blob);
                    const blobUrl = toTrustedScriptUrl(rawBlobUrl, rawBlobUrl);
                    worker = new Worker(/* webpackIgnore: true */ blobUrl);
                    this._activeWorker = worker;

                    // Fast 1.5s startup watchdog detects silent CSP worker blocks. After the worker acknowledges, the 15s watchdog
                    // restarts on each progress message, so a long solve on a slow device is not killed and restarted on the main thread.
                    watchdog = setTimeout(() => finish(null), 1500);

                    worker.onmessage = (e) => {
                        const msg = e.data || {};
                        if (msg.ready || msg.progress) {
                            workerAcked = true;
                            silentWorkerTimeouts = 0;
                            if (watchdog !== null) {
                                clearTimeout(watchdog);
                            }
                            watchdog = setTimeout(() => finish(null), 15000);
                            return;
                        }
                        if (msg.fallback) {
                            blobWorkerBlocked = true;
                        }
                        finish(msg.fallback ? null : (typeof msg.found === 'number' ? msg.found : -1));
                    };
                    worker.onerror = () => finish(null, true);
                    worker.onmessageerror = () => finish(null);

                    if (signal) {
                        signal.addEventListener('abort', onAbort, { once: true });
                    }

                    worker.postMessage({ salt, challenge: targetChallenge, max });
                } catch {
                    finish(null, true);
                }
            });

            if (workerResult !== null) {
                return workerResult;
            }
        }

        return solvePowInMainThread(salt, targetChallenge, max, signal);
    }

    async #acquireAltchaChallenge(signal) {
        const hasEndpoint = this.#hasChallengeEndpoint();
        if (hasEndpoint) {
            this._inlineChallengeExpired = false;
        }
        if (this.hasChallengeValue && this.challengeValue && this.challengeValue !== this._lastInlineChallenge) {
            this._preConsumedInlineChallenge = this.challengeValue;
            this._lastInlineChallenge = this.challengeValue;
            if (this._disconnected === false && (this.formValue || '').trim() === this._activeFormScope) {
                this._boundInlineChallenge = this.challengeValue;
            }
            this._inlineChallengeUsed = false;
            this._inlineChallengeSubmitted = false;
            this._inlineChallengeExpired = false;
        }
        const canReuseUnsubmittedInline = !this._inlineChallengeSubmitted && !hasEndpoint;
        if ((!this._inlineChallengeUsed || canReuseUnsubmittedInline) && this.hasChallengeValue && this.challengeValue) {
            try {
                const parsed = JSON.parse(this.challengeValue);
                // The visitor's clock can be wrong. Without an endpoint there is no other challenge, so let the server check expiry.
                if (parsed && typeof parsed.salt === 'string' && typeof parsed.challenge === 'string' && (!hasEndpoint || this.#isChallengeFresh(parsed.salt))) {
                    this._inlineChallengeUsed = true;
                    this._inlineChallengeExpired = false;

                    return parsed;
                }
            } catch {
                // Fall back to remote endpoint when inline JSON is malformed
            }
        }

        if (!hasEndpoint) {
            throw new Error('No fresh ALTCHA challenge available.');
        }

        const endpointUrl = this.challengeUrlValue.trim();
        const strippedForScheme = endpointUrl.replace(/[\x00-\x20\x7f]+/g, '');
        if (
            endpointUrl === ''
            || /[\x00-\x1f\x7f]/.test(endpointUrl)
            || strippedForScheme.startsWith('//')
            || strippedForScheme.startsWith('/\\')
            || strippedForScheme.startsWith('\\')
            || (/^[a-z][a-z0-9+.-]*:/i.test(strippedForScheme) && !/^https?:\/\//i.test(strippedForScheme))
        ) {
            throw new Error('Invalid ALTCHA challenge URL scheme.');
        }

        let fetchUrl = endpointUrl;
        const activeForm = (this.formValue || '').trim();
        if (activeForm !== '' || this._formDynamicChanged) {
            const hashIdx = endpointUrl.indexOf('#');
            const basePart = hashIdx >= 0 ? endpointUrl.slice(0, hashIdx) : endpointUrl;
            const hashPart = hashIdx >= 0 ? endpointUrl.slice(hashIdx) : '';
            const queryIdx = basePart.indexOf('?');
            if (queryIdx >= 0) {
                const pathPart = basePart.slice(0, queryIdx);
                const rawQuery = basePart.slice(queryIdx + 1);
                const params = rawQuery === '' ? [] : rawQuery.split('&');
                let replacedForm = false;
                const nextParams = params.map((seg) => {
                    const eqIdx = seg.indexOf('=');
                    const rawKey = eqIdx >= 0 ? seg.slice(0, eqIdx) : seg;
                    let decodedKey = rawKey;
                    try {
                        decodedKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
                    } catch {
                        // keep rawKey
                    }
                    if (decodedKey === 'form') {
                        replacedForm = true;
                        return `form=${encodeURIComponent(activeForm)}`;
                    }
                    return seg;
                });
                if (replacedForm) {
                    fetchUrl = `${pathPart}?${nextParams.join('&')}${hashPart}`;
                } else if (activeForm !== '' && this._formDynamicChanged) {
                    const sep = rawQuery === '' || rawQuery.endsWith('&') ? '' : '&';
                    fetchUrl = `${basePart}${sep}form=${encodeURIComponent(activeForm)}${hashPart}`;
                }
            } else if (activeForm !== '' && this._formDynamicChanged) {
                fetchUrl = `${basePart}?form=${encodeURIComponent(activeForm)}${hashPart}`;
            }
        }

        let expectedOrigin = '';
        if (typeof URL === 'function' && typeof window !== 'undefined' && window.location) {
            const rawLocOrigin = typeof window.location.origin === 'string' ? window.location.origin : '';
            const rawWinOrigin = typeof window.origin === 'string' ? window.origin : '';
            expectedOrigin = /^https?:\/\//i.test(rawLocOrigin)
                ? rawLocOrigin
                : (/^https?:\/\//i.test(rawWinOrigin) ? rawWinOrigin : '');
            if (expectedOrigin === '') {
                throw new Error('Invalid ALTCHA challenge URL origin.');
            }
            const rawLocHref = typeof window.location.href === 'string' ? window.location.href : '';
            let baseHref = /^https?:\/\//i.test(rawLocHref) ? rawLocHref : `${expectedOrigin}/`;
            const rawDocBase = typeof document !== 'undefined'
                ? getUnclobberedProp(document, 'baseURI', typeof Node !== 'undefined' ? Node : null)
                : '';
            if (typeof rawDocBase === 'string' && /^https?:\/\//i.test(rawDocBase)) {
                try {
                    const parsedDocBase = new URL(rawDocBase);
                    if ((parsedDocBase.protocol === 'http:' || parsedDocBase.protocol === 'https:') && parsedDocBase.origin === expectedOrigin) {
                        baseHref = parsedDocBase.href;
                    }
                } catch {
                    // ignore invalid baseURI and keep location baseHref
                }
            }
            let parsedUrl;
            try {
                parsedUrl = new URL(fetchUrl, baseHref);
            } catch {
                throw new Error('Invalid ALTCHA challenge URL.');
            }
            if ((parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') || parsedUrl.origin !== expectedOrigin) {
                throw new Error('Invalid ALTCHA challenge URL origin.');
            }
            fetchUrl = parsedUrl.href;
        }

        const fetchController = new AbortController();
        let fetchTimer = null;
        let activeReader = null;
        const abortFetchAndReader = () => {
            fetchController.abort();
            if (activeReader) {
                const readerToCancel = activeReader;
                activeReader = null;
                try {
                    void Promise.resolve(readerToCancel.cancel()).catch(() => {});
                } catch {
                    // ignore synchronous cancel errors
                }
            }
        };
        const onParentAbort = () => {
            if (fetchTimer !== null) {
                clearTimeout(fetchTimer);
                fetchTimer = null;
            }
            abortFetchAndReader();
        };
        if (signal) {
            if (signal.aborted) {
                throw new Error('Challenge request aborted.');
            }
            signal.addEventListener('abort', onParentAbort, { once: true });
        }
        if (!fetchController.signal.aborted) {
            fetchTimer = setTimeout(abortFetchAndReader, 15000);
        }

        let response;
        try {
            response = await fetch(fetchUrl, {
                method: 'GET',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { Accept: 'application/json' },
                signal: fetchController.signal,
            });

            // fetch() follows redirects by default; reject a challenge served from another origin after a redirect.
            if (expectedOrigin !== '' && typeof response.url === 'string' && response.url !== '') {
                let responseOrigin = '';
                try {
                    const parsedResUrl = new URL(response.url);
                    if (parsedResUrl.protocol === 'http:' || parsedResUrl.protocol === 'https:') {
                        responseOrigin = parsedResUrl.origin;
                    }
                } catch {
                    responseOrigin = '';
                }
                if (responseOrigin !== expectedOrigin) {
                    fetchController.abort();
                    throw new Error('Invalid ALTCHA challenge URL origin.');
                }
            }

            if (!response.ok) {
                fetchController.abort();
                throw new Error('Challenge request failed.');
            }

            const contentType = response.headers?.get?.('content-type');
            if (typeof contentType === 'string' && contentType !== '' && !contentType.toLowerCase().includes('json')) {
                fetchController.abort();
                throw new Error('Challenge endpoint did not return JSON.');
            }

            const rawContentLength = response.headers?.get?.('content-length');
            if (typeof rawContentLength === 'string') {
                const trimmedLen = rawContentLength.trim();
                if (trimmedLen !== '' && (!/^\d+$/.test(trimmedLen) || Number(trimmedLen) > 16384)) {
                    fetchController.abort();
                    throw new Error('Challenge response exceeded maximum allowed size.');
                }
            }

            // Stream at most 16 KB inside the timeout window so chunked responses without Content-Length cannot exhaust memory or hang.
            if (response.body && !response.body.locked && typeof response.body.getReader === 'function' && typeof TextDecoder !== 'undefined') {
                const reader = response.body.getReader();
                activeReader = reader;
                const decoder = new TextDecoder('utf-8');
                let totalBytes = 0;
                let jsonText = '';
                while (true) {
                    const { done, value } = await reader.read();
                    if (fetchController.signal.aborted) {
                        throw new Error('Challenge request aborted.');
                    }
                    if (done) {
                        activeReader = null;
                        break;
                    }
                    if (value) {
                        const chunk = value instanceof Uint8Array
                            ? value
                            : (ArrayBuffer.isView(value)
                                ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
                                : new Uint8Array(value));
                        totalBytes += chunk.byteLength;
                        if (totalBytes > 16384) {
                            abortFetchAndReader();
                            throw new Error('Challenge response exceeded maximum allowed size.');
                        }
                        jsonText += decoder.decode(chunk, { stream: true });
                    }
                }
                jsonText += decoder.decode();
                return JSON.parse(jsonText);
            }

            if (typeof response.text === 'function') {
                const rawText = await response.text();
                if (rawText.length > 16384) {
                    throw new Error('Challenge response exceeded maximum allowed size.');
                }
                const byteLength = TEXT_ENCODER
                    ? TEXT_ENCODER.encode(rawText).byteLength
                    : encodeUtf8Fallback(rawText).byteLength;
                if (byteLength > 16384) {
                    throw new Error('Challenge response exceeded maximum allowed size.');
                }
                return JSON.parse(rawText);
            }

            return await response.json();
        } finally {
            clearTimeout(fetchTimer);
            if (signal) {
                signal.removeEventListener('abort', onParentAbort);
            }
        }
    }

    #extractExpiresAt(salt) {
        if (typeof salt !== 'string') {
            return null;
        }
        const parts = salt.split('?expires=');
        if (parts.length !== 2) {
            return null;
        }
        const raw = parts[1].split('&')[0];
        if (!/^\d{1,12}$/.test(raw)) {
            return null;
        }

        return Number(raw);
    }

    #isChallengeFresh(salt, leadSeconds = 5) {
        if (typeof salt !== 'string' || !salt.includes('?expires=')) {
            return true;
        }
        const expiresAt = this.#extractExpiresAt(salt);
        if (expiresAt === null) {
            return false;
        }

        return expiresAt > Math.floor(Date.now() / 1000) + leadSeconds;
    }

    #extractSaltFromPayload(payloadBase64) {
        if (
            typeof atob !== 'function'
            || typeof payloadBase64 !== 'string'
            || payloadBase64 === ''
            || payloadBase64.length > 4096
            || payloadBase64.length % 4 !== 0
            || !/^[A-Za-z0-9+/]+={0,2}$/.test(payloadBase64)
        ) {
            return null;
        }
        try {
            const rawJson = atob(payloadBase64);
            if (typeof btoa === 'function' && btoa(rawJson) !== payloadBase64) {
                return null;
            }
            const parsed = JSON.parse(rawJson);
            if (
                !parsed
                || typeof parsed !== 'object'
                || parsed.algorithm !== 'SHA-256'
                || typeof parsed.challenge !== 'string'
                || !/^[0-9a-f]{64}$/.test(parsed.challenge)
                || typeof parsed.signature !== 'string'
                || !/^[0-9a-f]{64}$/.test(parsed.signature)
                || typeof parsed.number !== 'number'
                || !Number.isInteger(parsed.number)
                || parsed.number < 0
                || parsed.number > 200000
                || typeof parsed.salt !== 'string'
                || !/^[0-9a-f]{24}\?expires=\d{1,12}(?:&s=1)?&$/.test(parsed.salt)
            ) {
                return null;
            }
            return parsed.salt;
        } catch {
            return null;
        }
    }

    #hasChallengeEndpoint() {
        return Boolean(this.hasChallengeUrlValue && typeof this.challengeUrlValue === 'string' && this.challengeUrlValue.trim() !== '');
    }

    #resolvedProvider() {
        return (this.providerValue || '').trim().toLowerCase();
    }

    #resolvedMode(raw = this.modeValue) {
        const clean = (raw || '').trim().toLowerCase();
        return ['checkbox', 'compact', 'auto', 'invisible'].includes(clean) ? clean : 'checkbox';
    }

    #resolvedTheme(raw = this.themeValue) {
        const clean = (raw || '').trim().toLowerCase();
        return ['auto', 'light', 'dark'].includes(clean) ? clean : 'auto';
    }

    #resolvedTurnstileSize() {
        const clean = (this.turnstileSizeValue || '').trim().toLowerCase();
        return ['normal', 'compact', 'flexible'].includes(clean) ? clean : 'normal';
    }

    #extractElementTheme(el) {
        if (!el) {
            return null;
        }
        const getAttr = getUnclobberedMethod(el, 'getAttribute', typeof Element !== 'undefined' ? Element : null);
        for (const attr of ['data-liveux-theme', 'data-bs-theme', 'data-theme']) {
            const raw = (getAttr ? getAttr.call(el, attr) : '') || '';
            const clean = String(raw).trim().toLowerCase();
            if (clean === 'light' || clean === 'dark') {
                return clean;
            }
        }
        const ds = getSafeDataset(el);
        if (ds) {
            for (const key of ['liveuxTheme', 'bsTheme', 'theme']) {
                const clean = String(ds[key] || '').trim().toLowerCase();
                if (clean === 'light' || clean === 'dark') {
                    return clean;
                }
            }
        }
        if (elementHasClass(el, 'dark')) {
            return 'dark';
        }
        if (elementHasClass(el, 'light')) {
            return 'light';
        }
        return null;
    }

    #resolveNearestAncestorTheme() {
        const visited = new Set([this.element]);
        let cur = getParentElement(this.element);
        if (!cur) {
            const root = getCustomRootNode(this.element);
            cur = root && root.host ? root.host : null;
        }
        while (cur && !visited.has(cur)) {
            visited.add(cur);
            const explicit = this.#extractElementTheme(cur);
            if (explicit) {
                return explicit;
            }
            const nextParent = getParentElement(cur);
            if (nextParent) {
                cur = nextParent;
            } else {
                const root = getCustomRootNode(cur);
                cur = root && root.host ? root.host : null;
            }
        }
        const rootTheme = this.#extractElementTheme(getDocProp('documentElement'));
        return rootTheme || null;
    }

    #detectRootComputedTheme() {
        const docEl = getDocProp('documentElement');
        if (typeof getComputedStyle !== 'function') {
            return null;
        }
        const target = this.element || docEl;
        if (!target) {
            return null;
        }
        const isShadcn = elementHasClass(this.element, 'liveux-captcha--skin-shadcn');
        const isBootstrap = elementHasClass(this.element, 'liveux-captcha--skin-bootstrap');
        const varOrder = isShadcn
            ? ['--background']
            : (isBootstrap ? ['--bs-body-bg'] : ['--bs-body-bg', '--background']);
        try {
            let raw = '';
            const style = getComputedStyle(target);
            for (const prop of varOrder) {
                const candidate = String(style.getPropertyValue(prop) || '').trim();
                if (candidate !== '') {
                    raw = candidate;
                    break;
                }
            }
            if (!raw && docEl && target !== docEl && target.isConnected === false) {
                const rootStyle = getComputedStyle(docEl);
                for (const prop of varOrder) {
                    const candidate = String(rootStyle.getPropertyValue(prop) || '').trim();
                    if (candidate !== '') {
                        raw = candidate;
                        break;
                    }
                }
            }
            if (!raw || raw.length > 256) {
                return null;
            }
            const lower = raw.toLowerCase();
            if (lower === 'transparent') {
                return null;
            }
            if (lower === 'black') {
                return 'dark';
            }
            if (lower === 'white') {
                return 'light';
            }
            const parseAlpha = (alphaStr) => {
                if (alphaStr === undefined || alphaStr === '') {
                    return 1;
                }
                const n = Number(alphaStr.endsWith('%') ? alphaStr.slice(0, -1) : alphaStr);
                return Number.isFinite(n) ? (alphaStr.endsWith('%') ? n / 100 : n) : 1;
            };
            const hexMatch = /^#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i.exec(raw);
            if (hexMatch) {
                const h = hexMatch[1];
                const isShort = h.length <= 4;
                if (h.length === 4 && parseInt(h[3] + h[3], 16) === 0) {
                    return null;
                }
                if (h.length === 8 && parseInt(h.slice(6, 8), 16) === 0) {
                    return null;
                }
                const r = parseInt(isShort ? h[0] + h[0] : h.slice(0, 2), 16);
                const g = parseInt(isShort ? h[1] + h[1] : h.slice(2, 4), 16);
                const b = parseInt(isShort ? h[2] + h[2] : h.slice(4, 6), 16);
                return (0.299 * r + 0.587 * g + 0.114 * b) < 128 ? 'dark' : 'light';
            }
            const rgbMatch = /^rgba?\(\s*(\d+(?:\.\d+)?|\.\d+)(%?)(?:\s*,\s*|\s+)(\d+(?:\.\d+)?|\.\d+)(%?)(?:\s*,\s*|\s+)(\d+(?:\.\d+)?|\.\d+)(%?)(?:\s*[,/]\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+)%?))?\s*\)$/i.exec(raw);
            if (rgbMatch) {
                if (parseAlpha(rgbMatch[7]) <= 0) {
                    return null;
                }
                const r = rgbMatch[2] === '%' ? Number(rgbMatch[1]) * 2.55 : Number(rgbMatch[1]);
                const g = rgbMatch[4] === '%' ? Number(rgbMatch[3]) * 2.55 : Number(rgbMatch[3]);
                const b = rgbMatch[6] === '%' ? Number(rgbMatch[5]) * 2.55 : Number(rgbMatch[5]);
                return (0.299 * r + 0.587 * g + 0.114 * b) < 128 ? 'dark' : 'light';
            }
            const oklchMatch = /^(?:oklch|oklab|lab|lch)\(\s*(\d+(?:\.\d+)?|\.\d+)(%?)\s+[+-]?(?:\d+(?:\.\d+)?|\.\d+)%?\s+[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:deg|grad|rad|turn|%)?(?:\s*\/\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+)%?))?\s*\)$/i.exec(raw);
            if (oklchMatch) {
                if (parseAlpha(oklchMatch[3]) <= 0) {
                    return null;
                }
                const lightness = Number(oklchMatch[1]);
                const isLab = lower.startsWith('lab(') || lower.startsWith('lch(');
                return (oklchMatch[2] === '%' || isLab ? lightness < 50 : lightness < 0.5) ? 'dark' : 'light';
            }
            const hslMatch = /^hsla?\(\s*[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:deg|grad|rad|turn)?(?:\s*,\s*|\s+)(?:\d+(?:\.\d+)?|\.\d+)%?(?:\s*,\s*|\s+)(\d+(?:\.\d+)?|\.\d+)%?(?:\s*[,/]\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+)%?))?\s*\)$/i.exec(raw);
            if (hslMatch) {
                if (parseAlpha(hslMatch[2]) <= 0) {
                    return null;
                }
                return Number(hslMatch[1]) < 50 ? 'dark' : 'light';
            }
        } catch {
        }
        return null;
    }

    #syncSkinThemeOverride() {
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const rmAttr = getUnclobberedMethod(this.element, 'removeAttribute', elemProto);
        const setAttr = getUnclobberedMethod(this.element, 'setAttribute', elemProto);
        const configured = this.#resolvedTheme();
        if (configured === 'auto') {
            rmAttr?.call(this.element, 'data-liveux-theme-override');
            return;
        }
        const hostTheme = this.#detectRootComputedTheme() ?? this.#resolveNearestAncestorTheme() ?? 'light';
        if (hostTheme !== configured) {
            setAttr?.call(this.element, 'data-liveux-theme-override', configured);
        } else {
            rmAttr?.call(this.element, 'data-liveux-theme-override');
        }
    }

    #clearThemeObserver() {
        if (this._themeObserver) {
            try {
                this._themeObserver.disconnect();
            } catch {
                // ignore observer cleanup errors
            }
            this._themeObserver = null;
        }
        if (this._themeMediaQuery && this._onThemeMediaChange) {
            try {
                if (typeof this._themeMediaQuery.removeEventListener === 'function') {
                    this._themeMediaQuery.removeEventListener('change', this._onThemeMediaChange);
                } else if (typeof this._themeMediaQuery.removeListener === 'function') {
                    this._themeMediaQuery.removeListener(this._onThemeMediaChange);
                }
            } catch {
                // ignore media query cleanup errors
            }
        }
        this._themeMediaQuery = null;
        this._onThemeMediaChange = null;
        if (this._themeLinks && this._themeLinks.length > 0) {
            const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
            for (const entry of this._themeLinks) {
                const rm = getUnclobberedMethod(entry.link, 'removeEventListener', evtProto);
                if (rm) {
                    rm.call(entry.link, 'load', entry.onSettled);
                    rm.call(entry.link, 'error', entry.onSettled);
                } else if (typeof entry.link.removeEventListener === 'function') {
                    entry.link.removeEventListener('load', entry.onSettled);
                    entry.link.removeEventListener('error', entry.onSettled);
                }
            }
            this._themeLinks = [];
        }
    }

    #syncThemeObserver() {
        this.#clearThemeObserver();
        const resolvedTheme = this.#resolvedTheme();
        const watchSkin = resolvedTheme !== 'auto'
            && (elementHasClass(this.element, 'liveux-captcha--skin-shadcn') || elementHasClass(this.element, 'liveux-captcha--skin-bootstrap'));
        // With theme="auto" the Turnstile iframe theme is fixed at render time, so a host dark/light toggle needs a re-render.
        const watchTurnstile = resolvedTheme === 'auto' && this.#resolvedProvider() === 'turnstile';
        if (this._disconnected || (!watchSkin && !watchTurnstile)) {
            return;
        }
        if (typeof matchMedia === 'function') {
            try {
                const mq = matchMedia('(prefers-color-scheme: dark)');
                const onChange = () => {
                    this.#onThemeSignal();
                };
                if (mq && typeof mq.addEventListener === 'function') {
                    mq.addEventListener('change', onChange);
                    this._themeMediaQuery = mq;
                    this._onThemeMediaChange = onChange;
                } else if (mq && typeof mq.addListener === 'function') {
                    mq.addListener(onChange);
                    this._themeMediaQuery = mq;
                    this._onThemeMediaChange = onChange;
                }
            } catch {
                // ignore environments with restricted matchMedia
            }
        }
        const pendingLinks = watchSkin ? this.#findPendingStylesheetLinks() : [];
        if (pendingLinks.length > 0) {
            const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
            for (const link of pendingLinks) {
                const entry = { link, onSettled: null };
                const onSettled = () => {
                    const rm = getUnclobberedMethod(link, 'removeEventListener', evtProto);
                    if (rm) {
                        rm.call(link, 'load', onSettled);
                        rm.call(link, 'error', onSettled);
                    } else if (typeof link.removeEventListener === 'function') {
                        link.removeEventListener('load', onSettled);
                        link.removeEventListener('error', onSettled);
                    }
                    if (this._themeLinks) {
                        const idx = this._themeLinks.indexOf(entry);
                        if (idx >= 0) {
                            this._themeLinks.splice(idx, 1);
                        }
                    }
                    if (!this._disconnected && !this._cachedForTurbo) {
                        this.#syncSkinThemeOverride();
                    }
                };
                entry.onSettled = onSettled;
                const addFn = getUnclobberedMethod(link, 'addEventListener', evtProto);
                if (addFn) {
                    addFn.call(link, 'load', onSettled, { once: true });
                    addFn.call(link, 'error', onSettled, { once: true });
                } else if (typeof link.addEventListener === 'function') {
                    link.addEventListener('load', onSettled, { once: true });
                    link.addEventListener('error', onSettled, { once: true });
                } else {
                    continue;
                }
                this._themeLinks.push(entry);
            }
        }
        if (typeof MutationObserver !== 'function') {
            return;
        }
        const targets = [];
        const visited = new Set([this.element]);
        let cur = getParentElement(this.element);
        if (!cur) {
            const root = getCustomRootNode(this.element);
            cur = root && root.host ? root.host : null;
        }
        while (cur && !visited.has(cur)) {
            visited.add(cur);
            targets.push(cur);
            const nextParent = getParentElement(cur);
            if (nextParent) {
                cur = nextParent;
            } else {
                const root = getCustomRootNode(cur);
                cur = root && root.host ? root.host : null;
            }
        }
        const docEl = getDocProp('documentElement');
        if (docEl && !visited.has(docEl)) {
            targets.push(docEl);
        }
        if (targets.length === 0) {
            return;
        }
        const observer = new MutationObserver(() => {
            this.#onThemeSignal();
        });
        const config = { attributes: true, attributeFilter: ['class', 'data-theme', 'data-bs-theme', 'data-liveux-theme'] };
        for (const target of targets) {
            try {
                observer.observe(target, config);
            } catch {
                // ignore non-Node mocks
            }
        }
        this._themeObserver = observer;
    }

    #isOsDarkScheme() {
        if (this._themeMediaQuery && typeof this._themeMediaQuery.matches === 'boolean') {
            return this._themeMediaQuery.matches;
        }
        if (typeof matchMedia === 'function') {
            try {
                const mq = matchMedia('(prefers-color-scheme: dark)');
                return mq && typeof mq.matches === 'boolean' ? mq.matches : null;
            } catch {
                return null;
            }
        }
        return null;
    }

    #hasTurnstileThemeDrifted() {
        if (this.#resolvedTheme() !== 'auto' || this._renderedTurnstileTheme === undefined) {
            return false;
        }
        const nextTheme = this.#resolveTurnstileTheme();
        if (nextTheme !== this._renderedTurnstileTheme) {
            return true;
        }
        if (nextTheme === 'auto' && this._renderedTurnstileOsDark !== null && this._renderedTurnstileOsDark !== undefined) {
            const currentOsDark = this.#isOsDarkScheme();
            return currentOsDark !== null && currentOsDark !== this._renderedTurnstileOsDark;
        }
        return false;
    }

    #onThemeSignal() {
        if (this._disconnected || this._cachedForTurbo) {
            return;
        }
        if (this.#resolvedTheme() !== 'auto') {
            this.#syncSkinThemeOverride();
            return;
        }
        if (
            this.#resolvedProvider() !== 'turnstile'
            || this._mountingTurnstile
            || this._turnstileFailed
            || this._widgetId === null
            || (this.hasTokenInputTarget && this.tokenInputTarget.value !== '')
        ) {
            // Keep a solved widget: re-rendering would discard its token.
            return;
        }
        if (this.#hasTurnstileThemeDrifted()) {
            void this.#mountTurnstile();
        }
    }

    #bindFormListeners() {
        if (!this._form) {
            return;
        }
        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        const formAdd = getUnclobberedMethod(this._form, 'addEventListener', evtProto);
        if (formAdd) {
            formAdd.call(this._form, 'submit', this._onFormSubmit, { capture: true });
            formAdd.call(this._form, 'turbo:submit-start', this._onTurboSubmitStart);
            formAdd.call(this._form, 'reset', this._onFormReset);
        }
    }

    #unbindFormListeners() {
        if (this._pendingAutoSubmit) {
            this._pendingAutoSubmit = false;
            this._pendingSubmitter = null;
            this._autoSubmitSeq = (this._autoSubmitSeq || 0) + 1;
        }
        if (this._resetCheckTimer !== null) {
            clearTimeout(this._resetCheckTimer);
            this._resetCheckTimer = null;
        }
        this.#disarmAutoFocusListeners();
        if (!this._form) {
            return;
        }
        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        const formRm = getUnclobberedMethod(this._form, 'removeEventListener', evtProto);
        if (formRm) {
            formRm.call(this._form, 'submit', this._onFormSubmit, { capture: true });
            formRm.call(this._form, 'turbo:submit-start', this._onTurboSubmitStart);
            formRm.call(this._form, 'reset', this._onFormReset);
        } else if (typeof this._form.removeEventListener === 'function') {
            this._form.removeEventListener('submit', this._onFormSubmit, { capture: true });
            this._form.removeEventListener('turbo:submit-start', this._onTurboSubmitStart);
            this._form.removeEventListener('reset', this._onFormReset);
        }
    }

    #tryRebindExternalForm(rearmAutoAltcha = true) {
        if (this._disconnected) {
            return;
        }
        const nodeProto = typeof Node !== 'undefined' ? Node : null;
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const isFormConnected = (el) => getUnclobberedProp(el, 'isConnected', nodeProto) !== false;
        let hasExplicitFormAttr = this._hasExplicitFormAttr;
        let explicitFormId = this._explicitFormId;
        if (this.hasTokenInputTarget) {
            const tokenHasAttrFn = getUnclobberedMethod(this.tokenInputTarget, 'hasAttribute', elemProto);
            const tokenGetAttrFn = getUnclobberedMethod(this.tokenInputTarget, 'getAttribute', elemProto);
            if (tokenHasAttrFn || tokenGetAttrFn) {
                const rawInputFormAttr = tokenGetAttrFn ? tokenGetAttrFn.call(this.tokenInputTarget, 'form') : null;
                hasExplicitFormAttr = tokenHasAttrFn
                    ? Boolean(tokenHasAttrFn.call(this.tokenInputTarget, 'form'))
                    : (rawInputFormAttr !== null && rawInputFormAttr !== undefined);
                explicitFormId = hasExplicitFormAttr && typeof rawInputFormAttr === 'string' ? rawInputFormAttr.trim() : '';
            }
        }
        const attrChanged = hasExplicitFormAttr !== this._hasExplicitFormAttr || explicitFormId !== this._explicitFormId;
        let formIdChanged = false;
        if (this._form && isFormConnected(this._form)) {
            const formGetAttr = getUnclobberedMethod(this._form, 'getAttribute', elemProto);
            const rawCurrentFormId = formGetAttr ? formGetAttr.call(this._form, 'id') : getUnclobberedProp(this._form, 'id', elemProto);
            const currentFormId = typeof rawCurrentFormId === 'string' ? rawCurrentFormId.trim() : '';
            const expectedFormId = currentFormId || explicitFormId;
            formIdChanged = expectedFormId !== this._formId
                || Boolean(explicitFormId !== '' || currentFormId !== '') !== this._hasExternalFormAttr;
        }
        const form = this.#resolveFormElement(elemProto, explicitFormId, hasExplicitFormAttr);
        if (!hasExplicitFormAttr && !attrChanged && !formIdChanged && form === this._form && (!this._form || isFormConnected(this._form))) {
            this.#syncLiveModelOnRebind(rearmAutoAltcha);
            return;
        }
        if (this._form && isFormConnected(this._form) && form === this._form) {
            if (attrChanged || formIdChanged) {
                const prevHasExternalFormAttr = this._hasExternalFormAttr;
                this._hasExplicitFormAttr = hasExplicitFormAttr;
                this._explicitFormId = explicitFormId;
                const formGetAttr = getUnclobberedMethod(form, 'getAttribute', elemProto);
                const rawFormId = formGetAttr ? formGetAttr.call(form, 'id') : getUnclobberedProp(form, 'id', elemProto);
                const resolvedFormId = typeof rawFormId === 'string' ? rawFormId.trim() : '';
                this._formId = resolvedFormId || explicitFormId;
                this._hasExternalFormAttr = Boolean(explicitFormId !== '' || resolvedFormId !== '');
                const activeMode = this.#resolvedMode();
                if (this._hasExternalFormAttr !== prevHasExternalFormAttr) {
                    if (
                        rearmAutoAltcha
                        && !this._cachedForTurbo
                        && !this.#isInlineOnlyChallengeSpent()
                        && (!this._altchaError || this._hasActiveServerError || this._preserveResetError)
                        && this._solvePromise === null
                        && this.#resolvedProvider() === 'altcha'
                        && (activeMode === 'auto' || activeMode === 'invisible')
                        && (!this.hasTokenInputTarget || this.tokenInputTarget.value === '')
                        && this._onDomReady === null
                    ) {
                        this.#armAutoFocusListeners();
                    } else if (prevHasExternalFormAttr && !this._hasExternalFormAttr) {
                        this.#disarmAutoFocusListeners();
                    }
                }
            }
            this.#syncLiveModelOnRebind(rearmAutoAltcha);
            return;
        }
        if (!form || !isFormConnected(form)) {
            if (this._form) {
                this.#unbindFormListeners();
                this._form = null;
                this._formId = '';
                this._hasExternalFormAttr = false;
            }
            this._hasExplicitFormAttr = hasExplicitFormAttr;
            this._explicitFormId = explicitFormId;
            this.#syncLiveModelOnRebind(rearmAutoAltcha);
            return;
        }
        if (this._form && this._form !== form) {
            this.#unbindFormListeners();
        }
        this._form = form;
        this._hasExplicitFormAttr = hasExplicitFormAttr;
        this._explicitFormId = explicitFormId;
        const formGetAttr = getUnclobberedMethod(form, 'getAttribute', elemProto);
        const rawFormId = formGetAttr ? formGetAttr.call(form, 'id') : getUnclobberedProp(form, 'id', elemProto);
        const resolvedFormId = typeof rawFormId === 'string' ? rawFormId.trim() : '';
        this._formId = resolvedFormId || explicitFormId;
        this._hasExternalFormAttr = Boolean(explicitFormId !== '' || resolvedFormId !== '');
        if (this._onDomReady) {
            docCall('removeEventListener', typeof EventTarget !== 'undefined' ? EventTarget : null, 'DOMContentLoaded', this._onDomReady);
            this._onDomReady = null;
        }
        this.#bindFormListeners();
        if (!this.#syncLiveModelOnRebind(rearmAutoAltcha)) {
            const existingSalt = (
                this.#resolvedProvider() === 'altcha'
                && this._tokenExpiresAt === null
                && this.hasTokenInputTarget
                && this.tokenInputTarget.value !== ''
            )
                ? this.#extractSaltFromPayload(this.tokenInputTarget.value)
                : null;
            const saltExpired = Boolean(existingSalt && !this.#isRestoredAltchaSaltAcceptable(existingSalt));
            if (this.#isSolvedTokenExpired() || saltExpired) {
                const prevSkip = this._skipResetAutoSolve;
                const prevSuppress = this._suppressResetFocusArm;
                this._skipResetAutoSolve = true;
                this._suppressResetFocusArm = !rearmAutoAltcha;
                try {
                    this.#resetAfterExpiry();
                } finally {
                    this._skipResetAutoSolve = prevSkip;
                    this._suppressResetFocusArm = prevSuppress;
                }
            }
        }
        if (rearmAutoAltcha && !this._disconnected && !this._cachedForTurbo && this.#resolvedProvider() === 'altcha') {
            this.#rearmAutoAltchaIfNeeded();
        }
    }

    #syncLiveElementBinding() {
        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        const liveEl = this.#findLiveElement();
        if (liveEl === this._liveElement) {
            if (liveEl && !this._liveComponent && liveEl.__component) {
                this.#bindLiveComponentInstance(liveEl.__component);
            }
            return;
        }
        if (this._liveElement) {
            const liveRm = getUnclobberedMethod(this._liveElement, 'removeEventListener', evtProto);
            if (liveRm) {
                liveRm.call(this._liveElement, 'live:connect', this._onLiveConnect);
            } else if (typeof this._liveElement.removeEventListener === 'function') {
                this._liveElement.removeEventListener('live:connect', this._onLiveConnect);
            }
        }
        this._liveElement = liveEl;
        if (liveEl) {
            getUnclobberedMethod(liveEl, 'addEventListener', evtProto)?.call(liveEl, 'live:connect', this._onLiveConnect);
            this.#bindLiveComponentInstance(liveEl.__component);
        } else {
            this.#bindLiveComponentInstance(null);
        }
    }

    #syncLiveModelOnRebind(rearmAutoAltcha) {
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        this.#syncLiveElementBinding();
        const hadModel = Boolean(this.hasTokenInputTarget && elementHasDataModel(this.tokenInputTarget));
        const hadSyncValueAttr = this._syncValueAttr;
        const hadUnboundInLiveForm = this._unboundInLiveForm;
        const currentInheritedModel = this.#hasInheritedDataModel();
        const acquiredInheritedModel = !this._hadInheritedDataModel && currentInheritedModel;
        this._hadInheritedDataModel = currentInheritedModel;
        this.#syncLiveModelBinding();
        const hasModelNow = Boolean(this.hasTokenInputTarget && elementHasDataModel(this.tokenInputTarget));
        const attachedModel = (!hadModel && hasModelNow) || (hadUnboundInLiveForm && hasModelNow && !this._unboundInLiveForm);
        const clearValueAttrAfterClear = attachedModel && hadSyncValueAttr;
        const clearStaleValueAttr = () => {
            if (clearValueAttrAfterClear && this.hasTokenInputTarget && this.tokenInputTarget.value === '') {
                const setAttrFn = getUnclobberedMethod(this.tokenInputTarget, 'setAttribute', elemProto);
                setAttrFn?.call(this.tokenInputTarget, 'value', '');
            }
        };
        const needsTurnstileLiveRemount = !hadModel
            && (attachedModel || acquiredInheritedModel)
            && this.#resolvedProvider() === 'turnstile';
        if (needsTurnstileLiveRemount) {
            if (!this._mountingTurnstile) {
                this._mountGen = (this._mountGen || 0) + 1;
            }
            const mountGen = this._mountGen;
            const resetSeq = this._resetSeq || 0;
            const prevWidgetId = this._widgetId;
            this._widgetId = null;
            const turnstile = getTurnstileApi();
            if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                try {
                    turnstile.remove(prevWidgetId);
                } catch {
                    // ignore cleanup errors
                }
                if (this._disconnected || this._cachedForTurbo || this._mountGen !== mountGen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile') {
                    return true;
                }
            }
            this._lastSolvedToken = '';
            this._turnstileFailed = false;
            this._turnstileMissingError = false;
            this._turnstileInteractive = false;
            elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
            if (!this._preserveResetError && !this._hasActiveServerError) {
                elRemoveClass(this.element, 'liveux-captcha--error');
                this.#showMessage('');
            }
            if (this.hasTurnstileBoxTarget) {
                this.turnstileBoxTarget.replaceChildren();
            }
            this.#setToken('', false);
            if (this._disconnected || this._cachedForTurbo || this._mountGen !== mountGen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile') {
                return true;
            }
            clearStaleValueAttr();
            if (this._mountingTurnstile) {
                this._remountTurnstileQueued = true;
            } else if (rearmAutoAltcha) {
                void this.#mountTurnstile();
            }
            return true;
        }
        if (
            attachedModel
            && !this._unboundInLiveForm
            && this.hasTokenInputTarget
            && this.tokenInputTarget.value !== ''
        ) {
            const candidateToken = this.tokenInputTarget.value;
            const isAltcha = this.#resolvedProvider() === 'altcha';
            const tokenMatchesSolved = this._lastSolvedToken !== '' && candidateToken === this._lastSolvedToken;
            const existingSalt = (isAltcha && tokenMatchesSolved && this._tokenExpiresAt === null)
                ? this.#extractSaltFromPayload(candidateToken)
                : null;
            const invalidOrExpired = !tokenMatchesSolved
                || this.#isSolvedTokenExpired()
                || (isAltcha && this._tokenExpiresAt === null && !this.#isRestoredAltchaSaltAcceptable(existingSalt));
            if (invalidOrExpired) {
                const prevSkip = this._skipResetAutoSolve;
                const prevSuppress = this._suppressResetFocusArm;
                this._skipResetAutoSolve = true;
                this._suppressResetFocusArm = !rearmAutoAltcha;
                try {
                    this.#resetAfterExpiry();
                } finally {
                    this._skipResetAutoSolve = prevSkip;
                    this._suppressResetFocusArm = prevSuppress;
                }
                clearStaleValueAttr();
                return true;
            }
            this.#setToken(candidateToken, true);
            return true;
        }
        return false;
    }

    #resolveTurnstileTheme() {
        const configured = this.#resolvedTheme();
        if (configured !== 'auto') {
            return configured;
        }
        const visited = new Set();
        for (let cur = this.element; cur && !visited.has(cur); ) {
            visited.add(cur);
            const explicit = this.#extractElementTheme(cur);
            if (explicit) {
                return explicit;
            }
            const nextParent = getParentElement(cur);
            if (nextParent) {
                cur = nextParent;
            } else {
                const root = getCustomRootNode(cur);
                cur = root && root.host ? root.host : null;
            }
        }
        const rootTheme = this.#extractElementTheme(getDocProp('documentElement'));
        return rootTheme || 'auto';
    }

    #resolveTurnstileAction(rawAction) {
        const clean = typeof rawAction === 'string' ? rawAction.trim() : '';
        if (clean === '') {
            return '';
        }
        if (/^[a-zA-Z0-9_-]{1,32}$/.test(clean)) {
            return clean;
        }
        const sanitized = clean.replace(/[^a-zA-Z0-9_-]/gu, '_').slice(0, 20);
        const hash = sha256FallbackHex(clean).slice(0, 11);
        return `${sanitized}_${hash}`;
    }

    #resolveTurnstileLanguage() {
        const raw = (this.localeValue || '').trim().replace(/_/g, '-').toLowerCase();
        if (raw === '' || raw === 'auto') {
            return 'auto';
        }
        if (raw === 'zh-hans' || raw.startsWith('zh-hans-')) {
            return 'zh-cn';
        }
        if (raw === 'zh-hant' || raw.startsWith('zh-hant-')) {
            return 'zh-tw';
        }
        if (/^[a-z]{2,3}(?:-[a-z]{2})?$/.test(raw)) {
            return raw;
        }
        const primary = raw.split('-')[0];

        return /^[a-z]{2,3}$/.test(primary) ? primary : 'auto';
    }

    #turnstileBoxHasMountedWidget() {
        if (!this.hasTurnstileBoxTarget) {
            return false;
        }
        const box = this.turnstileBoxTarget;
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const qs = getUnclobberedMethod(box, 'querySelector', elemProto);
        if (qs && (qs.call(box, '.liveux-captcha__turnstile-loading') || qs.call(box, '.liveux-captcha__turnstile-error'))) {
            return false;
        }
        const children = getUnclobberedProp(box, 'children', elemProto);
        if (children !== undefined && children !== null && typeof children.length === 'number' && children.length === 0) {
            return false;
        }
        return true;
    }

    #resolveFormElement(elemProto, explicitFormId, hasExplicitFormAttr = false) {
        if (this.hasTokenInputTarget && this.tokenInputTarget.form) {
            return this.tokenInputTarget.form;
        }
        if (hasExplicitFormAttr) {
            if (explicitFormId !== '') {
                const customRoot = (this.hasTokenInputTarget ? getCustomRootNode(this.tokenInputTarget) : null)
                    || getCustomRootNode(this.element);
                const fragProto = typeof DocumentFragment !== 'undefined' ? DocumentFragment : null;
                const docProto = typeof Document !== 'undefined' ? Document : null;
                const rootGetById = customRoot ? getUnclobberedMethod(customRoot, 'getElementById', fragProto) : null;
                const byId = customRoot
                    ? (rootGetById
                        ? rootGetById.call(customRoot, explicitFormId)
                        : (typeof customRoot.getElementById === 'function' ? customRoot.getElementById(explicitFormId) : null))
                    : docCall('getElementById', docProto, explicitFormId);
                if (byId && String(getUnclobberedProp(byId, 'tagName', elemProto) || '').toUpperCase() === 'FORM') {
                    return byId;
                }
            }
            return null;
        }
        return getUnclobberedMethod(this.element, 'closest', elemProto)?.call(this.element, 'form') ?? null;
    }

    #belongsToForm(el) {
        if (!el || !this._form) {
            return false;
        }
        if (el === this._form || el.form === this._form || nodeContains(this._form, el)) {
            return true;
        }
        if (this._formId !== '' && getCustomRootNode(el) === getCustomRootNode(this._form)) {
            const elemProto = typeof Element !== 'undefined' ? Element : null;
            const rawAttr = getUnclobberedMethod(el, 'getAttribute', elemProto)?.call(el, 'form');
            if (typeof rawAttr === 'string' && rawAttr.trim() === this._formId) {
                return true;
            }
        }
        return false;
    }

    #disarmAutoFocusListeners() {
        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        if (this._form) {
            getUnclobberedMethod(this._form, 'removeEventListener', evtProto)?.call(this._form, 'focusin', this._onFormFocus);
        }
        if (this._focusRoot && this._focusRoot !== document) {
            getUnclobberedMethod(this._focusRoot, 'removeEventListener', evtProto)?.call(this._focusRoot, 'focusin', this._onDocFocus);
        }
        docCall('removeEventListener', evtProto, 'focusin', this._onDocFocus);
        this._focusRoot = null;
    }

    #armAutoFocusListeners() {
        if (!this._form) {
            return;
        }
        const evtProto = typeof EventTarget !== 'undefined' ? EventTarget : null;
        this.#disarmAutoFocusListeners();
        getUnclobberedMethod(this._form, 'addEventListener', evtProto)?.call(this._form, 'focusin', this._onFormFocus);
        if (this._hasExternalFormAttr) {
            const customRoot = getCustomRootNode(this.element);
            if (customRoot && typeof customRoot.addEventListener === 'function') {
                this._focusRoot = customRoot;
                getUnclobberedMethod(customRoot, 'addEventListener', evtProto)?.call(customRoot, 'focusin', this._onDocFocus);
            } else {
                this._focusRoot = document;
                docCall('addEventListener', evtProto, 'focusin', this._onDocFocus);
            }
        }
    }

    #isTurboPreview() {
        const docEl = getDocProp('documentElement');
        if (!docEl) {
            return false;
        }
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const hasAttr = getUnclobberedMethod(docEl, 'hasAttribute', elemProto);
        return Boolean(hasAttr && hasAttr.call(docEl, 'data-turbo-preview'));
    }

    #isInlineOnlyChallengeSpent() {
        if (this.#hasChallengeEndpoint()) {
            return false;
        }
        if (this.hasChallengeValue && this.challengeValue && this.challengeValue !== this._lastInlineChallenge) {
            return false;
        }
        return Boolean(this._inlineChallengeExpired || this._inlineChallengeSubmitted);
    }

    #commitPendingSubmits(entries, ignoreUsedFlag = false) {
        const hasEndpoint = this.#hasChallengeEndpoint();
        for (const entry of entries) {
            if (!entry.event.defaultPrevented && !BLOCKED_SUBMIT_EVENTS.has(entry.event)) {
                if (
                    entry.challenge !== null
                    && (ignoreUsedFlag || this._inlineChallengeUsed)
                    && this._lastInlineChallenge === entry.challenge
                ) {
                    this._inlineChallengeSubmitted = true;
                    if (!hasEndpoint) {
                        this._inlineChallengeExpired = true;
                    }
                }
                if (entry.token !== '' && this._lastSolvedToken === entry.token) {
                    this._solvedTokenSubmitted = true;
                }
            }
        }
    }

    #isDialogSubmission(submitter, form, elemProto) {
        if (submitter) {
            const subHasAttr = getUnclobberedMethod(submitter, 'hasAttribute', elemProto);
            const subGetAttr = getUnclobberedMethod(submitter, 'getAttribute', elemProto);
            if (subHasAttr ? subHasAttr.call(submitter, 'formmethod') : (subGetAttr && subGetAttr.call(submitter, 'formmethod') !== null)) {
                const rawFormMethod = subGetAttr ? subGetAttr.call(submitter, 'formmethod') : null;
                return typeof rawFormMethod === 'string' && rawFormMethod.trim().toLowerCase() === 'dialog';
            }
            if (!subHasAttr && !subGetAttr && typeof submitter.formMethod === 'string' && submitter.formMethod !== '') {
                return submitter.formMethod.trim().toLowerCase() === 'dialog';
            }
        }
        if (form) {
            const formGetAttr = getUnclobberedMethod(form, 'getAttribute', elemProto);
            const rawMethod = formGetAttr ? formGetAttr.call(form, 'method') : (typeof form.method === 'string' ? form.method : null);
            return typeof rawMethod === 'string' && rawMethod.trim().toLowerCase() === 'dialog';
        }
        return false;
    }

    #matchesSubmitterSemantics(original, candidate, elemProto) {
        if (!original || !candidate) {
            return false;
        }
        const origGetAttr = getUnclobberedMethod(original, 'getAttribute', elemProto);
        const origHasAttr = getUnclobberedMethod(original, 'hasAttribute', elemProto);
        const candGetAttr = getUnclobberedMethod(candidate, 'getAttribute', elemProto);
        const candHasAttr = getUnclobberedMethod(candidate, 'hasAttribute', elemProto);
        const readOrigRaw = (attr) => {
            if (origHasAttr && !origHasAttr.call(original, attr)) {
                return null;
            }
            const val = origGetAttr ? origGetAttr.call(original, attr) : null;
            return val === null || val === undefined ? null : String(val);
        };
        const readCandRaw = (attr) => {
            if (candHasAttr && !candHasAttr.call(candidate, attr)) {
                return null;
            }
            const val = candGetAttr ? candGetAttr.call(candidate, attr) : null;
            return val === null || val === undefined ? null : String(val);
        };
        if (
            candidate.formNoValidate === true
            || Boolean(candHasAttr && candHasAttr.call(candidate, 'formnovalidate'))
            || Boolean(candHasAttr && candHasAttr.call(candidate, 'data-liveux-captcha-skip'))
        ) {
            return false;
        }
        const origType = typeof original.type === 'string' ? original.type.toLowerCase() : (readOrigRaw('type') ?? '').toLowerCase();
        const candType = typeof candidate.type === 'string' ? candidate.type.toLowerCase() : (readCandRaw('type') ?? '').toLowerCase();
        const origValAttr = readOrigRaw('value');
        const candValAttr = readCandRaw('value');
        const origVal = typeof original.value === 'string' ? original.value : (origValAttr ?? '');
        const candVal = typeof candidate.value === 'string' ? candidate.value : (candValAttr ?? '');
        const sameCaseInsensitiveNullable = (a, b) => (a === null || b === null ? a === b : a.toLowerCase() === b.toLowerCase());
        return (
            origType === candType
            && (readOrigRaw('name') ?? '') === (readCandRaw('name') ?? '')
            && (origValAttr !== null) === (candValAttr !== null)
            && origVal === candVal
            && readOrigRaw('formaction') === readCandRaw('formaction')
            && sameCaseInsensitiveNullable(readOrigRaw('formmethod'), readCandRaw('formmethod'))
            && sameCaseInsensitiveNullable(readOrigRaw('formenctype'), readCandRaw('formenctype'))
            && readOrigRaw('formtarget') === readCandRaw('formtarget')
        );
    }

    #focusAltchaButton() {
        if (!this.hasAltchaButtonTarget) {
            return;
        }
        const htmlProto = typeof HTMLElement !== 'undefined' ? HTMLElement : null;
        const focusFn = getUnclobberedMethod(this.altchaButtonTarget, 'focus', htmlProto);
        if (focusFn) {
            focusFn.call(this.altchaButtonTarget);
        } else if (typeof this.altchaButtonTarget.focus === 'function') {
            this.altchaButtonTarget.focus();
        }
    }

    #rearmAutoAltchaIfNeeded() {
        if (this._disconnected || this._cachedForTurbo || this.#resolvedProvider() !== 'altcha') {
            return;
        }
        if (this.#isTurboPreview()) {
            this._deferredForTurboPreview = true;
            return;
        }
        const mode = this.#resolvedMode();
        if (this._onDomReady !== null || this.#isInlineOnlyChallengeSpent() || (mode !== 'auto' && mode !== 'invisible') || (this.hasTokenInputTarget && this.tokenInputTarget.value !== '')) {
            return;
        }
        if (this._solvePromise !== null) {
            return;
        }
        if (this._hasActiveServerError || this._preserveResetError) {
            if (this._form) {
                this.#armAutoFocusListeners();
            }
            return;
        }
        if (this._altchaError) {
            return;
        }
        const activeEl = getActiveElementFor(this.element);
        if (this._form && (this.#isDisabled() || !(activeEl && this.#belongsToForm(activeEl)))) {
            this.#armAutoFocusListeners();
        } else {
            this.#disarmAutoFocusListeners();
            void this.solveAltcha();
        }
    }

    #isDisabled() {
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const isTargetDisabled = (el) => {
            if (!el) {
                return false;
            }
            if (el.disabled === true) {
                return true;
            }
            const hasAttrFn = getUnclobberedMethod(el, 'hasAttribute', elemProto);
            if (hasAttrFn && hasAttrFn.call(el, 'disabled')) {
                return true;
            }
            const matchesFn = getUnclobberedMethod(el, 'matches', elemProto);
            if (matchesFn) {
                try {
                    return Boolean(matchesFn.call(el, ':disabled'));
                } catch {
                    return false;
                }
            }
            return false;
        };
        if (
            (this.hasTokenInputTarget && isTargetDisabled(this.tokenInputTarget))
            || (this.hasAltchaButtonTarget && isTargetDisabled(this.altchaButtonTarget))
        ) {
            return true;
        }
        // Hidden token inputs do not match :disabled inside <fieldset disabled> (HTML Living Standard),
        // and custom/headless DOM environments may not propagate :disabled to descendant buttons either.
        let child = this.element;
        let parent = getParentElement(child);
        let depth = 0;
        while (parent && depth < 64) {
            const parentTag = getUnclobberedProp(parent, 'tagName', elemProto);
            if (typeof parentTag === 'string' && parentTag.toUpperCase() === 'FIELDSET') {
                const hasAttrFn = getUnclobberedMethod(parent, 'hasAttribute', elemProto);
                const hasDisabledAttr = Boolean(
                    parent.disabled === true
                    || (hasAttrFn && hasAttrFn.call(parent, 'disabled'))
                );
                if (hasDisabledAttr) {
                    let firstLegend = null;
                    const children = getUnclobberedProp(parent, 'children', elemProto);
                    if (children && typeof children[Symbol.iterator] === 'function') {
                        for (const fsChild of children) {
                            const childTag = getUnclobberedProp(fsChild, 'tagName', elemProto);
                            if (fsChild && typeof childTag === 'string' && childTag.toUpperCase() === 'LEGEND') {
                                firstLegend = fsChild;
                                break;
                            }
                        }
                    } else {
                        for (
                            let fsChild = getUnclobberedProp(parent, 'firstElementChild', elemProto);
                            fsChild;
                            fsChild = getUnclobberedProp(fsChild, 'nextElementSibling', elemProto)
                        ) {
                            const childTag = getUnclobberedProp(fsChild, 'tagName', elemProto);
                            if (typeof childTag === 'string' && childTag.toUpperCase() === 'LEGEND') {
                                firstLegend = fsChild;
                                break;
                            }
                        }
                    }
                    const isInsideFirstLegend = Boolean(
                        firstLegend && (firstLegend === child || nodeContains(firstLegend, child))
                    );
                    if (!isInsideFirstLegend) {
                        return true;
                    }
                }
            }
            child = parent;
            parent = getParentElement(child);
            depth += 1;
        }

        return false;
    }

    #renderTurnstileLoadError() {
        const gen = this._mountGen;
        const resetSeq = this._resetSeq || 0;
        const prevWidgetId = this._widgetId;
        this._widgetId = null;
        const turnstile = getTurnstileApi();
        if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
            try {
                turnstile.remove(prevWidgetId);
            } catch {
                // ignore cleanup errors
            }
            if (this._disconnected || this._cachedForTurbo || this._mountGen !== gen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile' || !this.hasTurnstileBoxTarget) {
                return;
            }
        }
        this._turnstileFailed = true;
        this._turnstileMissingError = false;
        this._turnstileInteractive = false;
        this.#forceRevealBody();
        elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
        elAddClass(this.element, 'liveux-captcha--error');
        if (!this._preserveResetError && !this._hasActiveServerError) {
            this.#showMessage('');
        }
        this.#setToken('');
        if (this._disconnected || this._cachedForTurbo || this._mountGen !== gen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile' || !this.hasTurnstileBoxTarget) {
            return;
        }
        const p = docCall('createElement', typeof Document !== 'undefined' ? Document : null, 'p');
        if (!p) {
            return;
        }
        p.className = 'liveux-captcha__turnstile-error';
        elSetAttr(p, 'role', 'alert');
        p.textContent = this.turnstileErrorValue;
        this.turnstileBoxTarget.replaceChildren(p);
    }

    async #mountTurnstile() {
        if (this._disconnected || this._cachedForTurbo || this.#resolvedProvider() !== 'turnstile' || !this.hasTurnstileBoxTarget) {
            return;
        }
        if (this.#isTurboPreview()) {
            const previewGen = (this._mountGen = (this._mountGen || 0) + 1);
            this._mountingTurnstile = false;
            this._remountTurnstileQueued = false;
            this._turnstileFailed = false;
            this._turnstileMissingError = false;
            this._turnstileInteractive = false;
            const prevWidgetId = this._widgetId;
            this._widgetId = null;
            const turnstile = getTurnstileApi();
            if (prevWidgetId !== null && turnstile && typeof turnstile.remove === 'function') {
                try {
                    turnstile.remove(prevWidgetId);
                } catch {
                    // ignore cleanup errors
                }
            }
            elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
            this.#setToken('');
            if (!this._disconnected && !this._cachedForTurbo && this._mountGen === previewGen && this.hasTurnstileBoxTarget) {
                this.turnstileBoxTarget.replaceChildren();
            }
            this._deferredForTurboPreview = true;
            return;
        }
        if (this._mountingTurnstile) {
            this._remountTurnstileQueued = true;
            return;
        }
        this._pendingMorphTurnstileReset = false;
        this._turnstileInteractive = false;
        // Increment mount generation on every mount/remount so stale callbacks from replaced or removed widgets are ignored.
        const gen = (this._mountGen = (this._mountGen || 0) + 1);
        const resetSeq = this._resetSeq || 0;
        // Clear any browser-restored or pre-reparent token immediately so forms cannot submit a stale token while api.js loads.
        elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
        this.#setToken('');
        if (
            this._disconnected
            || this._cachedForTurbo
            || this._mountGen !== gen
            || (this._resetSeq || 0) !== resetSeq
            || this.#resolvedProvider() !== 'turnstile'
            || !this.hasTurnstileBoxTarget
        ) {
            return;
        }

        const initialSiteKey = this.hasSiteKeyValue ? this.siteKeyValue.trim() : '';
        if (!initialSiteKey) {
            this.#renderTurnstileLoadError();
            return;
        }

        const wasFailedWithoutWidget = Boolean(this._turnstileFailed && this._widgetId === null);
        this._turnstileFailed = false;
        this._turnstileMissingError = false;
        if (!this._preserveResetError && !this._hasActiveServerError) {
            elRemoveClass(this.element, 'liveux-captcha--error');
            this.#showMessage('');
        }
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        if (
            wasFailedWithoutWidget
            || Boolean(getUnclobberedMethod(this.turnstileBoxTarget, 'querySelector', elemProto)?.call(this.turnstileBoxTarget, '.liveux-captcha__turnstile-error'))
        ) {
            this.turnstileBoxTarget.replaceChildren();
        }

        this._mountingTurnstile = true;
        this._remountTurnstileQueued = false;
        try {
            const turnstile = await loadTurnstileScript();
            if (this._disconnected || this._cachedForTurbo || this._mountGen !== gen || this.#resolvedProvider() !== 'turnstile' || !turnstile || !this.hasTurnstileBoxTarget) {
                return;
            }
            if ((this._resetSeq || 0) !== resetSeq) {
                this._remountTurnstileQueued = true;
                return;
            }

            // Re-read dynamic Stimulus values after script load in case theme or siteKey changed while loading.
            this._remountTurnstileQueued = false;
            const cleanSiteKey = this.hasSiteKeyValue ? this.siteKeyValue.trim() : '';
            if (!cleanSiteKey) {
                this.#renderTurnstileLoadError();
                return;
            }

            if (this._widgetId !== null) {
                const prevWidgetId = this._widgetId;
                this._widgetId = null;
                if (typeof turnstile.remove === 'function') {
                    try {
                        turnstile.remove(prevWidgetId);
                    } catch {
                        // ignore cleanup errors
                    }
                }
                if (this._disconnected || this._cachedForTurbo || this._mountGen !== gen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile' || !this.hasTurnstileBoxTarget) {
                    return;
                }
            }

            this._turnstileFailed = false;
            this._turnstileMissingError = false;
            this._turnstileInteractive = false;
            elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
            if (!this._preserveResetError && !this._hasActiveServerError) {
                elRemoveClass(this.element, 'liveux-captcha--error');
                this.#showMessage('');
            }
            this.#setToken('');
            if (this._disconnected || this._cachedForTurbo || this._mountGen !== gen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile' || !this.hasTurnstileBoxTarget) {
                return;
            }
            this.turnstileBoxTarget.replaceChildren();
            const cleanAction = this.#resolveTurnstileAction(this.formValue);
            this._renderedTurnstileOsDark = this.#isOsDarkScheme();
            const renderOptions = {
                sitekey: cleanSiteKey,
                theme: (this._renderedTurnstileTheme = this.#resolveTurnstileTheme()),
                size: this.#resolvedTurnstileSize(),
                language: this.#resolveTurnstileLanguage(),
                callback: (token) => {
                    if (this._disconnected || this._mountGen !== gen) {
                        return;
                    }
                    this._turnstileInteractive = false;
                    elRemoveClass(this.element, 'liveux-captcha--turnstile-interactive');
                    const cleanToken = (typeof token === 'string' && token.length > 0 && token.length <= 4096 && /^[\x21-\x7e]+$/.test(token))
                        ? token
                        : '';
                    if (cleanToken !== '') {
                        this._turnstileFailed = false;
                    }
                    elToggleClass(this.element, 'liveux-captcha--verified', cleanToken !== '');
                    this.#setToken(cleanToken);
                },
                'before-interactive-callback': () => {
                    if (this._disconnected || this._mountGen !== gen) {
                        return;
                    }
                    this._turnstileInteractive = true;
                    this.#forceRevealBody();
                    elAddClass(this.element, 'liveux-captcha--turnstile-interactive');
                },
                'after-interactive-callback': () => {
                    if (this._disconnected || this._mountGen !== gen) {
                        return;
                    }
                    this._turnstileInteractive = false;
                    elRemoveClass(this.element, 'liveux-captcha--turnstile-interactive');
                },
                'expired-callback': () => {
                    if (this._disconnected || this._mountGen !== gen) {
                        return;
                    }
                    this._turnstileInteractive = false;
                    elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
                    this.#setToken('');
                    if (!this._disconnected && !this._cachedForTurbo && this._mountGen === gen && this.#resolvedProvider() === 'turnstile' && this.#hasTurnstileThemeDrifted()) {
                        void this.#mountTurnstile();
                    }
                },
                'timeout-callback': () => {
                    if (this._disconnected || this._mountGen !== gen) {
                        return;
                    }
                    this._turnstileInteractive = false;
                    elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
                    this.#setToken('');
                    if (!this._disconnected && !this._cachedForTurbo && this._mountGen === gen && this.#resolvedProvider() === 'turnstile' && this.#hasTurnstileThemeDrifted()) {
                        void this.#mountTurnstile();
                    }
                },
                'error-callback': () => {
                    if (this._disconnected || this._mountGen !== gen) {
                        return;
                    }
                    this._turnstileFailed = true;
                    this._turnstileMissingError = false;
                    this._turnstileInteractive = false;
                    this.#forceRevealBody();
                    elRemoveClass(this.element, 'liveux-captcha--verified', 'liveux-captcha--turnstile-interactive');
                    elAddClass(this.element, 'liveux-captcha--error');
                    this.#showMessage(this.turnstileErrorValue);
                    this.#setToken('');
                },
            };
            if (cleanAction !== '') {
                renderOptions.action = cleanAction;
            }
            if (this.#resolvedMode() === 'invisible') {
                renderOptions.appearance = 'interaction-only';
            }
            if (
                (this.hasTokenInputTarget && elementHasDataModel(this.tokenInputTarget))
                || this.#hasInheritedDataModel()
            ) {
                // LiveComponent <form data-model="*"> does not ignore inputs inside [data-live-ignore]; omit Turnstile's extra cf-turnstile-response input.
                renderOptions['response-field'] = false;
            }
            const widgetId = turnstile.render(this.turnstileBoxTarget, renderOptions);
            if (widgetId === undefined || widgetId === null || widgetId === '') {
                throw new Error('Turnstile widget failed to mount.');
            }
            if (this._disconnected || this._cachedForTurbo || this._mountGen !== gen || (this._resetSeq || 0) !== resetSeq || this.#resolvedProvider() !== 'turnstile' || !this.hasTurnstileBoxTarget) {
                if (typeof turnstile.remove === 'function') {
                    try {
                        turnstile.remove(widgetId);
                    } catch {
                        // ignore cleanup errors
                    }
                }
                return;
            }
            this._widgetId = widgetId;
        } catch {
            if (!this._disconnected && !this._cachedForTurbo && this._mountGen === gen && (this._resetSeq || 0) === resetSeq && this.#resolvedProvider() === 'turnstile' && this.hasTurnstileBoxTarget) {
                this.#renderTurnstileLoadError();
            }
        } finally {
            if (this._mountGen === gen) {
                this._mountingTurnstile = false;
                if (this._remountTurnstileQueued && !this._disconnected && !this._cachedForTurbo && this.#resolvedProvider() === 'turnstile') {
                    this._remountTurnstileQueued = false;
                    void this.#mountTurnstile();
                }
            }
        }
    }

    #findLiveElement() {
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const closestFn = getUnclobberedMethod(this.element, 'closest', elemProto);
        return (closestFn ? closestFn.call(this.element, '[data-controller~="live"]') : null) || null;
    }

    #bindLiveComponentInstance(comp) {
        const validComp = (
            comp
            && typeof comp === 'object'
            && !(typeof Node !== 'undefined' && comp instanceof Node)
            && 'on' in comp
            && 'off' in comp
            && typeof comp.on === 'function'
            && typeof comp.off === 'function'
        )
            ? comp
            : null;
        if (this._liveComponent === validComp) {
            return;
        }
        if (this._liveComponent && typeof this._liveComponent.off === 'function') {
            try {
                this._liveComponent.off('render:finished', this._onLiveRenderFinished);
            } catch {
                // ignore cleanup errors
            }
        }
        this._liveComponent = validComp;
        if (validComp) {
            try {
                validComp.on('render:finished', this._onLiveRenderFinished);
            } catch {
                this._liveComponent = null;
            }
        }
    }

    #isLiveModelModifier(segment) {
        return segment === 'norender'
            || segment === 'debounce'
            || /^(?:on|debounce|min_length|max_length|min_value|max_value)\([^)]*\)$/.test(segment);
    }

    #normalizeLiveModelName(rawModel) {
        const raw = String(rawModel || '').trim();
        if (raw === '') {
            return '';
        }
        const parts = raw.split('|');
        const stripped = parts[parts.length - 1].trim();
        if (stripped === '') {
            return '';
        }
        return (!stripped.includes('[') && !stripped.includes(']'))
            ? stripped
            : stripped.replace(/\[]$/, '').split('[').map((s) => s.replace(']', '')).join('.');
    }

    #hasInheritedDataModel() {
        const liveEl = this.#findLiveElement();
        if (!liveEl) {
            return false;
        }
        let formInsideLive = false;
        if (this._form) {
            if (this._form === liveEl) {
                formInsideLive = true;
            } else if (typeof Node !== 'undefined' && liveEl instanceof Node && this._form instanceof Node) {
                formInsideLive = nodeContains(liveEl, this._form);
            } else {
                let formWrapsLive = false;
                const visitedParents = new Set();
                for (let p = getParentElement(liveEl); p && !visitedParents.has(p); p = getParentElement(p)) {
                    visitedParents.add(p);
                    if (p === this._form) {
                        formWrapsLive = true;
                        break;
                    }
                }
                formInsideLive = !formWrapsLive;
            }
        }
        if ((formInsideLive && elementHasDataModel(this._form)) || elementHasDataModel(liveEl)) {
            return true;
        }
        const seen = new Set();
        const roots = [this.hasTokenInputTarget ? this.tokenInputTarget : null, this.element];
        for (const start of roots) {
            let cur = start ? getParentElement(start) : null;
            while (cur && !seen.has(cur)) {
                seen.add(cur);
                if (elementHasDataModel(cur)) {
                    return true;
                }
                if (cur === liveEl) {
                    break;
                }
                cur = getParentElement(cur);
            }
        }
        return false;
    }

    #readLiveModelValue() {
        if (!this.hasTokenInputTarget) {
            return '';
        }
        const rawInputModel = readElementDataModel(this.tokenInputTarget);
        const hasInputModel = rawInputModel !== null;
        const rawDirective = hasInputModel
            ? rawInputModel
            : (this.#hasInheritedDataModel() ? (this.tokenInputTarget.name || '') : '');
        let modelName = this.#normalizeLiveModelName(rawDirective);
        if (modelName === '*' || (hasInputModel && (modelName === '' || this.#isLiveModelModifier(modelName)))) {
            modelName = this.#normalizeLiveModelName(this.tokenInputTarget.name || '');
        }
        if (modelName === '' || modelName === '*' || this.#isLiveModelModifier(modelName)) {
            return '';
        }
        const comp = this._liveComponent || this._liveElement?.__component;
        const store = (
            comp
            && typeof comp === 'object'
            && !(typeof Node !== 'undefined' && comp instanceof Node)
            && 'valueStore' in comp
        )
            ? comp.valueStore
            : null;
        if (!store || typeof store !== 'object' || typeof store.has !== 'function' || typeof store.get !== 'function') {
            return '';
        }
        try {
            if (!store.has(modelName)) {
                return '';
            }
            const val = store.get(modelName);
            return typeof val === 'string' ? val : '';
        } catch {
            return '';
        }
    }

    #syncLiveModelBinding() {
        if (!this.hasTokenInputTarget) {
            return;
        }
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const ds = getSafeDataset(this.tokenInputTarget);
        const rawInputModel = readElementDataModel(this.tokenInputTarget);
        if (rawInputModel !== null && rawInputModel.trim() !== '') {
            this._unboundInLiveForm = false;
            this._syncValueAttr = false;
            return;
        }
        if (!this.tokenInputTarget.name) {
            if (rawInputModel !== null) {
                this._unboundInLiveForm = false;
                this._syncValueAttr = false;
            }
            return;
        }
        const formHasLiveModel = this.#hasInheritedDataModel();
        const liveStatus = this.#liveComponentModelStatus(this.tokenInputTarget.name);
        if (liveStatus.hasModel === true || (formHasLiveModel && liveStatus.hasModel !== false)) {
            // Bind solved tokens with norender so <form data-model="*"> and getDataModelValue()=null LiveComponent forms receive the token without extra AJAX re-renders.
            const boundModel = `norender|${this.tokenInputTarget.name}`;
            if (ds) {
                ds.model = boundModel;
            } else {
                getUnclobberedMethod(this.tokenInputTarget, 'setAttribute', elemProto)?.call(this.tokenInputTarget, 'data-model', boundModel);
            }
            this._unboundInLiveForm = false;
            this._syncValueAttr = false;
        } else if (rawInputModel !== null) {
            this._unboundInLiveForm = false;
            this._syncValueAttr = false;
        } else if (liveStatus.inLiveComponent) {
            // Sync HTML value attribute for Idiomorph ExternalMutationTracker, and avoid bubbling unbound events when <form data-model="*"> is active.
            this._syncValueAttr = true;
            this._unboundInLiveForm = Boolean(formHasLiveModel);
        } else {
            this._syncValueAttr = false;
            this._unboundInLiveForm = false;
        }
    }

    #liveComponentModelStatus(rawName) {
        const elemProto = typeof Element !== 'undefined' ? Element : null;
        const liveEl = this.#findLiveElement();
        if (!liveEl) {
            return { inLiveComponent: false, hasModel: null };
        }
        const modelName = (!rawName.includes('[') && !rawName.includes(']'))
            ? rawName
            : rawName.replace(/\[]$/, '').split('[').map((s) => s.replace(']', '')).join('.');
        const comp = (this._liveElement === liveEl ? this._liveComponent : null) || liveEl.__component;
        const store = (
            comp
            && typeof comp === 'object'
            && !(typeof Node !== 'undefined' && comp instanceof Node)
            && 'valueStore' in comp
        )
            ? comp.valueStore
            : null;
        if (store && typeof store === 'object' && typeof store.has === 'function') {
            try {
                return { inLiveComponent: true, hasModel: Boolean(store.has(modelName)) };
            } catch {
                // Fall back to data-live-props-value attribute inspection
            }
        }
        const getAttrFn = getUnclobberedMethod(liveEl, 'getAttribute', elemProto);
        const attrProps = getAttrFn ? getAttrFn.call(liveEl, 'data-live-props-value') : '';
        const rawProps = (typeof attrProps === 'string' && attrProps !== '' ? attrProps : '')
            || getSafeDataset(liveEl)?.livePropsValue
            || '';
        if (!rawProps) {
            return { inLiveComponent: true, hasModel: null };
        }
        try {
            const props = JSON.parse(rawProps);
            if (!props || typeof props !== 'object') {
                return { inLiveComponent: true, hasModel: false };
            }
            if (Object.prototype.hasOwnProperty.call(props, modelName)) {
                return { inLiveComponent: true, hasModel: true };
            }
            let cur = props;
            for (const part of modelName.split('.')) {
                if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, part)) {
                    return { inLiveComponent: true, hasModel: false };
                }
                cur = cur[part];
            }
            return { inLiveComponent: true, hasModel: true };
        } catch {
            return { inLiveComponent: true, hasModel: null };
        }
    }

    #setToken(token, forceNotify = false) {
        this._solvedTokenSubmitted = false;
        if (!token) {
            this._tokenExpiryLeadOverride = null;
        }
        if (token) {
            this._preserveResetError = false;
            this._hasActiveServerError = false;
            this._turnstileMissingError = false;
            elRemoveClass(this.element, 'liveux-captcha--error');
            this.#showMessage('');
        }
        if (!this.hasTokenInputTarget) {
            this._lastSolvedToken = '';
            return;
        }
        const prevSolvedToken = this._lastSolvedToken;
        this._lastSolvedToken = token;
        if (
            this.tokenInputTarget.value === token
            && !forceNotify
            && !(token === '' && !this._unboundInLiveForm && (prevSolvedToken !== '' || this.#readLiveModelValue() !== ''))
        ) {
            return;
        }
        const input = this.tokenInputTarget;
        input.value = token;
        if (this._unboundInLiveForm || this._syncValueAttr) {
            elSetAttr(input, 'value', token);
        }
        const tokenSeq = (this._tokenSeq = (this._tokenSeq || 0) + 1);
        const wasCached = this._cachedForTurbo;
        const shouldBubble = !this._unboundInLiveForm;
        input.dispatchEvent(new Event('input', { bubbles: shouldBubble }));
        if (
            this._disconnected
            || (!wasCached && this._cachedForTurbo)
            || this._tokenSeq !== tokenSeq
            || !this.hasTokenInputTarget
            || this.tokenInputTarget !== input
            || input.value !== token
        ) {
            return;
        }
        input.dispatchEvent(new Event('change', { bubbles: shouldBubble }));
    }

    #setAltchaState(state, label, statusText, errorKind = 'solve') {
        this._altchaError = state === 'error';
        this._altchaErrorKind = state === 'error' ? errorKind : null;
        if (this.hasAltchaLabelTarget) {
            this.altchaLabelTarget.textContent = label;
        }
        if (this.hasAltchaStatusTarget) {
            this.altchaStatusTarget.textContent = statusText;
        }
        if (this.hasAltchaIconIdleTarget) {
            const hideIdle = state !== 'idle' && state !== 'error';
            this.altchaIconIdleTarget.hidden = hideIdle;
            elToggleClass(this.altchaIconIdleTarget, 'liveux-captcha__hidden', hideIdle);
        }
        if (this.hasAltchaIconSpinTarget) {
            const hideSpin = state !== 'loading';
            this.altchaIconSpinTarget.hidden = hideSpin;
            elToggleClass(this.altchaIconSpinTarget, 'liveux-captcha__hidden', hideSpin);
        }
        if (this.hasAltchaIconOkTarget) {
            const hideOk = state !== 'verified';
            this.altchaIconOkTarget.hidden = hideOk;
            elToggleClass(this.altchaIconOkTarget, 'liveux-captcha__hidden', hideOk);
        }

        if (this.hasAltchaButtonTarget) {
            elSetAttr(this.altchaButtonTarget, 'aria-busy', state === 'loading' ? 'true' : 'false');
            elSetAttr(this.altchaButtonTarget, 'aria-pressed', state === 'verified' ? 'true' : 'false');
        }

        elRemoveClass(
            this.element,
            'liveux-captcha--loading',
            'liveux-captcha--verified',
            'liveux-captcha--error',
            'liveux-captcha--turnstile-interactive'
        );
        if (state === 'loading') {
            elAddClass(this.element, 'liveux-captcha--loading');
        } else if (state === 'verified') {
            elAddClass(this.element, 'liveux-captcha--verified');
        } else if (state === 'error') {
            elAddClass(this.element, 'liveux-captcha--error');
        }
    }
}
