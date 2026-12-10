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

    const sandbox = {};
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
        'a'.repeat(120),
        '0123456789abcdef01234567?expires=1796910000&s=1' + '13610',
        'deadbeefcafebabe00112233?expires=1796910000' + '0',
        'deadbeefcafebabe00112233?expires=1796910000&s=1' + '200000',
    ];

    for (const input of vectors) {
        const expected = crypto.createHash('sha256').update(input, 'latin1').digest('hex');
        const actual = sha256FallbackHex(input);
        assert.equal(actual, expected, `Mismatch for input length ${input.length}`);
    }
});

test('Stimulus controller has zero unsafe DOM or eval sinks (Trusted Types safe)', () => {
    assert.equal(/\binnerHTML\b/.test(sourceCode), false, 'Must not use innerHTML');
    assert.equal(/\beval\s*\(|new\s+Function\s*\(/.test(sourceCode), false, 'Must not use eval or Function');
    assert.equal(/document\.write\s*\(/.test(sourceCode), false, 'Must not use document.write');
    assert.equal(/\bjQuery\b|\$\s*\(/.test(sourceCode), false, 'Must have zero jQuery usage');
});

test('Controller cleans up all event listeners, workers, and abort controllers on disconnect', () => {
    assert.match(sourceCode, /removeEventListener\('liveux:captcha:reset'/);
    assert.match(sourceCode, /removeEventListener\('captcha:reset'/);
    assert.match(sourceCode, /removeEventListener\('turbo:before-cache'/);
    assert.match(sourceCode, /removeEventListener\('focusin'/);
    assert.match(sourceCode, /removeEventListener\('submit'/);
    assert.match(sourceCode, /#abortInFlight\(\)/);
    assert.match(sourceCode, /worker\.terminate\(\)/);
    assert.match(sourceCode, /this\._pendingAutoSubmit/);
    assert.match(sourceCode, /this\._solvePromise === solvePromise/);
    assert.match(sourceCode, /clearTimeout\(this\._expiryTimer\)/);
    assert.match(sourceCode, /signal\.removeEventListener\('abort', onAbort\)/);
});

test('CSS exposes compact error message, Turnstile state borders, and reduced-motion rule', () => {
    assert.match(cssCode, /\.liveux-captcha--mode-compact\.liveux-captcha--error \.liveux-captcha__status/);
    assert.match(cssCode, /\.liveux-captcha--error \.liveux-captcha__turnstile/);
    assert.match(cssCode, /\.liveux-captcha--verified \.liveux-captcha__turnstile/);
    assert.match(cssCode, /@media \(prefers-reduced-motion: reduce\)/);
});
