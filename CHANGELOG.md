# Changelog

All notable changes to `liveux/captcha-bundle` will be documented in this file.

## [0.1.1] - 2026-12-11

### Bug Fixes
- Fixed `CaptchaType` inside Symfony UX LiveComponent forms (`ComponentWithFormTrait`):
  - Skip verification on plain LiveComponent re-renders (`_component_default_action`) so single-use tokens are not consumed before the save `#[LiveAction]` runs.
  - Name the hidden token input after the form field (`full_name`, e.g. `contact[captcha]`) via the new `CaptchaWidget::$tokenName` prop so `<form data-model="*">` binds it without raising `Invalid model name` errors.
  - Reset the widget automatically after both failed and successful `#[LiveAction]` saves using a request-scoped marker and a `resetNonce` Stimulus value, even when `resetForm()` rebuilds the form object.
  - Keep server-side CAPTCHA errors visible inside the widget until the next submit so follow-up LiveComponent re-renders do not erase them.
  - Resolved a DOM morph race condition in `mode="auto"` / `mode="invisible"` where `resetNonceValueChanged()` could run before `challengeValueChanged()` and reject a newly morphed inline ALTCHA challenge.
  - Cleared visible error banners on `reset()` and `turbo:before-cache` so stale errors are not frozen into Turbo cache snapshots.
- Fixed `json_login` routes configured in `login_routes`: `CaptchaVerifier::verifyRequest()` now reads the CAPTCHA token and honeypot from JSON request bodies when no form fields are present.
- Fixed ALTCHA inline challenges failing for visitors whose local clock runs ahead of the server when no `/altcha-challenge` endpoint is mounted (expiry is still enforced on the server).
- Fixed `CaptchaWidget::getInlineChallengeJson()` crashing with an uncaught `\LogicException` when `APP_SECRET` is empty; it now degrades to `null` and rejects form codes longer than 64 characters.
- Added a 15-second `AbortController` timeout (covering both connection and `response.json()` body reading) to remote ALTCHA challenge fetches.

### Security
- Hid the honeypot wrapper with the native HTML `hidden` attribute and `.liveux-captcha__honeypot[hidden]` CSS rule instead of inline `style="..."`, achieving strict `style-src 'self'` CSP compliance while remaining hidden even when `captcha.css` is omitted or lazy-loaded.
- Bounded JSON body decoding in `CaptchaVerifier` (max 64 KB, max depth 16) and `TurnstileService` (max depth 16); malformed, oversized, or deeply nested JSON fails closed without throwing.
- Added Cloudflare Turnstile dummy test key detection (`1x…`, `2x…`, `3x…`) to `liveux:captcha:doctor` so test keys are flagged before production deployment.
- Scoped `CaptchaType` checked-form tracking by root form name, field name, and form code to avoid collisions across multiple fields.

### Performance & Reliability
- Replaced `Array.prototype.unshift()` / `pop()` in the pure-JS SHA-256 fallback (`sha256FallbackHex`) with an `Int32Array(64)` and 8 local register variables for faster Proof-of-Work solving in non-HTTPS contexts.
- Retried Cloudflare Turnstile `siteverify` once on `TransportExceptionInterface` (including mid-stream body read timeouts) using the same RFC 4122 v4 `idempotency_key` and a capped retry timeout (`min($timeout, 10.0)`).
- Eliminated duplicate JSON request body decoding in `CaptchaVerifier::verifyRequest()`.
- Skipped redundant `input`/`change` DOM events in `#setToken()` when the token value has not changed, preventing unnecessary LiveComponent re-renders.

## [0.0.1] - 2026-12-10

### Added
- Hybrid CAPTCHA core supporting `disabled`, self-hosted `altcha` (SHA-256 Proof-of-Work + HMAC-SHA256 + single-use replay protection), and `turnstile` (Cloudflare Turnstile with missing-key lockout protection) plus invisible Honeypot.
- `CaptchaSettingsProviderInterface` contract and `StaticCaptchaSettingsProvider` default implementation.
- `AltchaChallengeController` with optional Symfony RateLimiter integration, mandatory enabled `?form=` scoping, and `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, `X-Robots-Tag: noindex, nofollow`.
- `LoginCaptchaSubscriber` listening to `CheckPassportEvent` (priority 2048) for configured `form_login` routes.
- `<twig:LiveUX:CaptchaWidget />` TwigComponent, drop-in `CaptchaType` Symfony FormType (auto-registered form theme + `POST_SUBMIT` validation), and `liveux--captcha` Stimulus controller with inline ALTCHA challenges (zero extra HTTP requests), client-side submit guard, Turbo `turbo:before-cache` and browser bfcache (`pageshow`) cleanup, automatic token expiry reset, `checkbox` / `compact` / `auto` / `invisible` modes, and Turnstile `normal` / `compact` / `flexible` sizes.
- Framework-agnostic CSS (`@liveux/captcha-bundle/styles/captcha.css`) with `default`, `shadcn`, `bootstrap`, `minimal`, and `unstyled` skins, automatic dark mode, and `prefers-reduced-motion` support.
- English (`en`) and Turkish (`tr`) translations, documentation, and showcase screenshots.
- LiveUX Web Profiler Hub panel (`CaptchaDataCollector` + `CaptchaProfilerRecorder`), `liveux:captcha:doctor` CLI diagnostics command, and `liveux_captcha_enabled()` / `liveux_captcha_provider()` Twig functions.
- Security hardening: HKDF-SHA256 key derivation, strict symmetric cross-form ALTCHA scope binding, atomic `symfony/lock` replay locking and fail-closed storage error handling in `AltchaService`, non-scalar POST array-injection protection and `cf-turnstile-response` fallback in `CaptchaVerifier::verifyRequest()`, Turnstile token length cap, `max_duration` + `max_redirects: 0`, `allowed_hostnames` and `action` validation (`enforce_action`).
- Performance optimization: off-main-thread Blob Web Worker batched SHA-256 PoW solver with zero-allocation 32-byte binary comparison, 15s CSP watchdog fallback, hoisted `TextEncoder`, precomputed SHA-256 constants, `AbortController` / worker cancellation on disconnect, and Trusted Types safe DOM updates.
- PHPStan Level 9, PHP-CS-Fixer, Node.js runtime tests, and GitHub Actions CI matrix (PHP 8.3/8.4, Symfony 6.4/7.4/8.2).
