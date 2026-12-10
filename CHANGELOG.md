# Changelog

All notable changes to `liveux/captcha-bundle` will be documented in this file.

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
