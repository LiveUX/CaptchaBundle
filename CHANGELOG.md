# Changelog

All notable changes to `liveux/captcha-bundle` will be documented in this file.

## [0.0.1] - 2026-12-10

### Added
- Hybrid CAPTCHA core supporting `disabled`, self-hosted `altcha` (SHA-256 Proof-of-Work + HMAC-SHA256 + single-use replay protection), and `turnstile` (Cloudflare Turnstile with missing-key lockout protection) plus invisible Honeypot.
- `CaptchaSettingsProviderInterface` contract and `StaticCaptchaSettingsProvider` default implementation.
- `AltchaChallengeController` with optional Symfony RateLimiter integration and `Cache-Control: no-store, private`.
- `LoginCaptchaSubscriber` listening to `CheckPassportEvent` for configured `form_login` routes.
- `<twig:LiveUX:CaptchaWidget />` TwigComponent, drop-in `CaptchaType` Symfony FormType (auto-registered form theme + `POST_SUBMIT` validation), and `liveux--captcha` Stimulus controller with inline ALTCHA challenges (zero extra HTTP requests), client-side submit guard, Turbo `turbo:before-cache` cleanup, `checkbox` / `compact` / `auto` / `invisible` modes, and Turnstile `normal` / `compact` / `flexible` sizes.
- Framework-agnostic CSS (`@liveux/captcha-bundle/styles/captcha.css`) with `default`, `shadcn`, `bootstrap`, `minimal`, and `unstyled` skins and automatic dark mode support.
- English (`en`) and Turkish (`tr`) translations, documentation, and showcase screenshots.
- LiveUX Web Profiler Hub panel (`CaptchaDataCollector` + `CaptchaProfilerRecorder`), `liveux:captcha:doctor` CLI diagnostics command, and `liveux_captcha_enabled()` / `liveux_captcha_provider()` Twig functions.
- Security hardening: atomic `symfony/lock` replay locking in `AltchaService`, fail-closed cache writes, strict empty-secret guard, non-scalar POST array-injection protection and `cf-turnstile-response` fallback in `CaptchaVerifier::verifyRequest()`, Turnstile token length cap and `allowed_hostnames` validation, `403` + `X-Robots-Tag` + `Retry-After` headers on `AltchaChallengeController`.
- Performance optimization: off-main-thread Blob Web Worker batched SHA-256 PoW solver with automatic CSP fallback, hoisted `TextEncoder`, precomputed SHA-256 constants (10x faster HTTP fallback), `AbortController` / worker cancellation on disconnect, and Trusted Types safe DOM updates.
- PHPStan level 8, PHP-CS-Fixer, and GitHub Actions CI matrix (PHP 8.3/8.4, Symfony 6.4/7.2/8.0).
