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
- PHPStan level 8, PHP-CS-Fixer, and GitHub Actions CI matrix (PHP 8.3/8.4, Symfony 6.4/7.2/8.0).
