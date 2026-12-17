# Changelog

All notable changes to `liveux/captcha-bundle` will be documented in this file.

## [Unreleased]

### Bug Fixes
- Strip auxiliary honeypot and CAPTCHA token inputs (`_hp_website`, `_captcha_token`, `cf-turnstile-response`) from submitted `extraData` on root Symfony forms (including `CollectionType` entries, prototype-less `LiveCollectionType` collections, Symfony 8.2 `PolymorphicCollectionType` `prototypes`, `delete_empty` collections, LiveComponent render-only submits, and dynamic `PRE_SUBMIT` `CaptchaType` additions or removals), forward external `<form id="...">` associations (`form_attr` / `CaptchaWidget::$formAttr`) to hidden token and honeypot inputs (including external sibling `focusin` auto-solving), preserve pre-populated `CollectionType` (`allow_delete: true`) entries on `PATCH` (`clearMissing: false`) without blocking full row deletion on `POST` (`clearMissing: true`), skip verification on Symfony `FormFlow` `clear_submission` buttons (`PreviousFlowType` and `ResetFlowType`) and skip client-side blocking on `formnovalidate` submit buttons, forward stripped honeypots and single-use fallback tokens directly to `CaptchaType` (allowing multiple programmatic unnamed form submissions with distinct tokens in the same request while still blocking token reuse), attach `CaptchaType`, root honeypot, and `validation_groups`-skipped unsynchronized sub-form `POST_SUBMIT` errors before `ValidationListener` and `PasswordHasherListener` run without duplicating `FormValidator` errors, enforce main-request fallback consumption across sub-requests, reject `inherit_data: true` on `CaptchaType`, block spent field tokens from being reused via `cf-turnstile-response` or duplicate `CaptchaType` fields, and honor custom per-instance `tokenField` overrides in `CaptchaVerifier::extractHoneypotValue()`.
- Detect `ComponentWithFormTrait` LiveComponent forms across `#[PostMount]`, Twig rendering (`CaptchaLiveFormProbe`), `_mounted_component` AJAX requests, and `data-live-props-value` without recursing into `getFormName()` while `$formView` is `null` (even when `getDataModelValue()` returns `null` or `data-model` is passed via `form_start()`), reset solved Turnstile and ALTCHA `<div data-live-ignore>` UI automatically on LiveComponent `render:finished` when `resetForm()`, cleared `#[LiveProp]` actions, or token expiry invalidate the token without `submitForm()`, recover pre-`live:connect` solved tokens after `SetValueOntoModelFieldsPlugin` initializes, preserve `_inlineChallengeUsed` when `resetNonceValueChanged` precedes `challengeValueChanged` during DOM attribute morphs, sync the HTML `value` attribute for Idiomorph on unbound `<twig:LiveUX:CaptchaWidget />` fields inside any LiveComponent container, and avoid setting an invalid `data-model`, rendering `cf-turnstile-response`, or bubbling `input` and `change` events inside `<form data-model="*">` or ancestor `[data-model="*"]` LiveComponent containers.
- Skip CAPTCHA verification when LiveComponent submits a form only to re-render it after a custom `#[LiveAction]`, `#[LiveListener]`, or HTTP 422 `UnprocessableEntityHttpException` (for example `addCollectionItem` or custom action validation), so the single-use token is still valid when the save action runs.
- Accept `RateLimiterFactoryInterface` services in `AltchaChallengeController`, so `policy: compound` rate limiters (symfony/rate-limiter 7.3+) no longer make the challenge endpoint return HTTP 500.
- Restart the ALTCHA Web Worker watchdog on progress messages, so long solves on slow devices are no longer stopped after 15 seconds and restarted on the main thread.
- Preserve runtime `%env(...)%` placeholders and unset environment variables across enum, string, array, and nullable settings, and reject literal empty YAML values at configuration load time.
- Read query parameters in `CaptchaVerifier` for real `GET`, `HEAD`, `OPTIONS`, and `TRACE` requests (including `#[Route(format: 'json')]` actions), and inherit custom `CaptchaVerifier` field names in `LoginCaptchaSubscriber` and `CaptchaType`.
- Preserve already-solved inline-only ALTCHA tokens across DOM reparenting when client clocks run ahead, and remove premature five-second expiry trimming.
- Guard Turnstile widget mounts with a generation counter during `api.js` loading, catch synchronous Trusted Types or DOM errors in `loadTurnstileScript()` without leaking timers or caching a rejected promise, clean up active widgets and allow form submission when `provider` switches dynamically to `disabled`, and recover from widget reset failures or undefined widget IDs.
- Resolve Turnstile and localized login routes for multi-part ICU locales (such as `zh_Hans_CN` and `sr_Latn_RS`) and preserve hyphenated `login_routes` keys.
- Omit empty wrapper markup in `liveux_captcha_row` and disabled `CaptchaType` fields when verification is inactive, and respect load-rank order, `null` (`~`) re-enables, hyphenated keys, compile-time parameters (`%kernel.debug%`), scalar booleans (`asset_mapper: true` / `asset_mapper: false`), and `framework.asset_mapper` alias configuration across Symfony 6.4, 7.4, and 8.2.
- Support arbitrarily nested `.dark`, `.light`, `data-bs-theme`, `data-theme`, and `data-liveux-theme` ancestors via inherited CSS custom properties (skipping non-light/dark values such as `auto` even when combined with another theme attribute on the same element), `dark` and `forced-colors` CSS skins, zero-interference `:where(.liveux-captcha)` scoping for `skin="unstyled"`, RTL and font inheritance, `<fieldset disabled>` `focusin` attachment across `connect()`, `reset()`, `modeValueChanged()`, and `providerValueChanged()`, cancelled auto-submit focus guards, `ShadowRoot` `activeElement` focus detection, and Turnstile / ALTCHA recovery across `turbo:before-cache`, `turbo:morph-element` Turbo 8 DOM morph refreshes (`POST` redirects, `422` responses, and `<turbo-frame refresh="morph">`), and `data-turbo-permanent` elements.
- Guard missing `_profiler` routes and null collectors in profiler toolbar templates, merge multi-bundle LiveUX profiler hub panels, and improve `liveux:captcha:doctor` diagnostics for invalid form codes, missing ALTCHA routes, and weak `APP_SECRET` values.

### Security
- Check `Request::getRealMethod()` and `CredentialsInterface` passport badges in `LoginCaptchaSubscriber` so `X-HTTP-Method-Override: OPTIONS` on `POST`, HTTP `QUERY` bodies, and custom credential-checking authenticators on `GET` cannot bypass CAPTCHA, while skipping `AbstractPreAuthenticatedAuthenticator` and Symfony 8 `OidcLoginAuthenticator`.
- Parse the `Content-Type` MIME essence before `;` in `CaptchaVerifier`, preserve `$request->request` form fields (and `$request->query` fields on `GET`, `HEAD`, `OPTIONS`, and `TRACE`, including `POST` requests overridden via `X-HTTP-Method-Override: GET` on Symfony 6.4 and 7.x while rejecting overridden non-`GET` requests on `AltchaChallengeController`) on `#[Route(format: 'json')]` or `Content-Type: application/json` requests, and check query/form honeypots even when `Content-Length` headers or JSON bodies are malformed, preventing `Content-Type` spoofing or header/body mismatches from bypassing honeypot checks.
- Unwrap `TraceableAuthenticator` decorators in `LoginCaptchaSubscriber`, so `GET` `form_login` (`post_only: false`) and `json_login` checks cannot be bypassed when the Symfony Security profiler is enabled, and passwordless authenticators (`LoginLinkAuthenticator`, `AccessTokenAuthenticator`, `RememberMeAuthenticator`, `X509Authenticator`, `RemoteUserAuthenticator`) are still skipped on `POST`.
- Terminate ALTCHA salt values before the expiry delimiter to prevent expiry forgery, enforce scope bounds and replay key length limits, and harden atomic replay locking.
- Reject invalid, blank, or wildcard `formCode` values, non-string primary tokens, scalar or array field bypasses, non-POST `json_login` bypasses, and partial `PATCH` or direct `$form->submit(null, false)` `post_max_size` bypasses.
- Enforce RFC 9110 `Content-Length` checks and bounded HTTP/JSON stream body reads across verification, challenge fetches, and Turnstile responses.
- Validate compile-time service ID types and Turnstile keys (trimming file secret whitespace), reject leading-dot or consecutive-dot `allowed_hostnames`, and guard challenge URL schemes and localized login path traversal.
- Normalize IPv6 `/64`, NAT64, SIIT, and Teredo client addresses for rate-limit buckets, fail closed on settings provider errors, and redact sensitive values in error backtraces.
- Harden `Window`, `Document`, and `HTMLFormElement` DOM clobbering protection (including shadowed `contains`, `dataset`, `classList`, `parentElement`, `getAttribute`, `hasAttribute`, `addEventListener`, `removeEventListener`, `requestSubmit`, `submit`, `scripts`, `head`, and `nonce` properties), external HTML5 `requestSubmit` submitter checks, inline CSP nonce/worker handling, Turbo cache spent-challenge stripping, and byte-exact honeypot checks.

### Performance & Reliability
- Add intrinsic `width` and `height` attributes on inline SVGs and `hidden` attributes on ALTCHA icons to prevent layout shifts during lazy CSS loading.
- Clear browser-restored or stale Turnstile tokens synchronously before `api.js` loads, pre-allocate PoW solver buffers, cancel all non-200 Turnstile response streams immediately, and retry transient `408`, `5xx`, and `52x` Cloudflare error responses even when their HTML error page exceeds 16 KB.
- Memoize CSP worker script blocks and track host Twig override directories.
- Skip non-array service tag attributes in `LiveUXProfilerHubPass`, and raise static analysis to PHPStan level 10.
- Remove the unused `$allowedHostnames` argument of `DoctorCommand`. The command reads the hostnames from `TurnstileService`.
- Cancel in-flight ALTCHA Web Worker solves (immediately clearing the 15-second watchdog timer, revoking Blob URLs, and settling pending promises), add pure-JS SHA-256 and HMAC-SHA256 fallbacks when `crypto.subtle` is unavailable over plain HTTP, await active solves on form submit, clear stale honeypot simulator hints on clean submits, preserve missing-token simulations in `auto` and `invisible` modes, and guard stale mount and copy-button callbacks in the interactive `index.html` playground.

### Documentation
- Document all `CaptchaWidget` props (`tokenName`, `formAttr`, `renderHoneypot`, `resetToken`, `serverError`) and extra `CaptchaType` options (`locale`, `widget_class`, `disabled`) in English and Turkish READMEs.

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
