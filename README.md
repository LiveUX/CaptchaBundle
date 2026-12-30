<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/banner-light.png">
    <img alt="LiveUX CaptchaBundle — Hybrid CAPTCHA for Symfony UX (ALTCHA, Cloudflare Turnstile & Honeypot)" src="https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/banner-light.png" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://liveux.github.io/CaptchaBundle/"><img src="https://img.shields.io/badge/Playground-Live_Demo-2563EB?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Interactive Live Playground"></a>
  <a href="https://packagist.org/packages/liveux/captcha-bundle"><img src="https://img.shields.io/packagist/v/liveux/captcha-bundle?style=for-the-badge&logo=packagist&logoColor=white&label=Packagist&color=F28D1A" alt="Packagist Version"></a>
  <a href="https://github.com/LiveUX/CaptchaBundle/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/LiveUX/CaptchaBundle/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <a href="https://github.com/LiveUX/CaptchaBundle/blob/main/docs/tr/README.md"><img src="https://img.shields.io/badge/Docs-T%C3%BCrk%C3%A7e-0EA5E9?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Türkçe Dokümantasyon"></a>
  <a href="https://symfony.com"><img src="https://img.shields.io/badge/Symfony-6.4%20|%207.4%20|%208.1%2B-000000?style=for-the-badge&logo=symfony" alt="Symfony 6.4 | 7.4 | 8.1+"></a>
  <a href="https://www.php.net"><img src="https://img.shields.io/badge/PHP-8.3%2B-777BB4?style=for-the-badge&logo=php&logoColor=white" alt="PHP 8.3+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge" alt="MIT License"></a>
</p>

# LiveUX CaptchaBundle

**Languages:** English | [Türkçe](https://github.com/LiveUX/CaptchaBundle/blob/main/docs/tr/README.md)

`LiveUX\CaptchaBundle` adds bot protection to Symfony 6.4, 7.4, and 8.1+ applications. It combines three protection methods behind one Twig component, one Symfony FormType (`CaptchaType`), one Stimulus controller, and one PHP verifier service.

![LiveUX CaptchaBundle Light Mode Showcase](https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/showcase-light.png)

![LiveUX CaptchaBundle Dark Mode Showcase](https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/showcase-dark.png)

![LiveUX CaptchaBundle Cloudflare Turnstile Showcase](https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/showcase-turnstile.png)

---

## Table of Contents

1. [Core Concepts](#1-core-concepts)
2. [Requirements](#2-requirements)
3. [Step-by-Step Installation](#3-step-by-step-installation)
4. [Configuration Reference](#4-configuration-reference)
5. [Frontend Setup (AssetMapper and Webpack Encore)](#5-frontend-setup-assetmapper-and-webpack-encore)
6. [Using the Twig Component](#6-using-the-twig-component)
7. [ALTCHA Display and Behavior Modes](#7-altcha-display-and-behavior-modes)
8. [CSS Frameworks, Skins, and Form Layouts](#8-css-frameworks-skins-and-form-layouts)
9. [Server-Side Verification](#9-server-side-verification)
10. [Loading Settings from a Database](#10-loading-settings-from-a-database)
11. [CLI Diagnostics, Twig Helpers, and Web Profiler](#11-cli-diagnostics-twig-helpers-and-web-profiler)
12. [Translations and Custom Messages](#12-translations-and-custom-messages)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Core Concepts

Automated scripts (bots) submit login, registration, password reset, and contact forms to send spam or guess passwords. This bundle protects forms with two layers:

1. **Honeypot (invisible trap field):** A hidden text input (`_hp_website`) wrapped in a container with `aria-hidden="true"` and HTML `hidden` (`display: none !important` in `captcha.css`). Real users never see or fill it. Automated bots fill every input in the form, so any non-empty value rejects the submission immediately.
2. **Hybrid CAPTCHA Provider:** You choose one of three providers in configuration (or switch them at runtime from a database):

| Provider | Value | External API Required | How It Works |
| :--- | :--- | :---: | :--- |
| **Disabled** | `disabled` | No | Skips CAPTCHA checks. The honeypot can still stay enabled. |
| **ALTCHA (Self-Hosted)** | `altcha` | No | Your server creates a small SHA-256 math puzzle signed with HMAC-SHA256. The browser solves it in ~50 to 300 ms and sends the solution back. Each solution is stored in cache and can only be used once (replay protection). |
| **Cloudflare Turnstile** | `turnstile` | Yes (free Cloudflare keys) | Loads Cloudflare's widget in the browser and verifies the token against Cloudflare's `siteverify` endpoint on your server. |

### Lockout Protection

If `turnstile` is selected while `site_key` or `secret_key` is empty, the bundle falls back to `disabled` automatically. This prevents administrators and users from being locked out of login pages due to incomplete configuration.

---

## 2. Requirements

- PHP 8.3 or newer
- Symfony 6.4, 7.4, or 8.1+
- `symfony/twig-bundle`, `symfony/ux-twig-component`, `symfony/stimulus-bundle`
- Optional:
  - `ext-intl` for internationalized (IDN) Turnstile `allowed_hostnames` validation and punycode conversion
  - `symfony/asset-mapper` for zero-build JS and CSS loading
  - `symfony/clock` for deterministic ALTCHA expiration handling and testing
  - `symfony/console` for the `liveux:captcha:doctor` diagnostics command
  - `symfony/form` for the `CaptchaType` Symfony FormType
  - `symfony/http-client` for Cloudflare Turnstile server-side verification
  - `symfony/lock` for atomic single-use ALTCHA replay locking across concurrent requests
  - `symfony/rate-limiter` to limit requests to the ALTCHA challenge endpoint
  - `symfony/security-http` for automatic `form_login` protection
  - `symfony/translation` for translated UI labels and error messages
  - `symfony/ux-live-component` for reactive LiveComponent forms with automatic single-use CAPTCHA resets
  - `symfony/web-profiler-bundle` for the Debug Toolbar and LiveUX Profiler Hub panel
  - `symfony/webpack-encore-bundle` as an alternative to AssetMapper for Webpack Encore builds

---

## 3. Step-by-Step Installation

### Step 1: Register the bundle

Add the bundle class to `config/bundles.php`:

```php
<?php

return [
    // ...
    LiveUX\CaptchaBundle\CaptchaBundle::class => ['all' => true],
];
```

### Step 2: (Optional) Mount the ALTCHA challenge route

By default (`altcha.inline_challenge: true`), the bundle embeds a signed ALTCHA challenge directly into the HTML widget so solving requires **zero extra HTTP requests** and works without mounting any route.

Mount `config/routes/liveux_captcha.yaml` if you want automatic challenge refresh on LiveComponent resets, expired tabs (> 10 minutes), or HTTP-cached pages (`inline_challenge: false`):

```yaml
liveux_captcha:
    resource: '@CaptchaBundle/config/routes.php'
    prefix: /_captcha
```

This registers one public `GET` endpoint: `/_captcha/altcha-challenge` (route name: `liveux_captcha_altcha_challenge`).

### Step 3: Allow anonymous access in Security (if your app has firewalls)

If your application requires authentication globally or redirects anonymous users, make sure `/_captcha/` is accessible to visitors before they log in. In `config/packages/security.yaml`:

```yaml
security:
    firewalls:
        captcha:
            pattern: ^/_captcha/
            security: false
        # ... your other firewalls

    access_control:
        - { path: ^/_captcha/, roles: PUBLIC_ACCESS }
```

### Step 4: Add an optional rate limiter for ALTCHA challenges

To prevent bots from flooding `/_captcha/altcha-challenge`, define a limiter in `config/packages/rate_limiter.yaml`:

```yaml
# On Symfony 8.2+, rate_limiter: can also be configured directly as a root key without framework:.
framework:
    rate_limiter:
        captcha_challenge:
            policy: 'sliding_window'
            limit: 60
            interval: '1 minute'
```

Then pass `rate_limiter: limiter.captcha_challenge` in `config/packages/liveux_captcha.yaml`.

---

## 4. Configuration Reference

Create `config/packages/liveux_captcha.yaml`:

```yaml
liveux_captcha:
    # Active provider: disabled (default) | altcha | turnstile
    provider: altcha

    # Optional service ID implementing CaptchaSettingsProviderInterface (for DB settings)
    settings_provider: null

    # Cache pool used to store single-use ALTCHA signatures (replay protection)
    cache_pool: cache.app

    # Optional Symfony LockFactory service ID to prevent concurrent ALTCHA replay race conditions
    lock_factory: lock.default.factory

    # Optional Symfony RateLimiterFactory service ID for /_captcha/altcha-challenge (complete Step 4 first)
    # rate_limiter: limiter.captcha_challenge

    # Enable or disable the hidden honeypot input
    honeypot_enabled: true

    # POST field names sent by the widget
    token_field: _captcha_token
    honeypot_field: _hp_website

    # List of form codes where CAPTCHA is active (default: []).
    # Use ['*'] to enable on every form, or [] to disable on all forms.
    enabled_forms:
        - login
        - register
        - forgot_password
        - contact

    # Automatic protection for Symfony form_login routes or check_path URLs (default: [])
    login_routes:
        app_login: login

    # Default appearance and behavior of <twig:LiveUX:CaptchaWidget />
    widget:
        mode: checkbox         # checkbox | compact | auto | invisible
        skin: default          # default | shadcn | bootstrap | minimal | unstyled
        theme: auto            # auto | light | dark
        turnstile_size: normal # normal | compact | flexible

    # ALTCHA Proof-of-Work settings
    altcha:
        difficulty: 20000      # 5000 (fast ~50ms) to 200000 (strict ~1s)
        ttl: 600               # Challenge expiration in seconds (60..3600)
        hmac_namespace: liveux_captcha_altcha_hmac_v1
        inline_challenge: true # Embed signed challenge in HTML (0 extra HTTP requests)

    # Cloudflare Turnstile settings
    turnstile:
        site_key: '%env(default::TURNSTILE_SITE_KEY)%'     # default: null
        secret_key: '%env(default::TURNSTILE_SECRET_KEY)%' # default: null
        timeout: 5.0           # HTTP timeout in seconds (1.0..30.0)
        allowed_hostnames: []  # Exact bare hostnames (no scheme, port, or wildcards; keep [] for Cloudflare test keys)
        enforce_action: false  # Reject responses missing a matching action (keep false for Cloudflare test keys)
```

> **Production Security Notes:**
> - **`APP_SECRET` (`kernel.secret`):** `AltchaService` derives its HMAC-SHA256 signing key via HKDF from `%kernel.secret%`. Configure at least 16 random bytes (32 hex characters) in `APP_SECRET` (`php bin/console liveux:captcha:doctor` warns if `APP_SECRET` is weak or uses a default placeholder).
> - **Reverse Proxies (`framework.trusted_proxies`):** Challenge rate limiting and Turnstile `remoteip` read `$request->getClientIp()`. Configure `framework.trusted_proxies` when deploying behind Cloudflare, Nginx, or a load balancer so visitors do not share the proxy IP bucket.

### Understanding `enabled_forms`

Every form in your app is given a short string identifier called a **form code** (for example `login`, `register`, `contact`). You pass this same code to `<twig:LiveUX:CaptchaWidget form="contact" />` and to `$captchaVerifier->verify(..., formCode: 'contact')`.

- If `enabled_forms` contains `'contact'`, CAPTCHA is rendered and verified for that form.
- If `enabled_forms` contains `'*'`, CAPTCHA is active on every form.
- If `enabled_forms` is empty (`[]`), CAPTCHA is skipped on all forms (while the honeypot still works if `honeypot_enabled: true`).

---

## 5. Frontend Setup (AssetMapper and Webpack Encore)

`LiveUX\CaptchaBundle` ships a standard Symfony UX [`assets/package.json`](assets/package.json) and works out of the box with both **Symfony AssetMapper** (Symfony 6.4, 7.4, 8.1+) and **Webpack Encore** (`@symfony/stimulus-bridge`). Because the controller is configured with `"fetch": "lazy"` and `"webpackMode": "lazy"`, pages without a CAPTCHA widget download 0 KB of CAPTCHA JavaScript and CSS.

To avoid flashing raw unstyled HTML before lazy CSS loads, `captcha_widget.html.twig` adds `hidden="until-found"` to `.liveux-captcha__body` for styled skins (`default`, `shadcn`, `bootstrap`, `minimal`). As soon as `captcha.css` loads, the stylesheet reveals the styled widget (including in Tailwind CSS v4 `@layer base` setups) and the Stimulus controller removes `hidden`. If you also want zero layout shift (CLS) on above-the-fold forms such as login pages, add `import '@liveux/captcha-bundle/styles/captcha.css';` statically to `assets/app.js` so the stylesheet loads in `<head>`.

### Option A: Symfony AssetMapper via `assets/controllers.json` (Recommended)

Add `@liveux/captcha-bundle` to `assets/controllers.json`:

```json
{
    "controllers": {
        "@liveux/captcha-bundle": {
            "captcha": {
                "enabled": true,
                "fetch": "lazy",
                "autoimport": {
                    "@liveux/captcha-bundle/styles/captcha.css": true
                }
            }
        }
    }
}
```

### Option B: Symfony AssetMapper via `importmap.php` + `assets/app.js`

If you prefer registering third-party Stimulus controllers explicitly in `assets/app.js`, add two entries to `importmap.php`:

```php
return [
    // ...
    '@liveux/captcha-bundle/styles/captcha.css' => ['path' => '@liveux/captcha-bundle/styles/captcha.css', 'type' => 'css'],
    '@liveux/captcha-bundle/controllers/captcha_controller.js' => ['path' => '@liveux/captcha-bundle/controllers/captcha_controller.js'],
];
```

And lazy-load them in `assets/app.js`:

```js
import { app } from './stimulus_bootstrap.js';
import { loadControllers } from '@symfony/stimulus-bundle';

loadControllers(app, {}, {
    'liveux--captcha': () => Promise.all([
        import('@liveux/captcha-bundle/styles/captcha.css'),
        import('@liveux/captcha-bundle/controllers/captcha_controller.js'),
    ]).then(([, mod]) => mod),
});
```

### Option C: Webpack Encore via `@symfony/stimulus-bridge` (`controllers.json`)

1. Point `@liveux/captcha-bundle` to the bundle's `assets` directory in your root `package.json` and run `npm install` (or `yarn install` / `pnpm install`):

```json
{
    "devDependencies": {
        "@liveux/captcha-bundle": "file:vendor/liveux/captcha-bundle/assets"
    }
}
```

2. Enable the controller in `assets/controllers.json` (same JSON as Option A above), then build your assets (`npm run dev` or `npm run build`). Webpack Encore splits the controller into a lazy chunk and extracts `captcha.css` automatically.

### Option D: Webpack Encore / Vite Manual Registration

If you do not use `assets/controllers.json`, link the package in `package.json` (`"@liveux/captcha-bundle": "file:vendor/liveux/captcha-bundle/assets"`) and register the controller directly in `assets/bootstrap.js` or `assets/app.js`:

```js
import CaptchaController from '@liveux/captcha-bundle';
import '@liveux/captcha-bundle/styles/captcha.css';

app.register('liveux--captcha', CaptchaController);
```

---

## 6. Using the Twig Component

Place `<twig:LiveUX:CaptchaWidget />` inside any `<form>` tag:

```twig
<form method="post" action="{{ path('app_contact') }}">
    <input type="email" name="email" required />
    <textarea name="message" required></textarea>

    <twig:LiveUX:CaptchaWidget form="contact" />

    <button type="submit">Send</button>
</form>
```

### Component Props

| Prop | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `form` | `string` | `''` (required) | Form code checked against `enabled_forms`. |
| `mode` | `string\|null` | `widget.mode` (`checkbox`) | Widget mode: `checkbox`, `compact`, `auto`, or `invisible` (sets `interaction-only` on Turnstile). |
| `skin` | `string\|null` | `widget.skin` (`default`) | Visual skin: `default`, `shadcn`, `bootstrap`, `minimal`, or `unstyled`. |
| `theme` | `string\|null` | `widget.theme` (`auto`) | Color scheme: `auto`, `light`, or `dark`. |
| `turnstileSize` | `string\|null` | `widget.turnstile_size` (`normal`) | Cloudflare Turnstile size: `normal`, `compact`, or `flexible`. |
| `inlineChallenge` | `bool\|null` | `altcha.inline_challenge` (`true`) | Embed signed ALTCHA challenge in HTML (`false` for HTTP-cached pages). |
| `locale` | `string\|null` | Current request locale | Language code used for widget translations and Cloudflare Turnstile (e.g. `en`, `tr`, or `auto` for Turnstile). |
| `class` | `string` | `''` | Extra CSS classes added to the outer wrapper element. |
| `tokenName` | `string\|null` | `null` | Overrides the hidden token `<input name="...">` (used by `CaptchaType`). |
| `formAttr` | `string\|null` | `null` | Associates the hidden token and honeypot inputs with an external `<form id="...">` (set automatically when Symfony Form `attr['form']` is used). |
| `renderHoneypot` | `bool` | `true` | Renders the hidden honeypot input when `honeypot_enabled` is `true` (omitted when `liveModel` is set without `honeypotLiveModel`). |
| `liveModel` | `string\|null` | `null` | Symfony UX LiveComponent property name for the CAPTCHA token. |
| `honeypotLiveModel` | `string\|null` | `null` | Symfony UX LiveComponent property name for the honeypot value. |
| `resetToken` | `bool` | `false` | Emits a fresh `resetNonce` so the Stimulus controller resets a spent token. |
| `serverError` | `string\|null` | `null` | Server-side error message kept visible inside the widget across LiveComponent re-renders. |
| `ariaLabelledby` | `string\|null` | `null` | Space-separated element IDs labeling the widget group (`role="group"`). Set automatically when `CaptchaType` renders a label. |
| `ariaDescribedby` | `string\|null` | `null` | Space-separated element IDs describing the widget group (`role="group"`), such as Symfony Form `help` and validation error elements. |

---

## 7. ALTCHA Display and Behavior Modes

ALTCHA supports four modes through `widget.mode` (global default) or the `mode` prop (per form):

1. **`checkbox` (Default):** Displays the standard card with a checkbox icon, "I'm not a robot" label, subtitle, and ALTCHA badge. The user clicks once to solve.
2. **`compact`:** Single-line height with tighter padding and no subtitle. Suitable for horizontal forms, modals, and compact login cards.
3. **`auto`:** Automatically starts solving in the background as soon as the user focuses any field inside the parent `<form>` (`focusin`). The widget updates to "Verified" without requiring a click.
4. **`invisible`:** Hidden from view unless an error occurs. Starts solving on form `focusin`. If the user clicks Submit before solving finishes, the controller pauses submission, finishes solving, writes the token, and submits the form automatically.

```twig
{# Compact single-line widget #}
<twig:LiveUX:CaptchaWidget form="login" mode="compact" />

{# Automatic background solve on first input focus #}
<twig:LiveUX:CaptchaWidget form="newsletter" mode="auto" />

{# Hidden widget that solves automatically on focus or submit #}
<twig:LiveUX:CaptchaWidget form="checkout" mode="invisible" />
```

---

## 8. CSS Frameworks, Skins, and Form Layouts

`captcha.css` uses scoped `.liveux-captcha*` classes and CSS custom properties (`--liveux-captcha-*`). It does not require Tailwind, Bootstrap, or any icon library (all icons are inline SVGs).

### Choosing a Skin

- `default`: Neutral slate palette that works in any plain HTML or CSS project.
- `shadcn`: Reads Tailwind v4 / Shadcn v2 CSS `<color>` variables (`--background`, `--muted`, `--muted-foreground`, `--accent`, `--input`, `--border`, `--foreground`, `--primary`, `--destructive`, `--radius`; bare HSL channel triplets from Tailwind v3 / Shadcn v1 are not valid CSS `<color>` values).
- `bootstrap`: Reads Bootstrap 5.3+ CSS variables (`--bs-body-bg`, `--bs-tertiary-bg`, `--bs-secondary-bg`, `--bs-border-color`, `--bs-body-color`, `--bs-secondary-color`, `--bs-primary-text-emphasis` / `--bs-primary`, `--bs-danger-text-emphasis` / `--bs-danger`, `--bs-border-radius`).
- `minimal`: Transparent background with subtle border and hover state.
- `unstyled`: Omits default `.liveux-captcha*` root classes so you can style the markup yourself (inner elements keep `.liveux-captcha__*` classes, and `captcha.css` still hides `.liveux-captcha__honeypot[hidden]`, `.liveux-captcha__message[hidden]`, `.liveux-captcha__icon[hidden]`, and `.liveux-captcha__hidden`).

### Dark Mode

When `theme="auto"` (default), dark colors activate automatically for:
- OS dark mode (`prefers-color-scheme: dark`)
- Tailwind / Shadcn dark mode (`.dark` class on `<html>`, `<body>`, or any ancestor container)
- Bootstrap 5.3+ dark mode (`data-bs-theme="dark"` on `<html>`, `<body>`, or any ancestor container)
- Generic dark theme (`data-theme="dark"` or `data-liveux-theme="dark"` on `<html>`, `<body>`, or any ancestor container; `.light`, `data-bs-theme="light"`, `data-theme="light"`, and `data-liveux-theme="light"` override dark ancestors)

You can also force a theme per widget with `theme="light"` or `theme="dark"`.

### Layout Examples

**Vertical Form (Tailwind / Shadcn):**

```twig
<div class="space-y-4">
    <div>...</div>
    <twig:LiveUX:CaptchaWidget form="login" skin="shadcn" />
    <button type="submit" class="w-full">Sign In</button>
</div>
```

**Horizontal Form (Bootstrap 5):**

```twig
<div class="row mb-3">
    <div class="col-sm-9 offset-sm-3">
        <twig:LiveUX:CaptchaWidget form="contact" skin="bootstrap" mode="compact" />
    </div>
</div>
```

**Customizing Colors with CSS Variables:**

```css
.liveux-captcha {
    --liveux-captcha-radius: 0.5rem;
    --liveux-captcha-accent: #0f766e;
    --liveux-captcha-border: #d1d5db;
}
```

---

## 9. Server-Side Verification

### Scenario A: Drop-in Symfony FormType (`CaptchaType`) — Zero Controller Code

When using Symfony Forms (`symfony/form`), add `CaptchaType::class` directly to your form builder. The bundle registers its Twig form theme (`@LiveUXCaptcha/form/captcha_widget.html.twig`) automatically and validates the CAPTCHA token and honeypot on `FormEvents::POST_SUBMIT`:

```php
use LiveUX\CaptchaBundle\Form\CaptchaType;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\FormBuilderInterface;

final class ContactType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('email', EmailType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'contact', // default: 'default'
                // Optional overrides (defaults: null -> inherit global liveux_captcha config; label/mapped/required/trim default to false):
                // 'mode' => 'compact',
                // 'skin' => 'bootstrap',
                // 'theme' => 'auto',
                // 'turnstile_size' => 'normal',
                // 'inline_challenge' => true,
                // 'locale' => 'en',
                // 'widget_class' => 'mt-3',
                // 'disabled' => false,
            ]);
    }
}
```

> Secondary submit buttons such as "Cancel", "Save Draft", or multi-step "Previous" buttons can skip client-side CAPTCHA submit interception by adding `formnovalidate` or `data-liveux-captcha-skip` (Symfony `FormFlow` `PreviousFlowType` and `ResetFlowType` buttons also skip server-side `CaptchaType` verification automatically).

Render it in Twig with standard `form_row()`:

```twig
{{ form_start(form) }}
    {{ form_row(form.email) }}
    {{ form_row(form.captcha) }}
    <button type="submit">Send</button>
{{ form_end(form) }}
```

If verification fails, `$form->isValid()` returns `false` and `form_errors(form.captcha)` displays the translated error message. No controller verification code is needed.

### Scenario B: Automatic Symfony `form_login` Protection

`login_routes` works for `form_login` and `json_login`. For `json_login`, send `_captcha_token` (and the honeypot field) in the JSON body.

You do not need to write any PHP code for Symfony `form_login` pages. Map the login route name (including localized routes such as `app_login.en` / `app_login.tr`) or `check_path` URL path (starting with `/`, such as `'/api/login_check'`) to a form code in `config/packages/liveux_captcha.yaml`:

```yaml
liveux_captcha:
    enabled_forms: ['user_login', 'admin_login']
    login_routes:
        app_login: user_login
        admin_login: admin_login
```

`LoginCaptchaSubscriber` listens to `CheckPassportEvent` with priority `2048` (before `UserProviderListener` and password checking). If verification fails, it throws `CustomUserMessageAuthenticationException`, which Symfony displays through `error.messageKey` on your login template.

### Scenario C: Manual Controller Verification (HTML Forms without FormType)

Inject `LiveUX\CaptchaBundle\Service\CaptchaVerifier` into your controller action and call `verifyRequest()` (handles array-injection safety and `cf-turnstile-response` fallback automatically):

```php
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

public function contact(Request $request, CaptchaVerifier $captchaVerifier): Response
{
    if ($request->isMethod('POST')) {
        $error = $captchaVerifier->verifyRequest($request, 'contact');

        if ($error !== null) {
            $this->addFlash('error', $error);

            return $this->redirectToRoute('app_contact');
        }

        // Process the valid form submission...
    }

    return $this->render('contact/index.html.twig');
}
```

`verifyRequest()` and `verify()` return `null` when verification succeeds, or a translated error string when it fails.

### Scenario D: Symfony UX LiveComponent and Turbo Compatibility

The Stimulus controller handles Turbo Drive (`turbo:before-cache` cleanup and `form.requestSubmit()`) and LiveComponent re-renders (`challengeValueChanged` automatically picks up new inline challenges after validation errors).

If you use `CaptchaType` in a form with `ComponentWithFormTrait`, the token is checked only when a `#[LiveAction]` submits the form. `ComponentWithFormTrait` submits the form on every plain re-render, and checking the single-use token there would use it up before the user saves. The form theme always names the hidden token input after the field (`contact[captcha]`); when the form is inside a LiveComponent (for example when the root form carries `data-model` from `ComponentWithFormTrait`), it also adds `data-model="norender|contact[captcha]"` so solving CAPTCHA updates the LiveComponent value store with zero extra AJAX re-render requests, and omits the unbound honeypot input so `<form data-model="*">` never raises `Invalid model name` errors. When a `#[LiveAction]` save fails for another reason (for example an invalid email), the token has already been used, so the widget resets itself and the user verifies again. The widget also resets after a successful save.

Alternatively, when rendering `<twig:LiveUX:CaptchaWidget />` directly inside a LiveComponent without `ComponentWithFormTrait`, add two writable `#[LiveProp]` fields and one error property to your LiveComponent:

```php
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\UX\LiveComponent\Attribute\LiveAction;
use Symfony\UX\LiveComponent\Attribute\LiveProp;
use Symfony\UX\LiveComponent\ComponentToolsTrait;

// Inside your LiveComponent class:
use ComponentToolsTrait;

public function __construct(
    private readonly RequestStack $requestStack,
) {
}

#[LiveProp(writable: true)]
public string $captchaToken = '';

#[LiveProp(writable: true)]
public string $hpWebsite = '';

#[LiveProp]
public ?string $captchaError = null;

#[LiveAction]
public function save(CaptchaVerifier $captchaVerifier): void
{
    $this->captchaError = null;

    $error = $captchaVerifier->verify(
        token: $this->captchaToken,
        formCode: 'register',
        clientIp: $this->requestStack->getCurrentRequest()?->getClientIp(),
        honeypotValue: $this->hpWebsite,
    );

    if ($error !== null) {
        $this->captchaError = $error;
        $this->captchaToken = '';
        $this->dispatchBrowserEvent('liveux:captcha:reset', ['form' => 'register']);

        return;
    }

    // Both ALTCHA and Cloudflare Turnstile tokens are single-use; also reset the widget if form validation fails later.
}
```

In your LiveComponent Twig template:

```twig
<twig:LiveUX:CaptchaWidget
    form="register"
    liveModel="captchaToken"
    honeypotLiveModel="hpWebsite"
/>

{% if this.captchaError %}
    <p class="text-danger">{{ this.captchaError }}</p>
{% endif %}
```

---

## 10. Loading Settings from a Database

By default, settings come from `config/packages/liveux_captcha.yaml` via `StaticCaptchaSettingsProvider`. If you want administrators to switch between Disabled, ALTCHA, and Turnstile from an admin panel without editing YAML files:

### Step 1: Implement `CaptchaSettingsProviderInterface`

```php
<?php

declare(strict_types=1);

namespace App\Security\Captcha;

use App\Repository\SiteSettingsRepository;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;

final class DatabaseCaptchaSettingsProvider implements CaptchaSettingsProviderInterface
{
    private ?CaptchaSettings $cache = null;

    public function __construct(
        private readonly SiteSettingsRepository $repository,
    ) {
    }

    public function getSettings(): CaptchaSettings
    {
        if ($this->cache !== null) {
            return $this->cache;
        }

        $row = $this->repository->findDefault();
        if ($row === null) {
            return $this->cache = new CaptchaSettings();
        }

        $this->cache = new CaptchaSettings(
            provider: CaptchaProvider::tryFrom($row->getCaptchaProvider()) ?? CaptchaProvider::DISABLED,
            turnstileSiteKey: $row->getTurnstileSiteKey(),
            turnstileSecretKey: $row->getTurnstileSecretKey(),
            altchaDifficulty: $row->getAltchaDifficulty(),
            enabledForms: $row->getEnabledCaptchaForms() ?? [],
            honeypotEnabled: $row->isHoneypotEnabled(),
        );

        return $this->cache;
    }

    public function clearCache(): void
    {
        $this->cache = null;
    }
}
```

### Step 2: Register the provider in `config/packages/liveux_captcha.yaml`

```yaml
liveux_captcha:
    settings_provider: App\Security\Captcha\DatabaseCaptchaSettingsProvider
```

After updating settings in your admin controller, call `$settingsProvider->clearCache()` so the same request reads the updated values. Store `turnstileSecretKey` encrypted at rest in the database (for example with AES-256-GCM) and render the secret field as write-only in admin forms.

### Content Security Policy (CSP) and Trusted Types

If your application enforces a strict Content Security Policy or Trusted Types:

- **ALTCHA (Self-Hosted):** Allow `worker-src 'self' blob:` for off-main-thread Web Worker Proof-of-Work (if `blob:` is omitted, the controller falls back automatically to main-thread solving), `style-src 'self'` (no `'unsafe-inline'` required), and `connect-src 'self'` when using `/_captcha/altcha-challenge`.
- **Cloudflare Turnstile:** Allow `script-src 'self' https://challenges.cloudflare.com` (or `'nonce-<NONCE>'` — the controller inherits the nonce from an existing `<script nonce="...">` or `<meta name="csp-nonce" content="...">`) and `frame-src https://challenges.cloudflare.com`.
- **Trusted Types (`require-trusted-types-for 'script'`):** Add `liveux-captcha` to your `trusted-types` directive (`trusted-types liveux-captcha ...`) so the controller can create script URLs for Turnstile and ALTCHA Blob Workers.

---

## 11. CLI Diagnostics, Twig Helpers, and Web Profiler

### Doctor Command

Inspect your active/effective provider, lockout safety, routes, and run a live ALTCHA Proof-of-Work + replay self-test:

```bash
php bin/console liveux:captcha:doctor
php bin/console liveux:captcha:doctor --skip-self-test
```

### Twig Helper Functions

```twig
{% if liveux_captcha_enabled('contact') %}
    <div class="my-captcha-box">
        <twig:LiveUX:CaptchaWidget form="contact" />
    </div>
{% endif %}

{# Effective provider string: 'disabled' | 'altcha' | 'turnstile' #}
{{ liveux_captcha_provider() }}
```

### LiveUX Web Profiler Hub

When `symfony/web-profiler-bundle` is installed, the bundle automatically registers a **Captcha** panel inside the shared **LiveUX** Web Profiler Hub (with zero production overhead). It displays effective vs. configured provider, lockout fallback warnings, protected forms, and per-request verification results with timings.

### Cloudflare Turnstile Testing Keys (Localhost & CI)

Cloudflare provides official dummy keys that work on `localhost`, `127.0.0.1`, and any development domain without a Cloudflare account:

| Test Sitekey | Behavior | Widget Type |
| :--- | :--- | :--- |
| `1x00000000000000000000AA` | Always passes | Visible |
| `2x00000000000000000000AB` | Always fails | Visible |
| `1x00000000000000000000BB` | Always passes | Invisible |
| `2x00000000000000000000BB` | Always fails | Invisible |
| `3x00000000000000000000FF` | Forces interactive challenge | Visible |

| Test Secret Key | Behavior |
| :--- | :--- |
| `1x0000000000000000000000000000000AA` | Always passes validation (`success: true`) |
| `2x0000000000000000000000000000000AA` | Always fails validation (`success: false`) |
| `3x0000000000000000000000000000000AA` | Returns "token already spent" error |

Example `.env.local` for local Turnstile testing:

```dotenv
TURNSTILE_SITE_KEY=1x00000000000000000000AA
TURNSTILE_SECRET_KEY=1x0000000000000000000000000000000AA
```

---

## 12. Translations and Custom Messages

The bundle ships with English (`en`) and Turkish (`tr`) translation catalogs under the `LiveUXCaptchaBundle` domain:

- `translations/LiveUXCaptchaBundle.en.yaml`
- `translations/LiveUXCaptchaBundle.tr.yaml`

To customize any label or error message in your application, create `translations/LiveUXCaptchaBundle.en.yaml` (or another locale) in your project and override only the keys you want to change:

```yaml
widget:
    altcha:
        label_idle: 'Verify you are human'
        status_idle: 'Click to start check'
error:
    token_missing: 'Please complete the bot check before submitting.'
```

---

## 13. Troubleshooting

**The widget does not appear on the page.**
- Check that `provider` is set to `altcha` or `turnstile` (not `disabled`).
- Check that the `form` prop value is listed in `enabled_forms` (or use `enabled_forms: ['*']`).
- If using `turnstile`, verify that both `site_key` and `secret_key` are non-empty. Missing keys trigger automatic lockout protection and set the effective provider to `disabled`.

**Clicking ALTCHA shows a connection error.**
- Open the browser Network tab and inspect `GET /_captcha/altcha-challenge`.
- If it returns `404`, confirm `config/routes/liveux_captcha.yaml` is created.
- If it returns `302` (redirect to login) or `401`/`403`, add `pattern: ^/_captcha/` with `security: false` or `PUBLIC_ACCESS` in `config/packages/security.yaml`.
- If it returns `429`, the configured rate limiter was exceeded.

**The widget renders without styling.**
- Confirm `@liveux/captcha-bundle` is enabled with `autoimport` in `assets/controllers.json` (or listed in `importmap.php` and imported in `assets/app.js`).
- Run `php bin/console debug:asset-map @liveux/captcha-bundle` (AssetMapper) or rebuild your bundle (`npm run build` for Webpack Encore) to verify both the JS controller and CSS file are loaded.

**ALTCHA works on `https://` and `localhost`, what about plain `http://192.168.x.x`?**
- Web Crypto API (`crypto.subtle`) is only available in secure contexts. The Stimulus controller includes a built-in pure-JS SHA-256 fallback, so ALTCHA continues working on local network HTTP addresses.

**Submitting a LiveComponent form twice returns "invalid or expired".**
- Both ALTCHA and Cloudflare Turnstile tokens are single-use to block replay attacks. Always clear `$this->captchaToken = ''` and call `$this->dispatchBrowserEvent('liveux:captcha:reset', ['form' => 'register'])` (or omit the payload to reset all CAPTCHA widgets on the page) when form validation fails.

---

## License

MIT
