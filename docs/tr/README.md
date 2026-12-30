<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/banner-light.png">
    <img alt="LiveUX CaptchaBundle — Symfony UX için Hibrit CAPTCHA (ALTCHA, Cloudflare Turnstile & Honeypot)" src="https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/banner-light.png" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://liveux.github.io/CaptchaBundle/"><img src="https://img.shields.io/badge/Playground-Canl%C4%B1_Demo-2563EB?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Canlı İnteraktif Demo"></a>
  <a href="https://packagist.org/packages/liveux/captcha-bundle"><img src="https://img.shields.io/packagist/v/liveux/captcha-bundle?style=for-the-badge&logo=packagist&logoColor=white&label=Packagist&color=F28D1A" alt="Packagist Sürümü"></a>
  <a href="https://github.com/LiveUX/CaptchaBundle/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/LiveUX/CaptchaBundle/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Durumu"></a>
  <a href="../../README.md"><img src="https://img.shields.io/badge/Docs-English-0EA5E9?style=for-the-badge&logo=readthedocs&logoColor=white" alt="English Documentation"></a>
  <a href="https://symfony.com"><img src="https://img.shields.io/badge/Symfony-6.4%20|%207.4%20|%208.1%2B-000000?style=for-the-badge&logo=symfony" alt="Symfony 6.4 | 7.4 | 8.1+"></a>
  <a href="https://www.php.net"><img src="https://img.shields.io/badge/PHP-8.3%2B-777BB4?style=for-the-badge&logo=php&logoColor=white" alt="PHP 8.3+"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge" alt="MIT Lisansı"></a>
</p>

# LiveUX CaptchaBundle

**Diller:** [English](../../README.md) | Türkçe

`LiveUX\CaptchaBundle`, Symfony 6.4, 7.4 ve 8.1+ projelerine tek bir merkezden bot koruması ekler. Tek bir Twig bileşeni, tek bir Symfony FormType (`CaptchaType`), tek bir Stimulus controller, framework'ten bağımsız CSS ve tek bir sunucu doğrulayıcısı üzerinden üç farklı çalışma modunu yönetmenizi sağlar.

![LiveUX CaptchaBundle Light Mode Showcase](https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/showcase-light.png)

![LiveUX CaptchaBundle Dark Mode Showcase](https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/showcase-dark.png)

![LiveUX CaptchaBundle Cloudflare Turnstile Showcase](https://raw.githubusercontent.com/LiveUX/CaptchaBundle/main/docs/images/showcase-turnstile.png)

---

## İçindekiler

1. [Temel Kavramlar (Hiç Bilmeyenler İçin)](#1-temel-kavramlar-hiç-bilmeyenler-için)
2. [Gereksinimler](#2-gereksinimler)
3. [Adım Adım Kurulum](#3-adım-adım-kurulum)
4. [Tüm Yapılandırma Seçenekleri](#4-tüm-yapılandırma-seçenekleri)
5. [Ön Yüz Kurulumu (AssetMapper ve Webpack Encore)](#5-ön-yüz-kurulumu-assetmapper-ve-webpack-encore)
6. [Twig Bileşeni Kullanımı](#6-twig-bileşeni-kullanımı)
7. [ALTCHA Görünüm ve Davranış Modları](#7-altcha-görünüm-ve-davranış-modları)
8. [Bootstrap, Tailwind, Shadcn ve Form Düzenleri](#8-bootstrap-tailwind-shadcn-ve-form-düzenleri)
9. [Sunucu Tarafı Doğrulama (4 Senaryo)](#9-sunucu-tarafı-doğrulama-4-senaryo)
10. [Ayarları Veritabanından / Yönetim Panelinden Okuma](#10-ayarları-veritabanından--yönetim-panelinden-okuma)
11. [CLI Teşhis Komutu, Twig Yardımcıları ve Web Profiler](#11-cli-teşhis-komutu-twig-yardımcıları-ve-web-profiler)
12. [Dil Desteği ve Metinleri Özelleştirme](#12-dil-desteği-ve-metinleri-özelleştirme)
13. [Sorun Giderme ve Sık Sorulan Sorular](#13-sorun-giderme-ve-sık-sorulan-sorular)

---

## 1. Temel Kavramlar (Hiç Bilmeyenler İçin)

Otomatik yazılımlar (botlar) giriş, üyelik, şifre sıfırlama ve iletişim formlarını saniyede yüzlerce kez göndererek spam üretir veya şifre denemesi yapar. Bu paket formlarınızı iki katmanla korur:

1. **Honeypot (Görünmez Bot Tuzağı):** `aria-hidden="true"` ve HTML `hidden` (`captcha.css` içinde `display: none !important`) ile gizlenmiş bir metin alanıdır (`_hp_website`). Gerçek kullanıcılar bu alanı hiç görmez ve boş bırakır. Basit botlar formdaki her alanı otomatik doldurduğu için bu alan dolu gelirse istek anında reddedilir.
2. **Hibrit CAPTCHA Sağlayıcısı:** Projenizin ihtiyacına göre üç moddan birini seçebilirsiniz (isterseniz yönetim panelinden tek tıkla değiştirebilirsiniz):

| Sağlayıcı | Değer | Dış API Anahtarı Gerekir mi? | Nasıl Çalışır? |
| :--- | :--- | :---: | :--- |
| **Kapalı** | `disabled` | Hayır | CAPTCHA kontrolünü atlar. Honeypot isteğe bağlı olarak aktif kalabilir. |
| **ALTCHA (Yerel)** | `altcha` | Hayır | Sunucunuz HMAC-SHA256 ile imzalı küçük bir SHA-256 matematik bulmacası üretir. Kullanıcının tarayıcısı bunu ~50-300 ms içinde çözer ve sonucu gönderir. Çözülen her imza önbelleğe kaydedilir ve ikinci kez kullanılamaz (tekrar saldırısı / replay koruması). |
| **Cloudflare Turnstile** | `turnstile` | Evet (ücretsiz Cloudflare anahtarları) | Tarayıcıda Cloudflare widget'ını gösterir, dönen token'ı sunucudan Cloudflare `siteverify` servisine doğrulatarak onaylar. |

### Kilitleme Koruması (Lockout Protection)

Eğer sağlayıcı olarak `turnstile` seçilmiş ancak `site_key` veya `secret_key` alanlarından biri boş bırakılmışsa paket otomatik olarak `disabled` moduna düşer. Böylece eksik anahtar yüzünden yöneticilerin veya üyelerin giriş ekranında kilitli kalması engellenir.

---

## 2. Gereksinimler

- PHP 8.3 veya üzeri
- Symfony 6.4, 7.4 veya 8.1+
- `symfony/twig-bundle`, `symfony/ux-twig-component`, `symfony/stimulus-bundle`
- İsteğe bağlı (önerilen) paketler:
  - `ext-intl`: Uluslararası alan adları (IDN) için Turnstile `allowed_hostnames` doğrulaması ve punycode dönüşümü için
  - `symfony/asset-mapper`: Build aracı (Webpack/Vite) olmadan JS ve CSS yüklemek için
  - `symfony/clock`: Deterministik ALTCHA süre sonu kontrolü ve testler için
  - `symfony/console`: `liveux:captcha:doctor` tanılama komutu için
  - `symfony/form`: `CaptchaType` Symfony FormType kullanımı için
  - `symfony/http-client`: Cloudflare Turnstile sunucu doğrulaması için
  - `symfony/lock`: Eşzamanlı isteklerde atomik tek kullanımlık ALTCHA replay kilidi için
  - `symfony/rate-limiter`: ALTCHA challenge ucuna gelen istekleri sınırlandırmak için
  - `symfony/security-http`: Symfony `form_login` ekranlarını otomatik korumak için
  - `symfony/translation`: İngilizce / Türkçe arayüz ve hata metinleri için
  - `symfony/ux-live-component`: Tek kullanımlık CAPTCHA sıfırlamalı reaktif LiveComponent formları için
  - `symfony/web-profiler-bundle`: Debug Toolbar ve LiveUX Profiler Hub paneli için
  - `symfony/webpack-encore-bundle`: AssetMapper yerine Webpack Encore ile derleme için

---

## 3. Adım Adım Kurulum

### Adım 1: Bundle'ı projeye tanıtın

`config/bundles.php` dosyasına aşağıdaki satırı ekleyin:

```php
<?php

return [
    // ...
    LiveUX\CaptchaBundle\CaptchaBundle::class => ['all' => true],
];
```

### Adım 2: (Opsiyonel) ALTCHA challenge rotasını ekleyin

Varsayılan olarak (`altcha.inline_challenge: true`) paket, imzalı ALTCHA bulmacasını doğrudan HTML bileşeninin içine gömer. Bu sayede doğrulama **sunucuya ek HTTP isteği atmadan** ve herhangi bir rota/firewall ayarı gerekmeden herkeste çalışır.

LiveComponent sıfırlamalarında (`reset`), 10 dakikadan uzun açık kalan sekmelerde veya tam sayfa HTTP önbellekli (Varnish/CDN) sayfalarda (`inline_challenge: false`) taze bulmaca çekebilmek için `config/routes/liveux_captcha.yaml` dosyasını ekleyebilirsiniz:

```yaml
liveux_captcha:
    resource: '@CaptchaBundle/config/routes.php'
    prefix: /_captcha
```

Bu ayar uygulamaya `GET /_captcha/altcha-challenge` (rota adı: `liveux_captcha_altcha_challenge`) adresini ekler.

### Adım 3: Güvenlik (Firewall) izinlerini tanımlayın

Projenizde giriş yapmamış kullanıcıları yönlendiren bir güvenlik kuralı varsa `/_captcha/` yolunun herkese açık olması gerekir. `config/packages/security.yaml` dosyanıza ekleyin:

```yaml
security:
    firewalls:
        captcha:
            pattern: ^/_captcha/
            security: false
        # ... diğer firewall tanımları

    access_control:
        - { path: ^/_captcha/, roles: PUBLIC_ACCESS }
```

### Adım 4: (Önerilen) ALTCHA challenge hız sınırını (Rate Limiter) ekleyin

Botların `/_captcha/altcha-challenge` ucunu suistimal etmesini engellemek için `config/packages/rate_limiter.yaml` dosyasına ekleyin:

```yaml
# Symfony 8.2+ projelerinde rate_limiter: doğrudan kök anahtar olarak da tanımlanabilir (framework: olmadan).
framework:
    rate_limiter:
        captcha_challenge:
            policy: 'sliding_window'
            limit: 60
            interval: '1 minute'
```

Ardından `config/packages/liveux_captcha.yaml` içinde `rate_limiter: limiter.captcha_challenge` olarak belirtin.

---

## 4. Tüm Yapılandırma Seçenekleri

`config/packages/liveux_captcha.yaml` dosyasını oluşturun:

```yaml
liveux_captcha:
    # Aktif sağlayıcı: disabled (varsayılan) | altcha | turnstile
    provider: altcha

    # Opsiyonel: Veritabanından ayar okumak için CaptchaSettingsProviderInterface servis kimliği
    settings_provider: null

    # Tek kullanımlık ALTCHA imzalarının saklanacağı önbellek havuzu
    cache_pool: cache.app

    # Opsiyonel: Eşzamanlı ALTCHA tekrar saldırısı (race condition) kilidi için Symfony LockFactory
    lock_factory: lock.default.factory

    # Opsiyonel: /_captcha/altcha-challenge için Symfony RateLimiterFactory servisi (önce Adım 4'ü tamamlayın)
    # rate_limiter: limiter.captcha_challenge

    # Görünmez honeypot alanı aktif olsun mu?
    honeypot_enabled: true

    # Widget'ın form içinde göndereceği gizli alan adları
    token_field: _captcha_token
    honeypot_field: _hp_website

    # CAPTCHA'nın çalışacağı form kodları (varsayılan: []).
    # Tüm formlarda açmak için ['*'], hepsinde kapatmak için [] yazabilirsiniz.
    enabled_forms:
        - login
        - register
        - forgot_password
        - contact

    # Symfony form_login rotalarında veya check_path URL yollarında otomatik doğrulama (varsayılan: [])
    login_routes:
        app_login: login

    # <twig:LiveUX:CaptchaWidget /> varsayılan görünüm ve davranış ayarları
    widget:
        mode: checkbox         # checkbox | compact | auto | invisible
        skin: default          # default | shadcn | bootstrap | minimal | unstyled
        theme: auto            # auto | light | dark
        turnstile_size: normal # normal | compact | flexible

    # ALTCHA Proof-of-Work ayarları
    altcha:
        difficulty: 20000      # 5000 (hızlı ~50ms) ile 200000 (yüksek ~1sn) arası
        ttl: 600               # Bulmaca geçerlilik süresi (saniye, 60..3600)
        hmac_namespace: liveux_captcha_altcha_hmac_v1
        inline_challenge: true # İmzalı bulmacayı HTML'e göm (ek HTTP isteği yok)

    # Cloudflare Turnstile ayarları
    turnstile:
        site_key: '%env(default::TURNSTILE_SITE_KEY)%'     # varsayılan: null
        secret_key: '%env(default::TURNSTILE_SECRET_KEY)%' # varsayılan: null
        timeout: 5.0           # HTTP zaman aşımı (saniye, 1.0..30.0)
        allowed_hostnames: []  # Yalnızca çıplak alan adları (şema, port veya joker karakter olmadan; Cloudflare test anahtarlarında [] bırakın)
        enforce_action: false  # Form koduyla eşleşen action eksikse reddet (Cloudflare test anahtarlarında false bırakın)
```

> **Üretim Ortamı Güvenlik Notları:**
> - **`APP_SECRET` (`kernel.secret`):** `AltchaService`, HMAC-SHA256 imzalama anahtarını `%kernel.secret%` üzerinden HKDF ile türetir. `APP_SECRET` için en az 16 rastgele bayt (32 onaltılık karakter) kullanın (`php bin/console liveux:captcha:doctor` zayıf veya varsayılan sırları raporlar).
> - **Ters Vekil Sunucular (`framework.trusted_proxies`):** Bulmaca oran sınırlaması ve Turnstile `remoteip` doğrulaması `$request->getClientIp()` değerini okur. Cloudflare, Nginx veya yük dengeleyici arkasında tüm ziyaretçilerin aynı vekil IP kovasını paylaşmaması için `framework.trusted_proxies` ayarını yapılandırın.

### `enabled_forms` Nasıl Çalışır?

Uygulamanızdaki her forma kısa bir **form kodu** verirsiniz (örneğin `login`, `register`, `contact`). Bu kodu hem Twig bileşenine (`<twig:LiveUX:CaptchaWidget form="contact" />`) hem de sunucu doğrulamasına (`formCode: 'contact'`) yazarsınız.

- `enabled_forms` listesinde `'contact'` varsa o formda CAPTCHA gösterilir ve doğrulanır.
- `enabled_forms` içinde `'*'` varsa her formda aktif olur.
- `enabled_forms` boşsa (`[]`) hiçbir formda CAPTCHA sorulmaz (honeypot açıksa honeypot çalışmaya devam eder).

---

## 5. Ön Yüz Kurulumu (AssetMapper ve Webpack Encore)

`LiveUX\CaptchaBundle`, standart Symfony UX [`assets/package.json`](../../assets/package.json) dosyasıyla gelir ve hem **Symfony AssetMapper** (Symfony 6.4, 7.4, 8.1+) hem de **Webpack Encore** (`@symfony/stimulus-bridge`) ile kutudan çıktığı gibi çalışır. `"fetch": "lazy"` ve `"webpackMode": "lazy"` tanımlı olduğu için CAPTCHA bileşeni bulunmayan sayfalarda tarayıcı **0 KB** CAPTCHA JS/CSS indirir.

Tembel CSS yüklemesi sırasında ham/stilsiz HTML görüntüsünün (FOUC) anlık yanıp sönmesini önlemek için `captcha_widget.html.twig`, stilli temalarda (`default`, `shadcn`, `bootstrap`, `minimal`) `.liveux-captcha__body` sarmalayıcısına `hidden="until-found"` özniteliği ekler. `captcha.css` yüklendiği anda stil dosyası widget'ı doğrudan stilli hâliyle gösterir (Tailwind CSS v4 `@layer base` dâhil) ve Stimulus controller `hidden` özniteliğini temizler. Giriş sayfası gibi ekranın ilk görünümündeki formlarda yerleşim kaymasını (CLS) da sıfırlamak isterseniz `assets/app.js` dosyasının üstüne statik `import '@liveux/captcha-bundle/styles/captcha.css';` satırını ekleyerek stilin doğrudan `<head>` içinde yüklenmesini sağlayabilirsiniz.

### Seçenek A: Symfony AssetMapper + `assets/controllers.json` (Önerilen)

`assets/controllers.json` dosyasına `@liveux/captcha-bundle` kaydını ekleyin:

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

### Seçenek B: Symfony AssetMapper + `importmap.php` ve `assets/app.js`

Stimulus controller'larını doğrudan `assets/app.js` içinde yönetmeyi tercih ediyorsanız `importmap.php` içine iki satır ekleyin:

```php
return [
    // ...
    '@liveux/captcha-bundle/styles/captcha.css' => ['path' => '@liveux/captcha-bundle/styles/captcha.css', 'type' => 'css'],
    '@liveux/captcha-bundle/controllers/captcha_controller.js' => ['path' => '@liveux/captcha-bundle/controllers/captcha_controller.js'],
];
```

Ardından `assets/app.js` içinde tembel yükleme (lazy-load) tanımlayın:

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

### Seçenek C: Webpack Encore + `@symfony/stimulus-bridge` (`controllers.json`)

1. Proje kök dizinindeki `package.json` dosyasına `@liveux/captcha-bundle` yolunu ekleyip `npm install` (veya `yarn install` / `pnpm install`) çalıştırın:

```json
{
    "devDependencies": {
        "@liveux/captcha-bundle": "file:vendor/liveux/captcha-bundle/assets"
    }
}
```

2. `assets/controllers.json` içine yukarıdaki Seçenek A ile aynı JSON bloğunu ekleyin ve derleyin (`npm run dev` veya `npm run build`). Webpack Encore controller'ı otomatik olarak ayrı bir lazy chunk'a böler ve `captcha.css` stilini çıkarır.

### Seçenek D: Webpack Encore / Vite Manuel Kayıt

`assets/controllers.json` kullanmıyorsanız `package.json` bağlantısını ekledikten sonra `assets/bootstrap.js` veya `assets/app.js` içinde doğrudan kaydedin:

```js
import CaptchaController from '@liveux/captcha-bundle';
import '@liveux/captcha-bundle/styles/captcha.css';

app.register('liveux--captcha', CaptchaController);
```

---

## 6. Twig Bileşeni Kullanımı

Herhangi bir `<form>` etiketinin içine `<twig:LiveUX:CaptchaWidget />` eklemeniz yeterlidir:

```twig
<form method="post" action="{{ path('app_contact') }}">
    <input type="email" name="email" required />
    <textarea name="message" required></textarea>

    <twig:LiveUX:CaptchaWidget form="contact" />

    <button type="submit">Gönder</button>
</form>
```

### Tüm Bileşen Özellikleri (Props)

| Özellik | Tip | Varsayılan | Açıklama |
| :--- | :--- | :--- | :--- |
| `form` | `string` | `''` (zorunlu) | `enabled_forms` listesinde kontrol edilecek form kodu. |
| `mode` | `string\|null` | `widget.mode` (`checkbox`) | Widget modu: `checkbox`, `compact`, `auto` veya `invisible` (Turnstile için `interaction-only` uygular). |
| `skin` | `string\|null` | `widget.skin` (`default`) | Görünüm teması: `default`, `shadcn`, `bootstrap`, `minimal` veya `unstyled`. |
| `theme` | `string\|null` | `widget.theme` (`auto`) | Renk şeması: `auto`, `light` veya `dark`. |
| `turnstileSize` | `string\|null` | `widget.turnstile_size` (`normal`) | Turnstile boyutu: `normal`, `compact` veya `flexible`. |
| `inlineChallenge` | `bool\|null` | `altcha.inline_challenge` (`true`) | ALTCHA bulmacasını HTML'e gömer (HTTP önbellekli sayfalarda `false` yapın). |
| `locale` | `string\|null` | Mevcut istek dili | Widget çevirileri ve Cloudflare Turnstile için kullanılacak dil kodu (ör. `tr`, `en` veya Turnstile için `auto`). |
| `class` | `string` | `''` | En dıştaki kapsayıcı `<div>` elemanına eklenecek ek CSS sınıfları. |
| `tokenName` | `string\|null` | `null` | Gizli token `<input name="...">` adını geçersiz kılar (`CaptchaType` tarafından kullanılır). |
| `formAttr` | `string\|null` | `null` | Gizli token ve honeypot alanlarını form dışındaki bir `<form id="...">` elemanına bağlar (Symfony Form `attr['form']` kullanıldığında otomatik atanır). |
| `renderHoneypot` | `bool` | `true` | `honeypot_enabled` aktifken gizli honeypot alanını basar (`liveModel` verilip `honeypotLiveModel` verilmediğinde gizlenir). |
| `liveModel` | `string\|null` | `null` | LiveComponent içindeki token `LiveProp` adı. |
| `honeypotLiveModel` | `string\|null` | `null` | LiveComponent içindeki honeypot `LiveProp` adı. |
| `resetToken` | `bool` | `false` | Harcanmış token sonrası Stimulus kontrolcüsünü sıfırlamak için taze `resetNonce` üretir. |
| `serverError` | `string\|null` | `null` | LiveComponent yeniden render'larında bileşen içinde görünür tutulacak sunucu hata metni. |
| `ariaLabelledby` | `string\|null` | `null` | Widget grubunu (`role="group"`) etiketleyen eleman ID listesi. `CaptchaType` etiket bastığında otomatik atanır. |
| `ariaDescribedby` | `string\|null` | `null` | Widget grubunu (`role="group"`) açıklayan eleman ID listesi (örneğin Symfony Form `help` ve doğrulama hata elemanları). |

---

## 7. ALTCHA Görünüm ve Davranış Modları

ALTCHA dört farklı modda kullanılabilir (`liveux_captcha.yaml` içinden genel olarak veya tek tek formlarda `mode` prop'uyla):

1. **`checkbox` (Varsayılan):** Klasik "Robot değilim" kutusu, alt açıklama metni ve sağda ALTCHA rozeti. Kullanıcı tek tıkla doğrular.
2. **`compact` (Kompakt / Tek Satır):** Alt açıklama gizlenir, yükseklik daralır. Yatay (horizontal) formlar, modal pencereler ve dar giriş kartları için idealdir.
3. **`auto` (Otomatik Çözüm):** Kullanıcı formdaki ilk alana tıkladığında (`focusin`) arka planda otomatik olarak PoW çözmeye başlar ve tıklama gerektirmeden "Doğrulandı" durumuna geçer.
4. **`invisible` (Görünmez):** Hata oluşmadığı sürece ekranda görünmez. Form alanına odaklanıldığında (`focusin`) arka planda çözer; kullanıcı çözüm bitmeden "Gönder" butonuna basarsa gönderimi kısa süreliğine durdurur, çözümü tamamlayıp token'ı yazar ve formu otomatik olarak gönderir.

```twig
{# İnce tek satır görünüm #}
<twig:LiveUX:CaptchaWidget form="login" mode="compact" />

{# Form alanına odaklanınca otomatik çözüm #}
<twig:LiveUX:CaptchaWidget form="newsletter" mode="auto" />

{# Ekranda gizli, gönderimde otomatik tamamlanan mod #}
<twig:LiveUX:CaptchaWidget form="checkout" mode="invisible" />
```

---

## 8. Bootstrap, Tailwind, Shadcn ve Form Düzenleri

`captcha.css` dosyası tamamen izole `.liveux-captcha*` sınıfları ve CSS değişkenleri kullanır. Tailwind, Bootstrap veya herhangi bir ikon paketine (`ux-icons`, FontAwesome vb.) bağımlı değildir; tüm ikonlar dahili inline SVG'dir.

### Tema (`skin`) Seçimi

- `default`: Saf HTML/CSS veya herhangi bir CSS framework'ü ile uyumlu nötr tasarım.
- `shadcn`: Tailwind v4 / Shadcn v2 CSS `<color>` değişkenlerini (`--background`, `--muted`, `--muted-foreground`, `--accent`, `--input`, `--border`, `--foreground`, `--primary`, `--destructive`, `--radius`) okur (Tailwind v3 / Shadcn v1 yalın HSL kanal üçlüleri geçerli CSS `<color>` değeri değildir).
- `bootstrap`: Bootstrap 5.3+ CSS değişkenlerini (`--bs-body-bg`, `--bs-tertiary-bg`, `--bs-secondary-bg`, `--bs-border-color`, `--bs-body-color`, `--bs-secondary-color`, `--bs-primary-text-emphasis` / `--bs-primary`, `--bs-danger-text-emphasis` / `--bs-danger`, `--bs-border-radius`) otomatik okur.
- `minimal`: Şeffaf arka planlı sade görünüm.
- `unstyled`: Varsayılan `.liveux-captcha*` kök sınıflarını kapatır; kendi CSS'inizi sıfırdan yazmak istediğinizde kullanılır (iç öğeler `.liveux-captcha__*` sınıflarını korur; `captcha.css` yalnızca `.liveux-captcha__honeypot[hidden]`, `.liveux-captcha__message[hidden]`, `.liveux-captcha__icon[hidden]` ve `.liveux-captcha__hidden` öğelerini gizli tutar).

### Koyu Tema (Dark Mode)

`theme="auto"` (varsayılan) ayarında koyu renkler şu durumlarda otomatik devreye girer:
- İşletim sistemi koyu tema (`prefers-color-scheme: dark`)
- Tailwind / Shadcn (`.dark` sınıfı; `<html>`, `<body>` veya herhangi bir üst kapsayıcıda)
- Bootstrap 5.3+ (`data-bs-theme="dark"`; `<html>`, `<body>` veya herhangi bir üst kapsayıcıda)
- Genel tema niteliği (`data-theme="dark"` veya `data-liveux-theme="dark"`; `.light`, `data-bs-theme="light"`, `data-theme="light"` ve `data-liveux-theme="light"` üstteki koyu kapsayıcıları açık temaya çevirir)

İsterseniz tek bir bileşende `theme="light"` veya `theme="dark"` diyerek sabit tema verebilirsiniz.

### Form Düzeni Örnekleri

**Dikey Form (Tailwind / Shadcn):**

```twig
<div class="space-y-4">
    <div>...</div>
    <twig:LiveUX:CaptchaWidget form="login" skin="shadcn" />
    <button type="submit" class="w-full">Giriş Yap</button>
</div>
```

**Yatay Form (Bootstrap 5):**

```twig
<div class="row mb-3">
    <div class="col-sm-9 offset-sm-3">
        <twig:LiveUX:CaptchaWidget form="contact" skin="bootstrap" mode="compact" />
    </div>
</div>
```

**CSS Değişkenleriyle Renk Özelleştirme:**

```css
.liveux-captcha {
    --liveux-captcha-radius: 0.5rem;
    --liveux-captcha-accent: #0f766e;
    --liveux-captcha-border: #d1d5db;
}
```

---

## 9. Sunucu Tarafı Doğrulama (4 Senaryo)

### Senaryo A: Hazır Symfony FormType (`CaptchaType`) — Controller Kodu Yazmadan

Symfony Form (`symfony/form`) kullanan projelerde doğrudan `CaptchaType::class` alanını ekleyebilirsiniz. Bundle kendi Twig form temasını (`@LiveUXCaptcha/form/captcha_widget.html.twig`) otomatik kaydeder ve `FormEvents::POST_SUBMIT` sırasında CAPTCHA + Honeypot doğrulamasını otomatik yapar:

```php
use LiveUX\CaptchaBundle\Form\CaptchaType;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\FormBuilderInterface;

final class IletisimType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('email', EmailType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'contact', // varsayılan: 'default'
                // Opsiyonel geçersiz kılmalar (varsayılanlar: null -> genel liveux_captcha ayarlarını miras alır; label/mapped/required/trim varsayılan olarak false):
                // 'mode' => 'compact',
                // 'skin' => 'bootstrap',
                // 'theme' => 'auto',
                // 'turnstile_size' => 'normal',
                // 'inline_challenge' => true,
                // 'locale' => 'tr',
                // 'widget_class' => 'mt-3',
                // 'disabled' => false,
            ]);
    }
}
```

> "İptal", "Taslak Kaydet" veya çok adımlı formlardaki "Geri" gibi ikincil gönderim butonlarında istemci tarafı CAPTCHA engelini atlamak için butona `formnovalidate` veya `data-liveux-captcha-skip` ekleyebilirsiniz (Symfony `FormFlow` `PreviousFlowType` ve `ResetFlowType` butonları sunucu tarafı `CaptchaType` doğrulamasını da otomatik atlar).

Twig şablonunda standart `form_row()` yeterlidir:

```twig
{{ form_start(form) }}
    {{ form_row(form.email) }}
    {{ form_row(form.captcha) }}
    <button type="submit">Gönder</button>
{{ form_end(form) }}
```

Doğrulama başarısız olursa `$form->isValid()` otomatik `false` döner ve `form_errors(form.captcha)` çevrilmiş hata mesajını gösterir. Controller tarafında ek doğrulama kodu yazmanıza gerek kalmaz.

### Senaryo B: Symfony `form_login` Ekranlarında Otomatik Doğrulama

`login_routes` hem `form_login` hem `json_login` ile çalışır. `json_login` kullanıyorsanız `_captcha_token` alanını (ve honeypot alanını) JSON gövdesinde gönderin.

Symfony `form_login` kullanan giriş ekranlarında hiç PHP kodu yazmanıza gerek yoktur. `config/packages/liveux_captcha.yaml` içinde giriş rotanızı (`app_login.tr` / `app_login.en` gibi yerelleştirilmiş rotalar dahil) veya `/` ile başlayan `check_path` URL yolunuzu (ör. `'/api/login_check'`) form koduna bağlayın:

```yaml
liveux_captcha:
    enabled_forms: ['uye_giris', 'panel_giris']
    login_routes:
        site_uyelik_giris: uye_giris
        panel_login: panel_giris
```

`LoginCaptchaSubscriber`, `CheckPassportEvent` olayını `2048` önceliğiyle (`UserProviderListener` ve parola kontrolünden önce) yakalar. Doğrulama başarısızsa `CustomUserMessageAuthenticationException` fırlatır ve hata mesajı standart Symfony login hata alanında görünür.

### Senaryo C: Klasik Symfony Controller Formu (FormType Olmadan)

Controller metodunuza `LiveUX\CaptchaBundle\Service\CaptchaVerifier` servisini enjekte edip tek satırda `verifyRequest()` çağırın (dizi enjeksiyonu koruması ve `cf-turnstile-response` yedeğini otomatik uygular):

```php
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

public function iletisim(Request $request, CaptchaVerifier $captchaVerifier): Response
{
    if ($request->isMethod('POST')) {
        $hata = $captchaVerifier->verifyRequest($request, 'contact');

        if ($hata !== null) {
            $this->addFlash('error', $hata);

            return $this->redirectToRoute('app_contact');
        }

        // Form geçerli, kaydı işleyebilirsiniz...
    }

    return $this->render('contact/index.html.twig');
}
```

`verifyRequest()` ve `verify()` metotları doğrulama başarılıysa `null`, başarısızsa kullanıcıya gösterilmeye hazır çevrilmiş hata metnini döndürür.

### Senaryo D: Symfony UX LiveComponent ve Turbo Uyumluluğu

Stimulus controller, Turbo Drive (`turbo:before-cache` temizliği ve `form.requestSubmit()`) ile LiveComponent yeniden render akışlarını (`challengeValueChanged` ile yeni inline bulmacayı otomatik algılama) dahili olarak destekler.

`CaptchaType` alanını `ComponentWithFormTrait` kullanan bir formda kullanırsanız, token yalnızca formu bir `#[LiveAction]` gönderdiğinde kontrol edilir. `ComponentWithFormTrait` her yeniden render'da formu gönderir; tek kullanımlık token orada kontrol edilseydi kullanıcı kaydetmeden önce harcanırdı. Form teması gizli token alanına her zaman form alanının adını verir (`contact[captcha]`); form bir LiveComponent içinde yer aldığında (örneğin kök formda `ComponentWithFormTrait` tarafından eklenen `data-model` bulunduğunda) ayrıca `data-model="norender|contact[captcha]"` ekleyerek CAPTCHA çözüldüğünde sunucuya gereksiz ek AJAX re-render isteği atılmasını engeller ve bağlı olmayan honeypot alanını gizleyerek `<form data-model="*">` üzerinde `Invalid model name` hatası oluşmasını önler. Bir `#[LiveAction]` kaydı başka bir nedenle başarısız olursa (örneğin geçersiz e-posta), token zaten harcanmıştır; bu yüzden widget kendini sıfırlar ve kullanıcı doğrulamayı tekrar yapar. Widget başarılı bir kayıttan sonra da sıfırlanır.

Alternatif olarak, `ComponentWithFormTrait` kullanmadan bir LiveComponent şablonunda doğrudan `<twig:LiveUX:CaptchaWidget />` bileşenini kullanıyorsanız sınıfınıza iki adet yazılabilir `#[LiveProp]` ve bir hata özelliği ekleyin:

```php
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\UX\LiveComponent\Attribute\LiveAction;
use Symfony\UX\LiveComponent\Attribute\LiveProp;
use Symfony\UX\LiveComponent\ComponentToolsTrait;

// LiveComponent sınıfınızın içinde:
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
public function kaydet(CaptchaVerifier $captchaVerifier): void
{
    $this->captchaError = null;

    $hata = $captchaVerifier->verify(
        token: $this->captchaToken,
        formCode: 'register',
        clientIp: $this->requestStack->getCurrentRequest()?->getClientIp(),
        honeypotValue: $this->hpWebsite,
    );

    if ($hata !== null) {
        $this->captchaError = $hata;
        $this->captchaToken = '';
        $this->dispatchBrowserEvent('liveux:captcha:reset', ['form' => 'register']);

        return;
    }

    // Hem ALTCHA hem Cloudflare Turnstile token'ları tek kullanımlıktır; ileride form doğrulama hatası alırsanız
    // yine captchaToken'ı sıfırlayıp 'liveux:captcha:reset' olayını tetikleyin.
}
```

LiveComponent Twig şablonunda:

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

## 10. Ayarları Veritabanından / Yönetim Panelinden Okuma

Varsayılan olarak ayarlar YAML dosyasından (`StaticCaptchaSettingsProvider`) okunur. Yöneticilerin YAML'a dokunmadan yönetim panelinden Kapalı / ALTCHA / Turnstile arasında anında geçiş yapabilmesi için kendi sağlayıcınızı yazabilirsiniz:

### Adım 1: `CaptchaSettingsProviderInterface` arayüzünü uygulayın

```php
<?php

declare(strict_types=1);

namespace App\Security\Captcha;

use App\Repository\SiteAyarlarRepository;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;

final class SiteCaptchaSettingsProvider implements CaptchaSettingsProviderInterface
{
    private ?CaptchaSettings $cache = null;

    public function __construct(
        private readonly SiteAyarlarRepository $repository,
    ) {
    }

    public function getSettings(): CaptchaSettings
    {
        if ($this->cache !== null) {
            return $this->cache;
        }

        $ayar = $this->repository->find('site');
        if ($ayar === null) {
            return $this->cache = new CaptchaSettings();
        }

        $this->cache = new CaptchaSettings(
            provider: CaptchaProvider::tryFrom($ayar->getCaptchaSaglayici()) ?? CaptchaProvider::DISABLED,
            turnstileSiteKey: $ayar->getCaptchaTurnstileSiteKey(),
            turnstileSecretKey: $ayar->getCaptchaTurnstileSecretKey(),
            altchaDifficulty: $ayar->getCaptchaAltchaZorluk(),
            enabledForms: $ayar->getCaptchaAktifFormlar() ?? [],
            honeypotEnabled: $ayar->isCaptchaHoneypotAktif(),
        );

        return $this->cache;
    }

    public function clearCache(): void
    {
        $this->cache = null;
    }
}
```

### Adım 2: `config/packages/liveux_captcha.yaml` içinde belirtin

```yaml
liveux_captcha:
    settings_provider: App\Security\Captcha\SiteCaptchaSettingsProvider
```

Yönetim panelinde ayarlar kaydedildikten sonra aynı istek içinde güncel verinin okunması için `$settingsProvider->clearCache()` metodunu çağırın. Veritabanında `turnstileSecretKey` değerini şifreli olarak (örneğin AES-256-GCM ile) saklayın ve yönetim paneli formlarında mevcut değeri geri yazdırmayan (write-only) alan olarak sunun.

### İçerik Güvenlik Politikası (CSP) ve Trusted Types

Uygulamanız katı bir Content Security Policy veya Trusted Types politikası uyguluyorsa:

- **ALTCHA (Sunucu İçi):** Arka plan Web Worker Proof-of-Work çözümü için `worker-src 'self' blob:` (`blob:` verilmezse denetleyici otomatik olarak ana iş parçacığı çözümüne düşer), `style-src 'self'` (`'unsafe-inline'` gerekmez) ve `/_captcha/altcha-challenge` kullanılıyorsa `connect-src 'self'` izinlerini ekleyin.
- **Cloudflare Turnstile:** `script-src 'self' https://challenges.cloudflare.com` (veya `'nonce-<NONCE>'`; denetleyici mevcut `<script nonce="...">` ya da `<meta name="csp-nonce" content="...">` etiketinden nonce değerini otomatik devralır) ve `frame-src https://challenges.cloudflare.com` izinlerini tanımlayın.
- **Trusted Types (`require-trusted-types-for 'script'`):** Denetleyicinin Turnstile betiği ve ALTCHA Blob Worker için güvenli betik URL'leri üretebilmesi adına `trusted-types` yönergesine `liveux-captcha` politikasını (`trusted-types liveux-captcha ...`) ekleyin.

---

## 11. CLI Teşhis Komutu, Twig Yardımcıları ve Web Profiler

### Doctor Komutu

Aktif/etkin sağlayıcıyı, kilitleme korumasını, rota durumunu ve canlı ALTCHA Proof-of-Work + replay öz-testini tek komutla çalıştırın:

```bash
php bin/console liveux:captcha:doctor
php bin/console liveux:captcha:doctor --skip-self-test
```

### Twig Yardımcı Fonksiyonları

```twig
{% if liveux_captcha_enabled('contact') %}
    <div class="my-captcha-box">
        <twig:LiveUX:CaptchaWidget form="contact" />
    </div>
{% endif %}

{# Etkin sağlayıcı değeri: 'disabled' | 'altcha' | 'turnstile' #}
{{ liveux_captcha_provider() }}
```

### LiveUX Web Profiler Hub

`symfony/web-profiler-bundle` yüklüyken paket ortak **LiveUX** Web Profiler Hub sekmesi altına otomatik olarak **Captcha** panelini ekler (`prod` ortamında sıfır yük). Etkin/seçili sağlayıcıyı, kilitleme koruma uyarılarını, korumalı formları ve istek bazlı doğrulama sonuçlarını milisaniye cinsinden gösterir.

### Cloudflare Turnstile Resmi Test Anahtarları (Localhost & CI)

Cloudflare hesabı veya alan adı açmadan `localhost` ve `127.0.0.1` üzerinde canlı test yapmak için resmi test anahtarlarını kullanabilirsiniz:

| Test Site Key | Davranış | Widget Tipi |
| :--- | :--- | :--- |
| `1x00000000000000000000AA` | Her zaman geçer | Görünür |
| `2x00000000000000000000AB` | Her zaman engeller | Görünür |
| `1x00000000000000000000BB` | Her zaman geçer | Görünmez |
| `2x00000000000000000000BB` | Her zaman engeller | Görünmez |
| `3x00000000000000000000FF` | Tıklamalı doğrulama zorlar | Görünür |

| Test Secret Key | Davranış |
| :--- | :--- |
| `1x0000000000000000000000000000000AA` | Her zaman onaylar (`success: true`) |
| `2x0000000000000000000000000000000AA` | Her zaman reddeder (`success: false`) |
| `3x0000000000000000000000000000000AA` | "Token zaten kullanılmış" hatası döner |

Yerel test için `.env.local` örneği:

```dotenv
TURNSTILE_SITE_KEY=1x00000000000000000000AA
TURNSTILE_SECRET_KEY=1x0000000000000000000000000000000AA
```

---

## 12. Dil Desteği ve Metinleri Özelleştirme

Paket, `LiveUXCaptchaBundle` çeviri domain'i altında İngilizce (`en`) ve Türkçe (`tr`) çeviri dosyalarıyla birlikte gelir:

- `translations/LiveUXCaptchaBundle.en.yaml`
- `translations/LiveUXCaptchaBundle.tr.yaml`

Herhangi bir metni kendi projenize göre değiştirmek için projenizin `translations/LiveUXCaptchaBundle.tr.yaml` dosyasında sadece değiştirmek istediğiniz anahtarları tanımlamanız yeterlidir:

```yaml
widget:
    altcha:
        label_idle: 'İnsan olduğunuzu doğrulayın'
        status_idle: 'Kontrolü başlatmak için tıklayın'
error:
    token_missing: 'Göndermeden önce lütfen bot doğrulamasını tamamlayın.'
```

---

## 13. Sorun Giderme ve Sık Sorulan Sorular

**Bileşen sayfada hiç görünmüyor.**
- `provider` değerinin `altcha` veya `turnstile` olduğundan emin olun (`disabled` ise gizlenir).
- `<twig:LiveUX:CaptchaWidget form="..." />` içindeki form kodunun `enabled_forms` listesinde yer aldığını (veya `['*']` olduğunu) kontrol edin.
- `turnstile` seçiliyse `site_key` ve `secret_key` alanlarının ikisinin de dolu olduğundan emin olun; biri bile boşsa kilitleme koruması devreye girer ve bileşen pasif kalır.

**ALTCHA butonuna tıklayınca bağlantı hatası veriyor.**
- Tarayıcının Ağ (Network) sekmesinden `GET /_captcha/altcha-challenge` isteğinin HTTP koduna bakın.
- `404` dönüyorsa `config/routes/liveux_captcha.yaml` dosyasının eklendiğinden emin olun.
- `302` (giriş sayfasına yönlendirme) veya `401`/`403` dönüyorsa `config/packages/security.yaml` içine `^/_captcha/` için `security: false` veya `PUBLIC_ACCESS` ekleyin.
- `429` dönüyorsa rate limiter limitine ulaşılmıştır.

**Bileşen görünüyor ama stilleri bozuk.**
- `assets/controllers.json` içinde `@liveux/captcha-bundle` kaydının ve `autoimport` ayarının bulunduğundan (veya `importmap.php` ile `assets/app.js` içinde tanımlandığından) emin olun.
- AssetMapper kullanıyorsanız `php bin/console debug:asset-map @liveux/captcha-bundle`, Webpack Encore kullanıyorsanız `npm run build` komutuyla hem JS hem CSS dosyalarının derlendiğini doğrulayın.

**HTTPS olmayan yerel ağda (`http://192.168.x.x`) ALTCHA çalışır mı?**
- Evet. Tarayıcıların `crypto.subtle` API'si yalnızca HTTPS ve `localhost` üzerinde çalışır; Stimulus controller içinde dahili saf JavaScript SHA-256 yedeği bulunduğu için HTTP yerel ağ adreslerinde de sorunsuz çalışır.

**LiveComponent formunu üst üste iki kez gönderince "geçersiz veya süresi dolmuş" hatası alıyorum.**
- Hem ALTCHA hem de Cloudflare Turnstile çözümleri tekrar saldırısını (replay attack) önlemek için tek kullanımlıktır. Form doğrulama hatası oluştuğunda `$this->captchaToken = ''` yapıp `$this->dispatchBrowserEvent('liveux:captcha:reset', ['form' => 'register'])` (veya sayfadaki tüm widget'ları sıfırlamak için parametresiz) çağırarak widget'ı sıfırlayın.

---

## Lisans

MIT
