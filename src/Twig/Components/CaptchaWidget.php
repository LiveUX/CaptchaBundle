<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Twig\Components;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Service\AltchaService;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Symfony\UX\TwigComponent\Attribute\AsTwigComponent;

#[AsTwigComponent('LiveUX:CaptchaWidget', template: '@LiveUXCaptcha/components/captcha_widget.html.twig')]
final class CaptchaWidget
{
    public string $form = '';

    public ?string $liveModel = null;

    /**
     * Overrides the name of the hidden token input. CaptchaType passes the field full_name (e.g. "contact[captcha]")
     * so the token is submitted with the form and LiveComponent forms (data-model="*") can bind it.
     */
    public ?string $tokenName = null;

    /**
     * Associates the hidden token and honeypot inputs with an external <form id="..."> element (for example via Symfony Form attr['form']).
     */
    public ?string $formAttr = null;

    /**
     * Set when the server already checked (and so used up) the submitted token, for example after a failed
     * LiveAction save. The widget then receives a new nonce and the Stimulus controller resets itself.
     */
    public bool $resetToken = false;

    /**
     * Server-side CAPTCHA error to keep on screen after the reset. In LiveComponent forms the follow-up re-renders
     * skip verification and would otherwise remove the form error before the user can read it.
     */
    public ?string $serverError = null;

    public ?string $honeypotLiveModel = null;

    public bool $renderHoneypot = true;

    /** @var 'checkbox'|'compact'|'auto'|'invisible'|null */
    public ?string $mode = null;

    /** @var 'default'|'shadcn'|'bootstrap'|'minimal'|'unstyled'|null */
    public ?string $skin = null;

    /** @var 'auto'|'light'|'dark'|null */
    public ?string $theme = null;

    /** @var 'normal'|'compact'|'flexible'|null */
    public ?string $turnstileSize = null;

    public ?bool $inlineChallenge = null;

    public ?string $locale = null;

    public ?string $ariaLabelledby = null;

    public ?string $ariaDescribedby = null;

    public string $class = '';

    private ?CaptchaSettings $resolvedSettings = null;

    private ?string $cachedInlineChallengeJson = null;

    private ?string $cachedInlineChallengeForm = null;

    private ?string $instanceSuffix = null;

    private readonly string $tokenField;
    private readonly string $honeypotField;
    private readonly string $defaultMode;
    private readonly string $defaultSkin;
    private readonly string $defaultTheme;
    private readonly string $defaultTurnstileSize;
    private readonly bool $defaultInlineChallenge;

    public function __construct(
        private readonly CaptchaSettingsProviderInterface $settingsProvider,
        private readonly AltchaService $altchaService,
        private readonly ?UrlGeneratorInterface $urlGenerator = null,
        ?string $tokenField = '_captcha_token',
        ?string $honeypotField = '_hp_website',
        ?string $defaultMode = 'checkbox',
        ?string $defaultSkin = 'default',
        ?string $defaultTheme = 'auto',
        ?string $defaultTurnstileSize = 'normal',
        ?bool $defaultInlineChallenge = true,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?TranslatorInterface $translator = null,
        private readonly ?RequestStack $requestStack = null,
    ) {
        $cleanToken = trim((string) $tokenField);
        $cleanHoneypot = trim((string) $honeypotField);
        $this->tokenField = $cleanToken !== '' && preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $cleanToken) === 1
            ? $cleanToken
            : '_captcha_token';
        if (
            $cleanHoneypot === ''
            || preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $cleanHoneypot) !== 1
            || strtolower($cleanHoneypot) === 'cf-turnstile-response'
            || $cleanHoneypot === $this->tokenField
        ) {
            $this->honeypotField = $this->tokenField !== '_hp_website' ? '_hp_website' : '_hp_trap';
        } else {
            $this->honeypotField = $cleanHoneypot;
        }
        $cleanMode = strtolower(trim((string) $defaultMode));
        $this->defaultMode = in_array($cleanMode, ['checkbox', 'compact', 'auto', 'invisible'], true) ? $cleanMode : 'checkbox';
        $cleanSkin = strtolower(trim((string) $defaultSkin));
        $this->defaultSkin = in_array($cleanSkin, ['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'], true) ? $cleanSkin : 'default';
        $cleanTheme = strtolower(trim((string) $defaultTheme));
        $this->defaultTheme = in_array($cleanTheme, ['auto', 'light', 'dark'], true) ? $cleanTheme : 'auto';
        $cleanSize = strtolower(trim((string) $defaultTurnstileSize));
        $this->defaultTurnstileSize = in_array($cleanSize, ['normal', 'compact', 'flexible'], true) ? $cleanSize : 'normal';
        $this->defaultInlineChallenge = $defaultInlineChallenge ?? true;
    }

    public function getSettings(): CaptchaSettings
    {
        if ($this->resolvedSettings !== null) {
            return $this->resolvedSettings;
        }

        try {
            $this->resolvedSettings = $this->settingsProvider->getSettings();
        } catch (\Throwable $e) {
            // Degrade widget rendering cleanly so unmigrated or unreachable DB settings do not crash GET pages with HTTP 500.
            $this->logger?->error('Failed to load CAPTCHA settings while rendering CaptchaWidget; falling back to disabled widget.', [
                'form' => LogSanitizer::sanitizeFormCode($this->form),
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);
            $this->resolvedSettings = new CaptchaSettings();
        }

        return $this->resolvedSettings;
    }

    public function isCaptchaEnabled(): bool
    {
        return trim($this->form) !== '' && $this->getSettings()->isFormEnabled($this->form);
    }

    public function getProvider(): CaptchaProvider
    {
        return $this->getSettings()->effectiveProvider();
    }

    public function isHoneypotEnabled(): bool
    {
        if (!$this->renderHoneypot || !$this->getSettings()->honeypotEnabled) {
            return false;
        }

        // In LiveComponent mode (liveModel set), omit the honeypot unless honeypotLiveModel binds it to a LiveProp.
        if ($this->getResolvedLiveModel() !== null && $this->getResolvedHoneypotLiveModel() === null) {
            return false;
        }

        return true;
    }

    public function getResolvedLiveModel(): ?string
    {
        return self::normalizeLiveModelBinding($this->liveModel, $this->getTokenInputName());
    }

    public function getResolvedHoneypotLiveModel(): ?string
    {
        return self::normalizeLiveModelBinding($this->honeypotLiveModel, $this->honeypotField);
    }

    private static function normalizeLiveModelBinding(?string $binding, string $fallbackField): ?string
    {
        if ($binding === null) {
            return null;
        }

        $trimmed = trim($binding);
        if ($trimmed === '') {
            return null;
        }

        $rawParts = array_map('trim', explode('|', $trimmed));
        $lastPart = array_pop($rawParts);
        if (self::isLiveModelModifier($lastPart)) {
            if ($lastPart !== 'norender') {
                $rawParts[] = $lastPart;
            }
            $target = trim($fallbackField);
        } else {
            $target = ($lastPart === '' || $lastPart === '*') ? trim($fallbackField) : $lastPart;
        }
        if ($target === '') {
            return null;
        }

        $modifiers = array_values(array_filter(
            $rawParts,
            static fn (string $part): bool => $part !== '' && $part !== 'norender',
        ));

        return $modifiers === [] ? $target : implode('|', $modifiers) . '|' . $target;
    }

    private static function isLiveModelModifier(string $segment): bool
    {
        return $segment === 'norender'
            || $segment === 'debounce'
            || preg_match('/^(?:on|debounce|min_length|max_length|min_value|max_value)\([^)]*\)\z/', $segment) === 1;
    }

    public function getTokenField(): string
    {
        return $this->tokenField;
    }

    public function getTokenInputName(): string
    {
        $custom = $this->tokenName !== null ? trim($this->tokenName) : '';

        return $custom !== '' ? $custom : $this->tokenField;
    }

    public function getResolvedFormAttr(): ?string
    {
        $clean = $this->formAttr !== null ? trim($this->formAttr) : '';

        return ($clean !== '' && preg_match('/[ \t\r\n\f]/', $clean) !== 1) ? $clean : null;
    }

    public function getResolvedAriaLabelledby(): ?string
    {
        return self::normalizeIdRefList($this->ariaLabelledby);
    }

    public function getResolvedAriaDescribedby(): ?string
    {
        return self::normalizeIdRefList($this->ariaDescribedby);
    }

    private static function normalizeIdRefList(?string $raw): ?string
    {
        if ($raw === null) {
            return null;
        }
        $parts = preg_split('/[ \t\r\n\f]+/', trim($raw, " \t\r\n\f"), -1, \PREG_SPLIT_NO_EMPTY);
        if (!is_array($parts) || $parts === []) {
            return null;
        }

        return implode(' ', array_values(array_unique($parts)));
    }

    public function getResetNonce(): ?string
    {
        return $this->resetToken ? bin2hex(random_bytes(8)) : null;
    }

    public function getHoneypotField(): string
    {
        return $this->honeypotField;
    }

    public function getResolvedMode(): string
    {
        $candidate = strtolower(trim($this->mode ?? $this->defaultMode));

        return in_array($candidate, ['checkbox', 'compact', 'auto', 'invisible'], true) ? $candidate : 'checkbox';
    }

    public function getResolvedSkin(): string
    {
        $candidate = strtolower(trim($this->skin ?? $this->defaultSkin));

        return in_array($candidate, ['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'], true) ? $candidate : 'default';
    }

    public function getResolvedTheme(): string
    {
        $candidate = strtolower(trim($this->theme ?? $this->defaultTheme));

        return in_array($candidate, ['auto', 'light', 'dark'], true) ? $candidate : 'auto';
    }

    public function getResolvedTurnstileSize(): string
    {
        $candidate = strtolower(trim($this->turnstileSize ?? $this->defaultTurnstileSize));

        return in_array($candidate, ['normal', 'compact', 'flexible'], true) ? $candidate : 'normal';
    }

    public function getResolvedLocale(): ?string
    {
        if ($this->locale === null) {
            return null;
        }

        $clean = trim($this->locale);

        return $clean !== '' ? $clean : null;
    }

    public function resolveWidgetLocale(mixed $twigApp = null): string
    {
        $explicit = $this->getResolvedLocale();
        if ($explicit !== null) {
            return $explicit;
        }

        $appLocale = self::extractTwigAppSwitchedLocale($twigApp);
        if ($appLocale !== null) {
            return $appLocale;
        }

        if ($this->translator !== null) {
            $transLocale = trim($this->translator->getLocale());
            if ($transLocale !== '') {
                return $transLocale;
            }
        }

        $reqLocale = trim((string) $this->requestStack?->getCurrentRequest()?->getLocale());
        if ($reqLocale !== '') {
            return $reqLocale;
        }

        return self::extractTwigAppRequestLocale($twigApp) ?? 'en';
    }

    private static function extractTwigAppSwitchedLocale(mixed $twigApp): ?string
    {
        if (!is_object($twigApp) || !method_exists($twigApp, 'getLocale')) {
            return null;
        }

        try {
            $candidate = $twigApp->getLocale();
            if (is_string($candidate) && trim($candidate) !== '') {
                return trim($candidate);
            }
        } catch (\Throwable) {
        }

        return null;
    }

    private static function extractTwigAppRequestLocale(mixed $twigApp): ?string
    {
        $req = null;
        if (is_object($twigApp)) {
            try {
                $req = method_exists($twigApp, 'getRequest')
                    ? $twigApp->getRequest()
                    : (property_exists($twigApp, 'request') ? $twigApp->request : null);
            } catch (\Throwable) {
                $req = null;
            }
        } elseif (is_array($twigApp)) {
            $req = $twigApp['request'] ?? null;
        }

        if (!is_object($req)) {
            return null;
        }

        try {
            $candidate = method_exists($req, 'getLocale')
                ? $req->getLocale()
                : (property_exists($req, 'locale') ? $req->locale : null);
            if (is_string($candidate) && trim($candidate) !== '') {
                return trim($candidate);
            }
        } catch (\Throwable) {
        }

        return null;
    }

    public function getResolvedTranslationLocale(): ?string
    {
        $clean = $this->getResolvedLocale();
        if (
            $clean === null
            || strlen($clean) > 64
            || str_contains($clean, '..')
            || preg_match('/^(?!auto\z|root\z)[a-z]{2,8}(?:[-_@.][a-z0-9@_\.\-]+)?\z/i', $clean) !== 1
        ) {
            return null;
        }

        if (\function_exists('locale_parse')) {
            $subtags = locale_parse($clean);
            if (!\is_array($subtags) || array_key_first($subtags) !== 'language') {
                return null;
            }
        }

        return preg_replace_callback(
            '/^[a-zA-Z]{2,8}(?=[-_@.]|\z)/',
            static fn (array $matches): string => strtolower($matches[0]),
            $clean,
        ) ?? $clean;
    }

    public function isInlineChallengeEnabled(): bool
    {
        return $this->inlineChallenge ?? $this->defaultInlineChallenge;
    }

    public function getInlineChallengeJson(): ?string
    {
        if (!$this->isCaptchaEnabled() || $this->getProvider() !== CaptchaProvider::ALTCHA || !$this->isInlineChallengeEnabled()) {
            return null;
        }

        $cleanForm = trim($this->form);
        if (preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $cleanForm) !== 1) {
            return null;
        }

        if ($this->cachedInlineChallengeJson === null || $this->cachedInlineChallengeForm !== $cleanForm) {
            try {
                $challenge = $this->altchaService->createChallenge($this->getSettings()->altchaDifficulty, $cleanForm);
                $this->cachedInlineChallengeJson = json_encode($challenge, \JSON_THROW_ON_ERROR);
                $this->cachedInlineChallengeForm = $cleanForm;
            } catch (\Throwable $e) {
                $this->logger?->error('Failed to generate inline ALTCHA challenge.', [
                    'form' => LogSanitizer::sanitizeFormCode($cleanForm),
                    'exception_class' => $e::class,
                    'error' => LogSanitizer::sanitizeException($e),
                ]);

                return null;
            }
        }

        return $this->cachedInlineChallengeJson;
    }

    public function getHoneypotInputId(): string
    {
        if ($this->instanceSuffix === null) {
            $this->instanceSuffix = bin2hex(random_bytes(4));
        }

        $rawSlug = preg_replace('/[^a-zA-Z0-9_-]/', '_', $this->form) ?? '';
        $safeForm = substr(trim($rawSlug, '_'), 0, 32);
        if ($safeForm === '') {
            $safeForm = 'form';
        }

        return sprintf('liveux_hp_%s_%s', $safeForm, $this->instanceSuffix);
    }

    public function getChallengeUrl(): ?string
    {
        $requiresEndpoint = $this->isCaptchaEnabled()
            && $this->getProvider() === CaptchaProvider::ALTCHA
            && !$this->isInlineChallengeEnabled();

        if ($this->urlGenerator === null) {
            if ($requiresEndpoint) {
                $this->logger?->error('ALTCHA inline_challenge is disabled, but no Symfony Router is available to generate "liveux_captcha_altcha_challenge".', [
                    'form' => LogSanitizer::sanitizeFormCode($this->form),
                ]);
            }

            return null;
        }

        $cleanForm = trim($this->form);
        if ($cleanForm !== '' && preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $cleanForm) !== 1) {
            return null;
        }

        try {
            $params = $cleanForm !== '' ? ['form' => $cleanForm] : [];

            return $this->urlGenerator->generate('liveux_captcha_altcha_challenge', $params);
        } catch (\Throwable $e) {
            if ($requiresEndpoint) {
                $this->logger?->error('ALTCHA inline_challenge is disabled, but the "liveux_captcha_altcha_challenge" route could not be generated. Mount @CaptchaBundle/config/routes.php.', [
                    'form' => LogSanitizer::sanitizeFormCode($cleanForm),
                    'exception_class' => $e::class,
                    'error' => LogSanitizer::sanitizeException($e),
                ]);
            }

            return null;
        }
    }
}
