<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class CaptchaVerifier
{
    public const string TRANSLATION_DOMAIN = 'LiveUXCaptchaBundle';

    public function __construct(
        private CaptchaSettingsProviderInterface $settingsProvider,
        private AltchaService $altchaService,
        private TurnstileService $turnstileService,
        private ?TranslatorInterface $translator = null,
        private ?CaptchaProfilerRecorder $profilerRecorder = null,
    ) {
    }

    public function getSettings(): CaptchaSettings
    {
        return $this->settingsProvider->getSettings();
    }

    public function isRequiredForForm(string $formCode): bool
    {
        return $this->settingsProvider->getSettings()->isFormEnabled($formCode);
    }

    /**
     * Returns null when verification succeeds, or a user-facing error message when it fails.
     */
    public function verify(
        ?string $token,
        string $formCode,
        ?string $clientIp = null,
        ?string $honeypotValue = null,
    ): ?string {
        $startedAt = microtime(true);
        $settings = $this->settingsProvider->getSettings();
        $effectiveProvider = $settings->effectiveProvider();

        if ($settings->honeypotEnabled && $honeypotValue !== null && trim($honeypotValue) !== '') {
            $this->record($formCode, $effectiveProvider->value, false, 'honeypot_triggered', $startedAt);

            return $this->translate(
                'error.honeypot_triggered',
                'Security verification failed. Please refresh the page and try again.',
            );
        }

        if (!$settings->isFormEnabled($formCode)) {
            $this->record($formCode, $effectiveProvider->value, true, 'skipped', $startedAt);

            return null;
        }

        $cleanToken = trim((string) $token);
        if ($cleanToken === '') {
            $this->record($formCode, $effectiveProvider->value, false, 'token_missing', $startedAt);

            return $this->translate(
                'error.token_missing',
                'Please complete the security verification.',
            );
        }

        $isValid = match ($effectiveProvider) {
            CaptchaProvider::ALTCHA => $this->altchaService->verify($cleanToken),
            CaptchaProvider::TURNSTILE => $this->turnstileService->verify(
                (string) $settings->turnstileSecretKey,
                $cleanToken,
                $clientIp,
            ),
            CaptchaProvider::DISABLED => true,
        };

        if (!$isValid) {
            $this->record($formCode, $effectiveProvider->value, false, 'token_invalid', $startedAt);

            return $this->translate(
                'error.token_invalid',
                'Security verification is invalid or expired. Please verify again.',
            );
        }

        $this->record($formCode, $effectiveProvider->value, true, 'verified', $startedAt);

        return null;
    }

    private function record(string $formCode, string $provider, bool $passed, string $reason, float $startedAt): void
    {
        $this->profilerRecorder?->recordVerification(
            formCode: $formCode,
            provider: $provider,
            passed: $passed,
            reason: $reason,
            durationMs: (microtime(true) - $startedAt) * 1000.0,
        );
    }

    private function translate(string $key, string $fallback): string
    {
        if ($this->translator === null) {
            return $fallback;
        }

        $translated = $this->translator->trans($key, [], self::TRANSLATION_DOMAIN);

        return $translated === $key ? $fallback : $translated;
    }
}
