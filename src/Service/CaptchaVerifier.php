<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use Symfony\Component\HttpFoundation\Request;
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
        private string $tokenField = '_captcha_token',
        private string $honeypotField = '_hp_website',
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
     * Safely extracts CAPTCHA token and honeypot values from an HTTP request without throwing
     * BadRequestException on non-scalar array payloads, and verifies them.
     */
    public function verifyRequest(
        Request $request,
        string $formCode,
        ?string $tokenField = null,
        ?string $honeypotField = null,
    ): ?string {
        $payload = $request->request->all();
        $primaryKey = $tokenField ?? $this->tokenField;

        $primaryToken = $this->extractString($payload[$primaryKey] ?? null);
        $token = $primaryToken !== ''
            ? $primaryToken
            : $this->extractString($payload['cf-turnstile-response'] ?? null);

        $honeypot = $this->extractHoneypotValue($request, $honeypotField);

        return $this->verify(
            token: $token,
            formCode: $formCode,
            clientIp: $request->getClientIp(),
            honeypotValue: $honeypot,
        );
    }

    /**
     * Safely extracts the honeypot value without throwing BadRequestException on array payloads.
     */
    public function extractHoneypotValue(Request $request, ?string $honeypotField = null): string
    {
        $honeypotKey = $honeypotField ?? $this->honeypotField;
        $rawHoneypot = $request->request->all()[$honeypotKey] ?? null;

        if (is_scalar($rawHoneypot)) {
            return (string) $rawHoneypot;
        }

        // Treat non-empty array injection on the honeypot field as a bot signal instead of crashing.
        return is_array($rawHoneypot) && $rawHoneypot !== [] ? '__non_scalar_honeypot__' : '';
    }

    private function extractString(mixed $value): string
    {
        return is_string($value) ? trim($value) : '';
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
        $startedAtNs = hrtime(true);
        $settings = $this->settingsProvider->getSettings();
        $effectiveProvider = $settings->effectiveProvider();

        if ($settings->honeypotEnabled && $honeypotValue !== null && trim($honeypotValue) !== '') {
            $this->record($formCode, $effectiveProvider->value, false, 'honeypot_triggered', $startedAtNs);

            return $this->translate(
                'error.honeypot_triggered',
                'Security verification failed. Please refresh the page and try again.',
            );
        }

        if (!$settings->isFormEnabled($formCode)) {
            $this->record($formCode, $effectiveProvider->value, true, 'skipped', $startedAtNs);

            return null;
        }

        $cleanToken = trim((string) $token);
        if ($cleanToken === '') {
            $this->record($formCode, $effectiveProvider->value, false, 'token_missing', $startedAtNs);

            return $this->translate(
                'error.token_missing',
                'Please complete the security verification.',
            );
        }

        $isValid = match ($effectiveProvider) {
            CaptchaProvider::ALTCHA => $this->altchaService->verify($cleanToken, $formCode),
            CaptchaProvider::TURNSTILE => $this->turnstileService->verify(
                (string) $settings->turnstileSecretKey,
                $cleanToken,
                $clientIp,
                $formCode,
            ),
            CaptchaProvider::DISABLED => true,
        };

        if (!$isValid) {
            $this->record($formCode, $effectiveProvider->value, false, 'token_invalid', $startedAtNs);

            return $this->translate(
                'error.token_invalid',
                'Security verification is invalid or expired. Please verify again.',
            );
        }

        $this->record($formCode, $effectiveProvider->value, true, 'verified', $startedAtNs);

        return null;
    }

    private function record(string $formCode, string $provider, bool $passed, string $reason, int $startedAtNs): void
    {
        $this->profilerRecorder?->recordVerification(
            formCode: $formCode,
            provider: $provider,
            passed: $passed,
            reason: $reason,
            durationMs: (hrtime(true) - $startedAtNs) / 1_000_000.0,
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
