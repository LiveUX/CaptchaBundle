<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\DataCollector;

use LiveUX\CaptchaBundle\CaptchaBundle;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\DataCollector\DataCollector;

final class CaptchaDataCollector extends DataCollector
{
    private ?CaptchaSettingsProviderInterface $settingsProvider = null;
    private ?CaptchaProfilerRecorder $recorder = null;
    private bool $inlineChallenge = true;
    private string $defaultMode = 'checkbox';
    private string $defaultSkin = 'default';

    public function __construct(
        CaptchaSettingsProviderInterface $settingsProvider,
        CaptchaProfilerRecorder $recorder,
        ?bool $inlineChallenge = true,
        ?string $defaultMode = 'checkbox',
        ?string $defaultSkin = 'default',
    ) {
        $this->settingsProvider = $settingsProvider;
        $this->recorder = $recorder;
        $this->inlineChallenge = $inlineChallenge ?? true;
        $cleanMode = strtolower(trim((string) $defaultMode));
        $this->defaultMode = in_array($cleanMode, ['checkbox', 'compact', 'auto', 'invisible'], true) ? $cleanMode : 'checkbox';
        $cleanSkin = strtolower(trim((string) $defaultSkin));
        $this->defaultSkin = in_array($cleanSkin, ['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'], true) ? $cleanSkin : 'default';
        $this->data = $this->emptyData();
    }

    public function collect(Request $request, Response $response, ?\Throwable $exception = null): void
    {
        $verifications = $this->recorder !== null ? $this->recorder->getVerifications() : [];

        $passedCount = 0;
        $failedCount = 0;
        $skippedCount = 0;
        $totalDurationMs = 0.0;
        foreach ($verifications as $entry) {
            if ($entry['reason'] === 'skipped') {
                ++$skippedCount;
            } elseif ($entry['passed']) {
                ++$passedCount;
            } else {
                ++$failedCount;
            }
            $totalDurationMs += $entry['durationMs'];
        }

        try {
            if ($this->settingsProvider === null) {
                throw new \LogicException('CAPTCHA settings provider is not initialized.');
            }
            $settings = $this->settingsProvider->getSettings();
            $effective = $settings->effectiveProvider();

            $this->data = [
                'configured_provider' => $settings->provider->value,
                'effective_provider' => $effective->value,
                'lockout_fallback' => $settings->provider === CaptchaProvider::TURNSTILE && !$settings->hasTurnstileKeys(),
                'honeypot_enabled' => $settings->honeypotEnabled,
                'altcha_difficulty' => $settings->altchaDifficulty,
                'inline_challenge' => $this->inlineChallenge,
                'default_mode' => $this->defaultMode,
                'default_skin' => $this->defaultSkin,
                'enabled_forms' => array_map(static fn (string $f): string => LogSanitizer::sanitizeFormCode($f), $settings->enabledForms),
                'settings_error' => null,
                'verifications' => $verifications,
                'passed_count' => $passedCount,
                'failed_count' => $failedCount,
                'skipped_count' => $skippedCount,
                'total_duration_ms' => round($totalDurationMs, 3),
            ];
        } catch (\Throwable $e) {
            // Never let a broken or unmigrated DB settings provider crash Symfony Profiler or exception pages.
            $this->data = array_replace($this->emptyData(), [
                'settings_error' => LogSanitizer::sanitizeException($e),
                'verifications' => $verifications,
                'passed_count' => $passedCount,
                'failed_count' => $failedCount,
                'skipped_count' => $skippedCount,
                'total_duration_ms' => round($totalDurationMs, 3),
            ]);
        }
    }

    public function getName(): string
    {
        return 'liveux_captcha';
    }

    public function reset(): void
    {
        $this->recorder?->reset();
        $this->data = $this->emptyData();
    }

    public function __clone(): void
    {
        $this->settingsProvider = null;
        $this->recorder = null;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $info = (array) $this;
        $providerKey = "\0" . self::class . "\0settingsProvider";
        $recorderKey = "\0" . self::class . "\0recorder";
        $rawProvider = $info[$providerKey] ?? null;
        $rawRecorder = $info[$recorderKey] ?? null;
        $info[$providerKey] = \is_object($rawProvider) ? $rawProvider::class : null;
        $info[$recorderKey] = \is_object($rawRecorder) ? $rawRecorder::class : null;

        return $info;
    }

    public function getConfiguredProvider(): string
    {
        return is_string($this->data['configured_provider'] ?? null) ? $this->data['configured_provider'] : 'disabled';
    }

    public function getEffectiveProvider(): string
    {
        return is_string($this->data['effective_provider'] ?? null) ? $this->data['effective_provider'] : 'disabled';
    }

    public function isLockoutFallback(): bool
    {
        return (bool) ($this->data['lockout_fallback'] ?? false);
    }

    public function getSettingsError(): ?string
    {
        $err = $this->data['settings_error'] ?? null;
        if (!is_string($err)) {
            return null;
        }

        $clean = trim($err);

        return $clean !== '' ? $clean : null;
    }

    public function isHoneypotEnabled(): bool
    {
        return (bool) ($this->data['honeypot_enabled'] ?? true);
    }

    public function getAltchaDifficulty(): int
    {
        return is_int($this->data['altcha_difficulty'] ?? null) ? $this->data['altcha_difficulty'] : 20000;
    }

    public function isInlineChallenge(): bool
    {
        return (bool) ($this->data['inline_challenge'] ?? true);
    }

    public function getDefaultMode(): string
    {
        return is_string($this->data['default_mode'] ?? null) ? $this->data['default_mode'] : 'checkbox';
    }

    public function getDefaultSkin(): string
    {
        return is_string($this->data['default_skin'] ?? null) ? $this->data['default_skin'] : 'default';
    }

    /**
     * @return list<string>
     */
    public function getEnabledForms(): array
    {
        /** @var list<string> $forms */
        $forms = is_array($this->data['enabled_forms'] ?? null) ? array_values($this->data['enabled_forms']) : [];

        return $forms;
    }

    /**
     * @return list<array{formCode: string, provider: string, passed: bool, reason: string, durationMs: float}>
     */
    public function getVerifications(): array
    {
        /** @var list<array{formCode: string, provider: string, passed: bool, reason: string, durationMs: float}> $list */
        $list = is_array($this->data['verifications'] ?? null) ? array_values($this->data['verifications']) : [];

        return $list;
    }

    public function getVerificationCount(): int
    {
        return is_array($this->data['verifications'] ?? null) ? count($this->data['verifications']) : 0;
    }

    public function getPassedCount(): int
    {
        return is_int($this->data['passed_count'] ?? null) ? $this->data['passed_count'] : 0;
    }

    public function getFailedCount(): int
    {
        return is_int($this->data['failed_count'] ?? null) ? $this->data['failed_count'] : 0;
    }

    public function getSkippedCount(): int
    {
        return is_int($this->data['skipped_count'] ?? null) ? $this->data['skipped_count'] : 0;
    }

    public function getTotalDurationMs(): float
    {
        return is_float($this->data['total_duration_ms'] ?? null) || is_int($this->data['total_duration_ms'] ?? null)
            ? (float) $this->data['total_duration_ms']
            : 0.0;
    }

    /**
     * @return array{
     *     label: string,
     *     shortLabel: string,
     *     version: string,
     *     count: int,
     *     badge: ?string,
     *     status: string,
     *     metrics: list<array{label: string, value: string, status?: string}>,
     * }
     */
    public function getLiveuxProfilerSummary(): array
    {
        $failed = $this->getFailedCount();
        $passed = $this->getPassedCount();
        $skipped = $this->getSkippedCount();
        $total = $this->getVerificationCount();
        $effective = $this->getEffectiveProvider();
        $fallback = $this->isLockoutFallback();
        $settingsError = $this->getSettingsError();

        $status = 'normal';
        if ($failed > 0) {
            $status = 'error';
        } elseif ($fallback || $settingsError !== null) {
            $status = 'warning';
        } elseif ($passed > 0) {
            $status = 'success';
        }

        $badge = strtoupper($effective);
        if ($failed > 0) {
            $badge = sprintf('%d failed', $failed);
        } elseif ($settingsError !== null) {
            $badge = 'settings error';
        } elseif ($fallback) {
            $badge = 'fallback';
        } elseif ($passed > 0) {
            $badge = sprintf('%d ok', $passed);
        } elseif ($skipped > 0) {
            $badge = sprintf('%d skipped', $skipped);
        }

        $enabledForms = $this->getEnabledForms();
        $protectedFormsLabel = in_array('*', $enabledForms, true)
            ? 'all (*)'
            : (string) count($enabledForms);
        $verificationsLabel = $skipped > 0
            ? sprintf('%d pass / %d fail / %d skip', $passed, $failed, $skipped)
            : sprintf('%d pass / %d fail', $passed, $failed);

        return [
            'label' => 'Captcha',
            'shortLabel' => 'Captcha',
            'version' => CaptchaBundle::VERSION,
            'count' => $total,
            'badge' => $badge,
            'status' => $status,
            'metrics' => [
                ['label' => 'Effective Provider', 'value' => $effective . ($fallback ? ' (fallback)' : ''), 'status' => $fallback ? 'yellow' : ''],
                ['label' => 'Honeypot', 'value' => $this->isHoneypotEnabled() ? 'enabled' : 'disabled'],
                ['label' => 'Protected Forms', 'value' => $protectedFormsLabel],
                ['label' => 'Verifications', 'value' => $verificationsLabel],
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function emptyData(): array
    {
        return [
            'configured_provider' => 'disabled',
            'effective_provider' => 'disabled',
            'lockout_fallback' => false,
            'honeypot_enabled' => true,
            'altcha_difficulty' => 20000,
            'inline_challenge' => $this->inlineChallenge,
            'default_mode' => $this->defaultMode,
            'default_skin' => $this->defaultSkin,
            'enabled_forms' => [],
            'settings_error' => null,
            'verifications' => [],
            'passed_count' => 0,
            'failed_count' => 0,
            'skipped_count' => 0,
            'total_duration_ms' => 0.0,
        ];
    }
}
