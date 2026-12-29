<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Profiler;

use LiveUX\CaptchaBundle\Internal\LogSanitizer;

final class CaptchaProfilerRecorder
{
    private const int MAX_ENTRIES = 100;

    /**
     * @var list<array{
     *     formCode: string,
     *     provider: string,
     *     passed: bool,
     *     reason: string,
     *     durationMs: float,
     * }>
     */
    private array $verifications = [];

    public function recordVerification(
        string $formCode,
        string $provider,
        bool $passed,
        string $reason,
        float $durationMs,
    ): void {
        if (count($this->verifications) >= self::MAX_ENTRIES) {
            return;
        }

        $safeDuration = is_finite($durationMs) && $durationMs > 0.0 ? $durationMs : 0.0;
        $this->verifications[] = [
            'formCode' => LogSanitizer::sanitizeFormCode($formCode),
            'provider' => $provider,
            'passed' => $passed,
            'reason' => $reason,
            'durationMs' => round($safeDuration, 3),
        ];
    }

    /**
     * @return list<array{
     *     formCode: string,
     *     provider: string,
     *     passed: bool,
     *     reason: string,
     *     durationMs: float,
     * }>
     */
    public function getVerifications(): array
    {
        return $this->verifications;
    }

    public function reset(): void
    {
        $this->verifications = [];
    }
}
