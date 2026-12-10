<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Provider;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;

final readonly class StaticCaptchaSettingsProvider implements CaptchaSettingsProviderInterface
{
    public function __construct(
        private CaptchaSettings $settings,
    ) {
    }

    public function getSettings(): CaptchaSettings
    {
        return $this->settings;
    }

    public function clearCache(): void
    {
    }
}
