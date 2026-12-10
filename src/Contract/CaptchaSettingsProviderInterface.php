<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Contract;

use LiveUX\CaptchaBundle\Model\CaptchaSettings;

interface CaptchaSettingsProviderInterface
{
    public function getSettings(): CaptchaSettings;

    public function clearCache(): void;
}
