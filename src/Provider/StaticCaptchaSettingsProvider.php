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

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $info = (array) $this;
        $info["\0" . self::class . "\0settings"] = $this->settings->__debugInfo();

        return $info;
    }

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Cannot serialize ' . self::class);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Cannot unserialize ' . self::class);
    }
}
