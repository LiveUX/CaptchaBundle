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
        /** @var array<string, mixed> $info */
        $info = get_mangled_object_vars($this);
        $key = "\0" . self::class . "\0settings";
        $rawSettings = $info[$key] ?? null;
        $info[$key] = $rawSettings instanceof CaptchaSettings ? $rawSettings->__debugInfo() : null;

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
    public function __unserialize(#[\SensitiveParameter] array $data): void
    {
        throw new \BadMethodCallException('Cannot unserialize ' . self::class);
    }
}
