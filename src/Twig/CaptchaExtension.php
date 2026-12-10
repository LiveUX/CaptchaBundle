<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Twig;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

final class CaptchaExtension extends AbstractExtension
{
    public function __construct(
        private readonly CaptchaSettingsProviderInterface $settingsProvider,
    ) {
    }

    /**
     * @return list<TwigFunction>
     */
    public function getFunctions(): array
    {
        return [
            new TwigFunction('liveux_captcha_enabled', $this->isCaptchaEnabled(...)),
            new TwigFunction('liveux_captcha_provider', $this->getEffectiveProvider(...)),
        ];
    }

    public function isCaptchaEnabled(string $formCode): bool
    {
        return $this->settingsProvider->getSettings()->isFormEnabled($formCode);
    }

    public function getEffectiveProvider(): string
    {
        return $this->settingsProvider->getSettings()->effectiveProvider()->value;
    }
}
