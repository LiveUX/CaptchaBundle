<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Twig;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use Psr\Log\LoggerInterface;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

final class CaptchaExtension extends AbstractExtension
{
    public function __construct(
        private readonly CaptchaSettingsProviderInterface $settingsProvider,
        private readonly ?LoggerInterface $logger = null,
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
        try {
            return $this->settingsProvider->getSettings()->isFormEnabled($formCode);
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings in liveux_captcha_enabled().', [
                'form_code' => $formCode,
                'error' => $e->getMessage(),
            ]);

            return false;
        }
    }

    public function getEffectiveProvider(): string
    {
        try {
            return $this->settingsProvider->getSettings()->effectiveProvider()->value;
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings in liveux_captcha_provider().', [
                'error' => $e->getMessage(),
            ]);

            return CaptchaProvider::DISABLED->value;
        }
    }
}
