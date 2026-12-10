<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Model;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;

final readonly class CaptchaSettings
{
    /**
     * @param list<string> $enabledForms
     */
    public function __construct(
        public CaptchaProvider $provider = CaptchaProvider::DISABLED,
        public ?string $turnstileSiteKey = null,
        public ?string $turnstileSecretKey = null,
        public int $altchaDifficulty = 20000,
        public array $enabledForms = [],
        public bool $honeypotEnabled = true,
    ) {
    }

    public function hasTurnstileKeys(): bool
    {
        return $this->turnstileSiteKey !== null
            && trim($this->turnstileSiteKey) !== ''
            && $this->turnstileSecretKey !== null
            && trim($this->turnstileSecretKey) !== '';
    }

    /**
     * Returns DISABLED if Turnstile is selected without complete keys,
     * preventing accidental lockouts on login forms.
     */
    public function effectiveProvider(): CaptchaProvider
    {
        if ($this->provider === CaptchaProvider::TURNSTILE && !$this->hasTurnstileKeys()) {
            return CaptchaProvider::DISABLED;
        }

        return $this->provider;
    }

    public function isFormEnabled(string $formCode): bool
    {
        if ($this->effectiveProvider() === CaptchaProvider::DISABLED) {
            return false;
        }

        $cleanCode = trim($formCode);
        if ($cleanCode === '') {
            return false;
        }

        foreach ($this->enabledForms as $enabledForm) {
            $cleanEnabled = trim($enabledForm);
            if ($cleanEnabled === '*' || $cleanEnabled === $cleanCode) {
                return true;
            }
        }

        return false;
    }
}
