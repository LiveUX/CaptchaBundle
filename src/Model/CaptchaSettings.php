<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Model;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;

final readonly class CaptchaSettings implements \JsonSerializable
{
    public CaptchaProvider $provider;

    public int $altchaDifficulty;

    /**
     * @var list<string>
     */
    public array $enabledForms;

    private bool $wildcardEnabled;

    /**
     * @var array<string, true>
     */
    private array $enabledFormSet;

    public bool $honeypotEnabled;

    public ?string $turnstileSiteKey;

    public ?string $turnstileSecretKey;

    /**
     * @param array<array-key, mixed> $enabledForms
     */
    public function __construct(
        CaptchaProvider|string|null $provider = CaptchaProvider::DISABLED,
        ?string $turnstileSiteKey = null,
        #[\SensitiveParameter]
        ?string $turnstileSecretKey = null,
        ?int $altchaDifficulty = 20000,
        array $enabledForms = [],
        ?bool $honeypotEnabled = true,
    ) {
        $this->honeypotEnabled = $honeypotEnabled ?? true;
        $cleanSiteKey = $turnstileSiteKey !== null ? trim($turnstileSiteKey) : '';
        $this->turnstileSiteKey = $cleanSiteKey !== '' ? $cleanSiteKey : null;
        $cleanSecretKey = $turnstileSecretKey !== null ? trim($turnstileSecretKey) : '';
        $this->turnstileSecretKey = $cleanSecretKey !== '' ? $cleanSecretKey : null;
        if ($provider instanceof CaptchaProvider) {
            $this->provider = $provider;
        } else {
            $cleanProvider = strtolower(trim((string) $provider));
            if ($cleanProvider === '') {
                $this->provider = CaptchaProvider::DISABLED;
            } else {
                $this->provider = CaptchaProvider::tryFrom($cleanProvider)
                    ?? throw new \InvalidArgumentException(sprintf('Invalid CAPTCHA provider "%s". Allowed values: %s.', $provider, implode(', ', CaptchaProvider::values())));
            }
        }

        $this->altchaDifficulty = max(5000, min(200_000, $altchaDifficulty ?? 20000));

        $normalizedForms = [];
        $formSet = [];
        $wildcard = false;
        foreach ($enabledForms as $entry) {
            if (!is_string($entry)) {
                continue;
            }
            foreach (explode(',', $entry) as $part) {
                $clean = trim($part);
                if ($clean === '' || isset($formSet[$clean])) {
                    continue;
                }
                $normalizedForms[] = $clean;
                $formSet[$clean] = true;
                if ($clean === '*') {
                    $wildcard = true;
                }
            }
        }

        $this->enabledForms = $normalizedForms;
        $this->enabledFormSet = $formSet;
        $this->wildcardEnabled = $wildcard;
        self::registerVarDumperCaster();
    }

    private static function registerVarDumperCaster(): void
    {
        static $registered = false;
        if ($registered) {
            return;
        }
        $registered = true;

        if (!class_exists(\Symfony\Component\VarDumper\Cloner\AbstractCloner::class)) {
            return;
        }

        /** @var array<string, callable> $casters */
        $casters = \Symfony\Component\VarDumper\Cloner\AbstractCloner::$defaultCasters;
        $casters[self::class] = self::castForVarDumper(...);
        \Symfony\Component\VarDumper\Cloner\AbstractCloner::$defaultCasters = $casters;
    }

    /**
     * @param array<string, mixed> $a
     *
     * @return array<string, mixed>
     */
    private static function castForVarDumper(self $settings, array $a): array
    {
        if ($settings->turnstileSecretKey !== null) {
            $a['turnstileSecretKey'] = '[REDACTED]';
        }
        foreach (array_keys($a) as $key) {
            if (str_starts_with($key, "\0~\0")) {
                unset($a[$key]);
            }
        }

        return $a;
    }

    public function hasTurnstileKeys(): bool
    {
        return $this->turnstileSiteKey !== null && $this->turnstileSecretKey !== null;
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
        if ($cleanCode === '' || preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $cleanCode) !== 1) {
            return false;
        }

        return $this->wildcardEnabled || isset($this->enabledFormSet[$cleanCode]);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'provider' => $this->provider,
            'altchaDifficulty' => $this->altchaDifficulty,
            'enabledForms' => $this->enabledForms,
            'honeypotEnabled' => $this->honeypotEnabled,
            'turnstileSiteKey' => $this->turnstileSiteKey,
            'turnstileSecretKey' => $this->turnstileSecretKey !== null ? '[REDACTED]' : null,
        ];
    }

    /**
     * @return array{
     *     provider: string,
     *     altchaDifficulty: int,
     *     enabledForms: list<string>,
     *     honeypotEnabled: bool,
     *     turnstileSiteKey: ?string,
     *     turnstileSecretKey: ?string,
     * }
     */
    public function jsonSerialize(): array
    {
        return [
            'provider' => $this->provider->value,
            'altchaDifficulty' => $this->altchaDifficulty,
            'enabledForms' => $this->enabledForms,
            'honeypotEnabled' => $this->honeypotEnabled,
            'turnstileSiteKey' => $this->turnstileSiteKey,
            'turnstileSecretKey' => $this->turnstileSecretKey !== null ? '[REDACTED]' : null,
        ];
    }
}
