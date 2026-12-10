<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Enum;

enum CaptchaProvider: string
{
    case DISABLED = 'disabled';
    case ALTCHA = 'altcha';
    case TURNSTILE = 'turnstile';

    public function labelKey(): string
    {
        return match ($this) {
            self::DISABLED => 'provider.disabled.label',
            self::ALTCHA => 'provider.altcha.label',
            self::TURNSTILE => 'provider.turnstile.label',
        };
    }

    public function shortLabelKey(): string
    {
        return match ($this) {
            self::DISABLED => 'provider.disabled.short',
            self::ALTCHA => 'provider.altcha.short',
            self::TURNSTILE => 'provider.turnstile.short',
        };
    }

    /**
     * @return array<string, string>
     */
    public static function values(): array
    {
        return array_map(static fn (self $case): string => $case->value, self::cases());
    }
}
