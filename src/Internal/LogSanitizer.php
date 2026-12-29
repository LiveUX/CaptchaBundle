<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Internal;

/**
 * Redacts DSN/URI/header/key-value credentials and strips control characters from logged or profiled strings.
 *
 * @internal
 */
final class LogSanitizer
{
    public static function sanitizeException(\Throwable $exception, int $maxLength = 256): string
    {
        $clean = trim(self::stripControlChars($exception->getMessage()));
        if ($clean === '') {
            return $exception::class;
        }

        return self::truncate(self::redactCredentials($clean), $maxLength);
    }

    public static function sanitizeFormCode(string $formCode, int $maxLength = 64): string
    {
        return self::truncate(trim(self::stripControlChars($formCode, '')), $maxLength);
    }

    public static function sanitizeIdentifier(string $value, int $maxLength = 128): string
    {
        return self::truncate(self::redactCredentials(self::stripControlChars($value, '')), $maxLength);
    }

    public static function sanitizeText(string $value, int $maxLength = 128): string
    {
        return self::truncate(self::redactCredentials(self::stripControlChars($value)), $maxLength);
    }

    public static function redactCredentials(string $value): string
    {
        // Redact URI / DSN userinfo credentials (e.g. mysql://user:pass@host, redis://:pass@host, https://token@host).
        $redacted = preg_replace(
            '#([a-z][a-z0-9+.-]*://)(?:[^\s/@:]*:[^\s/@]*|[^\s/@]+)@#i',
            '$1[REDACTED]@',
            $value,
        ) ?? $value;

        // Redact Authorization Bearer / Basic credentials.
        $redacted = preg_replace(
            '#\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*#i',
            '$1 [REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact key=value or key: value credentials in DSNs, query strings, and diagnostic strings.
        return preg_replace(
            '#\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token)(\s*[=:]\s*)(?:"[^"]*"|\'[^\']*\'|[^\s;&,\'")\]]+)#i',
            '$1$2[REDACTED]',
            $redacted,
        ) ?? $redacted;
    }

    public static function stripControlChars(string $value, string $replacement = ' '): string
    {
        $stripped = preg_replace('/\p{Cc}/u', $replacement, $value);
        if ($stripped !== null) {
            if ($replacement === ' ') {
                return preg_replace('/ {2,}/', ' ', $stripped) ?? $stripped;
            }

            return $stripped;
        }

        $fallback = $value;
        do {
            $fallback = preg_replace('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]/', $replacement, $fallback, -1, $count) ?? '';
        } while ($count > 0);

        if ($replacement === ' ') {
            return preg_replace('/ {2,}/', ' ', $fallback) ?? $fallback;
        }

        return $fallback;
    }

    private static function truncate(string $value, int $maxLength): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        if (\function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxLength, 'UTF-8');
        }

        return substr($value, 0, $maxLength);
    }
}
