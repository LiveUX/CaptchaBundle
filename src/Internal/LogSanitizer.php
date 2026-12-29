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
    private const int MAX_SCAN_BYTES = 16384;

    public static function sanitizeException(\Throwable $exception, int $maxLength = 256): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $scanLimit = min(self::MAX_SCAN_BYTES, max($maxLength * 4 + 256, 4096));
        $bounded = self::truncate($exception->getMessage(), $scanLimit);
        $clean = trim(self::stripControlChars($bounded));
        if ($clean === '') {
            return $exception::class;
        }

        return self::truncate(self::redactCredentials($clean), $maxLength);
    }

    public static function sanitizeFormCode(string $formCode, int $maxLength = 64): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $bounded = self::truncate($formCode, max($maxLength * 4, 256));

        return self::truncate(trim(self::stripControlChars($bounded, '')), $maxLength);
    }

    public static function sanitizeIdentifier(string $value, int $maxLength = 128): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $scanLimit = min(self::MAX_SCAN_BYTES, max($maxLength * 4 + 256, 4096));
        $bounded = self::truncate($value, $scanLimit);

        return self::truncate(self::redactCredentials(self::stripControlChars($bounded, '')), $maxLength);
    }

    public static function sanitizeText(string $value, int $maxLength = 128): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $scanLimit = min(self::MAX_SCAN_BYTES, max($maxLength * 4 + 256, 4096));
        $bounded = self::truncate($value, $scanLimit);

        return self::truncate(self::redactCredentials(self::stripControlChars($bounded)), $maxLength);
    }

    public static function redactCredentials(string $value): string
    {
        $working = strlen($value) > self::MAX_SCAN_BYTES
            ? self::truncate($value, self::MAX_SCAN_BYTES)
            : $value;

        // Redact URI / DSN userinfo credentials (including @ inside passwords and URL-encoded authority delimiters).
        $redacted = preg_replace(
            '#(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}(?:://|%3a%2f%2f))(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]])+(@|%40)#i',
            '$1[REDACTED]$2',
            $working,
        ) ?? $working;

        // Redact explicit Authorization / Proxy-Authorization header values across all auth schemes.
        $redacted = preg_replace(
            '#(?<![a-z0-9_-])((?:proxy-)?authorization["\']?\s*[:=]\s*["\']?(?:(?:bearer|basic|digest|token|api[_-]?key|key)\s+)?)[^\s,;\'"\])}]+#i',
            '$1[REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact standalone Bearer and Basic credentials without redacting ordinary English error prose.
        $redacted = preg_replace(
            '#\b(Bearer)\s+(?!(?:token|auth|authentication|authorization|header|scheme)\b)[^\s,;\'"\])}]+#i',
            '$1 [REDACTED]',
            $redacted,
        ) ?? $redacted;

        $redacted = preg_replace(
            '#\b(Basic)\s+(?!(?:authentication|auth|authorization|config|configuration|validation|error|check|mode|support|access|http|request|response)\b)[A-Za-z0-9+/]{4,}=*(?=[\s,;\'"\])}]|\z)#i',
            '$1 [REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact key=value, key: value, "key": "value", and 'key' => 'value' credentials (including compound keys and escaped quotes).
        return preg_replace(
            '#(?<![a-z0-9])((?:[a-z0-9_.-]*[_-])?(?:password|passwd|pwd|pass|secret(?:[_-]?key)?|token|(?:api|access|private|client|auth)[_-]?(?:key|secret|token)))(["\']?\s*(?:=>|[=:]|%3d)\s*)(?:"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\'|[^\s;&,\'")\]}]+)#i',
            '$1$2[REDACTED]',
            $redacted,
        ) ?? $redacted;
    }

    public static function stripControlChars(string $value, string $replacement = ' '): string
    {
        $utf8 = self::scrubUtf8($value);
        $stripped = preg_replace('/\p{Cc}/u', $replacement, $utf8);
        if ($stripped !== null) {
            if ($replacement === ' ') {
                return preg_replace('/ {2,}/', ' ', $stripped) ?? $stripped;
            }

            return $stripped;
        }

        $fallback = $utf8;
        do {
            $fallback = preg_replace('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]/', $replacement, $fallback, -1, $count) ?? '';
        } while ($count > 0);

        if ($replacement === ' ') {
            return preg_replace('/ {2,}/', ' ', $fallback) ?? $fallback;
        }

        return $fallback;
    }

    private static function scrubUtf8(string $value): string
    {
        if ($value === '' || preg_match('//u', $value) === 1) {
            return $value;
        }

        if (\function_exists('mb_scrub')) {
            return mb_scrub($value, 'UTF-8');
        }

        // Replace malformed UTF-8 byte sequences with '?' while preserving valid 1..4 byte UTF-8 codepoints.
        return preg_replace(
            '/[\x00-\x7f]+|[\xc2-\xdf][\x80-\xbf]|[\xe0][\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|[\xed][\x80-\x9f][\x80-\xbf]|[\xf0][\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|[\xf4][\x80-\x8f][\x80-\xbf]{2}|(.)/s',
            '$0',
            '',
        ) !== null ? (preg_replace_callback(
            '/([\x00-\x7f]+|[\xc2-\xdf][\x80-\xbf]|[\xe0][\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|[\xed][\x80-\x9f][\x80-\xbf]|[\xf0][\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|[\xf4][\x80-\x8f][\x80-\xbf]{2})|./s',
            static fn (array $m): string => ($m[1] ?? '') !== '' ? $m[1] : '?',
            $value,
        ) ?? $value) : $value;
    }

    private static function truncate(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }

        $utf8 = self::scrubUtf8($value);
        if (\function_exists('mb_substr')) {
            return mb_substr($utf8, 0, $maxLength, 'UTF-8');
        }

        if (strlen($utf8) <= $maxLength) {
            return $utf8;
        }

        $slice = substr($utf8, 0, $maxLength);
        // If byte-slicing cut through a multi-byte UTF-8 character, drop the trailing incomplete sequence.
        while ($slice !== '' && preg_match('//u', $slice) !== 1) {
            $slice = substr($slice, 0, -1);
        }

        return $slice;
    }
}
