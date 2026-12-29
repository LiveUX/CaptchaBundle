<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Internal;

/**
 * Redacts DSN/URI/header/key-value/JWT credentials and strips control characters from logged or profiled strings.
 *
 * @internal
 */
final class LogSanitizer
{
    private const int MAX_RAW_INPUT_BYTES = 65536;
    private const int MAX_SCAN_BYTES = 16384;

    public static function sanitizeException(\Throwable $exception, int $maxLength = 256): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $preBounded = self::sliceUtf8Bytes($exception->getMessage(), self::MAX_RAW_INPUT_BYTES);
        $clean = trim(self::stripControlChars($preBounded));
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

        $preBounded = self::sliceUtf8Bytes($formCode, max($maxLength * 8, 1024));

        return self::truncate(trim(self::stripControlChars($preBounded, '')), $maxLength);
    }

    public static function sanitizeIdentifier(string $value, int $maxLength = 128): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $preBounded = self::sliceUtf8Bytes($value, self::MAX_RAW_INPUT_BYTES);
        $clean = self::stripControlChars($preBounded, '');

        return self::truncate(self::redactCredentials($clean), $maxLength);
    }

    public static function sanitizeText(string $value, int $maxLength = 128): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $preBounded = self::sliceUtf8Bytes($value, self::MAX_RAW_INPUT_BYTES);
        $clean = self::stripControlChars($preBounded);

        return self::truncate(self::redactCredentials($clean), $maxLength);
    }

    public static function redactCredentials(string $value): string
    {
        $wasTruncated = strlen($value) > self::MAX_SCAN_BYTES;
        $working = $wasTruncated
            ? self::scrubUtf8(self::sliceUtf8Bytes($value, self::MAX_SCAN_BYTES))
            : self::scrubUtf8($value);

        // Redact URI / DSN userinfo credentials (including @ inside passwords and URL-encoded authority delimiters).
        $redacted = preg_replace(
            '#(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}(?:://|%3a%2f%2f))(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]])+(@|%40)#i',
            '$1[REDACTED]$2',
            $working,
        ) ?? $working;

        // If truncation cut inside scheme://user:pass@... before the @ delimiter, redact the trailing user:pass authority.
        if ($wasTruncated) {
            $redacted = preg_replace(
                '#(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}(?:://|%3a%2f%2f))(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]:])+:(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]])*\z#i',
                '$1[REDACTED]',
                $redacted,
            ) ?? $redacted;
        }

        // Redact explicit Authorization / Proxy-Authorization headers (quoted values, Digest/AWS parameter lists, or <Scheme> <Token>).
        $redacted = preg_replace(
            '#(?<![a-z0-9_.-])((?:proxy-)?authorization["\']?\s*[:=]\s*)(?:"(?:\\\\.|[^"\\\\])*(?:"|\z)|\'(?:\\\\.|[^\'\\\\])*(?:\'|\z)|(digest|aws4-hmac-sha256)\s+[^\r\n;}\]]+|([a-z][a-z0-9._-]{0,31})\s+[^\s,;\'"\])}]+|[^\s,;\'"\])}]+)#i',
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

        // Redact key=value, key: value, "key": "value", and 'key' => 'value' credentials (snake_case, kebab-case, camelCase, escaped or truncated quotes).
        $redacted = preg_replace(
            '#(?<![a-z0-9_.-])([a-z0-9_.-]*(?:password|passwd|pwd|secret(?:[_-]?key)?|token|(?:api|access|private|client|auth|signing|encryption|master|hmac)[_-]?(?:key|secret|token))|(?:[a-z0-9_.-]*[_-])?pass)(["\']?\s*(?:=>|[=:]|%3d)\s*)(?:"(?:\\\\.|[^"\\\\])*(?:"|\z)|\'(?:\\\\.|[^\'\\\\])*(?:\'|\z)|[^\s;&,\'")\]}]+)#i',
            '$1$2[REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact standalone 3-segment base64url JWTs.
        return preg_replace(
            '#\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b#',
            '[REDACTED]',
            $redacted,
        ) ?? $redacted;
    }

    public static function stripControlChars(string $value, string $replacement = ' '): string
    {
        $bounded = strlen($value) > self::MAX_RAW_INPUT_BYTES
            ? self::sliceUtf8Bytes($value, self::MAX_RAW_INPUT_BYTES)
            : $value;
        $utf8 = self::scrubUtf8($bounded);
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

    private static function sliceUtf8Bytes(string $value, int $maxBytes): string
    {
        if ($maxBytes <= 0 || $value === '') {
            return '';
        }
        if (strlen($value) <= $maxBytes) {
            return $value;
        }

        $slice = substr($value, 0, $maxBytes);
        $len = strlen($slice);
        // Trim at most 3 trailing bytes if byte-slicing cut across a multi-byte UTF-8 sequence.
        $tailStart = max(0, $len - 4);
        for ($cut = 0; $cut < 3 && $len - $cut > $tailStart; ++$cut) {
            $byte = \ord($slice[$len - 1 - $cut]);
            if ($byte < 0x80) {
                break;
            }
            if (($byte & 0xC0) === 0xC0) {
                $expectedLen = ($byte & 0xE0) === 0xC0 ? 2 : (($byte & 0xF0) === 0xE0 ? 3 : (($byte & 0xF8) === 0xF0 ? 4 : 1));
                if ($cut + 1 < $expectedLen) {
                    $slice = substr($slice, 0, $len - 1 - $cut);
                }
                break;
            }
        }

        return $slice;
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
        return preg_replace_callback(
            '/([\x00-\x7f]+|[\xc2-\xdf][\x80-\xbf]|[\xe0][\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|[\xed][\x80-\x9f][\x80-\xbf]|[\xf0][\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|[\xf4][\x80-\x8f][\x80-\xbf]{2})|./s',
            static fn (array $m): string => ($m[1] ?? '') !== '' ? $m[1] : '?',
            $value,
        ) ?? $value;
    }

    private static function truncate(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }

        // Bound byte scan before UTF-8 scrubbing (1 UTF-8 codepoint is at most 4 bytes).
        $byteBounded = self::sliceUtf8Bytes($value, min(self::MAX_RAW_INPUT_BYTES, $maxLength * 4));
        $utf8 = self::scrubUtf8($byteBounded);
        if (\function_exists('mb_substr')) {
            return mb_substr($utf8, 0, $maxLength, 'UTF-8');
        }

        if (strlen($utf8) <= $maxLength) {
            return $utf8;
        }

        $slice = substr($utf8, 0, $maxLength);
        while ($slice !== '' && preg_match('//u', $slice) !== 1) {
            $slice = substr($slice, 0, -1);
        }

        return $slice;
    }
}
