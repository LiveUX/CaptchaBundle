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

        $collapsed = self::collapseWhitespacePreservingNewlines($exception->getMessage());
        if ($collapsed === '') {
            return $exception::class;
        }

        return self::truncate(trim(self::stripControlChars(self::redactCredentials($collapsed))), $maxLength);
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
        $utf8 = self::scrubUtf8($preBounded);
        // Strip non-whitespace control/format characters first (catching NUL/ZWSP-split keywords) while keeping whitespace/newlines intact for redaction boundaries.
        $withoutInvisible = preg_replace('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\p{Cf}]/u', '', $utf8);
        if ($withoutInvisible === null) {
            $withoutInvisible = preg_replace('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\x8b-\x8f\xa8-\xae]|\xe2\x81[\xa0-\xaf]|\xef\xbb\xbf/', '', $utf8) ?? $utf8;
        }
        $collapsed = self::collapseWhitespacePreservingNewlines($withoutInvisible);
        $redactedFirst = self::redactCredentials($collapsed);
        $stripped = self::stripControlChars($redactedFirst, '');

        return self::truncate(self::redactCredentials($stripped), $maxLength);
    }

    public static function sanitizeText(string $value, int $maxLength = 128): string
    {
        if ($maxLength <= 0) {
            return '';
        }

        $collapsed = self::collapseWhitespacePreservingNewlines($value);

        return self::truncate(self::stripControlChars(self::redactCredentials($collapsed)), $maxLength);
    }

    public static function redactCredentials(string $value): string
    {
        $wasTruncated = strlen($value) > self::MAX_SCAN_BYTES;
        $working = $wasTruncated
            ? self::scrubUtf8(self::sliceUtf8Bytes($value, self::MAX_SCAN_BYTES))
            : self::scrubUtf8($value);

        // Possessive unescaped-run batching avoids PCRE2 JIT stack recursion on 8-16 KB quoted strings and handles escaped quotes, multiline values, and trailing backslashes at \z.
        $quotedVal = '\x5c"(?:[^\x5c"]++|\x5c{4}|\x5c{3}"|\x5c{1,2}(?!["\x5c])(?s:.|\z)|\x5c+\z)*+(?:\x5c{1,2}"|"|\z)'
            . '|\x5c\'(?:[^\x5c\']++|\x5c{4}|\x5c{3}\'|\x5c{1,2}(?![\'\x5c])(?s:.|\z)|\x5c+\z)*+(?:\x5c{1,2}\'|\'|\z)'
            . '|"(?:[^\x5c"]++|\x5c(?s:.|\z))*+(?:"|\z)'
            . '|\'(?:[^\x5c\']++|\x5c(?s:.|\z))*+(?:\'|\z)';

        // Redact URI / DSN userinfo credentials (including @ inside passwords and mixed URL-encoded authority delimiters).
        $redacted = preg_replace(
            '#(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}(?::|%3a)(?://|%2f%2f))(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]])+(@|%40)#i',
            '$1[REDACTED]$2',
            $working,
        ) ?? $working;

        // If input (or MAX_SCAN_BYTES slicing) cut inside scheme://[user]:pass@... before @, redact the authority without touching plain scheme://host:port.
        $portGuard = $wasTruncated ? '(?!\d{1,5}[\s/?\#\'",;)\]])' : '(?!\d{1,5}(?:[\s/?\#\'",;)\]]|\z))';
        $redacted = preg_replace(
            '#(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}(?::|%3a)(?://|%2f%2f))(?:(?::|%3a)(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]])+|(?:(?!%2f|%3f|%23|%3a)[^\s/?\#\'",;)\[\]:])+(?::|%3a)' . $portGuard . '(?:(?!%2f|%3f|%23)[^\s/?\#\'",;)\]])*)(?=[\s\'",;)\]]|\z)#i',
            '$1[REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact explicit Authorization / Proxy-Authorization / HTTP_AUTHORIZATION headers (quoted/escaped values, PHP =>, print_r [key] =>, Digest/AWS parameter lists, or <Scheme> <Token>).
        $redacted = preg_replace(
            '#(?<![a-z0-9_.-])((?:(?:redirect_)?http_)?(?:proxy[_-])?authorization(?:\x5c?["\']|\]|%5d|%22|%27)?\s*(?:=>|[=:]|%3d|%3a)\s*)(?:' . $quotedVal . '|(digest|aws4-hmac-sha256)(?:\s+|%20)[^\r\n;}\]]+|([a-z][a-z0-9._-]{0,31})(?:\s+|%20)[^\s,&;\'"\])\x5c}]+|[^\s,&;\'"\])\x5c}]+)#i',
            '$1[REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact standalone Bearer and Basic credentials without redacting ordinary English error prose.
        $redacted = preg_replace(
            '#\b(Bearer)(?:\s+|%20)(?!(?:token|auth|authentication|authorization|header|scheme)\b)[^\s,&;\'"\])\x5c}]+#i',
            '$1 [REDACTED]',
            $redacted,
        ) ?? $redacted;

        $redacted = preg_replace(
            '#\b(Basic)(?:\s+|%20)(?!(?:authentication|auth|authorization|config|configuration|validation|error|check|mode|support|access|http|request|response)\b)(?!(?-i:[a-z]+)(?![A-Za-z0-9+/=%]))[A-Za-z0-9+/]{4,}(?:={0,2}|(?:%3d){0,2})(?=[\s,&;\'"\])\x5c}]|\z)#i',
            '$1 [REDACTED]',
            $redacted,
        ) ?? $redacted;

        // Redact key=value, key: value, "key": "value", \"key\":\"value\", 'key' => 'value', [key] => value, and form[key]=value credentials.
        $redacted = preg_replace(
            '#(?<![a-z0-9_.-])([a-z0-9_.-]*(?:password|passwd|pwd|secret(?:[_-]?key)?|token|(?:api|access|private|client|auth|signing|encryption|master|hmac)[_-]?(?:key|secret|token))|(?:[a-z0-9_.-]*[_-])?pass|(?-i:[a-zA-Z0-9_.-]*[a-z0-9]Pass(?![a-z])))((?:\x5c?["\']|\]|%5d|%22|%27)?\s*(?:=>|[=:]|%3d|%3a)\s*)(?:' . $quotedVal . '|[^\s;&,\'")\]\x5c}]+)#i',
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
        $stripped = preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $replacement, $utf8);
        if ($stripped !== null) {
            if ($replacement === ' ') {
                return preg_replace('/ {2,}/', ' ', $stripped) ?? $stripped;
            }

            return $stripped;
        }

        $fallback = $utf8;
        do {
            $fallback = preg_replace('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\x8b-\x8f\xa8-\xae]|\xe2\x81[\xa0-\xaf]|\xef\xbb\xbf/', $replacement, $fallback, -1, $count) ?? '';
        } while ($count > 0);

        if ($replacement === ' ') {
            return preg_replace('/ {2,}/', ' ', $fallback) ?? $fallback;
        }

        return $fallback;
    }

    private static function collapseWhitespacePreservingNewlines(string $value): string
    {
        $bounded = strlen($value) > self::MAX_RAW_INPUT_BYTES
            ? self::sliceUtf8Bytes($value, self::MAX_RAW_INPUT_BYTES)
            : $value;
        $utf8 = self::scrubUtf8($bounded);
        $cleaned = preg_replace('/\p{Cf}/u', '', $utf8);
        if ($cleaned !== null) {
            $cleaned = preg_replace('/[\p{Zl}\p{Zp}]/u', "\n", $cleaned) ?? $cleaned;
            $cleaned = preg_replace('/[^\P{Cc}\t\r\n]+/u', ' ', $cleaned) ?? $cleaned;
        } else {
            $cleaned = preg_replace('/\xe2\x80[\x8b-\x8f\xa9-\xae]|\xe2\x81[\xa0-\xaf]|\xef\xbb\xbf/', '', $utf8) ?? $utf8;
            $cleaned = str_replace(["\xe2\x80\xa8", "\xe2\x80\xa9"], "\n", $cleaned);
            $cleaned = preg_replace('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\xc2[\x80-\x9f]/', ' ', $cleaned) ?? $cleaned;
        }
        $horizontal = preg_replace('/[^\S\r\n]+/', ' ', $cleaned) ?? $cleaned;
        $lines = preg_replace('/ *[\r\n][\r\n ]*/', "\n", $horizontal) ?? $horizontal;

        return trim($lines, " \n");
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
