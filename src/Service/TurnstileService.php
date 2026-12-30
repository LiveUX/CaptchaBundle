<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final readonly class TurnstileService
{
    private const string VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    private const int MAX_TOKEN_LENGTH = 4096;
    private const int MAX_RESPONSE_BYTES = 16384;
    private const int MAX_ATTEMPTS = 2;

    private float $timeout;
    private bool $enforceAction;

    /**
     * @var list<string>
     */
    private array $allowedHostnames;

    /**
     * @param array<array-key, mixed> $allowedHostnames optional list of hostnames accepted from Turnstile siteverify responses
     */
    public function __construct(
        private ?HttpClientInterface $httpClient = null,
        private ?LoggerInterface $logger = null,
        ?float $timeout = 5.0,
        array $allowedHostnames = [],
        ?bool $enforceAction = false,
    ) {
        $this->timeout = $timeout ?? 5.0;
        $this->enforceAction = $enforceAction ?? false;
        $normalized = [];
        foreach ($allowedHostnames as $host) {
            if (!is_string($host)) {
                continue;
            }
            foreach (explode(',', $host) as $part) {
                $trimmedPart = trim($part);
                if ($trimmedPart === '') {
                    continue;
                }
                $normalized[] = self::normalizeAllowedHostname($trimmedPart, $part);
            }
        }
        $this->allowedHostnames = array_values(array_unique($normalized));
    }

    /**
     * @return list<string>
     */
    public function getAllowedHostnames(): array
    {
        return $this->allowedHostnames;
    }

    public function hasHttpClient(): bool
    {
        return $this->httpClient !== null;
    }

    public function isActionEnforced(): bool
    {
        return $this->enforceAction;
    }

    public static function normalizeAllowedHostname(string $trimmedPart, ?string $rawInput = null): string
    {
        $display = $rawInput ?? $trimmedPart;
        if (str_starts_with($trimmedPart, '.') || str_contains($trimmedPart, '..') || trim($trimmedPart, '.') === '') {
            throw new \InvalidArgumentException(sprintf('Invalid Turnstile allowed hostname "%s". Use exact bare hostnames without leading or consecutive dots, wildcards, scheme, port, or path.', $display));
        }

        $clean = self::normalizeHostname($trimmedPart);
        if ($clean !== '' && preg_match('/[^\x00-\x7f]/', $clean) === 1) {
            if (!\function_exists('idn_to_ascii') && preg_match('/^[\p{L}\p{M}\p{N}.-]+\z/u', $clean) === 1) {
                throw new \InvalidArgumentException(sprintf('Invalid Turnstile allowed hostname "%s". Install the PHP intl extension or configure ASCII punycode (xn--...).', $display));
            }

            throw new \InvalidArgumentException(sprintf('Invalid Turnstile allowed hostname "%s". Use exact bare hostnames without leading or consecutive dots, wildcards, scheme, port, or path.', $display));
        }
        if (
            $clean === ''
            || strlen($clean) > 253
            || str_starts_with($clean, '.')
            || str_contains($clean, '..')
            || preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $clean) !== 1
        ) {
            throw new \InvalidArgumentException(sprintf('Invalid Turnstile allowed hostname "%s". Use exact bare hostnames without leading or consecutive dots, wildcards, scheme, port, or path.', $display));
        }

        return $clean;
    }

    public static function normalizeAction(?string $action): ?string
    {
        if ($action === null) {
            return null;
        }

        $clean = trim($action);
        if ($clean === '') {
            return null;
        }

        // Preserve simple Turnstile-safe actions verbatim while hashing codes with '.' / ':' or length > 32 to prevent cross-form collisions.
        if (preg_match('/^[a-zA-Z0-9_-]{1,32}\z/', $clean) === 1) {
            return $clean;
        }

        $sanitized = preg_replace('/[^a-zA-Z0-9_-]/u', '_', $clean) ?? preg_replace('/[^a-zA-Z0-9_-]/', '_', $clean) ?? '';
        $hash = substr(hash('sha256', $clean), 0, 11);

        return substr($sanitized, 0, 20) . '_' . $hash;
    }

    public function verify(
        #[\SensitiveParameter]
        string $secretKey,
        #[\SensitiveParameter]
        string $token,
        ?string $clientIp = null,
        ?string $expectedAction = null,
    ): bool {
        if (strlen($token) > self::MAX_TOKEN_LENGTH || strlen($secretKey) > self::MAX_TOKEN_LENGTH) {
            return false;
        }
        $cleanToken = trim($token);
        $cleanSecret = trim($secretKey);
        if (
            $cleanToken === ''
            || preg_match('/^[\x21-\x7e]+\z/', $cleanToken) !== 1
            || $cleanSecret === ''
            || $this->httpClient === null
        ) {
            return false;
        }

        $body = [
            'secret' => $cleanSecret,
            'response' => $cleanToken,
        ];

        if ($clientIp !== null) {
            $cleanIp = trim($clientIp);
            if ($cleanIp !== '' && filter_var($cleanIp, \FILTER_VALIDATE_IP) !== false) {
                $body['remoteip'] = $cleanIp;
            }
        }

        $safeTimeout = is_finite($this->timeout) ? $this->timeout : 5.0;
        $clampedTimeout = max(1.0, min(30.0, $safeTimeout));
        // The same idempotency key lets a retry after a network error reuse the token without Cloudflare
        // rejecting it as already spent: https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
        $body['idempotency_key'] = self::uuidV4();

        try {
            $result = $this->sendWithRetry($body, $clampedTimeout);
            if ($result === null) {
                return false;
            }

            if ($result['status'] !== 200) {
                $this->logger?->warning('Cloudflare Turnstile returned a non-200 HTTP status.', [
                    'status' => $result['status'],
                ]);

                return false;
            }

            if (strlen($result['content']) > self::MAX_RESPONSE_BYTES) {
                $this->logger?->warning('Cloudflare Turnstile response exceeded maximum allowed size.');

                return false;
            }

            $data = json_decode($result['content'], true, 16, \JSON_THROW_ON_ERROR);
            if (!is_array($data) || ($data['success'] ?? false) !== true) {
                $errorCodes = [];
                if (is_array($data) && is_array($data['error-codes'] ?? null)) {
                    foreach ($data['error-codes'] as $code) {
                        if (is_string($code)) {
                            $errorCodes[] = self::sanitizeForLog($code);
                        }
                    }
                }
                $this->logger?->debug('Cloudflare Turnstile verification rejected token.', [
                    'error_codes' => $errorCodes,
                ]);

                return false;
            }

            if ($this->allowedHostnames !== []) {
                $hostname = is_string($data['hostname'] ?? null) ? self::normalizeHostname($data['hostname']) : '';
                if ($hostname === '' || !in_array($hostname, $this->allowedHostnames, true)) {
                    $this->logger?->warning('Cloudflare Turnstile hostname mismatch.', [
                        'hostname' => self::sanitizeForLog($hostname),
                    ]);

                    return false;
                }
            }

            $normalizedExpectedAction = self::normalizeAction($expectedAction);
            if ($normalizedExpectedAction !== null) {
                if (array_key_exists('action', $data) && $data['action'] !== null && !is_string($data['action'])) {
                    $this->logger?->warning('Cloudflare Turnstile returned non-string action.', [
                        'expected' => $normalizedExpectedAction,
                    ]);

                    return false;
                }
                $returnedAction = is_string($data['action'] ?? null) ? trim($data['action']) : '';
                if ($returnedAction !== '' && !hash_equals($normalizedExpectedAction, $returnedAction)) {
                    $this->logger?->warning('Cloudflare Turnstile action mismatch.', [
                        'expected' => $normalizedExpectedAction,
                        'actual' => self::sanitizeForLog($returnedAction),
                    ]);

                    return false;
                }
                if ($this->enforceAction && $returnedAction === '') {
                    $this->logger?->warning('Cloudflare Turnstile response omitted required action.', [
                        'expected' => $normalizedExpectedAction,
                    ]);

                    return false;
                }
            }

            return true;
        } catch (\Throwable $e) {
            $this->logger?->warning('Cloudflare Turnstile verification request failed.', [
                'exception_class' => $e::class,
                'error' => self::sanitizeExceptionMessage($e->getMessage(), $cleanSecret, $cleanToken),
            ]);

            return false;
        }
    }

    /**
     * @param array<string, string> $body
     *
     * @return array{status: int, content: string}|null
     */
    private function sendWithRetry(#[\SensitiveParameter] array $body, float $timeout): ?array
    {
        if ($this->httpClient === null) {
            return null;
        }

        $deadlineNs = hrtime(true) + (int) round($timeout * 1_000_000_000);

        for ($attempt = 1;; ++$attempt) {
            if ($attempt === 1) {
                $attemptTimeout = $timeout;
            } else {
                $remaining = ($deadlineNs - hrtime(true)) / 1_000_000_000.0;
                if ($remaining < 0.25) {
                    $this->logger?->warning('Cloudflare Turnstile verification retry budget exhausted before completion.', [
                        'attempts' => $attempt - 1,
                    ]);

                    return null;
                }
                $attemptTimeout = min($remaining, 10.0);
            }
            $response = null;
            try {
                $response = $this->httpClient->request('POST', self::VERIFY_URL, [
                    'headers' => [
                        'Accept' => 'application/json',
                        // Disable transparent decompression so on_progress byte limits match inflated memory size.
                        'Accept-Encoding' => 'identity',
                    ],
                    'body' => $body,
                    'timeout' => $attemptTimeout,
                    'max_duration' => $attemptTimeout,
                    'max_redirects' => 0,
                    /*
                     * @param array<string, mixed> $info
                     */
                    'on_progress' => static function (int $dlNow, int $dlSize, array $info = []): void {
                        if (($info['canceled'] ?? false) === true) {
                            return;
                        }
                        $httpCode = is_int($info['http_code'] ?? null) ? $info['http_code'] : 0;
                        if ($httpCode >= 300) {
                            if ($dlNow > self::MAX_RESPONSE_BYTES * 4) {
                                throw new \OverflowException('Turnstile error response exceeded maximum allowed size.');
                            }

                            return;
                        }
                        if ($dlNow > self::MAX_RESPONSE_BYTES || $dlSize > self::MAX_RESPONSE_BYTES) {
                            throw new \OverflowException('Turnstile response exceeded maximum allowed size.');
                        }
                    },
                ]);
                // Read both status and body inside the retry block so mid-stream network resets also retry idempotently.
                $status = $response->getStatusCode();
                if (($status === 408 || ($status >= 500 && $status !== 501 && $status !== 505)) && $attempt < self::MAX_ATTEMPTS) {
                    $response->cancel();
                    $this->logger?->info('Cloudflare Turnstile returned a transient error status; retrying with the same idempotency key.', [
                        'status' => $status,
                    ]);

                    continue;
                }
                if ($status !== 200) {
                    $response->cancel();

                    return ['status' => $status, 'content' => ''];
                }

                return ['status' => 200, 'content' => $response->getContent(false)];
            } catch (TransportExceptionInterface $e) {
                if ($e->getPrevious() instanceof \OverflowException) {
                    $errStatus = $response !== null && is_int($response->getInfo('http_code')) ? $response->getInfo('http_code') : 0;
                    if (($errStatus === 408 || ($errStatus >= 500 && $errStatus !== 501 && $errStatus !== 505)) && $attempt < self::MAX_ATTEMPTS) {
                        $this->logger?->info('Cloudflare Turnstile returned a transient error status; retrying with the same idempotency key.', [
                            'status' => $errStatus,
                        ]);

                        continue;
                    }
                    if ($errStatus !== 0 && $errStatus !== 200) {
                        return ['status' => $errStatus, 'content' => ''];
                    }
                    $this->logger?->warning('Cloudflare Turnstile response aborted due to excessive size.');

                    return null;
                }
                $sanitizedError = self::sanitizeExceptionMessage(
                    $e->getMessage(),
                    $body['secret'] ?? '',
                    $body['response'] ?? '',
                );
                if ($attempt >= self::MAX_ATTEMPTS) {
                    $this->logger?->warning('Cloudflare Turnstile verification request failed.', [
                        'exception_class' => $e::class,
                        'error' => $sanitizedError,
                        'attempts' => $attempt,
                    ]);

                    return null;
                }

                $this->logger?->info('Cloudflare Turnstile verification request failed; retrying with the same idempotency key.', [
                    'error' => $sanitizedError,
                ]);
            }
        }
    }

    private static function normalizeHostname(string $hostname): string
    {
        if (preg_match('/[\x00-\x1f\x7f]/', $hostname) === 1) {
            return $hostname;
        }
        $trimmed = rtrim(trim($hostname), '.');
        $clean = \function_exists('mb_strtolower') ? mb_strtolower($trimmed, 'UTF-8') : strtolower($trimmed);
        if ($clean !== '' && \function_exists('idn_to_ascii') && preg_match('/[^\x00-\x7f]/', $clean) === 1 && preg_match('#[/:?\\\\\s*\#@\x00-\x1f\x7f]#', $clean) !== 1) {
            $ascii = idn_to_ascii($clean, \IDNA_NONTRANSITIONAL_TO_ASCII, \INTL_IDNA_VARIANT_UTS46);
            if (is_string($ascii) && $ascii !== '') {
                return rtrim(strtolower($ascii), '.');
            }
        }

        return $clean;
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

    private static function sanitizeForLog(string $value): string
    {
        return LogSanitizer::sanitizeIdentifier($value, 128);
    }

    private static function sanitizeExceptionMessage(
        string $message,
        #[\SensitiveParameter]
        string $secret = '',
        #[\SensitiveParameter]
        string $token = '',
    ): string {
        $redacted = LogSanitizer::redactCredentials(LogSanitizer::stripControlChars($message));
        $candidates = [];
        if ($secret !== '') {
            $candidates[] = ['value' => $secret, 'minNormalizedLen' => 1];
        }
        // Skip short (<6 byte) client tokens so 1-character inputs like "@" or "e" cannot corrupt delimiters or diagnostic prose.
        if (strlen($token) >= 6) {
            $candidates[] = ['value' => $token, 'minNormalizedLen' => 6];
        }
        foreach ($candidates as $candidate) {
            $sensitive = $candidate['value'];
            $normalizedSensitive = LogSanitizer::stripControlChars($sensitive);
            $rawVariants = [$sensitive, rawurlencode($sensitive), urlencode($sensitive)];
            if (strlen($normalizedSensitive) >= $candidate['minNormalizedLen']) {
                $rawVariants[] = $normalizedSensitive;
            }
            foreach (array_unique($rawVariants) as $variant) {
                if (!str_contains($redacted, $variant)) {
                    continue;
                }
                $parts = explode('[REDACTED]', $redacted);
                foreach ($parts as &$part) {
                    if (str_contains($part, $variant)) {
                        $part = str_replace($variant, '[REDACTED]', $part);
                    }
                }
                unset($part);
                $redacted = implode('[REDACTED]', $parts);
            }
        }

        return LogSanitizer::sanitizeText($redacted, 128);
    }

    private static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = \chr((\ord($bytes[6]) & 0x0F) | 0x40);
        $bytes[8] = \chr((\ord($bytes[8]) & 0x3F) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
