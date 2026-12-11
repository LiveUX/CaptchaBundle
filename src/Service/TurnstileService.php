<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

final readonly class TurnstileService
{
    private const string VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    private const int MAX_TOKEN_LENGTH = 4096;
    private const int MAX_ATTEMPTS = 2;

    /**
     * @var list<string>
     */
    private array $allowedHostnames;

    /**
     * @param list<string> $allowedHostnames optional list of hostnames accepted from Turnstile siteverify responses
     */
    public function __construct(
        private ?HttpClientInterface $httpClient = null,
        private ?LoggerInterface $logger = null,
        private float $timeout = 5.0,
        array $allowedHostnames = [],
        private bool $enforceAction = false,
    ) {
        $normalized = [];
        foreach ($allowedHostnames as $host) {
            $clean = strtolower(trim($host));
            if ($clean !== '') {
                $normalized[] = $clean;
            }
        }
        $this->allowedHostnames = array_values(array_unique($normalized));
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

        $sanitized = preg_replace('/[^a-zA-Z0-9_-]/', '_', $clean) ?? '';
        $truncated = substr($sanitized, 0, 32);

        return $truncated !== '' ? $truncated : null;
    }

    public function verify(
        string $secretKey,
        string $token,
        ?string $clientIp = null,
        ?string $expectedAction = null,
    ): bool {
        $cleanToken = trim($token);
        $cleanSecret = trim($secretKey);
        if (
            $cleanToken === ''
            || strlen($cleanToken) > self::MAX_TOKEN_LENGTH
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

        $clampedTimeout = max(1.0, min(30.0, $this->timeout));
        // The same idempotency key lets a retry after a network error reuse the token without Cloudflare
        // rejecting it as already spent: https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
        $body['idempotency_key'] = self::uuidV4();

        try {
            $response = $this->sendWithRetry($body, $clampedTimeout);
            if ($response === null) {
                return false;
            }

            if ($response->getStatusCode() !== 200) {
                $this->logger?->warning('Cloudflare Turnstile returned a non-200 HTTP status.', [
                    'status' => $response->getStatusCode(),
                ]);

                return false;
            }

            $data = $response->toArray(false);
            if (($data['success'] ?? false) !== true) {
                $errorCodes = is_array($data['error-codes'] ?? null)
                    ? array_values(array_filter($data['error-codes'], static fn (mixed $v): bool => is_string($v)))
                    : [];
                $this->logger?->debug('Cloudflare Turnstile verification rejected token.', [
                    'error_codes' => $errorCodes,
                ]);

                return false;
            }

            if ($this->allowedHostnames !== []) {
                $hostname = is_string($data['hostname'] ?? null) ? strtolower(trim($data['hostname'])) : '';
                if ($hostname === '' || !in_array($hostname, $this->allowedHostnames, true)) {
                    $this->logger?->warning('Cloudflare Turnstile hostname mismatch.', [
                        'hostname' => $hostname,
                    ]);

                    return false;
                }
            }

            $normalizedExpectedAction = self::normalizeAction($expectedAction);
            if ($normalizedExpectedAction !== null) {
                $returnedAction = is_string($data['action'] ?? null) ? trim($data['action']) : '';
                if ($returnedAction !== '' && !hash_equals($normalizedExpectedAction, $returnedAction)) {
                    $this->logger?->warning('Cloudflare Turnstile action mismatch.', [
                        'expected' => $normalizedExpectedAction,
                        'actual' => $returnedAction,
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
                'error' => $e->getMessage(),
            ]);

            return false;
        }
    }

    /**
     * @param array<string, string> $body
     */
    private function sendWithRetry(array $body, float $timeout): ?ResponseInterface
    {
        if ($this->httpClient === null) {
            return null;
        }

        for ($attempt = 1;; ++$attempt) {
            try {
                $response = $this->httpClient->request('POST', self::VERIFY_URL, [
                    'body' => $body,
                    'timeout' => $timeout,
                    'max_duration' => $timeout,
                    'max_redirects' => 0,
                ]);
                // getStatusCode() waits for the response, so network errors are thrown here.
                $response->getStatusCode();

                return $response;
            } catch (TransportExceptionInterface $e) {
                if ($attempt >= self::MAX_ATTEMPTS) {
                    $this->logger?->warning('Cloudflare Turnstile verification request failed.', [
                        'exception_class' => $e::class,
                        'error' => $e->getMessage(),
                        'attempts' => $attempt,
                    ]);

                    return null;
                }

                $this->logger?->info('Cloudflare Turnstile verification request failed; retrying with the same idempotency key.', [
                    'error' => $e->getMessage(),
                ]);
            }
        }
    }

    private static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = \chr((\ord($bytes[6]) & 0x0F) | 0x40);
        $bytes[8] = \chr((\ord($bytes[8]) & 0x3F) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
