<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final readonly class TurnstileService
{
    private const string VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    private const int MAX_TOKEN_LENGTH = 4096;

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

        try {
            $response = $this->httpClient->request('POST', self::VERIFY_URL, [
                'body' => $body,
                'timeout' => $clampedTimeout,
                'max_duration' => $clampedTimeout,
                'max_redirects' => 0,
            ]);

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
}
