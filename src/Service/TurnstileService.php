<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final readonly class TurnstileService
{
    private const string VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

    public function __construct(
        private ?HttpClientInterface $httpClient = null,
        private ?LoggerInterface $logger = null,
        private float $timeout = 5.0,
    ) {
    }

    public function verify(string $secretKey, string $token, ?string $clientIp = null): bool
    {
        $cleanToken = trim($token);
        $cleanSecret = trim($secretKey);
        if ($cleanToken === '' || $cleanSecret === '' || $this->httpClient === null) {
            return false;
        }

        $body = [
            'secret' => $cleanSecret,
            'response' => $cleanToken,
        ];

        if ($clientIp !== null && trim($clientIp) !== '') {
            $body['remoteip'] = trim($clientIp);
        }

        try {
            $response = $this->httpClient->request('POST', self::VERIFY_URL, [
                'body' => $body,
                'timeout' => $this->timeout,
            ]);

            $data = $response->toArray(false);

            return ($data['success'] ?? false) === true;
        } catch (\Throwable $e) {
            $this->logger?->warning('Cloudflare Turnstile verification request failed.', [
                'error' => $e->getMessage(),
            ]);

            return false;
        }
    }
}
