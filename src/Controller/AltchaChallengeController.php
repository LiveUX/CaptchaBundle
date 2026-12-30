<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Controller;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Exception\ConflictingHeadersException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class AltchaChallengeController
{
    private const array SECURITY_HEADERS = [
        'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
        'Pragma' => 'no-cache',
        'Expires' => '0',
        'X-Content-Type-Options' => 'nosniff',
        'X-Robots-Tag' => 'noindex, nofollow',
    ];

    public function __construct(
        private AltchaService $altchaService,
        private CaptchaSettingsProviderInterface $settingsProvider,
        // RateLimiterFactoryInterface exists since symfony/rate-limiter 7.3, where `policy: compound` limiters are CompoundRateLimiterFactory.
        private RateLimiterFactory|RateLimiterFactoryInterface|null $rateLimiter = null,
        private ?TranslatorInterface $translator = null,
        private ?ClockInterface $clock = null,
        private ?LoggerInterface $logger = null,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
        if ($request->getRealMethod() !== 'GET' || !$request->isMethod('GET')) {
            return new JsonResponse(
                ['error' => 'Method not allowed.'],
                Response::HTTP_METHOD_NOT_ALLOWED,
                self::SECURITY_HEADERS + ['Allow' => 'GET'],
            );
        }

        // Enforce rate limit before querying the settings provider (avoids DB load during floods).
        if ($this->rateLimiter !== null) {
            $hasConflictingIpHeaders = false;
            try {
                $clientIp = $request->getClientIp();
            } catch (ConflictingHeadersException) {
                $hasConflictingIpHeaders = true;
                $remoteAddr = $request->server->get('REMOTE_ADDR');
                $clientIp = is_string($remoteAddr) ? $remoteAddr : null;
            }

            try {
                $rateLimitKey = self::normalizeRateLimitKey($clientIp);
                $limit = $this->rateLimiter->create($rateLimitKey)->consume(1);
            } catch (\Throwable $e) {
                $this->logger?->error('Rate limiter failed on ALTCHA challenge endpoint; failing closed.', [
                    'exception_class' => $e::class,
                    'error' => LogSanitizer::sanitizeException($e),
                ]);

                return new JsonResponse(
                    ['error' => 'CAPTCHA service is temporarily unavailable.'],
                    Response::HTTP_SERVICE_UNAVAILABLE,
                    self::SECURITY_HEADERS,
                );
            }

            if (!$limit->isAccepted()) {
                $message = 'Too many verification requests. Please wait a moment.';
                if ($this->translator !== null) {
                    try {
                        $translated = trim($this->translator->trans('error.rate_limited', [], CaptchaVerifier::TRANSLATION_DOMAIN));
                        if ($translated !== '' && $translated !== '0' && $translated !== 'error.rate_limited') {
                            $message = $translated;
                        }
                    } catch (\Throwable) {
                    }
                }

                $now = $this->clock !== null ? $this->clock->now()->getTimestamp() : time();
                $retryAfter = max(1, $limit->getRetryAfter()->getTimestamp() - $now);

                return new JsonResponse(
                    ['error' => $message],
                    Response::HTTP_TOO_MANY_REQUESTS,
                    self::SECURITY_HEADERS + ['Retry-After' => (string) $retryAfter],
                );
            }

            if ($hasConflictingIpHeaders) {
                return new JsonResponse(
                    ['error' => 'Invalid client IP headers.'],
                    Response::HTTP_BAD_REQUEST,
                    self::SECURITY_HEADERS,
                );
            }
        }

        try {
            $settings = $this->settingsProvider->getSettings();
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings for ALTCHA challenge endpoint.', [
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);

            return new JsonResponse(
                ['error' => 'CAPTCHA service is temporarily unavailable.'],
                Response::HTTP_SERVICE_UNAVAILABLE,
                self::SECURITY_HEADERS,
            );
        }

        if ($settings->effectiveProvider() !== CaptchaProvider::ALTCHA || $settings->enabledForms === []) {
            return new JsonResponse(
                ['error' => 'ALTCHA provider is not active.'],
                Response::HTTP_FORBIDDEN,
                self::SECURITY_HEADERS,
            );
        }

        $rawForm = $request->query->all()['form'] ?? null;
        $scope = is_string($rawForm) ? trim($rawForm) : '';

        if (preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $scope) !== 1 || !$settings->isFormEnabled($scope)) {
            return new JsonResponse(
                ['error' => 'CAPTCHA is not enabled for this form.'],
                Response::HTTP_FORBIDDEN,
                self::SECURITY_HEADERS,
            );
        }

        try {
            $challenge = $this->altchaService->createChallenge($settings->altchaDifficulty, $scope);
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to create ALTCHA challenge on endpoint.', [
                'form' => LogSanitizer::sanitizeFormCode($scope),
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);

            return new JsonResponse(
                ['error' => 'CAPTCHA service is not properly configured.'],
                Response::HTTP_SERVICE_UNAVAILABLE,
                self::SECURITY_HEADERS,
            );
        }

        return new JsonResponse($challenge, Response::HTTP_OK, self::SECURITY_HEADERS);
    }

    private static function normalizeRateLimitKey(?string $clientIp): string
    {
        if ($clientIp === null) {
            return 'unknown';
        }

        $clean = trim($clientIp);
        if ($clean === '') {
            return 'unknown';
        }

        $zonePos = strpos($clean, '%');
        if ($zonePos !== false) {
            $clean = substr($clean, 0, $zonePos);
        }

        $packed = @inet_pton($clean);
        if ($packed === false) {
            return 'unknown';
        }

        if (strlen($packed) === 4) {
            $ipv4 = inet_ntop($packed);

            return $ipv4 !== false ? $ipv4 : 'unknown';
        }

        // Normalize IPv4-mapped (::ffff:a.b.c.d), SIIT IPv4-translated (::ffff:0:a.b.c.d), and well-known NAT64 (64:ff9b::a.b.c.d)
        // addresses to canonical IPv4 so dual-stack requests share one bucket and NAT64 gateways never collapse all IPv4 users into one /64.
        if (
            strlen($packed) === 16
            && (
                str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")
                || str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00")
                || str_starts_with($packed, "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00")
            )
        ) {
            $embeddedIpv4 = inet_ntop(substr($packed, 12, 4));

            return $embeddedIpv4 !== false ? $embeddedIpv4 : 'unknown';
        }

        // Support RFC 8215 local-use NAT64 (64:ff9b:1::/48) across RFC 6052 /96, /64, /56, and /48 layouts (disambiguated left-to-right so trailing .0 IPv4 octets never mis-bucket).
        if (strlen($packed) === 16 && str_starts_with($packed, "\x00\x64\xff\x9b\x00\x01")) {
            $rawIpv4 = null;
            if (substr($packed, 6, 6) === "\x00\x00\x00\x00\x00\x00") {
                $rawIpv4 = substr($packed, 12, 4);
            } elseif ($packed[8] === "\x00") {
                if ($packed[6] !== "\x00" && substr($packed, 11, 5) === "\x00\x00\x00\x00\x00") {
                    $rawIpv4 = substr($packed, 6, 2) . substr($packed, 9, 2);
                } elseif ($packed[6] === "\x00" && $packed[7] !== "\x00" && substr($packed, 12, 4) === "\x00\x00\x00\x00") {
                    $rawIpv4 = $packed[7] . substr($packed, 9, 3);
                } elseif (substr($packed, 6, 2) === "\x00\x00" && substr($packed, 13, 3) === "\x00\x00\x00") {
                    $rawIpv4 = substr($packed, 9, 4);
                }
            }
            if ($rawIpv4 !== null) {
                $embeddedIpv4 = inet_ntop($rawIpv4);

                return $embeddedIpv4 !== false ? $embeddedIpv4 : 'unknown';
            }
        }

        // Normalize Teredo (2001:0000::/32, RFC 4380) and 6to4 (2002::/16) addresses to their embedded canonical IPv4 bucket.
        if (strlen($packed) === 16 && str_starts_with($packed, "\x20\x01\x00\x00")) {
            $teredoIpv4 = inet_ntop(substr($packed, 12, 4) ^ "\xff\xff\xff\xff");

            return $teredoIpv4 !== false ? $teredoIpv4 : 'unknown';
        }

        if (strlen($packed) === 16 && str_starts_with($packed, "\x20\x02")) {
            $sixToFourIpv4 = inet_ntop(substr($packed, 2, 4));

            return $sixToFourIpv4 !== false ? $sixToFourIpv4 : 'unknown';
        }

        // Bucket IPv6 addresses by /64 subnet prefix to prevent 2^64 address-rotation bypasses and storage exhaustion.
        return 'v6_' . bin2hex(substr($packed, 0, 8));
    }
}
