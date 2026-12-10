<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Controller;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class AltchaChallengeController
{
    private const array SECURITY_HEADERS = [
        'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
        'Pragma' => 'no-cache',
        'X-Robots-Tag' => 'noindex, nofollow',
    ];

    public function __construct(
        private AltchaService $altchaService,
        private CaptchaSettingsProviderInterface $settingsProvider,
        private ?RateLimiterFactory $rateLimiter = null,
        private ?TranslatorInterface $translator = null,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
        // Enforce rate limit before querying the settings provider (avoids DB load during floods).
        if ($this->rateLimiter !== null) {
            $ip = $request->getClientIp() ?? 'unknown';
            $limit = $this->rateLimiter->create($ip)->consume(1);
            if (!$limit->isAccepted()) {
                $message = $this->translator !== null
                    ? $this->translator->trans('error.rate_limited', [], CaptchaVerifier::TRANSLATION_DOMAIN)
                    : 'Too many verification requests. Please wait a moment.';

                if ($message === 'error.rate_limited') {
                    $message = 'Too many verification requests. Please wait a moment.';
                }

                $retryAfter = max(1, $limit->getRetryAfter()->getTimestamp() - time());

                return new JsonResponse(
                    ['error' => $message],
                    Response::HTTP_TOO_MANY_REQUESTS,
                    self::SECURITY_HEADERS + ['Retry-After' => (string) $retryAfter],
                );
            }
        }

        $settings = $this->settingsProvider->getSettings();
        if ($settings->effectiveProvider() !== CaptchaProvider::ALTCHA || $settings->enabledForms === []) {
            return new JsonResponse(
                ['error' => 'ALTCHA provider is not active.'],
                Response::HTTP_FORBIDDEN,
                self::SECURITY_HEADERS,
            );
        }

        $rawForm = $request->query->all()['form'] ?? null;
        $scope = is_string($rawForm) && trim($rawForm) !== '' && strlen(trim($rawForm)) <= 64
            ? trim($rawForm)
            : null;

        if ($scope !== null && !$settings->isFormEnabled($scope)) {
            return new JsonResponse(
                ['error' => 'CAPTCHA is not enabled for this form.'],
                Response::HTTP_FORBIDDEN,
                self::SECURITY_HEADERS,
            );
        }

        $challenge = $this->altchaService->createChallenge($settings->altchaDifficulty, $scope);

        return new JsonResponse($challenge, Response::HTTP_OK, self::SECURITY_HEADERS);
    }
}
