<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Controller;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class AltchaChallengeController
{
    public function __construct(
        private AltchaService $altchaService,
        private CaptchaSettingsProviderInterface $settingsProvider,
        private ?RateLimiterFactory $rateLimiter = null,
        private ?TranslatorInterface $translator = null,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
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

                return new JsonResponse(
                    ['error' => $message],
                    Response::HTTP_TOO_MANY_REQUESTS,
                    ['Cache-Control' => 'no-store, private'],
                );
            }
        }

        $settings = $this->settingsProvider->getSettings();
        $challenge = $this->altchaService->createChallenge($settings->altchaDifficulty);

        return new JsonResponse($challenge, Response::HTTP_OK, [
            'Cache-Control' => 'no-store, private',
        ]);
    }
}
