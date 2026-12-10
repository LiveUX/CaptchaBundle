<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\EventSubscriber;

use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;

/**
 * Verifies Hybrid CAPTCHA and Honeypot fields before password checking on configured form_login routes.
 */
final readonly class LoginCaptchaSubscriber implements EventSubscriberInterface
{
    /**
     * @param array<string, string> $routeFormMap Maps Symfony route names to CAPTCHA form codes.
     */
    public function __construct(
        private CaptchaVerifier $captchaVerifier,
        private RequestStack $requestStack,
        private array $routeFormMap = [],
        private string $tokenField = '_captcha_token',
        private string $honeypotField = '_hp_website',
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            // Run before UserProviderListener (1024) and CheckCredentialsListener (0)
            // so bots cannot query the user database or bypass CAPTCHA errors.
            CheckPassportEvent::class => ['onCheckPassport', 2048],
        ];
    }

    public function onCheckPassport(CheckPassportEvent $event): void
    {
        if ($this->routeFormMap === []) {
            return;
        }

        $request = $this->requestStack->getCurrentRequest();
        if ($request === null || !$request->isMethod('POST')) {
            return;
        }

        $route = (string) $request->attributes->get('_route', '');
        $formCode = $this->routeFormMap[$route] ?? null;
        if ($formCode === null) {
            return;
        }

        $token = (string) ($request->request->get($this->tokenField)
            ?? $request->request->get('cf-turnstile-response')
            ?? '');
        $honeypot = (string) $request->request->get($this->honeypotField, '');

        $error = $this->captchaVerifier->verify(
            token: $token,
            formCode: $formCode,
            clientIp: $request->getClientIp(),
            honeypotValue: $honeypot,
        );

        if ($error !== null) {
            throw new CustomUserMessageAuthenticationException($error);
        }
    }
}
