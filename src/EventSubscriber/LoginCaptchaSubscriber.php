<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\EventSubscriber;

use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\RememberMeAuthenticator;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;

/**
 * Verifies Hybrid CAPTCHA and Honeypot fields before password checking on configured form_login routes.
 */
final readonly class LoginCaptchaSubscriber implements EventSubscriberInterface
{
    /**
     * @param array<string, string> $routeFormMap maps Symfony route names to CAPTCHA form codes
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
        if ($this->routeFormMap === [] || $event->getAuthenticator() instanceof RememberMeAuthenticator) {
            return;
        }

        $request = $this->requestStack->getCurrentRequest();
        if ($request === null || !$request->isMethod('POST')) {
            return;
        }

        $rawRoute = $request->attributes->get('_route');
        $route = is_string($rawRoute) ? $rawRoute : '';
        $formCode = ($route !== '' ? ($this->routeFormMap[$route] ?? null) : null)
            ?? ($this->routeFormMap[$request->getPathInfo()] ?? null);
        if ($formCode === null) {
            return;
        }

        $error = $this->captchaVerifier->verifyRequest(
            request: $request,
            formCode: $formCode,
            tokenField: $this->tokenField,
            honeypotField: $this->honeypotField,
        );

        if ($error !== null) {
            throw new CustomUserMessageAuthenticationException($error);
        }
    }
}
