<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\EventSubscriber;

use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractLoginFormAuthenticator;
use Symfony\Component\Security\Http\Authenticator\AccessTokenAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Debug\TraceableAuthenticator;
use Symfony\Component\Security\Http\Authenticator\JsonLoginAuthenticator;
use Symfony\Component\Security\Http\Authenticator\LoginLinkAuthenticator;
use Symfony\Component\Security\Http\Authenticator\RememberMeAuthenticator;
use Symfony\Component\Security\Http\Authenticator\RemoteUserAuthenticator;
use Symfony\Component\Security\Http\Authenticator\X509Authenticator;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Symfony\Component\Security\Http\HttpUtils;

/**
 * Verifies Hybrid CAPTCHA and Honeypot fields before password checking on configured form_login routes.
 */
final readonly class LoginCaptchaSubscriber implements EventSubscriberInterface
{
    /**
     * @var array<string, string>
     */
    private array $routeFormMap;

    private ?string $tokenField;
    private ?string $honeypotField;

    /**
     * @param array<string, mixed> $routeFormMap maps Symfony route names or check_path URLs to CAPTCHA form codes
     */
    public function __construct(
        private CaptchaVerifier $captchaVerifier,
        private RequestStack $requestStack,
        array $routeFormMap = [],
        ?string $tokenField = null,
        ?string $honeypotField = null,
        private ?HttpUtils $httpUtils = null,
    ) {
        $cleanToken = trim((string) $tokenField);
        $cleanHoneypot = trim((string) $honeypotField);
        $this->tokenField = $cleanToken !== '' ? $cleanToken : null;
        $this->honeypotField = $cleanHoneypot !== '' ? $cleanHoneypot : null;

        $normalized = [];
        foreach ($routeFormMap as $routeOrPath => $formCode) {
            $key = trim($routeOrPath);
            if ($key === '') {
                continue;
            }
            if (str_starts_with($key, '/')) {
                $key = self::normalizePath($key);
            }
            $normalized[$key] = is_string($formCode) ? trim($formCode) : '';
        }
        $this->routeFormMap = $normalized;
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
        $authenticator = $event->getAuthenticator();
        while ($authenticator instanceof TraceableAuthenticator) {
            $authenticator = $authenticator->getAuthenticator();
        }
        if (
            $this->routeFormMap === []
            || $authenticator instanceof RememberMeAuthenticator
            || $authenticator instanceof LoginLinkAuthenticator
            || $authenticator instanceof AccessTokenAuthenticator
            || $authenticator instanceof X509Authenticator
            || $authenticator instanceof RemoteUserAuthenticator
        ) {
            return;
        }

        $request = $this->requestStack->getCurrentRequest();
        // JsonLoginAuthenticator and FormLoginAuthenticator (with post_only=false) can authenticate on GET/HEAD,
        // so enforce CAPTCHA on every method for login-form and JSON authenticators and on all unsafe methods for custom authenticators.
        if (
            $request === null
            || (
                $request->isMethodSafe()
                && !$authenticator instanceof JsonLoginAuthenticator
                && !$authenticator instanceof AbstractLoginFormAuthenticator
            )
        ) {
            return;
        }

        $rawRoute = $request->attributes->get('_route');
        $route = is_string($rawRoute) ? $rawRoute : '';
        $formCode = $this->resolveFormCode($route, $request);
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

    private function resolveFormCode(string $route, Request $request): ?string
    {
        if ($route !== '') {
            if (isset($this->routeFormMap[$route])) {
                return $this->routeFormMap[$route];
            }

            // Support Symfony localized routes (e.g. "app_login.tr" even when request locale is region-qualified like "tr_TR").
            $routeLocale = $request->attributes->get('_locale');
            $rawLocales = array_filter([
                $request->getLocale(),
                is_string($routeLocale) ? $routeLocale : '',
            ]);
            $candidates = [];
            foreach ($rawLocales as $loc) {
                $segments = preg_split('/[_-]/', $loc, -1, \PREG_SPLIT_NO_EMPTY) ?: [];
                for ($len = count($segments); $len >= 1; --$len) {
                    $slice = array_slice($segments, 0, $len);
                    $underscore = implode('_', $slice);
                    $hyphen = implode('-', $slice);
                    $candidates[] = $underscore;
                    if ($hyphen !== $underscore) {
                        $candidates[] = $hyphen;
                    }
                }
            }
            foreach (array_unique($candidates) as $locale) {
                $localeSuffix = '.' . $locale;
                if (str_ends_with($route, $localeSuffix)) {
                    $baseRoute = substr($route, 0, -strlen($localeSuffix));
                    if ($baseRoute !== '' && isset($this->routeFormMap[$baseRoute])) {
                        return $this->routeFormMap[$baseRoute];
                    }
                }
            }
        }

        $canonicalRoute = $request->attributes->get('_canonical_route');
        if (is_string($canonicalRoute) && $canonicalRoute !== '' && isset($this->routeFormMap[$canonicalRoute])) {
            return $this->routeFormMap[$canonicalRoute];
        }

        $matchedByPath = $this->routeFormMap[self::normalizePath($request->getPathInfo())] ?? null;
        if ($matchedByPath !== null) {
            return $matchedByPath;
        }

        if ($this->httpUtils !== null) {
            foreach ($this->routeFormMap as $configuredRouteOrPath => $formCode) {
                if (str_starts_with($configuredRouteOrPath, '/')) {
                    continue;
                }
                try {
                    if ($this->httpUtils->checkRequestPath($request, $configuredRouteOrPath)) {
                        return $formCode;
                    }
                } catch (\Throwable) {
                    // Guard against RouteNotFoundException or MissingMandatoryParametersException on unrelated routes (Symfony 6.4).
                    continue;
                }
            }
        }

        return null;
    }

    private static function normalizePath(string $path): string
    {
        $decoded = str_replace('\\', '/', rawurldecode($path));
        $collapsed = preg_replace('#/+#', '/', $decoded) ?? $decoded;

        $segments = [];
        foreach (explode('/', $collapsed) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                array_pop($segments);
                continue;
            }
            $segments[] = $segment;
        }

        return '/' . implode('/', $segments);
    }
}
