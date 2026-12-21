<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\EventSubscriber;

use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractLoginFormAuthenticator;
use Symfony\Component\Security\Http\Authenticator\AbstractPreAuthenticatedAuthenticator;
use Symfony\Component\Security\Http\Authenticator\AccessTokenAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Debug\TraceableAuthenticator;
use Symfony\Component\Security\Http\Authenticator\JsonLoginAuthenticator;
use Symfony\Component\Security\Http\Authenticator\LoginLinkAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Credentials\CredentialsInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\RememberMeAuthenticator;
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
     * @param array<int|string, mixed> $routeFormMap maps Symfony route names or check_path URLs to CAPTCHA form codes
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
            if (!is_string($routeOrPath)) {
                throw new \InvalidArgumentException('login_routes must map non-empty route names or URL paths to form codes, not numeric keys.');
            }
            $key = trim($routeOrPath);
            if ($key === '') {
                continue;
            }
            if (ctype_digit($key)) {
                throw new \InvalidArgumentException('login_routes must map non-empty route names or URL paths to form codes, not numeric keys.');
            }
            if (str_starts_with($key, '/')) {
                $key = self::normalizePath($key);
            }
            $cleanFormCode = is_string($formCode) ? trim($formCode) : '';
            if (array_key_exists($key, $normalized) && $normalized[$key] !== $cleanFormCode) {
                throw new \InvalidArgumentException(sprintf('Duplicate normalized login_routes entry "%s" maps to conflicting form codes ("%s" and "%s").', $key, $normalized[$key], $cleanFormCode));
            }
            $normalized[$key] = $cleanFormCode;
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
            || $authenticator instanceof AbstractPreAuthenticatedAuthenticator
            || is_a($authenticator, 'Symfony\Component\Security\Http\Authenticator\OidcLoginAuthenticator')
        ) {
            return;
        }

        $request = $this->requestStack->getCurrentRequest();
        // Check getRealMethod() instead of isMethodSafe() so X-HTTP-Method-Override: OPTIONS on POST and HTTP QUERY bodies cannot bypass CAPTCHA,
        // and enforce CAPTCHA on real GET/HEAD/OPTIONS/TRACE whenever the authenticator checks credentials (FormLogin, JsonLogin, or CredentialsInterface).
        if (
            $request === null
            || (
                \in_array($request->getRealMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true)
                && !$authenticator instanceof JsonLoginAuthenticator
                && !$authenticator instanceof AbstractLoginFormAuthenticator
                && !self::hasCredentialsBadge($event->getPassport())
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

            if (str_contains($route, '.')) {
                // Support Symfony localized routes (e.g. "app_login.tr" even when request locale is region-qualified like "tr_TR").
                $routeLocale = $request->attributes->get('_locale');
                $rawLocales = array_filter(
                    [
                        $request->getLocale(),
                        is_string($routeLocale) ? $routeLocale : '',
                    ],
                    static fn (string $value): bool => $value !== '',
                );
                $candidates = [];
                foreach ($rawLocales as $loc) {
                    if (strlen($loc) > 64) {
                        continue;
                    }
                    $segments = array_slice(preg_split('/[_-]/', $loc, 9, \PREG_SPLIT_NO_EMPTY) ?: [], 0, 8);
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

    private static function hasCredentialsBadge(Passport $passport): bool
    {
        foreach ($passport->getBadges() as $badge) {
            if ($badge instanceof CredentialsInterface) {
                return true;
            }
        }

        return false;
    }

    /**
     * @internal
     */
    public static function normalizePath(string $path): string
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
