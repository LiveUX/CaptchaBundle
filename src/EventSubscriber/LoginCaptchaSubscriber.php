<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\EventSubscriber;

use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\Exception\MethodNotAllowedException;
use Symfony\Component\Routing\Exception\ResourceNotFoundException;
use Symfony\Component\Routing\Matcher\RequestMatcherInterface;
use Symfony\Component\Routing\Matcher\UrlMatcherInterface;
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

    /**
     * @var array<string, string>
     */
    private array $namedRouteFormMap;

    private ?string $tokenField;
    private ?string $honeypotField;
    private UrlMatcherInterface|RequestMatcherInterface|null $resolvedUrlMatcher;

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
        UrlMatcherInterface|RequestMatcherInterface|null $urlMatcher = null,
    ) {
        $cleanToken = trim((string) $tokenField);
        $cleanHoneypot = trim((string) $honeypotField);
        $this->tokenField = $cleanToken !== '' ? $cleanToken : null;
        $this->honeypotField = $cleanHoneypot !== '' ? $cleanHoneypot : null;

        $normalized = [];
        $namedRoutes = [];
        foreach ($routeFormMap as $routeOrPath => $formCode) {
            if (!is_string($routeOrPath)) {
                throw new \InvalidArgumentException('login_routes must map non-empty route names or URL paths to form codes, not numeric keys.');
            }
            $key = trim($routeOrPath);
            if ($key === '') {
                continue;
            }
            if (preg_match('/^\d+\z/', $key) === 1) {
                throw new \InvalidArgumentException('login_routes must map non-empty route names or URL paths to form codes, not numeric keys.');
            }
            if ($formCode === null) {
                continue;
            }
            $isPath = str_starts_with($key, '/');
            if ($isPath) {
                $key = self::normalizePath($key);
            }
            $cleanFormCode = is_string($formCode) ? trim($formCode) : '';
            if (array_key_exists($key, $normalized) && $normalized[$key] !== $cleanFormCode) {
                throw new \InvalidArgumentException(sprintf('Duplicate normalized login_routes entry "%s" maps to conflicting form codes ("%s" and "%s").', $key, $normalized[$key], $cleanFormCode));
            }
            $normalized[$key] = $cleanFormCode;
            if (!$isPath) {
                $namedRoutes[$key] = $cleanFormCode;
            }
        }
        $this->routeFormMap = $normalized;
        $this->namedRouteFormMap = $namedRoutes;
        $this->resolvedUrlMatcher = $urlMatcher ?? ($httpUtils !== null ? self::extractHttpUtilsMatcher($httpUtils) : null);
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
        $matchedNamed = $this->matchNamedOrLocalizedRoute($route, $request);
        if ($matchedNamed !== null) {
            return $matchedNamed;
        }

        $matchedByPath = $this->routeFormMap[self::normalizePath($request->getPathInfo())] ?? null;
        if ($matchedByPath !== null) {
            return $matchedByPath;
        }

        if ($this->namedRouteFormMap === []) {
            return null;
        }

        $effectiveRequest = $request;
        if (!$request->attributes->has('_route') && $this->resolvedUrlMatcher !== null) {
            try {
                if ($this->resolvedUrlMatcher instanceof RequestMatcherInterface) {
                    $parameters = $this->resolvedUrlMatcher->matchRequest($request);
                } else {
                    $originalContext = $this->resolvedUrlMatcher->getContext();
                    $requestContext = (clone $originalContext)->fromRequest($request);
                    $this->resolvedUrlMatcher->setContext($requestContext);
                    try {
                        $parameters = $this->resolvedUrlMatcher->match($request->getPathInfo());
                    } finally {
                        $this->resolvedUrlMatcher->setContext($originalContext);
                    }
                }
                if (is_string($parameters['_route'] ?? null) && $parameters['_route'] !== '') {
                    $effectiveRequest = clone $request;
                    $routeParams = [];
                    foreach ($parameters as $paramKey => $paramVal) {
                        if (is_string($paramKey)) {
                            if ($paramKey !== '_route_mapping') {
                                $effectiveRequest->attributes->set($paramKey, $paramVal);
                            }
                            if (!\in_array($paramKey, ['_route', '_controller', '_route_mapping', '_query'], true)) {
                                $routeParams[$paramKey] = $paramVal;
                            }
                        }
                    }
                    $effectiveRequest->attributes->set('_route_params', $routeParams);

                    $matchedPreRoute = $this->matchNamedOrLocalizedRoute($parameters['_route'], $effectiveRequest);
                    if ($matchedPreRoute !== null) {
                        return $matchedPreRoute;
                    }
                }
            } catch (MethodNotAllowedException|ResourceNotFoundException) {
                if ($this->httpUtils === null || self::extractHttpUtilsMatcher($this->httpUtils) === $this->resolvedUrlMatcher) {
                    return null;
                }
            } catch (\Throwable) {
            }
        }

        if ($this->httpUtils !== null) {
            foreach ($this->namedRouteFormMap as $configuredRoute => $formCode) {
                try {
                    if ($this->httpUtils->checkRequestPath($effectiveRequest, $configuredRoute)) {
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

    private static function extractHttpUtilsMatcher(HttpUtils $httpUtils): UrlMatcherInterface|RequestMatcherInterface|null
    {
        /** @var ?\ReflectionProperty $prop */
        static $prop = null;

        try {
            $prop ??= new \ReflectionProperty(HttpUtils::class, 'urlMatcher');
            $candidate = $prop->isInitialized($httpUtils) ? $prop->getValue($httpUtils) : null;
            if ($candidate instanceof RequestMatcherInterface || $candidate instanceof UrlMatcherInterface) {
                return $candidate;
            }
        } catch (\Throwable) {
        }

        return null;
    }

    private function matchNamedOrLocalizedRoute(string $route, Request $request): ?string
    {
        if ($route !== '') {
            if (isset($this->namedRouteFormMap[$route])) {
                return $this->namedRouteFormMap[$route];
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
                        if ($baseRoute !== '' && isset($this->namedRouteFormMap[$baseRoute])) {
                            return $this->namedRouteFormMap[$baseRoute];
                        }
                    }
                }
            }
        }

        $canonicalRoute = $request->attributes->get('_canonical_route');
        if (is_string($canonicalRoute) && $canonicalRoute !== '' && isset($this->namedRouteFormMap[$canonicalRoute])) {
            return $this->namedRouteFormMap[$canonicalRoute];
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
