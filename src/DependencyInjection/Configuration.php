<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\DependencyInjection;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Exception\UnsetKeyException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;

final class Configuration implements ConfigurationInterface
{
    public const string ALIAS = 'liveux_captcha';

    public function __construct(
        private readonly ?ContainerBuilder $container = null,
    ) {
    }

    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder(self::ALIAS);
        /** @var ArrayNodeDefinition $rootNode */
        $rootNode = $treeBuilder->getRootNode();
        $this->configureRootNode($rootNode);

        return $treeBuilder;
    }

    public function configureRootNode(ArrayNodeDefinition $rootNode): void
    {
        $container = $this->container;
        $rootNode
            ->beforeNormalization()
                ->always(static function (mixed $v): mixed {
                    self::assertFiniteFloatsInConfig($v, '');

                    return $v;
                })
            ->end();
        $children = $rootNode->children();

        $children->scalarNode('provider')
            ->defaultValue(CaptchaProvider::DISABLED->value)
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('provider', $container))
            ->end()
            ->validate()
                ->always(self::enumOrEnvValidator(CaptchaProvider::values(), 'provider', $container))
            ->end();

        $children->scalarNode('settings_provider')
            ->attribute('resolves_at_compile_time', true)
            ->defaultNull()
            ->info('Optional service ID implementing LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface (e.g. database-backed settings).')
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('settings_provider'))
            ->end()
            ->validate()
                ->always(self::nullableServiceIdValidator('settings_provider'))
            ->end();

        $children->scalarNode('cache_pool')
            ->attribute('resolves_at_compile_time', true)
            ->defaultValue('cache.app')
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('cache_pool'))
            ->end()
            ->validate()
                ->always(static function (mixed $v): string {
                    if (!is_string($v) || trim($v) === '') {
                        throw new \InvalidArgumentException('cache_pool must be a non-empty PSR-6 cache pool service ID.');
                    }

                    return trim($v);
                })
            ->end();

        $children->scalarNode('lock_factory')
            ->attribute('resolves_at_compile_time', true)
            ->defaultValue('lock.default.factory')
            ->info('Optional Symfony LockFactory service ID used to prevent concurrent ALTCHA replay race conditions.')
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('lock_factory'))
            ->end()
            ->validate()
                ->always(self::nullableServiceIdValidator('lock_factory'))
            ->end();

        $children->scalarNode('rate_limiter')
            ->attribute('resolves_at_compile_time', true)
            ->defaultNull()
            ->info('Optional Symfony RateLimiterFactory service ID (e.g. limiter.captcha_challenge) for the ALTCHA challenge endpoint.')
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('rate_limiter'))
            ->end()
            ->validate()
                ->always(self::nullableServiceIdValidator('rate_limiter'))
            ->end();

        $children->booleanNode('honeypot_enabled')
            ->defaultTrue()
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('honeypot_enabled', $container))
            ->end();

        $children->scalarNode('token_field')
            ->defaultValue('_captcha_token')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('token_field', $container))
            ->end()
            ->validate()
                ->always(static function (mixed $v) use ($container): string {
                    if (is_string($v) && self::isEnvPlaceholder($v, $container)) {
                        return $v;
                    }
                    if ($v === null || $v === '') {
                        throw new UnsetKeyException('Unset empty token_field.');
                    }
                    if (!is_string($v) || preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $v) !== 1) {
                        throw new \InvalidArgumentException('token_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
                    }

                    return $v;
                })
            ->end();

        $children->scalarNode('honeypot_field')
            ->defaultValue('_hp_website')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('honeypot_field', $container))
            ->end()
            ->validate()
                ->always(static function (mixed $v) use ($container): string {
                    if (is_string($v) && self::isEnvPlaceholder($v, $container)) {
                        return $v;
                    }
                    if ($v === null || $v === '') {
                        throw new UnsetKeyException('Unset empty honeypot_field.');
                    }
                    if (!is_string($v) || preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $v) !== 1) {
                        throw new \InvalidArgumentException('honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
                    }
                    if (strtolower(trim($v)) === 'cf-turnstile-response') {
                        throw new \InvalidArgumentException('honeypot_field cannot be "cf-turnstile-response" because Cloudflare Turnstile uses that field name for solved tokens.');
                    }

                    return $v;
                })
            ->end();

        $enabledFormsNode = $children->arrayNode('enabled_forms');
        $enabledFormsNode
            ->defaultValue([])
            ->scalarPrototype()
                ->beforeNormalization()
                    ->always(self::standaloneEnvNormalizer('enabled_forms', $container))
                ->end()
                ->validate()
                    ->always(static function (mixed $v) use ($container): string {
                        if (is_string($v) && self::isEnvPlaceholder($v, $container)) {
                            return $v;
                        }
                        // Reachable via ValidateEnvPlaceholdersPass when env placeholders resolve to null or empty string.
                        if ($v === null || $v === '') {
                            throw new UnsetKeyException('Unset empty enabled_forms entry.');
                        }
                        if (!is_string($v)) {
                            throw new \InvalidArgumentException('enabled_forms entries must be "*" or 1 to 64 characters matching [a-zA-Z0-9_.:-].');
                        }
                        $parts = array_filter(array_map('trim', explode(',', $v)), static fn (string $p): bool => $p !== '');
                        if ($parts === []) {
                            throw new \InvalidArgumentException('enabled_forms entries must be "*" or 1 to 64 characters matching [a-zA-Z0-9_.:-].');
                        }
                        foreach ($parts as $part) {
                            if ($part !== '*' && preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $part) !== 1) {
                                throw new \InvalidArgumentException('enabled_forms entries must be "*" or 1 to 64 characters matching [a-zA-Z0-9_.:-].');
                            }
                        }

                        return $v;
                    })
                ->end()
            ->end();
        $enabledFormsNode
            ->beforeNormalization()
                ->always(static function (mixed $v): mixed {
                    if (is_array($v)) {
                        foreach ($v as $item) {
                            if ($item === null || (is_string($item) && trim($item) === '')) {
                                throw new InvalidConfigurationException('enabled_forms entries must be "*" or 1 to 64 characters matching [a-zA-Z0-9_.:-].');
                            }
                        }
                    }

                    return $v;
                })
            ->end();

        $loginRoutesNode = $children->arrayNode('login_routes');
        $loginRoutesNode
            ->useAttributeAsKey('route')
            ->normalizeKeys(false)
            ->defaultValue([])
            ->info('Map of form_login route names or check_path URLs to CAPTCHA form codes (e.g. app_login: login).')
            ->scalarPrototype()
                ->beforeNormalization()
                    ->always(self::standaloneEnvNormalizer('login_routes', $container))
                ->end()
                ->validate()
                    ->always(static function (mixed $v) use ($container): string {
                        if (is_string($v) && self::isEnvPlaceholder($v, $container)) {
                            return $v;
                        }
                        // Reachable via ValidateEnvPlaceholdersPass when env placeholders resolve to null or empty string.
                        if ($v === null || $v === '') {
                            throw new UnsetKeyException('Unset empty login_routes entry.');
                        }
                        if (!is_string($v) || preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', trim($v)) !== 1) {
                            throw new \InvalidArgumentException('login_routes form codes must be 1 to 64 characters matching [a-zA-Z0-9_.:-].');
                        }

                        return $v;
                    })
                ->end()
            ->end();
        $loginRoutesNode
            ->beforeNormalization()
                ->always(static function (mixed $v): mixed {
                    if (is_array($v)) {
                        foreach ($v as $item) {
                            if ($item === null || (is_string($item) && trim($item) === '')) {
                                throw new InvalidConfigurationException('login_routes form codes must be 1 to 64 characters matching [a-zA-Z0-9_.:-].');
                            }
                        }
                    }

                    return $v;
                })
            ->end();
        $loginRoutesNode
            ->validate()
                ->ifTrue(static function (mixed $routes): bool {
                    if (!is_array($routes)) {
                        return true;
                    }
                    foreach (array_keys($routes) as $route) {
                        if (!is_string($route) || trim($route) === '' || preg_match('/^\d+\z/', trim($route)) === 1) {
                            return true;
                        }
                    }

                    return false;
                })
                ->thenInvalid('login_routes must map non-empty route names or URL paths to form codes (e.g. "app_login: login"), not a numeric list.')
            ->end();
        $loginRoutesNode
            ->validate()
                ->always(static function (mixed $routes) use ($container): mixed {
                    if (!is_array($routes)) {
                        return $routes;
                    }
                    $seen = [];
                    foreach ($routes as $route => $formCode) {
                        if (
                            !is_string($route)
                            || !is_string($formCode)
                            || self::containsEnvPlaceholder($route, $container)
                            || self::isEnvPlaceholder($formCode, $container)
                        ) {
                            continue;
                        }
                        $key = trim($route);
                        if (str_starts_with($key, '/')) {
                            $key = LoginCaptchaSubscriber::normalizePath($key);
                        }
                        $cleanCode = trim($formCode);
                        if (array_key_exists($key, $seen) && $seen[$key] !== $cleanCode) {
                            throw new \InvalidArgumentException(sprintf('Duplicate normalized login_routes entry "%s" maps to conflicting form codes ("%s" and "%s").', $key, $seen[$key], $cleanCode));
                        }
                        $seen[$key] = $cleanCode;
                    }

                    return $routes;
                })
            ->end();

        $altchaChildren = $children->arrayNode('altcha')
            ->addDefaultsIfNotSet()
            ->children();
        $altchaChildren->integerNode('difficulty')
            ->defaultValue(20000)
            ->min(5000)
            ->max(200000)
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('altcha.difficulty', $container))
            ->end();
        $altchaChildren->integerNode('ttl')
            ->defaultValue(600)
            ->min(60)
            ->max(3600)
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('altcha.ttl', $container))
            ->end();
        $altchaChildren->scalarNode('hmac_namespace')
            ->defaultValue('liveux_captcha_altcha_hmac_v1')
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('altcha.hmac_namespace'))
            ->end()
            ->validate()
                ->always(static function (mixed $v) use ($container): string {
                    if (is_string($v) && self::containsEnvPlaceholder($v, $container)) {
                        return $v;
                    }
                    if ($v === null || $v === '') {
                        throw new UnsetKeyException('Unset empty altcha.hmac_namespace.');
                    }
                    if (!is_string($v) || trim($v) === '') {
                        throw new \InvalidArgumentException('altcha.hmac_namespace cannot be blank.');
                    }

                    return $v;
                })
            ->end();
        $altchaChildren->booleanNode('inline_challenge')
            ->defaultTrue()
            ->info('Embeds a signed ALTCHA challenge directly into the HTML widget so solving requires zero extra HTTP requests.')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('altcha.inline_challenge', $container))
            ->end();

        $turnstileChildren = $children->arrayNode('turnstile')
            ->addDefaultsIfNotSet()
            ->children();
        $turnstileChildren->scalarNode('site_key')
            ->defaultNull()
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('turnstile.site_key'))
            ->end()
            ->validate()
                ->always(static function (mixed $v): ?string {
                    if ($v !== null && !is_string($v)) {
                        throw new \InvalidArgumentException('turnstile.site_key must be a string or null.');
                    }

                    return $v;
                })
            ->end();
        $turnstileChildren->scalarNode('secret_key')
            ->defaultNull()
            ->beforeNormalization()
                ->always(self::nonFiniteFloatNormalizer('turnstile.secret_key'))
            ->end()
            ->validate()
                ->always(static function (mixed $v): ?string {
                    if ($v !== null && !is_string($v)) {
                        throw new \InvalidArgumentException('turnstile.secret_key must be a string or null.');
                    }

                    return $v;
                })
            ->end();
        $turnstileChildren->floatNode('timeout')
            ->defaultValue(5.0)
            ->min(1.0)
            ->max(30.0)
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('turnstile.timeout', $container))
            ->end();
        $allowedHostnamesNode = $turnstileChildren->arrayNode('allowed_hostnames');
        $allowedHostnamesNode
            ->defaultValue([])
            ->info('Optional list of hostnames accepted from Cloudflare Turnstile siteverify responses.')
            ->scalarPrototype()
                ->beforeNormalization()
                    ->always(self::standaloneEnvNormalizer('turnstile.allowed_hostnames', $container))
                ->end()
                ->validate()
                    ->always(static function (mixed $v) use ($container): string {
                        if (is_string($v) && self::isEnvPlaceholder($v, $container)) {
                            return $v;
                        }
                        // Reachable via ValidateEnvPlaceholdersPass when env placeholders resolve to null or empty string.
                        if ($v === null || $v === '') {
                            throw new UnsetKeyException('Unset empty allowed_hostnames entry.');
                        }
                        if (!is_string($v)) {
                            throw new \InvalidArgumentException('turnstile.allowed_hostnames entries must be exact bare hostnames without leading dots, wildcards, scheme, port, or path (e.g. "example.com").');
                        }
                        $parts = array_filter(array_map('trim', explode(',', $v)), static fn (string $p): bool => $p !== '');
                        if ($parts === []) {
                            throw new \InvalidArgumentException('turnstile.allowed_hostnames entries must be exact bare hostnames without leading dots, wildcards, scheme, port, or path (e.g. "example.com").');
                        }
                        foreach ($parts as $part) {
                            TurnstileService::normalizeAllowedHostname($part);
                        }

                        return $v;
                    })
                ->end()
            ->end();
        $allowedHostnamesNode
            ->beforeNormalization()
                ->always(static function (mixed $v): mixed {
                    if (is_array($v)) {
                        foreach ($v as $item) {
                            if ($item === null || (is_string($item) && trim($item) === '')) {
                                throw new InvalidConfigurationException('turnstile.allowed_hostnames entries must be exact bare hostnames without leading dots, wildcards, scheme, port, or path (e.g. "example.com").');
                            }
                        }
                    }

                    return $v;
                })
            ->end();
        $turnstileChildren->booleanNode('enforce_action')
            ->defaultFalse()
            ->info('When true, rejects Turnstile responses that omit an action matching the form code (disable when using Cloudflare dummy test keys).')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('turnstile.enforce_action', $container))
            ->end();

        $widgetChildren = $children->arrayNode('widget')
            ->addDefaultsIfNotSet()
            ->children();
        $widgetChildren->scalarNode('mode')
            ->defaultValue('checkbox')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('widget.mode', $container))
            ->end()
            ->validate()
                ->always(self::enumOrEnvValidator(['checkbox', 'compact', 'auto', 'invisible'], 'widget.mode', $container))
            ->end();
        $widgetChildren->scalarNode('skin')
            ->defaultValue('default')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('widget.skin', $container))
            ->end()
            ->validate()
                ->always(self::enumOrEnvValidator(['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'], 'widget.skin', $container))
            ->end();
        $widgetChildren->scalarNode('theme')
            ->defaultValue('auto')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('widget.theme', $container))
            ->end()
            ->validate()
                ->always(self::enumOrEnvValidator(['auto', 'light', 'dark'], 'widget.theme', $container))
            ->end();
        $widgetChildren->scalarNode('turnstile_size')
            ->defaultValue('normal')
            ->beforeNormalization()
                ->always(self::standaloneEnvNormalizer('widget.turnstile_size', $container))
            ->end()
            ->validate()
                ->always(self::enumOrEnvValidator(['normal', 'compact', 'flexible'], 'widget.turnstile_size', $container))
            ->end();

        $rootNode->validate()
            ->ifTrue(static function (array $v): bool {
                if (
                    !array_key_exists('provider', $v)
                    || !array_key_exists('token_field', $v)
                    || !array_key_exists('honeypot_field', $v)
                    || !is_array($v['altcha'] ?? null)
                    || !array_key_exists('hmac_namespace', $v['altcha'])
                    || !is_array($v['widget'] ?? null)
                ) {
                    return true;
                }

                foreach (['mode', 'skin', 'theme', 'turnstile_size'] as $widgetKey) {
                    if (!array_key_exists($widgetKey, $v['widget'])) {
                        return true;
                    }
                }

                return false;
            })
            ->thenInvalid('provider, token_field, honeypot_field, altcha.hmac_namespace, and widget options cannot be empty.')
            ->end();

        $rootNode->validate()
            ->ifTrue(static fn (array $v): bool => is_string($v['token_field'] ?? null) && trim($v['token_field']) !== '' && $v['token_field'] === ($v['honeypot_field'] ?? ''))
            ->thenInvalid('token_field and honeypot_field must not be identical.')
            ->end();
    }

    public static function isEnvPlaceholder(mixed $value, ?ContainerBuilder $container = null): bool
    {
        if (!is_string($value)) {
            return false;
        }

        $active = self::collectActiveEnvPlaceholders($container);
        if ($active !== null) {
            return isset($active[$value]);
        }

        return preg_match('/^env_[a-f0-9]{16}_(?!.*env_[a-f0-9]{16}_)\w+_[a-f0-9]{32}\z/i', $value) === 1;
    }

    public static function containsEnvPlaceholder(mixed $value, ?ContainerBuilder $container = null): bool
    {
        if (!is_string($value)) {
            return false;
        }

        $active = self::collectActiveEnvPlaceholders($container);
        if ($active !== null) {
            foreach ($active as $placeholder => $_) {
                if (str_contains($value, $placeholder)) {
                    return true;
                }
            }
        }

        return preg_match('/env_[a-f0-9]{16}_\w+_[a-f0-9]{32}/i', $value) === 1;
    }

    /**
     * @return array<string, true>|null
     */
    public static function collectActiveEnvPlaceholders(?ContainerBuilder $container): ?array
    {
        if ($container === null) {
            return null;
        }
        $bag = $container->getParameterBag();
        if (!$bag instanceof EnvPlaceholderParameterBag) {
            return null;
        }

        $map = [];
        foreach ($bag->getEnvPlaceholders() as $placeholders) {
            foreach ($placeholders as $placeholder) {
                if ($placeholder !== '') {
                    $map[$placeholder] = true;
                }
            }
        }
        foreach ($bag->getUnusedEnvPlaceholders() as $placeholders) {
            if (!is_array($placeholders)) {
                continue;
            }
            foreach ($placeholders as $placeholder) {
                if (is_string($placeholder) && $placeholder !== '') {
                    $map[$placeholder] = true;
                }
            }
        }

        return $map;
    }

    private static function assertFiniteFloatsInConfig(mixed $value, string $optionPath): void
    {
        if (is_float($value) && (is_nan($value) || is_infinite($value))) {
            $pathLabel = $optionPath !== '' ? 'liveux_captcha.' . $optionPath : 'liveux_captcha';
            $leaf = $optionPath !== '' ? $optionPath : 'liveux_captcha';

            throw new InvalidConfigurationException(sprintf('Invalid configuration for path "%s": The value float is not allowed for "%s".', $pathLabel, $leaf));
        }

        if (is_array($value)) {
            foreach ($value as $k => $child) {
                $nextPath = $optionPath !== '' ? $optionPath . '.' . $k : (string) $k;
                self::assertFiniteFloatsInConfig($child, $nextPath);
            }
        }
    }

    private static function nonFiniteFloatNormalizer(string $optionPath): \Closure
    {
        return static function (mixed $v) use ($optionPath): mixed {
            if (is_float($v) && (is_nan($v) || is_infinite($v))) {
                throw new InvalidConfigurationException(sprintf('Invalid configuration for path "liveux_captcha.%s": The value float is not allowed for "%s".', $optionPath, $optionPath));
            }

            return $v;
        };
    }

    private static function standaloneEnvNormalizer(string $optionPath, ?ContainerBuilder $container = null): \Closure
    {
        return static function (mixed $v) use ($optionPath, $container): mixed {
            // Reject NaN/INF before BaseNode::resolvePlaceholderValue() (Symfony Config <= 6.4.50 treats NAN !== NAN as a placeholder).
            if (is_float($v) && (is_nan($v) || is_infinite($v))) {
                throw new InvalidConfigurationException(sprintf('Invalid configuration for path "liveux_captcha.%s": The value float is not allowed for "%s".', $optionPath, $optionPath));
            }
            if (is_string($v) && self::containsEnvPlaceholder($v, $container) && !self::isEnvPlaceholder($v, $container)) {
                throw new InvalidConfigurationException(sprintf('Option "liveux_captcha.%s" expects a standalone %%env(...)%% placeholder without surrounding text or concatenation.', $optionPath));
            }

            return $v;
        };
    }

    private static function nullableServiceIdValidator(string $optionPath): \Closure
    {
        return static function (mixed $v) use ($optionPath): ?string {
            if ($v === null || $v === false) {
                return null;
            }
            if (!is_string($v) || trim($v) === '') {
                throw new \InvalidArgumentException(sprintf('%s must be a non-empty service ID, null, or false.', $optionPath));
            }

            return trim($v);
        };
    }

    /**
     * @param list<string> $allowed
     */
    private static function enumOrEnvValidator(array $allowed, string $optionPath, ?ContainerBuilder $container = null): \Closure
    {
        return static function (mixed $v) use ($allowed, $optionPath, $container): string {
            if (is_string($v) && self::isEnvPlaceholder($v, $container)) {
                return $v;
            }
            if ($v === null || (is_string($v) && trim($v) === '')) {
                throw new UnsetKeyException(sprintf('Unset empty %s.', $optionPath));
            }
            $normalized = is_string($v) ? strtolower(trim($v)) : null;
            if ($normalized === null || !in_array($normalized, $allowed, true)) {
                $encoded = is_scalar($v) ? json_encode($v, \JSON_UNESCAPED_SLASHES) : false;
                $display = is_string($encoded) ? $encoded : (is_string($v) ? '(invalid UTF-8)' : get_debug_type($v));

                throw new \InvalidArgumentException(sprintf('The value %s is not allowed for "%s". Permissible values: %s.', $display, $optionPath, implode(', ', array_map(static fn (string $a): string => '"' . $a . '"', $allowed))));
            }

            return $normalized;
        };
    }
}
