<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\DependencyInjection;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;

final class Configuration implements ConfigurationInterface
{
    public const string ALIAS = 'liveux_captcha';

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
        $children = $rootNode->children();

        $children->enumNode('provider')
            ->values(CaptchaProvider::values())
            ->defaultValue(CaptchaProvider::DISABLED->value);

        $children->scalarNode('settings_provider')
            ->attribute('resolves_at_compile_time', true)
            ->defaultNull()
            ->info('Optional service ID implementing LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface (e.g. database-backed settings).');

        $children->scalarNode('cache_pool')
            ->attribute('resolves_at_compile_time', true)
            ->defaultValue('cache.app');

        $children->scalarNode('lock_factory')
            ->attribute('resolves_at_compile_time', true)
            ->defaultValue('lock.default.factory')
            ->info('Optional Symfony LockFactory service ID used to prevent concurrent ALTCHA replay race conditions.');

        $children->scalarNode('rate_limiter')
            ->attribute('resolves_at_compile_time', true)
            ->defaultNull()
            ->info('Optional Symfony RateLimiterFactory service ID (e.g. limiter.captcha_challenge) for the ALTCHA challenge endpoint.');

        $children->booleanNode('honeypot_enabled')
            ->defaultTrue();

        $children->scalarNode('token_field')
            ->defaultValue('_captcha_token')
            ->cannotBeEmpty()
            ->validate()
                ->ifTrue(static fn (mixed $v): bool => !is_string($v) || (!self::isEnvPlaceholder($v) && preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $v) !== 1))
                ->thenInvalid('token_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.')
            ->end();

        $children->scalarNode('honeypot_field')
            ->defaultValue('_hp_website')
            ->cannotBeEmpty()
            ->validate()
                ->ifTrue(static fn (mixed $v): bool => !is_string($v) || (!self::isEnvPlaceholder($v) && preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $v) !== 1))
                ->thenInvalid('honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.')
            ->end()
            ->validate()
                ->ifTrue(static fn (mixed $v): bool => is_string($v) && strtolower(trim($v)) === 'cf-turnstile-response')
                ->thenInvalid('honeypot_field cannot be "cf-turnstile-response" because Cloudflare Turnstile uses that field name for solved tokens.')
            ->end();

        $children->arrayNode('enabled_forms')
            ->defaultValue([])
            ->scalarPrototype()
                ->validate()
                    ->ifTrue(static function (mixed $v): bool {
                        if (!is_string($v)) {
                            return true;
                        }
                        if (self::isEnvPlaceholder($v)) {
                            return false;
                        }
                        $parts = array_filter(array_map('trim', explode(',', $v)), static fn (string $p): bool => $p !== '');
                        if ($parts === []) {
                            return true;
                        }
                        foreach ($parts as $part) {
                            if ($part !== '*' && preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $part) !== 1) {
                                return true;
                            }
                        }

                        return false;
                    })
                    ->thenInvalid('enabled_forms entries must be "*" or 1 to 64 characters matching [a-zA-Z0-9_.:-].')
                ->end()
            ->end();

        $loginRoutesNode = $children->arrayNode('login_routes');
        $loginRoutesNode
            ->useAttributeAsKey('route')
            ->normalizeKeys(false)
            ->defaultValue([])
            ->info('Map of form_login route names or check_path URLs to CAPTCHA form codes (e.g. app_login: login).')
            ->scalarPrototype()
                ->validate()
                    ->ifTrue(static fn (mixed $v): bool => !is_string($v) || (!self::isEnvPlaceholder($v) && preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', trim($v)) !== 1))
                    ->thenInvalid('login_routes form codes must be 1 to 64 characters matching [a-zA-Z0-9_.:-].')
                ->end()
            ->end();
        $loginRoutesNode
            ->validate()
                ->ifTrue(static function (mixed $routes): bool {
                    if (!is_array($routes)) {
                        return true;
                    }
                    foreach (array_keys($routes) as $route) {
                        if (!is_string($route) || trim($route) === '' || ctype_digit(trim($route))) {
                            return true;
                        }
                    }

                    return false;
                })
                ->thenInvalid('login_routes must map non-empty route names or URL paths to form codes (e.g. "app_login: login"), not a numeric list.')
            ->end();

        $altchaChildren = $children->arrayNode('altcha')
            ->addDefaultsIfNotSet()
            ->children();
        $altchaChildren->integerNode('difficulty')
            ->defaultValue(20000)
            ->min(5000)
            ->max(200000);
        $altchaChildren->integerNode('ttl')
            ->defaultValue(600)
            ->min(60)
            ->max(3600);
        $altchaChildren->scalarNode('hmac_namespace')
            ->defaultValue('liveux_captcha_altcha_hmac_v1')
            ->cannotBeEmpty()
            ->validate()
                ->ifTrue(static fn (mixed $v): bool => !is_string($v) || trim($v) === '')
                ->thenInvalid('altcha.hmac_namespace cannot be blank.')
            ->end();
        $altchaChildren->booleanNode('inline_challenge')
            ->defaultTrue()
            ->info('Embeds a signed ALTCHA challenge directly into the HTML widget so solving requires zero extra HTTP requests.');

        $turnstileChildren = $children->arrayNode('turnstile')
            ->addDefaultsIfNotSet()
            ->children();
        $turnstileChildren->scalarNode('site_key')->defaultNull();
        $turnstileChildren->scalarNode('secret_key')->defaultNull();
        $turnstileChildren->floatNode('timeout')->defaultValue(5.0)->min(1.0)->max(30.0);
        $turnstileChildren->arrayNode('allowed_hostnames')
            ->defaultValue([])
            ->info('Optional list of hostnames accepted from Cloudflare Turnstile siteverify responses.')
            ->scalarPrototype()
                ->validate()
                    ->ifTrue(static function (mixed $v): bool {
                        if (!is_string($v)) {
                            return true;
                        }
                        if (self::isEnvPlaceholder($v)) {
                            return false;
                        }
                        $parts = array_filter(array_map('trim', explode(',', $v)), static fn (string $p): bool => $p !== '');
                        if ($parts === []) {
                            return true;
                        }
                        foreach ($parts as $part) {
                            if (str_starts_with($part, '.') || trim($part, '.') === '' || preg_match('#[/:?\s*\#@]#', $part) === 1) {
                                return true;
                            }
                        }

                        return false;
                    })
                    ->thenInvalid('turnstile.allowed_hostnames entries must be exact bare hostnames without leading dots, wildcards, scheme, port, or path (e.g. "example.com").')
                ->end()
            ->end();
        $turnstileChildren->booleanNode('enforce_action')
            ->defaultFalse()
            ->info('When true, rejects Turnstile responses that omit an action matching the form code (disable when using Cloudflare dummy test keys).');

        $widgetChildren = $children->arrayNode('widget')
            ->addDefaultsIfNotSet()
            ->children();
        $widgetChildren->enumNode('mode')
            ->values(['checkbox', 'compact', 'auto', 'invisible'])
            ->defaultValue('checkbox');
        $widgetChildren->enumNode('skin')
            ->values(['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'])
            ->defaultValue('default');
        $widgetChildren->enumNode('theme')
            ->values(['auto', 'light', 'dark'])
            ->defaultValue('auto');
        $widgetChildren->enumNode('turnstile_size')
            ->values(['normal', 'compact', 'flexible'])
            ->defaultValue('normal');

        $rootNode->validate()
            ->ifTrue(static fn (array $v): bool => is_string($v['token_field'] ?? null) && trim($v['token_field']) !== '' && $v['token_field'] === ($v['honeypot_field'] ?? ''))
            ->thenInvalid('token_field and honeypot_field must not be identical.')
            ->end();
    }

    /**
     * @phpstan-assert-if-true non-empty-string $value
     */
    public static function isEnvPlaceholder(mixed $value): bool
    {
        return is_string($value) && preg_match('/^env_[a-f0-9]{16}_\w+_[a-f0-9]{32}\z/i', $value) === 1;
    }
}
