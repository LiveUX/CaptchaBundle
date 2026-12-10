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

        $rootNode
            ->children()
                ->enumNode('provider')
                    ->values(CaptchaProvider::values())
                    ->defaultValue(CaptchaProvider::DISABLED->value)
                ->end()
                ->scalarNode('settings_provider')
                    ->defaultNull()
                    ->info('Optional service ID implementing LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface (e.g. database-backed settings).')
                ->end()
                ->scalarNode('cache_pool')
                    ->defaultValue('cache.app')
                ->end()
                ->scalarNode('lock_factory')
                    ->defaultValue('lock.default.factory')
                    ->info('Optional Symfony LockFactory service ID used to prevent concurrent ALTCHA replay race conditions.')
                ->end()
                ->scalarNode('rate_limiter')
                    ->defaultNull()
                    ->info('Optional Symfony RateLimiterFactory service ID (e.g. limiter.captcha_challenge) for the ALTCHA challenge endpoint.')
                ->end()
                ->booleanNode('honeypot_enabled')
                    ->defaultTrue()
                ->end()
                ->scalarNode('token_field')
                    ->defaultValue('_captcha_token')
                    ->cannotBeEmpty()
                    ->validate()
                        ->ifTrue(static fn (mixed $v): bool => !is_string($v) || preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $v) !== 1)
                        ->thenInvalid('token_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.')
                    ->end()
                ->end()
                ->scalarNode('honeypot_field')
                    ->defaultValue('_hp_website')
                    ->cannotBeEmpty()
                    ->validate()
                        ->ifTrue(static fn (mixed $v): bool => !is_string($v) || preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $v) !== 1)
                        ->thenInvalid('honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.')
                    ->end()
                ->end()
                ->arrayNode('enabled_forms')
                    ->scalarPrototype()->end()
                    ->defaultValue([])
                ->end()
                ->arrayNode('login_routes')
                    ->useAttributeAsKey('route')
                    ->scalarPrototype()->end()
                    ->defaultValue([])
                    ->info('Map of form_login route names to CAPTCHA form codes (e.g. app_login: login).')
                ->end()
                ->arrayNode('altcha')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->integerNode('difficulty')
                            ->defaultValue(20000)
                            ->min(5000)
                            ->max(200000)
                        ->end()
                        ->integerNode('ttl')
                            ->defaultValue(600)
                            ->min(60)
                            ->max(3600)
                        ->end()
                        ->scalarNode('hmac_namespace')
                            ->defaultValue('liveux_captcha_altcha_hmac_v1')
                            ->cannotBeEmpty()
                        ->end()
                        ->booleanNode('inline_challenge')
                            ->defaultTrue()
                            ->info('Embeds a signed ALTCHA challenge directly into the HTML widget so solving requires zero extra HTTP requests.')
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('turnstile')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->scalarNode('site_key')->defaultNull()->end()
                        ->scalarNode('secret_key')->defaultNull()->end()
                        ->floatNode('timeout')->defaultValue(5.0)->min(1.0)->max(30.0)->end()
                        ->arrayNode('allowed_hostnames')
                            ->scalarPrototype()->end()
                            ->defaultValue([])
                            ->info('Optional list of hostnames accepted from Cloudflare Turnstile siteverify responses.')
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('widget')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->enumNode('mode')
                            ->values(['checkbox', 'compact', 'auto', 'invisible'])
                            ->defaultValue('checkbox')
                        ->end()
                        ->enumNode('skin')
                            ->values(['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'])
                            ->defaultValue('default')
                        ->end()
                        ->enumNode('theme')
                            ->values(['auto', 'light', 'dark'])
                            ->defaultValue('auto')
                        ->end()
                        ->enumNode('turnstile_size')
                            ->values(['normal', 'compact', 'flexible'])
                            ->defaultValue('normal')
                        ->end()
                    ->end()
                ->end()
            ->end()
            ->validate()
                ->ifTrue(static fn (array $v): bool => ($v['token_field'] ?? '') === ($v['honeypot_field'] ?? ''))
                ->thenInvalid('token_field and honeypot_field must not be identical.')
            ->end();

        return $treeBuilder;
    }
}
