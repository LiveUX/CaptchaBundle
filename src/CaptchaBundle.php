<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle;

use LiveUX\CaptchaBundle\Command\DoctorCommand;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Controller\AltchaChallengeController;
use LiveUX\CaptchaBundle\DataCollector\CaptchaDataCollector;
use LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass;
use LiveUX\CaptchaBundle\DependencyInjection\Compiler\SettingsProviderResetPass;
use LiveUX\CaptchaBundle\DependencyInjection\Configuration;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Form\Extension\CaptchaFormTypeExtension;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget;
use Symfony\Component\AssetMapper\AssetMapperInterface;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Symfony\Component\HttpKernel\DataCollector\DataCollector;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

final class CaptchaBundle extends AbstractBundle
{
    public const string VERSION = '0.1.3';

    protected string $extensionAlias = Configuration::ALIAS;

    public function getPath(): string
    {
        return \dirname(__DIR__);
    }

    public function boot(): void
    {
        parent::boot();
        CaptchaSettings::registerVarDumperCaster();
    }

    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        $container->addCompilerPass(new LiveUXProfilerHubPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION, 10);
        $container->addCompilerPass(new SettingsProviderResetPass(true), PassConfig::TYPE_BEFORE_OPTIMIZATION, -31);
        $container->addCompilerPass(new SettingsProviderResetPass(false), PassConfig::TYPE_BEFORE_REMOVING);
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        /** @var ArrayNodeDefinition $targetRoot */
        $targetRoot = $definition->rootNode();
        (new Configuration(self::extractContainerFromConfigurator($definition)))->configureRootNode($targetRoot);
    }

    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $this->prependAssetMapper($builder);
        $this->prependTwig($builder);
    }

    /**
     * @param array<string, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $container->import('../config/services.php');

        $altchaCfg = is_array($config['altcha'] ?? null) ? $config['altcha'] : [];
        $turnstileCfg = is_array($config['turnstile'] ?? null) ? $config['turnstile'] : [];

        $providerValue = self::stringOrStandaloneEnv($config['provider'] ?? null, CaptchaProvider::DISABLED->value, 'provider', $builder);
        // Preserve %env(...)% placeholders as strings so Symfony resolves the provider at runtime instead of baking DISABLED into cache.
        $provider = Configuration::isEnvPlaceholder($providerValue, $builder)
            ? $providerValue
            : (CaptchaProvider::tryFrom(strtolower(trim($providerValue))) ?? CaptchaProvider::DISABLED);
        $altchaDifficulty = self::intOrEnvPlaceholder($altchaCfg['difficulty'] ?? null, 20000, 'altcha.difficulty', $builder);
        $altchaTtl = self::intOrEnvPlaceholder($altchaCfg['ttl'] ?? null, 600, 'altcha.ttl', $builder);
        $altchaHmacNamespace = is_string($altchaCfg['hmac_namespace'] ?? null) && trim($altchaCfg['hmac_namespace']) !== ''
            ? trim($altchaCfg['hmac_namespace'])
            : 'liveux_captcha_altcha_hmac_v1';
        $altchaInlineChallenge = self::boolOrEnvPlaceholder($altchaCfg['inline_challenge'] ?? null, true, 'altcha.inline_challenge', $builder);

        $turnstileSiteKey = is_string($turnstileCfg['site_key'] ?? null) && trim($turnstileCfg['site_key']) !== ''
            ? trim($turnstileCfg['site_key'])
            : null;
        $turnstileSecretKey = is_string($turnstileCfg['secret_key'] ?? null) && trim($turnstileCfg['secret_key']) !== ''
            ? trim($turnstileCfg['secret_key'])
            : null;
        $turnstileTimeout = self::floatOrEnvPlaceholder($turnstileCfg['timeout'] ?? null, 5.0, 'turnstile.timeout', $builder);
        $turnstileAllowedHostnames = [];
        if (is_array($turnstileCfg['allowed_hostnames'] ?? null)) {
            foreach ($turnstileCfg['allowed_hostnames'] as $host) {
                if (is_string($host) && trim($host) !== '') {
                    self::assertStandaloneEnvIfPresent($host, 'turnstile.allowed_hostnames', $builder);
                    $turnstileAllowedHostnames[] = trim($host);
                }
            }
            $turnstileAllowedHostnames = array_values(array_unique($turnstileAllowedHostnames));
        }
        $turnstileEnforceAction = self::boolOrEnvPlaceholder($turnstileCfg['enforce_action'] ?? null, false, 'turnstile.enforce_action', $builder);

        $cachePool = self::serviceIdFromConfig($config['cache_pool'] ?? null, 'cache.app', 'cache_pool', $builder);
        $lockFactoryId = self::nullableServiceIdFromConfig($config['lock_factory'] ?? null, 'lock_factory', $builder);
        $rateLimiterId = self::nullableServiceIdFromConfig($config['rate_limiter'] ?? null, 'rate_limiter', $builder);

        $tokenField = self::stringOrStandaloneEnv($config['token_field'] ?? null, '_captcha_token', 'token_field', $builder);
        $honeypotField = self::stringOrStandaloneEnv($config['honeypot_field'] ?? null, '_hp_website', 'honeypot_field', $builder);

        $enabledForms = [];
        if (is_array($config['enabled_forms'] ?? null)) {
            foreach ($config['enabled_forms'] as $formCode) {
                if (is_string($formCode) && trim($formCode) !== '') {
                    self::assertStandaloneEnvIfPresent($formCode, 'enabled_forms', $builder);
                    $enabledForms[] = trim($formCode);
                }
            }
            $enabledForms = array_values(array_unique($enabledForms));
        }

        $honeypotEnabled = self::boolOrEnvPlaceholder($config['honeypot_enabled'] ?? null, true, 'honeypot_enabled', $builder);

        $services = $container->services();

        $services->set('liveux_captcha.default_settings', CaptchaSettings::class)
            ->args([
                '$provider' => $provider,
                '$turnstileSiteKey' => $turnstileSiteKey,
                '$turnstileSecretKey' => $turnstileSecretKey,
                '$altchaDifficulty' => $altchaDifficulty,
                '$enabledForms' => $enabledForms,
                '$honeypotEnabled' => $honeypotEnabled,
            ]);

        $services->get(StaticCaptchaSettingsProvider::class)
            ->arg('$settings', service('liveux_captcha.default_settings'));

        $customSettingsProvider = self::serviceIdFromConfig(
            $config['settings_provider'] ?? null,
            StaticCaptchaSettingsProvider::class,
            'settings_provider',
            $builder,
        );

        $services->alias(CaptchaSettingsProviderInterface::class, $customSettingsProvider);

        $builder->registerForAutoconfiguration(CaptchaSettingsProviderInterface::class)
            ->addTag('kernel.reset', ['method' => 'clearCache']);

        // Default lock.default.factory is optional when framework.lock is not enabled; custom lock IDs fail fast on typos or missing package.
        $lockServiceRef = null;
        if ($lockFactoryId !== null) {
            if (class_exists(LockFactory::class)) {
                $lockServiceRef = $lockFactoryId === 'lock.default.factory'
                    ? service($lockFactoryId)->nullOnInvalid()
                    : service($lockFactoryId);
            } elseif ($lockFactoryId !== 'lock.default.factory') {
                throw new \LogicException('Configuring a custom "liveux_captcha.lock_factory" requires "symfony/lock". Run "composer require symfony/lock".');
            }
        }

        // Explicit rate_limiter service IDs fail fast at compile time so typos or missing packages never leave the endpoint unprotected.
        $rateLimiterRef = null;
        if ($rateLimiterId !== null) {
            if (!class_exists(RateLimiterFactory::class)) {
                throw new \LogicException('Configuring "liveux_captcha.rate_limiter" requires "symfony/rate-limiter". Run "composer require symfony/rate-limiter".');
            }
            $rateLimiterRef = service($rateLimiterId);
        }

        $services->get(AltchaService::class)
            ->arg('$cachePool', service($cachePool))
            ->arg('$ttl', $altchaTtl)
            ->arg('$hmacNamespace', $altchaHmacNamespace)
            ->arg('$lockFactory', $lockServiceRef);

        $services->get(TurnstileService::class)
            ->arg('$timeout', $turnstileTimeout)
            ->arg('$allowedHostnames', $turnstileAllowedHostnames)
            ->arg('$enforceAction', $turnstileEnforceAction);

        $services->get(CaptchaVerifier::class)
            ->arg('$tokenField', $tokenField)
            ->arg('$honeypotField', $honeypotField);

        $services->get(AltchaChallengeController::class)
            ->arg('$rateLimiter', $rateLimiterRef);

        $widgetCfg = is_array($config['widget'] ?? null) ? $config['widget'] : [];
        $defaultMode = self::stringOrStandaloneEnv($widgetCfg['mode'] ?? null, 'checkbox', 'widget.mode', $builder);
        $defaultSkin = self::stringOrStandaloneEnv($widgetCfg['skin'] ?? null, 'default', 'widget.skin', $builder);
        $defaultTheme = self::stringOrStandaloneEnv($widgetCfg['theme'] ?? null, 'auto', 'widget.theme', $builder);
        $defaultTurnstileSize = self::stringOrStandaloneEnv($widgetCfg['turnstile_size'] ?? null, 'normal', 'widget.turnstile_size', $builder);

        $services->get(CaptchaWidget::class)
            ->arg('$tokenField', $tokenField)
            ->arg('$honeypotField', $honeypotField)
            ->arg('$defaultMode', $defaultMode)
            ->arg('$defaultSkin', $defaultSkin)
            ->arg('$defaultTheme', $defaultTheme)
            ->arg('$defaultTurnstileSize', $defaultTurnstileSize)
            ->arg('$defaultInlineChallenge', $altchaInlineChallenge);

        $loginRoutes = [];
        if (is_array($config['login_routes'] ?? null)) {
            $normalizedSeen = [];
            foreach ($config['login_routes'] as $route => $formCode) {
                if (is_string($route) && trim($route) !== '' && is_string($formCode) && trim($formCode) !== '') {
                    self::assertStandaloneEnvIfPresent($formCode, 'login_routes', $builder);
                    $cleanRoute = trim($route);
                    $cleanFormCode = trim($formCode);
                    if (!Configuration::containsEnvPlaceholder($cleanRoute, $builder) && !Configuration::isEnvPlaceholder($cleanFormCode, $builder)) {
                        $normalizedKey = str_starts_with($cleanRoute, '/')
                            ? LoginCaptchaSubscriber::normalizePath($cleanRoute)
                            : $cleanRoute;
                        if (array_key_exists($normalizedKey, $normalizedSeen) && $normalizedSeen[$normalizedKey] !== $cleanFormCode) {
                            throw new \InvalidArgumentException(sprintf('Duplicate normalized login_routes entry "%s" maps to conflicting form codes ("%s" and "%s").', $normalizedKey, $normalizedSeen[$normalizedKey], $cleanFormCode));
                        }
                        $normalizedSeen[$normalizedKey] = $cleanFormCode;
                    }
                    $loginRoutes[$route] = $cleanFormCode;
                }
            }
        }

        if ($loginRoutes !== []) {
            if (!class_exists(CheckPassportEvent::class)) {
                throw new \LogicException('Configuring "liveux_captcha.login_routes" requires "symfony/security-http". Run "composer require symfony/security-http".');
            }
            $services->set(LoginCaptchaSubscriber::class)
                ->autowire()
                ->autoconfigure()
                ->args([
                    '$routeFormMap' => $loginRoutes,
                    '$tokenField' => $tokenField,
                    '$honeypotField' => $honeypotField,
                    '$httpUtils' => service('security.http_utils')->nullOnInvalid(),
                    '$urlMatcher' => service('router')->nullOnInvalid(),
                ]);
        }

        if (class_exists(AbstractType::class)) {
            $services->set(CaptchaType::class)
                ->autowire()
                ->autoconfigure()
                ->args([
                    '$tokenField' => $tokenField,
                    '$honeypotField' => $honeypotField,
                    '$componentStack' => service('ux.twig_component.component_stack')->nullOnInvalid(),
                ]);

            $services->set(CaptchaFormTypeExtension::class)
                ->autowire()
                ->autoconfigure()
                ->args([
                    '$serverParams' => service('form.server_params')->nullOnInvalid(),
                    '$tokenField' => $tokenField,
                    '$honeypotField' => $honeypotField,
                ]);

            $services->set(LiveComponentRenderSubscriber::class)
                ->autoconfigure();
        }

        if (class_exists(Command::class)) {
            $services->set(DoctorCommand::class)
                ->autowire()
                ->autoconfigure()
                ->args([
                    '$urlGenerator' => service('router')->nullOnInvalid(),
                    '$inlineChallenge' => $altchaInlineChallenge,
                    '$defaultMode' => $defaultMode,
                    '$defaultSkin' => $defaultSkin,
                    '$hasRateLimiter' => $rateLimiterRef !== null,
                    '$loginRoutes' => $loginRoutes,
                    '$tokenField' => $tokenField,
                    '$honeypotField' => $honeypotField,
                ]);
        }

        $this->registerOptionalProfilerCollector(
            $container,
            $builder,
            $altchaInlineChallenge,
            $defaultMode,
            $defaultSkin,
        );
    }

    private function isBundleActive(ContainerBuilder $builder, string $bundleName): bool
    {
        $bundles = $builder->hasParameter('kernel.bundles') ? $builder->getParameter('kernel.bundles') : [];

        return is_array($bundles) && isset($bundles[$bundleName]);
    }

    private function registerOptionalProfilerCollector(
        ContainerConfigurator $container,
        ContainerBuilder $builder,
        bool|string $inlineChallenge,
        string $defaultMode,
        string $defaultSkin,
    ): void {
        if (!class_exists(DataCollector::class) || !$this->isBundleActive($builder, 'WebProfilerBundle')) {
            return;
        }

        $services = $container->services();

        $services->set(CaptchaProfilerRecorder::class)
            ->tag('kernel.reset', ['method' => 'reset']);

        $services->get(CaptchaVerifier::class)
            ->arg('$profilerRecorder', service(CaptchaProfilerRecorder::class));

        $services->set(CaptchaDataCollector::class)
            ->autowire()
            ->args([
                '$inlineChallenge' => $inlineChallenge,
                '$defaultMode' => $defaultMode,
                '$defaultSkin' => $defaultSkin,
            ])
            ->tag('data_collector', [
                'id' => 'liveux_captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 240,
            ])
            ->tag(LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
    }

    private function prependAssetMapper(ContainerBuilder $builder): void
    {
        if (!$this->isAssetMapperAvailable($builder)) {
            return;
        }

        $assetsPath = $this->getPath() . '/assets';
        if (!is_dir($assetsPath)) {
            return;
        }

        $paths = [];
        foreach (['controllers', 'styles'] as $subDir) {
            $candidate = $assetsPath . '/' . $subDir;
            if (is_dir($candidate)) {
                $paths[$candidate] = '@liveux/captcha-bundle/' . $subDir;
            }
        }

        if ($paths === []) {
            return;
        }

        // Symfony 8.2+ exposes a dedicated top-level "asset_mapper" extension; older versions use "framework.asset_mapper".
        if ($builder->hasExtension('asset_mapper')) {
            $builder->prependExtensionConfig('asset_mapper', [
                'paths' => $paths,
            ]);
        } elseif ($builder->hasExtension('framework')) {
            $builder->prependExtensionConfig('framework', [
                'asset_mapper' => [
                    'paths' => $paths,
                ],
            ]);
        }
    }

    private function isAssetMapperAvailable(ContainerBuilder $builder): bool
    {
        if ($builder->hasExtension('asset_mapper')) {
            return !$this->isTopLevelAssetMapperDisabled($builder);
        }

        if (!$builder->hasExtension('framework')) {
            return false;
        }

        $disabled = false;
        foreach ($builder->getExtensionConfig('framework') as $config) {
            $state = $this->evaluateAssetMapperConfigEntry($builder, $config, true, true);
            if ($state !== null) {
                $disabled = $state;
            }
        }
        if ($disabled) {
            return false;
        }

        $bundlesMetadata = $builder->hasParameter('kernel.bundles_metadata')
            ? $builder->getParameter('kernel.bundles_metadata')
            : [];
        if (!is_array($bundlesMetadata)) {
            return false;
        }

        if (isset($bundlesMetadata['AssetMapperBundle'])) {
            return true;
        }

        if (!interface_exists(AssetMapperInterface::class)) {
            return false;
        }

        $frameworkMeta = $bundlesMetadata['FrameworkBundle'] ?? null;
        $frameworkPath = is_array($frameworkMeta) && is_string($frameworkMeta['path'] ?? null)
            ? $frameworkMeta['path']
            : '';

        return $frameworkPath !== '' && is_file($frameworkPath . '/Resources/config/asset_mapper.php');
    }

    private function isTopLevelAssetMapperDisabled(ContainerBuilder $builder): bool
    {
        $ranksMap = self::readExtensionConfigRanks($builder);
        $orderedExtensions = ['framework', 'asset_mapper'];
        try {
            $rawConfigs = (new \ReflectionProperty(ContainerBuilder::class, 'extensionConfigs'))->getValue($builder);
            if (is_array($rawConfigs)) {
                $present = array_values(array_intersect(array_keys($rawConfigs), ['framework', 'asset_mapper']));
                foreach (['framework', 'asset_mapper'] as $ext) {
                    if (!in_array($ext, $present, true)) {
                        $present[] = $ext;
                    }
                }
                $orderedExtensions = $present;
            }
        } catch (\Throwable) {
        }

        /** @var list<array{rank: int, seq: int, config: mixed, nested: bool, nullEnables: bool}> $entries */
        $entries = [];
        $seq = 0;
        $fallbackBase = 1;
        foreach ($orderedExtensions as $ext) {
            if ($ext === 'framework' && !$builder->hasExtension('framework')) {
                continue;
            }
            $nested = $ext === 'framework';
            $configs = $builder->getExtensionConfig($ext);
            $extRanks = $ranksMap[$ext] ?? [];
            $idx = 0;
            foreach ($configs as $cfg) {
                $rank = $extRanks[$idx] ?? ($fallbackBase + $idx);
                $entries[] = [
                    'rank' => $rank,
                    'seq' => $seq++,
                    'config' => $cfg,
                    'nested' => $nested,
                    'nullEnables' => !$nested,
                ];
                ++$idx;
            }
            $fallbackBase += $idx + 1000;
        }

        usort($entries, static function (array $a, array $b): int {
            if ($a['rank'] !== $b['rank']) {
                return $a['rank'] <=> $b['rank'];
            }

            return $a['seq'] <=> $b['seq'];
        });

        $disabled = false;
        foreach ($entries as $entry) {
            $state = $this->evaluateAssetMapperConfigEntry($builder, $entry['config'], $entry['nested'], $entry['nullEnables']);
            if ($state !== null) {
                $disabled = $state;
            }
        }

        return $disabled;
    }

    private function evaluateAssetMapperConfigEntry(ContainerBuilder $builder, mixed $config, bool $nested, bool $nullEnables): ?bool
    {
        if ($nested) {
            if (!is_array($config)) {
                return null;
            }
            if (array_key_exists('asset_mapper', $config)) {
                $target = $config['asset_mapper'];
            } elseif (array_key_exists('asset-mapper', $config)) {
                $target = $config['asset-mapper'];
            } else {
                return null;
            }
        } else {
            $target = $config;
        }

        if (!is_array($target)) {
            $resolvedTarget = self::resolveContainerValue($builder, $target);
            if (is_bool($resolvedTarget)) {
                return !$resolvedTarget;
            }
            if ($resolvedTarget === null && $nullEnables) {
                return false;
            }
            if (!is_array($resolvedTarget)) {
                return null;
            }
            $target = $resolvedTarget;
        }

        if (!array_key_exists('enabled', $target)) {
            return null;
        }

        $resolvedEnabled = self::resolveContainerValue($builder, $target['enabled']);

        return is_bool($resolvedEnabled) ? !$resolvedEnabled : null;
    }

    private static function resolveContainerValue(ContainerBuilder $builder, mixed $value): mixed
    {
        $current = $value;
        $seen = [];
        while (is_string($current) && preg_match('/^%([^%\s]+)%\z/', $current, $matches) === 1) {
            $paramName = $matches[1];
            if (str_starts_with($paramName, 'env(') || isset($seen[$paramName]) || !$builder->hasParameter($paramName)) {
                return $current;
            }
            $seen[$paramName] = true;
            try {
                $current = $builder->getParameter($paramName);
            } catch (\Throwable) {
                return $current;
            }
        }

        return $current;
    }

    /**
     * @return array<string, array<int, int>>
     */
    private static function readExtensionConfigRanks(ContainerBuilder $builder): array
    {
        try {
            $rc = new \ReflectionClass(ContainerBuilder::class);
            if (!$rc->hasProperty('extensionConfigRanks')) {
                return [];
            }
            $raw = $rc->getProperty('extensionConfigRanks')->getValue($builder);
        } catch (\Throwable) {
            return [];
        }

        if (!is_array($raw)) {
            return [];
        }

        $result = [];
        foreach ($raw as $ext => $ranks) {
            if (is_string($ext) && is_array($ranks)) {
                $cleanRanks = [];
                foreach (array_values($ranks) as $idx => $r) {
                    if (is_int($r)) {
                        $cleanRanks[$idx] = $r;
                    }
                }
                $result[$ext] = $cleanRanks;
            }
        }

        return $result;
    }

    private function prependTwig(ContainerBuilder $builder): void
    {
        if (!$builder->hasExtension('twig')) {
            return;
        }

        $templatesPath = $this->getPath() . '/templates';
        if (!is_dir($templatesPath)) {
            return;
        }

        $paths = [];
        if ($builder->hasParameter('kernel.project_dir')) {
            $rawProjectDir = $builder->getParameter('kernel.project_dir');
            if (is_string($rawProjectDir) && $rawProjectDir !== '') {
                foreach (['LiveUXCaptchaBundle', 'CaptchaBundle'] as $overrideDirName) {
                    $overridePath = $rawProjectDir . '/templates/bundles/' . $overrideDirName;
                    if ($builder->fileExists($overridePath, false) && is_dir($overridePath)) {
                        $paths[$overridePath] = 'LiveUXCaptcha';
                    }
                }
            }
        }
        $paths[$templatesPath] = 'LiveUXCaptcha';

        $twigConfig = [
            'paths' => $paths,
        ];

        if (class_exists(AbstractType::class)) {
            $twigConfig['form_themes'] = [
                '@LiveUXCaptcha/form/captcha_widget.html.twig',
            ];
        }

        $builder->prependExtensionConfig('twig', $twigConfig);
    }

    private static function extractContainerFromConfigurator(DefinitionConfigurator $definition): ?ContainerBuilder
    {
        try {
            $loaderProp = new \ReflectionProperty(DefinitionConfigurator::class, 'loader');
            $loader = $loaderProp->getValue($definition);
            if (!is_object($loader)) {
                return null;
            }
            for ($rc = new \ReflectionObject($loader); $rc !== false; $rc = $rc->getParentClass()) {
                if ($rc->hasProperty('container')) {
                    $container = $rc->getProperty('container')->getValue($loader);

                    return $container instanceof ContainerBuilder ? $container : null;
                }
            }

            return null;
        } catch (\Throwable) {
            return null;
        }
    }

    private static function assertStandaloneEnvIfPresent(mixed $value, string $optionPath, ?ContainerBuilder $builder = null): void
    {
        if (is_string($value) && Configuration::containsEnvPlaceholder($value, $builder) && !Configuration::isEnvPlaceholder($value, $builder)) {
            throw new InvalidConfigurationException(sprintf('Option "liveux_captcha.%s" expects a standalone %%env(...)%% placeholder without surrounding text or concatenation.', $optionPath));
        }
    }

    private static function stringOrStandaloneEnv(mixed $value, string $default, string $optionPath, ?ContainerBuilder $builder = null): string
    {
        self::assertStandaloneEnvIfPresent($value, $optionPath, $builder);

        return is_string($value) && trim($value) !== '' ? trim($value) : $default;
    }

    private static function boolOrEnvPlaceholder(mixed $value, bool $default, string $optionPath, ?ContainerBuilder $builder = null): bool|string
    {
        self::assertStandaloneEnvIfPresent($value, $optionPath, $builder);
        if (is_bool($value) || (is_string($value) && Configuration::isEnvPlaceholder($value, $builder))) {
            return $value;
        }

        return $value !== null ? (bool) $value : $default;
    }

    private static function intOrEnvPlaceholder(mixed $value, int $default, string $optionPath, ?ContainerBuilder $builder = null): int|string
    {
        self::assertStandaloneEnvIfPresent($value, $optionPath, $builder);
        if (is_int($value) || (is_string($value) && Configuration::isEnvPlaceholder($value, $builder))) {
            return $value;
        }

        return is_numeric($value) ? (int) $value : $default;
    }

    private static function floatOrEnvPlaceholder(mixed $value, float $default, string $optionPath, ?ContainerBuilder $builder = null): float|string
    {
        self::assertStandaloneEnvIfPresent($value, $optionPath, $builder);
        if (is_string($value) && Configuration::isEnvPlaceholder($value, $builder)) {
            return $value;
        }
        if (is_float($value)) {
            return is_finite($value) ? $value : $default;
        }
        if (is_numeric($value)) {
            $parsed = (float) $value;

            return is_finite($parsed) ? $parsed : $default;
        }

        return $default;
    }

    private static function serviceIdFromConfig(mixed $value, string $default, string $optionName, ?ContainerBuilder $builder = null): string
    {
        $resolved = self::nullableServiceIdFromConfig($value, $optionName, $builder);

        return $resolved ?? $default;
    }

    private static function nullableServiceIdFromConfig(mixed $value, string $optionName, ?ContainerBuilder $builder = null): ?string
    {
        if (!is_string($value) || trim($value) === '') {
            return null;
        }

        $clean = trim($value);
        if (Configuration::containsEnvPlaceholder($clean, $builder)) {
            throw new \InvalidArgumentException(sprintf('Option "liveux_captcha.%s" expects a compile-time service ID, not a runtime %%env(...)%% placeholder.', $optionName));
        }

        return $clean;
    }
}
