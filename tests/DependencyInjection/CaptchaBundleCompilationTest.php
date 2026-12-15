<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\DependencyInjection;

use LiveUX\CaptchaBundle\CaptchaBundle;
use LiveUX\CaptchaBundle\Command\DoctorCommand;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Controller\AltchaChallengeController;
use LiveUX\CaptchaBundle\DataCollector\CaptchaDataCollector;
use LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector;
use LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Form\Extension\CaptchaFormTypeExtension;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use LiveUX\CaptchaBundle\Twig\CaptchaExtension;
use LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;
use Symfony\Component\HttpFoundation\RequestStack;

final class CaptchaBundleCompilationTest extends TestCase
{
    public function testContainerCompilesAllServicesAndIdempotentProfilerHub(): void
    {
        $container = $this->createBaseContainer();
        $container->setParameter('kernel.bundles', [
            'WebProfilerBundle' => 'Symfony\\Bundle\\WebProfilerBundle\\WebProfilerBundle',
        ]);

        $container->register('cache.app', ArrayAdapter::class);
        $container->register('request_stack', RequestStack::class);
        $container->setAlias(RequestStack::class, 'request_stack');
        $container->register('profiler', \stdClass::class);
        // Simulate another LiveUX bundle pre-registering the shared profiler hub collector before CaptchaBundle runs
        $container->register(LiveUXProfilerHubPass::HUB_SERVICE_ID, LiveUXHubDataCollector::class)
            ->setArguments([[
                [
                    'id' => 'liveux_page_builder',
                    'label' => 'Page Builder',
                    'template' => '@LiveUXPageBuilder/profiler/panel.html.twig',
                    'priority' => 90,
                ],
            ]]);

        $bundle = new CaptchaBundle();
        $bundle->build($container);
        // Second registration must remain idempotent
        $container->addCompilerPass(new LiveUXProfilerHubPass());

        $extension = $bundle->getContainerExtension();
        self::assertNotNull($extension);

        $extension->load([[
            'provider' => 'altcha',
            'enabled_forms' => ['login', 'contact'],
            'login_routes' => [
                'app_login' => 'login',
            ],
            'altcha' => [
                'difficulty' => 5000,
                'inline_challenge' => true,
            ],
            'widget' => [
                'mode' => 'checkbox',
                'skin' => 'shadcn',
            ],
        ]], $container);

        $publicIds = [
            CaptchaSettingsProviderInterface::class,
            AltchaService::class,
            TurnstileService::class,
            CaptchaVerifier::class,
            AltchaChallengeController::class,
            CaptchaWidget::class,
            CaptchaExtension::class,
            CaptchaType::class,
            CaptchaFormTypeExtension::class,
            LoginCaptchaSubscriber::class,
            DoctorCommand::class,
            CaptchaDataCollector::class,
            LiveUXProfilerHubPass::HUB_SERVICE_ID,
        ];

        $container->addCompilerPass(new class($publicIds) implements CompilerPassInterface {
            /**
             * @param list<string> $ids
             */
            public function __construct(
                private readonly array $ids,
            ) {
            }

            public function process(ContainerBuilder $container): void
            {
                foreach ($this->ids as $id) {
                    if ($container->hasDefinition($id)) {
                        $container->getDefinition($id)->setPublic(true);
                    }
                    if ($container->hasAlias($id)) {
                        $container->getAlias($id)->setPublic(true);
                    }
                }
            }
        });

        $container->compile();

        self::assertInstanceOf(CaptchaVerifier::class, $container->get(CaptchaVerifier::class));
        self::assertInstanceOf(AltchaService::class, $container->get(AltchaService::class));
        self::assertInstanceOf(TurnstileService::class, $container->get(TurnstileService::class));
        self::assertInstanceOf(AltchaChallengeController::class, $container->get(AltchaChallengeController::class));
        $firstWidget = $container->get(CaptchaWidget::class);
        $secondWidget = $container->get(CaptchaWidget::class);
        self::assertInstanceOf(CaptchaWidget::class, $firstWidget);
        self::assertNotSame($firstWidget, $secondWidget, 'CaptchaWidget must not be shared across mounts.');
        self::assertInstanceOf(CaptchaExtension::class, $container->get(CaptchaExtension::class));
        self::assertInstanceOf(CaptchaType::class, $container->get(CaptchaType::class));
        self::assertInstanceOf(CaptchaFormTypeExtension::class, $container->get(CaptchaFormTypeExtension::class));
        self::assertInstanceOf(LoginCaptchaSubscriber::class, $container->get(LoginCaptchaSubscriber::class));
        self::assertInstanceOf(DoctorCommand::class, $container->get(DoctorCommand::class));
        self::assertInstanceOf(CaptchaDataCollector::class, $container->get(CaptchaDataCollector::class));

        $hub = $container->get(LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(LiveUXHubDataCollector::class, $hub);
        self::assertCount(2, $hub->getPanels());
        self::assertSame('liveux_page_builder', $hub->getPanels()[0]['id']);
        self::assertSame('liveux_captcha', $hub->getPanels()[1]['id']);
    }

    public function testPrependSkipsDisabledAssetMapperAndTargetsTopLevelExtensionWhenPresent(): void
    {
        $bundle = new CaptchaBundle();
        $extension = $bundle->getContainerExtension();
        self::assertInstanceOf(PrependExtensionInterface::class, $extension);

        // 1. Webpack Encore / Vite app without AssetMapperBundle enabled: must NOT prepend framework.asset_mapper
        $encoreContainer = $this->createBaseContainer();
        $encoreContainer->setParameter('kernel.bundles_metadata', [
            'FrameworkBundle' => ['path' => __DIR__],
        ]);
        $encoreContainer->registerExtension($this->dummyExtension('framework'));
        $encoreContainer->registerExtension($this->dummyExtension('twig'));

        $extension->prepend($encoreContainer);
        self::assertSame([], $encoreContainer->getExtensionConfig('framework'));
        self::assertNotEmpty($encoreContainer->getExtensionConfig('twig'));

        // 2. Pre-8.2 Symfony 6.4/7.4 app with AssetMapperBundle in bundles_metadata: prepends to "framework.asset_mapper"
        $legacyAmContainer = $this->createBaseContainer();
        $legacyAmContainer->setParameter('kernel.bundles_metadata', [
            'AssetMapperBundle' => ['path' => __DIR__],
        ]);
        $legacyAmContainer->registerExtension($this->dummyExtension('framework'));

        $extension->prepend($legacyAmContainer);
        $legacyFwConfigs = $legacyAmContainer->getExtensionConfig('framework');
        self::assertCount(1, $legacyFwConfigs);
        /** @var array<string, mixed> $firstLegacyFwConfig */
        $firstLegacyFwConfig = $legacyFwConfigs[0];
        self::assertArrayHasKey('asset_mapper', $firstLegacyFwConfig);

        // 3. Symfony 8.2+ app with top-level "asset_mapper" extension: prepends directly to "asset_mapper"
        $amContainer = $this->createBaseContainer();
        $amContainer->registerExtension($this->dummyExtension('framework'));
        $amContainer->registerExtension($this->dummyExtension('asset_mapper'));

        $extension->prepend($amContainer);
        self::assertSame([], $amContainer->getExtensionConfig('framework'));
        $amConfigs = $amContainer->getExtensionConfig('asset_mapper');
        self::assertCount(1, $amConfigs);
        /** @var array<string, mixed> $firstAmConfig */
        $firstAmConfig = $amConfigs[0];
        self::assertArrayHasKey('paths', $firstAmConfig);

        // 3b. Explicitly disabled framework.asset_mapper (Webpack Encore with asset-mapper in vendor): must NOT prepend
        $disabledFwContainer = $this->createBaseContainer();
        $disabledFwContainer->setParameter('kernel.bundles_metadata', [
            'AssetMapperBundle' => ['path' => __DIR__],
        ]);
        $disabledFwContainer->registerExtension($this->dummyExtension('framework'));
        $disabledFwContainer->prependExtensionConfig('framework', ['asset_mapper' => ['enabled' => false]]);
        $extension->prepend($disabledFwContainer);
        self::assertCount(1, $disabledFwContainer->getExtensionConfig('framework'));

        // 3c. Explicitly disabled top-level asset_mapper (Symfony 8.2+): must NOT prepend
        $disabledTopContainer = $this->createBaseContainer();
        $disabledTopContainer->registerExtension($this->dummyExtension('asset_mapper'));
        $disabledTopContainer->prependExtensionConfig('asset_mapper', ['enabled' => false]);
        $extension->prepend($disabledTopContainer);
        self::assertCount(1, $disabledTopContainer->getExtensionConfig('asset_mapper'));

        // 3c-scalar. Symfony 8.2+ scalar boolean configs (`asset_mapper: false`, `when@dev: asset_mapper: true`, and `framework: { asset_mapper: false }` alias)
        $extConfigsProp = new \ReflectionProperty(ContainerBuilder::class, 'extensionConfigs');
        $scalarDisabledContainer = $this->createBaseContainer();
        $scalarDisabledContainer->registerExtension($this->dummyExtension('asset_mapper'));
        $extConfigsProp->setValue($scalarDisabledContainer, ['asset_mapper' => [false]]);
        $extension->prepend($scalarDisabledContainer);
        self::assertSame([false], $scalarDisabledContainer->getExtensionConfig('asset_mapper'), 'Scalar asset_mapper: false must skip prepending paths.');

        $scalarReenabledContainer = $this->createBaseContainer();
        $scalarReenabledContainer->registerExtension($this->dummyExtension('asset_mapper'));
        $extConfigsProp->setValue($scalarReenabledContainer, ['asset_mapper' => [['enabled' => false], true]]);
        $extension->prepend($scalarReenabledContainer);
        self::assertCount(3, $scalarReenabledContainer->getExtensionConfig('asset_mapper'), 'Scalar asset_mapper: true override must re-enable prepending paths.');

        $fwAliasDisabledContainer = $this->createBaseContainer();
        $fwAliasDisabledContainer->registerExtension($this->dummyExtension('framework'));
        $fwAliasDisabledContainer->registerExtension($this->dummyExtension('asset_mapper'));
        $fwAliasDisabledContainer->loadFromExtension('framework', ['asset_mapper' => false]);
        $extension->prepend($fwAliasDisabledContainer);
        self::assertSame([], $fwAliasDisabledContainer->getExtensionConfig('asset_mapper'), 'framework.asset_mapper: false must disable prepending even when top-level asset_mapper extension exists.');

        // 3c-ranks-params. Load-order precedence across asset_mapper & framework.asset_mapper, pre-8.2 null (`~`) re-enable, hyphenated keys, and %kernel.debug% parameter resolution
        $fwOverridesAmDisable = $this->createBaseContainer();
        $fwOverridesAmDisable->registerExtension($this->dummyExtension('framework'));
        $fwOverridesAmDisable->registerExtension($this->dummyExtension('asset_mapper'));
        $fwOverridesAmDisable->loadFromExtension('asset_mapper', ['enabled' => false]);
        $fwOverridesAmDisable->loadFromExtension('framework', ['asset-mapper' => true]);
        $extension->prepend($fwOverridesAmDisable);
        self::assertCount(2, $fwOverridesAmDisable->getExtensionConfig('asset_mapper'), 'Later framework.asset_mapper: true must override earlier asset_mapper.enabled: false.');

        $fwOverridesAmEnable = $this->createBaseContainer();
        $fwOverridesAmEnable->registerExtension($this->dummyExtension('framework'));
        $fwOverridesAmEnable->registerExtension($this->dummyExtension('asset_mapper'));
        $fwOverridesAmEnable->loadFromExtension('asset_mapper', ['enabled' => true]);
        $fwOverridesAmEnable->loadFromExtension('framework', ['asset_mapper' => false]);
        $extension->prepend($fwOverridesAmEnable);
        self::assertCount(1, $fwOverridesAmEnable->getExtensionConfig('asset_mapper'), 'Later framework.asset_mapper: false must override earlier asset_mapper.enabled: true.');

        $legacyNullReenable = $this->createBaseContainer();
        $legacyNullReenable->setParameter('kernel.bundles_metadata', [
            'AssetMapperBundle' => ['path' => __DIR__],
        ]);
        $legacyNullReenable->registerExtension($this->dummyExtension('framework'));
        $legacyNullReenable->loadFromExtension('framework', ['asset_mapper' => false]);
        $legacyNullReenable->loadFromExtension('framework', ['asset_mapper' => null]);
        $extension->prepend($legacyNullReenable);
        self::assertCount(3, $legacyNullReenable->getExtensionConfig('framework'), 'Symfony 6.4/7.4 framework.asset_mapper: ~ (null) override must re-enable AssetMapper.');

        $paramDisabledAm = $this->createBaseContainer();
        $paramDisabledAm->setParameter('kernel.debug', false);
        $paramDisabledAm->registerExtension($this->dummyExtension('asset_mapper'));
        $paramDisabledAm->loadFromExtension('asset_mapper', ['enabled' => '%kernel.debug%']);
        $extension->prepend($paramDisabledAm);
        self::assertCount(1, $paramDisabledAm->getExtensionConfig('asset_mapper'), 'Compile-time %kernel.debug% = false on asset_mapper.enabled must skip prepending paths.');

        // 3d. Host-app Twig override directory (templates/bundles/CaptchaBundle) takes precedence over bundle templates
        $tmpProjectDir = sys_get_temp_dir() . '/liveux_captcha_override_' . bin2hex(random_bytes(4));
        $overrideDir = $tmpProjectDir . '/templates/bundles/CaptchaBundle';
        mkdir($overrideDir, 0777, true);
        try {
            $twigContainer = $this->createBaseContainer();
            $twigContainer->setParameter('kernel.project_dir', $tmpProjectDir);
            $twigContainer->registerExtension($this->dummyExtension('twig'));
            $extension->prepend($twigContainer);
            $twigConfigs = $twigContainer->getExtensionConfig('twig');
            /** @var array<string, mixed> $firstTwigConfig */
            $firstTwigConfig = $twigConfigs[0];
            /** @var array<string, string> $twigPaths */
            $twigPaths = is_array($firstTwigConfig['paths'] ?? null) ? $firstTwigConfig['paths'] : [];
            $pathKeys = array_keys($twigPaths);
            self::assertSame($overrideDir, $pathKeys[0] ?? null);
            self::assertSame('LiveUXCaptcha', $twigPaths[$overrideDir] ?? null);
            $trackedResources = array_map(
                static fn (object $r): string => str_replace('\\', '/', method_exists($r, 'getResource') && is_string($r->getResource()) ? $r->getResource() : (string) $r),
                $twigContainer->getResources(),
            );
            self::assertContains(str_replace('\\', '/', $tmpProjectDir . '/templates/bundles/LiveUXCaptchaBundle'), $trackedResources);
        } finally {
            @rmdir($overrideDir);
            @rmdir($tmpProjectDir . '/templates/bundles');
            @rmdir($tmpProjectDir . '/templates');
            @rmdir($tmpProjectDir);
        }

        // 4. Bundle extension must enforce root-level validation rules (e.g. token_field !== honeypot_field)
        $invalidContainer = $this->createBaseContainer();
        $this->expectException(InvalidConfigurationException::class);
        $extension->load([[
            'token_field' => '_same_field',
            'honeypot_field' => '_same_field',
        ]], $invalidContainer);
    }

    public function testSymfonyUxAssetsPackageJsonMatchesControllerAndCssFiles(): void
    {
        $assetsDir = \dirname(__DIR__, 2) . '/assets';
        $packageJsonPath = $assetsDir . '/package.json';
        self::assertFileExists($packageJsonPath);

        /** @var array<string, mixed> $data */
        $data = json_decode((string) file_get_contents($packageJsonPath), true, 16, \JSON_THROW_ON_ERROR);
        self::assertSame('@liveux/captcha-bundle', $data['name'] ?? null);

        $symfony = is_array($data['symfony'] ?? null) ? $data['symfony'] : [];
        $controllers = is_array($symfony['controllers'] ?? null) ? $symfony['controllers'] : [];
        $captchaCtrl = is_array($controllers['captcha'] ?? null) ? $controllers['captcha'] : [];

        self::assertSame('liveux/captcha', $captchaCtrl['name'] ?? null);
        self::assertSame('lazy', $captchaCtrl['fetch'] ?? null);
        self::assertSame('lazy', $captchaCtrl['webpackMode'] ?? null);
        self::assertSame('controllers/captcha_controller.js', $captchaCtrl['main'] ?? null);
        self::assertFileExists($assetsDir . '/' . $captchaCtrl['main']);
        self::assertFileExists($assetsDir . '/styles/captcha.css');

        $exports = is_array($data['exports'] ?? null) ? $data['exports'] : [];
        self::assertSame('./controllers/captcha_controller.js', $exports['.'] ?? null);
        self::assertSame('./package.json', $exports['./package.json'] ?? null);
        self::assertSame(['**/*.css'], $data['sideEffects'] ?? null);
    }

    public function testRuntimeEnvPlaceholdersResolveProviderBooleansAndFormsAtRuntime(): void
    {
        $_ENV['LIVEUX_TEST_CAPTCHA_PROVIDER'] = 'altcha';
        $_ENV['LIVEUX_TEST_HONEYPOT'] = 'false';
        $_ENV['LIVEUX_TEST_INLINE'] = 'false';
        $_ENV['LIVEUX_TEST_ENFORCE'] = 'false';
        $_ENV['LIVEUX_TEST_FORM_CODE'] = 'checkout_payment_step';

        try {
            $container = $this->createBaseContainer();
            // Compile-time env() defaults differ from runtime $_ENV values to prove loadExtension() does not bake compile-time values.
            $container->setParameter('env(LIVEUX_TEST_CAPTCHA_PROVIDER)', 'disabled');
            $container->setParameter('env(LIVEUX_TEST_FORM_CODE)', 'login');
            $container->register('cache.app', ArrayAdapter::class);
            $container->register('request_stack', RequestStack::class);
            $container->setAlias(RequestStack::class, 'request_stack');

            $bundle = new CaptchaBundle();
            $extension = $bundle->getContainerExtension();
            self::assertNotNull($extension);
            $container->registerExtension($extension);

            $container->loadFromExtension('liveux_captcha', [
                'provider' => '%env(LIVEUX_TEST_CAPTCHA_PROVIDER)%',
                'honeypot_enabled' => '%env(bool:LIVEUX_TEST_HONEYPOT)%',
                'enabled_forms' => ['%env(LIVEUX_TEST_FORM_CODE)%'],
                'altcha' => [
                    'inline_challenge' => '%env(bool:LIVEUX_TEST_INLINE)%',
                ],
                'turnstile' => [
                    'enforce_action' => '%env(bool:LIVEUX_TEST_ENFORCE)%',
                ],
            ]);

            $container->addCompilerPass(new class implements CompilerPassInterface {
                public function process(ContainerBuilder $container): void
                {
                    foreach ([CaptchaVerifier::class, CaptchaWidget::class] as $id) {
                        if ($container->hasDefinition($id)) {
                            $container->getDefinition($id)->setPublic(true);
                        }
                    }
                }
            });

            $container->compile(true);

            $verifier = $container->get(CaptchaVerifier::class);
            self::assertInstanceOf(CaptchaVerifier::class, $verifier);
            $resolved = $verifier->getSettings();
            self::assertSame(CaptchaProvider::ALTCHA, $resolved->provider);
            self::assertFalse($resolved->honeypotEnabled, 'bool:false env placeholder must not evaluate to true at compile time.');
            self::assertSame(['checkout_payment_step'], $resolved->enabledForms);

            $widget = $container->get(CaptchaWidget::class);
            self::assertInstanceOf(CaptchaWidget::class, $widget);
            self::assertFalse($widget->isInlineChallengeEnabled());
        } finally {
            unset(
                $_ENV['LIVEUX_TEST_CAPTCHA_PROVIDER'],
                $_ENV['LIVEUX_TEST_HONEYPOT'],
                $_ENV['LIVEUX_TEST_INLINE'],
                $_ENV['LIVEUX_TEST_ENFORCE'],
                $_ENV['LIVEUX_TEST_FORM_CODE'],
            );
        }

        // CaptchaSettings accepts null/empty string (for %env(default::CAPTCHA_PROVIDER)%) and rejects invalid provider names
        self::assertSame(CaptchaProvider::DISABLED, (new CaptchaSettings(provider: null))->provider);
        self::assertSame(CaptchaProvider::DISABLED, (new CaptchaSettings(provider: '   '))->provider);
        self::assertSame(CaptchaProvider::TURNSTILE, (new CaptchaSettings(provider: ' TURNSTILE '))->provider);

        // Passing an unresolved runtime env placeholder (including composite strings) on a compile-time service ID option fails fast with a clear message
        foreach ([
            'env_1234567890abcdef_CACHE_POOL_1234567890abcdef1234567890abcdef',
            'cache.env_1234567890abcdef_POOL_1234567890abcdef1234567890abcdef',
        ] as $invalidPoolId) {
            try {
                $badSvcContainer = $this->createBaseContainer();
                $badExtension = (new CaptchaBundle())->getContainerExtension();
                self::assertNotNull($badExtension);
                $badExtension->load([[
                    'cache_pool' => $invalidPoolId,
                ]], $badSvcContainer);
                self::fail('Expected InvalidArgumentException for runtime env placeholder on cache_pool.');
            } catch (\InvalidArgumentException $e) {
                self::assertStringContainsString('liveux_captcha.cache_pool', $e->getMessage());
            }
        }

        // Custom settings_provider with autoconfigure=false (and no WebProfilerBundle) still gets kernel.reset clearCache once
        $workerContainer = $this->createBaseContainer();
        $workerContainer->register('cache.app', ArrayAdapter::class);
        $workerContainer->register('request_stack', RequestStack::class);
        $workerContainer->setAlias(RequestStack::class, 'request_stack');
        $customProviderClass = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(): void
            {
            }
        };
        $workerContainer->register('app.manual_captcha_settings', $customProviderClass::class)
            ->setPublic(true)
            ->setAutoconfigured(false);
        $workerBundle = new CaptchaBundle();
        $workerBundle->build($workerContainer);
        $workerExt = $workerBundle->getContainerExtension();
        self::assertNotNull($workerExt);
        $workerExt->load([[
            'settings_provider' => 'app.manual_captcha_settings',
        ]], $workerContainer);
        $resetTags = $workerContainer->getDefinition('app.manual_captcha_settings')->getTag('kernel.reset');
        // Before compiler pass runs, autoconfigure=false leaves kernel.reset empty
        self::assertSame([], $resetTags);
        (new LiveUXProfilerHubPass())->process($workerContainer);
        (new LiveUXProfilerHubPass())->process($workerContainer);
        $afterTags = $workerContainer->getDefinition('app.manual_captcha_settings')->getTag('kernel.reset');
        self::assertSame([['method' => 'clearCache']], $afterTags);

        // Unset %env(default::...)% placeholders resolving to PHP null at runtime must not trigger TypeError across services
        $nullEnvContainer = $this->createBaseContainer();
        $nullEnvContainer->register('cache.app', ArrayAdapter::class);
        $nullEnvContainer->register('request_stack', RequestStack::class);
        $nullEnvContainer->setAlias(RequestStack::class, 'request_stack');
        $nullEnvBundle = new CaptchaBundle();
        $nullEnvExt = $nullEnvBundle->getContainerExtension();
        self::assertNotNull($nullEnvExt);
        $nullEnvContainer->registerExtension($nullEnvExt);
        $nullEnvContainer->loadFromExtension('liveux_captcha', [
            'provider' => '%env(default::LIVEUX_UNSET_PROVIDER)%',
            'token_field' => '%env(default::LIVEUX_UNSET_TOK_FIELD)%',
            'honeypot_field' => '%env(default::LIVEUX_UNSET_HP_FIELD)%',
            'enabled_forms' => ['%env(default::LIVEUX_UNSET_ENABLED_FORMS)%'],
            'login_routes' => [
                'app_login' => '%env(default::LIVEUX_UNSET_LOGIN_CODE)%',
            ],
            'altcha' => [
                'hmac_namespace' => '%env(default::LIVEUX_UNSET_NS)%',
            ],
            'turnstile' => [
                'site_key' => '%env(default::LIVEUX_UNSET_TS_SITE)%',
                'secret_key' => '%env(default::LIVEUX_UNSET_TS_SECRET)%',
                'allowed_hostnames' => ['%env(default::LIVEUX_UNSET_HOSTS)%'],
            ],
            'widget' => [
                'mode' => '%env(default::LIVEUX_UNSET_W_MODE)%',
                'skin' => '%env(default::LIVEUX_UNSET_W_SKIN)%',
                'theme' => '%env(default::LIVEUX_UNSET_W_THEME)%',
                'turnstile_size' => '%env(default::LIVEUX_UNSET_W_SIZE)%',
            ],
        ]);
        $nullEnvContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                foreach ([CaptchaVerifier::class, AltchaService::class, TurnstileService::class, CaptchaWidget::class, LoginCaptchaSubscriber::class, DoctorCommand::class] as $id) {
                    if ($container->hasDefinition($id)) {
                        $container->getDefinition($id)->setPublic(true);
                    }
                }
            }
        });
        $nullEnvContainer->compile(true);
        self::assertInstanceOf(CaptchaVerifier::class, $nullEnvContainer->get(CaptchaVerifier::class));
        self::assertInstanceOf(AltchaService::class, $nullEnvContainer->get(AltchaService::class));
        $nullEnvTurnstile = $nullEnvContainer->get(TurnstileService::class);
        self::assertInstanceOf(TurnstileService::class, $nullEnvTurnstile);
        self::assertSame([], $nullEnvTurnstile->getAllowedHostnames());
        $nullEnvWidget = $nullEnvContainer->get(CaptchaWidget::class);
        self::assertInstanceOf(CaptchaWidget::class, $nullEnvWidget);
        self::assertSame('checkbox', $nullEnvWidget->getResolvedMode());
        self::assertSame('default', $nullEnvWidget->getResolvedSkin());
        self::assertSame('auto', $nullEnvWidget->getResolvedTheme());
        self::assertSame('normal', $nullEnvWidget->getResolvedTurnstileSize());
        self::assertInstanceOf(LoginCaptchaSubscriber::class, $nullEnvContainer->get(LoginCaptchaSubscriber::class));
        self::assertInstanceOf(DoctorCommand::class, $nullEnvContainer->get(DoctorCommand::class));

        // Plain %env(CAPTCHA_PROVIDER)% without compile-time env() default parameter in services.yaml must also pass ValidateEnvPlaceholdersPass
        $_ENV['LIVEUX_PLAIN_ENV_PROVIDER'] = 'altcha';
        $_ENV['LIVEUX_PLAIN_ENV_MODE'] = ' COMPACT ';
        try {
            $plainEnvContainer = $this->createBaseContainer();
            $plainEnvContainer->register('cache.app', ArrayAdapter::class);
            $plainEnvContainer->register('request_stack', RequestStack::class);
            $plainEnvContainer->setAlias(RequestStack::class, 'request_stack');
            $plainExt = (new CaptchaBundle())->getContainerExtension();
            self::assertNotNull($plainExt);
            $plainEnvContainer->registerExtension($plainExt);
            $plainEnvContainer->loadFromExtension('liveux_captcha', [
                'provider' => '%env(LIVEUX_PLAIN_ENV_PROVIDER)%',
                'widget' => [
                    'mode' => '%env(LIVEUX_PLAIN_ENV_MODE)%',
                ],
            ]);
            $plainEnvContainer->addCompilerPass(new class implements CompilerPassInterface {
                public function process(ContainerBuilder $container): void
                {
                    foreach ([CaptchaVerifier::class, CaptchaWidget::class] as $id) {
                        if ($container->hasDefinition($id)) {
                            $container->getDefinition($id)->setPublic(true);
                        }
                    }
                }
            });
            $plainEnvContainer->compile(true);
            $plainVerifier = $plainEnvContainer->get(CaptchaVerifier::class);
            self::assertInstanceOf(CaptchaVerifier::class, $plainVerifier);
            self::assertSame(CaptchaProvider::ALTCHA, $plainVerifier->getSettings()->provider);
            $plainWidget = $plainEnvContainer->get(CaptchaWidget::class);
            self::assertInstanceOf(CaptchaWidget::class, $plainWidget);
            self::assertSame('compact', $plainWidget->getResolvedMode());
        } finally {
            unset($_ENV['LIVEUX_PLAIN_ENV_PROVIDER'], $_ENV['LIVEUX_PLAIN_ENV_MODE']);
        }

        $this->expectException(\InvalidArgumentException::class);
        new CaptchaSettings(provider: 'recaptcha');
    }

    private function createBaseContainer(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.debug', true);
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $container->setParameter('kernel.cache_dir', sys_get_temp_dir());
        $container->setParameter('kernel.project_dir', \dirname(__DIR__, 2));
        $container->setParameter('kernel.secret', 'container-compile-test-secret');
        $container->setParameter('kernel.bundles', []);
        $container->setParameter('kernel.bundles_metadata', []);

        return $container;
    }

    private function dummyExtension(string $alias): Extension
    {
        return new class($alias) extends Extension {
            public function __construct(
                private readonly string $alias,
            ) {
            }

            /**
             * @param array<mixed> $configs
             */
            public function load(array $configs, ContainerBuilder $container): void
            {
            }

            public function getAlias(): string
            {
                return $this->alias;
            }

            /**
             * @param array<mixed> $config
             */
            public function getConfiguration(array $config, ContainerBuilder $container): ConfigurationInterface
            {
                return new class($this->alias) implements ConfigurationInterface {
                    public function __construct(
                        private readonly string $name,
                    ) {
                    }

                    public function getConfigTreeBuilder(): TreeBuilder
                    {
                        return new TreeBuilder($this->name);
                    }
                };
            }
        };
    }
}
