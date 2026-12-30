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

        // 2b. Symfony 6.4/7.4 app without AssetMapperBundle: FrameworkBundle ships Resources/config/asset_mapper.php and symfony/asset-mapper is installed
        $fakeFrameworkDir = sys_get_temp_dir() . '/liveux_fw_' . bin2hex(random_bytes(6));
        mkdir($fakeFrameworkDir . '/Resources/config', 0o777, true);
        file_put_contents($fakeFrameworkDir . '/Resources/config/asset_mapper.php', "<?php\n");
        try {
            $fwAmContainer = $this->createBaseContainer();
            $fwAmContainer->setParameter('kernel.bundles_metadata', [
                'FrameworkBundle' => ['path' => $fakeFrameworkDir],
            ]);
            $fwAmContainer->registerExtension($this->dummyExtension('framework'));
            $extension->prepend($fwAmContainer);
            $fwAmConfigs = $fwAmContainer->getExtensionConfig('framework');
            self::assertCount(1, $fwAmConfigs, 'FrameworkBundle asset_mapper.php with symfony/asset-mapper installed must prepend framework.asset_mapper.');
            /** @var array<string, mixed> $firstFwAmConfig */
            $firstFwAmConfig = $fwAmConfigs[0];
            self::assertArrayHasKey('asset_mapper', $firstFwAmConfig);
        } finally {
            @unlink($fakeFrameworkDir . '/Resources/config/asset_mapper.php');
            @rmdir($fakeFrameworkDir . '/Resources/config');
            @rmdir($fakeFrameworkDir . '/Resources');
            @rmdir($fakeFrameworkDir);
        }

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

    public function testRejectsCompositeEnvPlaceholdersResolvesPanelTagParamsAndResetsSettingsDecorators(): void
    {
        // 1. Configuration::isEnvPlaceholder accepts single placeholders (even with 32-hex segments in env name) and rejects concatenated or padded placeholders
        $singleHexEnv = 'env_1111222233334444_KEY_0123456789abcdef0123456789abcdef_aaaa1111bbbb2222cccc3333dddd4444';
        $concatEnv = 'env_1111222233334444_A_aaaa1111bbbb2222cccc3333dddd4444_env_1111222233334444_B_eeee5555ffff6666aaaa7777bbbb8888';
        $prefixedEnv = 'env_0000000000000000_env_1111222233334444_A_aaaa1111bbbb2222cccc3333dddd4444';
        self::assertTrue(\LiveUX\CaptchaBundle\DependencyInjection\Configuration::isEnvPlaceholder($singleHexEnv));
        self::assertFalse(\LiveUX\CaptchaBundle\DependencyInjection\Configuration::isEnvPlaceholder($concatEnv));
        self::assertFalse(\LiveUX\CaptchaBundle\DependencyInjection\Configuration::isEnvPlaceholder($prefixedEnv));
        self::assertTrue(\LiveUX\CaptchaBundle\DependencyInjection\Configuration::containsEnvPlaceholder($concatEnv));

        foreach ([
            ['cfg' => ['provider' => '%env(LIVEUX_A)%-'], 'expect' => 'liveux_captcha.provider'],
            ['cfg' => ['provider' => '%env(LIVEUX_A)%_%env(LIVEUX_B)%'], 'expect' => 'liveux_captcha.provider'],
            ['cfg' => ['provider' => '%env(LIVEUX_A)%_0123456789abcdef0123456789abcdef'], 'expect' => 'liveux_captcha.provider'],
            ['cfg' => ['provider' => 'env_0000000000000000_%env(LIVEUX_A)%'], 'expect' => 'liveux_captcha.provider'],
            ['cfg' => ['honeypot_enabled' => '%env(bool:LIVEUX_HP)% '], 'expect' => 'liveux_captcha.honeypot_enabled'],
            ['cfg' => ['honeypot_enabled' => '%env(LIVEUX_HP)%_0123456789abcdef0123456789abcdef'], 'expect' => 'liveux_captcha.honeypot_enabled'],
            ['cfg' => ['token_field' => '%env(LIVEUX_TOK)%!bad!'], 'expect' => 'liveux_captcha.token_field'],
            ['cfg' => ['enabled_forms' => ['contact_%env(LIVEUX_FORM)%']], 'expect' => 'liveux_captcha.enabled_forms'],
            ['cfg' => ['login_routes' => ['app_login' => '%env(LIVEUX_LOGIN)% ']], 'expect' => 'liveux_captcha.login_routes'],
            ['cfg' => ['altcha' => ['difficulty' => '%env(int:LIVEUX_A)%_%env(int:LIVEUX_B)%']], 'expect' => 'liveux_captcha.altcha.difficulty'],
            ['cfg' => ['altcha' => ['difficulty' => '%env(int:LIVEUX_DIFF)%_0123456789abcdef0123456789abcdef']], 'expect' => 'liveux_captcha.altcha.difficulty'],
            ['cfg' => ['altcha' => ['ttl' => '%env(int:LIVEUX_TTL)% ']], 'expect' => 'liveux_captcha.altcha.ttl'],
            ['cfg' => ['turnstile' => ['timeout' => '%env(float:LIVEUX_TIMEOUT)% ']], 'expect' => 'liveux_captcha.turnstile.timeout'],
            ['cfg' => ['turnstile' => ['allowed_hostnames' => ['%env(LIVEUX_SUB)%.example.com']]], 'expect' => 'liveux_captcha.turnstile.allowed_hostnames'],
            ['cfg' => ['turnstile' => ['enforce_action' => ' %env(bool:LIVEUX_ENF)%']], 'expect' => 'liveux_captcha.turnstile.enforce_action'],
            ['cfg' => ['widget' => ['mode' => '%env(LIVEUX_MODE)% ']], 'expect' => 'liveux_captcha.widget.mode'],
        ] as $invalidCase) {
            $badEnvContainer = $this->createBaseContainer();
            $badEnvExt = (new CaptchaBundle())->getContainerExtension();
            self::assertNotNull($badEnvExt);
            $badEnvContainer->registerExtension($badEnvExt);
            $badEnvContainer->loadFromExtension('liveux_captcha', $invalidCase['cfg']);
            try {
                $badEnvContainer->compile(true);
                self::fail('Expected InvalidConfigurationException for non-standalone %env(...)% option.');
            } catch (InvalidConfigurationException $e) {
                self::assertStringContainsString('standalone %env(...)% placeholder', $e->getMessage());
                self::assertStringContainsString($invalidCase['expect'], $e->getMessage());
            }
        }

        // 2. LiveUXProfilerHubPass::collectPanels() resolves static %parameter% tag attributes (int priority, ID deduplication, empty skip, label sort)
        $hubParamContainer = $this->createBaseContainer();
        $hubParamContainer->register('profiler', \stdClass::class);
        $hubParamContainer->setParameter('other.panel_id', 'liveux_other');
        $hubParamContainer->setParameter('other.panel_label', 'Alpha Bundle');
        $hubParamContainer->setParameter('other.panel_tpl', '@App/profiler/other.html.twig');
        $hubParamContainer->setParameter('other.panel_prio', 95);
        $hubParamContainer->setParameter('dup.prefix', 'liveux');
        $hubParamContainer->setParameter('empty.panel_id', '   ');

        $hubParamContainer->register('app.first_collector', \stdClass::class)
            ->addTag(LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_other',
                'label' => 'Stale Label',
                'template' => '@App/profiler/stale.html.twig',
                'priority' => 10,
            ]);
        $hubParamContainer->register('app.override_collector', \stdClass::class)
            ->addTag(LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => '%dup.prefix%_other',
                'label' => '%other.panel_label%',
                'template' => '%other.panel_tpl%',
                'priority' => '%other.panel_prio%',
            ]);
        $hubParamContainer->register('app.beta_collector', \stdClass::class)
            ->addTag(LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_beta',
                'label' => 'Beta Bundle',
                'template' => '@App/profiler/beta.html.twig',
                'priority' => 95,
            ]);
        $hubParamContainer->register('app.empty_collector', \stdClass::class)
            ->addTag(LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => '%empty.panel_id%',
                'template' => '@App/profiler/empty.html.twig',
                'priority' => 100,
            ]);

        (new LiveUXProfilerHubPass())->process($hubParamContainer);
        $hubDef = $hubParamContainer->getDefinition(LiveUXProfilerHubPass::HUB_SERVICE_ID);
        /** @var list<array{id: string, label: string, template: string, priority: int}> $collectedPanels */
        $collectedPanels = $hubDef->getArgument(0);
        self::assertCount(2, $collectedPanels, 'Parameterized duplicate ID must deduplicate and empty resolved ID must be skipped.');
        self::assertSame('liveux_other', $collectedPanels[0]['id']);
        self::assertSame('Alpha Bundle', $collectedPanels[0]['label']);
        self::assertSame('@App/profiler/other.html.twig', $collectedPanels[0]['template']);
        self::assertSame(95, $collectedPanels[0]['priority']);
        self::assertSame('liveux_beta', $collectedPanels[1]['id']);

        // 3. Non-autoconfigured decorators (and chained decorators) of CaptchaSettingsProviderInterface receive kernel.reset clearCache
        $decContainer = $this->createBaseContainer();
        $decContainer->register('cache.app', ArrayAdapter::class);
        $decContainer->register('request_stack', RequestStack::class);
        $decContainer->setAlias(RequestStack::class, 'request_stack');
        $decoratorImpl = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(): void
            {
            }
        };
        $decBundle = new CaptchaBundle();
        $decBundle->build($decContainer);
        $decExt = $decBundle->getContainerExtension();
        self::assertNotNull($decExt);
        $decExt->load([[]], $decContainer);

        $decContainer->register('app.settings_decorator_inner', $decoratorImpl::class)
            ->setDecoratedService(CaptchaSettingsProviderInterface::class)
            ->setAutoconfigured(false);
        $decContainer->register('app.settings_decorator_outer', $decoratorImpl::class)
            ->setDecoratedService('app.settings_decorator_inner')
            ->setAutoconfigured(false);

        (new LiveUXProfilerHubPass())->process($decContainer);
        self::assertSame([['method' => 'clearCache']], $decContainer->getDefinition('app.settings_decorator_inner')->getTag('kernel.reset'));
        self::assertSame([['method' => 'clearCache']], $decContainer->getDefinition('app.settings_decorator_outer')->getTag('kernel.reset'));

        // 4. Factory settings providers receive on_invalid=ignore, container.stack definitions are not tagged directly, ?clearCache is not duplicated, and prependExtension() never pollutes EnvPlaceholderParameterBag
        $stackContainer = $this->createBaseContainer();
        $stackContainer->register('app.stack_member', $decoratorImpl::class)->setAutoconfigured(false);
        $stackContainer->register('app.factory_provider')
            ->setFactory([new \Symfony\Component\DependencyInjection\Reference('app.stack_member'), 'getSettings']);
        $stackDef = (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('app.stack_member'), new \Symfony\Component\DependencyInjection\Reference('app.factory_provider')])
            ->addTag('container.stack');
        $stackContainer->setDefinition('app.provider_stack', $stackDef);
        $stackContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.provider_stack');
        $stackContainer->register('app.optional_reset_dec', $decoratorImpl::class)
            ->setDecoratedService('app.provider_stack')
            ->addTag('kernel.reset', ['method' => '?clearCache']);

        (new LiveUXProfilerHubPass())->process($stackContainer);
        self::assertSame([], $stackContainer->getDefinition('app.provider_stack')->getTag('kernel.reset'));
        self::assertSame([['method' => 'clearCache']], $stackContainer->getDefinition('app.stack_member')->getTag('kernel.reset'));
        self::assertSame([['method' => 'clearCache', 'on_invalid' => 'ignore']], $stackContainer->getDefinition('app.factory_provider')->getTag('kernel.reset'));
        self::assertSame([['method' => '?clearCache']], $stackContainer->getDefinition('app.optional_reset_dec')->getTag('kernel.reset'));

        $envAmContainer = $this->createBaseContainer();
        $envAmContainer->setParameter('am.env_flag', '%env(bool:LIVEUX_AM_ENABLED)%');
        $envAmContainer->registerExtension($this->dummyExtension('asset_mapper'));
        $envAmContainer->loadFromExtension('asset_mapper', ['enabled' => '%am.env_flag%']);
        $envAmExt = (new CaptchaBundle())->getContainerExtension();
        self::assertInstanceOf(PrependExtensionInterface::class, $envAmExt);
        $envAmExt->prepend($envAmContainer);
        $envBag = $envAmContainer->getParameterBag();
        if ($envBag instanceof \Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag) {
            self::assertSame([], $envBag->getEnvPlaceholders(), 'prependExtension() must not register runtime env placeholders on the root EnvPlaceholderParameterBag.');
        }

        // 5. Compiled runtime services_resetter resets both outer and inner CaptchaSettingsProviderInterface instances exactly once across plain decorators and container.stack
        $countingInner = new class implements CaptchaSettingsProviderInterface {
            public int $clears = 0;

            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(): void
            {
                ++$this->clears;
            }
        };
        $countingOuter = new class($countingInner) implements CaptchaSettingsProviderInterface {
            public int $clears = 0;

            public function __construct(public readonly CaptchaSettingsProviderInterface $inner)
            {
            }

            public function getSettings(): CaptchaSettings
            {
                return $this->inner->getSettings();
            }

            public function clearCache(): void
            {
                ++$this->clears;
            }
        };

        /** @var class-string $resetterClass */
        $resetterClass = class_exists('Symfony\\Component\\DependencyInjection\\ServicesResetter')
            ? 'Symfony\\Component\\DependencyInjection\\ServicesResetter'
            : 'Symfony\\Component\\HttpKernel\\DependencyInjection\\ServicesResetter';
        /** @var class-string<CompilerPassInterface> $resetPassClass */
        $resetPassClass = class_exists('Symfony\\Component\\DependencyInjection\\Compiler\\ResettableServicePass')
            ? 'Symfony\\Component\\DependencyInjection\\Compiler\\ResettableServicePass'
            : 'Symfony\\Component\\HttpKernel\\DependencyInjection\\ResettableServicePass';

        // 5a. Plain decorator chain
        $rtDecContainer = $this->createBaseContainer();
        $rtDecContainer->register('cache.app', ArrayAdapter::class);
        $rtDecContainer->register('request_stack', RequestStack::class);
        $rtDecContainer->setAlias(RequestStack::class, 'request_stack');
        $rtDecContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $rtDecContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $rtDecContainer->register('app.inner_provider', $countingInner::class)->setAutoconfigured(true);
        $rtDecContainer->register('app.outer_provider', $countingOuter::class)
            ->setDecoratedService('app.inner_provider')
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
            ->setAutoconfigured(true);
        $rtDecBundle = new CaptchaBundle();
        $rtDecBundle->build($rtDecContainer);
        $rtDecExt = $rtDecBundle->getContainerExtension();
        self::assertNotNull($rtDecExt);
        $rtDecContainer->registerExtension($rtDecExt);
        $rtDecContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.inner_provider']);
        $rtDecContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                    $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                }
            }
        });
        $rtDecContainer->compile(true);
        $resolvedDecProvider = $rtDecContainer->get(CaptchaSettingsProviderInterface::class);
        self::assertInstanceOf($countingOuter::class, $resolvedDecProvider);
        $decResetter = $rtDecContainer->get('services_resetter');
        self::assertTrue(method_exists($decResetter, 'reset'));
        $decResetter->reset();
        self::assertSame(1, $resolvedDecProvider->clears, 'Outer decorator clearCache() must run exactly once on kernel.reset.');
        self::assertInstanceOf($countingInner::class, $resolvedDecProvider->inner);
        self::assertSame(1, $resolvedDecProvider->inner->clears, 'Inner decorated provider clearCache() must run exactly once on kernel.reset.');

        // 5b. container.stack chain (including inline Definition frame and Alias frame)
        $rtStackContainer = $this->createBaseContainer();
        $rtStackContainer->register('cache.app', ArrayAdapter::class);
        $rtStackContainer->register('request_stack', RequestStack::class);
        $rtStackContainer->setAlias(RequestStack::class, 'request_stack');
        $rtStackContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $rtStackContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $rtStackContainer->register('app.stack_inner_real', $countingInner::class)->setAutoconfigured(true);
        $rtStackContainer->setAlias('app.stack_inner_alias', 'app.stack_inner_real');
        $inlineOuterFrame = (new \Symfony\Component\DependencyInjection\Definition($countingOuter::class))
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')]);
        $rtStackContainer->setDefinition(
            'app.runtime_stack',
            (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
                ->setArguments([$inlineOuterFrame, new \Symfony\Component\DependencyInjection\Alias('app.stack_inner_alias')])
                ->addTag('container.stack'),
        );
        $rtStackBundle = new CaptchaBundle();
        $rtStackBundle->build($rtStackContainer);
        $rtStackExt = $rtStackBundle->getContainerExtension();
        self::assertNotNull($rtStackExt);
        $rtStackContainer->registerExtension($rtStackExt);
        $rtStackContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.runtime_stack']);
        $rtStackContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                    $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                }
            }
        });
        $rtStackContainer->compile(true);
        $resolvedStackProvider = $rtStackContainer->get(CaptchaSettingsProviderInterface::class);
        self::assertInstanceOf($countingOuter::class, $resolvedStackProvider);
        $stackResetter = $rtStackContainer->get('services_resetter');
        self::assertTrue(method_exists($stackResetter, 'reset'));
        $stackResetter->reset();
        self::assertSame(1, $resolvedStackProvider->clears, 'Outer container.stack frame clearCache() must run exactly once on kernel.reset.');
        self::assertInstanceOf($countingInner::class, $resolvedStackProvider->inner);
        self::assertSame(1, $resolvedStackProvider->inner->clears, 'Inner container.stack frame clearCache() must run exactly once on kernel.reset.');

        // 5c. Inner provider implementing ResetInterface (reset() + clearCache()) decorated by outer provider (clearCache() only), across shared and non-shared combinations
        $resettableInner = new class implements CaptchaSettingsProviderInterface, \Symfony\Contracts\Service\ResetInterface {
            public int $clears = 0;
            public int $resets = 0;

            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(): void
            {
                ++$this->clears;
            }

            public function reset(): void
            {
                ++$this->resets;
            }
        };

        foreach ([
            ['innerShared' => true, 'outerShared' => true],
            ['innerShared' => false, 'outerShared' => true],
            ['innerShared' => false, 'outerShared' => false],
        ] as $shareCase) {
            $mixContainer = $this->createBaseContainer();
            $mixContainer->register('cache.app', ArrayAdapter::class);
            $mixContainer->register('request_stack', RequestStack::class);
            $mixContainer->setAlias(RequestStack::class, 'request_stack');
            $mixContainer->register('services_resetter', $resetterClass)->setPublic(true);
            $mixContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
            $mixContainer->registerForAutoconfiguration(\Symfony\Contracts\Service\ResetInterface::class)
                ->addTag('kernel.reset', ['method' => 'reset']);
            $mixContainer->register('app.reset_inner', $resettableInner::class)
                ->setShared($shareCase['innerShared'])
                ->setAutoconfigured(true);
            $mixContainer->register('app.reset_outer', $countingOuter::class)
                ->setDecoratedService('app.reset_inner')
                ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
                ->setShared($shareCase['outerShared'])
                ->setAutoconfigured(true);

            $mixBundle = new CaptchaBundle();
            $mixBundle->build($mixContainer);
            $mixExt = $mixBundle->getContainerExtension();
            self::assertNotNull($mixExt);
            $mixContainer->registerExtension($mixExt);
            $mixContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.reset_inner']);
            $mixContainer->addCompilerPass(new class implements CompilerPassInterface {
                public function process(ContainerBuilder $container): void
                {
                    if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                        $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                    }
                }
            });
            $mixContainer->compile(true);
            $mixProvider = $mixContainer->get(CaptchaSettingsProviderInterface::class);
            self::assertInstanceOf($countingOuter::class, $mixProvider);
            $mixResetter = $mixContainer->get('services_resetter');
            self::assertTrue(method_exists($mixResetter, 'reset'));
            $mixResetter->reset();

            /** @var string $resetMapMethod */
            $resetMapMethod = 'getResetMap';
            $supportsResetMap = method_exists(\Symfony\Component\DependencyInjection\Container::class, $resetMapMethod);
            if ($shareCase['outerShared'] || $supportsResetMap) {
                self::assertSame(1, $mixProvider->clears, 'Outer decorator clearCache() must run exactly once.');
            }
            self::assertInstanceOf($resettableInner::class, $mixProvider->inner);
            if ($shareCase['innerShared'] || $supportsResetMap) {
                self::assertSame(1, $mixProvider->inner->clears, 'Inner provider clearCache() must run exactly once.');
                self::assertSame(1, $mixProvider->inner->resets, 'Inner provider ResetInterface::reset() must run on inner without leaking onto outer.');
            }
        }

        // 5d. container.stack (Reference frames + inline ChildDefinition frame) and container.tag_decorator preserve ResetInterface::reset() + on_shutdown compatibility across Symfony 6.4/7.4/8.2
        $resettableOuter = new class($resettableInner) implements CaptchaSettingsProviderInterface, \Symfony\Contracts\Service\ResetInterface {
            public int $clears = 0;
            public int $resets = 0;

            public function __construct(public readonly CaptchaSettingsProviderInterface $inner)
            {
            }

            public function getSettings(): CaptchaSettings
            {
                return $this->inner->getSettings();
            }

            public function clearCache(): void
            {
                ++$this->clears;
            }

            public function reset(): void
            {
                ++$this->resets;
            }
        };

        $stackResetContainer = $this->createBaseContainer();
        $stackResetContainer->register('cache.app', ArrayAdapter::class);
        $stackResetContainer->register('request_stack', RequestStack::class);
        $stackResetContainer->setAlias(RequestStack::class, 'request_stack');
        $stackResetContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $stackResetContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $stackResetContainer->registerForAutoconfiguration(\Symfony\Contracts\Service\ResetInterface::class)
            ->addTag('kernel.reset', ['method' => 'reset']);
        $stackResetContainer->register('app.stack_reset_base', $resettableInner::class)
            ->addTag('kernel.reset', ['method' => 'reset', 'on_shutdown' => 'flag'])
            ->setAutoconfigured(false);
        $stackResetContainer->register('app.stack_reset_outer_parent', $resettableOuter::class)
            ->setAbstract(true);
        $inlineChildOuter = (new \Symfony\Component\DependencyInjection\ChildDefinition('app.stack_reset_outer_parent'))
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
            ->addTag('kernel.reset', ['method' => 'reset']);
        $stackResetContainer->setDefinition(
            'app.reset_stack',
            (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
                ->setArguments([$inlineChildOuter, new \Symfony\Component\DependencyInjection\Reference('app.stack_reset_base')])
                ->addTag('container.stack'),
        );
        $stackResetBundle = new CaptchaBundle();
        $stackResetBundle->build($stackResetContainer);
        $stackResetExt = $stackResetBundle->getContainerExtension();
        self::assertNotNull($stackResetExt);
        $stackResetContainer->registerExtension($stackResetExt);
        $stackResetContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.reset_stack']);
        $stackResetContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                    $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                }
            }
        });
        $stackResetContainer->compile(true);
        $compiledStackProvider = $stackResetContainer->get(CaptchaSettingsProviderInterface::class);
        self::assertInstanceOf($resettableOuter::class, $compiledStackProvider);
        $compiledStackResetter = $stackResetContainer->get('services_resetter');
        self::assertTrue(method_exists($compiledStackResetter, 'reset'));
        $compiledStackResetter->reset();
        self::assertSame(1, $compiledStackProvider->clears);
        self::assertSame(1, $compiledStackProvider->resets, 'Inline ChildDefinition stack frame must preserve inherited kernel.reset methods.');
        self::assertInstanceOf($resettableInner::class, $compiledStackProvider->inner);
        self::assertSame(1, $compiledStackProvider->inner->clears);
        self::assertSame(1, $compiledStackProvider->inner->resets, 'Referenced stack base service must preserve non-clearCache kernel.reset methods.');

        if (class_exists('Symfony\\Component\\DependencyInjection\\Compiler\\TagDecoratorPass')) {
            $tagDecContainer = $this->createBaseContainer();
            $tagDecContainer->register('cache.app', ArrayAdapter::class);
            $tagDecContainer->register('request_stack', RequestStack::class);
            $tagDecContainer->setAlias(RequestStack::class, 'request_stack');
            $tagDecContainer->register('services_resetter', $resetterClass)->setPublic(true);
            $tagDecContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
            $tagDecContainer->register('app.tagged_base', $resettableInner::class)
                ->addTag('app.captcha_settings_tag')
                ->addTag('kernel.reset', ['method' => 'reset']);
            $tagDecDef = $tagDecContainer->register('app.tag_decorator_outer', $resettableOuter::class)
                ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
                ->addTag('kernel.reset', ['method' => 'reset']);
            $tagDecDef
                ->addTag('container.tag_decorator', ['decorates_tag' => 'app.captcha_settings_tag'])
                ->addTag('container.excluded', ['source' => 'by tag "container.tag_decorator"']);
            $tagDecBundle = new CaptchaBundle();
            $tagDecBundle->build($tagDecContainer);
            $tagDecExt = $tagDecBundle->getContainerExtension();
            self::assertNotNull($tagDecExt);
            $tagDecContainer->registerExtension($tagDecExt);
            $tagDecContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.tagged_base']);
            $tagDecContainer->addCompilerPass(new class implements CompilerPassInterface {
                public function process(ContainerBuilder $container): void
                {
                    if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                        $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                    }
                }
            });
            $tagDecContainer->compile(true);
            $compiledTagDecProvider = $tagDecContainer->get(CaptchaSettingsProviderInterface::class);
            self::assertInstanceOf($resettableOuter::class, $compiledTagDecProvider);
            $compiledTagDecResetter = $tagDecContainer->get('services_resetter');
            self::assertTrue(method_exists($compiledTagDecResetter, 'reset'));
            $compiledTagDecResetter->reset();
            self::assertSame(1, $compiledTagDecProvider->clears);
            self::assertSame(1, $compiledTagDecProvider->resets, 'Tag decorator outer provider must preserve non-clearCache kernel.reset methods.');
            self::assertInstanceOf($resettableInner::class, $compiledTagDecProvider->inner);
            self::assertSame(1, $compiledTagDecProvider->inner->clears);
            self::assertSame(1, $compiledTagDecProvider->inner->resets);
        }

        // 5e. ChildDefinition does not inherit parent kernel.reset tags, unmatched IGNORE_ON_INVALID_REFERENCE stack tag_decorator stays resolvable, on_shutdown is preserved on clearCache, and ProtectedDefinitionFileLoader extracts ContainerBuilder
        $childNoInheritContainer = $this->createBaseContainer();
        $childNoInheritContainer->register('cache.app', ArrayAdapter::class);
        $childNoInheritContainer->register('request_stack', RequestStack::class);
        $childNoInheritContainer->setAlias(RequestStack::class, 'request_stack');
        $childNoInheritContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $childNoInheritContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $childNoInheritContainer->register('app.parent_with_reset', $resettableInner::class)
            ->addTag('kernel.reset', ['method' => 'reset'])
            ->setAutoconfigured(false);
        $childNoInheritContainer->setDefinition(
            'app.child_without_reset',
            (new \Symfony\Component\DependencyInjection\ChildDefinition('app.parent_with_reset'))
                ->setClass($countingInner::class)
                ->setAutoconfigured(false),
        );
        $childNoInheritContainer->register('app.child_outer_dec', $countingOuter::class)
            ->setDecoratedService('app.child_without_reset')
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
            ->setAutoconfigured(false);
        $childNoInheritBundle = new CaptchaBundle();
        $childNoInheritBundle->build($childNoInheritContainer);
        $childNoInheritExt = $childNoInheritBundle->getContainerExtension();
        self::assertNotNull($childNoInheritExt);
        $childNoInheritContainer->registerExtension($childNoInheritExt);
        $childNoInheritContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.child_without_reset']);
        $childNoInheritContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                    $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                }
            }
        });
        $childNoInheritContainer->compile(true);
        $compiledChildProvider = $childNoInheritContainer->get(CaptchaSettingsProviderInterface::class);
        self::assertInstanceOf($countingOuter::class, $compiledChildProvider);
        $childResetter = $childNoInheritContainer->get('services_resetter');
        self::assertTrue(method_exists($childResetter, 'reset'));
        $childResetter->reset();
        self::assertSame(1, $compiledChildProvider->clears);
        self::assertInstanceOf($countingInner::class, $compiledChildProvider->inner);
        self::assertSame(1, $compiledChildProvider->inner->clears);

        if (class_exists('Symfony\\Component\\DependencyInjection\\Compiler\\TagDecoratorPass')) {
            $nestedStackContainer = $this->createBaseContainer();
            $nestedStackContainer->register('cache.app', ArrayAdapter::class);
            $nestedStackContainer->register('request_stack', RequestStack::class);
            $nestedStackContainer->setAlias(RequestStack::class, 'request_stack');
            $nestedStackContainer->register('services_resetter', $resetterClass)->setPublic(true);
            $nestedStackContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
            $nestedStackContainer->register('app.nested_stack_base', $countingInner::class)
                ->addTag('kernel.reset', ['method' => 'clearCache', 'on_shutdown' => 'only'])
                ->setAutoconfigured(false);
            $innerFrameWithReset = (new \Symfony\Component\DependencyInjection\Definition($resettableOuter::class))
                ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
                ->addTag('kernel.reset', ['method' => 'reset']);
            $subStackDef = (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
                ->setArguments([$innerFrameWithReset, new \Symfony\Component\DependencyInjection\Reference('app.nested_stack_base')])
                ->addTag('container.stack');
            $subStackDef
                ->addTag('container.tag_decorator', [
                    'decorates_tag' => 'app.nonexistent_optional_tag',
                    'on_invalid' => \Symfony\Component\DependencyInjection\ContainerInterface::IGNORE_ON_INVALID_REFERENCE,
                ])
                ->addTag('container.excluded', ['source' => 'by tag "container.tag_decorator"']);
            $nestedStackContainer->setDefinition('app.optional_sub_stack', $subStackDef);
            $outerInlineFrame = (new \Symfony\Component\DependencyInjection\Definition($countingOuter::class))
                ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
                ->addTag('kernel.reset', ['method' => 'clearCache', 'on_shutdown' => 'only']);
            $nestedStackContainer->setDefinition(
                'app.top_nested_stack',
                (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
                    ->setArguments([$outerInlineFrame, new \Symfony\Component\DependencyInjection\Reference('app.optional_sub_stack')])
                    ->addTag('container.stack'),
            );
            $nestedStackBundle = new CaptchaBundle();
            $nestedStackBundle->build($nestedStackContainer);
            $nestedStackExt = $nestedStackBundle->getContainerExtension();
            self::assertNotNull($nestedStackExt);
            $nestedStackContainer->registerExtension($nestedStackExt);
            $nestedStackContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.top_nested_stack']);
            $nestedStackContainer->addCompilerPass(new class implements CompilerPassInterface {
                public function process(ContainerBuilder $container): void
                {
                    if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                        $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                    }
                }
            });
            $nestedStackContainer->compile(true);
            $compiledNestedProvider = $nestedStackContainer->get(CaptchaSettingsProviderInterface::class);
            self::assertInstanceOf($countingOuter::class, $compiledNestedProvider);
            $nestedResetter = $nestedStackContainer->get('services_resetter');
            self::assertTrue(method_exists($nestedResetter, 'reset'));
            $supportsShutdownFlag = (new \ReflectionMethod($nestedResetter, 'reset'))->getNumberOfParameters() > 0;
            $nestedResetter->reset();
            self::assertInstanceOf($resettableOuter::class, $compiledNestedProvider->inner);
            self::assertSame(1, $compiledNestedProvider->inner->resets, 'Unmatched IGNORE_ON_INVALID_REFERENCE tag_decorator sub-stack must still preserve inline frame kernel.reset tags.');
            self::assertSame(1, $compiledNestedProvider->inner->clears);
            self::assertInstanceOf($countingInner::class, $compiledNestedProvider->inner->inner);
            if ($supportsShutdownFlag) {
                self::assertSame(0, $compiledNestedProvider->clears, 'on_shutdown=only on inline stack frame clearCache must not run during non-shutdown reset(false).');
                self::assertSame(0, $compiledNestedProvider->inner->inner->clears, 'on_shutdown=only on referenced provider clearCache must not run during non-shutdown reset(false).');
                $nestedResetter->reset(true);
                self::assertSame(1, $compiledNestedProvider->clears);
                self::assertSame(1, $compiledNestedProvider->inner->inner->clears);
            } else {
                self::assertSame(1, $compiledNestedProvider->clears);
                self::assertSame(1, $compiledNestedProvider->inner->inner->clears);
            }
        }

        // Direct CaptchaBundle::configure() via DefinitionFileLoader subclass (ProtectedDefinitionFileLoader) extracts ContainerBuilder for standalone %env(...)% checks
        $subLoaderContainer = $this->createBaseContainer();
        $placeholderToken = $subLoaderContainer->resolveEnvPlaceholders('%env(LIVEUX_SUBLOADER_PROV)%');
        self::assertIsString($placeholderToken);
        $subLoaderTree = new TreeBuilder('liveux_captcha');
        $subLoader = new class($subLoaderTree, new \Symfony\Component\Config\FileLocator(__DIR__), $subLoaderContainer) extends \Symfony\Component\Config\Definition\Loader\DefinitionFileLoader {
        };
        $defConfigurator = new \Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator($subLoaderTree, $subLoader, __FILE__, __FILE__);
        (new CaptchaBundle())->configure($defConfigurator);
        try {
            (new \Symfony\Component\Config\Definition\Processor())->process($subLoaderTree->buildTree(), [[
                'provider' => $placeholderToken . '_0123456789abcdef0123456789abcdef',
            ]]);
            self::fail('Expected InvalidConfigurationException when DefinitionFileLoader subclass backs CaptchaBundle::configure().');
        } catch (InvalidConfigurationException $e) {
            self::assertStringContainsString('liveux_captcha.provider', $e->getMessage());
        }

        // 5f. ChildDefinition inheriting parent factory (both non-clearCache adapter and "::create" factory class without clearCache) and multi-hop renamed inner decorator chain
        $providerFactoryObj = new class($countingInner) {
            public function __construct(private readonly CaptchaSettingsProviderInterface $template)
            {
            }

            public function createWithoutClearCache(): object
            {
                return new \stdClass();
            }

            public function createProvider(): CaptchaSettingsProviderInterface
            {
                return clone $this->template;
            }
        };

        $factoryChildAdapterContainer = $this->createBaseContainer();
        $factoryChildAdapterContainer->register('cache.app', ArrayAdapter::class);
        $factoryChildAdapterContainer->register('request_stack', RequestStack::class);
        $factoryChildAdapterContainer->setAlias(RequestStack::class, 'request_stack');
        $factoryChildAdapterContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $factoryChildAdapterContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $factoryChildAdapterContainer->register('app.provider_factory_svc', $providerFactoryObj::class)
            ->setArguments([new \Symfony\Component\DependencyInjection\Definition($countingInner::class)]);
        $factoryChildAdapterContainer->register('app.abstract_adapter_parent', $countingInner::class)
            ->setAbstract(true)
            ->setFactory([new \Symfony\Component\DependencyInjection\Reference('app.provider_factory_svc'), 'createWithoutClearCache']);
        $factoryChildAdapterContainer->setDefinition(
            'app.factory_adapter_child',
            (new \Symfony\Component\DependencyInjection\ChildDefinition('app.abstract_adapter_parent'))->setPublic(true),
        );
        $factoryAdapterBundle = new CaptchaBundle();
        $factoryAdapterBundle->build($factoryChildAdapterContainer);
        $factoryAdapterExt = $factoryAdapterBundle->getContainerExtension();
        self::assertNotNull($factoryAdapterExt);
        $factoryChildAdapterContainer->registerExtension($factoryAdapterExt);
        $factoryChildAdapterContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.factory_adapter_child']);
        $factoryChildAdapterContainer->compile(true);
        self::assertInstanceOf(\stdClass::class, $factoryChildAdapterContainer->get('app.factory_adapter_child'));
        $factoryAdapterResetter = $factoryChildAdapterContainer->get('services_resetter');
        self::assertTrue(method_exists($factoryAdapterResetter, 'reset'));
        $factoryAdapterResetter->reset();

        $factoryShorthandContainer = $this->createBaseContainer();
        $factoryShorthandContainer->register('cache.app', ArrayAdapter::class);
        $factoryShorthandContainer->register('request_stack', RequestStack::class);
        $factoryShorthandContainer->setAlias(RequestStack::class, 'request_stack');
        $factoryShorthandContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $factoryShorthandContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $factoryShorthandContainer->register('app.provider_factory_svc', $providerFactoryObj::class)
            ->setArguments([new \Symfony\Component\DependencyInjection\Definition($countingInner::class)]);
        $factoryShorthandContainer->register('app.abstract_shorthand_parent', $providerFactoryObj::class)
            ->setAbstract(true)
            ->setFactory([new \Symfony\Component\DependencyInjection\Reference('app.provider_factory_svc'), 'createProvider']);
        $factoryShorthandContainer->setDefinition(
            'app.factory_shorthand_child',
            (new \Symfony\Component\DependencyInjection\ChildDefinition('app.abstract_shorthand_parent'))
                ->setPublic(true)
                ->setAutoconfigured(false),
        );
        $factoryShorthandBundle = new CaptchaBundle();
        $factoryShorthandBundle->build($factoryShorthandContainer);
        $factoryShorthandExt = $factoryShorthandBundle->getContainerExtension();
        self::assertNotNull($factoryShorthandExt);
        $factoryShorthandContainer->registerExtension($factoryShorthandExt);
        $factoryShorthandContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.factory_shorthand_child']);
        $factoryShorthandContainer->compile(true);
        $createdByShorthand = $factoryShorthandContainer->get('app.factory_shorthand_child');
        self::assertInstanceOf($countingInner::class, $createdByShorthand);
        self::assertTrue($factoryShorthandContainer->has('services_resetter'), 'ChildDefinition inheriting parent factory without clearCache() on factory class must still retain services_resetter.');
        $shorthandResetter = $factoryShorthandContainer->get('services_resetter');
        self::assertTrue(method_exists($shorthandResetter, 'reset'));
        $shorthandResetter->reset();
        self::assertSame(1, $createdByShorthand->clears);

        // Multi-hop decorator chain decorating a custom renamed inner service ID (app.base -> app.base.raw -> app.dec2.inner)
        $multiHopContainer = $this->createBaseContainer();
        $multiHopContainer->register('cache.app', ArrayAdapter::class);
        $multiHopContainer->register('request_stack', RequestStack::class);
        $multiHopContainer->setAlias(RequestStack::class, 'request_stack');
        $multiHopContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $multiHopContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $multiHopContainer->registerForAutoconfiguration(\Symfony\Contracts\Service\ResetInterface::class)
            ->addTag('kernel.reset', ['method' => 'reset']);
        $multiHopContainer->register('app.multihop_base', $resettableInner::class)
            ->setAutoconfigured(true);
        $multiHopContainer->register('app.multihop_dec1', $countingOuter::class)
            ->setDecoratedService('app.multihop_base', 'app.multihop_base.raw')
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('app.multihop_base.raw')])
            ->setAutoconfigured(false);
        $multiHopContainer->register('app.multihop_dec2', $countingOuter::class)
            ->setDecoratedService('app.multihop_base.raw')
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
            ->setAutoconfigured(false);
        $multiHopBundle = new CaptchaBundle();
        $multiHopBundle->build($multiHopContainer);
        $multiHopExt = $multiHopBundle->getContainerExtension();
        self::assertNotNull($multiHopExt);
        $multiHopContainer->registerExtension($multiHopExt);
        $multiHopContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.multihop_base']);
        $multiHopContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                    $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                }
            }
        });
        $multiHopContainer->compile(true);
        $compiledMultiHop = $multiHopContainer->get(CaptchaSettingsProviderInterface::class);
        self::assertInstanceOf($countingOuter::class, $compiledMultiHop);
        $multiHopResetter = $multiHopContainer->get('services_resetter');
        self::assertTrue(method_exists($multiHopResetter, 'reset'));
        $multiHopResetter->reset();
        self::assertSame(1, $compiledMultiHop->clears);
        self::assertInstanceOf($countingOuter::class, $compiledMultiHop->inner);
        self::assertSame(1, $compiledMultiHop->inner->clears);
        self::assertInstanceOf($resettableInner::class, $compiledMultiHop->inner->inner);
        self::assertSame(1, $compiledMultiHop->inner->inner->clears);
        self::assertSame(1, $compiledMultiHop->inner->inner->resets, 'Multi-hop renamed inner decorator chain must keep ResetInterface::reset() on the innermost base service.');

        // 5g. Chained container.tag_decorator preserves ResetInterface::reset() on outer tag decorator, and unsupported __call proxy outer stack frame does not double-reset inner provider
        if (class_exists('Symfony\\Component\\DependencyInjection\\Compiler\\TagDecoratorPass')) {
            $chainedTagContainer = $this->createBaseContainer();
            $chainedTagContainer->register('cache.app', ArrayAdapter::class);
            $chainedTagContainer->register('request_stack', RequestStack::class);
            $chainedTagContainer->setAlias(RequestStack::class, 'request_stack');
            $chainedTagContainer->register('services_resetter', $resetterClass)->setPublic(true);
            $chainedTagContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
            $chainedTagContainer->register('app.chained_tag_base', $resettableInner::class)
                ->addTag('app.tag_layer_a')
                ->addTag('kernel.reset', ['method' => 'reset']);
            $chainedTagContainer->register('app.chained_tag_mid', $resettableOuter::class)
                ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
                ->addTag('app.tag_layer_b')
                ->addTag('kernel.reset', ['method' => 'reset'])
                ->addTag('container.tag_decorator', ['decorates_tag' => 'app.tag_layer_a'])
                ->addTag('container.excluded', ['source' => 'by tag "container.tag_decorator"']);
            $chainedTagContainer->register('app.chained_tag_outer', $resettableOuter::class)
                ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')])
                ->addTag('kernel.reset', ['method' => 'reset'])
                ->addTag('container.tag_decorator', ['decorates_tag' => 'app.tag_layer_b'])
                ->addTag('container.excluded', ['source' => 'by tag "container.tag_decorator"']);
            $chainedTagBundle = new CaptchaBundle();
            $chainedTagBundle->build($chainedTagContainer);
            $chainedTagExt = $chainedTagBundle->getContainerExtension();
            self::assertNotNull($chainedTagExt);
            $chainedTagContainer->registerExtension($chainedTagExt);
            $chainedTagContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.chained_tag_base']);
            $chainedTagContainer->addCompilerPass(new class implements CompilerPassInterface {
                public function process(ContainerBuilder $container): void
                {
                    if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                        $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                    }
                }
            });
            $chainedTagContainer->compile(true);
            $compiledChainedTag = $chainedTagContainer->get(CaptchaSettingsProviderInterface::class);
            self::assertInstanceOf($resettableOuter::class, $compiledChainedTag);
            $chainedTagResetter = $chainedTagContainer->get('services_resetter');
            self::assertTrue(method_exists($chainedTagResetter, 'reset'));
            $chainedTagResetter->reset();
            self::assertSame(1, $compiledChainedTag->clears);
            self::assertSame(1, $compiledChainedTag->resets, 'Outer chained container.tag_decorator must preserve non-clearCache kernel.reset methods.');
            self::assertInstanceOf($resettableOuter::class, $compiledChainedTag->inner);
            self::assertSame(1, $compiledChainedTag->inner->clears);
            self::assertSame(1, $compiledChainedTag->inner->resets);
            self::assertInstanceOf($resettableInner::class, $compiledChainedTag->inner->inner);
            self::assertSame(1, $compiledChainedTag->inner->inner->clears);
            self::assertSame(1, $compiledChainedTag->inner->inner->resets);
        }

        $magicProxy = new class($countingInner) {
            public function __construct(public readonly object $inner)
            {
            }

            /**
             * @param array<mixed> $args
             */
            public function __call(string $name, array $args): mixed
            {
                return $this->inner->{$name}(...$args);
            }
        };
        $proxyStackContainer = $this->createBaseContainer();
        $proxyStackContainer->register('cache.app', ArrayAdapter::class);
        $proxyStackContainer->register('request_stack', RequestStack::class);
        $proxyStackContainer->setAlias(RequestStack::class, 'request_stack');
        $proxyStackContainer->register('services_resetter', $resetterClass)->setPublic(true);
        $proxyStackContainer->addCompilerPass(new $resetPassClass(), \Symfony\Component\DependencyInjection\Compiler\PassConfig::TYPE_BEFORE_OPTIMIZATION, -32);
        $proxyStackContainer->register('app.proxy_stack_inner', $countingInner::class)->setAutoconfigured(false);
        $proxyInlineOuter = (new \Symfony\Component\DependencyInjection\Definition($magicProxy::class))
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('.inner')]);
        $proxyStackContainer->setDefinition(
            'app.proxy_stack',
            (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
                ->setArguments([$proxyInlineOuter, new \Symfony\Component\DependencyInjection\Reference('app.proxy_stack_inner')])
                ->addTag('container.stack')
                ->addTag('kernel.reset', ['method' => 'clearCache']),
        );
        $proxyStackBundle = new CaptchaBundle();
        $proxyStackBundle->build($proxyStackContainer);
        $proxyStackExt = $proxyStackBundle->getContainerExtension();
        self::assertNotNull($proxyStackExt);
        $proxyStackContainer->registerExtension($proxyStackExt);
        $proxyStackContainer->loadFromExtension('liveux_captcha', ['settings_provider' => 'app.proxy_stack']);
        $proxyStackContainer->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasAlias(CaptchaSettingsProviderInterface::class)) {
                    $container->getAlias(CaptchaSettingsProviderInterface::class)->setPublic(true);
                }
            }
        });
        $proxyStackContainer->compile(true);
        $compiledProxyStack = $proxyStackContainer->get(CaptchaSettingsProviderInterface::class);
        self::assertInstanceOf($magicProxy::class, $compiledProxyStack);
        $proxyStackResetter = $proxyStackContainer->get('services_resetter');
        self::assertTrue(method_exists($proxyStackResetter, 'reset'));
        $proxyStackResetter->reset();
        self::assertInstanceOf($countingInner::class, $compiledProxyStack->inner);
        self::assertSame(1, $compiledProxyStack->inner->clears, 'Unsupported __call proxy outer stack frame must have collapsed clearCache spec stripped so inner resets once.');
    }

    public function testSubStackAndResolveOwnClearCacheSpecAndWrapperTagIsolation(): void
    {
        $pass = new LiveUXProfilerHubPass();

        // 1. Reusable sub_stack definition with container.stack must not be tagged directly by tagDefinitionForReset().
        $container = $this->createBaseContainer();
        $subStackDef = (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
            ->setArguments([new \Symfony\Component\DependencyInjection\Reference('app.sub_inner')])
            ->addTag('container.stack');
        $innerClass = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(): void
            {
            }
        };
        $container->setDefinition('app.sub_inner', (new \Symfony\Component\DependencyInjection\Definition($innerClass::class))->addTag('kernel.reset', ['method' => 'clearCache', 'on_shutdown' => 'only']));
        $container->setDefinition('app.sub_stack', $subStackDef);
        $tagMethod = new \ReflectionMethod($pass, 'tagDefinitionForReset');
        $tagMethod->invoke($pass, $container, 'app.sub_stack', $subStackDef);
        self::assertSame([], $subStackDef->getTag('kernel.reset'), 'container.stack definitions must not be tagged directly with kernel.reset.');

        // 2. ChildDefinition wrapper in snapshotResolvedStackEntries() replaces inner tags on the first entry instead of merging them.
        $outerWrapper = (new \Symfony\Component\DependencyInjection\ChildDefinition('app.sub_stack'))
            ->addTag('kernel.reset', ['method' => 'clearCache', 'on_shutdown' => 'flag']);
        $outerStack = (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
            ->setArguments([$outerWrapper])
            ->addTag('container.stack');
        $container->setDefinition('app.outer_stack', $outerStack);
        $pass->snapshotSettingsProviderResetTags($container);
        $snapProp = new \ReflectionProperty($pass, 'resetTagSnapshots');
        /** @var \WeakMap<ContainerBuilder, array{byDef: \WeakMap<\Symfony\Component\DependencyInjection\Definition, list<array<mixed>>>, byId: array<string, list<array<mixed>>>}> $snaps */
        $snaps = $snapProp->getValue();
        $resolvedTags = $snaps[$container]['byId']['.app.outer_stack.0.app.sub_stack.0app.sub_inner'] ?? [];
        self::assertCount(1, $resolvedTags, 'ChildDefinition stack wrapper must replace inner sub_stack tags instead of merging them.');
        self::assertSame('flag', $resolvedTags[0]['on_shutdown'] ?? null);

        // 3. resolveOwnClearCacheSpec() must not short-circuit on 'only' when a regular clearCache tag is also present.
        $resolveSpec = new \ReflectionMethod($pass, 'resolveOwnClearCacheSpec');
        self::assertSame(
            'clearCache',
            $resolveSpec->invoke(null, [
                ['method' => 'clearCache', 'on_shutdown' => 'only'],
                ['method' => 'clearCache'],
            ], 'verified', true),
            'Regular clearCache tag must override on_shutdown=only.',
        );
        self::assertSame(
            ['clearCache', false, 'flag'],
            $resolveSpec->invoke(null, [
                ['method' => 'clearCache', 'on_shutdown' => 'only'],
                ['method' => 'clearCache'],
                ['method' => 'clearCache', 'on_shutdown' => 'flag'],
            ], 'verified', true),
            'on_shutdown=flag must take precedence over regular and only tags.',
        );
        self::assertSame(
            ['clearCache', false, 'only'],
            $resolveSpec->invoke(null, [
                ['method' => 'clearCache', 'on_shutdown' => 'only'],
            ], 'verified', true),
            'Standalone on_shutdown=only must remain only.',
        );
        self::assertSame(
            'clearCache',
            $resolveSpec->invoke(null, [
                ['method' => '??clearCache', 'on_shutdown' => 'only'],
            ], 'verified', true),
            'Double-prefixed ??clearCache must not match clearCache when stripping a single leading ?.',
        );

        // 4. ChildDefinition in container.stack extending a concrete non-stack parent must NOT pull that parent into $targets or tag it.
        $parentContainer = $this->createBaseContainer();
        $parentContainer->setDefinition('app.concrete_parent', new \Symfony\Component\DependencyInjection\Definition($innerClass::class));
        $childEntry = new \Symfony\Component\DependencyInjection\ChildDefinition('app.concrete_parent');
        $parentStack = (new \Symfony\Component\DependencyInjection\ChildDefinition(''))
            ->setArguments([$childEntry])
            ->addTag('container.stack');
        $parentContainer->setDefinition('app.parent_stack', $parentStack);
        $parentContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.parent_stack');
        (new LiveUXProfilerHubPass())->process($parentContainer);
        self::assertSame([], $parentContainer->getDefinition('app.concrete_parent')->getTag('kernel.reset'), 'Concrete non-stack parent of ChildDefinition stack entry must not be tagged with kernel.reset.');

        // 5. isClearCacheResetSpec() must not strip leading ? from tuple reset specs (matching Symfony ServicesResetter).
        $isClearSpec = new \ReflectionMethod($pass, 'isClearCacheResetSpec');
        self::assertTrue($isClearSpec->invoke(null, ['clearCache', true, 'flag']));
        self::assertFalse($isClearSpec->invoke(null, ['?clearCache', true, 'flag']));
        self::assertFalse($isClearSpec->invoke(null, ['??clearCache', false, 'flag']));
        self::assertTrue($isClearSpec->invoke(null, '?clearCache'));
        self::assertFalse($isClearSpec->invoke(null, '??clearCache'));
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

    public function testPrivateOrRequiredArgClearCacheIsNotTaggedForReset(): void
    {
        $privateDecorator = new class {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            // @phpstan-ignore method.unused
            private function clearCache(): void
            {
            }
        };
        $requiredArgDecorator = new class {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(string $requiredKey): void
            {
            }
        };

        $container = $this->createBaseContainer();
        $container->register('app.private_clear', $privateDecorator::class)
            ->setPublic(true);
        $container->setAlias(CaptchaSettingsProviderInterface::class, 'app.private_clear');

        $pass = new LiveUXProfilerHubPass();
        $pass->process($container);
        self::assertSame([], $container->getDefinition('app.private_clear')->getTag('kernel.reset'));

        $container2 = $this->createBaseContainer();
        $container2->register('app.required_arg_clear', $requiredArgDecorator::class)
            ->setPublic(true);
        $container2->setAlias(CaptchaSettingsProviderInterface::class, 'app.required_arg_clear');
        $pass->process($container2);
        self::assertSame([], $container2->getDefinition('app.required_arg_clear')->getTag('kernel.reset'));
    }

    public function testMagicCallProxyPreservesExplicitRequiredClearCacheTagWithoutAutoTagging(): void
    {
        $magicProxy = new class {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            /**
             * @param array<mixed> $args
             */
            public function __call(string $name, array $args): mixed
            {
                return null;
            }
        };

        $resetterClass = (new class([]) {
            /**
             * @param iterable<string, object>                 $services
             * @param array<string, list<string|array<mixed>>> $methods
             */
            public function __construct(
                public iterable $services,
                public array $methods = [],
            ) {
            }

            public function reset(bool $onShutdown = false): void
            {
            }
        })::class;

        $container = $this->createBaseContainer();
        $container->register('profiler', \stdClass::class);
        $container->register('app.magic_explicit', $magicProxy::class)
            ->setPublic(true)
            ->addTag('kernel.reset', ['method' => 'clearCache']);
        $container->setAlias(CaptchaSettingsProviderInterface::class, 'app.magic_explicit');
        $container->register('services_resetter', $resetterClass)
            ->setArguments([
                new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([
                    'app.magic_explicit' => new \Symfony\Component\DependencyInjection\Reference('app.magic_explicit'),
                ]),
                ['app.magic_explicit' => ['?clearCache']],
            ]);

        $pass = new LiveUXProfilerHubPass();
        $pass->snapshotSettingsProviderResetTags($container);
        $pass->process($container);
        $pass->reconcileSettingsProviderResetter($container);
        $methods = $container->getDefinition('services_resetter')->getArgument(1);
        self::assertIsArray($methods);
        self::assertSame(['clearCache'], $methods['app.magic_explicit'] ?? null);

        // Shared __call() proxy starting with empty resetter methods (e.g. stack collapse) restores snapshotted explicit clearCache
        $stackContainer = $this->createBaseContainer();
        $stackContainer->register('app.magic_stacked', $magicProxy::class)
            ->setPublic(true)
            ->addTag('kernel.reset', ['method' => 'clearCache', 'on_shutdown' => 'flag']);
        $stackContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.magic_stacked');
        $stackPass = new LiveUXProfilerHubPass();
        $stackPass->snapshotSettingsProviderResetTags($stackContainer);
        $stackContainer->register('services_resetter', $resetterClass)
            ->setArguments([
                new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([]),
                [],
            ]);
        $stackPass->reconcileSettingsProviderResetter($stackContainer);
        $stackMethods = $stackContainer->getDefinition('services_resetter')->getArgument(1);
        self::assertIsArray($stackMethods);
        self::assertSame([['clearCache', false, 'flag']], $stackMethods['app.magic_stacked'] ?? null);
        $stackIter = $stackContainer->getDefinition('services_resetter')->getArgument(0);
        self::assertInstanceOf(\Symfony\Component\DependencyInjection\Argument\IteratorArgument::class, $stackIter);
        self::assertArrayHasKey('app.magic_stacked', $stackIter->getValues());

        // Without a tag snapshot, existing required clearCache specs on a shared __call() proxy are kept and optional ones are dropped
        $unsnapContainer = $this->createBaseContainer();
        $unsnapContainer->register('app.magic_unsnap', $magicProxy::class)->setPublic(true);
        $unsnapContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.magic_unsnap');
        $unsnapContainer->register('services_resetter', $resetterClass)
            ->setArguments([
                new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([
                    'app.magic_unsnap' => new \Symfony\Component\DependencyInjection\Reference('app.magic_unsnap'),
                ]),
                ['app.magic_unsnap' => ['?clearCache', 'clearCache']],
            ]);
        (new LiveUXProfilerHubPass())->reconcileSettingsProviderResetter($unsnapContainer);
        $unsnapMethods = $unsnapContainer->getDefinition('services_resetter')->getArgument(1);
        self::assertIsArray($unsnapMethods);
        self::assertSame(['clearCache'], $unsnapMethods['app.magic_unsnap'] ?? null);

        // Non-shared __call() proxy with explicit required clearCache keeps container.tracked_for_reset (Symfony 7.3+ / 8.x)
        /** @var string $resetMapMethod */
        $resetMapMethod = 'getResetMap';
        if (method_exists(\Symfony\Component\DependencyInjection\Container::class, $resetMapMethod)) {
            $nonSharedContainer = $this->createBaseContainer();
            $nonSharedContainer->register('app.magic_non_shared', $magicProxy::class)
                ->setPublic(true)
                ->setShared(false)
                ->addTag('kernel.reset', ['method' => 'clearCache']);
            $nonSharedContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.magic_non_shared');
            $nsPass = new LiveUXProfilerHubPass();
            $nsPass->snapshotSettingsProviderResetTags($nonSharedContainer);
            $nonSharedContainer->register('services_resetter', $resetterClass)
                ->setArguments([
                    new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([]),
                    [],
                ]);
            $nsPass->reconcileSettingsProviderResetter($nonSharedContainer);
            self::assertSame(
                [['method' => 'clearCache']],
                $nonSharedContainer->getDefinition('app.magic_non_shared')->getTag('container.tracked_for_reset'),
            );
        }

        // Without an explicit tag, __call() proxies must NOT be auto-tagged and must drop collapsed ?clearCache specs
        $container2 = $this->createBaseContainer();
        $container2->register('profiler', \stdClass::class);
        $container2->register('app.magic_untagged', $magicProxy::class)->setPublic(true);
        $container2->setAlias(CaptchaSettingsProviderInterface::class, 'app.magic_untagged');
        $pass2 = new LiveUXProfilerHubPass();
        $pass2->snapshotSettingsProviderResetTags($container2);
        $pass2->process($container2);
        $container2->register('services_resetter', $resetterClass)
            ->setArguments([
                new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([
                    'app.magic_untagged' => new \Symfony\Component\DependencyInjection\Reference('app.magic_untagged'),
                ]),
                ['app.magic_untagged' => ['?clearCache']],
            ]);
        $pass2->reconcileSettingsProviderResetter($container2);
        self::assertSame([], $container2->getDefinition('app.magic_untagged')->getTag('kernel.reset'));
        $methods2 = $container2->getDefinition('services_resetter')->getArgument(1);
        self::assertIsArray($methods2);
        self::assertArrayNotHasKey('app.magic_untagged', $methods2);

        // Associative reset specs ([$method => $onShutdown]) preserve required 'clearCache' and upgrade '?clearCache' when verified
        $assocMagicContainer = $this->createBaseContainer();
        $assocMagicContainer->register('app.magic_assoc', $magicProxy::class)->setPublic(true);
        $assocMagicContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.magic_assoc');
        $assocMagicContainer->register('services_resetter', $resetterClass)
            ->setArguments([
                new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([
                    'app.magic_assoc' => new \Symfony\Component\DependencyInjection\Reference('app.magic_assoc'),
                ]),
                ['app.magic_assoc' => [['clearCache' => 'flag']]],
            ]);
        (new LiveUXProfilerHubPass())->reconcileSettingsProviderResetter($assocMagicContainer);
        $assocMagicMethods = $assocMagicContainer->getDefinition('services_resetter')->getArgument(1);
        self::assertIsArray($assocMagicMethods);
        self::assertSame([['clearCache' => 'flag']], $assocMagicMethods['app.magic_assoc'] ?? null);

        $verifiedProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                return new CaptchaSettings();
            }

            public function clearCache(): void
            {
            }
        };
        $assocVerifiedContainer = $this->createBaseContainer();
        $assocVerifiedContainer->register('app.verified_assoc', $verifiedProvider::class)->setPublic(true);
        $assocVerifiedContainer->setAlias(CaptchaSettingsProviderInterface::class, 'app.verified_assoc');
        $assocVerifiedContainer->register('services_resetter', $resetterClass)
            ->setArguments([
                new \Symfony\Component\DependencyInjection\Argument\IteratorArgument([
                    'app.verified_assoc' => new \Symfony\Component\DependencyInjection\Reference('app.verified_assoc'),
                ]),
                ['app.verified_assoc' => [['?clearCache' => 'flag']]],
            ]);
        (new LiveUXProfilerHubPass())->reconcileSettingsProviderResetter($assocVerifiedContainer);
        $assocVerifiedMethods = $assocVerifiedContainer->getDefinition('services_resetter')->getArgument(1);
        self::assertIsArray($assocVerifiedMethods);
        self::assertSame([['clearCache' => 'flag']], $assocVerifiedMethods['app.verified_assoc'] ?? null);
    }

    public function testLoginRoutesEnvPlaceholderPathKeySkipsCompileTimeDotDotCollapse(): void
    {
        $container = new ContainerBuilder(
            new \Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag([
                'kernel.environment' => 'test',
                'kernel.debug' => true,
                'kernel.build_dir' => sys_get_temp_dir(),
                'kernel.cache_dir' => sys_get_temp_dir(),
                'kernel.secret' => 'env-route-key-compile-secret-1234',
                'kernel.bundles' => [],
                'kernel.bundles_metadata' => [],
            ]),
        );
        $container->register('cache.app', ArrayAdapter::class);
        $container->register('request_stack', RequestStack::class);

        $bundle = new CaptchaBundle();
        $extension = $bundle->getContainerExtension();
        self::assertNotNull($extension);
        $container->registerExtension($extension);
        $container->loadFromExtension('liveux_captcha', [
            'login_routes' => [
                '/%env(TENANT_PREFIX)%/../login' => 'tenant_login',
                '/login' => 'main_login',
            ],
        ]);
        $container->getCompilerPassConfig()->setOptimizationPasses([]);
        $container->getCompilerPassConfig()->setRemovingPasses([]);
        $container->compile();

        $routeMap = $container->getDefinition(LoginCaptchaSubscriber::class)->getArgument('$routeFormMap');
        self::assertIsArray($routeMap);
        self::assertCount(2, $routeMap);
        self::assertSame('main_login', $routeMap['/login'] ?? null);

        // When framework.profiler is disabled (no 'profiler' service/alias), recorder & collector definitions are removed and var_dumper.cloner receives addCasters
        $noProfilerContainer = $this->createBaseContainer();
        $noProfilerContainer->register('cache.app', ArrayAdapter::class);
        $noProfilerContainer->register('request_stack', RequestStack::class);
        if (class_exists(\Symfony\Component\VarDumper\Cloner\VarCloner::class)) {
            $noProfilerContainer->register('var_dumper.cloner', \Symfony\Component\VarDumper\Cloner\VarCloner::class)->setPublic(true);
        }
        $npBundle = new CaptchaBundle();
        $npExt = $npBundle->getContainerExtension();
        self::assertNotNull($npExt);
        $noProfilerContainer->registerExtension($npExt);
        $noProfilerContainer->loadFromExtension('liveux_captcha', ['provider' => 'altcha']);
        $npBundle->build($noProfilerContainer);
        $noProfilerContainer->getCompilerPassConfig()->setRemovingPasses([]);
        $noProfilerContainer->compile();

        self::assertFalse($noProfilerContainer->hasDefinition(\LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder::class));
        self::assertFalse($noProfilerContainer->hasDefinition(CaptchaDataCollector::class));
        self::assertNull($noProfilerContainer->getDefinition(CaptchaVerifier::class)->getArgument(4));

        if (class_exists(\Symfony\Component\VarDumper\Cloner\VarCloner::class)) {
            $clonerCalls = $noProfilerContainer->getDefinition('var_dumper.cloner')->getMethodCalls();
            $hasAddCasters = false;
            foreach ($clonerCalls as $call) {
                if (is_array($call) && ($call[0] ?? null) === 'addCasters') {
                    $hasAddCasters = true;
                    break;
                }
            }
            self::assertTrue($hasAddCasters, 'LiveUXProfilerHubPass must register CaptchaSettings caster on var_dumper.cloner.');
        }

        // Custom var_dumper.cloner class without addCasters() must NOT receive an invalid addCasters method call
        $customClonerObj = new class {};
        $customClonerContainer = $this->createBaseContainer();
        $customClonerContainer->register('cache.app', ArrayAdapter::class);
        $customClonerContainer->register('request_stack', RequestStack::class);
        $customClonerContainer->register('var_dumper.cloner', $customClonerObj::class)->setPublic(true);
        $ccBundle = new CaptchaBundle();
        $ccExt = $ccBundle->getContainerExtension();
        self::assertNotNull($ccExt);
        $customClonerContainer->registerExtension($ccExt);
        $customClonerContainer->loadFromExtension('liveux_captcha', ['provider' => 'disabled']);
        $ccBundle->build($customClonerContainer);
        $customClonerContainer->getCompilerPassConfig()->setRemovingPasses([]);
        $customClonerContainer->compile();
        self::assertSame([], $customClonerContainer->getDefinition('var_dumper.cloner')->getMethodCalls());
    }
}
