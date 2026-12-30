<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\DataCollector;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\DataCollector\CaptchaDataCollector;
use LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class CaptchaDataCollectorTest extends TestCase
{
    public function testCollectsVerificationsAndBuildsLiveuxHubSummary(): void
    {
        $recorder = new CaptchaProfilerRecorder();
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 10000,
            enabledForms: ['login', 'register'],
            honeypotEnabled: true,
        );
        $provider = new StaticCaptchaSettingsProvider($settings);
        $verifier = new CaptchaVerifier(
            $provider,
            new AltchaService('secret', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
            profilerRecorder: $recorder,
        );

        // Missing token => recorded as failed
        self::assertNotNull($verifier->verify('', 'login'));

        $collector = new CaptchaDataCollector($provider, $recorder, true, ' CHECKBOX ', ' SHADCN ');
        $collector->collect(new Request(), new Response());

        self::assertSame('liveux_captcha', $collector->getName());
        self::assertSame('altcha', $collector->getEffectiveProvider());
        self::assertSame('checkbox', $collector->getDefaultMode());
        self::assertSame('shadcn', $collector->getDefaultSkin());
        self::assertSame(1, $collector->getFailedCount());
        self::assertSame(0, $collector->getPassedCount());

        $summary = $collector->getLiveuxProfilerSummary();
        self::assertSame('Captcha', $summary['label']);
        self::assertSame('error', $summary['status']);
        self::assertSame('1 failed', $summary['badge']);
    }

    public function testHighlightsTurnstileLockoutFallbackAsWarning(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: null,
            turnstileSecretKey: null,
            enabledForms: ['login'],
        );
        $collector = new CaptchaDataCollector(
            new StaticCaptchaSettingsProvider($settings),
            new CaptchaProfilerRecorder(),
        );
        $collector->collect(new Request(), new Response());

        self::assertTrue($collector->isLockoutFallback());
        self::assertSame('disabled', $collector->getEffectiveProvider());
        self::assertSame('warning', $collector->getLiveuxProfilerSummary()['status']);
    }

    public function testDisplaysWildcardFormsLabelAndWhitelistsHubMetricStatus(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: ['*'],
        );
        $collector = new CaptchaDataCollector(
            new StaticCaptchaSettingsProvider($settings),
            new CaptchaProfilerRecorder(),
        );
        $collector->collect(new Request(), new Response());

        $summary = $collector->getLiveuxProfilerSummary();
        self::assertSame('all (*)', $summary['metrics'][2]['value']);

        $hub = new LiveUXHubDataCollector();
        $fakeCollector = new class {
            /**
             * @return array<string, mixed>
             */
            public function getLiveuxProfilerSummary(): array
            {
                return [
                    'label' => 'Custom',
                    'status' => 'normal',
                    'metrics' => [
                        ['label' => 'Good', 'value' => 'ok', 'status' => 'green'],
                        ['label' => 'Evil', 'value' => 'x', 'status' => 'evil" onclick="alert(1)'],
                    ],
                ];
            }
        };

        $normalized = $hub->summarize($fakeCollector, 'Fallback');
        self::assertSame('green', $normalized['metrics'][0]['status'] ?? null);
        self::assertArrayNotHasKey('status', $normalized['metrics'][1]);
    }

    public function testCollectorAndHubDegradeGracefullyWhenSettingsProviderOrSubCollectorThrows(): void
    {
        $recorder = new CaptchaProfilerRecorder();
        $recorder->recordVerification('login', 'altcha', true, 'verified', 1.25);

        $nanRecorder = new CaptchaProfilerRecorder();
        $nanRecorder->recordVerification('contact', 'altcha', false, 'token_missing', \NAN);
        self::assertSame(0.0, $nanRecorder->getVerifications()[0]['durationMs']);

        $brokenProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException('SQLSTATE[42S02]: Base table not found');
            }

            public function clearCache(): void
            {
            }
        };

        $collector = new CaptchaDataCollector($brokenProvider, $recorder);
        $collector->collect(new Request(), new Response());

        self::assertSame('SQLSTATE[42S02]: Base table not found', $collector->getSettingsError());
        self::assertSame(1, $collector->getPassedCount());
        self::assertSame('warning', $collector->getLiveuxProfilerSummary()['status']);
        self::assertSame('settings error', $collector->getLiveuxProfilerSummary()['badge']);

        $emptyMessageProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException('   ');
            }

            public function clearCache(): void
            {
            }
        };
        $emptyErrCollector = new CaptchaDataCollector($emptyMessageProvider, new CaptchaProfilerRecorder());
        $emptyErrCollector->collect(new Request(), new Response());
        self::assertSame(\RuntimeException::class, $emptyErrCollector->getSettingsError());
        self::assertSame('warning', $emptyErrCollector->getLiveuxProfilerSummary()['status']);
        self::assertSame('settings error', $emptyErrCollector->getLiveuxProfilerSummary()['badge']);

        $hub = new LiveUXHubDataCollector();
        $throwingSubCollector = new class {
            /**
             * @return array<string, mixed>
             */
            public function getLiveuxProfilerSummary(): array
            {
                throw new \RuntimeException('Corrupted collector state');
            }
        };

        $hubSummary = $hub->summarize($throwingSubCollector, 'BrokenBundle');
        self::assertSame('BrokenBundle', $hubSummary['label']);
        self::assertSame('warning', $hubSummary['status']);
        self::assertSame('error', $hubSummary['badge']);

        // Unserialized collectors (loaded from Symfony Profiler storage without __construct) must safely support getters and reset()
        /** @var CaptchaDataCollector $unserializedCollector */
        $unserializedCollector = unserialize(serialize($collector));
        self::assertSame(1, $unserializedCollector->getPassedCount());
        self::assertSame('SQLSTATE[42S02]: Base table not found', $unserializedCollector->getSettingsError());
        $unserializedCollector->reset();
        self::assertSame(0, $unserializedCollector->getPassedCount());
        self::assertNull($unserializedCollector->getSettingsError());

        $hubWithPanels = new LiveUXHubDataCollector([
            ['id' => 'liveux_captcha', 'label' => 'Captcha', 'template' => '@LiveUXCaptcha/profiler/captcha.html.twig', 'priority' => 60],
        ]);
        /** @var LiveUXHubDataCollector $unserializedHub */
        $unserializedHub = unserialize(serialize($hubWithPanels));
        self::assertCount(1, $unserializedHub->getPanels());
        $unserializedHub->reset();
        self::assertSame([], $unserializedHub->getPanels());
    }

    public function testCountsSkippedVerificationsSeparatelyAndFormatsBooleanHubMetrics(): void
    {
        $skippedRecorder = new CaptchaProfilerRecorder();
        $skippedRecorder->recordVerification('contact', 'disabled', true, 'skipped', 0.1);
        $disabledCollector = new CaptchaDataCollector(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED)),
            $skippedRecorder,
        );
        $disabledCollector->collect(new Request(), new Response());

        self::assertSame(0, $disabledCollector->getPassedCount());
        self::assertSame(0, $disabledCollector->getFailedCount());
        self::assertSame(1, $disabledCollector->getSkippedCount());
        $disabledSummary = $disabledCollector->getLiveuxProfilerSummary();
        self::assertSame('normal', $disabledSummary['status']);
        self::assertSame('1 skipped', $disabledSummary['badge']);
        self::assertSame('0 pass / 0 fail / 1 skip', $disabledSummary['metrics'][3]['value']);

        $fallbackRecorder = new CaptchaProfilerRecorder();
        $fallbackRecorder->recordVerification('login', 'disabled', true, 'skipped', 0.2);
        $fallbackCollector = new CaptchaDataCollector(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::TURNSTILE, enabledForms: ['login'])),
            $fallbackRecorder,
        );
        $fallbackCollector->collect(new Request(), new Response());
        $fallbackSummary = $fallbackCollector->getLiveuxProfilerSummary();
        self::assertSame('warning', $fallbackSummary['status']);
        self::assertSame('fallback', $fallbackSummary['badge']);

        $hub = new LiveUXHubDataCollector();
        $boolCollector = new class {
            /**
             * @return array<string, mixed>
             */
            public function getLiveuxProfilerSummary(): array
            {
                return [
                    'label' => 'BoolTest',
                    'status' => 'normal',
                    'metrics' => [
                        ['label' => 'Enabled', 'value' => true],
                        ['label' => 'Disabled', 'value' => false],
                    ],
                ];
            }
        };
        $normalized = $hub->summarize($boolCollector, 'Fallback');
        self::assertSame('true', $normalized['metrics'][0]['value']);
        self::assertSame('false', $normalized['metrics'][1]['value']);
    }

    public function testProfilerTemplatesHandleNullCollectorsSuffixlessPanelTemplatesZeroVersionsAndInactiveHub(): void
    {
        $loader = new \Twig\Loader\FilesystemLoader();
        $loader->addPath(\dirname(__DIR__, 2) . '/templates', 'LiveUXCaptcha');
        $loader->addPath(\dirname(__DIR__, 2) . '/templates');
        $memLoader = new \Twig\Loader\ArrayLoader([
            '@WebProfiler/Profiler/layout.html.twig' => '{% block toolbar %}{% endblock %}{% block menu %}{% endblock %}{% block panel %}{% endblock %}',
            '@WebProfiler/Profiler/toolbar_item.html.twig' => '<div class="tb-item" data-status="{{ status }}">{{ icon|raw }}{{ text|raw }}</div>',
        ]);
        $twig = new \Twig\Environment(new \Twig\Loader\ChainLoader([$memLoader, $loader]));
        $twig->addFunction(new \Twig\TwigFunction('url', static fn (string $route): string => '/' . $route));

        $hubTpl = $twig->load('@LiveUXCaptcha/profiler/liveux_hub.html.twig');
        $captchaTpl = $twig->load('@LiveUXCaptcha/profiler/captcha.html.twig');

        $profile = new \Symfony\Component\HttpKernel\Profiler\Profile('tok123');
        $captchaCollector = new CaptchaDataCollector(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            new CaptchaProfilerRecorder(),
        );
        $captchaCollector->collect(new Request(), new Response());
        $profile->addCollector($captchaCollector);

        // 1. Null collector (with truthy profile or null profile) must emit empty toolbar/menu and safe empty panel without RuntimeError
        self::assertSame('', trim($hubTpl->renderBlock('toolbar', ['profile' => $profile, 'collector' => null])));
        self::assertSame('', trim($hubTpl->renderBlock('toolbar', ['profile' => null, 'collector' => null])));
        self::assertSame('', trim($hubTpl->renderBlock('menu', ['profile' => $profile, 'collector' => null])));
        self::assertSame('', trim($hubTpl->renderBlock('menu', ['profile' => null, 'collector' => null])));
        self::assertStringContainsString('No LiveUX bundle collectors', $hubTpl->renderBlock('panel', ['profile' => $profile, 'collector' => null]));

        // 2. Suffix-less panel template name (without .html.twig) and literal version "0" render cleanly
        $zeroVerCollector = new class extends \Symfony\Component\HttpKernel\DataCollector\DataCollector {
            public function collect(Request $request, Response $response, ?\Throwable $exception = null): void
            {
            }

            public function getName(): string
            {
                return 'liveux_zero';
            }

            /**
             * @return array<string, mixed>
             */
            public function getLiveuxProfilerSummary(): array
            {
                return [
                    'label' => 'ZeroBundle',
                    'version' => '0',
                    'status' => 'normal',
                ];
            }
        };
        $profile->addCollector($zeroVerCollector);
        $hub = new LiveUXHubDataCollector([
            ['id' => 'liveux_captcha', 'label' => 'Captcha', 'template' => '@LiveUXCaptcha/profiler/captcha', 'priority' => 60],
            ['id' => 'liveux_zero', 'label' => 'ZeroBundle', 'template' => '@LiveUXCaptcha/profiler/captcha', 'priority' => 50],
        ]);
        $toolbarHtml = $hubTpl->renderBlock('toolbar', ['profile' => $profile, 'collector' => $hub]);
        self::assertStringContainsString('<small>v0</small>', $toolbarHtml);
        $panelHtml = $hubTpl->renderBlock('panel', ['profile' => $profile, 'collector' => $hub]);
        self::assertStringContainsString('LiveUX CaptchaBundle', $panelHtml);

        // 3. Stored profile having "liveux" collector while active templates map omits "liveux" must still render liveux_captcha toolbar/menu
        $profile->addCollector($hub);
        $templatesWithoutHub = ['liveux_captcha' => '@LiveUXCaptcha/profiler/captcha.html.twig'];
        self::assertStringContainsString('captcha', $captchaTpl->renderBlock('toolbar', [
            'profile' => $profile,
            'collector' => $captchaCollector,
            'templates' => $templatesWithoutHub,
        ]));
        self::assertStringContainsString('LiveUX Captcha', $captchaTpl->renderBlock('menu', [
            'profile' => $profile,
            'collector' => $captchaCollector,
            'templates' => $templatesWithoutHub,
        ]));

        // 4. Uninstalled sub-collector in stored profile (missing from templates map) is skipped cleanly instead of throwing LoaderError
        $hubWithUninstalled = new LiveUXHubDataCollector([
            ['id' => 'liveux_captcha', 'label' => 'Captcha', 'template' => '@LiveUXCaptcha/profiler/captcha.html.twig', 'priority' => 60],
            ['id' => 'liveux_zero', 'label' => 'RemovedBundle', 'template' => '@RemovedLiveUXBundle/profiler/missing.html.twig', 'priority' => 90],
        ]);
        $activeTemplates = [
            'liveux' => '@LiveUXCaptcha/profiler/liveux_hub.html.twig',
            'liveux_captcha' => '@LiveUXCaptcha/profiler/captcha.html.twig',
        ];
        $filteredPanelHtml = $hubTpl->renderBlock('panel', [
            'profile' => $profile,
            'collector' => $hubWithUninstalled,
            'templates' => $activeTemplates,
        ]);
        self::assertStringContainsString('1 bundle', $filteredPanelHtml);
        self::assertStringNotContainsString('RemovedBundle', $filteredPanelHtml);

        // 5. Literal "0" settingsError renders alert card and yellow toolbar/menu status, and captcha panel guards null collector
        $zeroErrProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException('0');
            }

            public function clearCache(): void
            {
            }
        };
        $zeroErrCollector = new CaptchaDataCollector($zeroErrProvider, new CaptchaProfilerRecorder());
        $zeroErrCollector->collect(new Request(), new Response());
        self::assertSame('0', $zeroErrCollector->getSettingsError());
        self::assertStringContainsString('data-status="yellow"', $captchaTpl->renderBlock('toolbar', [
            'collector' => $zeroErrCollector,
            'templates' => $templatesWithoutHub,
        ]));
        self::assertStringContainsString('label-status-warning', $captchaTpl->renderBlock('menu', [
            'collector' => $zeroErrCollector,
            'templates' => $templatesWithoutHub,
        ]));
        self::assertStringContainsString('Settings Provider Error:', $captchaTpl->renderBlock('panel', [
            'collector' => $zeroErrCollector,
        ]));
        self::assertSame('', trim($captchaTpl->renderBlock('panel', ['collector' => null])));

        // 6. Sub-panel template without {% block panel %} renders cleanly in liveux_hub.html.twig without Twig Error
        $loaderWithBlockless = new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                'blockless_sub_panel.html.twig' => '{# toolbar-only collector template without block panel #}',
            ]),
            new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'),
        ]);
        $twigWithBlockless = new \Twig\Environment($loaderWithBlockless, ['strict_variables' => true]);
        $twigWithBlockless->addFunction(new \Twig\TwigFunction('url', static fn (string $route): string => '/' . $route));
        $hubWithBlockless = new LiveUXHubDataCollector([
            ['id' => 'liveux_zero', 'label' => 'ToolbarOnly', 'template' => 'blockless_sub_panel.html.twig', 'priority' => 50],
        ]);
        $blocklessHtml = $twigWithBlockless->load('profiler/liveux_hub.html.twig')->renderBlock('panel', [
            'profile' => $profile,
            'collector' => $hubWithBlockless,
            'templates' => ['liveux_zero' => 'blockless_sub_panel.html.twig'],
        ]);
        self::assertStringContainsString('ZeroBundle', $blocklessHtml);

        // 7. Sub-panel template ending with .twig (not .html.twig) renders its panel block without appending .html.twig
        $loaderWithTwigExt = new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                'custom_sub_panel.twig' => '{% block panel %}<p id="plain-twig-panel">PlainTwigOK</p>{% endblock %}',
            ]),
            new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'),
        ]);
        $twigWithTwigExt = new \Twig\Environment($loaderWithTwigExt, ['strict_variables' => true]);
        $twigWithTwigExt->addFunction(new \Twig\TwigFunction('url', static fn (string $route): string => '/' . $route));
        $hubWithTwigExt = new LiveUXHubDataCollector([
            ['id' => 'liveux_plain_twig', 'label' => 'PlainTwig', 'template' => 'custom_sub_panel.twig', 'priority' => 50],
        ]);
        $profileWithTwigExt = new \Symfony\Component\HttpKernel\Profiler\Profile('token-plain-twig');
        $profileWithTwigExt->addCollector(new class extends \Symfony\Component\HttpKernel\DataCollector\DataCollector {
            public function collect(Request $request, Response $response, ?\Throwable $exception = null): void
            {
            }

            public function getName(): string
            {
                return 'liveux_plain_twig';
            }

            /**
             * @return array{label: string, badge: ?string, status: ?string, metrics: array<string, scalar|null>}
             */
            public function getLiveuxProfilerSummary(): array
            {
                return ['label' => 'PlainTwig', 'badge' => 'ok-plain-twig', 'status' => 'success', 'metrics' => []];
            }
        });
        $plainTwigHtml = $twigWithTwigExt->load('profiler/liveux_hub.html.twig')->renderBlock('panel', [
            'profile' => $profileWithTwigExt,
            'collector' => $hubWithTwigExt,
            'templates' => ['liveux_plain_twig' => 'custom_sub_panel.twig'],
        ]);
        self::assertStringContainsString('PlainTwigOK', $plainTwigHtml);
        self::assertStringContainsString('ok-plain-twig', $plainTwigHtml);
    }

    public function testCollectorAndRecorderRedactDsnCredentialsAndSanitizeControlChars(): void
    {
        $recorder = new CaptchaProfilerRecorder();
        $recorder->recordVerification("login\r\nforged_" . str_repeat('x', 80), 'altcha', false, 'invalid_form_code', 1.5);
        $recordedForm = $recorder->getVerifications()[0]['formCode'];
        self::assertSame(64, strlen($recordedForm));
        self::assertStringNotContainsString("\r", $recordedForm);
        self::assertStringNotContainsString("\n", $recordedForm);

        $dsnLeakingProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException("Connection failed: mysql://db_admin:Sup3rS3cret!@db.internal:3306/app?password=PlainPass99&api_key=Key777\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload");
            }

            public function clearCache(): void
            {
            }
        };

        $collector = new CaptchaDataCollector($dsnLeakingProvider, $recorder);
        $collector->collect(new Request(), new Response());
        $err = $collector->getSettingsError();
        self::assertNotNull($err);
        self::assertStringContainsString('mysql://[REDACTED]@db.internal:3306/app', $err);
        self::assertStringNotContainsString('Sup3rS3cret!', $err);
        self::assertStringNotContainsString('db_admin', $err);
        self::assertStringNotContainsString('PlainPass99', $err);
        self::assertStringNotContainsString('Key777', $err);
        self::assertStringNotContainsString('eyJhbGciOiJIUzI1NiJ9', $err);
        self::assertStringNotContainsString("\r", $err);
        self::assertStringNotContainsString("\n", $err);

        // Cloned Profile collector drops settingsProvider and recorder references so secret keys are not retained on Profile snapshots
        $secretCollector = new CaptchaDataCollector(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::TURNSTILE,
                turnstileSiteKey: '0x4AAAAAAAsite',
                turnstileSecretKey: '0x4AAAAAAAsecret_live_key',
                enabledForms: ['login'],
            )),
            new CaptchaProfilerRecorder(),
        );
        $secretCollector->collect(new Request(), new Response());
        $clonedCollector = clone $secretCollector;
        self::assertSame('turnstile', $clonedCollector->getEffectiveProvider());
        $providerProp = new \ReflectionProperty(CaptchaDataCollector::class, 'settingsProvider');
        $recorderProp = new \ReflectionProperty(CaptchaDataCollector::class, 'recorder');
        self::assertNull($providerProp->getValue($clonedCollector));
        self::assertNull($recorderProp->getValue($clonedCollector));
        self::assertStringNotContainsString('0x4AAAAAAAsecret_live_key', print_r($clonedCollector, true));

        // liveux_hub.html.twig toolbar falls back to profile.token when `token` context variable is omitted
        $loader = new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                '@WebProfiler/Profiler/layout.html.twig' => '{% block panel %}{% endblock %}',
                '@WebProfiler/Profiler/toolbar_item.html.twig' => '<div class="hub-toolbar">{{ icon }}{{ text }}</div>',
                'profiler/captcha.html.twig' => (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/profiler/captcha.html.twig'),
            ]),
            new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'),
        ]);
        $hubTwig = new \Twig\Environment($loader, ['strict_variables' => true]);
        $hubTwig->addFunction(new \Twig\TwigFunction('url', static fn (string $route, array $params = []): string => '/' . $route . '?' . http_build_query($params)));
        $hubProfile = new \Symfony\Component\HttpKernel\Profiler\Profile('fallback-profile-tok-42');
        $hubProfile->addCollector($clonedCollector);
        $hubCollector = new LiveUXHubDataCollector([
            ['id' => 'liveux_captcha', 'label' => 'Captcha', 'template' => 'profiler/captcha.html.twig', 'priority' => 50],
        ]);
        $toolbarHtml = $hubTwig->load('profiler/liveux_hub.html.twig')->renderBlock('toolbar', [
            'profile' => $hubProfile,
            'collector' => $hubCollector,
            'profiler_url' => '/_profiler/fallback-profile-tok-42',
            'templates' => ['liveux_captcha' => 'profiler/captcha.html.twig'],
        ]);
        self::assertStringContainsString('token=fallback-profile-tok-42', $toolbarHtml);

        // liveux_hub.html.twig accepts Twig\TemplateWrapper instances in `templates` (Symfony WebProfilerController) and hides toolbar when active_panels is empty
        $hubWrapperPanelHtml = $hubTwig->load('profiler/liveux_hub.html.twig')->renderBlock('panel', [
            'profile' => $hubProfile,
            'collector' => $hubCollector,
            'templates' => ['liveux_captcha' => $hubTwig->load('profiler/captcha.html.twig')],
        ]);
        self::assertStringContainsString('LiveUX CaptchaBundle', $hubWrapperPanelHtml);

        $emptyActiveToolbar = $hubTwig->load('profiler/liveux_hub.html.twig')->renderBlock('toolbar', [
            'profile' => $hubProfile,
            'collector' => $hubCollector,
            'templates' => ['other_collector' => 'profiler/other.html.twig'],
        ]);
        self::assertSame('', trim($emptyActiveToolbar), 'Hub toolbar must render empty when all tagged sub-collectors are inactive in templates.');
    }
}
