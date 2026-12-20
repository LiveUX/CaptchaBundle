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
}
