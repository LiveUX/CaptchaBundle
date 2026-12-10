<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\DataCollector;

use LiveUX\CaptchaBundle\DataCollector\CaptchaDataCollector;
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

        $collector = new CaptchaDataCollector($provider, $recorder, true, 'checkbox', 'shadcn');
        $collector->collect(new Request(), new Response());

        self::assertSame('liveux_captcha', $collector->getName());
        self::assertSame('altcha', $collector->getEffectiveProvider());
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
}
