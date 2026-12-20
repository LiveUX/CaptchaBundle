<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\Command;

use LiveUX\CaptchaBundle\Command\DoctorCommand;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use LiveUX\CaptchaBundle\Twig\CaptchaExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Routing\Exception\MissingMandatoryParametersException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final class DoctorAndHelpersTest extends TestCase
{
    public function testDoctorCommandWarnsAboutTurnstileDummyTestKeys(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: '1x00000000000000000000AA',
            turnstileSecretKey: '1x0000000000000000000000000000000AA',
            enabledForms: ['login'],
        );
        $command = new DoctorCommand(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
        );

        $tester = new CommandTester($command);
        $tester->execute(['--skip-self-test' => true]);
        $normalized = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('dummy test keys', $normalized);

        $realKeys = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::TURNSTILE,
                turnstileSiteKey: '0x4AAAAAAAreal-site-key',
                turnstileSecretKey: '0x4AAAAAAAreal-secret-key',
                enabledForms: ['login'],
            )),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
        );
        $realTester = new CommandTester($realKeys);
        $realTester->execute(['--skip-self-test' => true]);
        self::assertStringNotContainsString('dummy test keys', (string) preg_replace('/\s+/', ' ', $realTester->getDisplay()));

        // Missing HttpClient when Turnstile is active must fail doctor with an explicit lockout warning.
        $missingHttpCommand = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::TURNSTILE,
                turnstileSiteKey: '0x4AAAAAAAreal-site-key',
                turnstileSecretKey: '0x4AAAAAAAreal-secret-key',
                enabledForms: ['login'],
            )),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
            turnstileService: new TurnstileService(httpClient: null),
        );
        $missingHttpTester = new CommandTester($missingHttpCommand);
        self::assertSame(Command::FAILURE, $missingHttpTester->execute(['--skip-self-test' => true]));
        self::assertStringContainsString('symfony/http-client', (string) preg_replace('/\s+/', ' ', $missingHttpTester->getDisplay()));
    }

    public function testDoctorCommandPassesAltchaSelfTest(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['login'],
            honeypotEnabled: true,
        );
        $command = new DoctorCommand(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
            urlGenerator: null,
            inlineChallenge: true,
        );

        $tester = new CommandTester($command);
        $exitCode = $tester->execute([]);

        self::assertSame(Command::SUCCESS, $exitCode);
        $normalized = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('ALTCHA create + scope binding + verify + replay protection passed', $normalized);
    }

    public function testDoctorCommandFailsGracefullyWhenAppSecretEmpty(): void
    {
        $settings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login']);
        $command = new DoctorCommand(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('', new ArrayAdapter(), 600),
            urlGenerator: null,
            inlineChallenge: true,
        );

        $tester = new CommandTester($command);
        $exitCode = $tester->execute([]);

        self::assertSame(Command::FAILURE, $exitCode);
        $normalized = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('requires a non-empty secret', $normalized);

        // Fast readiness checks with --skip-self-test must also detect an empty APP_SECRET when ALTCHA is active
        $skipExitCode = $tester->execute(['--skip-self-test' => true]);
        self::assertSame(Command::FAILURE, $skipExitCode);
        self::assertStringContainsString('APP_SECRET', (string) preg_replace('/\s+/', ' ', $tester->getDisplay()));

        // When provider is TURNSTILE (or DISABLED) and APP_SECRET is empty, full doctor run skips ALTCHA self-test without failing
        $disabledNoSecretCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED)),
            new AltchaService('', new ArrayAdapter(), 600),
        );
        $disabledNoSecretTester = new CommandTester($disabledNoSecretCmd);
        self::assertSame(Command::SUCCESS, $disabledNoSecretTester->execute([]));
        self::assertStringContainsString('Skipped ALTCHA self-test', (string) preg_replace('/\s+/', ' ', $disabledNoSecretTester->getDisplay()));

        // Invalid runtime/DB enabled_forms entry fails doctor with a clear error
        $badFormsCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login', 'bad|code'])),
            new AltchaService('doctor-secret-16bytes!', new ArrayAdapter(), 600),
        );
        $badFormsTester = new CommandTester($badFormsCmd);
        self::assertSame(Command::FAILURE, $badFormsTester->execute(['--skip-self-test' => true]));
        self::assertStringContainsString('bad|code', (string) preg_replace('/\s+/', ' ', $badFormsTester->getDisplay()));
    }

    public function testDoctorCommandFailsWhenInlineDisabledAndRouteMissing(): void
    {
        $settings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login']);
        $command = new DoctorCommand(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
            urlGenerator: null,
            inlineChallenge: false,
        );

        $tester = new CommandTester($command);
        $exitCode = $tester->execute(['--skip-self-test' => true]);

        self::assertSame(Command::FAILURE, $exitCode);
        $normalized = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('route is not mounted', $normalized);

        // When provider is TURNSTILE or DISABLED, unmounted ALTCHA route with inlineChallenge=false must NOT fail doctor
        $turnstileNoRouteCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::TURNSTILE,
                turnstileSiteKey: '1x00000000000000000000AA',
                turnstileSecretKey: '1x0000000000000000000000000000000AA',
                enabledForms: ['login'],
            )),
            new AltchaService('doctor-secret-16bytes!', new ArrayAdapter(), 600),
            urlGenerator: null,
            inlineChallenge: false,
            turnstileService: new TurnstileService(httpClient: new \Symfony\Component\HttpClient\MockHttpClient(), enforceAction: true),
        );
        $tsNoRouteTester = new CommandTester($turnstileNoRouteCmd);
        self::assertSame(Command::SUCCESS, $tsNoRouteTester->execute(['--skip-self-test' => true]));
        $tsNoRouteDisplay = (string) preg_replace('/\s+/', ' ', $tsNoRouteTester->getDisplay());
        self::assertStringContainsString('omit "hostname" and "action"', $tsNoRouteDisplay);
    }

    public function testDoctorCommandWarnsWhenEnabledFormsEmpty(): void
    {
        $settings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: []);
        $command = new DoctorCommand(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
            urlGenerator: null,
            inlineChallenge: true,
        );

        $tester = new CommandTester($command);
        $exitCode = $tester->execute(['--skip-self-test' => true]);

        self::assertSame(Command::SUCCESS, $exitCode);
        $normalized = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('enabled_forms is empty', $normalized);
        self::assertStringContainsString('ALTCHA Replay Lock not configured', $normalized);

        $lockedAltcha = new AltchaService('doctor-secret', new ArrayAdapter(), 600, lockFactory: new LockFactory(new InMemoryStore()));
        self::assertTrue($lockedAltcha->hasReplayLock());

        // Doctor must warn when login_routes references a form code missing from enabled_forms
        $mismatchCommand = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['contact'],
            )),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
            loginRoutes: ['app_login' => 'user_login'],
        );
        $mismatchTester = new CommandTester($mismatchCommand);
        $mismatchTester->execute(['--skip-self-test' => true]);
        $mismatchDisplay = (string) preg_replace('/\s+/', ' ', $mismatchTester->getDisplay());
        self::assertStringContainsString('app_login (user_login)', $mismatchDisplay);

        // Blank or invalid login_routes form code must fail doctor because CaptchaVerifier fails closed on active providers
        $brokenLoginCodeCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['*'],
            )),
            new AltchaService('doctor-secret-16bytes!', new ArrayAdapter(), 600),
            loginRoutes: ['app_login' => ''],
        );
        $brokenLoginTester = new CommandTester($brokenLoginCodeCmd);
        self::assertSame(Command::FAILURE, $brokenLoginTester->execute(['--skip-self-test' => true]));
        self::assertStringContainsString('app_login (empty)', (string) preg_replace('/\s+/', ' ', $brokenLoginTester->getDisplay()));

        // Localized route prefix (e.g. /{_locale}/_captcha) throwing MissingMandatoryParametersException in CLI must not crash doctor
        $localizedUrlGen = $this->createStub(UrlGeneratorInterface::class);
        $localizedUrlGen->method('generate')->willThrowException(new MissingMandatoryParametersException('liveux_captcha_altcha_challenge', ['_locale']));
        $localizedCommand = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
            urlGenerator: $localizedUrlGen,
            inlineChallenge: false,
        );
        $localizedTester = new CommandTester($localizedCommand);
        self::assertSame(Command::SUCCESS, $localizedTester->execute(['--skip-self-test' => true]));
        self::assertStringContainsString('mounted (parameterized route prefix)', (string) preg_replace('/\s+/', ' ', $localizedTester->getDisplay()));

        // Weak or default placeholder APP_SECRET triggers a doctor warning while 16+ byte random secret does not
        $placeholderAltcha = new AltchaService('ThisTokenIsNotSoSecretChangeIt', new ArrayAdapter(), 600);
        self::assertTrue($placeholderAltcha->hasWeakSecret());
        $strongAltcha = new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600);
        self::assertFalse($strongAltcha->hasWeakSecret());
        self::assertStringContainsString('shorter than 16 characters or uses a default placeholder', (string) preg_replace('/\s+/', ' ', $localizedTester->getDisplay()));

        // Blank runtime allowedHostnames (e.g. unset %env(TURNSTILE_ALLOWED_HOSTS)%) must display "unrestricted"
        $emptyHostCommand = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $strongAltcha,
            turnstileService: new TurnstileService(allowedHostnames: ['   ']),
        );
        $emptyHostTester = new CommandTester($emptyHostCommand);
        self::assertSame(Command::SUCCESS, $emptyHostTester->execute(['--skip-self-test' => true]));
        self::assertStringContainsString('Turnstile Hostnames unrestricted', (string) preg_replace('/\s+/', ' ', $emptyHostTester->getDisplay()));

        // Uppercase/whitespace mode & skin and comma-separated TurnstileService allowedHostnames normalize cleanly
        $csvHostCommand = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $strongAltcha,
            defaultMode: ' COMPACT ',
            defaultSkin: ' SHADCN ',
            turnstileService: new TurnstileService(allowedHostnames: ['EXAMPLE.COM., www.example.com']),
        );
        $csvHostTester = new CommandTester($csvHostCommand);
        self::assertSame(Command::SUCCESS, $csvHostTester->execute(['--skip-self-test' => true]));
        $csvDisplay = (string) preg_replace('/\s+/', ' ', $csvHostTester->getDisplay());
        self::assertStringContainsString('Turnstile Hostnames example.com, www.example.com', $csvDisplay);
        self::assertStringContainsString('Widget Default Mode / Skin compact / shadcn', $csvDisplay);
    }

    public function testTwigExtensionExposesHelperFunctions(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: ['login'],
        );
        $extension = new CaptchaExtension(new StaticCaptchaSettingsProvider($settings));

        self::assertTrue($extension->isCaptchaEnabled('login'));
        self::assertFalse($extension->isCaptchaEnabled('contact'));
        self::assertSame('altcha', $extension->getEffectiveProvider());

        self::assertSame(['disabled', 'altcha', 'turnstile'], CaptchaProvider::values());
        self::assertSame('provider.altcha.label', CaptchaProvider::ALTCHA->labelKey());
        self::assertSame('provider.turnstile.short', CaptchaProvider::TURNSTILE->shortLabelKey());
        self::assertSame('provider.disabled.label', CaptchaProvider::DISABLED->labelKey());
        self::assertSame('provider.disabled.short', CaptchaProvider::DISABLED->shortLabelKey());
    }

    public function testAltchaChallengeExpiresDeterministicallyWithClock(): void
    {
        $clock = new MockClock('2026-12-10 12:00:00');
        $altcha = new AltchaService('clock-secret', new ArrayAdapter(), 60, clock: $clock);

        $challenge = $altcha->createChallenge(5000);
        $payload = null;
        for ($n = 0; $n <= $challenge['maxnumber']; ++$n) {
            if (hash('sha256', $challenge['salt'] . $n) === $challenge['challenge']) {
                $payload = base64_encode(json_encode([
                    'algorithm' => $challenge['algorithm'],
                    'challenge' => $challenge['challenge'],
                    'number' => $n,
                    'salt' => $challenge['salt'],
                    'signature' => $challenge['signature'],
                ], \JSON_THROW_ON_ERROR));
                break;
            }
        }
        self::assertNotNull($payload);

        $clock->sleep(65);
        self::assertFalse($altcha->verify($payload), 'Expired ALTCHA payload must be rejected.');
    }

    public function testDoctorCommandFailsGracefullyWhenSettingsProviderThrows(): void
    {
        $brokenProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException('Database connection refused');
            }

            public function clearCache(): void
            {
            }
        };

        $command = new DoctorCommand(
            $brokenProvider,
            new AltchaService('doctor-secret', new ArrayAdapter(), 600),
        );

        $tester = new CommandTester($command);
        $exitCode = $tester->execute(['--skip-self-test' => true]);

        self::assertSame(Command::FAILURE, $exitCode);
        $normalized = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('Failed to load CAPTCHA settings', $normalized);
        self::assertStringContainsString('Database connection refused', $normalized);
    }
}
