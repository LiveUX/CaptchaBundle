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
        self::assertSame(Command::SUCCESS, $tester->execute(['--skip-self-test' => true]));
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
        self::assertSame(Command::SUCCESS, $realTester->execute(['--skip-self-test' => true]));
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
        self::assertSame(Command::SUCCESS, $mismatchTester->execute(['--skip-self-test' => true]));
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
        $placeholderCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $placeholderAltcha,
            urlGenerator: $localizedUrlGen,
            inlineChallenge: false,
        );
        $placeholderTester = new CommandTester($placeholderCmd);
        self::assertSame(Command::SUCCESS, $placeholderTester->execute(['--skip-self-test' => true]));
        self::assertStringContainsString('shorter than 16 characters or uses a default placeholder', (string) preg_replace('/\s+/', ' ', $placeholderTester->getDisplay()));

        $strongAltcha = new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600);
        self::assertFalse($strongAltcha->hasWeakSecret());
        $strongCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $strongAltcha,
            urlGenerator: $localizedUrlGen,
            inlineChallenge: false,
        );
        $strongTester = new CommandTester($strongCmd);
        self::assertSame(Command::SUCCESS, $strongTester->execute(['--skip-self-test' => true]));
        self::assertStringNotContainsString('shorter than 16 characters or uses a default placeholder', (string) preg_replace('/\s+/', ' ', $strongTester->getDisplay()));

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

        // Conflicting normalized login_routes entries (whitespace-padded or path-normalized, even when provider is DISABLED) must fail doctor
        foreach ([
            CaptchaProvider::ALTCHA,
            CaptchaProvider::DISABLED,
        ] as $conflictProvider) {
            $conflictCmd = new DoctorCommand(
                new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: $conflictProvider, enabledForms: ['form_a', 'form_b'])),
                new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600),
                loginRoutes: [
                    '/login' => 'form_a',
                    ' /login ' => 'form_b',
                    '/auth/check/' => 'form_a',
                    '/auth/sub/../check' => 'form_b',
                ],
            );
            $conflictTester = new CommandTester($conflictCmd);
            self::assertSame(Command::FAILURE, $conflictTester->execute(['--skip-self-test' => true]));
            $conflictDisplay = (string) preg_replace('/\s+/', ' ', $conflictTester->getDisplay());
            self::assertStringContainsString('Conflicting normalized login_routes', $conflictDisplay);
            self::assertStringContainsString('/login ("form_a" vs "form_b")', $conflictDisplay);
            self::assertStringContainsString('/auth/check ("form_a" vs "form_b")', $conflictDisplay);
        }

        // Numeric login_routes keys (e.g. runtime %env(...)% resolving to digits) fail doctor and throw InvalidArgumentException in LoginCaptchaSubscriber
        $numericKeyCmd = new DoctorCommand(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED)),
            new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600),
            loginRoutes: [123 => 'login', ' 456 ' => 'login'],
        );
        $numericTester = new CommandTester($numericKeyCmd);
        self::assertSame(Command::FAILURE, $numericTester->execute(['--skip-self-test' => true]));
        $numericDisplay = (string) preg_replace('/\s+/', ' ', $numericTester->getDisplay());
        self::assertStringContainsString('Numeric login_routes keys are invalid', $numericDisplay);

        foreach ([
            [123 => 'login'],
            [' 456 ' => 'login'],
        ] as $badLoginMap) {
            try {
                new \LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber(
                    new \LiveUX\CaptchaBundle\Service\CaptchaVerifier(
                        new StaticCaptchaSettingsProvider(new CaptchaSettings()),
                        new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600),
                        new TurnstileService(),
                    ),
                    new \Symfony\Component\HttpFoundation\RequestStack(),
                    $badLoginMap,
                );
                self::fail('Expected InvalidArgumentException for numeric login_routes key.');
            } catch (\InvalidArgumentException $e) {
                self::assertStringContainsString('numeric keys', $e->getMessage());
            }
        }

        // Oversized locale strings (e.g. 16 KB Accept-Language header) must not cause O(N^2) memory amplification in LoginCaptchaSubscriber
        $dosReqStack = new \Symfony\Component\HttpFoundation\RequestStack();
        $dosReq = \Symfony\Component\HttpFoundation\Request::create('/login_check', 'POST', ['_username' => 'u', '_password' => 'p']);
        $dosReq->setLocale('aaaa' . str_repeat('_a', 8192));
        $dosReq->attributes->set('_route', 'app_login_check.en');
        $dosReq->attributes->set('_locale', 'en_US');
        $dosReqStack->push($dosReq);

        $dosSubscriber = new \LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber(
            new \LiveUX\CaptchaBundle\Service\CaptchaVerifier(
                new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
                new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600),
                new TurnstileService(),
            ),
            $dosReqStack,
            ['app_login_check' => 'login'],
        );
        $passport = new \Symfony\Component\Security\Http\Authenticator\Passport\Passport(
            new \Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge('u', static fn () => null),
            new \Symfony\Component\Security\Http\Authenticator\Passport\Credentials\PasswordCredentials('p'),
        );
        $authenticator = $this->createStub(\Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface::class);
        $memBefore = memory_get_usage(false);
        try {
            $dosSubscriber->onCheckPassport(new \Symfony\Component\Security\Http\Event\CheckPassportEvent($authenticator, $passport));
            self::fail('Expected CustomUserMessageAuthenticationException for missing CAPTCHA token on localized login route.');
        } catch (\Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException) {
            $memDelta = memory_get_usage(false) - $memBefore;
            self::assertLessThan(1024 * 1024, $memDelta, 'Oversized request locale must be ignored in O(1) memory while still matching valid _locale.');
        }
    }

    public function testDoctorReportsMandatoryNonLocaleRouteParamsInvalidFieldNamesAndDeduplicatesLoginRoutes(): void
    {
        $settingsProvider = new StaticCaptchaSettingsProvider(new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: ['login'],
        ));
        $altcha = new AltchaService('f4a9c2e81b7d0365a8e4c1902b7f6d31', new ArrayAdapter(), 600);

        $tenantRoutes = new \Symfony\Component\Routing\RouteCollection();
        $tenantRoutes->add('liveux_captcha_altcha_challenge', new \Symfony\Component\Routing\Route('/{tenant}/_captcha/altcha-challenge'));
        $tenantUrlGen = new \Symfony\Component\Routing\Generator\UrlGenerator($tenantRoutes, new \Symfony\Component\Routing\RequestContext());

        $tenantDoctor = new DoctorCommand(
            settingsProvider: $settingsProvider,
            altchaService: $altcha,
            urlGenerator: $tenantUrlGen,
            inlineChallenge: false,
            loginRoutes: ['/login' => 'login', ' /login ' => 'login'],
        );
        $tenantTester = new CommandTester($tenantDoctor);
        self::assertSame(
            Command::FAILURE,
            $tenantTester->execute(['--skip-self-test' => true]),
            'Mandatory non-_locale route parameter must fail doctor when inline_challenge is disabled.',
        );
        $tenantDisplay = (string) preg_replace('/\s+/', ' ', $tenantTester->getDisplay());
        self::assertStringContainsString('missing mandatory parameters: tenant', $tenantDisplay);
        self::assertSame(1, substr_count($tenantDisplay, '/login -> login'), 'Identical trimmed login_routes entries must be listed once.');

        $localeRoutes = new \Symfony\Component\Routing\RouteCollection();
        $localeRoutes->add('liveux_captcha_altcha_challenge', new \Symfony\Component\Routing\Route('/{_locale}/_captcha/altcha-challenge'));
        $localeUrlGen = new \Symfony\Component\Routing\Generator\UrlGenerator($localeRoutes, new \Symfony\Component\Routing\RequestContext());
        $localeDoctor = new DoctorCommand(
            settingsProvider: $settingsProvider,
            altchaService: $altcha,
            urlGenerator: $localeUrlGen,
            inlineChallenge: false,
        );
        $localeTester = new CommandTester($localeDoctor);
        self::assertSame(
            Command::SUCCESS,
            $localeTester->execute(['--skip-self-test' => true]),
            'Route requiring only _locale (auto-populated from RequestContext at runtime) must pass doctor.',
        );

        foreach ([
            ['', '_hp_website'],
            ['bad.token', '_hp_website'],
            ['_captcha_token', 'cf-turnstile-response'],
            ['same_field', 'same_field'],
        ] as [$tokField, $hpField]) {
            $badFieldDoctor = new DoctorCommand(
                settingsProvider: $settingsProvider,
                altchaService: $altcha,
                tokenField: $tokField,
                honeypotField: $hpField,
            );
            $badFieldTester = new CommandTester($badFieldDoctor);
            self::assertSame(
                Command::FAILURE,
                $badFieldTester->execute(['--skip-self-test' => true]),
                sprintf('Invalid field pair (%s, %s) must fail doctor.', $tokField, $hpField),
            );
        }

        // DoctorCommand redacts DSN credentials and control characters from failing settings provider output
        $dsnFailingDoctor = new DoctorCommand(
            settingsProvider: new class implements CaptchaSettingsProviderInterface {
                public function getSettings(): CaptchaSettings
                {
                    throw new \RuntimeException("PDO failed: pgsql://app_user:Secr3t@Pass!@pg.internal:5432/app\r\n{\"client_secret\":\"JsonLeak99\"}");
                }

                public function clearCache(): void
                {
                }
            },
            altchaService: $altcha,
        );
        $dsnTester = new CommandTester($dsnFailingDoctor);
        self::assertSame(Command::FAILURE, $dsnTester->execute(['--skip-self-test' => true]));
        $dsnOut = $dsnTester->getDisplay();
        self::assertStringContainsString('pgsql://[REDACTED]@pg.internal:5432/app', $dsnOut);
        self::assertStringNotContainsString('Secr3t@Pass!', $dsnOut);
        self::assertStringNotContainsString('JsonLeak99', $dsnOut);

        // CaptchaWidget normalizes mixed-case primary subtags, rejects invalid primary subtags & root, and rejects whitespace formAttr
        $widget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget($settingsProvider, $altcha);
        $widget->locale = 'Tr_TR';
        self::assertSame('tr_TR', $widget->getResolvedTranslationLocale());
        $widget->locale = 'tR';
        self::assertSame('tr', $widget->getResolvedTranslationLocale());
        foreach (['a123', 'aaaaaaaaa', 'root', 'ROOT', 'auto'] as $badLocale) {
            $widget->locale = $badLocale;
            self::assertNull($widget->getResolvedTranslationLocale(), sprintf('Locale "%s" must be rejected.', $badLocale));
        }
        $widget->formAttr = 'valid_form_id';
        self::assertSame('valid_form_id', $widget->getResolvedFormAttr());
        $widget->formAttr = 'invalid form id';
        self::assertNull($widget->getResolvedFormAttr());

        // DoctorCommand skips null login_routes (unset %env(default::...)%), accepts null tokenField/honeypotField defaults, and strips ANSI escape sequences from route keys
        $nullFieldsDoctor = new DoctorCommand(
            settingsProvider: $settingsProvider,
            altchaService: $altcha,
            loginRoutes: [
                'optional_unset_route' => null,
                "/login\x1b[31m_ansi" => 'login',
            ],
            tokenField: null,
            honeypotField: null,
        );
        $nullFieldsTester = new CommandTester($nullFieldsDoctor);
        self::assertSame(Command::SUCCESS, $nullFieldsTester->execute(['--skip-self-test' => true]));
        $nullFieldsDisplay = $nullFieldsTester->getDisplay();
        self::assertStringNotContainsString("\x1b[31m", $nullFieldsDisplay, 'DoctorCommand must strip ANSI escape characters from displayed route keys.');
        self::assertStringNotContainsString('optional_unset_route', $nullFieldsDisplay, 'Null login_routes entries must be skipped.');

        // DoctorCommand escapes Symfony Console tags (<href=...>, <fg=...>) in dynamic values on decorated terminals
        $oscDoctor = new DoctorCommand(
            settingsProvider: new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::DISABLED,
                enabledForms: ['login'],
            )),
            altchaService: $altcha,
            loginRoutes: ['/<href=https://evil.example>ClickMe</>' => 'login'],
        );
        $oscTester = new CommandTester($oscDoctor);
        self::assertSame(Command::SUCCESS, $oscTester->execute(['--skip-self-test' => true], ['decorated' => true]));
        $oscDisplay = $oscTester->getDisplay();
        self::assertStringContainsString('<href=https://evil.example>ClickMe</>', $oscDisplay);
        self::assertStringNotContainsString("\x1b]8;;https://evil.example", $oscDisplay, 'DoctorCommand must escape Symfony Console <href=...> OSC-8 hyperlink tags.');

        // Empty MissingMandatoryParametersException (missing === []) must fail doctor instead of claiming _locale-only prefix
        $emptyMissingUrlGen = new class implements UrlGeneratorInterface {
            public function setContext(\Symfony\Component\Routing\RequestContext $context): void
            {
            }

            public function getContext(): \Symfony\Component\Routing\RequestContext
            {
                return new \Symfony\Component\Routing\RequestContext();
            }

            /**
             * @param array<string, mixed> $parameters
             */
            public function generate(string $name, array $parameters = [], int $referenceType = self::ABSOLUTE_PATH): string
            {
                throw new MissingMandatoryParametersException($name, []);
            }
        };
        $emptyMissingDoctor = new DoctorCommand(
            settingsProvider: $settingsProvider,
            altchaService: $altcha,
            urlGenerator: $emptyMissingUrlGen,
            inlineChallenge: false,
        );
        $emptyMissingTester = new CommandTester($emptyMissingDoctor);
        self::assertSame(Command::FAILURE, $emptyMissingTester->execute(['--skip-self-test' => true]));

        // CaptchaExtension::extractLabelClass handles 5000 leading spaces, inner comments, and <label> substrings inside preceding tag attributes
        $ext = new CaptchaExtension($settingsProvider);
        $nestedHtml = str_repeat(' ', 5000) . '<!-- comment --><div><label class="form-label required" for="x">Check</label></div>';
        self::assertSame('form-label required', $ext->extractLabelClass($nestedHtml));
        $trickyHtml = '<div><!-- <label class="comment-wrong"> --><span data-tpl="<label class=\'attr-wrong\'>"></span><label class="real-label-cls">Hi</label></div>';
        self::assertSame('real-label-cls', $ext->extractLabelClass($trickyHtml));
    }
}
