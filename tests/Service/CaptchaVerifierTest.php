<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\Service;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

final class CaptchaVerifierTest extends TestCase
{
    public function testAltchaCreateVerifyAndReplayProtection(): void
    {
        $altcha = new AltchaService('test-secret-key', new ArrayAdapter(), 600);
        $challenge = $altcha->createChallenge(5000);

        self::assertSame('SHA-256', $challenge['algorithm']);
        self::assertSame(5000, $challenge['maxnumber']);

        $payload = $this->solveChallenge($challenge);
        self::assertNotNull($payload);

        self::assertTrue($altcha->verify($payload));
        self::assertFalse($altcha->verify($payload), 'Replay of a used ALTCHA signature must fail.');
        self::assertFalse($altcha->verify('invalid-base64'));
    }

    public function testTurnstileFallsBackToDisabledWhenKeysMissing(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: null,
            turnstileSecretKey: null,
            enabledForms: ['login'],
            honeypotEnabled: true,
        );

        self::assertSame(CaptchaProvider::DISABLED, $settings->effectiveProvider());
        self::assertFalse($settings->isFormEnabled('login'));

        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('secret', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
        );

        self::assertNull($verifier->verify('', 'login'));
        self::assertNotNull($verifier->verify('', 'login', '127.0.0.1', 'https://spam.example'));
    }

    public function testTurnstileVerificationSuccessAndFailure(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: 'site-key',
            turnstileSecretKey: 'secret-key',
            enabledForms: ['login'],
            honeypotEnabled: true,
        );

        $httpClient = new MockHttpClient([
            new MockResponse(json_encode(['success' => true], \JSON_THROW_ON_ERROR)),
            new MockResponse(json_encode(['success' => false], \JSON_THROW_ON_ERROR)),
        ]);

        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('secret', new ArrayAdapter()),
            new TurnstileService($httpClient),
        );

        self::assertNotNull($verifier->verify('', 'login'));
        self::assertNull($verifier->verify('valid-token', 'login', '127.0.0.1'));
        self::assertNotNull($verifier->verify('invalid-token', 'login', '127.0.0.1'));
    }

    public function testWildcardFormCodeEnablesAllForms(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: ['*'],
        );

        self::assertTrue($settings->isFormEnabled('any_form'));
    }

    public function testWidgetEmbedsInlineChallengeWithoutRouteAndRespectsToggle(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['login'],
        );
        $altcha = new AltchaService('test-secret-key', new ArrayAdapter(), 600);
        $widget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            urlGenerator: null,
        );
        $widget->form = 'login';

        self::assertNull($widget->getChallengeUrl());

        $inlineJson = $widget->getInlineChallengeJson();
        self::assertNotNull($inlineJson);
        self::assertSame($inlineJson, $widget->getInlineChallengeJson(), 'Repeated reads during one render must return the same challenge.');

        /** @var array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string} $decoded */
        $decoded = json_decode($inlineJson, true, 16, \JSON_THROW_ON_ERROR);
        self::assertSame('SHA-256', $decoded['algorithm']);
        $payload = $this->solveChallenge($decoded);
        self::assertNotNull($payload);
        self::assertFalse($altcha->verify($payload, 'other_form'), 'Scoped inline challenge must not verify under another form code.');
        self::assertTrue($altcha->verify($payload, 'login'));

        // Switching form code on the same widget instance must regenerate a new scoped challenge
        $settingsAll = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['login', 'contact'],
        );
        $multiWidget = new CaptchaWidget(new StaticCaptchaSettingsProvider($settingsAll), $altcha, urlGenerator: null);
        $multiWidget->form = 'login';
        $loginJson = $multiWidget->getInlineChallengeJson();
        $multiWidget->form = 'contact';
        $contactJson = $multiWidget->getInlineChallengeJson();
        self::assertNotNull($loginJson);
        self::assertNotNull($contactJson);
        self::assertNotSame($loginJson, $contactJson);

        $widget->inlineChallenge = false;
        self::assertNull($widget->getInlineChallengeJson());
    }

    /**
     * @param array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string} $challenge
     */
    private function solveChallenge(array $challenge): ?string
    {
        for ($n = 0; $n <= $challenge['maxnumber']; ++$n) {
            if (hash('sha256', $challenge['salt'] . $n) === $challenge['challenge']) {
                return base64_encode(json_encode([
                    'algorithm' => $challenge['algorithm'],
                    'challenge' => $challenge['challenge'],
                    'number' => $n,
                    'salt' => $challenge['salt'],
                    'signature' => $challenge['signature'],
                ], \JSON_THROW_ON_ERROR));
            }
        }

        return null;
    }
}
