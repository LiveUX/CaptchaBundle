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

        // Non-_format=json routes using Request::getPayload() / toArray() / default fetch() (text/plain, omitted Content-Type, urlencoded JSON) enforce honeypot and extract tokens, while binary bodies pass
        $altchaSettings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['api_contact'],
            honeypotEnabled: true,
        );
        $hpOnlySettings = new CaptchaSettings(
            provider: CaptchaProvider::DISABLED,
            honeypotEnabled: true,
        );
        $apiVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($altchaSettings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $hpVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($hpOnlySettings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );

        foreach (['text/plain;charset=UTF-8', 'application/octet-stream', 'application/x-www-form-urlencoded'] as $ct) {
            $botJsonReq = \Symfony\Component\HttpFoundation\Request::create(
                '/contact',
                'POST',
                server: ['CONTENT_TYPE' => $ct],
                content: '{"email":"bot@spam.test","_hp_website":"https://spam.bot"}',
            );
            self::assertNotNull($hpVerifier->verifyRequest($botJsonReq, 'contact'), 'JSON object body with Content-Type ' . $ct . ' must enforce honeypot on standard routes.');
        }

        $fetchToken = $this->solveChallenge($altcha->createChallenge(5000, 'api_contact'));
        self::assertNotNull($fetchToken);
        $fetchReq = \Symfony\Component\HttpFoundation\Request::create(
            '/api/contact',
            'POST',
            server: ['CONTENT_TYPE' => 'text/plain;charset=UTF-8'],
            content: json_encode(['_captcha_token' => $fetchToken, '_hp_website' => ''], \JSON_THROW_ON_ERROR),
        );
        self::assertNull($apiVerifier->verifyRequest($fetchReq, 'api_contact'), 'Default fetch() JSON POST with text/plain Content-Type must extract and verify token.');

        $binaryPngReq = \Symfony\Component\HttpFoundation\Request::create(
            '/upload-raw',
            'POST',
            server: ['CONTENT_TYPE' => 'image/png', 'CONTENT_LENGTH' => '100000', 'HTTP_CONTENT_LENGTH' => '100000'],
            content: "\x89PNG\r\n\x1a\n" . str_repeat('A', 70000),
        );
        self::assertNull($hpVerifier->verifyRequest($binaryPngReq, 'upload'), 'Large binary non-JSON upload must not fail closed as unreadable JSON.');

        // PHP max_input_nesting_level key-drop on standard route with application/x-www-form-urlencoded must still enforce JSON honeypot
        $nestedKeyDroppedReq = \Symfony\Component\HttpFoundation\Request::create(
            '/contact',
            'POST',
            parameters: ['"_hp_website":"https://spam.bot"}' => ''],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
            content: '{"x":"' . str_repeat('[a]', 66) . '","_hp_website":"https://spam.bot"}',
        );
        self::assertNotNull($hpVerifier->verifyRequest($nestedKeyDroppedReq, 'contact'), 'form-urlencoded JSON body with max_input_nesting_level key drop must enforce honeypot on standard routes.');

        // Top-level JSON array body with numeric honeypot field ('0') and multipart/form-data JSON stream spoofing on standard routes
        $numericHpVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($hpOnlySettings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
            honeypotField: '0',
        );
        $arrayJsonReq = \Symfony\Component\HttpFoundation\Request::create(
            '/contact',
            'POST',
            server: ['CONTENT_TYPE' => 'text/plain'],
            content: '["https://array-spam.bot"]',
        );
        self::assertNotNull($numericHpVerifier->verifyRequest($arrayJsonReq, 'contact'), 'Top-level JSON array body must enforce numeric honeypot keys.');

        $multipartSpoofReq = \Symfony\Component\HttpFoundation\Request::create(
            '/contact',
            'POST',
            parameters: ['dummy' => '1'],
            server: ['CONTENT_TYPE' => 'multipart/form-data; boundary=---b'],
            content: '{"_hp_website":"https://multipart-spoof.bot"}',
        );
        self::assertNotNull($hpVerifier->verifyRequest($multipartSpoofReq, 'contact'), 'Raw JSON stream under multipart/form-data on standard routes must enforce honeypot.');

        // Real GET carrying JSON body enforces honeypot, while real POST overridden via X-HTTP-Method-Override: GET with JSON body rejects query-string tokens
        $getJsonBotReq = \Symfony\Component\HttpFoundation\Request::create(
            '/search',
            'GET',
            server: ['CONTENT_TYPE' => 'text/plain'],
            content: '{"_hp_website":"https://get-json.bot"}',
        );
        self::assertNotNull($hpVerifier->verifyRequest($getJsonBotReq, 'contact'), 'GET request carrying a JSON body must enforce honeypot.');

        $overrideToken = $this->solveChallenge($altcha->createChallenge(5000, 'api_contact'));
        self::assertNotNull($overrideToken);
        $prevMethodOverride = \Symfony\Component\HttpFoundation\Request::getHttpMethodParameterOverride();
        \Symfony\Component\HttpFoundation\Request::enableHttpMethodParameterOverride();
        try {
            $overriddenPostReq = \Symfony\Component\HttpFoundation\Request::create(
                '/api/contact?_captcha_token=' . rawurlencode($overrideToken),
                'POST',
                server: ['CONTENT_TYPE' => 'text/plain', 'HTTP_X_HTTP_METHOD_OVERRIDE' => 'GET'],
                content: '{"email":"attacker@test.local"}',
            );
            self::assertNotNull($apiVerifier->verifyRequest($overriddenPostReq, 'api_contact'), 'Real POST overridden to GET with a JSON body must not accept _captcha_token from query parameters.');
        } finally {
            $overrideProp = new \ReflectionProperty(\Symfony\Component\HttpFoundation\Request::class, 'httpMethodParameterOverride');
            $overrideProp->setValue(null, $prevMethodOverride);
        }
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
