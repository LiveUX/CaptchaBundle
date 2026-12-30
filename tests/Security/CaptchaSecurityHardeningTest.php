<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\Security;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Controller\AltchaChallengeController;
use LiveUX\CaptchaBundle\DependencyInjection\Configuration;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use LiveUX\CaptchaBundle\Twig\CaptchaExtension;
use LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget;
use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\Forms;
use Symfony\Component\Form\PreloadedExtension;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\OptionsResolver\Exception\InvalidOptionsException;
use Symfony\Component\RateLimiter\CompoundRateLimiterFactory;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\RateLimiter\Storage\StorageInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AccessTokenAuthenticator;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Debug\TraceableAuthenticator;
use Symfony\Component\Security\Http\Authenticator\FormLoginAuthenticator;
use Symfony\Component\Security\Http\Authenticator\JsonLoginAuthenticator;
use Symfony\Component\Security\Http\Authenticator\LoginLinkAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Credentials\PasswordCredentials;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Authenticator\RememberMeAuthenticator;
use Symfony\Component\Security\Http\Authenticator\RemoteUserAuthenticator;
use Symfony\Component\Security\Http\Authenticator\X509Authenticator;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Symfony\Component\Security\Http\HttpUtils;
use Symfony\Contracts\Translation\TranslatorInterface;

final class CaptchaSecurityHardeningTest extends TestCase
{
    public function testAltchaRejectsEmptySecretKey(): void
    {
        $altcha = new AltchaService('   ', new ArrayAdapter(), 600);

        self::assertFalse($altcha->verify('anything'));

        $this->expectException(\LogicException::class);
        $altcha->createChallenge(5000);
    }

    public function testAltchaWithLockFactoryPreventsReplayAndFailsClosedOnCacheSaveError(): void
    {
        $lockFactory = new LockFactory(new InMemoryStore());
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600, lockFactory: $lockFactory);

        $challenge = $altcha->createChallenge(5000);
        $payload = $this->solve($challenge);
        self::assertNotNull($payload);

        self::assertTrue($altcha->verify($payload));
        self::assertFalse($altcha->verify($payload));

        // Concurrent replay while lock is held must fail immediately (non-blocking) without querying cache pool
        $cacheQueries = 0;
        $countingPool = new class($cacheQueries) extends ArrayAdapter {
            public function __construct(
                private int &$queries,
            ) {
                parent::__construct();
            }

            public function getItem(mixed $key): \Symfony\Component\Cache\CacheItem
            {
                ++$this->queries;

                return parent::getItem($key);
            }
        };
        $nonBlockingAltcha = new AltchaService('strong-secret', $countingPool, 600, lockFactory: $lockFactory);
        $concurrentChallenge = $nonBlockingAltcha->createChallenge(5000);
        $concurrentPayload = $this->solve($concurrentChallenge);
        self::assertNotNull($concurrentPayload);
        $heldLock = $lockFactory->createLock('liveux_altcha_lock_' . substr(hash('sha256', $concurrentChallenge['signature']), 0, 45), 5.0);
        self::assertTrue($heldLock->acquire(false));
        try {
            self::assertFalse($nonBlockingAltcha->verify($concurrentPayload), 'Held signature lock must reject concurrent replay immediately.');
            self::assertSame(0, $cacheQueries, 'Non-blocking lock rejection must short-circuit before hitting cache pool.');
        } finally {
            $heldLock->release();
        }
        self::assertTrue($nonBlockingAltcha->verify($concurrentPayload));

        // Fail closed when cache save returns false
        $failingItem = $this->createStub(CacheItemInterface::class);
        $failingItem->method('isHit')->willReturn(false);
        $failingPool = $this->createStub(CacheItemPoolInterface::class);
        $failingPool->method('getItem')->willReturn($failingItem);
        $failingPool->method('save')->willReturn(false);

        $altchaFailingCache = new AltchaService('strong-secret', $failingPool, 600);
        $challenge2 = $altchaFailingCache->createChallenge(5000);
        $payload2 = $this->solve($challenge2);
        self::assertNotNull($payload2);

        self::assertFalse($altchaFailingCache->verify($payload2));
    }

    public function testTurnstileEnforcesTokenLengthHttpStatusAndAllowedHostnames(): void
    {
        $requestCount = 0;
        $httpClient = new MockHttpClient(static function () use (&$requestCount): MockResponse {
            ++$requestCount;

            return match ($requestCount) {
                1 => new MockResponse(json_encode(['success' => true, 'hostname' => 'evil.example'], \JSON_THROW_ON_ERROR)),
                2 => new MockResponse(json_encode(['success' => true, 'hostname' => 'app.example'], \JSON_THROW_ON_ERROR)),
                default => new MockResponse('Server Error', ['http_code' => 502]),
            };
        });

        $turnstile = new TurnstileService(
            httpClient: $httpClient,
            allowedHostnames: ['APP.EXAMPLE'],
        );

        // Oversized token must be rejected without making an outbound HTTP request
        self::assertFalse($turnstile->verify('secret', str_repeat('a', 5000)));
        self::assertSame(0, $requestCount);

        // Mismatched hostname rejected
        self::assertFalse($turnstile->verify('secret', 'token-1'));
        // Matching hostname (case-insensitive) accepted
        self::assertTrue($turnstile->verify('secret', 'token-2'));
        // Non-200 response rejected
        self::assertFalse($turnstile->verify('secret', 'token-3'));
    }

    public function testTurnstileRetriesOnceAfterNetworkErrorWithSameIdempotencyKey(): void
    {
        $bodies = [];
        $responses = [
            new MockResponse('', ['error' => 'Connection timed out']),
            new MockResponse(json_encode(['success' => true], \JSON_THROW_ON_ERROR)),
            new MockResponse('', ['error' => 'Connection timed out']),
            new MockResponse('', ['error' => 'Connection timed out']),
            new MockResponse('{"succ', ['http_code' => 200, 'response_headers' => ['Content-Length: 100']]),
            new MockResponse(json_encode(['success' => true], \JSON_THROW_ON_ERROR)),
            new MockResponse('{broken', ['http_code' => 200]),
        ];
        $httpClient = new MockHttpClient(static function (string $method, string $url, array $options) use (&$bodies, &$responses): MockResponse {
            parse_str(is_string($options['body'] ?? null) ? $options['body'] : '', $parsed);
            $bodies[] = $parsed;

            return array_shift($responses) ?? new MockResponse('', ['http_code' => 500]);
        });
        $turnstile = new TurnstileService(httpClient: $httpClient);

        // A single timeout must not reject a real user: the retry reuses the same idempotency key.
        self::assertTrue($turnstile->verify('secret', 'token-retry'));
        self::assertCount(2, $bodies);
        $firstKey = $bodies[0]['idempotency_key'] ?? null;
        self::assertIsString($firstKey);
        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $firstKey);
        self::assertSame($bodies[0]['idempotency_key'], $bodies[1]['idempotency_key']);

        // Two network errors in a row reject the token after exactly two attempts, with a new key per verify() call.
        self::assertFalse($turnstile->verify('secret', 'token-down'));
        self::assertCount(4, $bodies);
        self::assertNotSame($bodies[0]['idempotency_key'], $bodies[2]['idempotency_key']);

        // Mid-stream transport failure during body read also retries once with the same idempotency key.
        self::assertTrue($turnstile->verify('secret', 'token-mid-stream'));
        self::assertCount(6, $bodies);
        self::assertSame($bodies[4]['idempotency_key'], $bodies[5]['idempotency_key']);

        // Malformed JSON response rejects without throwing or retrying.
        self::assertFalse($turnstile->verify('secret', 'token-bad-json'));
        self::assertCount(7, $bodies);

        // Transient 503 edge error retries once with same idempotency_key, while 400 does not retry
        $responses[] = new MockResponse('Service Unavailable', ['http_code' => 503]);
        $responses[] = new MockResponse(json_encode(['success' => true], \JSON_THROW_ON_ERROR));
        $responses[] = new MockResponse('Bad Request', ['http_code' => 400]);
        self::assertTrue($turnstile->verify('secret', 'token-503-retry'));
        self::assertCount(9, $bodies);
        self::assertSame($bodies[7]['idempotency_key'], $bodies[8]['idempotency_key']);
        self::assertFalse($turnstile->verify('secret', 'token-400-no-retry'));
        self::assertCount(10, $bodies);
    }

    public function testVerifyRequestReadsJsonLoginBodiesSafely(): void
    {
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['api_login'],
                honeypotEnabled: true,
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $jsonRequest = static fn (string $body): Request => Request::create('/api/login', 'POST', server: ['CONTENT_TYPE' => 'application/json'], content: $body);

        // json_login sends a JSON body, so the token must be read from it
        $payload = $this->solve($altcha->createChallenge(5000, 'api_login'));
        self::assertNotNull($payload);
        self::assertNull($verifier->verifyRequest($jsonRequest(json_encode(['username' => 'a', '_captcha_token' => $payload], \JSON_THROW_ON_ERROR)), 'api_login'));

        // A filled honeypot in the JSON body is rejected
        self::assertNotNull($verifier->verifyRequest($jsonRequest('{"_captcha_token":"x","_hp_website":"bot"}'), 'api_login'));

        // Malformed, scalar, and deeply nested JSON must not throw
        self::assertNotNull($verifier->verifyRequest($jsonRequest('{not json'), 'api_login'));
        self::assertNotNull($verifier->verifyRequest($jsonRequest('"just a string"'), 'api_login'));
        self::assertNotNull($verifier->verifyRequest($jsonRequest(str_repeat('[', 40) . str_repeat(']', 40)), 'api_login'));
    }

    public function testVerifyRequestHandlesArrayInjectionAndEmptyStringTurnstileFallback(): void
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
        ]);

        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('strong-secret', new ArrayAdapter()),
            new TurnstileService($httpClient),
        );

        // 1. Array injection on _captcha_token must NOT throw BadRequestException
        $arrayTokenRequest = Request::create('/login', 'POST', [
            '_captcha_token' => ['injected'],
            '_hp_website' => '',
        ]);
        self::assertNotNull($verifier->verifyRequest($arrayTokenRequest, 'login'));

        // 2. Array injection on _hp_website must trigger honeypot rejection without throwing
        $arrayHoneypotRequest = Request::create('/login', 'POST', [
            '_captcha_token' => 'token',
            '_hp_website' => ['bot-value'],
        ]);
        self::assertNotNull($verifier->verifyRequest($arrayHoneypotRequest, 'login'));

        // 3. Empty string _captcha_token must fall back to cf-turnstile-response
        $fallbackRequest = Request::create('/login', 'POST', [
            '_captcha_token' => '',
            'cf-turnstile-response' => 'real-turnstile-token',
            '_hp_website' => '',
        ]);
        self::assertNull($verifier->verifyRequest($fallbackRequest, 'login'));
    }

    public function testCrossFormAltchaReplayIsBlockedCryptographically(): void
    {
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $challenge = $altcha->createChallenge(5000, 'newsletter');
        $payload = $this->solve($challenge);
        self::assertNotNull($payload);

        // Cannot verify without scope or under a different form code (e.g. panel_login)
        self::assertFalse($altcha->verify($payload));
        self::assertFalse($altcha->verify($payload, 'panel_login'));
        // Still valid for its bound form code (failed wrong-scope attempts must not consume signature)
        self::assertTrue($altcha->verify($payload, 'newsletter'));
        // Single-use replay still blocked
        self::assertFalse($altcha->verify($payload, 'newsletter'));

        // Unscoped challenge must NOT be accepted for a scoped form (blocks scope downgrade bypass)
        $unscopedChallenge = $altcha->createChallenge(5000);
        $unscopedPayload = $this->solve($unscopedChallenge);
        self::assertNotNull($unscopedPayload);
        self::assertFalse($altcha->verify($unscopedPayload, 'panel_login'));
        self::assertTrue($altcha->verify($unscopedPayload));
    }

    public function testChallengeEndpointRejectsRequestsWhenAltchaNotActive(): void
    {
        $settings = new CaptchaSettings(provider: CaptchaProvider::DISABLED);
        $controller = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter()),
            new StaticCaptchaSettingsProvider($settings),
        );

        $response = $controller(Request::create('/_captcha/altcha-challenge', 'GET'));
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('noindex, nofollow', $response->headers->get('X-Robots-Tag'));
        self::assertSame('0', $response->headers->get('Expires'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function testChallengeEndpointRejectsUnenabledFormAndChecksRateLimitBeforeSettingsProvider(): void
    {
        $settingsCalls = 0;
        $countingProvider = new class($settingsCalls) implements CaptchaSettingsProviderInterface {
            public function __construct(
                private int &$calls,
            ) {
            }

            public function getSettings(): CaptchaSettings
            {
                ++$this->calls;

                return new CaptchaSettings(
                    provider: CaptchaProvider::ALTCHA,
                    enabledForms: ['login'],
                );
            }

            public function clearCache(): void
            {
            }
        };

        $limiter = new RateLimiterFactory([
            'id' => 'test_captcha_flood',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());

        $controller = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter()),
            $countingProvider,
            $limiter,
        );

        // 1st request: allowed by limiter, rejected as 403 because ?form=unknown is not enabled
        $res1 = $controller(Request::create('/_captcha/altcha-challenge?form=unknown', 'GET'));
        self::assertSame(403, $res1->getStatusCode());
        self::assertSame(1, $settingsCalls);

        // 2nd request: blocked by rate limiter with 429 + Retry-After WITHOUT calling settingsProvider again!
        $res2 = $controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET'));
        self::assertSame(429, $res2->getStatusCode());
        self::assertNotNull($res2->headers->get('Retry-After'));
        self::assertSame(1, $settingsCalls, 'Rate-limited requests must not query the settings provider.');

        // symfony/rate-limiter 7.3+ builds `policy: compound` limiters as CompoundRateLimiterFactory, which is not a RateLimiterFactory.
        if (class_exists(CompoundRateLimiterFactory::class)) {
            $compoundController = new AltchaChallengeController(
                new AltchaService('strong-secret', new ArrayAdapter()),
                $countingProvider,
                new CompoundRateLimiterFactory([
                    new RateLimiterFactory(['id' => 'test_compound_a', 'policy' => 'fixed_window', 'limit' => 1, 'interval' => '1 minute'], new InMemoryStorage()),
                    new RateLimiterFactory(['id' => 'test_compound_b', 'policy' => 'fixed_window', 'limit' => 5, 'interval' => '1 hour'], new InMemoryStorage()),
                ]),
            );
            self::assertSame(200, $compoundController(Request::create('/_captcha/altcha-challenge?form=login', 'GET'))->getStatusCode());
            self::assertSame(429, $compoundController(Request::create('/_captcha/altcha-challenge?form=login', 'GET'))->getStatusCode());
        }
    }

    public function testConfigurationRejectsIdenticalTokenAndHoneypotFields(): void
    {
        $processor = new Processor();
        $configuration = new Configuration();

        $this->expectException(InvalidConfigurationException::class);
        $processor->processConfiguration($configuration, [[
            'token_field' => '_same_field',
            'honeypot_field' => '_same_field',
        ]]);
    }

    public function testCaptchaTypeRejectsInvalidModeOption(): void
    {
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings()),
            new AltchaService('strong-secret', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
        );
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, new RequestStack())], []))
            ->getFormFactory();

        $this->expectException(InvalidOptionsException::class);
        $factory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['mode' => 'invalid_mode'])
            ->getForm();
    }

    public function testTurnstileOmitsInvalidRemoteIpAndRecorderCapsEntries(): void
    {
        $capturedBodies = [];
        $httpClient = new MockHttpClient(static function (string $method, string $url, array $options) use (&$capturedBodies): MockResponse {
            $capturedBodies[] = $options['body'] ?? '';

            return new MockResponse(json_encode(['success' => true], \JSON_THROW_ON_ERROR));
        });

        $turnstile = new TurnstileService($httpClient);
        self::assertTrue($turnstile->verify('secret', 'tok-1', "127.0.0.1\r\nInjected: yes"));
        self::assertTrue($turnstile->verify('secret', 'tok-2', '203.0.113.10'));

        self::assertIsString($capturedBodies[0]);
        self::assertIsString($capturedBodies[1]);
        self::assertStringNotContainsString('remoteip', $capturedBodies[0]);
        self::assertStringContainsString('remoteip=203.0.113.10', $capturedBodies[1]);

        $recorder = new CaptchaProfilerRecorder();
        for ($i = 0; $i < 150; ++$i) {
            $recorder->recordVerification('login', 'altcha', true, 'verified', 1.0);
        }
        self::assertCount(100, $recorder->getVerifications());

        $settings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login']);
        self::assertTrue($settings->isFormEnabled('  login  '));
        self::assertFalse($settings->isFormEnabled('   '));
    }

    public function testChallengeEndpointRejectsEmptyEnabledFormsAndDisabledCaptchaTypeSkipsValidation(): void
    {
        $emptyFormsSettings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: [],
        );
        $controller = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter()),
            new StaticCaptchaSettingsProvider($emptyFormsSettings),
        );

        $response = $controller(Request::create('/_captcha/altcha-challenge', 'GET'));
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('no-cache', $response->headers->get('Pragma'));

        $activeSettings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: ['contact'],
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($activeSettings),
            new AltchaService('strong-secret', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $requestStack->push(Request::create('/contact', 'POST', ['_captcha_token' => '']));

        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack)], []))
            ->getFormFactory();

        $form = $factory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'disabled' => true])
            ->getForm();
        $form->submit([]);

        self::assertTrue($form->isValid());
    }

    public function testChallengeEndpointRequiresValidEnabledFormScope(): void
    {
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['login'],
        );
        $controller = new AltchaChallengeController($altcha, new StaticCaptchaSettingsProvider($settings));

        // Missing ?form=, array injection, and oversized form code must all return 403
        self::assertSame(403, $controller(Request::create('/_captcha/altcha-challenge', 'GET'))->getStatusCode());
        self::assertSame(403, $controller(Request::create('/_captcha/altcha-challenge?form[]=login', 'GET'))->getStatusCode());
        self::assertSame(403, $controller(Request::create('/_captcha/altcha-challenge?form=' . str_repeat('a', 65), 'GET'))->getStatusCode());

        // Valid enabled ?form=login returns 200 with a scoped challenge bound strictly to "login"
        $okResponse = $controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET'));
        self::assertSame(200, $okResponse->getStatusCode());
        self::assertSame('nosniff', $okResponse->headers->get('X-Content-Type-Options'));

        // Empty APP_SECRET returns 503 Service Unavailable cleanly instead of crashing
        $brokenController = new AltchaChallengeController(
            new AltchaService('', new ArrayAdapter(), 600),
            new StaticCaptchaSettingsProvider($settings),
        );
        self::assertSame(503, $brokenController(Request::create('/_captcha/altcha-challenge?form=login', 'GET'))->getStatusCode());

        /** @var array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string} $data */
        $data = json_decode((string) $okResponse->getContent(), true, 16, \JSON_THROW_ON_ERROR);
        self::assertStringContainsString('&s=1', $data['salt']);

        $payload = $this->solve($data);
        self::assertNotNull($payload);
        self::assertFalse($altcha->verify($payload, 'other_form'));
        self::assertTrue($altcha->verify($payload, 'login'));
    }

    public function testAltchaFailsClosedWhenCacheBackendThrowsException(): void
    {
        $throwingPool = $this->createStub(CacheItemPoolInterface::class);
        $throwingPool->method('getItem')->willThrowException(new \RuntimeException('Redis connection lost'));

        $altcha = new AltchaService('strong-secret', $throwingPool, 600);
        $challenge = $altcha->createChallenge(5000, 'login');
        $payload = $this->solve($challenge);
        self::assertNotNull($payload);

        self::assertFalse($altcha->verify($payload, 'login'));
    }

    public function testCaptchaTypeRejectsBlankFormCodeAndHandlesNumericHoneypot(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::DISABLED,
            enabledForms: ['contact'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('strong-secret', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
        );

        // Numeric scalar honeypot value must trigger rejection
        $numericHoneypotReq = Request::create('/contact', 'POST', ['_hp_website' => 12345]);
        self::assertNotNull($verifier->verifyRequest($numericHoneypotReq, 'contact'));

        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, new RequestStack())], []))
            ->getFormFactory();

        $this->expectException(InvalidOptionsException::class);
        $factory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => '   '])
            ->getForm();
    }

    public function testTurnstileEnforcesMaxDurationNoRedirectsAndActionMatching(): void
    {
        $capturedOptions = [];
        $call = 0;
        $httpClient = new MockHttpClient(static function (string $method, string $url, array $options) use (&$capturedOptions, &$call): MockResponse {
            $capturedOptions[] = $options;
            ++$call;

            return match ($call) {
                1 => new MockResponse(json_encode(['success' => true, 'action' => 'newsletter'], \JSON_THROW_ON_ERROR)),
                2 => new MockResponse(json_encode(['success' => true, 'action' => 'login'], \JSON_THROW_ON_ERROR)),
                default => new MockResponse(json_encode(['success' => true], \JSON_THROW_ON_ERROR)),
            };
        });

        $turnstile = new TurnstileService(httpClient: $httpClient, timeout: 4.0, enforceAction: false);

        // Mismatched returned action must be rejected even when enforceAction is false
        self::assertFalse($turnstile->verify('secret', 'tok-1', null, 'login'));
        // Matching action passes
        self::assertTrue($turnstile->verify('secret', 'tok-2', null, 'login'));
        // Omitted action passes when enforceAction is false (test-key compatibility)
        self::assertTrue($turnstile->verify('secret', 'tok-3', null, 'login'));

        self::assertSame(0, $capturedOptions[0]['max_redirects'] ?? null);
        self::assertSame(4.0, $capturedOptions[0]['max_duration'] ?? null);

        // Strict enforceAction rejects responses that omit action
        $strictTurnstile = new TurnstileService(httpClient: $httpClient, enforceAction: true);
        self::assertFalse($strictTurnstile->verify('secret', 'tok-4', null, 'login'));
    }

    public function testLoginSubscriberSupportsPathMatchingSkipsRememberMeAndWidgetMemoizesSettings(): void
    {
        $calls = 0;
        $provider = new class($calls) implements CaptchaSettingsProviderInterface {
            public function __construct(
                private int &$calls,
            ) {
            }

            public function getSettings(): CaptchaSettings
            {
                ++$this->calls;

                return new CaptchaSettings(
                    provider: CaptchaProvider::ALTCHA,
                    enabledForms: ['  login  '],
                );
            }

            public function clearCache(): void
            {
            }
        };

        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $widget = new CaptchaWidget($provider, $altcha);
        $widget->form = 'login';

        // Multiple reads during a single widget render must query settingsProvider only once
        self::assertTrue($widget->isCaptchaEnabled());
        self::assertSame(CaptchaProvider::ALTCHA, $widget->getProvider());
        self::assertTrue($widget->isHoneypotEnabled());
        $widget->renderHoneypot = false;
        self::assertFalse($widget->isHoneypotEnabled());
        $widget->renderHoneypot = true;
        $widget->liveModel = '  captchaToken  ';
        self::assertSame('captchaToken', $widget->getResolvedLiveModel());
        self::assertFalse($widget->isHoneypotEnabled(), 'LiveComponent mode without honeypotLiveModel must omit unbound honeypot input');
        $widget->honeypotLiveModel = '  honeypot  ';
        self::assertSame('honeypot', $widget->getResolvedHoneypotLiveModel());
        self::assertTrue($widget->isHoneypotEnabled(), 'LiveComponent mode with honeypotLiveModel must render bound honeypot input');
        $widget->liveModel = '   ';
        $widget->honeypotLiveModel = '   ';
        self::assertNull($widget->getResolvedLiveModel());
        self::assertNull($widget->getResolvedHoneypotLiveModel());
        self::assertTrue($widget->isHoneypotEnabled());
        self::assertNotNull($widget->getInlineChallengeJson());
        self::assertSame(1, $calls);

        $verifier = new CaptchaVerifier($provider, $altcha, new TurnstileService(new MockHttpClient()));
        $requestStack = new RequestStack();
        $request = Request::create('/login_check', 'POST', ['_captcha_token' => '']);
        $requestStack->push($request);

        $subscriber = new LoginCaptchaSubscriber($verifier, $requestStack, ['/login_check' => 'login']);
        $passport = new SelfValidatingPassport(new UserBadge('user@example.com'));

        // RememberMeAuthenticator re-auth must NOT be blocked by CAPTCHA (constructor differs between Symfony 6.4 and 7+/8+)
        $rememberMe = (new \ReflectionClass(RememberMeAuthenticator::class))->newInstanceWithoutConstructor();
        $subscriber->onCheckPassport(new CheckPassportEvent($rememberMe, $passport));

        // Form authenticator on path /auth/login_check without _route attribute MUST enforce CAPTCHA (including URL-encoded / double-slash / trailing-slash bypass attempts)
        $subscriberPath = new LoginCaptchaSubscriber($verifier, $requestStack, ['/auth/login_check' => 'login']);
        $formAuth = $this->createStub(AuthenticatorInterface::class);
        $encodedRequest = Request::create('/auth//%6cogin_check/', 'POST', ['_captcha_token' => '']);
        $requestStack->pop();
        $requestStack->push($encodedRequest);

        $this->expectException(CustomUserMessageAuthenticationException::class);
        $subscriberPath->onCheckPassport(new CheckPassportEvent($formAuth, $passport));
    }

    public function testWidgetTemplateHidesHoneypotWithoutStylesheetAndHasNoInlineStyles(): void
    {
        $widget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings()),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
        );
        self::assertSame('_captcha_token', $widget->getTokenInputName());
        $widget->tokenName = '  contact[captcha] ';
        self::assertSame('contact[captcha]', $widget->getTokenInputName());
        $widget->tokenName = '   ';
        self::assertSame('_captcha_token', $widget->getTokenInputName());
        self::assertNull($widget->getResetNonce());
        $widget->resetToken = true;
        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/', (string) $widget->getResetNonce());
        self::assertNotSame($widget->getResetNonce(), $widget->getResetNonce(), 'Each render needs a new nonce so Stimulus sees a change');
        $template = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/components/captcha_widget.html.twig');

        // captcha.css is optional and may load late, so the honeypot must be hidden by HTML alone.
        self::assertMatchesRegularExpression('/<div[^>]*\bhidden\b[^>]*class="liveux-captcha__honeypot"/', $template);
        // Inline style attributes are blocked by a strict style-src CSP.
        self::assertStringNotContainsString('style="', $template);
    }

    public function testWidgetInlineChallengeDegradesGracefullyWithoutSecretOrOnOversizedForm(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['*'],
        );
        $provider = new StaticCaptchaSettingsProvider($settings);

        // Empty secret must not throw an uncaught LogicException during Twig template rendering.
        $emptySecretAltcha = new AltchaService('', new ArrayAdapter(), 600);
        $widget = new CaptchaWidget($provider, $emptySecretAltcha);
        $widget->form = 'login';
        self::assertNull($widget->getInlineChallengeJson());

        // Oversized form code (> 64 chars) must also degrade cleanly to null.
        $validAltcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $oversizedWidget = new CaptchaWidget($provider, $validAltcha);
        $oversizedWidget->form = str_repeat('a', 65);
        self::assertNull($oversizedWidget->getInlineChallengeJson());
        self::assertMatchesRegularExpression('/^liveux_hp_a{32}_[0-9a-f]{8}\z/', $oversizedWidget->getHoneypotInputId());

        $symbolWidget = new CaptchaWidget($provider, $validAltcha);
        $symbolWidget->form = '$$$';
        self::assertMatchesRegularExpression('/^liveux_hp_form_[0-9a-f]{8}\z/', $symbolWidget->getHoneypotInputId());
    }

    public function testAltchaSaltTerminatesWithDelimiterAndRejectsBoundarySplitExpiryForgery(): void
    {
        $clock = new \Symfony\Component\Clock\MockClock('2026-06-01T12:00:00+00:00');
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600, clock: $clock);

        $unscoped = $altcha->createChallenge(5000);
        $scoped = $altcha->createChallenge(5000, 'login');

        self::assertStringEndsWith('&', $unscoped['salt']);
        self::assertStringEndsWith('&s=1&', $scoped['salt']);

        $validPayload = $this->solve($unscoped);
        self::assertNotNull($validPayload);
        /** @var array{algorithm: string, challenge: string, number: int, salt: string, signature: string} $decoded */
        $decoded = json_decode((string) base64_decode($validPayload, true), true, 8, \JSON_THROW_ON_ERROR);
        $numStr = (string) $decoded['number'];
        self::assertGreaterThanOrEqual(3, strlen($numStr));

        // Attempt to forge an extended expiry by moving leading digits of number into salt (preimage stays identical).
        // Split before the final single digit so casting the remainder to int never strips a leading zero.
        $forgedSalt = $decoded['salt'] . substr($numStr, 0, -1);
        $forgedNumber = (int) substr($numStr, -1);
        $forgedPayload = base64_encode(json_encode([
            'algorithm' => $decoded['algorithm'],
            'challenge' => $decoded['challenge'],
            'number' => $forgedNumber,
            'salt' => $forgedSalt,
            'signature' => $decoded['signature'],
        ], \JSON_THROW_ON_ERROR));

        self::assertSame(
            hash('sha256', $decoded['salt'] . $decoded['number']),
            hash('sha256', $forgedSalt . $forgedNumber),
        );
        self::assertFalse($altcha->verify($forgedPayload));

        // Legacy salt without trailing "&" must also be rejected even if preimage matches.
        $legacyExpires = $clock->now()->getTimestamp() + 600;
        $legacySalt = bin2hex(random_bytes(12)) . '?expires=' . $legacyExpires;
        $legacyChallenge = hash('sha256', $legacySalt . '1234');
        $derivedKey = hash_hkdf('sha256', 'strong-secret', 32, 'liveux_captcha_altcha_hmac_v1');
        $legacySig = hash_hmac('sha256', $legacyChallenge, $derivedKey);
        $legacyForged = base64_encode(json_encode([
            'algorithm' => 'SHA-256',
            'challenge' => $legacyChallenge,
            'number' => 34,
            'salt' => $legacySalt . '12',
            'signature' => $legacySig,
        ], \JSON_THROW_ON_ERROR));
        self::assertFalse($altcha->verify($legacyForged));

        // Controller must reject invalid scope characters even when wildcard enabled_forms=['*'] is configured.
        $wildcardSettings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['*'],
        );
        $controller = new AltchaChallengeController($altcha, new StaticCaptchaSettingsProvider($wildcardSettings));
        self::assertSame(403, $controller(Request::create('/_captcha/altcha-challenge?form=login|evil', 'GET'))->getStatusCode());
        self::assertSame(403, $controller(Request::create('/_captcha/altcha-challenge?form=' . rawurlencode("login\0evil"), 'GET'))->getStatusCode());
        self::assertSame(200, $controller(Request::create('/_captcha/altcha-challenge?form=app.contact-1:v2', 'GET'))->getStatusCode());
    }

    public function testConfigurationAndCaptchaTypeRejectInvalidFormCodes(): void
    {
        $processor = new Processor();
        $config = new Configuration();

        // Wildcard "*" and standard form code characters remain valid.
        $valid = $processor->processConfiguration($config, [[
            'enabled_forms' => ['*', 'app.contact-1:v2'],
            'login_routes' => ['app_login' => 'user_login'],
        ]]);
        self::assertSame(['*', 'app.contact-1:v2'], $valid['enabled_forms']);

        try {
            $processor->processConfiguration($config, [[
                'enabled_forms' => ['bad|form'],
            ]]);
            self::fail('Expected InvalidConfigurationException for invalid enabled_forms entry.');
        } catch (InvalidConfigurationException) {
            $this->addToAssertionCount(1);
        }

        try {
            $processor->processConfiguration($config, [[
                'login_routes' => ['app_login' => 'has space'],
            ]]);
            self::fail('Expected InvalidConfigurationException for invalid login_routes form code.');
        } catch (InvalidConfigurationException) {
            $this->addToAssertionCount(1);
        }

        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings()),
            new AltchaService('secret', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
        );
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, new RequestStack())], []))
            ->getFormFactory();

        $this->expectException(InvalidOptionsException::class);
        $factory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'bad|code'])
            ->getForm();
    }

    public function testLoginCaptchaSubscriberProtectsLocalizedAndCanonicalRoutes(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['login'],
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $subscriber = new LoginCaptchaSubscriber($verifier, $requestStack, ['app_login' => 'login']);
        $auth = $this->createStub(AuthenticatorInterface::class);
        $passport = new SelfValidatingPassport(new UserBadge('user@example.com'));

        // Symfony localized route "app_login.tr" must match "app_login" in login_routes.
        $localizedRequest = Request::create('/giris', 'POST', ['_captcha_token' => '']);
        $localizedRequest->setLocale('tr');
        $localizedRequest->attributes->set('_route', 'app_login.tr');
        $requestStack->push($localizedRequest);

        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Expected CustomUserMessageAuthenticationException for localized login route.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $requestStack->pop();
        }

        // Canonical route fallback must also match "app_login".
        $canonicalRequest = Request::create('/auth/sign-in', 'POST', ['_captcha_token' => '']);
        $canonicalRequest->attributes->set('_route', 'custom_alias');
        $canonicalRequest->attributes->set('_canonical_route', 'app_login');
        $requestStack->push($canonicalRequest);

        $this->expectException(CustomUserMessageAuthenticationException::class);
        $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
    }

    public function testAltchaReplayCacheKeyStaysWithinPsr6GuaranteedLengthLimit(): void
    {
        $pool = new ArrayAdapter();
        $altcha = new AltchaService('strong-secret', $pool, 600);
        $payload = $this->solve($altcha->createChallenge(5000, 'login'));
        self::assertNotNull($payload);
        self::assertTrue($altcha->verify($payload, 'login'));

        $values = $pool->getValues();
        self::assertCount(1, $values);
        $cacheKey = (string) array_key_first($values);
        self::assertLessThanOrEqual(64, strlen($cacheKey));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_.-]{1,64}\z/', $cacheKey);
    }

    public function testConfigurationRejectsTurnstileFieldAsHoneypotAndEndpointHandlesProviderError(): void
    {
        $processor = new Processor();
        $configuration = new Configuration();

        foreach (['cf-turnstile-response', 'CF-TURNSTILE-RESPONSE'] as $reservedField) {
            try {
                $processor->processConfiguration($configuration, [[
                    'honeypot_field' => $reservedField,
                ]]);
                self::fail('Expected InvalidConfigurationException when honeypot_field collides with cf-turnstile-response.');
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
        }

        $brokenProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException('Doctrine connection lost');
            }

            public function clearCache(): void
            {
            }
        };

        $controller = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            $brokenProvider,
        );
        $response = $controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET'));
        self::assertSame(503, $response->getStatusCode());
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function testVerifierFailsClosedWhileTwigDegradesCleanlyOnSettingsErrorAndAltchaValidatesScope(): void
    {
        $brokenProvider = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException('Settings database offline');
            }

            public function clearCache(): void
            {
            }
        };

        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600, hmacNamespace: '   ');
        $recorder = new CaptchaProfilerRecorder();
        $verifier = new CaptchaVerifier(
            $brokenProvider,
            $altcha,
            new TurnstileService(new MockHttpClient()),
            profilerRecorder: $recorder,
        );

        // Security verifier must fail closed on settings outage so DB errors never bypass CAPTCHA
        self::assertTrue($verifier->isRequiredForForm('login'));
        $error = $verifier->verify('any-token', 'login');
        self::assertNotNull($error);
        self::assertSame('settings_error', $recorder->getVerifications()[0]['reason'] ?? null);

        // Twig component and Twig extension must degrade cleanly on GET renders without HTTP 500
        $widget = new CaptchaWidget($brokenProvider, $altcha);
        $widget->form = 'login';
        self::assertFalse($widget->isCaptchaEnabled());
        self::assertSame(CaptchaProvider::DISABLED, $widget->getProvider());

        $twigExt = new CaptchaExtension($brokenProvider);
        self::assertFalse($twigExt->isCaptchaEnabled('login'));
        self::assertSame('disabled', $twigExt->getEffectiveProvider());

        // AltchaService must enforce scope grammar and 200k max number at the cryptographic layer
        self::assertFalse($altcha->verify('anything', 'bad|scope'));

        $validChallenge = $altcha->createChallenge(5000, 'login');
        $overMaxPayload = base64_encode(json_encode([
            'algorithm' => 'SHA-256',
            'challenge' => $validChallenge['challenge'],
            'number' => 250_000,
            'salt' => $validChallenge['salt'],
            'signature' => $validChallenge['signature'],
        ], \JSON_THROW_ON_ERROR));
        self::assertFalse($altcha->verify($overMaxPayload, 'login'));

        $this->expectException(\InvalidArgumentException::class);
        $altcha->createChallenge(5000, 'bad|scope');
    }

    public function testOversizedJsonContentLengthPlusJsonMediaTypesTurnstileSizeCapAndLimiterOutage(): void
    {
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['api_login'],
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );

        // 1. Oversized Content-Length header rejects before buffering body
        $validPayload = $this->solve($altcha->createChallenge(5000, 'api_login'));
        self::assertNotNull($validPayload);
        $oversizedHeaderReq = Request::create(
            '/api/login',
            'POST',
            server: [
                'CONTENT_TYPE' => 'application/json',
                'CONTENT_LENGTH' => '100000',
            ],
            content: json_encode(['_captcha_token' => $validPayload], \JSON_THROW_ON_ERROR),
        );
        self::assertNotNull($verifier->verifyRequest($oversizedHeaderReq, 'api_login'));

        // 2. RFC 6839 +json media types (e.g. application/merge-patch+json) are parsed cleanly
        $mergePatchReq = Request::create(
            '/api/login',
            'PATCH',
            server: ['CONTENT_TYPE' => 'application/merge-patch+json'],
            content: json_encode(['_captcha_token' => $validPayload], \JSON_THROW_ON_ERROR),
        );
        self::assertNull($verifier->verifyRequest($mergePatchReq, 'api_login'));

        // 3. TurnstileService aborts oversized (>16 KB) 200 OK responses in a single attempt without retrying
        $turnstileCalls = 0;
        $giantHttpClient = new MockHttpClient(static function () use (&$turnstileCalls): MockResponse {
            ++$turnstileCalls;

            return new MockResponse(str_repeat('A', 20_000), ['http_code' => 200]);
        });
        $turnstile = new TurnstileService(httpClient: $giantHttpClient);
        self::assertFalse($turnstile->verify('secret', 'tok-giant'));
        self::assertSame(1, $turnstileCalls, 'Oversized Turnstile response must abort immediately without retrying.');

        // 4. AltchaChallengeController fails closed with 503 + security headers when rate-limiter storage throws
        $throwingStorage = $this->createStub(StorageInterface::class);
        $throwingStorage->method('fetch')->willThrowException(new \RuntimeException('Redis timeout'));
        $brokenLimiter = new RateLimiterFactory([
            'id' => 'broken_captcha_limiter',
            'policy' => 'fixed_window',
            'limit' => 5,
            'interval' => '1 minute',
        ], $throwingStorage);

        $controller = new AltchaChallengeController(
            $altcha,
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $brokenLimiter,
        );
        $res = $controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET'));
        self::assertSame(503, $res->getStatusCode());
        self::assertSame('nosniff', $res->headers->get('X-Content-Type-Options'));
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        // 5. Chunked JSON stream without Content-Length stops reading at 64 KB + 1 bytes
        $chunkedStream = fopen('php://temp', 'r+');
        self::assertIsResource($chunkedStream);
        fwrite($chunkedStream, '{"pad":"' . str_repeat('x', 80_000) . '"}');
        rewind($chunkedStream);
        $chunkedReq = Request::create(
            '/api/login',
            'POST',
            server: ['CONTENT_TYPE' => 'application/json'],
            content: $chunkedStream,
        );
        self::assertNotNull($verifier->verifyRequest($chunkedReq, 'api_login'));
        self::assertLessThanOrEqual(65537, ftell($chunkedStream));
        fclose($chunkedStream);

        // 6. LoginCaptchaSubscriber blocks dot-segment path traversal and honors _locale when getLocale() differs
        $loginVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $stack = new RequestStack();
        $pathSub = new LoginCaptchaSubscriber($loginVerifier, $stack, ['/auth/login_check' => 'login', 'app_login' => 'login']);
        $auth = $this->createStub(AuthenticatorInterface::class);
        $passport = new SelfValidatingPassport(new UserBadge('user@example.com'));

        foreach (['/auth/%2e/login_check', '/public/../auth/login_check'] as $traversalPath) {
            $req = Request::create($traversalPath, 'POST', ['_captcha_token' => '']);
            $stack->push($req);
            try {
                $pathSub->onCheckPassport(new CheckPassportEvent($auth, $passport));
                self::fail('Expected CustomUserMessageAuthenticationException for traversal path: ' . $traversalPath);
            } catch (CustomUserMessageAuthenticationException) {
                $this->addToAssertionCount(1);
            } finally {
                $stack->pop();
            }
        }

        $mutatedLocaleReq = Request::create('/tr/giris', 'POST', ['_captcha_token' => '']);
        $mutatedLocaleReq->setLocale('en');
        $mutatedLocaleReq->attributes->set('_locale', 'tr');
        $mutatedLocaleReq->attributes->set('_route', 'app_login.tr');
        $stack->push($mutatedLocaleReq);
        $this->expectException(CustomUserMessageAuthenticationException::class);
        $pathSub->onCheckPassport(new CheckPassportEvent($auth, $passport));
    }

    public function testHyphenatedLoginRoutesAllowedHostnamesRegionLocaleAndHttpUtilsFallback(): void
    {
        $processor = new Processor();
        $configuration = new Configuration();

        // 1. Hyphenated login_routes keys (both route names and URL paths) must NOT be rewritten to underscores
        $processed = $processor->processConfiguration($configuration, [[
            'login_routes' => [
                'admin-login' => 'admin_login',
                '/auth/sign-in' => 'user_login',
            ],
            'turnstile' => [
                'allowed_hostnames' => ['example.com', 'sub.example.com.'],
            ],
        ]]);
        self::assertSame([
            'admin-login' => 'admin_login',
            '/auth/sign-in' => 'user_login',
        ], $processed['login_routes']);

        // 2. allowed_hostnames must reject URLs with scheme, port, or path to prevent accidental production lockouts
        foreach (['https://example.com', 'example.com:8443', 'example.com/login'] as $badHost) {
            try {
                $processor->processConfiguration($configuration, [[
                    'turnstile' => ['allowed_hostnames' => [$badHost]],
                ]]);
                self::fail('Expected InvalidConfigurationException for invalid allowed_hostnames entry: ' . $badHost);
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
        }

        // 3. TurnstileService normalizes trailing FQDN dots on allowed_hostnames and siteverify responses
        $fqdnTurnstile = new TurnstileService(
            httpClient: new MockHttpClient([
                new MockResponse(json_encode(['success' => true, 'hostname' => 'app.example.'], \JSON_THROW_ON_ERROR)),
            ]),
            allowedHostnames: ['APP.EXAMPLE.'],
        );
        self::assertTrue($fqdnTurnstile->verify('secret', 'tok-fqdn'));

        // 4. LoginCaptchaSubscriber supports region-qualified locale (tr_TR -> app_login.tr), %5c backslashes, and HttpUtils fallback
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        $routes = new RouteCollection();
        $routes->add('app-login', new Route('/auth/sign-in'));
        $httpUtils = new HttpUtils(urlMatcher: new UrlMatcher($routes, new RequestContext()));

        $stack = new RequestStack();
        $subscriber = new LoginCaptchaSubscriber(
            $verifier,
            $stack,
            ['app_login' => 'login', 'app-login' => 'login', '/auth/login_check' => 'login'],
            httpUtils: $httpUtils,
        );
        $auth = $this->createStub(AuthenticatorInterface::class);
        $passport = new SelfValidatingPassport(new UserBadge('user@example.com'));

        // Region-qualified tr_TR matches app_login.tr
        $regionReq = Request::create('/giris', 'POST', ['_captcha_token' => '']);
        $regionReq->setLocale('tr_TR');
        $regionReq->attributes->set('_route', 'app_login.tr');
        $stack->push($regionReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Expected exception for region-qualified localized route.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // Encoded backslash %5c normalizes to /auth/login_check
        $backslashReq = Request::create('/auth%5clogin_check', 'POST', ['_captcha_token' => '']);
        $stack->push($backslashReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Expected exception for backslash-encoded login path.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // Request without pre-populated _route attribute still matches hyphenated route via HttpUtils
        $unroutedReq = Request::create('/auth/sign-in', 'POST', ['_captcha_token' => '']);
        $stack->push($unroutedReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Expected exception for unrouted request matched via HttpUtils.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // 5. CaptchaSettings normalizes dirty DB values and clamps out-of-range difficulty
        $lowSettings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: -100,
            enabledForms: ['k1' => '  login  ', 'k2' => '', 'k3' => 'login', 'k4' => 42],
        );
        self::assertSame(5000, $lowSettings->altchaDifficulty);
        self::assertSame(['login'], $lowSettings->enabledForms);
        self::assertTrue($lowSettings->isFormEnabled('login'));

        $highSettings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, altchaDifficulty: 999_999);
        self::assertSame(200_000, $highSettings->altchaDifficulty);

        // 6. CaptchaWidget::getChallengeUrl() rejects invalid form characters without generating 403 URLs
        $urlGen = $this->createStub(UrlGeneratorInterface::class);
        $urlGen->method('generate')->willReturn('/_captcha/altcha-challenge?form=login');
        $urlWidget = new CaptchaWidget(new StaticCaptchaSettingsProvider($lowSettings), new AltchaService('secret', new ArrayAdapter()), $urlGen);
        $urlWidget->form = 'bad|form';
        self::assertNull($urlWidget->getChallengeUrl());
        $urlWidget->form = 'login';
        self::assertSame('/_captcha/altcha-challenge?form=login', $urlWidget->getChallengeUrl());

        // 7. CaptchaVerifier rejects malformed/negative/smuggled/overflow Content-Length headers on JSON requests (RFC 9110)
        $jsonAltcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $jsonToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($jsonToken);
        $jsonBody = json_encode(['_captcha_token' => $jsonToken], \JSON_THROW_ON_ERROR);
        $jsonVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $jsonAltcha,
            new TurnstileService(new MockHttpClient()),
        );
        foreach (['-10', '12, 12', '1e4', '+100', '99999999999999999999999'] as $badContentLength) {
            $badJsonReq = Request::create('/api/login', 'POST', server: [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_CONTENT_LENGTH' => $badContentLength,
            ], content: $jsonBody);
            self::assertNotNull($jsonVerifier->verifyRequest($badJsonReq, 'login'), 'Malformed Content-Length must reject JSON body: ' . $badContentLength);
        }
        $zeroPaddedReq = Request::create('/api/login', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_CONTENT_LENGTH' => '00' . strlen($jsonBody),
        ], content: $jsonBody);
        self::assertNull($jsonVerifier->verifyRequest($zeroPaddedReq, 'login'));

        // 8. Configuration rejects wildcard Turnstile allowed_hostnames and blank altcha.hmac_namespace
        try {
            $processor->processConfiguration($configuration, [[
                'turnstile' => ['allowed_hostnames' => ['*.example.com']],
            ]]);
            self::fail('Wildcard Turnstile allowed_hostnames must be rejected at compile time.');
        } catch (InvalidConfigurationException) {
            $this->addToAssertionCount(1);
        }

        try {
            $processor->processConfiguration($configuration, [[
                'altcha' => ['hmac_namespace' => '   '],
            ]]);
            self::fail('Blank altcha.hmac_namespace must be rejected at compile time.');
        } catch (InvalidConfigurationException) {
            $this->addToAssertionCount(1);
        }

        // 9. LoginCaptchaSubscriber enforces CAPTCHA on non-POST JsonLoginAuthenticator requests (PUT/GET JSON bypass prevention)
        // and catches exceptions thrown by HttpUtils::checkRequestPath() on unrelated routes (Symfony 6.4 safety).
        $jsonLoginAuth = (new \ReflectionClass(JsonLoginAuthenticator::class))->newInstanceWithoutConstructor();
        $getJsonReq = Request::create('/auth/login_check', 'GET', server: ['CONTENT_TYPE' => 'application/json'], content: '{"username":"u","password":"p"}');
        $stack->push($getJsonReq);
        try {
            // Safe GET on non-JsonLoginAuthenticator skips CAPTCHA
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            // Safe GET on JsonLoginAuthenticator MUST enforce CAPTCHA
            $subscriber->onCheckPassport(new CheckPassportEvent($jsonLoginAuth, $passport));
            self::fail('JsonLoginAuthenticator GET request without CAPTCHA must be rejected.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        $putReq = Request::create('/auth/login_check', 'PUT', ['_captcha_token' => '']);
        $stack->push($putReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('PUT login request without CAPTCHA must be rejected.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // Broken/unmatched HttpUtils without UrlMatcher throwing Error/Exception on unrelated POST route must not crash
        $throwingHttpUtils = new HttpUtils();
        $safeSubscriber = new LoginCaptchaSubscriber(
            $verifier,
            $stack,
            ['parameterized_login_route' => 'login'],
            httpUtils: $throwingHttpUtils,
        );
        $unrelatedPost = Request::create('/api/orders/42', 'POST');
        $stack->push($unrelatedPost);
        try {
            $safeSubscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // 10. AltchaChallengeController buckets IPv6 by /64 subnet prefix and normalizes IPv4-mapped IPv6 addresses
        $ipLimiter = new RateLimiterFactory([
            'id' => 'test_ipv6_subnet_bucket',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $ipChallengeController = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $ipLimiter,
        );

        // First IPv6 address in 2001:db8:abcd:1234::/64 succeeds
        $v6First = Request::create('/_captcha/altcha-challenge', 'GET', ['form' => 'login'], server: ['REMOTE_ADDR' => '2001:db8:abcd:1234::1']);
        self::assertSame(200, $ipChallengeController($v6First)->getStatusCode());

        // Rotating interface identifier within the same /64 must share the same rate-limit bucket (429)
        $v6Rotated = Request::create('/_captcha/altcha-challenge', 'GET', ['form' => 'login'], server: ['REMOTE_ADDR' => '2001:db8:abcd:1234:ffff:1111:2222:9999']);
        self::assertSame(429, $ipChallengeController($v6Rotated)->getStatusCode());

        // Different /64 subnet gets its own bucket (200)
        $v6OtherSubnet = Request::create('/_captcha/altcha-challenge', 'GET', ['form' => 'login'], server: ['REMOTE_ADDR' => '2001:db8:abcd:1235::1']);
        self::assertSame(200, $ipChallengeController($v6OtherSubnet)->getStatusCode());

        // IPv4 and IPv4-mapped IPv6 (::ffff:203.0.113.9) must share the same rate-limit bucket
        $v4Plain = Request::create('/_captcha/altcha-challenge', 'GET', ['form' => 'login'], server: ['REMOTE_ADDR' => '203.0.113.9']);
        self::assertSame(200, $ipChallengeController($v4Plain)->getStatusCode());
        $v4Mapped = Request::create('/_captcha/altcha-challenge', 'GET', ['form' => 'login'], server: ['REMOTE_ADDR' => '::ffff:203.0.113.9']);
        self::assertSame(429, $ipChallengeController($v4Mapped)->getStatusCode());

        // 11. CaptchaVerifier and AltchaChallengeController guarantee non-empty/truthy error strings even on "0"/blank/throwing translators
        $falsyTranslator = new class implements TranslatorInterface {
            private int $call = 0;

            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                ++$this->call;

                return match ($this->call) {
                    1 => '   ',
                    2 => '0',
                    default => throw new \RuntimeException('Translation DB offline'),
                };
            }

            public function getLocale(): string
            {
                return 'en';
            }
        };
        $safeTranslatedVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
            translator: $falsyTranslator,
        );
        $errBlank = $safeTranslatedVerifier->verify('', 'login');
        $errZero = $safeTranslatedVerifier->verify('', 'login');
        $errThrown = $safeTranslatedVerifier->verify('', 'login');
        self::assertSame('Please complete the security verification.', $errBlank);
        self::assertSame('Please complete the security verification.', $errZero);
        self::assertSame('Please complete the security verification.', $errThrown);

        $throwing429Controller = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $ipLimiter,
            translator: $falsyTranslator,
        );
        self::assertSame(429, $throwing429Controller($v4Mapped)->getStatusCode());

        // 12. Strict honeypot detection rejects whitespace, NUL bytes, JSON false, JSON 0, and empty JSON arrays []
        $hpOnlyVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::DISABLED,
                honeypotEnabled: true,
            )),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        self::assertNull($hpOnlyVerifier->verify('', 'contact', null, ''));
        self::assertNotNull($hpOnlyVerifier->verify('', 'contact', null, '   '), 'Whitespace honeypot input must be rejected.');
        self::assertNotNull($hpOnlyVerifier->verify('', 'contact', null, "\x00"), 'NUL-byte honeypot input must be rejected.');
        foreach (['{"_hp_website":false}', '{"_hp_website":0}', '{"_hp_website":[]}', '{"_hp_website":" "}'] as $botJson) {
            $botReq = Request::create('/api/contact', 'POST', server: ['CONTENT_TYPE' => 'application/json'], content: $botJson);
            self::assertNotNull($hpOnlyVerifier->verifyRequest($botReq, 'contact'), 'Synthetic JSON honeypot value must be rejected: ' . $botJson);
        }

        // 13. Request _format=json (e.g. #[Route(format: 'json')]) without Content-Type: application/json is parsed like JsonLoginAuthenticator
        $formatOnlyBotReq = Request::create('/api/login.json', 'POST', server: ['CONTENT_TYPE' => 'text/plain'], content: '{"_hp_website":"https://spam.bot"}');
        $formatOnlyBotReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($formatOnlyBotReq, 'contact'), 'JSON body on _format=json route without application/json Content-Type must still enforce honeypot.');

        $formatOnlyValidToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($formatOnlyValidToken);
        $formatOnlyValidReq = Request::create(
            '/api/login.json',
            'POST',
            server: ['CONTENT_TYPE' => 'text/plain'],
            content: json_encode(['_captcha_token' => $formatOnlyValidToken], \JSON_THROW_ON_ERROR),
        );
        $formatOnlyValidReq->setRequestFormat('json');
        self::assertNull($jsonVerifier->verifyRequest($formatOnlyValidReq, 'login'));

        // Content-Type parameters containing "+json" on form/multipart submissions must not misclassify as JSON and drop $request->request honeypots
        $paramSpoofReq = Request::create(
            '/contact',
            'POST',
            ['_username' => 'admin', '_hp_website' => 'https://spam.bot'],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded; x=+json'],
            content: '_username=admin&_hp_website=https%3A%2F%2Fspam.bot',
        );
        self::assertNotNull($hpOnlyVerifier->verifyRequest($paramSpoofReq, 'contact'), 'Form POST with "; x=+json" Content-Type parameter must still enforce $request->request honeypot.');

        // #[Route(format: 'json')] actions receiving FormData (multipart > 64KB) or URL-encoded form bodies must read $request->request tokens and honeypots
        $multipartJsonRouteBotReq = Request::create(
            '/api/contact',
            'POST',
            ['email' => 'bot@spam.test', '_hp_website' => 'https://spam.bot'],
            server: [
                'CONTENT_TYPE' => 'multipart/form-data; boundary=----FormBoundary+json',
                'CONTENT_LENGTH' => '120000',
                'HTTP_CONTENT_LENGTH' => '120000',
            ],
        );
        $multipartJsonRouteBotReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($multipartJsonRouteBotReq, 'contact'), 'Multipart form upload (>64KB) on _format=json route must still enforce honeypot.');

        $formDataToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($formDataToken);
        $urlEncodedJsonRouteValidReq = Request::create(
            '/api/login',
            'POST',
            ['_captcha_token' => $formDataToken, '_hp_website' => ''],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
            content: '_captcha_token=' . rawurlencode($formDataToken) . '&_hp_website=',
        );
        $urlEncodedJsonRouteValidReq->setRequestFormat('json');
        self::assertNull($jsonVerifier->verifyRequest($urlEncodedJsonRouteValidReq, 'login'), 'URL-encoded form POST on _format=json route must verify $request->request token.');

        // Comma-joined/malformed Content-Length or invalid/null JSON bodies must never mask a filled $request->request honeypot, and OPTIONS reads $request->query
        $commaLengthBotReq = Request::create(
            '/api/contact',
            'POST',
            ['email' => 'bot@spam.test', '_hp_website' => 'https://spam.bot'],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
            content: 'email=bot%40spam.test&_hp_website=https%3A%2F%2Fspam.bot',
        );
        $commaLengthBotReq->setRequestFormat('json');
        $commaLengthBotReq->headers->set('Content-Length', '56, 56');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($commaLengthBotReq, 'contact'), 'Comma-joined Content-Length must not drop filled $request->request honeypot.');

        $nullJsonWithFormBotReq = Request::create(
            '/api/login',
            'POST',
            ['_hp_website' => 'https://spam.bot'],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: 'null',
        );
        self::assertNotNull($hpOnlyVerifier->verifyRequest($nullJsonWithFormBotReq, 'contact'), 'Non-array/invalid JSON body must not mask filled $request->request honeypot.');

        $optionsBotReq = Request::create('/auth/login_check', 'OPTIONS', ['_username' => 'admin', '_hp_website' => 'https://spam.bot']);
        self::assertNotNull($hpOnlyVerifier->verifyRequest($optionsBotReq, 'login'), 'OPTIONS request must enforce $request->query honeypot.');

        // 14. FormLoginAuthenticator GET (post_only=false) enforces CAPTCHA, while passwordless authenticators (LoginLink, AccessToken, X509, RemoteUser) skip CAPTCHA
        $formLoginAuth = (new \ReflectionClass(FormLoginAuthenticator::class))->newInstanceWithoutConstructor();
        $getFormLoginReq = Request::create('/auth/login_check', 'GET', ['_username' => 'admin', '_password' => 'guess']);
        $stack->push($getFormLoginReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($formLoginAuth, $passport));
            self::fail('FormLoginAuthenticator GET request (post_only=false) without CAPTCHA must be rejected.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        $stack->push($getFormLoginReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent(new TraceableAuthenticator($formLoginAuth), $passport));
            self::fail('TraceableAuthenticator-wrapped FormLoginAuthenticator GET request without CAPTCHA must be rejected.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        $postLoginReq = Request::create('/auth/login_check', 'POST');
        $stack->push($postLoginReq);
        try {
            foreach ([LoginLinkAuthenticator::class, AccessTokenAuthenticator::class, X509Authenticator::class, RemoteUserAuthenticator::class, RememberMeAuthenticator::class] as $passwordlessClass) {
                /** @var AuthenticatorInterface $passwordlessAuth */
                $passwordlessAuth = (new \ReflectionClass($passwordlessClass))->newInstanceWithoutConstructor();
                $subscriber->onCheckPassport(new CheckPassportEvent($passwordlessAuth, $passport));
                $subscriber->onCheckPassport(new CheckPassportEvent(new TraceableAuthenticator($passwordlessAuth), $passport));
                $this->addToAssertionCount(2);
            }
            /** @var string $oidcClass */
            $oidcClass = 'Symfony\Component\Security\Http\Authenticator\OidcLoginAuthenticator';
            if (class_exists($oidcClass)) {
                /** @var AuthenticatorInterface $oidcAuth */
                $oidcAuth = (new \ReflectionClass($oidcClass))->newInstanceWithoutConstructor();
                $subscriber->onCheckPassport(new CheckPassportEvent($oidcAuth, $passport));
                $this->addToAssertionCount(1);
            }
        } finally {
            $stack->pop();
        }

        // X-HTTP-Method-Override: OPTIONS on POST, HTTP QUERY requests, and custom credential-checking authenticators on GET must NEVER bypass LoginCaptchaSubscriber
        $customSpaAuthenticator = self::createStub(AuthenticatorInterface::class);
        $credentialPassport = new Passport(new UserBadge('admin'), new PasswordCredentials('guess'));
        foreach ([
            Request::create('/auth/login_check', 'POST', ['_username' => 'admin', '_password' => 'guess'], server: ['HTTP_X_HTTP_METHOD_OVERRIDE' => 'OPTIONS']),
            Request::create('/auth/login_check', 'QUERY', server: ['CONTENT_TYPE' => 'application/json'], content: '{"username":"admin","password":"guess"}'),
            Request::create('/auth/login_check', 'GET', ['_username' => 'admin', '_password' => 'guess']),
        ] as $bypassAttemptReq) {
            $stack->push($bypassAttemptReq);
            try {
                $subscriber->onCheckPassport(new CheckPassportEvent($customSpaAuthenticator, $credentialPassport));
                self::fail('Method-override POST, QUERY, or credential-checking GET login must not bypass LoginCaptchaSubscriber.');
            } catch (CustomUserMessageAuthenticationException) {
                $this->addToAssertionCount(1);
            } finally {
                $stack->pop();
            }
        }

        // Custom OAuth2/SSO callback authenticator on real GET returning SelfValidatingPassport (no CredentialsInterface badge) still skips CAPTCHA
        $oauthCallbackReq = Request::create('/auth/login_check', 'GET', ['code' => 'oauth-auth-code']);
        $stack->push($oauthCallbackReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($customSpaAuthenticator, $passport));
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // 15. AltchaChallengeController enforces GET (405 on HEAD/POST without consuming rate limit), strips IPv6 %zone, and buckets 6to4 by /48
        $methodLimiter = new RateLimiterFactory([
            'id' => 'test_method_and_6to4_bucket',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $methodController = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $methodLimiter,
        );
        foreach (['HEAD', 'POST'] as $disallowedMethod) {
            $methodRes = $methodController(Request::create('/_captcha/altcha-challenge?form=login', $disallowedMethod, server: ['REMOTE_ADDR' => '198.51.100.77']));
            self::assertSame(405, $methodRes->getStatusCode());
            self::assertSame('GET', $methodRes->headers->get('Allow'));
            self::assertSame('nosniff', $methodRes->headers->get('X-Content-Type-Options'));
        }
        // Rate limit token for 198.51.100.77 must remain unspent after HEAD/POST 405 rejections
        self::assertSame(200, $methodController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '198.51.100.77']))->getStatusCode());

        // Zoned IPv6 link-local addresses must not collapse into the shared "unknown" bucket
        self::assertSame(200, $methodController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => 'fe80::1%eth0']))->getStatusCode());
        self::assertSame(200, $methodController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => 'invalid-ip']))->getStatusCode());

        // 6to4 (2002::/16) addresses sharing the same embedded IPv4 /48 must share one rate-limit bucket across all 65,536 /64 subnets
        self::assertSame(200, $methodController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '2002:cb00:7109:0001::1']))->getStatusCode());
        self::assertSame(429, $methodController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '2002:cb00:7109:ffff::9999']))->getStatusCode());

        // 16. #[\SensitiveParameter] redacts secrets and tokens from exception stack traces
        try {
            new CaptchaSettings('invalid_provider_name', 'site-key', 'SUPER_SECRET_TURNSTILE_KEY_999');
            self::fail('Expected InvalidArgumentException for invalid provider.');
        } catch (\InvalidArgumentException $e) {
            self::assertStringNotContainsString('SUPER_SECRET_TURNSTILE_KEY_999', $e->getTraceAsString());
        }
        self::assertNotEmpty((new \ReflectionMethod(AltchaService::class, '__construct'))->getParameters()[0]->getAttributes(\SensitiveParameter::class));
        self::assertNotEmpty((new \ReflectionMethod(AltchaService::class, 'verify'))->getParameters()[0]->getAttributes(\SensitiveParameter::class));
        self::assertNotEmpty((new \ReflectionMethod(TurnstileService::class, 'verify'))->getParameters()[0]->getAttributes(\SensitiveParameter::class));
        self::assertNotEmpty((new \ReflectionMethod(TurnstileService::class, 'verify'))->getParameters()[1]->getAttributes(\SensitiveParameter::class));
        self::assertNotEmpty((new \ReflectionMethod(CaptchaVerifier::class, 'verify'))->getParameters()[0]->getAttributes(\SensitiveParameter::class));

        // 17. Configuration rejects accidental list syntax on login_routes, TurnstileService supports comma-separated allowed_hostnames and rejects bad runtime hosts, and CaptchaType normalizes form_code
        foreach ([['app_login'], ['   ' => 'login'], ['0' => 'login']] as $badLoginRoutes) {
            try {
                $processor->processConfiguration($configuration, [['login_routes' => $badLoginRoutes]]);
                self::fail('Expected InvalidConfigurationException for invalid login_routes keys.');
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
        }

        $commaTurnstile = new TurnstileService(
            httpClient: new MockHttpClient([
                new MockResponse(json_encode(['success' => true, 'hostname' => 'www.example.com'], \JSON_THROW_ON_ERROR)),
            ]),
            allowedHostnames: ['example.com, WWW.EXAMPLE.COM.'],
        );
        self::assertTrue($commaTurnstile->verify('secret', 'tok-comma'));

        try {
            new TurnstileService(allowedHostnames: ['https://example.com']);
            self::fail('Expected InvalidArgumentException for runtime Turnstile allowed_hostnames with URL scheme.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $normFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($hpOnlyVerifier, new RequestStack())], []))
            ->getFormFactory();
        $normForm = $normFactory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => '  contact  '])
            ->getForm();
        self::assertSame('contact', $normForm->get('captcha')->getConfig()->getOption('form_code'));

        // 18. Turnstile rejects non-printable/whitespace tokens with zero outbound HTTP calls and normalizes IDN hostnames
        $badTokenCalls = 0;
        $badTokenClient = new MockHttpClient(static function () use (&$badTokenCalls): MockResponse {
            ++$badTokenCalls;

            return new MockResponse('{"success":true}');
        });
        $strictTokenTurnstile = new TurnstileService($badTokenClient);
        foreach (["tok\x00evil", 'tok with spaces', "tok\r\ninject", 'türkçe-token'] as $malformedToken) {
            self::assertFalse($strictTokenTurnstile->verify('secret', $malformedToken));
        }
        self::assertSame(0, $badTokenCalls, 'Malformed Turnstile tokens must be rejected locally without outbound HTTP calls.');

        if (\function_exists('idn_to_ascii')) {
            $idnTurnstile = new TurnstileService(
                httpClient: new MockHttpClient([
                    new MockResponse(json_encode(['success' => true, 'hostname' => 'xn--rnek-4qa.com'], \JSON_THROW_ON_ERROR)),
                ]),
                allowedHostnames: ['ÖRNEK.COM.'],
            );
            self::assertSame(['xn--rnek-4qa.com'], $idnTurnstile->getAllowedHostnames());
            self::assertTrue($idnTurnstile->verify('secret', 'tok-idn'));
        }

        // 19. Lowering AltchaService TTL immediately rejects previously minted longer-TTL challenges
        $longTtlAltcha = new AltchaService('shared-incident-secret', new ArrayAdapter(), 3600);
        $shortTtlAltcha = new AltchaService('shared-incident-secret', new ArrayAdapter(), 120);
        $longTtlPayload = $this->solve($longTtlAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($longTtlPayload);
        self::assertFalse($shortTtlAltcha->verify($longTtlPayload, 'login'), 'Challenge whose expiresAt exceeds current ttl + 60s skew must be rejected.');

        // 20. Runtime CaptchaVerifier field-collision guards, identical env placeholder rejection, comma-separated enabled_forms, and norender| deduplication
        foreach ([
            ['', '_hp_website'],
            ['_same', '_same'],
            ['_captcha_token', 'CF-TURNSTILE-RESPONSE'],
        ] as [$badTokField, $badHpField]) {
            try {
                new CaptchaVerifier(
                    new StaticCaptchaSettingsProvider(new CaptchaSettings()),
                    new AltchaService('secret', new ArrayAdapter()),
                    new TurnstileService(new MockHttpClient()),
                    tokenField: $badTokField,
                    honeypotField: $badHpField,
                );
                self::fail('Expected InvalidArgumentException for invalid runtime token/honeypot field pair.');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $samePlaceholder = 'env_1234567890abcdef_SAME_FIELD_1234567890abcdef1234567890abcdef';
        try {
            $processor->processConfiguration($configuration, [[
                'token_field' => $samePlaceholder,
                'honeypot_field' => $samePlaceholder,
            ]]);
            self::fail('Identical env placeholders on token_field and honeypot_field must be rejected.');
        } catch (InvalidConfigurationException) {
            $this->addToAssertionCount(1);
        }

        $csvProcessed = $processor->processConfiguration($configuration, [[
            'enabled_forms' => ['login, register, contact'],
        ]]);
        self::assertSame(['login, register, contact'], $csvProcessed['enabled_forms']);
        $csvSettings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: $csvProcessed['enabled_forms']);
        self::assertSame(['login', 'register', 'contact'], $csvSettings->enabledForms);
        self::assertTrue($csvSettings->isFormEnabled('register'));

        $norenderWidget = new CaptchaWidget(new StaticCaptchaSettingsProvider($csvSettings), new AltchaService('secret', new ArrayAdapter()));
        $norenderWidget->liveModel = '  norender|norender|captchaToken  ';
        $norenderWidget->honeypotLiveModel = 'norender|on(change)|hpField';
        self::assertSame('captchaToken', $norenderWidget->getResolvedLiveModel());
        self::assertSame('on(change)|hpField', $norenderWidget->getResolvedHoneypotLiveModel());

        // 21. Blank formCode fails closed when CAPTCHA is active, blank field overrides fall back to configured fields, ?form=* returns 403, and Turnstile handles 522/NAN
        $wildcardRecorder = new CaptchaProfilerRecorder();
        $wildcardVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['*'],
                honeypotEnabled: true,
            )),
            $jsonAltcha,
            new TurnstileService(new MockHttpClient()),
            profilerRecorder: $wildcardRecorder,
        );
        self::assertTrue($wildcardVerifier->isRequiredForForm('   '));
        self::assertNotNull($wildcardVerifier->verify($formatOnlyValidToken, '   '), 'Blank formCode must fail closed when CAPTCHA provider is active.');
        self::assertSame('invalid_form_code', $wildcardRecorder->getVerifications()[0]['reason'] ?? null);
        self::assertFalse($hpOnlyVerifier->isRequiredForForm('   '));
        self::assertNull($hpOnlyVerifier->verify('', '   '));

        // Blank $honeypotField override must fall back to default _hp_website instead of skipping honeypot checks
        $blankOverrideBotReq = Request::create('/contact', 'POST', ['_hp_website' => 'https://bot.example']);
        self::assertNotNull($hpOnlyVerifier->verifyRequest($blankOverrideBotReq, 'contact', '   ', '   '));

        // LoginCaptchaSubscriber with empty runtime formCode fails closed instead of leaving the login route unprotected
        $emptyFormCodeSub = new LoginCaptchaSubscriber($wildcardVerifier, $stack, ['app_login' => '   ']);
        $emptyCodeLoginReq = Request::create('/login', 'POST', ['_captcha_token' => $formatOnlyValidToken]);
        $emptyCodeLoginReq->attributes->set('_route', 'app_login');
        $stack->push($emptyCodeLoginReq);
        try {
            $emptyFormCodeSub->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Login route mapped to empty runtime form code must fail closed.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // Wildcard enabled_forms=['*'] must still reject literal ?form=* on AltchaChallengeController
        $wildcardChallengeCtrl = new AltchaChallengeController(
            $jsonAltcha,
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['*'])),
        );
        self::assertSame(403, $wildcardChallengeCtrl(Request::create('/_captcha/altcha-challenge?form=*', 'GET'))->getStatusCode());

        // Turnstile retries Cloudflare 522 transient edge status and handles non-finite NAN timeout safely
        $cf522Attempts = 0;
        $nanTurnstile = new TurnstileService(
            httpClient: new MockHttpClient(static function () use (&$cf522Attempts): MockResponse {
                ++$cf522Attempts;

                return $cf522Attempts === 1
                    ? new MockResponse('Origin Connection Time-out', ['http_code' => 522])
                    : new MockResponse('{"success":true}');
            }),
            timeout: \NAN,
        );
        self::assertTrue($nanTurnstile->verify('secret', 'tok-cf522'));
        self::assertSame(2, $cf522Attempts);

        // 22. JSON requests with upstream-mutated $request->request still read JSON tokens and cannot mask JSON honeypots
        $mergedValidToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($mergedValidToken);
        $mutatedJsonReq = Request::create(
            '/api/login',
            'POST',
            ['_locale' => 'tr', '_hp_website' => ''],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: json_encode(['_captcha_token' => $mergedValidToken], \JSON_THROW_ON_ERROR),
        );
        self::assertNull($jsonVerifier->verifyRequest($mutatedJsonReq, 'login'));

        $maskedHoneypotReq = Request::create(
            '/api/login',
            'POST',
            ['_hp_website' => ''],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: json_encode(['_captcha_token' => $mergedValidToken, '_hp_website' => 'https://bot.example'], \JSON_THROW_ON_ERROR),
        );
        self::assertNotNull($hpOnlyVerifier->verifyRequest($maskedHoneypotReq, 'contact'), 'Empty $request->request key must not mask a filled JSON honeypot.');

        $formHoneypotWithEmptyJsonReq = Request::create(
            '/api/login',
            'POST',
            ['_hp_website' => 'https://bot.example'],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: '{"_hp_website":""}',
        );
        self::assertNotNull($hpOnlyVerifier->verifyRequest($formHoneypotWithEmptyJsonReq, 'contact'), 'Empty JSON honeypot must not mask a filled $request->request honeypot.');

        // 23. TurnstileService strips CR/LF control characters from external action/hostname/error-codes before logging, and CaptchaWidget normalizes case/whitespace props
        $loggedContexts = [];
        $capturingLogger = new class($loggedContexts) extends \Psr\Log\AbstractLogger {
            /**
             * @param list<array<mixed>> $contexts
             */
            public function __construct(
                private array &$contexts,
            ) {
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->contexts[] = $context;
            }
        };
        $logSafeTurnstile = new TurnstileService(
            httpClient: new MockHttpClient([
                new MockResponse(json_encode(['success' => true, 'action' => "evil\r\nforged_line"], \JSON_THROW_ON_ERROR)),
            ]),
            logger: $capturingLogger,
        );
        self::assertFalse($logSafeTurnstile->verify('secret', 'tok-log', null, 'login'));
        self::assertSame('evilforged_line', $loggedContexts[0]['actual'] ?? null);

        $caseWidget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider($csvSettings),
            new AltchaService('secret', new ArrayAdapter()),
            tokenField: '  _custom_tok  ',
            honeypotField: '  _custom_hp  ',
            defaultMode: ' COMPACT ',
            defaultSkin: ' SHADCN ',
            defaultTheme: ' DARK ',
            defaultTurnstileSize: ' FLEXIBLE ',
        );
        self::assertSame('_custom_tok', $caseWidget->getTokenField());
        self::assertSame('_custom_hp', $caseWidget->getHoneypotField());
        self::assertSame('compact', $caseWidget->getResolvedMode());
        self::assertSame('shadcn', $caseWidget->getResolvedSkin());
        self::assertSame('dark', $caseWidget->getResolvedTheme());
        self::assertSame('flexible', $caseWidget->getResolvedTurnstileSize());

        // 24. NAT64/SIIT/Teredo rate-limit bucketing, leading-dot hostname rejection, runtime field grammar, and 3-part locale route matching
        $natLimiter = new RateLimiterFactory([
            'id' => 'test_nat64_siit_teredo_bucket',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $natController = new AltchaChallengeController(
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                enabledForms: ['login'],
            )),
            $natLimiter,
        );
        // Two distinct IPv4 clients behind a 64:ff9b::/96 NAT64 gateway must NOT share one /64 bucket
        self::assertSame(200, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b::203.0.113.50']))->getStatusCode());
        self::assertSame(200, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b::198.51.100.50']))->getStatusCode());
        // Direct IPv4 and SIIT IPv4-translated requests for those already-spent IPs share their canonical IPv4 buckets (429)
        self::assertSame(429, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '203.0.113.50']))->getStatusCode());
        self::assertSame(429, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '::ffff:0:198.51.100.50']))->getStatusCode());
        // Teredo (2001:0000::/32) buckets by obfuscated client IPv4 across different Teredo relay servers without colliding distinct clients
        self::assertSame(200, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '2001:0000:4136:e378:8000:63bf:3fff:fdd2']))->getStatusCode());
        self::assertSame(429, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '2001:0000:9999:1111:0000:0000:3fff:fdd2']))->getStatusCode());
        self::assertSame(200, $natController(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '2001:0000:4136:e378:8000:63bf:3fff:fdd3']))->getStatusCode());

        foreach (['.example.com', '.', '...'] as $dotHost) {
            try {
                $processor->processConfiguration($configuration, [['turnstile' => ['allowed_hostnames' => [$dotHost]]]]);
                self::fail('Compile-time Configuration must reject leading-dot or dot-only allowed_hostnames: ' . $dotHost);
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
            try {
                new TurnstileService(allowedHostnames: [$dotHost]);
                self::fail('Runtime TurnstileService must reject leading-dot or dot-only allowed_hostnames: ' . $dotHost);
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach ([['my.token', '_hp'], ['_tok', 'my hp'], ['tok[0]', '_hp']] as [$invalidTok, $invalidHp]) {
            try {
                new CaptchaVerifier(
                    new StaticCaptchaSettingsProvider(new CaptchaSettings()),
                    new AltchaService('secret', new ArrayAdapter()),
                    new TurnstileService(new MockHttpClient()),
                    tokenField: $invalidTok,
                    honeypotField: $invalidHp,
                );
                self::fail('CaptchaVerifier must reject field names that PHP $_POST parser mangles.');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        try {
            $hpOnlyVerifier->verifyRequest(Request::create('/contact', 'POST'), 'contact', '_tok', 'CF-TURNSTILE-RESPONSE');
            self::fail('verifyRequest() must reject honeypotField override colliding with cf-turnstile-response.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $hpOnlyVerifier->verifyRequest(Request::create('/contact', 'POST'), 'contact', '_same_override', '_same_override');
            self::fail('verifyRequest() must reject identical tokenField and honeypotField overrides.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $scriptLocaleReq = Request::create('/sr/prijava', 'POST', ['_captcha_token' => '']);
        $scriptLocaleReq->setLocale('sr_Latn_RS');
        $scriptLocaleReq->attributes->set('_route', 'app_login.sr_Latn');
        $stack->push($scriptLocaleReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Expected CAPTCHA check for 3-part ICU locale route app_login.sr_Latn.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        $bcp47LocaleReq = Request::create('/pt-br/entrar', 'POST', ['_captcha_token' => '']);
        $bcp47LocaleReq->setLocale('pt_BR');
        $bcp47LocaleReq->attributes->set('_route', 'app_login.pt-BR');
        $stack->push($bcp47LocaleReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($auth, $passport));
            self::fail('Expected CAPTCHA check for hyphenated BCP-47 localized route app_login.pt-BR.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        $widgetTemplate = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/components/captcha_widget.html.twig');
        self::assertMatchesRegularExpression('/<input[^>]*type="hidden"[^>]*autocomplete="off"[^>]*data-liveux--captcha-target="tokenInput"/s', $widgetTemplate);

        // 25. Conflicting multiple Content-Length headers, mangled per-call field overrides, and GET-safe CaptchaWidget collision fallback
        $smuggledValidToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($smuggledValidToken);
        $smuggledBody = json_encode(['_captcha_token' => $smuggledValidToken], \JSON_THROW_ON_ERROR);
        $conflictingClReq = Request::create('/api/login', 'POST', server: ['CONTENT_TYPE' => 'application/json'], content: $smuggledBody);
        $conflictingClReq->headers->set('Content-Length', [(string) strlen($smuggledBody), '999999']);
        self::assertNotNull($jsonVerifier->verifyRequest($conflictingClReq, 'login'), 'Conflicting multiple Content-Length headers must reject JSON payload.');

        $identicalClReq = Request::create('/api/login', 'POST', server: ['CONTENT_TYPE' => 'application/json'], content: $smuggledBody);
        $identicalClReq->headers->set('Content-Length', [(string) strlen($smuggledBody), '0' . strlen($smuggledBody)]);
        self::assertNull($jsonVerifier->verifyRequest($identicalClReq, 'login'));

        foreach ([['bad.tok', null], [null, 'bad.hp']] as [$badOverrideTok, $badOverrideHp]) {
            try {
                $hpOnlyVerifier->verifyRequest(Request::create('/contact', 'POST'), 'contact', $badOverrideTok, $badOverrideHp);
                self::fail('verifyRequest() must reject per-call field overrides containing PHP-mangled characters.');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $safeCollisionWidget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider($csvSettings),
            new AltchaService('secret', new ArrayAdapter()),
            tokenField: '_hp_website',
            honeypotField: '_hp_website',
        );
        self::assertSame('_hp_website', $safeCollisionWidget->getTokenField());
        self::assertSame('_hp_trap', $safeCollisionWidget->getHoneypotField());

        // 26. Literal empty YAML values fail fast (no silent login_routes unsetting), invalid form codes fail closed on POST while skipping dead GET widgets, and custom Verifier fields propagate
        foreach ([
            ['token_field' => ''],
            ['honeypot_field' => ''],
            ['altcha' => ['hmac_namespace' => '']],
            ['login_routes' => ['app_login' => '']],
            ['enabled_forms' => ['']],
            ['turnstile' => ['allowed_hostnames' => ['']]],
            ['turnstile' => ['allowed_hostnames' => ['example..com']]],
            ['provider' => ''],
            ['provider' => 'recaptcha'],
            ['widget' => ['mode' => '']],
            ['widget' => ['skin' => '']],
            ['widget' => ['theme' => '']],
            ['widget' => ['turnstile_size' => '']],
            ['cache_pool' => ''],
            ['cache_pool' => false],
            ['settings_provider' => true],
            ['settings_provider' => '   '],
            ['lock_factory' => true],
            ['lock_factory' => ''],
            ['rate_limiter' => 123],
            ['turnstile' => ['site_key' => true]],
            ['turnstile' => ['secret_key' => 12345]],
        ] as $emptyYamlCfg) {
            try {
                $processor->processConfiguration($configuration, [$emptyYamlCfg]);
                self::fail('Literal empty YAML configuration value must fail fast instead of silently unsetting.');
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
        }

        $wildcardSettingsModel = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['*']);
        self::assertFalse($wildcardSettingsModel->isFormEnabled('*'), 'Wildcard symbol "*" is not a valid concrete form code for GET widgets.');
        self::assertFalse($wildcardSettingsModel->isFormEnabled('bad|code'));
        self::assertTrue($wildcardVerifier->isRequiredForForm('*'));
        self::assertTrue($wildcardVerifier->isRequiredForForm('bad|code'));
        self::assertNotNull($wildcardVerifier->verify($formatOnlyValidToken, '*'), 'Invalid "*" formCode on verify() must fail closed when CAPTCHA is active.');
        self::assertNotNull($wildcardVerifier->verify($formatOnlyValidToken, 'bad|code'), 'Invalid "bad|code" formCode on verify() must fail closed when CAPTCHA is active.');

        // Custom CaptchaVerifier tokenField/honeypotField must be inherited when LoginCaptchaSubscriber and CaptchaType omit overrides
        $inheritedAltcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $inheritedToken = $this->solve($inheritedAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($inheritedToken);
        $customFieldVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $inheritedAltcha,
            new TurnstileService(new MockHttpClient()),
            tokenField: '_custom_tok',
            honeypotField: '_custom_hp',
        );
        $inheritStack = new RequestStack();
        $inheritReq = Request::create('/login', 'POST', ['_custom_tok' => $inheritedToken, '_custom_hp' => '']);
        $inheritReq->attributes->set('_route', 'app_login');
        $inheritStack->push($inheritReq);
        $inheritedSub = new LoginCaptchaSubscriber($customFieldVerifier, $inheritStack, ['app_login' => 'login']);
        $inheritedSub->onCheckPassport(new CheckPassportEvent($auth, $passport));
        $inheritStack->pop();

        $inheritTypeFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($customFieldVerifier, $inheritStack)], []))
            ->getFormFactory();
        $normalizedOptForm = $inheritTypeFactory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'login',
                'mode' => ' COMPACT ',
                'skin' => ' SHADCN ',
                'theme' => ' DARK ',
                'turnstile_size' => ' FLEXIBLE ',
            ])
            ->getForm();
        $optView = $normalizedOptForm->createView()['captcha'];
        self::assertTrue($optView->vars['captcha_enabled']);
        self::assertSame('compact', $optView->vars['captcha_mode']);
        self::assertSame('shadcn', $optView->vars['captcha_skin']);
        self::assertSame('dark', $optView->vars['captcha_theme']);
        self::assertSame('flexible', $optView->vars['captcha_turnstile_size']);

        // Missing route when inline_challenge=false logs an explicit error, while inline_challenge=true remains silent
        $widgetErrors = [];
        $widgetLogger = new class($widgetErrors) extends \Psr\Log\AbstractLogger {
            /**
             * @param list<string> $messages
             */
            public function __construct(
                private array &$messages,
            ) {
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->messages[] = (string) $message;
            }
        };
        $inlineOkWidget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $inheritedAltcha,
            urlGenerator: null,
            defaultInlineChallenge: true,
            logger: $widgetLogger,
        );
        $inlineOkWidget->form = 'login';
        self::assertNull($inlineOkWidget->getChallengeUrl());
        self::assertSame([], $widgetErrors, 'Optional route when inline_challenge=true must not log errors.');

        $inlineOffWidget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $inheritedAltcha,
            urlGenerator: null,
            defaultInlineChallenge: false,
            logger: $widgetLogger,
        );
        $inlineOffWidget->form = 'login';
        self::assertNull($inlineOffWidget->getChallengeUrl());
        self::assertCount(1, $widgetErrors, 'Missing mandatory route when inline_challenge=false must log a diagnostic error.');

        // 23. CaptchaSettings trims file-secret newlines on Turnstile keys, verifyRequest blocks non-string primary token fallback, TurnstileService rejects consecutive dots, and router/profiler guards never crash
        $trimmedKeysSettings = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: "  0x4AAAAAA_SITE_KEY\n",
            turnstileSecretKey: "\t0x4AAAAAA_SECRET_KEY\r\n",
        );
        self::assertSame('0x4AAAAAA_SITE_KEY', $trimmedKeysSettings->turnstileSiteKey);
        self::assertSame('0x4AAAAAA_SECRET_KEY', $trimmedKeysSettings->turnstileSecretKey);
        $blankKeysSettings = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: "  \n ",
            turnstileSecretKey: '   ',
        );
        self::assertNull($blankKeysSettings->turnstileSiteKey);
        self::assertNull($blankKeysSettings->turnstileSecretKey);

        try {
            new TurnstileService(allowedHostnames: ['example..com']);
            self::fail('Consecutive dots in Turnstile allowedHostnames must throw InvalidArgumentException.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $arrayPrimaryFallbackReq = Request::create('/login', 'POST', [
            '_captcha_token' => ['injected_array'],
            'cf-turnstile-response' => $formatOnlyValidToken,
        ]);
        self::assertNotNull(
            $jsonVerifier->verifyRequest($arrayPrimaryFallbackReq, 'login'),
            'Non-string array injection on primary token_field must not fall back to cf-turnstile-response.',
        );

        $throwingRouter = $this->createStub(UrlGeneratorInterface::class);
        $throwingRouter->method('generate')->willThrowException(new \RuntimeException('Broken custom router context'));
        $routerSafeWidget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $inheritedAltcha,
            urlGenerator: $throwingRouter,
            defaultInlineChallenge: false,
            logger: $widgetLogger,
        );
        $routerSafeWidget->form = 'login';
        self::assertNull($routerSafeWidget->getChallengeUrl());
        self::assertCount(2, $widgetErrors);

        $hubTwig = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/profiler/liveux_hub.html.twig');
        $captchaProfilerTwig = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/profiler/captcha.html.twig');
        self::assertStringContainsString('if profiler_url is defined and profiler_url', $hubTwig);
        self::assertStringContainsString('link: profiler_url|default(false)', $hubTwig);
        self::assertStringContainsString('collector is defined and collector', $captchaProfilerTwig);

        // 24. lock_factory: false normalizes to null, and component SVGs carry intrinsic width/height + hidden attributes against lazy-CSS CLS
        $disabledLockCfg = $processor->processConfiguration($configuration, [['lock_factory' => false, 'rate_limiter' => false]]);
        self::assertNull($disabledLockCfg['lock_factory']);
        self::assertNull($disabledLockCfg['rate_limiter']);

        $componentTwig = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/components/captcha_widget.html.twig');
        self::assertSame(3, preg_match_all('/<svg\b[^>]*\bwidth="\d+"[^>]*\bheight="\d+"/', $componentTwig), 'Every inline SVG in captcha_widget.html.twig must define intrinsic width/height to prevent lazy-CSS layout shifts.');
        self::assertMatchesRegularExpression('/<span\s+hidden\s+data-liveux--captcha-target="altchaIconSpin"/', $componentTwig);
        self::assertMatchesRegularExpression('/<span\s+hidden\s+data-liveux--captcha-target="altchaIconOk"/', $componentTwig);

        // 25. GET form/login_check submissions read query tokens and honeypot, while POST requests ignore URL query honeypot noise
        $getValidToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($getValidToken);
        $validGetLoginReq = Request::create('/auth/login_check', 'GET', [
            '_username' => 'admin',
            '_password' => 'secret',
            '_captcha_token' => $getValidToken,
            '_hp_website' => '',
        ]);
        $stack->push($validGetLoginReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($formLoginAuth, $passport));
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        $getHoneypotReq = Request::create('/contact', 'GET', ['_hp_website' => 'https://get-bot.example']);
        self::assertNotNull($hpOnlyVerifier->verifyRequest($getHoneypotReq, 'contact'), 'GET forms must catch filled honeypot parameters in query string.');

        $postWithQueryHpReq = Request::create('/contact?_hp_website=query-noise', 'POST', ['_hp_website' => '']);
        self::assertNull($hpOnlyVerifier->verifyRequest($postWithQueryHpReq, 'contact'), 'POST forms must ignore unrelated query-string parameters matching honeypot_field.');

        // 26. GET requests with Content-Type: application/json or _format=json must still enforce query honeypots and accept valid query tokens
        $getJsonHeaderBotReq = Request::create('/contact', 'GET', ['_hp_website' => 'https://get-json-bot.example'], [], [], [
            'CONTENT_TYPE' => 'application/json',
        ]);
        self::assertNotNull($hpOnlyVerifier->verifyRequest($getJsonHeaderBotReq, 'contact'), 'GET request with Content-Type: application/json must not bypass query honeypot.');
        self::assertSame('https://get-json-bot.example', $hpOnlyVerifier->extractHoneypotValue($getJsonHeaderBotReq));

        $getBrokenJsonHeaderBotReq = Request::create('/contact?_hp_website=https%3A%2F%2Fbroken-get-bot.example', 'GET', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
        ], '{invalid');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($getBrokenJsonHeaderBotReq, 'contact'), 'GET request with malformed JSON body must still enforce query honeypot.');

        $getFormatJsonToken = $this->solve($jsonAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($getFormatJsonToken);
        $getFormatJsonReq = Request::create('/api/login_check', 'GET', [
            '_captcha_token' => $getFormatJsonToken,
            '_hp_website' => '',
        ]);
        $getFormatJsonReq->setRequestFormat('json');
        self::assertNull($jsonVerifier->verifyRequest($getFormatJsonReq, 'login'), 'GET route with format=json must read valid query CAPTCHA tokens.');

        $getJsonLoginBotReq = Request::create('/auth/login_check', 'GET', [
            '_username' => 'admin',
            '_password' => 'secret',
            '_hp_website' => 'https://login-get-json-bot.example',
        ], [], [], ['CONTENT_TYPE' => 'application/json']);
        $stack->push($getJsonLoginBotReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($formLoginAuth, $passport));
            self::fail('Expected LoginCaptchaSubscriber to block GET form_login with Content-Type: application/json and filled query honeypot.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $stack->pop();
        }

        // 27. extractHoneypotValue() honors per-call tokenField override for collision checks
        $customFieldReq = Request::create('/contact', 'POST', [
            '_custom_tok' => 'tok-123',
            '_captcha_token' => 'https://bot-filled-repurposed-hp.example',
        ]);
        self::assertSame(
            'https://bot-filled-repurposed-hp.example',
            $hpOnlyVerifier->extractHoneypotValue($customFieldReq, '_captcha_token', '_custom_tok'),
        );
        try {
            $hpOnlyVerifier->extractHoneypotValue($customFieldReq, '_custom_tok', '_custom_tok');
            self::fail('Expected extractHoneypotValue() to reject colliding custom honeypotField and tokenField.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // 28. TurnstileService retries >16 KB 5xx/408 Cloudflare HTML error pages and cancels non-200 response streams
        $oversized503Attempts = 0;
        $resp403 = new MockResponse(str_repeat('x', 25000), [
            'http_code' => 403,
            'response_headers' => ['Content-Length: 25000'],
        ]);
        $retryTsClient = new MockHttpClient(static function () use (&$oversized503Attempts): MockResponse {
            ++$oversized503Attempts;
            if ($oversized503Attempts === 1) {
                return new MockResponse(str_repeat('<html>503</html>', 1600), [
                    'http_code' => 503,
                    'response_headers' => ['Content-Length: 25600'],
                ]);
            }

            return new MockResponse('{"success":true}', ['http_code' => 200]);
        });
        $retryTsService = new TurnstileService($retryTsClient);
        self::assertTrue(
            $retryTsService->verify('1x0000000000000000000000000000000AA', 'valid.turnstile.token'),
            'TurnstileService must retry transient >16 KB 503 HTML error pages on attempt 1.',
        );
        self::assertSame(2, $oversized503Attempts);

        $inner403Client = new MockHttpClient([$resp403]);
        $issued403Response = null;
        $tracking403Client = new class($inner403Client, $issued403Response) implements \Symfony\Contracts\HttpClient\HttpClientInterface {
            public function __construct(
                private readonly \Symfony\Contracts\HttpClient\HttpClientInterface $inner,
                private ?\Symfony\Contracts\HttpClient\ResponseInterface &$captured,
            ) {
            }

            /** @param array<string, mixed> $options */
            public function request(string $method, string $url, array $options = []): \Symfony\Contracts\HttpClient\ResponseInterface
            {
                $this->captured = $this->inner->request($method, $url, $options);

                return $this->captured;
            }

            public function stream(\Symfony\Contracts\HttpClient\ResponseInterface|iterable $responses, ?float $timeout = null): \Symfony\Contracts\HttpClient\ResponseStreamInterface
            {
                return $this->inner->stream($responses, $timeout);
            }

            /** @param array<string, mixed> $options */
            public function withOptions(array $options): static
            {
                return $this;
            }
        };
        $cancel403Service = new TurnstileService($tracking403Client);
        self::assertFalse($cancel403Service->verify('1x0000000000000000000000000000000AA', 'valid.turnstile.token'));
        self::assertNotNull($issued403Response);
        self::assertTrue($issued403Response->getInfo('canceled') === true, 'Non-200 Turnstile responses must cancel the response stream.');

        // 29. POST + X-HTTP-Method-Override: GET (Symfony 6.4/7.4) must return 405 on AltchaChallengeController and must not bypass query honeypots
        $overrideGetReq = new Request(
            ['form' => 'login', '_hp_website' => 'https://override-get-bot.example'],
            [],
            [],
            [],
            [],
            ['REQUEST_METHOD' => 'POST', 'HTTP_X_HTTP_METHOD_OVERRIDE' => 'GET'],
        );
        if ($overrideGetReq->getMethod() !== 'GET') {
            $overrideGetReq->setMethod('GET');
            $overrideGetReq->getMethod();
            $overrideGetReq->server->set('REQUEST_METHOD', 'POST');
        }
        $challengeEndpoint = new AltchaChallengeController(
            $jsonAltcha,
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['login'],
            )),
        );
        self::assertSame(
            405,
            $challengeEndpoint($overrideGetReq)->getStatusCode(),
            'AltchaChallengeController must reject POST overridden to GET via X-HTTP-Method-Override.',
        );
        self::assertSame(
            'https://override-get-bot.example',
            $hpOnlyVerifier->extractHoneypotValue($overrideGetReq),
            'CaptchaVerifier must inspect query honeypots when POST is overridden to GET.',
        );
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($overrideGetReq, 'login'),
            'verifyRequest() must block filled query honeypot on POST overridden to GET.',
        );
    }

    public function testPrivateHelpersRedactSensitiveParametersAndWidgetLocaleSanitizesSafely(): void
    {
        // 1. Private helper methods receiving Turnstile secret/token or ALTCHA payload must use #[\SensitiveParameter].
        $sendWithRetryParam = (new \ReflectionMethod(TurnstileService::class, 'sendWithRetry'))->getParameters()[0];
        self::assertNotEmpty(
            $sendWithRetryParam->getAttributes(\SensitiveParameter::class),
            'TurnstileService::sendWithRetry($body) must be marked #[\SensitiveParameter] to prevent secret leakage in stack traces.',
        );

        $decodePayloadParam = (new \ReflectionMethod(AltchaService::class, 'decodePayload'))->getParameters()[0];
        self::assertNotEmpty(
            $decodePayloadParam->getAttributes(\SensitiveParameter::class),
            'AltchaService::decodePayload($payloadBase64) must be marked #[\SensitiveParameter].',
        );

        // 2. CaptchaWidget::$locale must trim whitespace, treat "" as null, and never pass "auto" or invalid locale strings to Translator.
        $settings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, altchaDifficulty: 5000, enabledForms: ['*']);
        $widget = new CaptchaWidget(new StaticCaptchaSettingsProvider($settings), new AltchaService('strong-secret', new ArrayAdapter(), 600));
        $widget->form = 'contact';

        $widget->locale = ' tr ';
        self::assertSame('tr', $widget->getResolvedLocale());
        self::assertSame('tr', $widget->getResolvedTranslationLocale());

        $widget->locale = '   ';
        self::assertNull($widget->getResolvedLocale(), 'Blank locale must fall back to null so template uses app.request.locale.');
        self::assertNull($widget->getResolvedTranslationLocale());

        $widget->locale = 'AUTO';
        self::assertSame('AUTO', $widget->getResolvedLocale(), 'Turnstile supports locale="auto" explicitly.');
        self::assertNull($widget->getResolvedTranslationLocale(), 'locale="auto" must not be passed to Symfony Translator.');

        $widget->locale = 'tr/../../evil';
        self::assertSame('tr/../../evil', $widget->getResolvedLocale());
        self::assertNull($widget->getResolvedTranslationLocale(), 'Invalid Symfony locale characters must fall back to null instead of throwing HTTP 500.');

        // 3. CaptchaType normalizes padded/blank locale options to trimmed string or null.
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(),
        );
        $formFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, new RequestStack())], []))
            ->getFormFactory();

        $trimmedForm = $formFactory->create(CaptchaType::class, null, ['form_code' => 'contact', 'locale' => ' tr_TR ']);
        self::assertSame('tr_TR', $trimmedForm->getConfig()->getOption('locale'));

        $blankForm = $formFactory->create(CaptchaType::class, null, ['form_code' => 'contact', 'locale' => '   ']);
        self::assertNull($blankForm->getConfig()->getOption('locale'));
    }

    public function testWidgetTemplatePreventsInitialFoucWithoutInlineStyles(): void
    {
        $templatePath = \dirname(__DIR__, 2) . '/templates/components/captcha_widget.html.twig';
        $template = (string) file_get_contents($templatePath);

        self::assertStringNotContainsString('style="', $template);
        self::assertStringNotContainsString('<style', strtolower($template));

        $twig = new \Twig\Environment(new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'));
        $twig->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));

        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['*'],
        );
        $provider = new StaticCaptchaSettingsProvider($settings);
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);

        $styledWidget = new CaptchaWidget($provider, $altcha);
        $styledWidget->form = 'login';
        $styledWidget->skin = 'default';
        $styledHtml = $twig->render('components/captcha_widget.html.twig', ['this' => $styledWidget]);

        self::assertMatchesRegularExpression(
            '/<div\s+data-live-ignore\s+data-liveux--captcha-target="body"\s+class="liveux-captcha__body"\s+hidden="until-found">/',
            $styledHtml,
            'Styled skins must emit hidden="until-found" on .liveux-captcha__body so raw unstyled HTML never flashes and Tailwind v4 @layer base [hidden] !important cannot override captcha.css.',
        );

        $invisibleWidget = new CaptchaWidget($provider, $altcha);
        $invisibleWidget->form = 'login';
        $invisibleWidget->skin = 'shadcn';
        $invisibleWidget->mode = 'invisible';
        $invisibleHtml = $twig->render('components/captcha_widget.html.twig', ['this' => $invisibleWidget]);

        self::assertMatchesRegularExpression(
            '/<div\s+data-live-ignore\s+data-liveux--captcha-target="body"\s+class="liveux-captcha__body"\s+hidden="until-found">/',
            $invisibleHtml,
            'Invisible mode with a styled skin must also emit hidden="until-found" on .liveux-captcha__body until captcha.css loads.',
        );

        $unstyledWidget = new CaptchaWidget($provider, $altcha);
        $unstyledWidget->form = 'login';
        $unstyledWidget->skin = 'unstyled';
        $unstyledHtml = $twig->render('components/captcha_widget.html.twig', ['this' => $unstyledWidget]);

        self::assertMatchesRegularExpression(
            '/<div\s+data-live-ignore\s+data-liveux--captcha-target="body"\s+class="liveux-captcha__body">/',
            $unstyledHtml,
            'skin="unstyled" must not emit hidden on .liveux-captcha__body because captcha.css does not style unstyled widgets.',
        );
    }

    public function testHoneypotOnlyJsonVerificationResistsMultipartSpoofingAndParserDifferentials(): void
    {
        $hpOnlyVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::DISABLED,
                honeypotEnabled: true,
                enabledForms: ['login'],
            )),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );

        // 1. Spoofed Content-Type: multipart/form-data (no boundary, empty $_POST/$_FILES) on _format=json route must still inspect raw JSON honeypot
        $spoofedMultipartReq = Request::create(
            '/api/login',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'multipart/form-data'],
            content: '{"username":"admin","password":"secret","_hp_website":"bot-filled"}',
        );
        $spoofedMultipartReq->setRequestFormat('json');
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($spoofedMultipartReq, 'login'),
            'Spoofed multipart/form-data on _format=json route with raw JSON body must not bypass honeypot.',
        );

        // 2. Legitimate empty multipart body on _format=json route must not false-positive
        $emptyMultipartReq = Request::create(
            '/api/upload',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'multipart/form-data; boundary=----EmptyBoundary'],
            content: "------EmptyBoundary--\r\n",
        );
        $emptyMultipartReq->setRequestFormat('json');
        self::assertNull(
            $hpOnlyVerifier->verifyRequest($emptyMultipartReq, 'login'),
            'Legitimate empty multipart/form-data body on _format=json route must not be rejected.',
        );

        // 3. Depth-17 JSON body with filled honeypot must be decoded (depth 512) and blocked in honeypot-only mode
        $depth17BotReq = Request::create(
            '/api/login',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: '{"username":"admin","_hp_website":"bot","pad":' . str_repeat('[', 16) . '1' . str_repeat(']', 16) . '}',
        );
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($depth17BotReq, 'login'),
            'Depth-17 JSON body with filled honeypot must not bypass honeypot-only verification.',
        );

        // 4. Depth-17 valid JSON body without honeypot must pass cleanly
        $depth17CleanReq = Request::create(
            '/api/login',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: '{"username":"admin","pad":' . str_repeat('[', 16) . '1' . str_repeat(']', 16) . '}',
        );
        self::assertNull(
            $hpOnlyVerifier->verifyRequest($depth17CleanReq, 'login'),
            'Legitimate depth-17 JSON body without honeypot must pass.',
        );

        // 5. > 64 KB whitespace-padded JSON body and malformed Content-Length must fail closed even in honeypot-only mode
        $oversizedBotReq = Request::create(
            '/api/login',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: str_repeat(' ', 66_000) . '{"username":"admin","_hp_website":"bot"}',
        );
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($oversizedBotReq, 'login'),
            'Oversized > 64 KB JSON body must fail closed in honeypot-only mode.',
        );

        $badClBotReq = Request::create(
            '/api/login',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'application/json'],
            content: '{"username":"admin","_hp_website":"bot"}',
        );
        $badClBotReq->headers->set('Content-Length', '40, 40');
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($badClBotReq, 'login'),
            'Malformed Content-Length on JSON request must fail closed in honeypot-only mode.',
        );

        // 6. Oversized JSON body on _format=json route disguised as application/x-www-form-urlencoded must also fail closed
        $disguisedOversizedReq = Request::create(
            '/api/login',
            'POST',
            [],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
            content: str_repeat(' ', 66_000) . '{"username":"admin","_hp_website":"bot"}',
        );
        $disguisedOversizedReq->setRequestFormat('json');
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($disguisedOversizedReq, 'login'),
            'Oversized JSON object disguised as form-urlencoded on _format=json route must fail closed.',
        );

        // 7. Oversized JSON body disguised as application/x-www-form-urlencoded with >64 bracket nesting levels (PHP max_input_nesting_level drops first key) must fail closed
        $nestedBypassBody = json_encode([
            'x' => str_repeat('[a]', 65) . '&ok=1',
            'username' => 'admin',
            'password' => 'secret',
            '_hp_website' => 'bot',
            'pad' => str_repeat('A', 70_000),
        ], \JSON_THROW_ON_ERROR);
        $nestedBypassReq = Request::create(
            '/api/login',
            'POST',
            ['ok' => '1","username":"admin"'],
            server: [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'CONTENT_LENGTH' => (string) strlen($nestedBypassBody),
            ],
            content: $nestedBypassBody,
        );
        $nestedBypassReq->setRequestFormat('json');
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($nestedBypassReq, 'login'),
            'Oversized JSON object disguised as form-urlencoded with max_input_nesting_level key drop must fail closed.',
        );

        // 8. Legitimate > 64 KB URL-encoded HTML form on _format=json route must still pass when clean
        $largeFormBody = 'email=user%40example.com&message=' . str_repeat('a', 70_000);
        $largeFormReq = Request::create(
            '/api/contact',
            'POST',
            ['email' => 'user@example.com', 'message' => str_repeat('a', 70_000)],
            server: [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'CONTENT_LENGTH' => (string) strlen($largeFormBody),
            ],
            content: $largeFormBody,
        );
        $largeFormReq->setRequestFormat('json');
        self::assertNull(
            $hpOnlyVerifier->verifyRequest($largeFormReq, 'login'),
            'Legitimate > 64 KB URL-encoded form post on _format=json route must still pass.',
        );

        // 9. Oversized Content-Length header followed by malformed or conflicting Content-Length header must still fail closed regardless of header order
        foreach ([['70000', 'invalid'], ['70000', '20']] as $headerOrder) {
            $orderedClReq = Request::create(
                '/api/login',
                'POST',
                ['ok' => '1'],
                server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
                content: '{"_hp_website":"bot"}',
            );
            $orderedClReq->setRequestFormat('json');
            $orderedClReq->headers->set('Content-Length', $headerOrder);
            self::assertNotNull(
                $hpOnlyVerifier->verifyRequest($orderedClReq, 'login'),
                'Oversized Content-Length followed by malformed/conflicting header must fail closed: ' . implode(',', $headerOrder),
            );
        }

        // 10. Unreadable request streams (non-resource or throwing getContent(true)) must fail closed in honeypot-only mode
        $nonResourceJsonReq = new class([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json']) extends Request {
            public function getContent(bool $asResource = false): string|false
            {
                return false;
            }
        };
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($nonResourceJsonReq, 'login'),
            'Non-resource getContent(true) on application/json must fail closed in honeypot-only mode.',
        );

        $throwingFormJsonReq = new class([], ['{"_hp_website":"bot"}' => ''], [], [], [], ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded']) extends Request {
            public function getContent(bool $asResource = false): string
            {
                throw new \RuntimeException('Stream read failure');
            }
        };
        $throwingFormJsonReq->setRequestFormat('json');
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($throwingFormJsonReq, 'login'),
            'Throwing getContent(true) on form-urlencoded JSON-looking body must fail closed in honeypot-only mode.',
        );

        $nonResourceOversizedFormReq = new class([], ['b' => '1'], [], [], [], ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded', 'CONTENT_LENGTH' => '70000']) extends Request {
            public function getContent(bool $asResource = false): string|false
            {
                return false;
            }
        };
        $nonResourceOversizedFormReq->setRequestFormat('json');
        self::assertNotNull(
            $hpOnlyVerifier->verifyRequest($nonResourceOversizedFormReq, 'login'),
            'Non-resource getContent(true) on oversized form-urlencoded _format=json request must fail closed.',
        );

        // 11. When both CAPTCHA and honeypot are disabled, oversized JSON passes cleanly
        $fullyDisabledVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::DISABLED,
                honeypotEnabled: false,
            )),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        self::assertNull(
            $fullyDisabledVerifier->verifyRequest($oversizedBotReq, 'login'),
            'Fully disabled verifier (CAPTCHA and honeypot both off) must not reject oversized JSON.',
        );
    }

    public function testTurnstileActionCollisionAcceptEncodingIdnaAndDuplicateLoginRoutes(): void
    {
        // 1. Simple [a-zA-Z0-9_-]{1,32} form codes stay unchanged while colliding or >32-char codes get distinct SHA-256 suffixes
        self::assertSame('login', TurnstileService::normalizeAction('login'));
        self::assertSame('user_login', TurnstileService::normalizeAction('user_login'));
        $dotAction = TurnstileService::normalizeAction('user.login');
        $colonAction = TurnstileService::normalizeAction('user:login');
        self::assertNotNull($dotAction);
        self::assertNotNull($colonAction);
        self::assertNotSame('user_login', $dotAction);
        self::assertNotSame('user_login', $colonAction);
        self::assertNotSame($dotAction, $colonAction);
        self::assertMatchesRegularExpression('/^[a-zA-Z0-9_-]{1,32}\z/', $dotAction);
        self::assertMatchesRegularExpression('/^[a-zA-Z0-9_-]{1,32}\z/', $colonAction);

        $longA = TurnstileService::normalizeAction('checkout_shipping_address_step_1a');
        $longB = TurnstileService::normalizeAction('checkout_shipping_address_step_1b');
        self::assertNotNull($longA);
        self::assertNotNull($longB);
        self::assertNotSame($longA, $longB);
        self::assertSame(32, strlen($longA));
        self::assertSame(32, strlen($longB));

        // 2. TurnstileService sends Accept-Encoding: identity so compressed responses cannot bypass streaming MAX_RESPONSE_BYTES
        $capturedHeaders = [];
        $identityClient = new MockHttpClient(static function (string $method, string $url, array $options) use (&$capturedHeaders, $dotAction): MockResponse {
            $capturedHeaders = is_array($options['normalized_headers'] ?? null) ? $options['normalized_headers'] : [];

            return new MockResponse(json_encode(['success' => true, 'action' => $dotAction], \JSON_THROW_ON_ERROR));
        });
        $ts = new TurnstileService(httpClient: $identityClient, enforceAction: true);
        self::assertTrue($ts->verify('secret', 'valid-token', '192.0.2.1', 'user.login'));
        self::assertSame(['Accept-Encoding: identity'], $capturedHeaders['accept-encoding'] ?? []);
        self::assertFalse($ts->verify('secret', 'valid-token', '192.0.2.1', 'user:login'));

        // 3. IDNA hostname normalization matches between compile-time Configuration and runtime TurnstileService
        if (\function_exists('idn_to_ascii')) {
            $ideographicService = new TurnstileService(allowedHostnames: ['example.com。']);
            self::assertSame(['example.com'], $ideographicService->getAllowedHostnames());

            $config = new Configuration();
            $processor = new Processor();
            foreach (['。example.com', 'example。。com', 'example.com／evil', 'example.com：443', 'evil.com＠example.com'] as $badIdnaHost) {
                try {
                    $processor->processConfiguration($config, [['turnstile' => ['allowed_hostnames' => [$badIdnaHost]]]]);
                    self::fail('Compile-time Configuration must reject invalid IDNA hostname: ' . $badIdnaHost);
                } catch (InvalidConfigurationException) {
                    $this->addToAssertionCount(1);
                }

                try {
                    new TurnstileService(allowedHostnames: [$badIdnaHost]);
                    self::fail('Runtime TurnstileService must reject invalid IDNA hostname: ' . $badIdnaHost);
                } catch (\InvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
            }
        }

        // 4. Duplicate normalized login_routes paths with conflicting form codes must fail fast
        $dummyVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['*'])),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        $sameScopeSub = new LoginCaptchaSubscriber($dummyVerifier, new RequestStack(), [
            '/login' => 'login',
            '/login/' => 'login',
        ]);
        self::assertInstanceOf(LoginCaptchaSubscriber::class, $sameScopeSub);
        try {
            new LoginCaptchaSubscriber($dummyVerifier, new RequestStack(), [
                '/login' => 'login',
                '/login/' => 'admin_login',
            ]);
            self::fail('Expected InvalidArgumentException for conflicting normalized login_routes paths.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // 5. Real POST JSON request overridden to GET (unpatched Symfony 6.4/7.4) must not accept query-string _captcha_token
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $validQueryToken = $this->solve($altcha->createChallenge(5000, 'login'));
        self::assertNotNull($validQueryToken);
        $postJsonVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $postJsonOverrideGet = new class([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json'], '{"username":"admin"}') extends Request {
            public function getMethod(): string
            {
                return 'GET';
            }
        };
        $postJsonOverrideGet->query->set('_captcha_token', $validQueryToken);
        self::assertNotNull(
            $postJsonVerifier->verifyRequest($postJsonOverrideGet, 'login'),
            'Real POST JSON request overridden to GET must not read _captcha_token from query string.',
        );

        // 6. CaptchaVerifier::verify() handles float timestamps (32-bit PHP hrtime(true)) without TypeError
        $recordMethod = new \ReflectionMethod(CaptchaVerifier::class, 'record');
        $startedParam = $recordMethod->getParameters()[4];
        self::assertStringContainsString('float', (string) $startedParam->getType());

        // 7. Oversized whitespace-padded token is rejected before trim()
        $paddedTurnstileCalls = 0;
        $paddedClient = new MockHttpClient(static function () use (&$paddedTurnstileCalls): MockResponse {
            ++$paddedTurnstileCalls;

            return new MockResponse('{"success":true}');
        });
        $paddedTs = new TurnstileService(httpClient: $paddedClient);
        self::assertFalse($paddedTs->verify('secret', str_repeat(' ', 5000) . 'tok'));
        self::assertSame(0, $paddedTurnstileCalls);

        // 8. Twig template must preserve form="0" and liveModel="0" attributes
        $twig = new \Twig\Environment(new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'));
        $twig->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));
        $zeroFormWidget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, altchaDifficulty: 5000, enabledForms: ['*'])),
            $altcha,
        );
        $zeroFormWidget->form = 'login';
        $zeroFormWidget->formAttr = '0';
        $zeroFormWidget->tokenName = '0';
        $zeroFormWidget->liveModel = '0';
        $zeroFormWidget->honeypotLiveModel = '0';
        $zeroFormHtml = $twig->render('components/captcha_widget.html.twig', ['this' => $zeroFormWidget]);
        self::assertSame(
            2,
            substr_count($zeroFormHtml, 'form="0"'),
            'CaptchaWidget template must emit form="0" on both honeypot and hidden token inputs.',
        );
        self::assertSame(
            2,
            substr_count($zeroFormHtml, 'data-model="norender|0"'),
            'CaptchaWidget template must emit data-model="norender|0" on both honeypot and hidden token inputs when liveModel and honeypotLiveModel are "0".',
        );

        // 9. Compile-time Configuration and CaptchaBundle reject whitespace- and normalized-path-colliding login_routes
        $lrConfig = new Configuration();
        $lrProcessor = new Processor();
        foreach ([
            ['/login' => 'login', ' /login ' => 'other_form'],
            ['app_login' => 'login', 'app_login ' => 'other_form'],
            ['/login' => 'login_a', '/login/' => 'login_b'],
            ['//login' => 'login_a', '/%6cogin' => 'login_b'],
        ] as $collidingRoutes) {
            try {
                $lrProcessor->processConfiguration($lrConfig, [['login_routes' => $collidingRoutes]]);
                self::fail('Configuration must reject conflicting login_routes keys: ' . json_encode($collidingRoutes));
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
        }

        // 10. CaptchaVerifier::verifyRequest() and verify() reject > 4096-byte tokens as token_invalid without falling back to cf-turnstile-response
        $padAltcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $validPaddedTok = $this->solve($padAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($validPaddedTok);
        $padVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $padAltcha,
            new TurnstileService(new MockHttpClient()),
        );
        $padReq = Request::create('/login', 'POST', ['_captcha_token' => str_repeat(' ', 5000) . $validPaddedTok]);
        $padRes = $padVerifier->verifyRequest($padReq, 'login');
        self::assertSame('Security verification is invalid or expired. Please verify again.', $padRes, 'Oversized primary token must report token_invalid, not token_missing.');
        self::assertSame('Security verification is invalid or expired. Please verify again.', $padVerifier->verify(str_repeat(' ', 5000) . $validPaddedTok, 'login'));

        $tsFallbackClient = new MockHttpClient(static fn (): MockResponse => new MockResponse('{"success":true}'));
        $tsOversizedVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::TURNSTILE,
                turnstileSiteKey: 'site-key',
                turnstileSecretKey: 'secret-key',
                enabledForms: ['login'],
            )),
            $padAltcha,
            new TurnstileService($tsFallbackClient),
        );
        $oversizedWithFallback = Request::create('/login', 'POST', [
            '_captcha_token' => str_repeat('a', 4097),
            'cf-turnstile-response' => 'valid-token',
        ]);
        self::assertSame(
            'Security verification is invalid or expired. Please verify again.',
            $tsOversizedVerifier->verifyRequest($oversizedWithFallback, 'login'),
            'Oversized primary token must not fall back to cf-turnstile-response.',
        );

        // 11. CaptchaBundle::loadExtension() skips %env(...)% placeholders during compile-time login_routes conflict checks
        $envContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder(
            new \Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag([
                'kernel.environment' => 'test',
                'kernel.debug' => true,
                'kernel.build_dir' => sys_get_temp_dir(),
                'kernel.cache_dir' => sys_get_temp_dir(),
            ]),
        );
        $bundle = new \LiveUX\CaptchaBundle\CaptchaBundle();
        $envContainer->registerExtension($bundle->getContainerExtension() ?? throw new \RuntimeException('Missing extension'));
        $envContainer->loadFromExtension('liveux_captcha', [
            'login_routes' => [
                '/login' => 'login',
                '/login/' => '%env(CAPTCHA_LOGIN_FORM)%',
            ],
        ]);
        $envContainer->getCompilerPassConfig()->setOptimizationPasses([]);
        $envContainer->getCompilerPassConfig()->setRemovingPasses([]);
        $envContainer->compile();
        $envRouteMap = $envContainer->getDefinition(LoginCaptchaSubscriber::class)->getArgument('$routeFormMap');
        self::assertIsArray($envRouteMap);
        self::assertSame(['/login', '/login/'], array_keys($envRouteMap), 'Distinct raw login_routes keys with %env(...)% value must both be retained.');
        self::assertSame('login', $envRouteMap['/login']);

        // 12. TurnstileService uses non-transitional UTS #46 IDNA mapping (preserving ß and ZWJ)
        if (\function_exists('idn_to_ascii')) {
            $idnaClient = new MockHttpClient(static fn (string $method, string $url): MockResponse => new MockResponse('{"success":true,"hostname":"strasse.de"}'));
            $idnaService = new TurnstileService($idnaClient, allowedHostnames: ["stra\u{00DF}e.de"]);
            self::assertFalse($idnaService->verify('secret-key', 'tok'), 'Non-transitional IDNA must not map straße.de to strasse.de.');

            $idnaValidClient = new MockHttpClient(static fn (): MockResponse => new MockResponse('{"success":true,"hostname":"xn--strae-oqa.de"}'));
            $idnaValidService = new TurnstileService($idnaValidClient, allowedHostnames: ["stra\u{00DF}e.de"]);
            self::assertTrue($idnaValidService->verify('secret-key', 'tok'), 'Non-transitional IDNA must match straße.de against xn--strae-oqa.de.');

            $zwjClient = new MockHttpClient(static fn (): MockResponse => new MockResponse('{"success":true,"hostname":"ex\u200dample.com"}'));
            $zwjService = new TurnstileService($zwjClient, allowedHostnames: ['example.com']);
            self::assertFalse($zwjService->verify('secret-key', 'tok'), 'Non-transitional IDNA must not strip ZWJ to match example.com.');
        }

        // 13. TurnstileService rejects non-null non-string action even when enforce_action is false
        $badActionClient = new MockHttpClient(static fn (): MockResponse => new MockResponse('{"success":true,"hostname":"example.com","action":["unexpected"]}'));
        $badActionService = new TurnstileService($badActionClient, allowedHostnames: ['example.com'], enforceAction: false);
        self::assertFalse($badActionService->verify('secret-key', 'tok', expectedAction: 'login'), 'Non-string action in siteverify response must fail closed.');

        // 14. CaptchaVerifier trims Content-Length strictly with RFC 9110 OWS (SP / HTAB), rejecting NUL
        $hpOnlyVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: true)),
            $padAltcha,
            new TurnstileService(new MockHttpClient()),
        );
        $nulLengthReq = Request::create('/api/login', 'POST', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_CONTENT_LENGTH' => "18\x00",
        ], '{"_hp_website":""}');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($nulLengthReq, 'login'), 'Malformed Content-Length containing NUL must fail closed.');

        // 15. _format=json route with multipart/form-data and populated request bag must still inspect raw JSON body
        $mpJsonReq = Request::create('/api/login', 'POST', ['x' => '1'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], '{"username":"a","password":"b","_hp_website":"bot"}');
        $mpJsonReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($mpJsonReq, 'login'), '_format=json with multipart/form-data must still inspect raw JSON body for honeypot.');
        $mpCleanReq = Request::create('/api/login', 'POST', ['x' => '1'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], "--abc\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--abc--\r\n");
        $mpCleanReq->setRequestFormat('json');
        self::assertNull($hpOnlyVerifier->verifyRequest($mpCleanReq, 'login'), 'Genuine multipart body on _format=json must still pass when honeypot is clean.');

        // 16. Whitespace-padded > 64 KB JSON body and stream errors on _format=json + multipart/form-data must fail closed
        $paddedMpJsonReq = Request::create('/api/login', 'POST', ['x' => '1'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=---abc',
        ], str_repeat(' ', 65537) . '{"username":"a","password":"b","_hp_website":"bot"}');
        $paddedMpJsonReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($paddedMpJsonReq, 'login'), 'Whitespace-padded > 64 KB JSON body on multipart _format=json must fail closed.');

        $badStreamReq = new class([], ['x' => '1'], [], [], [], ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/login', 'CONTENT_TYPE' => 'multipart/form-data; boundary=---abc']) extends Request {
            public function getContent(bool $asResource = false): string|false
            {
                return false;
            }
        };
        $badStreamReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($badStreamReq, 'login'), 'Unreadable stream on multipart _format=json must fail closed.');

        // 17. TurnstileService::normalizeAllowedHostname() rejects backslashes and ASCII control characters
        foreach (['a\\b.com', "a\x00b.com", "a\x1fb.com", "a\x7fb.com"] as $invalidHost) {
            try {
                TurnstileService::normalizeAllowedHostname($invalidHost);
                self::fail('Expected InvalidArgumentException for invalid hostname: ' . bin2hex($invalidHost));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // 18. _format=json + multipart/form-data accepts RFC 2046 preamble before boundary and rejects conflicting/malformed Content-Length headers
        $preambleBody = "This is a multi-part message in MIME format.\r\n--abc\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--abc--\r\n";
        $preambleReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], $preambleBody);
        $preambleReq->setRequestFormat('json');
        self::assertNull($hpOnlyVerifier->verifyRequest($preambleReq, 'login'), 'Valid RFC 2046 multipart preamble on _format=json must pass.');

        $conflictClReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], '');
        $conflictClReq->headers->set('Content-Length', ['0', '21']);
        $conflictClReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($conflictClReq, 'login'), 'Conflicting Content-Length headers on multipart _format=json must fail closed.');

        $malformedClReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
            'HTTP_CONTENT_LENGTH' => '10, 20',
        ], '');
        $malformedClReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($malformedClReq, 'login'), 'Malformed Content-Length header on multipart _format=json must fail closed.');

        // 19. extractMultipartBoundary() parses RFC 9110 quoted params, ltrim preserves NUL/VT, and boundary must be a full delimiter line
        $quotedParamReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; note="foo; boundary=fake; x=1"; boundary=real',
        ], "This is a preamble\r\n--real\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--real--\r\n");
        $quotedParamReq->setRequestFormat('json');
        self::assertNull($hpOnlyVerifier->verifyRequest($quotedParamReq, 'login'), 'Quoted param containing boundary= must not hide the real boundary.');

        $fakeBoundaryReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; note="foo; boundary=fake; x=1"',
        ], "not-json\n--fake");
        $fakeBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($fakeBoundaryReq, 'login'), 'Fake boundary inside quoted parameter must not bypass JSON check.');

        $nulMultipartReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=real',
        ], "\x00--not-multipart");
        $nulMultipartReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($nulMultipartReq, 'login'), 'Leading NUL byte must not be stripped before -- multipart check.');

        $prefixBoundaryReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=real',
        ], "not-json\n--real2");
        $prefixBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($prefixBoundaryReq, 'login'), 'Boundary prefix match (--real2) must not be accepted as delimiter line (--real).');

        // 20. inspectMultipartJsonOverride() returns empty payload on error branches even when honeypotEnabled is false, handles truncated \z, empty/duplicate Content-Type params, and conflicting Content-Type headers
        $noHpAltchaVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, honeypotEnabled: false, enabledForms: ['login'])),
            $padAltcha,
            new TurnstileService(new MockHttpClient()),
        );
        $validAltchaForMp = $this->solve($padAltcha->createChallenge(5000, 'login'));
        self::assertNotNull($validAltchaForMp);
        $clErrMpReq = Request::create('/api/login', 'POST', ['_captcha_token' => $validAltchaForMp], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], '');
        $clErrMpReq->headers->set('Content-Length', ['5', '99']);
        $clErrMpReq->setRequestFormat('json');
        self::assertNotNull($noHpAltchaVerifier->verifyRequest($clErrMpReq, 'login'), 'Conflicting Content-Length on multipart _format=json must drop $form token even when honeypotEnabled is false.');

        $truncBoundaryReq = Request::create('/api/login', 'POST', ['x' => '1'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], str_repeat('x', 65530) . "\r\n--abcXYZ\r\n");
        $truncBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($truncBoundaryReq, 'login'), 'Truncated 65537-byte buffer must not match \\z as a delimiter line.');

        $emptyParamReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; ; boundary=abc',
        ], "preamble\r\n--abc\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--abc--\r\n");
        $emptyParamReq->setRequestFormat('json');
        self::assertNull($hpOnlyVerifier->verifyRequest($emptyParamReq, 'login'), 'RFC 9110 empty media-type parameters (; ;) must still locate boundary.');

        $dupBoundaryReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=first; boundary=second',
        ], "preamble\r\n--first\r\n");
        $dupBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($dupBoundaryReq, 'login'), 'Duplicate boundary parameters must be rejected.');

        $multiCtReq = Request::create('/api/login', 'POST', [], [], [], [], '{"_hp_website":"bot"}');
        $multiCtReq->headers->set('Content-Type', ['multipart/form-data; boundary=abc', 'application/json']);
        self::assertNotNull($hpOnlyVerifier->verifyRequest($multiCtReq, 'login'), 'Conflicting Content-Type headers must fail closed.');

        // 21. Empty/parameter-only Content-Type before JSON, conflicting multipart boundaries, trailing OWS, and leading -- bypass
        $emptyFirstCtReq = Request::create('/api/login', 'POST', [], [], [], [], '{"_hp_website":"bot"}');
        $emptyFirstCtReq->headers->set('Content-Type', ['', 'application/json']);
        self::assertNotNull($hpOnlyVerifier->verifyRequest($emptyFirstCtReq, 'login'), 'Empty Content-Type header before application/json must fail closed.');

        $multiMpBoundaryReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [], "preamble\r\n--abc\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--abc--\r\n");
        $multiMpBoundaryReq->headers->set('Content-Type', ['multipart/form-data; boundary=abc', 'multipart/form-data; boundary=xyz']);
        $multiMpBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($multiMpBoundaryReq, 'login'), 'Conflicting multipart boundary headers must fail closed.');

        $trailingOwsReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => "multipart/form-data; boundary=abc \t",
        ], "preamble\r\n--abc\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--abc--\r\n");
        $trailingOwsReq->setRequestFormat('json');
        self::assertNull($hpOnlyVerifier->verifyRequest($trailingOwsReq, 'login'), 'Trailing SP/HTAB OWS on Content-Type must be accepted.');

        $leadingDashDupBoundaryReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=first; boundary=second',
        ], "--first\r\n");
        $leadingDashDupBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($leadingDashDupBoundaryReq, 'login'), 'Leading -- body must not short-circuit boundary validation.');

        $leadingDashOversizedReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc',
        ], str_repeat(' ', 65535) . '--abc');
        $leadingDashOversizedReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($leadingDashOversizedReq, 'login'), 'Oversized leading -- prefix without newline must fail closed.');

        // 22. Conflicting/duplicate/invalid multipart boundary headers fail closed even on empty PHP-FPM body or valid JSON body
        $emptyConflictingMpReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [], '');
        $emptyConflictingMpReq->headers->set('Content-Type', ['multipart/form-data; boundary=abc', 'multipart/form-data; boundary=xyz']);
        $emptyConflictingMpReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($emptyConflictingMpReq, 'login'), 'Conflicting multipart boundary headers must fail closed even on empty body.');

        $validJsonDupBoundaryReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc; boundary=xyz',
        ], '{"username":"alice"}');
        $validJsonDupBoundaryReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($validJsonDupBoundaryReq, 'login'), 'Duplicate boundary parameters must fail closed even on valid JSON body.');

        $invalidParamEmptyBodyReq = Request::create('/api/login', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc; garbage',
        ], '');
        $invalidParamEmptyBodyReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($invalidParamEmptyBodyReq, 'login'), 'Invalid trailing multipart parameter must fail closed even on empty body.');

        // 23. TurnstileService::normalizeAllowedHostname() enforces RFC 1123 syntax and length <= 253
        foreach (['example.com;foo', 'example.com%2f', '[example.com]', 'example.com(80)', 'example.com,evil.com', str_repeat('a', 64) . '.com', str_repeat('a.', 127) . 'a'] as $badRfcHost) {
            try {
                TurnstileService::normalizeAllowedHostname($badRfcHost);
                self::fail('Expected InvalidArgumentException for non-RFC-1123 Turnstile hostname: ' . $badRfcHost);
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        // Control characters in Turnstile siteverify hostname must fail allowed_hostnames check instead of being trimmed away.
        $ctrlHostClient = new MockHttpClient([
            new MockResponse(json_encode(['success' => true, 'hostname' => "example.com\n"], \JSON_THROW_ON_ERROR)),
        ]);
        $ctrlTurnstile = new TurnstileService($ctrlHostClient, allowedHostnames: ['example.com']);
        self::assertFalse(
            $ctrlTurnstile->verify('1x00000000000000000000AA', 'token-ctrl-host'),
            'Turnstile hostname containing a trailing newline must not match allowed_hostnames.',
        );
        self::assertSame('127.0.0.1', TurnstileService::normalizeAllowedHostname('127.0.0.1'));
        self::assertSame('localhost', TurnstileService::normalizeAllowedHostname('LOCALHOST.'));

        // 24. TurnstileService::sanitizeForLog() strips Unicode C1 controls and preserves valid UTF-8 boundaries
        $sanitizedMethod = new \ReflectionMethod(TurnstileService::class, 'sanitizeForLog');
        $sanitized = $sanitizedMethod->invoke(null, str_repeat('ü', 127) . "\u{0085}\u{009B}" . 'x');
        self::assertIsString($sanitized);
        self::assertStringNotContainsString("\u{0085}", $sanitized);
        self::assertStringNotContainsString("\u{009B}", $sanitized);
        self::assertTrue(mb_check_encoding($sanitized, 'UTF-8'));
        self::assertSame(128, mb_strlen($sanitized, 'UTF-8'));

        // 25. Non-JSON HTML multipart uploads accept unquoted RFC 2046 bcharsnospace boundaries while keeping smuggling checks active
        $htmlUploadReq = Request::create('/upload', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=----=_NextPart_001',
        ], '');
        self::assertNull($hpOnlyVerifier->verifyRequest($htmlUploadReq, 'login'), 'Standard HTML upload with RFC 2046 boundary must pass.');

        $commaJoinedUploadReq = Request::create('/upload', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc, multipart/form-data; boundary=xyz',
        ], '');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($commaJoinedUploadReq, 'login'), 'Comma-joined Content-Type header must still fail closed on non-JSON routes.');

        $jsonRfc2046Req = Request::create('/api/upload', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=----=_NextPart_001',
        ], '');
        $jsonRfc2046Req->setRequestFormat('json');
        self::assertNull($hpOnlyVerifier->verifyRequest($jsonRfc2046Req, 'login'), 'Valid RFC 2046 boundary parameter must pass on JSON format routes.');

        $jsonBadExtParamReq = Request::create('/api/upload', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc; ext=a=b',
        ], '');
        $jsonBadExtParamReq->setRequestFormat('json');
        self::assertNotNull($hpOnlyVerifier->verifyRequest($jsonBadExtParamReq, 'login'), 'Non-boundary unquoted parameters must stay strict RFC 9110 tchar on JSON format routes.');

        // 25b. Long quoted Content-Type parameters must not exhaust PCRE2 JIT stack and trigger false honeypot errors
        $longQuotedParamReq = Request::create('/upload', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc; ext="' . str_repeat('x', 10000) . '"',
        ], '');
        self::assertNull($hpOnlyVerifier->verifyRequest($longQuotedParamReq, 'login'));

        $escapedQuotedParamReq = Request::create('/upload', 'POST', ['username' => 'alice'], [], [], [
            'CONTENT_TYPE' => 'multipart/form-data; boundary=abc; ext="' . str_repeat('\\a', 8500) . '"',
        ], '');
        self::assertNull($hpOnlyVerifier->verifyRequest($escapedQuotedParamReq, 'login'));

        // 25c. TurnstileService::normalizeAction() replaces UTF-8 code points (matching JS /gu) instead of raw bytes
        self::assertSame('ileti_im_505d0da7afd', TurnstileService::normalizeAction('iletişim'));

        $invalidUtf8Config = new Configuration();
        try {
            (new Processor())->processConfiguration($invalidUtf8Config, [['provider' => "\xFF"]]);
            self::fail('Expected InvalidConfigurationException for invalid UTF-8 provider scalar.');
        } catch (InvalidConfigurationException $e) {
            self::assertStringContainsString('(invalid UTF-8)', $e->getMessage());
        }
        try {
            (new Processor())->processConfiguration($invalidUtf8Config, [['provider' => \NAN]]);
            self::fail('Expected InvalidConfigurationException for NAN provider scalar.');
        } catch (InvalidConfigurationException $e) {
            self::assertStringContainsString('The value float is not allowed', $e->getMessage());
        }
        $invalidUtf8Sanitized = $sanitizedMethod->invoke(null, "\xFF\xC2\x85\xC2\x9B[31mBOOM");
        self::assertIsString($invalidUtf8Sanitized);
        self::assertStringNotContainsString("\xC2\x85", $invalidUtf8Sanitized);
        self::assertStringNotContainsString("\xC2\x9B", $invalidUtf8Sanitized);
        $nestedC1Sanitized = $sanitizedMethod->invoke(null, "\xFF\xC2\x00\x9B\xC2\xC2\x9B\x9B");
        self::assertIsString($nestedC1Sanitized);
        self::assertStringNotContainsString("\xC2\x9B", $nestedC1Sanitized);

        // 26. Numeric Content-Type essence ("0", "123") must not throw TypeError under strict_types
        foreach (['0', '123'] as $numericContentType) {
            $numericCtReq = Request::create('/login', 'POST', ['username' => 'alice'], [], [], [
                'CONTENT_TYPE' => $numericContentType,
            ], '');
            self::assertNull($hpOnlyVerifier->verifyRequest($numericCtReq, 'login'));
        }

        // 27. LiveUXProfilerHubPass preserves existing panels registered via named '$panels' argument
        $hubContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $hubContainer->register('profiler', \stdClass::class);
        $hubContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', [
                ['id' => 'other_liveux', 'label' => 'Other', 'template' => '@Other/panel.html.twig', 'priority' => 10],
            ]);
        $hubContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($hubContainer);
        $hubArgs = $hubContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArguments();
        self::assertArrayHasKey('$panels', $hubArgs);
        self::assertArrayNotHasKey(0, $hubArgs);
        self::assertIsArray($hubArgs['$panels']);
        self::assertCount(2, $hubArgs['$panels']);

        $bothArgsContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $bothArgsContainer->register('profiler', \stdClass::class);
        $bothArgsContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument(0, [
                ['id' => 'positional', 'label' => 'Pos', 'template' => '@Pos/panel.html.twig', 'priority' => 5],
            ])
            ->setArgument('$panels', [
                ['id' => 'named', 'label' => 'Named', 'template' => '@Named/panel.html.twig', 'priority' => 10],
            ]);
        $bothArgsContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($bothArgsContainer);
        $bothArgs = $bothArgsContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArguments();
        self::assertIsArray($bothArgs['$panels']);
        self::assertCount(2, $bothArgs['$panels']);
        self::assertSame(['liveux_captcha', 'named'], array_column($bothArgs['$panels'], 'id'));

        // 27b. Reverse order (named '$panels' first, positional 0 second), ChildDefinition index_0/inherited args, static %param%, and dynamic Reference
        $revArgsContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $revArgsContainer->register('profiler', \stdClass::class);
        $revArgsContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', [
                ['id' => 'named', 'label' => 'Named', 'template' => '@Named/panel.html.twig', 'priority' => 10],
            ])
            ->setArgument(0, [
                ['id' => 'positional', 'label' => 'Pos', 'template' => '@Pos/panel.html.twig', 'priority' => 5],
            ]);
        $revArgsContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($revArgsContainer);
        $revArgs = $revArgsContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArguments();
        self::assertIsArray($revArgs[0]);
        self::assertSame(['liveux_captcha', 'positional'], array_column($revArgs[0], 'id'));

        $childContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $childContainer->register('profiler', \stdClass::class);
        $childContainer->register('liveux.hub.parent', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setAbstract(true)
            ->setArgument(0, [
                ['id' => 'parent_pos', 'label' => 'Parent', 'template' => '@Parent/panel.html.twig', 'priority' => 1],
            ]);
        $childHub = (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.parent'))
            ->setPublic(true)
            ->replaceArgument(0, [
                ['id' => 'child_pos', 'label' => 'Child', 'template' => '@Child/panel.html.twig', 'priority' => 5],
            ]);
        $childContainer->setDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, $childHub);
        $childContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($childContainer);
        $childContainer->compile();
        $childCollector = $childContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $childCollector);
        self::assertSame(['liveux_captcha', 'child_pos'], array_column($childCollector->getPanels(), 'id'));

        $childNamedParentContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $childNamedParentContainer->register('profiler', \stdClass::class);
        $childNamedParentContainer->register('liveux.hub.named_parent', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setAbstract(true)
            ->setArgument('$panels', [
                ['id' => 'parent_named', 'label' => 'ParentNamed', 'template' => '@Parent/panel.html.twig', 'priority' => 5],
            ]);
        $childNamedParentContainer->setDefinition(
            \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID,
            (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.named_parent'))->setPublic(true),
        );
        $childNamedParentContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($childNamedParentContainer);
        $childNamedParentContainer->compile();
        $childNamedCollector = $childNamedParentContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $childNamedCollector);
        self::assertSame(['liveux_captcha', 'parent_named'], array_column($childNamedCollector->getPanels(), 'id'));

        $paramHubContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $paramHubContainer->register('profiler', \stdClass::class);
        $paramHubContainer->setParameter('test_liveux_panels', [
            ['id' => ' liveux_captcha ', 'label' => '   ', 'template' => '@Old/panel.html.twig', 'priority' => 1],
            ['id' => 'param_panel', 'label' => 'Param', 'template' => '@Param/panel.html.twig', 'priority' => 10],
        ]);
        $paramHubContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setArgument('$panels', '%test_liveux_panels%');
        $paramHubContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($paramHubContainer);
        $paramHubContainer->compile();
        $paramCollector = $paramHubContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $paramCollector);
        self::assertSame(['liveux_captcha', 'param_panel'], array_column($paramCollector->getPanels(), 'id'));

        $refHubContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $refHubContainer->register('profiler', \stdClass::class);
        $panelsRef = new \Symfony\Component\DependencyInjection\Reference('custom_panels_array');
        $refHubContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $panelsRef);
        $refHubContainer->register('captcha_panel_def', \stdClass::class)
            ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                'id' => 'liveux_captcha',
                'label' => 'Captcha',
                'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                'priority' => 60,
            ]);
        (new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass())->process($refHubContainer);
        self::assertSame($panelsRef, $refHubContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        // 27c. Aliased hub and parent definitions, numeric/index_00 ChildDefinition args, 9-hop param chains, resolved ParameterBag escaping, and dynamic/invalid panel entries
        $addCaptchaPanelTag = static function (\Symfony\Component\DependencyInjection\ContainerBuilder $c): void {
            $c->register('captcha_panel_def', \stdClass::class)
                ->addTag(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::PANEL_TAG, [
                    'id' => 'liveux_captcha',
                    'label' => 'Captcha',
                    'template' => '@LiveUXCaptcha/profiler/captcha.html.twig',
                    'priority' => 60,
                ]);
        };
        $pass = new \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass();

        // Aliased HUB_SERVICE_ID keeps alias and merges into target definition
        $aliasedHubContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $aliasedHubContainer->register('profiler', \stdClass::class);
        $aliasedHubContainer->register('acme.custom_hub', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setArgument('$panels', [['id' => 'acme', 'label' => 'Acme', 'template' => '@Acme/panel.html.twig', 'priority' => 5]]);
        $aliasedHubContainer->setAlias(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, 'acme.custom_hub')->setPublic(true);
        $addCaptchaPanelTag($aliasedHubContainer);
        $pass->process($aliasedHubContainer);
        self::assertTrue($aliasedHubContainer->hasAlias(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID));
        $aliasedHubContainer->compile();
        $aliasedCollector = $aliasedHubContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $aliasedCollector);
        self::assertSame(['liveux_captcha', 'acme'], array_column($aliasedCollector->getPanels(), 'id'));

        // ChildDefinition whose parent is an alias inherits parent panels
        $aliasedParentContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $aliasedParentContainer->register('profiler', \stdClass::class);
        $aliasedParentContainer->register('liveux.hub.real_parent', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setAbstract(true)
            ->setArgument(0, [['id' => 'parent_alias_panel', 'label' => 'PA', 'template' => '@PA/p.html.twig', 'priority' => 5]]);
        $aliasedParentContainer->setAlias('liveux.hub.parent_alias', 'liveux.hub.real_parent');
        $aliasedParentContainer->setDefinition(
            \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID,
            (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.parent_alias'))->setPublic(true),
        );
        $addCaptchaPanelTag($aliasedParentContainer);
        $pass->process($aliasedParentContainer);
        $aliasedParentContainer->compile();
        $aliasedParentCollector = $aliasedParentContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $aliasedParentCollector);
        self::assertSame(['liveux_captcha', 'parent_alias_panel'], array_column($aliasedParentCollector->getPanels(), 'id'));

        // ChildDefinition with both numeric 0 and index_0 updates index_0 directly
        $bothZeroContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $bothZeroContainer->register('profiler', \stdClass::class);
        $bothZeroContainer->register('liveux.hub.empty_parent', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)->setAbstract(true);
        $bothZeroContainer->setDefinition(
            \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID,
            (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.empty_parent'))
                ->setPublic(true)
                ->addArgument([['id' => 'a', 'label' => 'A', 'template' => '@A/p.html.twig', 'priority' => 1]])
                ->replaceArgument(0, [['id' => 'b', 'label' => 'B', 'template' => '@B/p.html.twig', 'priority' => 2]]),
        );
        $addCaptchaPanelTag($bothZeroContainer);
        $pass->process($bothZeroContainer);
        $bothZeroContainer->compile();
        $bothZeroCollector = $bothZeroContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $bothZeroCollector);
        self::assertSame(['liveux_captcha', 'b'], array_column($bothZeroCollector->getPanels(), 'id'));

        // Non-canonical index_00 and numeric string '00' match ResolveChildDefinitionsPass
        $index00Container = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $index00Container->register('profiler', \stdClass::class);
        $index00Container->register('liveux.hub.p00', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setAbstract(true)
            ->setArgument(0, [['id' => 'parent_p16', 'label' => 'P16', 'template' => '@P/p.html.twig', 'priority' => 1]]);
        $index00Container->setDefinition(
            \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID,
            (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.p00'))
                ->setPublic(true)
                ->setArgument('index_0', [['id' => 'a', 'label' => 'A', 'template' => '@A/p.html.twig', 'priority' => 1]])
                ->setArgument('index_00', [['id' => 'b', 'label' => 'B', 'template' => '@B/p.html.twig', 'priority' => 2]]),
        );
        $addCaptchaPanelTag($index00Container);
        $pass->process($index00Container);
        $index00Container->compile();
        $index00Collector = $index00Container->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $index00Collector);
        self::assertSame(['liveux_captcha', 'b'], array_column($index00Collector->getPanels(), 'id'));

        $numStrContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $numStrContainer->register('profiler', \stdClass::class);
        $numStrContainer->register('liveux.hub.empty_num', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)->setAbstract(true);
        $numStrContainer->setDefinition(
            \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID,
            (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.empty_num'))
                ->setPublic(true)
                ->setArgument('00', [['id' => 'numstr', 'label' => 'N', 'template' => '@N/p.html.twig', 'priority' => 5]]),
        );
        $addCaptchaPanelTag($numStrContainer);
        $pass->process($numStrContainer);
        $numStrContainer->compile();
        $numStrCollector = $numStrContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $numStrCollector);
        self::assertSame(['liveux_captcha', 'numstr'], array_column($numStrCollector->getPanels(), 'id'));

        // Missing parent definition and self-cycle leave ChildDefinition untouched for later passes / DI errors
        $missingParentContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $missingParentContainer->register('profiler', \stdClass::class);
        $missingChild = new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.later_parent');
        $missingParentContainer->setDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, $missingChild);
        $addCaptchaPanelTag($missingParentContainer);
        $pass->process($missingParentContainer);
        self::assertSame([], $missingChild->getArguments());

        $selfCycleContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $selfCycleContainer->register('profiler', \stdClass::class);
        $selfCycleChild = (new \Symfony\Component\DependencyInjection\ChildDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID))
            ->addArgument([['id' => 'self_p', 'label' => 'S', 'template' => '@S/p.html.twig', 'priority' => 1]]);
        $selfCycleContainer->setDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, $selfCycleChild);
        $addCaptchaPanelTag($selfCycleContainer);
        $pass->process($selfCycleContainer);
        self::assertCount(1, $selfCycleChild->getArguments());

        // 9-hop parameter chain, array-element param, scalar field params, and resolved ParameterBag re-escaping
        $deepParamContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $deepParamContainer->register('profiler', \stdClass::class);
        $deepParamContainer->setParameter('other_prio', 99);
        $deepParamContainer->setParameter('dup_id', 'liveux_captcha');
        $deepParamContainer->setParameter('one_panel', ['id' => 'one', 'label' => 'One', 'template' => '@O/p.html.twig', 'priority' => '%other_prio%']);
        $deepParamContainer->setParameter('p9', [
            '%one_panel%',
            ['id' => '%dup_id%', 'label' => 'Old', 'template' => '@Old/p.html.twig', 'priority' => 1],
        ]);
        for ($i = 8; $i >= 1; --$i) {
            $deepParamContainer->setParameter('p' . $i, '%p' . ($i + 1) . '%');
        }
        $deepParamContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setArgument('$panels', '%p1%');
        $addCaptchaPanelTag($deepParamContainer);
        $pass->process($deepParamContainer);
        $deepParamContainer->compile();
        $deepCollector = $deepParamContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $deepCollector);
        self::assertSame(['one', 'liveux_captcha'], array_column($deepCollector->getPanels(), 'id'));
        self::assertSame(99, $deepCollector->getPanels()[0]['priority']);

        $escapedBagContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $escapedBagContainer->register('profiler', \stdClass::class);
        $escapedBagContainer->setParameter('other_param', 'EXPANDED');
        $escapedBagContainer->setParameter('p_esc', [['id' => 'esc', 'label' => '%%other_param%%', 'template' => '@E/p.html.twig', 'priority' => 1]]);
        $escapedBagContainer->getParameterBag()->resolve();
        $escapedBagContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setArgument('$panels', '%p_esc%');
        $addCaptchaPanelTag($escapedBagContainer);
        $pass->process($escapedBagContainer);
        $escapedBagContainer->compile();
        $escapedCollector = $escapedBagContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $escapedCollector);
        self::assertSame('%other_param%', $escapedCollector->getPanels()[1]['label']);

        // Dynamic entry Reference and invalid scalar parameter are left untouched
        $dynEntryContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $dynEntryContainer->register('profiler', \stdClass::class);
        $dynEntryRef = new \Symfony\Component\DependencyInjection\Reference('dyn_panel');
        $dynEntryContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', [$dynEntryRef]);
        $addCaptchaPanelTag($dynEntryContainer);
        $pass->process($dynEntryContainer);
        self::assertSame([$dynEntryRef], $dynEntryContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $scalarParamContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $scalarParamContainer->register('profiler', \stdClass::class);
        $scalarParamContainer->setParameter('scalar_p', 'oops');
        $scalarParamContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', '%scalar_p%');
        $addCaptchaPanelTag($scalarParamContainer);
        $pass->process($scalarParamContainer);
        self::assertSame('%scalar_p%', $scalarParamContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        // 27d. Resolved ParameterBag stops after 1 hop, inline placeholders near %/%% bail out, cross-field cycles do not mutate, array-key placeholders and nested/extra dynamic values bail out, literal null matches collectPanels()
        $oneHopContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $oneHopContainer->register('profiler', \stdClass::class);
        $oneHopContainer->setParameter('other_lbl', 'HIJACKED_LABEL');
        $oneHopContainer->setParameter('p_label', '%%other_lbl%%');
        $oneHopContainer->setParameter('p_missing', '%%missing_param%%');
        $oneHopContainer->getParameterBag()->resolve();
        $oneHopContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setArgument('$panels', [
                ['id' => 'esc1', 'label' => '%p_label%', 'template' => '@E/p.html.twig', 'priority' => 1],
                ['id' => 'esc2', 'label' => '%p_missing%', 'template' => '@E/p.html.twig', 'priority' => 1],
            ]);
        $addCaptchaPanelTag($oneHopContainer);
        $pass->process($oneHopContainer);
        $oneHopContainer->compile();
        $oneHopCollector = $oneHopContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $oneHopCollector);
        $oneHopById = array_column($oneHopCollector->getPanels(), 'label', 'id');
        self::assertSame('%other_lbl%', $oneHopById['esc1']);
        self::assertSame('%missing_param%', $oneHopById['esc2']);
        self::assertArrayHasKey('liveux_captcha', $oneHopById);

        $scalarEscContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $scalarEscContainer->register('profiler', \stdClass::class);
        $scalarEscContainer->setParameter('other_panels', [['id' => 'hijack', 'label' => 'H', 'template' => '@H/p.twig', 'priority' => 1]]);
        $scalarEscContainer->setParameter('p_scalar_esc', '%%other_panels%%');
        $scalarEscContainer->getParameterBag()->resolve();
        $scalarEscContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', '%p_scalar_esc%');
        $addCaptchaPanelTag($scalarEscContainer);
        $pass->process($scalarEscContainer);
        self::assertSame('%p_scalar_esc%', $scalarEscContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $adjPlaceholderContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $adjPlaceholderContainer->register('profiler', \stdClass::class);
        $adjPlaceholderContainer->setParameter('pct', '50');
        $adjPlaceholderPanels = [['id' => 'pct', 'label' => '%pct%%', 'template' => '@P/p.html.twig', 'priority' => 1]];
        $adjPlaceholderContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $adjPlaceholderPanels);
        $addCaptchaPanelTag($adjPlaceholderContainer);
        $pass->process($adjPlaceholderContainer);
        self::assertSame($adjPlaceholderPanels, $adjPlaceholderContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $envAdjContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $envAdjContainer->register('profiler', \stdClass::class);
        $envAdjPanels = [['id' => 'envp', 'label' => '%%%env(FOO)%%', 'template' => '@P/p.html.twig', 'priority' => 1]];
        $envAdjContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $envAdjPanels);
        $addCaptchaPanelTag($envAdjContainer);
        $pass->process($envAdjContainer);
        self::assertSame($envAdjPanels, $envAdjContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $crossCycleContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $crossCycleContainer->register('profiler', \stdClass::class);
        $crossCycleContainer->setParameter('cyc_panels', [['id' => 'x', 'label' => '%cyc_panels%', 'template' => '@X/p.html.twig', 'priority' => 1]]);
        $crossCycleContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', '%cyc_panels%');
        $addCaptchaPanelTag($crossCycleContainer);
        $pass->process($crossCycleContainer);
        self::assertSame('%cyc_panels%', $crossCycleContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $keyPlaceholderContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $keyPlaceholderContainer->register('profiler', \stdClass::class);
        $keyPlaceholderContainer->setParameter('k', 'id');
        $keyPanels = [['%k%' => 'from_param_key', 'label' => 'PK', 'template' => '@PK/p.twig', 'priority' => 5]];
        $keyPlaceholderContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $keyPanels);
        $addCaptchaPanelTag($keyPlaceholderContainer);
        $pass->process($keyPlaceholderContainer);
        self::assertSame($keyPanels, $keyPlaceholderContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $outerKeyContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $outerKeyContainer->register('profiler', \stdClass::class);
        $outerKeyPanels = ['%missing_key%' => ['id' => 'a', 'label' => 'A', 'template' => '@A/p.twig', 'priority' => 1]];
        $outerKeyContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $outerKeyPanels);
        $addCaptchaPanelTag($outerKeyContainer);
        $pass->process($outerKeyContainer);
        self::assertSame($outerKeyPanels, $outerKeyContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $nestedRefContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $nestedRefContainer->register('profiler', \stdClass::class);
        $nestedRefPanels = [['id' => 'x', 'label' => [new \Symfony\Component\DependencyInjection\Reference('side_effect')], 'template' => '@X/p.twig', 'priority' => 1]];
        $nestedRefContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $nestedRefPanels);
        $addCaptchaPanelTag($nestedRefContainer);
        $pass->process($nestedRefContainer);
        self::assertSame($nestedRefPanels, $nestedRefContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $extraKeyContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $extraKeyContainer->register('profiler', \stdClass::class);
        $extraKeyPanels = [['id' => 'x', 'label' => 'X', 'template' => '@X/p.twig', 'priority' => 1, 'extra' => new \Symfony\Component\DependencyInjection\Reference('side_effect')]];
        $extraKeyContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', $extraKeyPanels);
        $addCaptchaPanelTag($extraKeyContainer);
        $pass->process($extraKeyContainer);
        self::assertSame($extraKeyPanels, $extraKeyContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        $nullFieldContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $nullFieldContainer->register('profiler', \stdClass::class);
        $nullFieldContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setArgument('$panels', [['id' => 'other', 'label' => null, 'template' => '@O/p.html.twig', 'priority' => null]]);
        $addCaptchaPanelTag($nullFieldContainer);
        $pass->process($nullFieldContainer);
        $nullFieldContainer->compile();
        $nullFieldCollector = $nullFieldContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $nullFieldCollector);
        self::assertSame(['liveux_captcha', 'other'], array_column($nullFieldCollector->getPanels(), 'id'));
        self::assertSame('other', $nullFieldCollector->getPanels()[1]['label']);
        self::assertSame(0, $nullFieldCollector->getPanels()[1]['priority']);

        // Resolved EnvPlaceholderParameterBag placeholders (%env(...)% and inline %env(...)%) must not be rewritten into raw env_<hash> strings
        $envBagContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $envBagContainer->register('profiler', \stdClass::class);
        $envBagContainer->setParameter('env_panels', [
            ['id' => '%env(ID)%', 'label' => '%env(LBL)%', 'template' => '@E/p.twig', 'priority' => '%env(int:PRIO)%'],
            ['id' => 'inline_env', 'label' => 'prefix %env(FOO)%', 'template' => '@E/p.twig', 'priority' => 5],
        ]);
        $envBagContainer->getParameterBag()->resolve();
        $envBagContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setArgument('$panels', '%env_panels%');
        $addCaptchaPanelTag($envBagContainer);
        $pass->process($envBagContainer);
        self::assertSame('%env_panels%', $envBagContainer->getDefinition(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID)->getArgument('$panels'));

        // DI bindings ($panels / array $panels) on direct or inherited ChildDefinition hubs must be preserved for ResolveBindingsPass
        $boundHubContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $boundHubContainer->register('profiler', \stdClass::class);
        $boundPanels = [['id' => 'bound', 'label' => 'Bound', 'template' => '@B/p.twig', 'priority' => 5]];
        $boundHubContainer->register(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID, \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setPublic(true)
            ->setAutowired(true)
            ->setBindings(['$panels' => $boundPanels]);
        $addCaptchaPanelTag($boundHubContainer);
        $pass->process($boundHubContainer);
        $boundHubContainer->compile();
        $boundCollector = $boundHubContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $boundCollector);
        self::assertSame(['bound'], array_column($boundCollector->getPanels(), 'id'));

        $boundChildContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        $boundChildContainer->register('profiler', \stdClass::class);
        $boundParentPanels = [['id' => 'bound_parent', 'label' => 'BP', 'template' => '@BP/p.twig', 'priority' => 5]];
        $boundChildContainer->register('liveux.hub.bound_parent', \LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class)
            ->setAbstract(true)
            ->setAutowired(true)
            ->setBindings(['array $panels' => $boundParentPanels]);
        $boundChildContainer->setDefinition(
            \LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID,
            (new \Symfony\Component\DependencyInjection\ChildDefinition('liveux.hub.bound_parent'))->setPublic(true),
        );
        $addCaptchaPanelTag($boundChildContainer);
        $pass->process($boundChildContainer);
        $boundChildContainer->compile();
        $boundChildCollector = $boundChildContainer->get(\LiveUX\CaptchaBundle\DependencyInjection\Compiler\LiveUXProfilerHubPass::HUB_SERVICE_ID);
        self::assertInstanceOf(\LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector::class, $boundChildCollector);
        self::assertSame(['bound_parent'], array_column($boundChildCollector->getPanels(), 'id'));

        // 28. verifyRequest() skips reading/decoding request bodies when provider and honeypot are both disabled
        $disabledVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: false)),
            new AltchaService('test-secret-0123456789', new ArrayAdapter()),
            new TurnstileService(new MockHttpClient()),
        );
        $getContentCalls = 0;
        $countingJsonReq = new class($getContentCalls) extends Request {
            public function __construct(private int &$calls)
            {
                parent::__construct([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json'], '{}');
            }

            public function getContent(bool $asResource = false): mixed
            {
                ++$this->calls;

                return parent::getContent($asResource);
            }
        };
        self::assertNull($disabledVerifier->verifyRequest($countingJsonReq, 'login'));
        self::assertSame(0, $getContentCalls, 'verifyRequest() must skip reading request bodies when both CAPTCHA and honeypot are inactive.');

        // 29. CaptchaBundle::loadExtension() preserves raw whitespace-colliding login_routes keys so %env(...)% conflicts fail at runtime
        $wsRouteContainer = new \Symfony\Component\DependencyInjection\ContainerBuilder(
            new \Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag([
                'kernel.environment' => 'test',
                'kernel.debug' => true,
                'kernel.build_dir' => sys_get_temp_dir(),
                'kernel.cache_dir' => sys_get_temp_dir(),
            ]),
        );
        $wsBundle = new \LiveUX\CaptchaBundle\CaptchaBundle();
        $wsRouteContainer->registerExtension($wsBundle->getContainerExtension() ?? throw new \RuntimeException('Missing extension'));
        $wsRouteContainer->loadFromExtension('liveux_captcha', [
            'login_routes' => [
                '/login' => 'form_a',
                ' /login ' => '%env(LIVEUX_TEST_FORM_B)%',
            ],
        ]);
        $wsRouteContainer->getCompilerPassConfig()->setOptimizationPasses([]);
        $wsRouteContainer->getCompilerPassConfig()->setRemovingPasses([]);
        $wsRouteContainer->compile();
        $wsRouteMap = $wsRouteContainer->getDefinition(LoginCaptchaSubscriber::class)->getArgument('$routeFormMap');
        self::assertIsArray($wsRouteMap);
        self::assertCount(2, $wsRouteMap);
        self::assertSame(['/login', ' /login '], array_keys($wsRouteMap));
        self::assertSame('form_a', $wsRouteMap['/login']);
    }

    public function testOverriddenPostRejectsQueryAltchaToken(): void
    {
        $altcha = new AltchaService('strong-override-query-secret-value', new ArrayAdapter(), 600);
        $provider = new StaticCaptchaSettingsProvider(new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['login'],
        ));
        $verifier = new CaptchaVerifier($provider, $altcha, new TurnstileService(new MockHttpClient()));
        $token = $this->solve($altcha->createChallenge(5000, 'login'));
        self::assertNotNull($token);

        // Empty real POST overridden to GET must not accept a token from query string.
        $emptyPost = new Request(
            ['_captcha_token' => $token],
            [],
            [],
            [],
            [],
            ['REQUEST_METHOD' => 'POST', 'HTTP_X_HTTP_METHOD_OVERRIDE' => 'GET'],
        );
        if ($emptyPost->getMethod() !== 'GET') {
            $emptyPost->setMethod('GET');
            $emptyPost->getMethod();
            $emptyPost->server->set('REQUEST_METHOD', 'POST');
        }
        self::assertNotNull(
            $verifier->verifyRequest($emptyPost, 'login'),
            'Real POST overridden to GET must not trust query CAPTCHA tokens when body is empty.',
        );

        // Multipart files-only real POST overridden to GET must not accept a token from query string.
        $tmpFile = tempnam(sys_get_temp_dir(), 'cap_');
        self::assertIsString($tmpFile);
        file_put_contents($tmpFile, 'hello');
        try {
            $uploaded = new \Symfony\Component\HttpFoundation\File\UploadedFile($tmpFile, 'a.txt', 'text/plain', null, true);
            $filesPost = new Request(
                ['_captcha_token' => $token],
                [],
                [],
                [],
                ['file' => $uploaded],
                ['REQUEST_METHOD' => 'POST', 'HTTP_X_HTTP_METHOD_OVERRIDE' => 'GET', 'CONTENT_TYPE' => 'multipart/form-data; boundary=----TestBoundary'],
            );
            if ($filesPost->getMethod() !== 'GET') {
                $filesPost->setMethod('GET');
                $filesPost->getMethod();
                $filesPost->server->set('REQUEST_METHOD', 'POST');
            }
            self::assertNotNull(
                $verifier->verifyRequest($filesPost, 'login'),
                'Multipart files-only real POST overridden to GET must not trust query CAPTCHA tokens.',
            );
        } finally {
            @unlink($tmpFile);
        }
    }

    public function testTurnstileRedactionAndDeadlineAltchaCanonicalBase64SettingsRedactionLocalizedPreRouteAndPeekCap(): void
    {
        // 1. CaptchaSettings::__debugInfo() and jsonSerialize() redact turnstileSecretKey
        $settingsWithSecret = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: 'public-site-key',
            turnstileSecretKey: '0x4AAAAAA_top_secret_turnstile_key',
            enabledForms: ['login'],
        );
        self::assertSame('[REDACTED]', $settingsWithSecret->__debugInfo()['turnstileSecretKey']);
        self::assertSame('public-site-key', $settingsWithSecret->__debugInfo()['turnstileSiteKey']);
        self::assertNull((new CaptchaSettings())->__debugInfo()['turnstileSecretKey']);
        $serializedJson = json_encode($settingsWithSecret, \JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('0x4AAAAAA_top_secret_turnstile_key', $serializedJson);
        /** @var array<string, mixed> $decodedSettings */
        $decodedSettings = json_decode($serializedJson, true, 16, \JSON_THROW_ON_ERROR);
        self::assertSame('[REDACTED]', $decodedSettings['turnstileSecretKey'] ?? null);
        self::assertSame('public-site-key', $decodedSettings['turnstileSiteKey'] ?? null);
        /** @var array<string, mixed> $decodedEmptySettings */
        $decodedEmptySettings = json_decode(json_encode(new CaptchaSettings(), \JSON_THROW_ON_ERROR), true, 16, \JSON_THROW_ON_ERROR);
        self::assertNull($decodedEmptySettings['turnstileSecretKey'] ?? null);

        // 1b. PSR-3 logger paths across verifier, widget, Twig extension, ALTCHA storage, and challenge controller redact DSN/token secrets and bound form codes
        $logEntries = [];
        $auditLogger = new class($logEntries) extends \Psr\Log\AbstractLogger {
            /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
            public array $entries;

            /**
             * @param list<array{level: mixed, message: string, context: array<mixed>}> $entries
             */
            public function __construct(array &$entries)
            {
                $this->entries = &$entries;
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->entries[] = ['level' => $level, 'message' => (string) $message, 'context' => $context];
            }
        };
        $dsnThrower = new class implements CaptchaSettingsProviderInterface {
            public function getSettings(): CaptchaSettings
            {
                throw new \RuntimeException("redis://:RedisTopSecret99@cache.internal:6379/0 client_secret=MyOAuthSecret\r\nINJECTED");
            }

            public function clearCache(): void
            {
            }
        };
        $dirtyForm = "contact\r\nforged_" . str_repeat('z', 90);
        $logVerifier = new CaptchaVerifier(
            $dsnThrower,
            new AltchaService('log-redaction-secret-1234567890', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
            logger: $auditLogger,
        );
        self::assertTrue($logVerifier->isRequiredForForm($dirtyForm));
        self::assertNotNull($logVerifier->verify('', $dirtyForm));

        $logWidget = new CaptchaWidget(
            $dsnThrower,
            new AltchaService('log-redaction-secret-1234567890', new ArrayAdapter(), 600),
            logger: $auditLogger,
        );
        $logWidget->form = $dirtyForm;
        $logWidget->getSettings();

        $logTwigExt = new CaptchaExtension($dsnThrower, $auditLogger);
        self::assertFalse($logTwigExt->isCaptchaEnabled($dirtyForm));
        self::assertSame('disabled', $logTwigExt->getEffectiveProvider());

        $logController = new AltchaChallengeController(
            new AltchaService('log-redaction-secret-1234567890', new ArrayAdapter(), 600),
            $dsnThrower,
            logger: $auditLogger,
        );
        self::assertSame(503, $logController(Request::create('/_captcha/altcha-challenge', 'GET', ['form' => 'contact']))->getStatusCode());

        self::assertCount(6, $logEntries);
        foreach ($logEntries as $entry) {
            self::assertSame(\RuntimeException::class, $entry['context']['exception_class'] ?? null);
            $errMsg = $entry['context']['error'] ?? null;
            self::assertIsString($errMsg);
            self::assertStringContainsString('redis://[REDACTED]@cache.internal:6379/0', $errMsg);
            self::assertStringNotContainsString('RedisTopSecret99', $errMsg);
            self::assertStringNotContainsString('MyOAuthSecret', $errMsg);
            self::assertStringNotContainsString("\r", $errMsg);
            self::assertStringNotContainsString("\n", $errMsg);
            $loggedForm = $entry['context']['form_code'] ?? ($entry['context']['form'] ?? null);
            if (is_string($loggedForm)) {
                self::assertLessThanOrEqual(64, strlen($loggedForm));
                self::assertStringNotContainsString("\r", $loggedForm);
                self::assertStringNotContainsString("\n", $loggedForm);
            }
        }

        // 1c. Every GitHub Action in .github/workflows/ci.yml is pinned to an immutable 40-hex commit SHA
        $ciYaml = (string) file_get_contents(\dirname(__DIR__, 2) . '/.github/workflows/ci.yml');
        preg_match_all('/^\s*uses:\s*([^\s#]+)/m', $ciYaml, $usesMatches);
        self::assertNotEmpty($usesMatches[1]);
        foreach ($usesMatches[1] as $actionRef) {
            self::assertMatchesRegularExpression('/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}\z/', $actionRef, sprintf('GitHub Action "%s" must be pinned to a 40-char commit SHA.', $actionRef));
        }

        // 2. TurnstileService redacts raw and URL-encoded secrets/tokens and control characters from exception logs
        $loggedRecords = [];
        $capturingLogger = new class($loggedRecords) extends \Psr\Log\AbstractLogger {
            /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
            public array $records;

            /**
             * @param list<array{level: mixed, message: string, context: array<mixed>}> $records
             */
            public function __construct(array &$records)
            {
                $this->records = &$records;
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->records[] = ['level' => $level, 'message' => (string) $message, 'context' => $context];
            }
        };
        $secretVal = 'sec+key/with=chars';
        $tokenVal = 'tok+val/with=chars';
        $leakingClient = new MockHttpClient(static function () use ($secretVal, $tokenVal): MockResponse {
            throw new \Symfony\Component\HttpClient\Exception\TransportException("POST failed: secret={$secretVal}&enc=" . rawurlencode($secretVal) . '&tok=' . urlencode($tokenVal) . "\r\nFORGED_LOG");
        });
        $tsRedacting = new TurnstileService($leakingClient, logger: $capturingLogger, timeout: 2.0);
        self::assertFalse($tsRedacting->verify($secretVal, $tokenVal));
        self::assertNotEmpty($loggedRecords);
        foreach ($loggedRecords as $rec) {
            self::assertIsString($rec['context']['error'] ?? null, 'Every Turnstile failure log record must carry a string error message.');
            $errStr = $rec['context']['error'];
            self::assertNotSame('', $errStr);
            self::assertStringContainsString('[REDACTED]', $errStr);
            self::assertStringNotContainsString($secretVal, $errStr);
            self::assertStringNotContainsString(rawurlencode($secretVal), $errStr);
            self::assertStringNotContainsString($tokenVal, $errStr);
            self::assertStringNotContainsString(urlencode($tokenVal), $errStr);
            self::assertStringNotContainsString(rawurlencode($tokenVal), $errStr);
            self::assertStringNotContainsString("\n", $errStr);
            self::assertStringNotContainsString("\r", $errStr);
        }

        // TurnstileService shared wall-clock deadline aborts retry when attempt 1 consumes the timeout budget
        $slowCalls = 0;
        $slowClient = new MockHttpClient(static function () use (&$slowCalls): MockResponse {
            ++$slowCalls;
            usleep(850_000);

            return new MockResponse('', ['http_code' => 503]);
        });
        $tsBounded = new TurnstileService($slowClient, timeout: 1.0);
        self::assertFalse($tsBounded->verify('secret', 'valid-token'));
        self::assertSame(1, $slowCalls, 'Retry must abort when remaining wall-clock budget is < 0.25s.');

        // 3. AltchaService::verify() enforces strict canonical base64 (no embedded whitespace, missing padding, or dirty padding bits)
        $altcha = new AltchaService('canonical-b64-secret-key-0123456789', new ArrayAdapter(), 600);
        $rawChallenge = $altcha->createChallenge(5000, 'login');
        $canonicalTok = $this->solve($rawChallenge);
        self::assertNotNull($canonicalTok);
        $embeddedWsTok = substr($canonicalTok, 0, 12) . "\n" . substr($canonicalTok, 12);
        self::assertFalse($altcha->verify($embeddedWsTok, 'login'), 'Embedded whitespace in base64 payload must fail without burning signature.');
        $rawJson = base64_decode($canonicalTok, true);
        self::assertIsString($rawJson);
        // Ensure a payload with '=' padding to test unpadded & dirty-bit variants
        $paddedJson = $rawJson;
        while (strlen($paddedJson) % 3 === 0) {
            $paddedJson .= ' ';
        }
        $paddedB64 = base64_encode($paddedJson);
        self::assertStringEndsWith('=', $paddedB64);
        self::assertFalse($altcha->verify(rtrim($paddedB64, '='), 'login'), 'Unpadded base64 must be rejected.');
        // Flip the lowest bit of the character right before '=' to create non-zero padding bits that decode to the same bytes
        $eqPos = strpos($paddedB64, '=');
        self::assertIsInt($eqPos);
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        $idx = strpos($alphabet, $paddedB64[$eqPos - 1]);
        self::assertIsInt($idx);
        $dirtyB64 = substr($paddedB64, 0, $eqPos - 1) . $alphabet[$idx ^ 1] . substr($paddedB64, $eqPos);
        self::assertSame($paddedJson, base64_decode($dirtyB64, true));
        self::assertFalse($altcha->verify($dirtyB64, 'login'), 'Non-canonical dirty base64 padding bits must be rejected.');
        self::assertTrue($altcha->verify($canonicalTok, 'login'), 'Canonical token must still succeed because rejected variants did not burn single-use cache.');

        // 4. LoginCaptchaSubscriber matches localized route before RouterListener in O(1) matches even when HttpUtils lacks UrlGeneratorInterface
        $matchCount = 0;
        $localizedMatcher = new class($matchCount) implements \Symfony\Component\Routing\Matcher\RequestMatcherInterface {
            public int $calls;

            public function __construct(int &$calls)
            {
                $this->calls = &$calls;
            }

            /**
             * @return array<string, mixed>
             */
            public function matchRequest(Request $request): array
            {
                ++$this->calls;
                if ($request->getPathInfo() === '/tr/giris') {
                    return ['_route' => 'app_login.tr', '_locale' => 'tr_TR'];
                }

                throw new \Symfony\Component\Routing\Exception\ResourceNotFoundException();
            }
        };
        $loginVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login', 'admin'])),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $stack = new RequestStack();
        $httpUtilsNoGen = new HttpUtils(urlGenerator: null, urlMatcher: $localizedMatcher);
        $subscriber = new LoginCaptchaSubscriber(
            $loginVerifier,
            $stack,
            ['app_login' => 'login', 'admin_login' => 'admin', 'staff_login' => 'admin'],
            null,
            null,
            $httpUtilsNoGen,
        );
        $preRouteReq = Request::create('/tr/giris', 'POST', []);
        $preRouteReq->setLocale('tr_TR');
        $stack->push($preRouteReq);
        $authenticator = $this->createStub(AuthenticatorInterface::class);
        $passport = new SelfValidatingPassport(
            new UserBadge('u@example.com'),
        );
        $blockedLocalized = false;
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($authenticator, $passport));
        } catch (CustomUserMessageAuthenticationException) {
            $blockedLocalized = true;
        } finally {
            $stack->pop();
        }
        self::assertTrue($blockedLocalized, 'Localized route app_login.tr before RouterListener must enforce CAPTCHA even without UrlGeneratorInterface.');
        self::assertSame(1, $matchCount, 'Pre-RouterListener named route resolution must call matchRequest() only once.');

        // 404 path before RouterListener must also short-circuit after 1 matchRequest() call instead of O(N)
        $matchCount = 0;
        $notFoundReq = Request::create('/unknown-404-endpoint', 'POST', []);
        $stack->push($notFoundReq);
        try {
            $subscriber->onCheckPassport(new CheckPassportEvent($authenticator, $passport));
        } finally {
            $stack->pop();
        }
        self::assertSame(1, $matchCount, '404 pre-RouterListener request must invoke matchRequest() at most once across N configured login_routes.');

        // 5. CaptchaVerifier rejects oversized Content-Length application/json in 0 bytes and peeks at most 4 KB on non-JSON-typed oversized bodies
        $oversizedJsonBody = '{"_captcha_token":"' . str_repeat('x', 80_000) . '"}';
        $jsonStream = fopen('php://temp', 'r+');
        self::assertIsResource($jsonStream);
        fwrite($jsonStream, $oversizedJsonBody);
        rewind($jsonStream);
        $oversizedJsonReq = Request::create('/api/login', 'POST', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'CONTENT_LENGTH' => (string) strlen($oversizedJsonBody),
            'HTTP_CONTENT_LENGTH' => (string) strlen($oversizedJsonBody),
        ], $jsonStream);
        self::assertSame(
            'Security verification failed. Please refresh the page and try again.',
            $loginVerifier->verifyRequest($oversizedJsonReq, 'login'),
        );
        self::assertSame(0, ftell($jsonStream), 'Oversized application/json Content-Length > 64 KB must reject before reading stream.');
        fclose($jsonStream);

        $textJsonStream = fopen('php://temp', 'r+');
        self::assertIsResource($textJsonStream);
        fwrite($textJsonStream, $oversizedJsonBody);
        rewind($textJsonStream);
        $oversizedTextJsonReq = Request::create('/api/login', 'POST', [], [], [], [
            'CONTENT_TYPE' => 'text/plain',
            'CONTENT_LENGTH' => (string) strlen($oversizedJsonBody),
            'HTTP_CONTENT_LENGTH' => (string) strlen($oversizedJsonBody),
        ], $textJsonStream);
        self::assertSame(
            'Security verification failed. Please refresh the page and try again.',
            $loginVerifier->verifyRequest($oversizedTextJsonReq, 'login'),
        );
        self::assertSame(4096, ftell($textJsonStream), 'Oversized non-JSON-typed JSON body with Content-Length > 64 KB must stop reading after the 4 KB peek.');
        fclose($textJsonStream);
    }

    public function testTranslationLocaleGuardOptionsHoneypotAndFieldOverrideValidatedBeforeBodyRead(): void
    {
        // 1. Locales that make Symfony LocaleFallbackProvider call locale_compose() without a "language" key, or that contain "..", must fall back to the request locale
        $widget = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            new AltchaService('locale-guard-secret', new ArrayAdapter()),
        );
        foreach (['x-en-US', 'x_foo_bar', '_US_POSIX', '-US-POSIX', 'en..US', '.', '..'] as $badLocale) {
            $widget->locale = $badLocale;
            self::assertNull($widget->getResolvedTranslationLocale(), sprintf('Locale "%s" must not reach the translator.', $badLocale));
        }
        foreach (['en', 'tr_TR', 'zh-Hant-HK', 'de_DE@euro'] as $goodLocale) {
            $widget->locale = $goodLocale;
            self::assertSame($goodLocale, $widget->getResolvedTranslationLocale());
        }

        // 2. Honeypot carried in the request body of an OPTIONS request (FormLoginAuthenticator post_only: false reads it) must not be skipped
        $hpVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: true)),
            new AltchaService('options-honeypot-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        foreach (['OPTIONS', 'TRACE', 'GET'] as $safeMethod) {
            $bodyHpReq = Request::create('/login', $safeMethod);
            $bodyHpReq->request->set('_username', 'admin');
            $bodyHpReq->request->set('_hp_website', 'https://spam.example');
            self::assertNotNull($hpVerifier->verifyRequest($bodyHpReq, 'login'), sprintf('%s request with a filled body honeypot must fail.', $safeMethod));
        }
        $cleanOptions = Request::create('/login', 'OPTIONS');
        $cleanOptions->request->set('_username', 'admin');
        self::assertNull($hpVerifier->verifyRequest($cleanOptions, 'login'));

        // 3. Invalid field overrides are rejected before php://input is read
        foreach (['extractTokenValue', 'extractRequestFields', 'extractHoneypotValue'] as $extractor) {
            $stream = fopen('php://temp', 'r+');
            self::assertIsResource($stream);
            fwrite($stream, '{"_captcha_token":"abc"}');
            rewind($stream);
            $req = Request::create('/api/login', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], $stream);
            try {
                match ($extractor) {
                    'extractTokenValue' => $hpVerifier->extractTokenValue($req, 'bad field!'),
                    'extractRequestFields' => $hpVerifier->extractRequestFields($req, 'bad field!'),
                    default => $hpVerifier->extractHoneypotValue($req, 'bad field!'),
                };
                self::fail(sprintf('%s() must reject an invalid field override.', $extractor));
            } catch (\InvalidArgumentException) {
                self::assertSame(0, ftell($stream), sprintf('%s() must validate overrides before reading the body.', $extractor));
            } finally {
                fclose($stream);
            }
        }
    }

    public function testFormUrlEncodedJsonPeekCapWidgetLocaleSwitcherAndAliasedPreRouterLoginRoute(): void
    {
        // 1. Oversized (> 64 KB) application/x-www-form-urlencoded streams on _format=json routes stop peeking at 4096 bytes
        $hpVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: true)),
            new AltchaService('form-json-peek-secret', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );

        $disguisedJsonBody = '{"_hp_website":"bot","pad":"' . str_repeat('x', 80_000) . '"}';
        $disguisedStream = fopen('php://temp', 'r+');
        self::assertIsResource($disguisedStream);
        fwrite($disguisedStream, $disguisedJsonBody);
        rewind($disguisedStream);
        $disguisedReq = Request::create(
            '/api/submit',
            'POST',
            ['email' => 'user@example.com'],
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'CONTENT_LENGTH' => (string) strlen($disguisedJsonBody),
            ],
            $disguisedStream,
        );
        $disguisedReq->setRequestFormat('json');
        self::assertNotNull($hpVerifier->verifyRequest($disguisedReq, 'contact'), 'Oversized disguised JSON body on _format=json route must fail closed.');
        self::assertSame(4096, ftell($disguisedStream), 'Oversized disguised JSON stream on _format=json route must stop reading after 4096 bytes.');
        fclose($disguisedStream);

        $cleanFormBody = 'email=user%40example.com&message=' . str_repeat('a', 80_000);
        $cleanStream = fopen('php://temp', 'r+');
        self::assertIsResource($cleanStream);
        fwrite($cleanStream, $cleanFormBody);
        rewind($cleanStream);
        $cleanReq = Request::create(
            '/api/submit',
            'POST',
            ['email' => 'user@example.com'],
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'CONTENT_LENGTH' => (string) strlen($cleanFormBody),
            ],
            $cleanStream,
        );
        $cleanReq->setRequestFormat('json');
        self::assertNull($hpVerifier->verifyRequest($cleanReq, 'contact'), 'Oversized clean form-urlencoded body on _format=json route must pass.');
        self::assertSame(4096, ftell($cleanStream), 'Oversized clean form-urlencoded stream on _format=json route must stop reading after 4096 bytes.');
        fclose($cleanStream);

        // 2. CaptchaWidget::resolveWidgetLocale() handles bare AppVariable, LocaleSwitcher, and uppercase/singleton translation locales
        $reqStack = new RequestStack();
        $enReq = Request::create('/contact', 'GET');
        $enReq->setLocale('en');
        $reqStack->push($enReq);

        $translator = new \Symfony\Component\Translation\Translator('en');
        $localeSwitcher = new \Symfony\Component\Translation\LocaleSwitcher('en', [$translator]);

        $bareApp = new \Symfony\Bridge\Twig\AppVariable();
        $widgetWithoutServices = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['contact'])),
            new AltchaService('widget-locale-secret', new ArrayAdapter()),
        );
        self::assertSame('en', $widgetWithoutServices->resolveWidgetLocale($bareApp), 'Unconfigured AppVariable without RequestStack must not throw RuntimeException.');

        $switchedApp = new \Symfony\Bridge\Twig\AppVariable();
        $switchedApp->setRequestStack($reqStack);
        $switchedApp->setLocaleSwitcher($localeSwitcher);
        $widgetWithServices = new CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['contact'])),
            new AltchaService('widget-locale-secret', new ArrayAdapter()),
            translator: $translator,
            requestStack: $reqStack,
        );
        $resolvedDuringSwitch = $localeSwitcher->runWithLocale('tr', static fn (): string => $widgetWithServices->resolveWidgetLocale($switchedApp));
        self::assertSame('tr', $resolvedDuringSwitch, 'LocaleSwitcher::runWithLocale() must propagate to Turnstile widget locale.');
        self::assertSame('en', $widgetWithServices->resolveWidgetLocale($switchedApp));

        $widgetWithServices->locale = 'TR';
        self::assertSame('tr', $widgetWithServices->getResolvedTranslationLocale());
        $widgetWithServices->locale = 'TR-TR';
        self::assertSame('tr-TR', $widgetWithServices->getResolvedTranslationLocale());
        $widgetWithServices->locale = 'i-en-US';
        self::assertNull($widgetWithServices->getResolvedTranslationLocale());

        // 3. LoginCaptchaSubscriber pre-RouterListener matching strips _route_mapping and _query before HttpUtils::checkRequestPath()
        $routes = new RouteCollection();
        $sharedLoginRoute = new Route('/tenant/{slug}/login');
        $routes->add('canonical_login_route', $sharedLoginRoute);
        $routes->add('aliased_login_route', $sharedLoginRoute);
        $context = new RequestContext();
        $urlGenerator = new \Symfony\Component\Routing\Generator\UrlGenerator($routes, $context);
        $customRouter = new class($routes, $context, $urlGenerator) implements \Symfony\Component\Routing\RouterInterface, \Symfony\Component\Routing\Matcher\RequestMatcherInterface {
            public function __construct(
                private readonly RouteCollection $routes,
                private RequestContext $context,
                private readonly UrlGeneratorInterface $generator,
            ) {
            }

            public function setContext(RequestContext $context): void
            {
                $this->context = $context;
                $this->generator->setContext($context);
            }

            public function getContext(): RequestContext
            {
                return $this->context;
            }

            public function getRouteCollection(): RouteCollection
            {
                return $this->routes;
            }

            /**
             * @param array<string, mixed> $parameters
             */
            public function generate(string $name, array $parameters = [], int $referenceType = self::ABSOLUTE_PATH): string
            {
                return $this->generator->generate($name, $parameters, $referenceType);
            }

            /**
             * @return array<string, mixed>
             */
            public function match(string $pathinfo): array
            {
                return $this->matchRequest(Request::create($pathinfo));
            }

            /**
             * @return array<string, mixed>
             */
            public function matchRequest(Request $request): array
            {
                return [
                    '_route' => 'canonical_login_route',
                    '_controller' => 'App\\Controller\\SecurityController::login',
                    'slug' => 'acme',
                    '_route_mapping' => ['slug' => 'tenantSlug'],
                    '_query' => ['redirect' => '/dashboard'],
                ];
            }
        };
        $httpUtils = new HttpUtils($customRouter, $customRouter);
        $loginReqStack = new RequestStack();
        $loginReq = Request::create('/tenant/acme/login', 'POST', ['_username' => 'alice', '_password' => 'secret']);
        $loginReqStack->push($loginReq);

        $loginVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['tenant_login'])),
            new AltchaService('aliased-login-secret-value-123456', new ArrayAdapter(), 600),
            new TurnstileService(new MockHttpClient()),
        );
        $subscriber = new LoginCaptchaSubscriber(
            $loginVerifier,
            $loginReqStack,
            ['aliased_login_route' => 'tenant_login'],
            httpUtils: $httpUtils,
            urlMatcher: $customRouter,
        );
        $passport = new Passport(
            new UserBadge('alice', static fn () => null),
            new PasswordCredentials('secret'),
        );
        $authenticator = $this->createStub(AuthenticatorInterface::class);
        $this->expectException(CustomUserMessageAuthenticationException::class);
        $subscriber->onCheckPassport(new CheckPassportEvent($authenticator, $passport));
    }

    public function testLogSanitizerEdgeCasesVarDumperRedactionConflictingIpHeadersRfc8215Nat64AndUppercaseConfigEnums(): void
    {
        // 1. LogSanitizer linear ReDoS bound, JSON/compound/escaped-quote/@-password/%40 redaction, prose preservation, and invalid UTF-8 scrubbing
        $redosInput = str_repeat('a', 5000) . '://' . str_repeat('b', 5000) . ' user@host';
        $t0 = hrtime(true);
        $redosOut = \LiveUX\CaptchaBundle\Internal\LogSanitizer::redactCredentials($redosInput);
        $elapsedMs = (hrtime(true) - $t0) / 1_000_000.0;
        self::assertLessThan(50.0, $elapsedMs, 'LogSanitizer::redactCredentials must execute in bounded linear time.');
        self::assertNotSame('', $redosOut);

        $complexLeak = implode(' ', [
            'mysql://admin:P@ss@word!@db.internal:3306/app?pass=QueryPass1',
            'https://u%3AUrlEncPass9@api.example.com/v1',
            'https://u2%3AUrlEncPass8%40api.example.com%2Fv1',
            '{"password":"my\"escaped\"secret","turnstile_secret_key":"0x4Secret","access_token":"jwt.tok.sig"}',
            'db_password=DbPass2 app_secret=AppSec3 x-api-key: HeaderKey4',
            'Proxy-Authorization: Basic dXNlcjpwYXNz Authorization: Token MyRawAuthTok5',
            'Bearer 1|sanctum_pipe_secret_99',
            'Basic authentication failed for upstream gateway',
        ]);
        $sanitized = \LiveUX\CaptchaBundle\Internal\LogSanitizer::redactCredentials($complexLeak);
        foreach ([
            'P@ss@word!',
            'QueryPass1',
            'UrlEncPass9',
            'UrlEncPass8',
            'escaped',
            '0x4Secret',
            'jwt.tok.sig',
            'DbPass2',
            'AppSec3',
            'HeaderKey4',
            'dXNlcjpwYXNz',
            'MyRawAuthTok5',
            'sanctum_pipe_secret_99',
        ] as $secretFragment) {
            self::assertStringNotContainsString($secretFragment, $sanitized, sprintf('Fragment "%s" must be redacted.', $secretFragment));
        }
        self::assertStringContainsString('Basic authentication failed for upstream gateway', $sanitized, 'Ordinary English prose starting with "Basic authentication" must not be over-redacted.');

        $invalidUtf8 = \LiveUX\CaptchaBundle\Internal\LogSanitizer::stripControlChars("Socket\xf0\x28\x8c\x28err\r\nline2");
        self::assertNotSame('', json_encode(['msg' => $invalidUtf8], \JSON_THROW_ON_ERROR));

        // 2. TurnstileService 1-char token "@" must not break proxy DSN redaction, and >=300 error downloads are capped at 32 KB
        $tsLogs = [];
        $tsLogger = new class($tsLogs) extends \Psr\Log\AbstractLogger {
            /**
             * @param list<array<mixed>> $logs
             */
            public function __construct(
                private array &$logs,
            ) {
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->logs[] = $context;
            }
        };
        $proxyClient = new MockHttpClient(static function (): MockResponse {
            throw new \Symfony\Component\HttpClient\Exception\TransportException('Proxy failure: http://proxy_user:ProxyTopSecret88@10.0.0.2:8080');
        });
        $tsProxy = new TurnstileService($proxyClient, logger: $tsLogger, timeout: 1.0);
        self::assertFalse($tsProxy->verify('0x4RealTurnstileSecretKey', '@'));
        self::assertNotEmpty($tsLogs);
        $loggedProxyErr = $tsLogs[0]['error'] ?? null;
        self::assertIsString($loggedProxyErr);
        self::assertStringNotContainsString('ProxyTopSecret88', $loggedProxyErr, '1-char client token "@" must not break proxy DSN redaction.');
        self::assertStringContainsString('http://[REDACTED]@10.0.0.2:8080', $loggedProxyErr);

        // 3. VarDumper (VarCloner + CliDumper) redaction & serialize() protection across AltchaService, TurnstileService, StaticCaptchaSettingsProvider, and CaptchaSettings
        $altchaSvc = new AltchaService('super-secret-altcha-master-key-9999', new ArrayAdapter(), 600);
        $settingsObj = new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: '0x4SitePublic',
            turnstileSecretKey: '0x4TurnstileUltraSecretKey777',
            enabledForms: ['login'],
        );
        $staticProv = new StaticCaptchaSettingsProvider($settingsObj);
        $turnstileSvc = new TurnstileService(new MockHttpClient());

        // CaptchaSettings remains PHP-serializable for PSR-6/Symfony Cache providers
        $roundTrippedSettings = unserialize(serialize($settingsObj));
        self::assertInstanceOf(CaptchaSettings::class, $roundTrippedSettings);
        self::assertSame('0x4TurnstileUltraSecretKey777', $roundTrippedSettings->turnstileSecretKey);

        if (class_exists(\Symfony\Component\VarDumper\Cloner\VarCloner::class) && class_exists(\Symfony\Component\VarDumper\Dumper\CliDumper::class)) {
            $cloner = new \Symfony\Component\VarDumper\Cloner\VarCloner();
            $dumper = new \Symfony\Component\VarDumper\Dumper\CliDumper();
            $altchaDump = (string) $dumper->dump($cloner->cloneVar($altchaSvc), true);
            self::assertStringContainsString('[REDACTED]', $altchaDump);
            $rawKeyProp = new \ReflectionProperty(AltchaService::class, 'derivedHmacKey');
            $rawKeyBytes = $rawKeyProp->getValue($altchaSvc);
            self::assertIsString($rawKeyBytes);
            self::assertNotSame('', $rawKeyBytes);
            self::assertStringNotContainsString(substr($rawKeyBytes, 0, 6), $altchaDump);

            $settingsDump = (string) $dumper->dump($cloner->cloneVar($staticProv), true);
            self::assertStringNotContainsString('0x4TurnstileUltraSecretKey777', $settingsDump, 'Symfony VarDumper must redact CaptchaSettings::$turnstileSecretKey.');
            self::assertStringContainsString('[REDACTED]', $settingsDump);
        }

        foreach ([$altchaSvc, $turnstileSvc, $staticProv] as $nonSerializableService) {
            try {
                serialize($nonSerializableService);
                self::fail($nonSerializableService::class . ' must forbid PHP serialization.');
            } catch (\BadMethodCallException) {
                $this->addToAssertionCount(1);
            }
        }

        // 4. ConflictingHeadersException returns rate-limited 400 (then 429) without ERROR log on AltchaChallengeController, and does not crash CaptchaVerifier::verifyRequest()
        $errCount = 0;
        $errCounterLogger = new class($errCount) extends \Psr\Log\AbstractLogger {
            public function __construct(
                private int &$errors,
            ) {
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if ($level === \Psr\Log\LogLevel::ERROR) {
                    ++$this->errors;
                }
            }
        };
        $conflictLimiter = new RateLimiterFactory([
            'id' => 'test_conflicting_ip_headers',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $conflictController = new AltchaChallengeController(
            $altchaSvc,
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $conflictLimiter,
            logger: $errCounterLogger,
        );

        $prevProxies = Request::getTrustedProxies();
        /** @var int<0, 63> $prevHeaderSet */
        $prevHeaderSet = Request::getTrustedHeaderSet();
        Request::setTrustedProxies(['10.10.10.1'], Request::HEADER_FORWARDED | Request::HEADER_X_FORWARDED_FOR);
        try {
            $badIpReq1 = Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: [
                'REMOTE_ADDR' => '10.10.10.1',
                'HTTP_FORWARDED' => 'for=198.51.100.10',
                'HTTP_X_FORWARDED_FOR' => '203.0.113.99',
            ]);
            self::assertSame(400, $conflictController($badIpReq1)->getStatusCode(), 'First conflicting-header request must return 400 Bad Request.');
            self::assertSame(0, $errCount, 'Client-induced ConflictingHeadersException must not trigger ERROR-level log alerts.');

            $badIpReq2 = Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: [
                'REMOTE_ADDR' => '10.10.10.1',
                'HTTP_FORWARDED' => 'for=198.51.100.10',
                'HTTP_X_FORWARDED_FOR' => '203.0.113.99',
            ]);
            self::assertSame(429, $conflictController($badIpReq2)->getStatusCode(), 'Repeated conflicting-header flood from same socket IP must still be rate-limited (429).');

            $safeVerifier = new CaptchaVerifier(
                new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
                $altchaSvc,
                $turnstileSvc,
            );
            $challenge = $altchaSvc->createChallenge(5000, 'login');
            $solvedTok = $this->solve($challenge);
            self::assertNotNull($solvedTok);
            $verifyConflictReq = Request::create('/login', 'POST', ['_captcha_token' => $solvedTok], server: [
                'REMOTE_ADDR' => '10.10.10.1',
                'HTTP_FORWARDED' => 'for=198.51.100.10',
                'HTTP_X_FORWARDED_FOR' => '203.0.113.99',
            ]);
            self::assertNull($safeVerifier->verifyRequest($verifyConflictReq, 'login'), 'CaptchaVerifier::verifyRequest must not crash on ConflictingHeadersException.');
        } finally {
            Request::setTrustedProxies($prevProxies, $prevHeaderSet);
        }

        // 5. RFC 8215 local-use NAT64 (64:ff9b:1::/48) separates distinct IPv4 clients and shares bucket with native IPv4, 6to4, and Teredo
        $rfc8215Limiter = new RateLimiterFactory([
            'id' => 'test_rfc8215_nat64',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $rfc8215Controller = new AltchaChallengeController(
            $altchaSvc,
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $rfc8215Limiter,
        );
        self::assertSame(200, $rfc8215Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b:1::203.0.113.77']))->getStatusCode());
        self::assertSame(200, $rfc8215Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b:1::198.51.100.88']))->getStatusCode());
        self::assertSame(429, $rfc8215Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '203.0.113.77']))->getStatusCode());
        // 6to4 (2002:c633:6458::1 -> 198.51.100.88) shares the spent 198.51.100.88 bucket
        self::assertSame(429, $rfc8215Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '2002:c633:6458::1']))->getStatusCode());

        // 6. Compile-time Configuration normalizes uppercase / whitespace-padded enum strings identically to runtime
        $processor = new Processor();
        $processed = $processor->processConfiguration(new Configuration(), [[
            'provider' => ' ALTCHA ',
            'widget' => [
                'mode' => ' COMPACT ',
                'skin' => ' SHADCN ',
                'theme' => ' DARK ',
                'turnstile_size' => ' FLEXIBLE ',
            ],
        ]]);
        self::assertSame('altcha', $processed['provider']);
        self::assertIsArray($processed['widget']);
        self::assertSame('compact', $processed['widget']['mode']);
        self::assertSame('shadcn', $processed['widget']['skin']);
        self::assertSame('dark', $processed['widget']['theme']);
        self::assertSame('flexible', $processed['widget']['turnstile_size']);

        // 7. LogSanitizer handles leading whitespace padding before 16 KB window, camelCase secrets, NTLM/Digest/DPoP auth, JWTs, unclosed quotes, and runs fast under pcre.jit=0
        $paddedDsn = str_repeat(' ', 16370) . 'pgsql://db_admin:SuperSecretPass99@db.internal:5432/prod';
        $sanitizedPadded = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeText($paddedDsn, 512);
        self::assertStringNotContainsString('SuperSecretPass99', $sanitizedPadded);
        self::assertStringContainsString('pgsql://[REDACTED]@db.internal:5432/prod', $sanitizedPadded);

        $multiSecretPayload = implode(' | ', [
            '{"turnstileSecretKey":"0x4AAAA_CAMEL_SECRET","appSecret":"MY_APP_SEC_123"}',
            'Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==',
            'Proxy-Authorization: Digest username="alice", realm="proxy", response="6629fae49393a05397450978507c4ef1"',
            'token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
            'bare_jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhZG1pbiI6dHJ1ZX0.signaturePartHere_12345',
            '{"client_secret":"UNCLOSED_TRUNCATED_SECRET',
        ]);
        $sanitizedMulti = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeText($multiSecretPayload, 2048);
        foreach ([
            '0x4AAAA_CAMEL_SECRET',
            'MY_APP_SEC_123',
            'TlRMTVNTUAABAAAAB4IIog',
            '6629fae49393a05397450978507c4ef1',
            'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
            'signaturePartHere_12345',
            'UNCLOSED_TRUNCATED_SECRET',
        ] as $leakedFragment) {
            self::assertStringNotContainsString($leakedFragment, $sanitizedMulti);
        }

        $benign16k = str_repeat('Connection timeout while contacting upstream Turnstile edge node: ', 260);
        $t0 = hrtime(true);
        $sanitizedBenign = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeText($benign16k, 512);
        $elapsedMs = (hrtime(true) - $t0) / 1_000_000;
        self::assertLessThan(200.0, $elapsedMs, 'LogSanitizer must scan 16 KB benign prose without quadratic backtracking.');
        self::assertLessThanOrEqual(512, mb_strlen($sanitizedBenign, 'UTF-8'));

        // 8. CaptchaSettings cold unserialize() re-registers VarDumper caster and re-clamps invariants; StaticCaptchaSettingsProvider & CaptchaDataCollector redact __debugInfo()
        if (class_exists(\Symfony\Component\VarDumper\Cloner\AbstractCloner::class)) {
            /** @var array<string, callable> $savedCasters */
            $savedCasters = \Symfony\Component\VarDumper\Cloner\AbstractCloner::$defaultCasters;
            try {
                $castersWithoutSettings = $savedCasters;
                unset($castersWithoutSettings[CaptchaSettings::class]);
                \Symfony\Component\VarDumper\Cloner\AbstractCloner::$defaultCasters = $castersWithoutSettings;

                $rawSerialized = serialize(new CaptchaSettings(
                    provider: CaptchaProvider::TURNSTILE,
                    altchaDifficulty: 20000,
                    enabledForms: ['login'],
                    turnstileSiteKey: '0x4PubSite',
                    turnstileSecretKey: '0x4COLD_CACHE_SECRET_999',
                ));
                // Unset caster again to simulate a fresh PHP-FPM worker hydrating solely from PSR-6 cache
                \Symfony\Component\VarDumper\Cloner\AbstractCloner::$defaultCasters = $castersWithoutSettings;
                $hydrated = unserialize($rawSerialized);
                self::assertInstanceOf(CaptchaSettings::class, $hydrated);

                $cloner = new \Symfony\Component\VarDumper\Cloner\VarCloner();
                $dumper = new \Symfony\Component\VarDumper\Dumper\CliDumper();
                $dumpText = (string) $dumper->dump($cloner->cloneVar($hydrated), true);
                self::assertStringNotContainsString('0x4COLD_CACHE_SECRET_999', $dumpText);
                self::assertStringContainsString('[REDACTED]', $dumpText);
            } finally {
                \Symfony\Component\VarDumper\Cloner\AbstractCloner::$defaultCasters = $savedCasters;
            }
        }

        $providerForDebug = new StaticCaptchaSettingsProvider(new CaptchaSettings(
            provider: CaptchaProvider::TURNSTILE,
            turnstileSiteKey: '0x4Pub',
            turnstileSecretKey: '0x4PROVIDER_DEBUG_SECRET',
        ));
        $providerDump = print_r($providerForDebug, true);
        self::assertStringNotContainsString('0x4PROVIDER_DEBUG_SECRET', $providerDump);

        // 9. Configuration rejects NaN/INF across every scalar and array node
        foreach ([
            ['settings_provider' => \NAN],
            ['cache_pool' => \INF],
            ['lock_factory' => -\INF],
            ['rate_limiter' => \NAN],
            ['altcha' => ['hmac_namespace' => \NAN]],
            ['turnstile' => ['site_key' => \NAN]],
            ['turnstile' => ['secret_key' => \INF]],
            ['turnstile' => ['allowed_hostnames' => [\NAN]]],
            ['enabled_forms' => [\NAN]],
            ['login_routes' => ['app_login' => \NAN]],
        ] as $nanCfg) {
            try {
                $processor->processConfiguration(new Configuration(), [$nanCfg]);
                self::fail('Non-finite float must be rejected by Configuration beforeNormalization.');
            } catch (InvalidConfigurationException) {
                $this->addToAssertionCount(1);
            }
        }

        // 10. LoginCaptchaSubscriber skips null login_routes entries (unset %env(default::...)%) and syncs RequestContext method on plain UrlMatcherInterface for POST-only login routes
        $postOnlyRoutes = new RouteCollection();
        $postOnlyRoutes->add('app_login_check', new Route('/login_check', [], [], [], '', [], ['POST']));
        $plainUrlMatcher = new UrlMatcher($postOnlyRoutes, new RequestContext('/', 'GET'));
        $plainHttpUtils = new HttpUtils(null, $plainUrlMatcher);

        $failClosedAltcha = new AltchaService('strong-login-secret-key-123456', new ArrayAdapter(), 600);
        $loginVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $failClosedAltcha,
            new TurnstileService(new MockHttpClient()),
        );
        $postLoginStack = new RequestStack();
        $postLoginReq = Request::create('/login_check', 'POST');
        $postLoginStack->push($postLoginReq);
        $loginSub = new LoginCaptchaSubscriber(
            $loginVerifier,
            $postLoginStack,
            ['app_login_check' => 'login', 'optional_unset_route' => null],
            httpUtils: $plainHttpUtils,
        );
        $dummyAuth = new class extends \Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator {
            public function supports(Request $request): ?bool
            {
                return true;
            }

            public function authenticate(Request $request): Passport
            {
                throw new \LogicException('Unused');
            }

            public function onAuthenticationSuccess(Request $request, \Symfony\Component\Security\Core\Authentication\Token\TokenInterface $token, string $firewallName): ?\Symfony\Component\HttpFoundation\Response
            {
                return null;
            }

            public function onAuthenticationFailure(Request $request, \Symfony\Component\Security\Core\Exception\AuthenticationException $exception): ?\Symfony\Component\HttpFoundation\Response
            {
                return null;
            }
        };
        $dummyPassport = new SelfValidatingPassport(
            new UserBadge('alice'),
        );
        try {
            $loginSub->onCheckPassport(new CheckPassportEvent($dummyAuth, $dummyPassport));
            self::fail('POST-only login route matched via plain UrlMatcherInterface must enforce CAPTCHA.');
        } catch (CustomUserMessageAuthenticationException) {
            $this->addToAssertionCount(1);
        } finally {
            $postLoginStack->pop();
        }
        self::assertSame('GET', $plainUrlMatcher->getContext()->getMethod(), 'LoginCaptchaSubscriber must restore original RequestContext after matching.');

        // Unset route with null formCode must be skipped cleanly instead of locking out logins
        $unsetLoginStack = new RequestStack();
        $unsetReq = Request::create('/optional', 'POST');
        $unsetReq->attributes->set('_route', 'optional_unset_route');
        $unsetLoginStack->push($unsetReq);
        try {
            $loginSub->onCheckPassport(new CheckPassportEvent($dummyAuth, $dummyPassport));
            $this->addToAssertionCount(1);
        } finally {
            $unsetLoginStack->pop();
        }

        // Round 3 hardening checks:
        // (a) LogSanitizer PCRE2 JIT safety on 9 KB quoted strings, trailing backslash, identifier pre/post-strip redaction,
        //     escaped JSON, PHP =>, HTTP_AUTHORIZATION, bracket keys, *Pass vs compass, Basic prose vs %3d, multiline Digest, BiDi, and truncated URIs
        $jitBomb = new \RuntimeException('{"turnstileSecretKey":"0x4REAL_PROD_SECRET","token":"' . str_repeat('x', 9000) . '"}');
        $sanitizedJit = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException($jitBomb);
        self::assertSame(\PREG_NO_ERROR, preg_last_error(), 'Possessive quoted-run pattern must not overflow PCRE2 JIT stack.');
        self::assertStringNotContainsString('0x4REAL_PROD_SECRET', $sanitizedJit);

        $trailSlash = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(new \RuntimeException('{"secret":"0x4TRAIL\\'));
        self::assertStringNotContainsString('0x4TRAIL', $trailSlash);

        self::assertStringNotContainsString('0x4TAB_SECRET', \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeIdentifier("Bearer\t0x4TAB_SECRET"));
        self::assertStringNotContainsString('NullSplit99', \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeIdentifier("pa\x00ssword=NullSplit99"));
        $bidiClean = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeIdentifier("form\u{202E}code\u{2028}next");
        self::assertStringNotContainsString("\u{202E}", $bidiClean);
        self::assertStringNotContainsString("\u{2028}", $bidiClean);

        $escapedJson = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(
            new \RuntimeException('payload="{\"turnstileSecretKey\":\"0x4ESC_JSON\"}"'),
        );
        self::assertStringNotContainsString('0x4ESC_JSON', $escapedJson);

        $phpArrow = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(
            new \RuntimeException("['Authorization' => 'ApiKey 0x4ARROW_KEY', 'dbPass' => 'CamelPass99', 'compass' => 'north']"),
        );
        self::assertStringNotContainsString('0x4ARROW_KEY', $phpArrow);
        self::assertStringNotContainsString('CamelPass99', $phpArrow);
        self::assertStringContainsString("'compass' => 'north'", $phpArrow);

        $cgiAndBracket = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(
            new \RuntimeException('HTTP_AUTHORIZATION=NTLM TlRMTVNTUAABAAA&login[password]=BracketPass99'),
        );
        self::assertStringNotContainsString('TlRMTVNTUAABAAA', $cgiAndBracket);
        self::assertStringNotContainsString('BracketPass99', $cgiAndBracket);

        $basicProse = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(
            new \RuntimeException('Basic usage requires PHP 8.3; auth=Basic dXNlcjoxMg%3d%3d&next=1'),
        );
        self::assertStringContainsString('Basic usage requires PHP 8.3', $basicProse);
        self::assertStringNotContainsString('dXNlcjoxMg', $basicProse);

        $multilineDigest = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(
            new \RuntimeException("Authorization: Digest username=\"alice\", response=\"deadbeef\"\nStatus: 503 Upstream Timeout"),
        );
        self::assertStringNotContainsString('deadbeef', $multilineDigest);
        self::assertStringContainsString('Status: 503 Upstream Timeout', $multilineDigest);

        $truncUris = \LiveUX\CaptchaBundle\Internal\LogSanitizer::sanitizeException(
            new \RuntimeException('Connect failed: redis://:EmptyUserRedisSec and http://proxy_u:TruncProxySec and http://localhost:8000/health'),
        );
        self::assertStringNotContainsString('EmptyUserRedisSec', $truncUris);
        self::assertStringNotContainsString('TruncProxySec', $truncUris);
        self::assertStringContainsString('http://localhost:8000/health', $truncUris);

        // (b) 40 KB multipart boundary= header must be bounded without PCRE compilation overflow
        $hugeBoundaryReq = Request::create(
            '/contact',
            'POST',
            server: ['CONTENT_TYPE' => 'multipart/form-data; boundary=' . str_repeat('a', 40000)],
            content: '{"_captcha_token":"x"}',
        );
        self::assertNotNull($loginVerifier->verifyRequest($hugeBoundaryReq, 'login'));

        // (c) CaptchaSettings::__unserialize() degrades unknown cached providers to DISABLED without throwing,
        //     CaptchaBundle::boot() re-registers defaultCasters, and uninitialized readonly instances never crash VarCloner/print_r
        $corruptSettings = (new \ReflectionClass(CaptchaSettings::class))->newInstanceWithoutConstructor();
        $corruptSettings->__unserialize(['provider' => 'recaptcha', 'turnstileSecretKey' => '0x4CORRUPT_CACHE_SEC']);
        self::assertSame(CaptchaProvider::DISABLED, $corruptSettings->provider);
        self::assertSame('[REDACTED]', $corruptSettings->__debugInfo()['turnstileSecretKey']);

        if (class_exists(\Symfony\Component\VarDumper\Cloner\AbstractCloner::class)) {
            $castersRef = new \ReflectionProperty(\Symfony\Component\VarDumper\Cloner\AbstractCloner::class, 'defaultCasters');
            /** @var array<string, mixed> $beforeCasters */
            $beforeCasters = (array) $castersRef->getValue();
            unset($beforeCasters[CaptchaSettings::class]);
            $castersRef->setValue(null, $beforeCasters);
            (new \LiveUX\CaptchaBundle\CaptchaBundle())->boot();
            /** @var array<string, mixed> $afterCasters */
            $afterCasters = (array) $castersRef->getValue();
            self::assertArrayHasKey(CaptchaSettings::class, $afterCasters);
        }

        foreach ([
            CaptchaSettings::class,
            StaticCaptchaSettingsProvider::class,
            AltchaService::class,
            \LiveUX\CaptchaBundle\DataCollector\CaptchaDataCollector::class,
        ] as $uninitClass) {
            $uninitObj = (new \ReflectionClass($uninitClass))->newInstanceWithoutConstructor();
            self::assertNotSame('', print_r($uninitObj, true));
            if (class_exists(\Symfony\Component\VarDumper\Cloner\VarCloner::class)) {
                $cloner = new \Symfony\Component\VarDumper\Cloner\VarCloner();
                self::assertSame($uninitClass, $cloner->cloneVar($uninitObj)->getType());
            }
        }

        // (d) AltchaService logs PSR-3 warning and fails closed when PSR-6 cachePool->save() returns false
        $loggedWarnings = [];
        $warnLogger = new class($loggedWarnings) extends \Psr\Log\AbstractLogger {
            /**
             * @param list<string> $warnings
             */
            public function __construct(private array &$warnings)
            {
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if ($level === \Psr\Log\LogLevel::WARNING) {
                    $this->warnings[] = (string) $message;
                }
            }
        };
        $falseSavePool = new class implements CacheItemPoolInterface {
            private ArrayAdapter $inner;

            public function __construct()
            {
                $this->inner = new ArrayAdapter();
            }

            public function getItem(string $key): CacheItemInterface
            {
                return $this->inner->getItem($key);
            }

            /**
             * @param array<int, string> $keys
             *
             * @return iterable<string, CacheItemInterface>
             */
            public function getItems(array $keys = []): iterable
            {
                return $this->inner->getItems($keys);
            }

            public function hasItem(string $key): bool
            {
                return $this->inner->hasItem($key);
            }

            public function clear(): bool
            {
                return $this->inner->clear();
            }

            public function deleteItem(string $key): bool
            {
                return $this->inner->deleteItem($key);
            }

            /**
             * @param array<int, string> $keys
             */
            public function deleteItems(array $keys): bool
            {
                return $this->inner->deleteItems($keys);
            }

            public function save(CacheItemInterface $item): bool
            {
                return false;
            }

            public function saveDeferred(CacheItemInterface $item): bool
            {
                return false;
            }

            public function commit(): bool
            {
                return false;
            }
        };
        $warnAltcha = new AltchaService('round3-warn-altcha-secret-1234', $falseSavePool, 600, logger: $warnLogger);
        $warnSolved = $this->solve($warnAltcha->createChallenge(10, 'login'));
        self::assertNotNull($warnSolved);
        self::assertFalse($warnAltcha->verify($warnSolved, 'login'));
        self::assertNotSame([], $loggedWarnings, 'AltchaService must log a PSR-3 warning when replay-cache save() returns false.');

        // (e) RFC 8215 local-use NAT64 (64:ff9b:1::/48) buckets embedded IPv4 addresses ending in .0 accurately across /96, /64, /56, /48
        $nat64ZeroLimiter = new RateLimiterFactory([
            'id' => 'nat64_rfc8215_zero_octets',
            'policy' => 'fixed_window',
            'limit' => 1,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $nat64Controller = new AltchaChallengeController(
            new AltchaService('nat64-zero-octet-secret-1234', new ArrayAdapter(), 600),
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            $nat64ZeroLimiter,
        );
        self::assertSame(200, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '203.0.0.0']))->getStatusCode());
        self::assertSame(429, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b:1::cb00:0000']))->getStatusCode());

        self::assertSame(200, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '203.0.113.0']))->getStatusCode());
        self::assertSame(429, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b:1:0:cb:71::']))->getStatusCode());
        self::assertSame(429, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b:1:cb:0:7100::']))->getStatusCode());

        self::assertSame(200, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '198.51.0.0']))->getStatusCode());
        self::assertSame(429, $nat64Controller(Request::create('/_captcha/altcha-challenge?form=login', 'GET', server: ['REMOTE_ADDR' => '64:ff9b:1:c633::']))->getStatusCode());
    }

    /**
     * @param array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string} $challenge
     */
    private function solve(array $challenge): ?string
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
