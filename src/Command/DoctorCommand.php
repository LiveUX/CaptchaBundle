<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Command;

use LiveUX\CaptchaBundle\CaptchaBundle;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LoginCaptchaSubscriber;
use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Routing\Exception\ExceptionInterface;
use Symfony\Component\Routing\Exception\MissingMandatoryParametersException;
use Symfony\Component\Routing\Exception\RouteNotFoundException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

#[AsCommand(
    name: 'liveux:captcha:doctor',
    description: 'Inspect LiveUX CaptchaBundle configuration, lockout safety, routes, and run an ALTCHA self-test.',
)]
final class DoctorCommand extends Command
{
    private readonly bool $inlineChallenge;
    private readonly string $defaultMode;
    private readonly string $defaultSkin;
    private readonly string $rawTokenField;
    private readonly string $rawHoneypotField;

    /**
     * @var list<array{route: string, formCode: string}>
     */
    private readonly array $loginRoutes;

    /**
     * @var list<string>
     */
    private readonly array $invalidLoginRouteKeys;

    /**
     * @param array<int|string, mixed> $loginRoutes
     */
    public function __construct(
        private readonly CaptchaSettingsProviderInterface $settingsProvider,
        private readonly AltchaService $altchaService,
        private readonly ?UrlGeneratorInterface $urlGenerator = null,
        ?bool $inlineChallenge = true,
        ?string $defaultMode = 'checkbox',
        ?string $defaultSkin = 'default',
        private readonly bool $hasRateLimiter = false,
        private readonly ?TurnstileService $turnstileService = null,
        array $loginRoutes = [],
        ?string $tokenField = '_captcha_token',
        ?string $honeypotField = '_hp_website',
    ) {
        $this->inlineChallenge = $inlineChallenge ?? true;
        $cleanMode = strtolower(trim((string) $defaultMode));
        $this->defaultMode = in_array($cleanMode, ['checkbox', 'compact', 'auto', 'invisible'], true) ? $cleanMode : 'checkbox';
        $cleanSkin = strtolower(trim((string) $defaultSkin));
        $this->defaultSkin = in_array($cleanSkin, ['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled'], true) ? $cleanSkin : 'default';
        $this->rawTokenField = trim($tokenField ?? '_captcha_token');
        $this->rawHoneypotField = trim($honeypotField ?? '_hp_website');
        $loginEntries = [];
        $seenExactEntries = [];
        $invalidRouteKeys = [];
        foreach ($loginRoutes as $route => $formCode) {
            if (!is_string($route)) {
                $invalidRouteKeys[] = (string) $route;
                continue;
            }
            $cleanRoute = trim($route);
            if ($cleanRoute === '') {
                continue;
            }
            if (preg_match('/^\d+\z/', $cleanRoute) === 1) {
                $invalidRouteKeys[] = $cleanRoute;
                continue;
            }
            if ($formCode === null) {
                continue;
            }
            $cleanCode = is_string($formCode) ? trim($formCode) : '';
            $exactKey = $cleanRoute . "\0" . $cleanCode;
            if (isset($seenExactEntries[$exactKey])) {
                continue;
            }
            $seenExactEntries[$exactKey] = true;
            $loginEntries[] = [
                'route' => $cleanRoute,
                'formCode' => $cleanCode,
            ];
        }
        $this->loginRoutes = $loginEntries;
        $this->invalidLoginRouteKeys = $invalidRouteKeys;
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('skip-self-test', null, InputOption::VALUE_NONE, 'Skip the live ALTCHA challenge/verify self-test.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $io->title(sprintf('LiveUX CaptchaBundle Doctor (v%s)', CaptchaBundle::VERSION));

        try {
            $settings = $this->settingsProvider->getSettings();
        } catch (\Throwable $e) {
            $io->error(sprintf('Failed to load CAPTCHA settings from %s: %s', $this->settingsProvider::class, LogSanitizer::sanitizeException($e)));

            return Command::FAILURE;
        }
        $effective = $settings->effectiveProvider();
        $lockoutFallback = $settings->provider === CaptchaProvider::TURNSTILE && !$settings->hasTurnstileKeys();

        $challengeRoute = 'not mounted (optional when inline_challenge is enabled)';
        $routeMounted = false;
        $routeGenerationError = null;
        if ($this->urlGenerator !== null) {
            try {
                $challengeRoute = $this->urlGenerator->generate('liveux_captcha_altcha_challenge');
                $routeMounted = true;
            } catch (RouteNotFoundException) {
            } catch (MissingMandatoryParametersException $e) {
                $missingParams = $e->getMissingParameters();
                $missingNonLocale = array_values(array_diff($missingParams, ['_locale']));
                $routeMounted = true;
                if ($missingParams !== [] && $missingNonLocale === []) {
                    $challengeRoute = 'mounted (parameterized route prefix)';
                } elseif ($missingNonLocale !== []) {
                    $challengeRoute = sprintf('mounted (missing mandatory parameters: %s)', implode(', ', array_map(static fn (string $p): string => LogSanitizer::stripControlChars($p, ''), $missingNonLocale)));
                    $routeGenerationError = LogSanitizer::sanitizeException($e);
                } else {
                    $routeGenerationError = LogSanitizer::sanitizeException($e);
                    $challengeRoute = sprintf('mounted (missing mandatory parameters: %s)', $routeGenerationError);
                }
            } catch (ExceptionInterface $e) {
                $sanitizedRouteErr = LogSanitizer::sanitizeException($e);
                $challengeRoute = sprintf('mounted (invalid route parameters: %s)', $sanitizedRouteErr);
                $routeMounted = true;
                $routeGenerationError = $sanitizedRouteErr;
            } catch (\Throwable $e) {
                $challengeRoute = sprintf('error (%s)', LogSanitizer::sanitizeException($e));
            }
        }

        $resolvedHostnames = $this->turnstileService?->getAllowedHostnames() ?? [];

        $protectedFormsDisplay = $settings->enabledForms !== []
            ? implode(', ', array_map(static fn (string $f): string => LogSanitizer::sanitizeFormCode($f), $settings->enabledForms))
            : '(none)';
        $loginRoutesDisplay = $this->loginRoutes !== []
            ? implode(', ', array_map(static fn (array $entry): string => sprintf('%s -> %s', LogSanitizer::stripControlChars($entry['route'], ''), $entry['formCode'] !== '' ? LogSanitizer::sanitizeFormCode($entry['formCode']) : '(empty)'), $this->loginRoutes))
            : '(none)';

        $io->definitionList(
            ['Settings Provider' => OutputFormatter::escape($this->settingsProvider::class)],
            ['Configured Provider' => OutputFormatter::escape($settings->provider->value)],
            ['Effective Provider' => OutputFormatter::escape($effective->value . ($lockoutFallback ? ' (lockout fallback active)' : ''))],
            ['Honeypot Trap' => $settings->honeypotEnabled ? 'enabled' : 'disabled'],
            ['ALTCHA Inline Challenge' => $this->inlineChallenge ? 'enabled (0 extra HTTP requests)' : 'disabled (endpoint mode)'],
            ['ALTCHA Difficulty' => (string) $settings->altchaDifficulty],
            ['ALTCHA Challenge Route' => OutputFormatter::escape($challengeRoute)],
            ['ALTCHA Replay Lock' => $this->altchaService->hasReplayLock() ? 'configured' : 'not configured (optional symfony/lock)'],
            ['Challenge Rate Limiter' => $this->hasRateLimiter ? 'configured' : 'not configured'],
            ['Turnstile Hostnames' => OutputFormatter::escape($resolvedHostnames !== [] ? implode(', ', $resolvedHostnames) : 'unrestricted')],
            ['Widget Default Mode / Skin' => OutputFormatter::escape(sprintf('%s / %s', LogSanitizer::stripControlChars($this->defaultMode, ''), LogSanitizer::stripControlChars($this->defaultSkin, '')))],
            ['Protected Forms' => OutputFormatter::escape($protectedFormsDisplay)],
            ['Login Routes' => OutputFormatter::escape($loginRoutesDisplay)],
        );

        $hasError = false;

        if ($lockoutFallback) {
            $io->warning('Provider is set to "turnstile" but Site Key or Secret Key is missing. Effective provider fell back to "disabled" to prevent lockouts.');
        }

        if ($effective !== CaptchaProvider::DISABLED && $settings->enabledForms === []) {
            $io->warning('CAPTCHA provider is active, but enabled_forms is empty. No forms are currently protected.');
        }

        if ($settings->enabledForms !== []) {
            $invalidEnabledForms = [];
            foreach ($settings->enabledForms as $entry) {
                if ($entry !== '*' && preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $entry) !== 1) {
                    $invalidEnabledForms[] = LogSanitizer::sanitizeFormCode($entry);
                }
            }
            if ($invalidEnabledForms !== []) {
                $io->error('The following enabled_forms entries contain invalid characters or exceed 64 characters and can never match forms: ' . implode(', ', $invalidEnabledForms));
                $hasError = true;
            }
        }

        if ($this->invalidLoginRouteKeys !== []) {
            $io->error('Numeric login_routes keys are invalid and will throw an exception on login requests: ' . implode(', ', array_map(static fn (string $k): string => LogSanitizer::stripControlChars($k, ''), array_values(array_unique($this->invalidLoginRouteKeys)))));
            $hasError = true;
        }

        if ($this->loginRoutes !== []) {
            $seenNormalizedRoutes = [];
            $conflictingLoginRoutes = [];
            foreach ($this->loginRoutes as $entry) {
                $route = $entry['route'];
                $formCode = $entry['formCode'];
                $normalizedKey = str_starts_with($route, '/')
                    ? LoginCaptchaSubscriber::normalizePath($route)
                    : $route;
                if (array_key_exists($normalizedKey, $seenNormalizedRoutes) && $seenNormalizedRoutes[$normalizedKey] !== $formCode) {
                    $conflictingLoginRoutes[] = sprintf(
                        '%s ("%s" vs "%s")',
                        LogSanitizer::stripControlChars($normalizedKey, ''),
                        $seenNormalizedRoutes[$normalizedKey] !== '' ? LogSanitizer::sanitizeFormCode($seenNormalizedRoutes[$normalizedKey]) : 'empty',
                        $formCode !== '' ? LogSanitizer::sanitizeFormCode($formCode) : 'empty',
                    );
                } else {
                    $seenNormalizedRoutes[$normalizedKey] = $formCode;
                }
            }
            if ($conflictingLoginRoutes !== []) {
                $io->error('Conflicting normalized login_routes entries will throw an exception on login requests: ' . implode(', ', array_values(array_unique($conflictingLoginRoutes))));
                $hasError = true;
            }
        }

        if ($effective !== CaptchaProvider::DISABLED && $this->loginRoutes !== []) {
            $invalidLoginForms = [];
            $inactiveLoginForms = [];
            foreach ($this->loginRoutes as $entry) {
                $route = LogSanitizer::stripControlChars($entry['route'], '');
                $formCode = $entry['formCode'];
                if ($formCode === '' || preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $formCode) !== 1) {
                    $invalidLoginForms[] = sprintf('%s (%s)', $route, $formCode !== '' ? LogSanitizer::sanitizeFormCode($formCode) : 'empty');
                } elseif (!$settings->isFormEnabled($formCode)) {
                    $inactiveLoginForms[] = sprintf('%s (%s)', $route, LogSanitizer::sanitizeFormCode($formCode));
                }
            }
            if ($invalidLoginForms !== []) {
                $io->error('The following login_routes map to an empty or invalid form code and will block logins while CAPTCHA is active: ' . implode(', ', $invalidLoginForms));
                $hasError = true;
            }
            if ($inactiveLoginForms !== []) {
                $io->warning('The following login_routes map to form codes missing from enabled_forms and will not enforce CAPTCHA: ' . implode(', ', $inactiveLoginForms));
            }
        }

        if ($effective === CaptchaProvider::ALTCHA && !$this->altchaService->hasValidSecret()) {
            $io->error('Provider is set to "altcha" but kernel.secret (APP_SECRET) is empty. Configure a strong non-empty APP_SECRET.');
            $hasError = true;
        } elseif ($effective === CaptchaProvider::ALTCHA && $this->altchaService->hasWeakSecret()) {
            $io->warning('kernel.secret (APP_SECRET) is shorter than 16 characters or uses a default placeholder. Use at least 16 random bytes (32 hex characters) in production.');
        }

        if ($effective === CaptchaProvider::TURNSTILE && $this->turnstileService !== null && !$this->turnstileService->hasHttpClient()) {
            $io->error('Provider is set to "turnstile" but no Symfony HttpClient is configured. Install "symfony/http-client" so Turnstile tokens can be verified.');
            $hasError = true;
        }

        if ($effective === CaptchaProvider::TURNSTILE && ($this->isTurnstileTestKey($settings->turnstileSiteKey) || $this->isTurnstileTestKey($settings->turnstileSecretKey))) {
            $io->warning('Cloudflare Turnstile dummy test keys are configured. They always pass or always fail and give no protection. Use real keys in production.');
            if ($resolvedHostnames !== [] || ($this->turnstileService !== null && $this->turnstileService->isActionEnforced())) {
                $io->warning('Cloudflare Turnstile dummy test keys omit "hostname" and "action" in siteverify responses, so allowed_hostnames or enforce_action will reject every test submission.');
            }
        }

        $fieldErrors = $this->validateFieldConfiguration();
        foreach ($fieldErrors as $fieldError) {
            $io->error($fieldError);
            $hasError = true;
        }

        if ($routeMounted && !$this->hasRateLimiter) {
            $io->note('ALTCHA challenge route is mounted without a rate_limiter. Configure liveux_captcha.rate_limiter to protect against challenge floods.');
        }

        if (!$this->inlineChallenge && !$routeMounted) {
            if ($settings->provider === CaptchaProvider::ALTCHA) {
                $io->error('altcha.inline_challenge is disabled, but the "liveux_captcha_altcha_challenge" route is not mounted. Mount @CaptchaBundle/config/routes.php.');
                $hasError = true;
            } else {
                $io->note('altcha.inline_challenge is disabled and the "liveux_captcha_altcha_challenge" route is not mounted (only required when provider is "altcha").');
            }
        } elseif (!$this->inlineChallenge && $routeGenerationError !== null) {
            if ($settings->provider === CaptchaProvider::ALTCHA) {
                $io->error(sprintf('altcha.inline_challenge is disabled, and the "liveux_captcha_altcha_challenge" route cannot be generated without extra parameters: %s', $routeGenerationError));
                $hasError = true;
            } else {
                $io->warning(sprintf('The "liveux_captcha_altcha_challenge" route requires extra parameters (%s) and will fail if provider is switched to "altcha".', $routeGenerationError));
            }
        }

        if (!$input->getOption('skip-self-test')) {
            $io->section('ALTCHA Proof-of-Work & Replay Self-Test');
            if ($settings->provider !== CaptchaProvider::ALTCHA && !$this->altchaService->hasValidSecret()) {
                $io->note('Skipped ALTCHA self-test because kernel.secret (APP_SECRET) is empty and provider is not "altcha".');

                return $hasError ? Command::FAILURE : Command::SUCCESS;
            }
            $startedAtNs = hrtime(true);
            try {
                $challenge = $this->altchaService->createChallenge(5000, 'doctor_self_test');
                $payload = $this->solveChallenge($challenge);

                if ($payload === null) {
                    $io->error('Failed to solve generated ALTCHA challenge within maxnumber.');
                    $hasError = true;
                } else {
                    $wrongScopeVerify = $this->altchaService->verify($payload, 'other_form');
                    $firstVerify = $this->altchaService->verify($payload, 'doctor_self_test');
                    $replayVerify = $this->altchaService->verify($payload, 'doctor_self_test');
                    $elapsedMs = (hrtime(true) - $startedAtNs) / 1_000_000.0;

                    if (!$wrongScopeVerify && $firstVerify && !$replayVerify) {
                        $io->success(sprintf('ALTCHA create + scope binding + verify + replay protection passed in %.2f ms.', $elapsedMs));
                    } else {
                        $io->error(sprintf(
                            'ALTCHA self-test failed (wrongScope=%s, first=%s, replay=%s).',
                            $wrongScopeVerify ? 'true' : 'false',
                            $firstVerify ? 'true' : 'false',
                            $replayVerify ? 'true' : 'false',
                        ));
                        $hasError = true;
                    }
                }
            } catch (\Throwable $e) {
                $io->error('ALTCHA self-test threw an exception: ' . LogSanitizer::sanitizeException($e));
                $hasError = true;
            }
        }

        return $hasError ? Command::FAILURE : Command::SUCCESS;
    }

    /**
     * @return list<string>
     */
    private function validateFieldConfiguration(): array
    {
        $errors = [];
        $validToken = $this->rawTokenField !== '' && preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $this->rawTokenField) === 1;
        $validHoneypot = $this->rawHoneypotField !== '' && preg_match('/^[a-zA-Z0-9_-]{1,64}\z/', $this->rawHoneypotField) === 1;

        if (!$validToken) {
            $errors[] = sprintf('Invalid token_field "%s": must contain 1 to 64 alphanumeric, underscore, or hyphen characters.', LogSanitizer::sanitizeFormCode($this->rawTokenField));
        }
        if (!$validHoneypot) {
            $errors[] = sprintf('Invalid honeypot_field "%s": must contain 1 to 64 alphanumeric, underscore, or hyphen characters.', LogSanitizer::sanitizeFormCode($this->rawHoneypotField));
        } elseif (strtolower($this->rawHoneypotField) === 'cf-turnstile-response') {
            $errors[] = 'Invalid honeypot_field "cf-turnstile-response": reserved by Cloudflare Turnstile for solved tokens.';
        }
        if ($validToken && $validHoneypot && $this->rawTokenField === $this->rawHoneypotField) {
            $errors[] = sprintf('Invalid field configuration: token_field and honeypot_field must not both be "%s".', LogSanitizer::sanitizeFormCode($this->rawTokenField));
        }

        return $errors;
    }

    /**
     * Matches the dummy site keys and secret keys documented at https://developers.cloudflare.com/turnstile/troubleshooting/testing/.
     */
    private function isTurnstileTestKey(?string $key): bool
    {
        return $key !== null && preg_match('/^[123]x0{20,}[A-F]{2}\z/', trim($key)) === 1;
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
