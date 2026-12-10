<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Command;

use LiveUX\CaptchaBundle\CaptchaBundle;
use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Routing\Exception\RouteNotFoundException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

#[AsCommand(
    name: 'liveux:captcha:doctor',
    description: 'Inspect LiveUX CaptchaBundle configuration, lockout safety, routes, and run an ALTCHA self-test.',
)]
final class DoctorCommand extends Command
{
    public function __construct(
        private readonly CaptchaSettingsProviderInterface $settingsProvider,
        private readonly AltchaService $altchaService,
        private readonly ?UrlGeneratorInterface $urlGenerator = null,
        private readonly bool $inlineChallenge = true,
        private readonly string $defaultMode = 'checkbox',
        private readonly string $defaultSkin = 'default',
    ) {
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

        $settings = $this->settingsProvider->getSettings();
        $effective = $settings->effectiveProvider();
        $lockoutFallback = $settings->provider === CaptchaProvider::TURNSTILE && !$settings->hasTurnstileKeys();

        $challengeRoute = 'not mounted (optional when inline_challenge is enabled)';
        if ($this->urlGenerator !== null) {
            try {
                $challengeRoute = $this->urlGenerator->generate('liveux_captcha_altcha_challenge');
            } catch (RouteNotFoundException) {
            }
        }

        $io->definitionList(
            ['Settings Provider' => $this->settingsProvider::class],
            ['Configured Provider' => $settings->provider->value],
            ['Effective Provider' => $effective->value . ($lockoutFallback ? ' (lockout fallback active)' : '')],
            ['Honeypot Trap' => $settings->honeypotEnabled ? 'enabled' : 'disabled'],
            ['ALTCHA Inline Challenge' => $this->inlineChallenge ? 'enabled (0 extra HTTP requests)' : 'disabled (endpoint mode)'],
            ['ALTCHA Difficulty' => (string) $settings->altchaDifficulty],
            ['ALTCHA Challenge Route' => $challengeRoute],
            ['Widget Default Mode / Skin' => sprintf('%s / %s', $this->defaultMode, $this->defaultSkin)],
            ['Protected Forms' => $settings->enabledForms !== [] ? implode(', ', $settings->enabledForms) : '(none)'],
        );

        $hasError = false;

        if ($lockoutFallback) {
            $io->warning('Provider is set to "turnstile" but Site Key or Secret Key is missing. Effective provider fell back to "disabled" to prevent lockouts.');
        }

        if (!$this->inlineChallenge && str_starts_with($challengeRoute, 'not mounted')) {
            $io->error('altcha.inline_challenge is disabled, but the "liveux_captcha_altcha_challenge" route is not mounted. Mount @CaptchaBundle/config/routes.php.');
            $hasError = true;
        }

        if (!$input->getOption('skip-self-test')) {
            $io->section('ALTCHA Proof-of-Work & Replay Self-Test');
            $startedAt = microtime(true);
            $challenge = $this->altchaService->createChallenge(5000);
            $payload = $this->solveChallenge($challenge);

            if ($payload === null) {
                $io->error('Failed to solve generated ALTCHA challenge within maxnumber.');
                $hasError = true;
            } else {
                $firstVerify = $this->altchaService->verify($payload);
                $replayVerify = $this->altchaService->verify($payload);
                $elapsedMs = (microtime(true) - $startedAt) * 1000.0;

                if ($firstVerify && !$replayVerify) {
                    $io->success(sprintf('ALTCHA create + verify + replay protection passed in %.2f ms.', $elapsedMs));
                } else {
                    $io->error(sprintf('ALTCHA self-test failed (first=%s, replay=%s).', $firstVerify ? 'true' : 'false', $replayVerify ? 'true' : 'false'));
                    $hasError = true;
                }
            }
        }

        return $hasError ? Command::FAILURE : Command::SUCCESS;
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
