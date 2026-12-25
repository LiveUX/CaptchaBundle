<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use LiveUX\CaptchaBundle\Controller\AltchaChallengeController;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use LiveUX\CaptchaBundle\Twig\CaptchaExtension;
use LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget;

return static function (ContainerConfigurator $container): void {
    $services = $container->services()
        ->defaults()
            ->autowire()
            ->autoconfigure();

    $services->set(StaticCaptchaSettingsProvider::class);

    $services->set(AltchaService::class)
        ->arg('$secret', '%kernel.secret%')
        ->arg('$clock', service('clock')->nullOnInvalid())
        ->arg('$logger', service('logger')->nullOnInvalid());

    $services->set(TurnstileService::class)
        ->arg('$httpClient', service('http_client')->nullOnInvalid())
        ->arg('$logger', service('logger')->nullOnInvalid());

    $services->set(CaptchaVerifier::class)
        ->arg('$translator', service('translator')->nullOnInvalid())
        ->arg('$logger', service('logger')->nullOnInvalid());

    $services->set(AltchaChallengeController::class)
        ->arg('$rateLimiter', null)
        ->arg('$translator', service('translator')->nullOnInvalid())
        ->arg('$clock', service('clock')->nullOnInvalid())
        ->arg('$logger', service('logger')->nullOnInvalid())
        ->tag('controller.service_arguments');

    $services->set(CaptchaWidget::class)
        ->share(false)
        ->arg('$urlGenerator', service('router')->nullOnInvalid())
        ->arg('$logger', service('logger')->nullOnInvalid())
        ->arg('$translator', service('translator')->nullOnInvalid())
        ->arg('$requestStack', service('request_stack')->nullOnInvalid());

    $services->set(CaptchaExtension::class)
        ->arg('$logger', service('logger')->nullOnInvalid())
        ->tag('twig.extension');
};
