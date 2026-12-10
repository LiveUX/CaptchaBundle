<?php

declare(strict_types=1);

use LiveUX\CaptchaBundle\Controller\AltchaChallengeController;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

return static function (RoutingConfigurator $routes): void {
    $routes->add('liveux_captcha_altcha_challenge', '/altcha-challenge')
        ->controller(AltchaChallengeController::class)
        ->methods(['GET']);
};
