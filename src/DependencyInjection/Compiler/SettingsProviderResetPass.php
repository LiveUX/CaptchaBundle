<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\DependencyInjection\Compiler;

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Snapshots pre-decoration kernel.reset tags before ResettableServicePass and reconciles
 * services_resetter entries after DecoratorServicePass and ResolveDecoratorStackPass so every
 * runtime layer of a decorated or stacked CaptchaSettingsProviderInterface resets once.
 */
final class SettingsProviderResetPass implements CompilerPassInterface
{
    public function __construct(
        private readonly bool $snapshotOnly = false,
    ) {
    }

    public function process(ContainerBuilder $container): void
    {
        $pass = new LiveUXProfilerHubPass();
        if ($this->snapshotOnly) {
            $pass->ensureSettingsProviderResetTag($container);
            $pass->snapshotSettingsProviderResetTags($container);

            return;
        }

        $pass->reconcileSettingsProviderResetter($container);
    }
}
