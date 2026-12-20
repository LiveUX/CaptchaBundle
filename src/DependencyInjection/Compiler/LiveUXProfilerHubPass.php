<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\DependencyInjection\Compiler;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Exception\ExceptionInterface;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;

/**
 * Registers the shared "liveux" Web Profiler hub collector once across all installed LiveUX bundles.
 */
final class LiveUXProfilerHubPass implements CompilerPassInterface
{
    public const string HUB_SERVICE_ID = 'liveux.profiler.hub_collector';
    public const string PANEL_TAG = 'liveux.profiler_panel';

    public function __construct(
        private readonly string $hubTemplate = '@LiveUXCaptcha/profiler/liveux_hub.html.twig',
    ) {
    }

    public function process(ContainerBuilder $container): void
    {
        $this->ensureSettingsProviderResetTag($container);

        if (!$container->hasDefinition('profiler')) {
            return;
        }

        $panels = $this->collectPanels($container);
        if ($panels === []) {
            return;
        }

        if ($container->hasDefinition(self::HUB_SERVICE_ID) || $container->hasAlias(self::HUB_SERVICE_ID)) {
            $hubServiceId = $this->resolveAliasTarget($container, self::HUB_SERVICE_ID);
            if ($hubServiceId === null || !$container->hasDefinition($hubServiceId)) {
                return;
            }
            $this->mergeIntoExistingHub($container, $hubServiceId, $container->getDefinition($hubServiceId), $panels);

            return;
        }

        $definition = new Definition(LiveUXHubDataCollector::class, [$panels]);
        $definition->addTag('data_collector', [
            'id' => 'liveux',
            'template' => $this->hubTemplate,
            'priority' => 250,
        ]);

        $container->setDefinition(self::HUB_SERVICE_ID, $definition);
    }

    private function ensureSettingsProviderResetTag(ContainerBuilder $container): void
    {
        if (!$container->hasAlias(CaptchaSettingsProviderInterface::class) && !$container->hasDefinition(CaptchaSettingsProviderInterface::class)) {
            return;
        }

        try {
            $definition = $container->findDefinition(CaptchaSettingsProviderInterface::class);
        } catch (\Throwable) {
            return;
        }

        foreach ($definition->getTag('kernel.reset') as $attrs) {
            if (\is_array($attrs) && ($attrs['method'] ?? null) === 'clearCache') {
                return;
            }
        }

        $definition->addTag('kernel.reset', ['method' => 'clearCache']);
    }

    /**
     * @return list<array{id: string, label: string, template: string, priority: int}>
     */
    private function collectPanels(ContainerBuilder $container): array
    {
        $byId = [];
        foreach ($container->findTaggedServiceIds(self::PANEL_TAG, true) as $serviceId => $tags) {
            foreach ($tags as $attrs) {
                if (!\is_array($attrs)) {
                    continue;
                }

                $id = is_string($attrs['id'] ?? null) ? trim($attrs['id']) : '';
                $template = is_string($attrs['template'] ?? null) ? trim($attrs['template']) : '';
                if ($id === '' || $template === '') {
                    continue;
                }

                $label = is_string($attrs['label'] ?? null) && trim($attrs['label']) !== ''
                    ? trim($attrs['label'])
                    : $id;
                $priority = is_int($attrs['priority'] ?? null) ? $attrs['priority'] : 0;

                $byId[$id] = [
                    'id' => $id,
                    'label' => $label,
                    'template' => $template,
                    'priority' => $priority,
                ];
            }
        }

        $panels = array_values($byId);
        self::sortPanels($panels);

        return $panels;
    }

    private function resolveAliasTarget(ContainerBuilder $container, string $serviceId): ?string
    {
        $current = $serviceId;
        $seen = [];
        while ($container->hasAlias($current)) {
            if (isset($seen[$current])) {
                return null;
            }
            $seen[$current] = true;
            $current = (string) $container->getAlias($current);
        }

        return $current;
    }

    /**
     * @param list<array{id: string, label: string, template: string, priority: int}> $panels
     */
    private function mergeIntoExistingHub(ContainerBuilder $container, string $serviceId, Definition $existingDefinition, array $panels): void
    {
        $resolved = $this->resolveEffectiveArguments($container, $serviceId, $existingDefinition);
        if ($resolved === null) {
            return;
        }
        [$resolvedArgs, $selfLastZeroKey, $effectiveBindings] = $resolved;
        // Match ResolveNamedArgumentsPass insertion-order precedence when both positional 0 and named '$panels' are present.
        $panelArgKey = null;
        foreach ($resolvedArgs as $key => $_) {
            if ($key === 0 || $key === '$panels') {
                $panelArgKey = $key;
            }
        }
        if ($panelArgKey === null) {
            $panelArgKey = $existingDefinition instanceof ChildDefinition ? '$panels' : 0;
        }

        $envPlaceholders = self::collectEnvPlaceholderStrings($container);
        $panelsSeen = [];
        if (!array_key_exists($panelArgKey, $resolvedArgs)) {
            if (array_key_exists('$panels', $effectiveBindings) || array_key_exists('array $panels', $effectiveBindings)) {
                // Preserve DI bindings ($panels / array $panels) resolved later by ResolveBindingsPass.
                return;
            }
            $existingPanels = [];
        } else {
            $ok = true;
            $rawPanels = $this->resolveStaticValue($container, $resolvedArgs[$panelArgKey], [], $ok, $panelsSeen, $envPlaceholders);
            if (!$ok || !is_array($rawPanels)) {
                // Preserve dynamic DI values (Reference, Definition, Expression, %env(...)%), unresolved params, cycles, and explicit non-array scalars.
                return;
            }
            $existingPanels = $rawPanels;
        }

        $merged = $this->tryMergePanels($container, $existingPanels, $panels, $panelsSeen, $envPlaceholders);
        if ($merged === null) {
            return;
        }
        if ($existingDefinition instanceof ChildDefinition && $panelArgKey === 0) {
            if ($selfLastZeroKey !== null) {
                $existingDefinition->setArgument($selfLastZeroKey, $merged);
            } else {
                $existingDefinition->replaceArgument(0, $merged);
            }

            return;
        }

        $existingDefinition->setArgument($panelArgKey, $merged);
    }

    /**
     * Simulates ResolveChildDefinitionsPass argument and binding resolution across a ChildDefinition chain.
     * Returns null when a parent is missing, cyclic, or an index_* replacement targets a missing slot.
     *
     * @return ?array{array<int|string, mixed>, int|string|null, array<int|string, mixed>}
     */
    private function resolveEffectiveArguments(ContainerBuilder $container, string $serviceId, Definition $definition): ?array
    {
        if (!$definition instanceof ChildDefinition) {
            return [$definition->getArguments(), null, $definition->getBindings()];
        }

        $chain = [];
        $visited = [$serviceId => true];
        $current = $definition;
        while ($current instanceof ChildDefinition) {
            $chain[] = $current;
            $parentId = $this->resolveAliasTarget($container, $current->getParent());
            if ($parentId === null || isset($visited[$parentId]) || !$container->hasDefinition($parentId)) {
                return null;
            }
            $visited[$parentId] = true;
            $current = $container->getDefinition($parentId);
        }

        $resolved = $current->getArguments();
        $bindings = $current->getBindings();
        $selfLastZeroKey = null;

        for ($i = count($chain) - 1; $i >= 0; --$i) {
            $child = $chain[$i];
            $bindings = $child->getBindings() + $bindings;
            $isSelf = $i === 0;
            foreach ($child->getArguments() as $key => $value) {
                if (is_numeric($key)) {
                    $resolved[] = $value;
                    $resolvedKey = array_key_last($resolved);
                    if ($isSelf && $resolvedKey === 0) {
                        $selfLastZeroKey = $key;
                    }
                } elseif (str_starts_with($key, 'index_')) {
                    $idx = (int) substr($key, 6);
                    if (!array_key_exists($idx, $resolved)) {
                        return null;
                    }
                    $resolved[$idx] = $value;
                    if ($isSelf && $idx === 0) {
                        $selfLastZeroKey = $key;
                    }
                } else {
                    $resolved[$key] = $value;
                }
            }
        }

        return [$resolved, $selfLastZeroKey, $bindings];
    }

    /**
     * Collects active EnvPlaceholderParameterBag placeholder strings without initializing the unique prefix.
     *
     * @return list<string>
     */
    private static function collectEnvPlaceholderStrings(ContainerBuilder $container): array
    {
        $bag = $container->getParameterBag();
        if (!$bag instanceof EnvPlaceholderParameterBag) {
            return [];
        }

        $placeholders = [];
        foreach ([$bag->getEnvPlaceholders(), $bag->getUnusedEnvPlaceholders()] as $map) {
            foreach ($map as $group) {
                if (!is_array($group)) {
                    continue;
                }
                foreach ($group as $placeholder) {
                    if (is_string($placeholder) && $placeholder !== '') {
                        $placeholders[] = $placeholder;
                    }
                }
            }
        }

        return $placeholders;
    }

    /**
     * Resolves standalone static parameter placeholder chains matching ParameterBag::resolveString().
     * Sets $ok to false when the value is an object, %env(...)%, missing/empty parameter, or parameter cycle.
     *
     * @param array<string, true> $activeSeen
     * @param array<string, true> $outSeen
     * @param list<string>        $envPlaceholders
     */
    private function resolveStaticValue(ContainerBuilder $container, mixed $value, array $activeSeen, bool &$ok, array &$outSeen = [], array $envPlaceholders = []): mixed
    {
        $ok = true;
        $outSeen = $activeSeen;
        $bag = $container->getParameterBag();
        $bagIsResolved = $bag instanceof ParameterBag && $bag->isResolved();
        $current = $value;
        $readFromBag = false;

        while (is_string($current) && preg_match('/^%([^%\s]+)%\z/', $current, $matches) === 1) {
            $paramName = $matches[1];
            if (str_starts_with($paramName, 'env(') || isset($outSeen[$paramName]) || !$container->hasParameter($paramName)) {
                $ok = false;

                return null;
            }
            $outSeen[$paramName] = true;
            try {
                $current = $container->getParameter($paramName);
            } catch (ExceptionInterface) {
                $ok = false;

                return null;
            }
            $readFromBag = true;
            if ($bagIsResolved) {
                break;
            }
        }

        if (is_object($current) || self::containsEnvPlaceholder($current, $envPlaceholders)) {
            $ok = false;

            return null;
        }

        if ($readFromBag && $bagIsResolved) {
            return $bag->escapeValue($current);
        }

        return $current;
    }

    /**
     * @param list<string> $envPlaceholders
     */
    private static function containsEnvPlaceholder(mixed $value, array $envPlaceholders): bool
    {
        if ($envPlaceholders === []) {
            return false;
        }
        if (is_string($value)) {
            foreach ($envPlaceholders as $placeholder) {
                if (str_contains($value, $placeholder)) {
                    return true;
                }
            }

            return false;
        }
        if (is_array($value)) {
            foreach ($value as $k => $v) {
                if ((is_string($k) && self::containsEnvPlaceholder($k, $envPlaceholders)) || self::containsEnvPlaceholder($v, $envPlaceholders)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function hasUnresolvedInlinePlaceholder(string $value): bool
    {
        return preg_match('/%%(*SKIP)(*F)|%[^%\s]+%/', $value) === 1;
    }

    /**
     * @param list<string> $envPlaceholders
     */
    private static function containsDynamicOrPlaceholderValue(mixed $value, array $envPlaceholders): bool
    {
        if (is_object($value)) {
            return true;
        }
        if (is_string($value)) {
            return self::hasUnresolvedInlinePlaceholder($value) || self::containsEnvPlaceholder($value, $envPlaceholders);
        }
        if (is_array($value)) {
            foreach ($value as $k => $v) {
                if ((is_string($k) && (str_contains($k, '%') || self::containsEnvPlaceholder($k, $envPlaceholders))) || self::containsDynamicOrPlaceholderValue($v, $envPlaceholders)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<mixed>                                                            $existingPanels
     * @param list<array{id: string, label: string, template: string, priority: int}> $discoveredPanels
     * @param array<string, true>                                                     $panelsSeen
     * @param list<string>                                                            $envPlaceholders
     *
     * @return ?list<array{id: string, label: string, template: string, priority: int}> null when an entry or field cannot be safely merged statically
     */
    private function tryMergePanels(ContainerBuilder $container, array $existingPanels, array $discoveredPanels, array $panelsSeen, array $envPlaceholders): ?array
    {
        $byId = [];
        $allowedKeys = ['id' => true, 'label' => true, 'template' => true, 'priority' => true];
        foreach ($existingPanels as $outerKey => $rawEntry) {
            if (is_string($outerKey) && (str_contains($outerKey, '%') || self::containsEnvPlaceholder($outerKey, $envPlaceholders))) {
                return null;
            }

            $ok = true;
            $entrySeen = [];
            $entry = $this->resolveStaticValue($container, $rawEntry, $panelsSeen, $ok, $entrySeen, $envPlaceholders);
            if (!$ok || !is_array($entry)) {
                return null;
            }

            foreach ($entry as $innerKey => $_) {
                if (!is_string($innerKey) || !isset($allowedKeys[$innerKey]) || str_contains($innerKey, '%') || self::containsEnvPlaceholder($innerKey, $envPlaceholders)) {
                    return null;
                }
            }

            $rawId = $this->resolveFieldValue($container, $entry, 'id', '', $entrySeen, $ok, $envPlaceholders);
            if (!$ok) {
                return null;
            }
            $rawTemplate = $this->resolveFieldValue($container, $entry, 'template', '', $entrySeen, $ok, $envPlaceholders);
            if (!$ok) {
                return null;
            }
            $rawLabel = $this->resolveFieldValue($container, $entry, 'label', '', $entrySeen, $ok, $envPlaceholders);
            if (!$ok) {
                return null;
            }
            $rawPriority = $this->resolveFieldValue($container, $entry, 'priority', 0, $entrySeen, $ok, $envPlaceholders);
            if (!$ok) {
                return null;
            }

            $id = is_string($rawId) ? trim($rawId) : '';
            $template = is_string($rawTemplate) ? trim($rawTemplate) : '';
            if ($id === '' || $template === '') {
                continue;
            }

            $label = is_string($rawLabel) && trim($rawLabel) !== ''
                ? trim($rawLabel)
                : $id;
            $byId[$id] = [
                'id' => $id,
                'label' => $label,
                'template' => $template,
                'priority' => is_int($rawPriority) ? $rawPriority : 0,
            ];
        }

        foreach ($discoveredPanels as $panel) {
            $byId[$panel['id']] = $panel;
        }

        $merged = array_values($byId);
        self::sortPanels($merged);

        return $merged;
    }

    /**
     * @param array<mixed>        $entry
     * @param array<string, true> $entrySeen
     * @param list<string>        $envPlaceholders
     */
    private function resolveFieldValue(ContainerBuilder $container, array $entry, string $field, mixed $default, array $entrySeen, bool &$ok, array $envPlaceholders): mixed
    {
        if (!array_key_exists($field, $entry)) {
            $ok = true;

            return $default;
        }

        $value = $this->resolveStaticValue($container, $entry[$field], $entrySeen, $ok, envPlaceholders: $envPlaceholders);
        if (!$ok || self::containsDynamicOrPlaceholderValue($value, $envPlaceholders)) {
            $ok = false;

            return null;
        }

        return $value;
    }

    /**
     * @param list<array{id: string, label: string, template: string, priority: int}> $panels
     */
    private static function sortPanels(array &$panels): void
    {
        usort($panels, static function (array $a, array $b): int {
            if ($a['priority'] !== $b['priority']) {
                return $b['priority'] <=> $a['priority'];
            }

            return strcmp($a['label'], $b['label']);
        });
    }
}
