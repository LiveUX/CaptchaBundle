<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\DependencyInjection\Compiler;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\DataCollector\LiveUXHubDataCollector;
use Symfony\Component\DependencyInjection\Alias;
use Symfony\Component\DependencyInjection\Argument\IteratorArgument;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Exception\ExceptionInterface;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Registers the shared "liveux" Web Profiler hub collector once across all installed LiveUX bundles.
 */
final class LiveUXProfilerHubPass implements CompilerPassInterface
{
    public const string HUB_SERVICE_ID = 'liveux.profiler.hub_collector';
    public const string PANEL_TAG = 'liveux.profiler_panel';

    /**
     * @var \WeakMap<ContainerBuilder, array{
     *     byDef: \WeakMap<Definition, list<array<mixed>>>,
     *     byId: array<string, list<array<mixed>>>,
     * }>|null
     */
    private static ?\WeakMap $resetTagSnapshots = null;

    public function __construct(
        private readonly string $hubTemplate = '@LiveUXCaptcha/profiler/liveux_hub.html.twig',
    ) {
    }

    public function process(ContainerBuilder $container): void
    {
        $this->ensureSettingsProviderResetTag($container);

        $clonerId = $this->resolveAliasTarget($container, 'var_dumper.cloner');
        if ($clonerId !== null && $container->hasDefinition($clonerId)) {
            $clonerDef = $container->getDefinition($clonerId);
            if ($this->supportsAddCasters($container, $clonerId, $clonerDef)) {
                $alreadyRegistered = false;
                foreach ($clonerDef->getMethodCalls() as $call) {
                    if (!is_array($call)) {
                        continue;
                    }
                    $method = $call[0] ?? null;
                    $args = $call[1] ?? null;
                    if (
                        $method === 'addCasters'
                        && is_array($args)
                        && is_array($args[0] ?? null)
                        && isset($args[0][\LiveUX\CaptchaBundle\Model\CaptchaSettings::class])
                    ) {
                        $alreadyRegistered = true;
                        break;
                    }
                }
                if (!$alreadyRegistered) {
                    $clonerDef->addMethodCall('addCasters', [[
                        \LiveUX\CaptchaBundle\Model\CaptchaSettings::class => [\LiveUX\CaptchaBundle\Model\CaptchaSettings::class, 'castForVarDumper'],
                    ]]);
                }
            }
        }

        $profilerId = $this->resolveAliasTarget($container, 'profiler');
        if ($profilerId === null || !$container->hasDefinition($profilerId)) {
            if ($container->hasDefinition(\LiveUX\CaptchaBundle\Service\CaptchaVerifier::class)) {
                $verifierDef = $container->getDefinition(\LiveUX\CaptchaBundle\Service\CaptchaVerifier::class);
                $verifierArgs = $verifierDef->getArguments();
                if (array_key_exists('$profilerRecorder', $verifierArgs)) {
                    $verifierDef->setArgument('$profilerRecorder', null);
                }
                foreach ($verifierArgs as $argKey => $argVal) {
                    if (
                        $argVal instanceof Reference
                        && (string) $argVal === \LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder::class
                    ) {
                        $verifierDef->setArgument($argKey, null);
                    }
                }
            }
            $container->removeDefinition(\LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder::class);
            $container->removeDefinition(\LiveUX\CaptchaBundle\DataCollector\CaptchaDataCollector::class);

            return;
        }

        $envPlaceholders = self::collectEnvPlaceholderStrings($container);
        $panels = $this->collectPanels($container, $envPlaceholders);
        if ($panels === []) {
            return;
        }

        if ($container->hasDefinition(self::HUB_SERVICE_ID) || $container->hasAlias(self::HUB_SERVICE_ID)) {
            $hubServiceId = $this->resolveAliasTarget($container, self::HUB_SERVICE_ID);
            if ($hubServiceId === null || !$container->hasDefinition($hubServiceId)) {
                return;
            }
            $this->mergeIntoExistingHub($container, $hubServiceId, $container->getDefinition($hubServiceId), $panels, $envPlaceholders);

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

    public function ensureSettingsProviderResetTag(ContainerBuilder $container): void
    {
        if (!$container->hasAlias(CaptchaSettingsProviderInterface::class) && !$container->hasDefinition(CaptchaSettingsProviderInterface::class)) {
            return;
        }

        $targets = [CaptchaSettingsProviderInterface::class => true];
        $resolvedRoot = $this->resolveAliasTarget($container, CaptchaSettingsProviderInterface::class);
        if ($resolvedRoot !== null) {
            $targets[$resolvedRoot] = true;
        }

        $definitions = $container->getDefinitions();
        do {
            $added = false;
            foreach ($definitions as $id => $def) {
                $idStr = (string) $id;
                $decorated = $def->getDecoratedService();
                if ($decorated !== null && is_string($decorated[0] ?? null)) {
                    $decoratedId = $decorated[0];
                    $resolvedDecorated = $this->resolveAliasTarget($container, $decoratedId);
                    $matchesTarget = isset($targets[$idStr])
                        || isset($targets[$decoratedId])
                        || ($resolvedDecorated !== null && isset($targets[$resolvedDecorated]));
                    if ($matchesTarget) {
                        if (!isset($targets[$idStr])) {
                            $targets[$idStr] = true;
                            $added = true;
                        }
                        if ($decoratedId !== '' && !isset($targets[$decoratedId])) {
                            $targets[$decoratedId] = true;
                            $added = true;
                        }
                        if ($resolvedDecorated !== null && !isset($targets[$resolvedDecorated])) {
                            $targets[$resolvedDecorated] = true;
                            $added = true;
                        }
                        $renamedId = is_string($decorated[1] ?? null) && $decorated[1] !== ''
                            ? $decorated[1]
                            : ($idStr . '.inner');
                        if (!isset($targets[$renamedId])) {
                            $targets[$renamedId] = true;
                            $added = true;
                        }
                    }
                }
                if (!isset($targets[$idStr]) && $def->hasTag('container.tag_decorator')) {
                    foreach ($def->getTag('container.tag_decorator') as $tagAttr) {
                        $decoratesTag = \is_array($tagAttr) ? ($tagAttr['decorates_tag'] ?? null) : null;
                        if (!is_string($decoratesTag) || $decoratesTag === '') {
                            continue;
                        }
                        foreach (array_keys($targets) as $targetId) {
                            if ($container->hasDefinition($targetId) && $container->getDefinition($targetId)->hasTag($decoratesTag)) {
                                $targets[$idStr] = true;
                                $added = true;
                                break 2;
                            }
                        }
                    }
                }
                if (isset($targets[$idStr]) && $def->hasTag('container.stack')) {
                    foreach ($def->getArguments() as $k => $stackEntry) {
                        if ($stackEntry instanceof Definition) {
                            $isSubStackWrapper = $stackEntry instanceof ChildDefinition
                                && $container->hasDefinition($stackEntry->getParent())
                                && $container->getDefinition($stackEntry->getParent())->hasTag('container.stack');
                            if (!$isSubStackWrapper) {
                                $this->tagDefinitionForReset($container, '.' . $idStr . '.' . $k, $stackEntry);
                                continue;
                            }
                        }
                        $refId = match (true) {
                            $stackEntry instanceof Reference, $stackEntry instanceof Alias => (string) $stackEntry,
                            $stackEntry instanceof ChildDefinition => $stackEntry->getParent(),
                            default => null,
                        };
                        if ($refId !== null && $refId !== '') {
                            if (!isset($targets[$refId])) {
                                $targets[$refId] = true;
                                $added = true;
                            }
                            $resolvedRef = $this->resolveAliasTarget($container, $refId);
                            if ($resolvedRef !== null && !isset($targets[$resolvedRef])) {
                                $targets[$resolvedRef] = true;
                                $added = true;
                            }
                        }
                    }
                }
            }
        } while ($added);

        foreach (array_keys($targets) as $targetId) {
            if (!$container->hasDefinition($targetId)) {
                continue;
            }
            $this->tagDefinitionForReset($container, $targetId, $container->getDefinition($targetId));
        }
    }

    private function tagDefinitionForReset(ContainerBuilder $container, string $serviceId, Definition $definition): void
    {
        if ($definition->isAbstract() || $definition->hasTag('container.stack')) {
            return;
        }
        $support = $this->classifyClearCacheSupport($container, $serviceId, $definition);
        if ($support === 'unsupported' || $support === 'magic') {
            return;
        }
        foreach ($definition->getTag('kernel.reset') as $attrs) {
            if (\is_array($attrs) && in_array($attrs['method'] ?? null, ['clearCache', '?clearCache'], true)) {
                return;
            }
        }
        $tagAttrs = $support === 'verified'
            ? ['method' => 'clearCache']
            : ['method' => 'clearCache', 'on_invalid' => 'ignore'];
        $definition->addTag('kernel.reset', $tagAttrs);
    }

    public function snapshotSettingsProviderResetTags(ContainerBuilder $container): void
    {
        $snapshots = self::$resetTagSnapshots;
        if ($snapshots === null) {
            /**
             * @var \WeakMap<ContainerBuilder, array{
             *     byDef: \WeakMap<Definition, list<array<mixed>>>,
             *     byId: array<string, list<array<mixed>>>,
             * }> $snapshots
             */
            $snapshots = new \WeakMap();
            self::$resetTagSnapshots = $snapshots;
        }
        /** @var \WeakMap<Definition, list<array<mixed>>> $byDef */
        $byDef = new \WeakMap();
        $byId = [];
        $stacks = [];
        $tagDecorators = [];
        foreach ($container->getDefinitions() as $id => $definition) {
            $idStr = (string) $id;
            $tags = self::extractNormalizedResetTags($definition);
            $byDef[$definition] = $tags;
            $byId[$idStr] = $tags;
            if ($definition->hasTag('container.stack')) {
                if (!$definition instanceof ChildDefinition || $definition->getArguments() === []) {
                    continue;
                }
                $hasTagDecorator = false;
                foreach ($definition->getTag('container.tag_decorator') as $tagAttr) {
                    $decoratesTag = \is_array($tagAttr) ? ($tagAttr['decorates_tag'] ?? null) : null;
                    if (!is_string($decoratesTag) || $decoratesTag === '') {
                        continue;
                    }
                    $taggedServices = $container->findTaggedServiceIds($decoratesTag);
                    $invalidBehavior = $tagAttr['on_invalid'] ?? ContainerInterface::EXCEPTION_ON_INVALID_REFERENCE;
                    if ($taggedServices === [] && $invalidBehavior === ContainerInterface::IGNORE_ON_INVALID_REFERENCE) {
                        continue;
                    }
                    $hasTagDecorator = true;
                    foreach ($taggedServices as $taggedServiceId => $_) {
                        $stacks['.stack.' . $taggedServiceId . '.' . $idStr] = $definition->getArguments();
                    }
                }
                if (!$hasTagDecorator) {
                    $stacks[$idStr] = $definition->getArguments();
                }
            } elseif ($definition->hasTag('container.tag_decorator')) {
                $tagDecorators[$idStr] = $definition;
            }
        }
        /** @var array<string, array<string, true>> $generatedTaggedServices */
        $generatedTaggedServices = [];
        foreach ($tagDecorators as $idStr => $definition) {
            $inheritedTags = [];
            if (!$definition->isAbstract()) {
                foreach (array_keys($definition->getTags()) as $tagName) {
                    $tagStr = (string) $tagName;
                    if ($tagStr !== 'container.tag_decorator' && $tagStr !== 'container.excluded') {
                        $inheritedTags[] = $tagStr;
                    }
                }
            }
            foreach ($definition->getTag('container.tag_decorator') as $tagAttr) {
                $decoratesTag = \is_array($tagAttr) ? ($tagAttr['decorates_tag'] ?? null) : null;
                if (!is_string($decoratesTag) || $decoratesTag === '') {
                    continue;
                }
                $taggedServices = $container->findTaggedServiceIds($decoratesTag) + ($generatedTaggedServices[$decoratesTag] ?? []);
                $invalidBehavior = $tagAttr['on_invalid'] ?? ContainerInterface::EXCEPTION_ON_INVALID_REFERENCE;
                if ($taggedServices === [] && $invalidBehavior === ContainerInterface::IGNORE_ON_INVALID_REFERENCE) {
                    continue;
                }
                foreach ($taggedServices as $taggedServiceId => $_) {
                    $generatedId = '.decorator.' . $taggedServiceId . '.' . $idStr;
                    $byId[$generatedId] = $byId[$idStr] ?? [];
                    foreach ($inheritedTags as $inheritedTag) {
                        $generatedTaggedServices[$inheritedTag][$generatedId] = true;
                    }
                }
            }
        }
        foreach (array_keys($stacks) as $stackId) {
            foreach ($this->snapshotResolvedStackEntries($container, $stacks, [$stackId], $byId, $byDef) as $generatedId => $genTags) {
                $byId[$generatedId] = $genTags;
            }
        }
        $snapshots[$container] = [
            'byDef' => $byDef,
            'byId' => $byId,
        ];
    }

    /**
     * @param array<string, array<int|string, mixed>>  $stacks
     * @param non-empty-list<string>                   $path
     * @param array<string, list<array<mixed>>>        $byId
     * @param \WeakMap<Definition, list<array<mixed>>> $byDef
     *
     * @return array<string, list<array<mixed>>>
     */
    private function snapshotResolvedStackEntries(
        ContainerBuilder $container,
        array $stacks,
        array $path,
        array $byId,
        \WeakMap $byDef,
    ): array {
        $lastIdx = count($path) - 1;
        $id = $path[$lastIdx];
        if (!isset($stacks[$id])) {
            $resolvedTarget = $container->hasDefinition($id)
                ? $id
                : ($this->resolveAliasTarget($container, $id) ?? $id);

            return [$id => $byId[$resolvedTarget] ?? []];
        }

        if (array_search($id, $path, true) !== $lastIdx) {
            return [];
        }

        $prefix = '.' . $id . '.';
        $out = [];
        foreach ($stacks[$id] as $k => $entry) {
            $p = $prefix . $k;
            if ($entry instanceof ChildDefinition && isset($stacks[$entry->getParent()])) {
                $wrapperTags = self::extractNormalizedResetTags($entry);
                $nextPath = $path;
                $nextPath[] = $entry->getParent();
                $first = true;
                foreach ($this->snapshotResolvedStackEntries($container, $stacks, $nextPath, $byId, $byDef) as $subKey => $subTags) {
                    $out[$p . $subKey] = $first ? $wrapperTags : $subTags;
                    $first = false;
                }
                continue;
            }
            if ($entry instanceof Definition) {
                $entryTags = self::extractNormalizedResetTags($entry);
                $byDef[$entry] = $entryTags;
                $out[$p] = $entryTags;
                continue;
            }
            if ($entry instanceof Reference || $entry instanceof Alias) {
                $nextPath = $path;
                $nextPath[] = (string) $entry;
                foreach ($this->snapshotResolvedStackEntries($container, $stacks, $nextPath, $byId, $byDef) as $subKey => $subTags) {
                    $out[$p . $subKey] = $subTags;
                }
            }
        }

        return $out;
    }

    /**
     * @return list<array<mixed>>
     */
    private static function extractNormalizedResetTags(Definition $definition): array
    {
        $out = [];
        foreach ($definition->getTag('kernel.reset') as $attrs) {
            if (\is_array($attrs)) {
                $out[] = $attrs;
            }
        }

        return $out;
    }

    public function reconcileSettingsProviderResetter(ContainerBuilder $container): void
    {
        $snapshots = self::$resetTagSnapshots;
        $snapshot = $snapshots !== null ? ($snapshots[$container] ?? null) : null;
        if ($snapshots !== null) {
            unset($snapshots[$container]);
        }

        if (
            (!$container->hasDefinition('services_resetter') && !$container->hasAlias('services_resetter'))
            || (!$container->hasDefinition(CaptchaSettingsProviderInterface::class) && !$container->hasAlias(CaptchaSettingsProviderInterface::class))
        ) {
            return;
        }

        $resetterId = $this->resolveAliasTarget($container, 'services_resetter');
        $rootProviderId = $this->resolveAliasTarget($container, CaptchaSettingsProviderInterface::class);
        if (
            $resetterId === null
            || !$container->hasDefinition($resetterId)
            || $rootProviderId === null
            || !$container->hasDefinition($rootProviderId)
        ) {
            return;
        }

        $chainIds = $this->collectProviderDecoratorChain($container, $rootProviderId);
        $movedOriginMap = $this->collectMovedDecoratorOriginMap($container, $chainIds);
        $reverseOriginMap = [];
        foreach ($movedOriginMap as $origId => $movedId) {
            $reverseOriginMap[$movedId] ??= $origId;
        }

        $resetterDef = $container->getDefinition($resetterId);
        $resetterArgs = $resetterDef->getArguments();
        $iterArg = $resetterArgs[0] ?? null;
        $rawMethods = $resetterArgs[1] ?? null;
        if (!$iterArg instanceof IteratorArgument || !\is_array($rawMethods)) {
            return;
        }

        /** @var string $resetMapMethod */
        $resetMapMethod = 'getResetMap';
        $supportsNonSharedReset = method_exists(Container::class, $resetMapMethod);
        $supportsShutdownSpecs = $this->supportsShutdownResetSpecs($container, $resetterDef);
        $services = $iterArg->getValues();
        /** @var array<string, mixed> $methods */
        $methods = $rawMethods;
        $this->collapseAliasedResetterEntries($container, $chainIds, $movedOriginMap, $services, $methods);

        $addedNonShared = false;
        foreach (array_keys($chainIds) as $chainId) {
            $chainDef = $container->getDefinition($chainId);
            if ($chainDef->isAbstract()) {
                continue;
            }
            $support = $this->classifyClearCacheSupport($container, $chainId, $chainDef);
            $ownTags = self::lookupSnapshottedResetTags($chainId, $chainDef, $reverseOriginMap, $snapshot);
            $ownNonClearSpecs = $ownTags !== null ? self::convertNonClearResetTagsToSpecs($ownTags, $supportsShutdownSpecs) : null;
            $explicitMagicTags = $support === 'magic' ? self::extractExplicitRequiredClearCacheTags($ownTags) : [];
            $preserveUnsnapshottedMagicClear = $support === 'magic' && $ownTags === null;
            $clearSpec = ($support !== 'unsupported' && $support !== 'magic')
                ? self::resolveOwnClearCacheSpec($ownTags, $support, $supportsShutdownSpecs)
                : ($explicitMagicTags !== []
                    ? self::resolveOwnClearCacheSpec($explicitMagicTags, 'verified', $supportsShutdownSpecs)
                    : null);

            if ($chainDef->isShared()) {
                $chainDef->clearTag('container.tracked_for_reset');
                $existingList = self::normalizeResetMethodList($methods[$chainId] ?? null);
                if ($ownNonClearSpecs !== null) {
                    $existingList = self::replaceNonClearSpecs($existingList, $ownNonClearSpecs);
                }
                if ($clearSpec !== null) {
                    $existingList = self::reconcileClearCacheSpecs(
                        $existingList,
                        $clearSpec,
                        $support === 'verified' || $explicitMagicTags !== [],
                        $ownTags !== null,
                    );
                } elseif ($preserveUnsnapshottedMagicClear) {
                    // When reconciliation runs without an earlier tag snapshot, keep existing non-optional clearCache specs on __call() proxies.
                    $existingList = array_values(array_filter(
                        $existingList,
                        static fn (mixed $spec): bool => !self::isClearCacheResetSpec($spec)
                            || self::isRequiredClearCacheResetSpec($spec),
                    ));
                } else {
                    $existingList = array_values(array_filter(
                        $existingList,
                        static fn (mixed $spec): bool => !self::isClearCacheResetSpec($spec),
                    ));
                }
                if ($existingList !== []) {
                    $services[$chainId] ??= new Reference($chainId, ContainerInterface::IGNORE_ON_UNINITIALIZED_REFERENCE);
                    $methods[$chainId] = $existingList;
                } else {
                    unset($services[$chainId], $methods[$chainId]);
                }
            } else {
                unset($services[$chainId], $methods[$chainId]);
                $verifiedClear = $support === 'verified' || $explicitMagicTags !== [];
                if ($supportsNonSharedReset && $this->reconcileNonSharedTrackedForReset($chainDef, $ownNonClearSpecs, $clearSpec, $verifiedClear, $preserveUnsnapshottedMagicClear)) {
                    $addedNonShared = true;
                }
            }
        }

        $iterArg->setValues($services);
        $resetterDef->setArgument(0, $iterArg);
        $resetterDef->setArgument(1, $methods);
        if ($supportsNonSharedReset && $addedNonShared && (!array_key_exists(2, $resetterArgs) || $resetterArgs[2] === null)) {
            $resetterDef->setArgument(2, (new Definition(\WeakMap::class))
                ->setFactory([new Reference('service_container'), 'getResetMap']));
        }
    }

    /**
     * @return array<string, true>
     */
    private function collectProviderDecoratorChain(ContainerBuilder $container, string $rootProviderId): array
    {
        $chainIds = [];
        $cursorId = $rootProviderId;
        while ($cursorId !== null && !isset($chainIds[$cursorId]) && $container->hasDefinition($cursorId)) {
            $chainIds[$cursorId] = true;
            $cursorDef = $container->getDefinition($cursorId);
            $nextInner = $cursorDef->innerServiceId;
            if (!is_string($nextInner) || $nextInner === '') {
                foreach ($cursorDef->getTag('container.decorator') as $decAttr) {
                    if (\is_array($decAttr) && is_string($decAttr['inner'] ?? null) && $decAttr['inner'] !== '') {
                        $nextInner = $decAttr['inner'];
                        break;
                    }
                }
            }
            if (!is_string($nextInner) || $nextInner === '') {
                break;
            }
            $cursorId = $container->hasDefinition($nextInner)
                ? $nextInner
                : $this->resolveAliasTarget($container, $nextInner);
        }

        return $chainIds;
    }

    /**
     * @param array<string, true> $chainIds
     *
     * @return array<string, string>
     */
    private function collectMovedDecoratorOriginMap(ContainerBuilder $container, array $chainIds): array
    {
        $rawMoves = [];
        $intermediateTargets = [];
        foreach (array_keys($chainIds) as $chainId) {
            foreach ($container->getDefinition($chainId)->getTag('container.decorator') as $decAttr) {
                if (!\is_array($decAttr)) {
                    continue;
                }
                $origId = $decAttr['id'] ?? null;
                $innerId = $decAttr['inner'] ?? null;
                if (!is_string($origId) || $origId === '' || !is_string($innerId) || $innerId === '') {
                    continue;
                }
                $rawMoves[$origId] = $innerId;
                $intermediateTargets[$innerId] = true;
            }
        }

        $map = [];
        // Emit original pre-decoration IDs before intermediate renamed IDs so $reverseOriginMap resolves to snapshotted IDs.
        foreach ([false, true] as $includeIntermediate) {
            foreach ($rawMoves as $origId => $innerId) {
                if (isset($intermediateTargets[$origId]) !== $includeIntermediate) {
                    continue;
                }
                $cursor = $innerId;
                $seen = [$origId => true];
                while (isset($rawMoves[$cursor]) && !isset($seen[$cursor])) {
                    $seen[$cursor] = true;
                    $cursor = $rawMoves[$cursor];
                }
                if ($container->hasDefinition($cursor) && isset($chainIds[$cursor])) {
                    $map[$origId] = $cursor;
                }
            }
        }

        return $map;
    }

    /**
     * @param array<string, true>   $chainIds
     * @param array<string, string> $movedOriginMap
     * @param array<mixed>          $services
     * @param array<string, mixed>  $methods
     */
    private function collapseAliasedResetterEntries(
        ContainerBuilder $container,
        array $chainIds,
        array $movedOriginMap,
        array &$services,
        array &$methods,
    ): void {
        foreach ($services as $entryKey => $ref) {
            if (!$ref instanceof Reference) {
                continue;
            }
            $refId = (string) $ref;
            $targetId = $container->hasDefinition($refId)
                ? $refId
                : ($this->resolveAliasTarget($container, $refId) ?? $refId);
            $keyStr = (string) $entryKey;
            if (!isset($chainIds[$targetId]) || $keyStr === $targetId) {
                continue;
            }
            $destId = $movedOriginMap[$keyStr] ?? $targetId;
            if ($container->hasDefinition($destId) && $container->getDefinition($destId)->isShared()) {
                $sourceList = self::normalizeResetMethodList($methods[$keyStr] ?? null);
                $targetList = self::normalizeResetMethodList($methods[$destId] ?? null);
                foreach ($sourceList as $methodSpec) {
                    if (self::isClearCacheResetSpec($methodSpec) && self::listHasClearCacheResetSpec($targetList)) {
                        continue;
                    }
                    $targetList[] = $methodSpec;
                }
                $services[$destId] ??= new Reference($destId, ContainerInterface::IGNORE_ON_UNINITIALIZED_REFERENCE);
                $methods[$destId] = $targetList;
            }
            unset($services[$entryKey], $methods[$keyStr]);
        }
    }

    private function supportsShutdownResetSpecs(ContainerBuilder $container, Definition $resetterDef): bool
    {
        /** @var string|null $class */
        $class = $resetterDef->getClass();
        $ok = true;
        $resolved = is_string($class) && $class !== ''
            ? $this->resolveStaticValue($container, $class, [], $ok)
            : null;
        $candidate = ($ok && is_string($resolved) && $resolved !== '' && class_exists($resolved))
            ? $resolved
            : (class_exists('Symfony\\Component\\DependencyInjection\\ServicesResetter')
                ? 'Symfony\\Component\\DependencyInjection\\ServicesResetter'
                : (class_exists('Symfony\\Component\\HttpKernel\\DependencyInjection\\ServicesResetter')
                    ? 'Symfony\\Component\\HttpKernel\\DependencyInjection\\ServicesResetter'
                    : null));
        if ($candidate === null || !method_exists($candidate, 'reset')) {
            return false;
        }

        return (new \ReflectionMethod($candidate, 'reset'))->getNumberOfParameters() > 0;
    }

    /**
     * @param array<string, string> $reverseOriginMap
     * @param ?array{
     *     byDef: \WeakMap<Definition, list<array<mixed>>>,
     *     byId: array<string, list<array<mixed>>>,
     * } $snapshot
     *
     * @return list<array<mixed>>|null
     */
    private static function lookupSnapshottedResetTags(
        string $chainId,
        Definition $chainDef,
        array $reverseOriginMap,
        ?array $snapshot,
    ): ?array {
        if ($snapshot === null) {
            return null;
        }
        $preDecoratedId = $reverseOriginMap[$chainId] ?? $chainId;
        if (isset($snapshot['byId'][$preDecoratedId])) {
            return $snapshot['byId'][$preDecoratedId];
        }
        if (isset($snapshot['byDef'][$chainDef])) {
            return $snapshot['byDef'][$chainDef];
        }

        return null;
    }

    /**
     * @param list<array<mixed>> $tags
     *
     * @return list<string|array{string, bool, string|null}>
     */
    private static function convertNonClearResetTagsToSpecs(array $tags, bool $supportsShutdownSpecs): array
    {
        $specs = [];
        foreach ($tags as $attrs) {
            $rawMethod = $attrs['method'] ?? null;
            if (!is_string($rawMethod) || $rawMethod === '') {
                continue;
            }
            $optional = ($attrs['on_invalid'] ?? null) === 'ignore';
            $method = $rawMethod;
            if (str_starts_with($method, '?')) {
                $method = substr($method, 1);
                $optional = true;
            }
            if ($method === '' || $method === 'clearCache') {
                continue;
            }
            $onShutdown = $attrs['on_shutdown'] ?? null;
            if ($supportsShutdownSpecs && is_string($onShutdown) && in_array($onShutdown, ['flag', 'only'], true)) {
                $specs[] = [$method, $optional, $onShutdown];
            } else {
                $specs[] = $optional ? '?' . $method : $method;
            }
        }

        return $specs;
    }

    /**
     * @param list<mixed>                                   $existingList
     * @param list<string|array{string, bool, string|null}> $ownNonClearSpecs
     *
     * @return list<mixed>
     */
    private static function replaceNonClearSpecs(array $existingList, array $ownNonClearSpecs): array
    {
        $clearSpecs = [];
        foreach ($existingList as $spec) {
            if (self::isClearCacheResetSpec($spec)) {
                $clearSpecs[] = $spec;
            }
        }

        return [...$ownNonClearSpecs, ...$clearSpecs];
    }

    /**
     * @param list<array<mixed>>|null $ownTags
     *
     * @return list<array<mixed>>
     */
    private static function extractExplicitRequiredClearCacheTags(?array $ownTags): array
    {
        if ($ownTags === null) {
            return [];
        }
        $explicit = [];
        foreach ($ownTags as $attrs) {
            if (($attrs['method'] ?? null) === 'clearCache' && ($attrs['on_invalid'] ?? null) !== 'ignore') {
                $explicit[] = $attrs;
            }
        }

        return $explicit;
    }

    private static function isRequiredClearCacheResetSpec(mixed $spec): bool
    {
        if ($spec === 'clearCache') {
            return true;
        }
        if (!\is_array($spec)) {
            return false;
        }
        if (isset($spec[0]) && is_string($spec[0])) {
            return $spec[0] === 'clearCache' && ($spec[1] ?? null) === false;
        }
        $firstKey = array_key_first($spec);

        return $firstKey === 'clearCache';
    }

    /**
     * @param list<array<mixed>>|null $ownTags
     * @param 'verified'|'optional'   $support
     *
     * @return string|array{string, bool, string|null}
     */
    private static function resolveOwnClearCacheSpec(?array $ownTags, string $support, bool $supportsShutdownSpecs): string|array
    {
        $optional = $support !== 'verified';
        $hasRegular = false;
        $hasFlag = false;
        $hasOnly = false;

        if ($ownTags !== null) {
            foreach ($ownTags as $attrs) {
                $rawMethod = $attrs['method'] ?? null;
                if (!is_string($rawMethod)) {
                    continue;
                }
                $normalizedMethod = str_starts_with($rawMethod, '?') ? substr($rawMethod, 1) : $rawMethod;
                if ($normalizedMethod !== 'clearCache') {
                    continue;
                }
                $candidateShutdown = $attrs['on_shutdown'] ?? null;
                if ($candidateShutdown === 'flag') {
                    $hasFlag = true;
                } elseif ($candidateShutdown === 'only') {
                    $hasOnly = true;
                } else {
                    $hasRegular = true;
                }
            }
        }

        if ($supportsShutdownSpecs) {
            if ($hasFlag) {
                return ['clearCache', $optional, 'flag'];
            }
            if ($hasOnly && !$hasRegular) {
                return ['clearCache', $optional, 'only'];
            }
        }

        return $optional ? '?clearCache' : 'clearCache';
    }

    /**
     * @param list<string|array{string, bool, string|null}>|null $ownNonClearSpecs
     * @param string|array{string, bool, string|null}|null       $clearSpec
     */
    private function reconcileNonSharedTrackedForReset(
        Definition $definition,
        ?array $ownNonClearSpecs,
        string|array|null $clearSpec,
        bool $verified = false,
        bool $preserveExistingRequiredClear = false,
    ): bool {
        if ($ownNonClearSpecs !== null) {
            $definition->clearTag('container.tracked_for_reset');
            $added = false;
            foreach ($ownNonClearSpecs as $spec) {
                $definition->addTag('container.tracked_for_reset', ['method' => $spec]);
                $added = true;
            }
            if ($clearSpec !== null) {
                $definition->addTag('container.tracked_for_reset', ['method' => $clearSpec]);
                $added = true;
            }

            return $added;
        }

        if ($clearSpec === null) {
            $kept = [];
            foreach ($definition->getTag('container.tracked_for_reset') as $trackedAttr) {
                if (!\is_array($trackedAttr)) {
                    continue;
                }
                $trackedMethod = $trackedAttr['method'] ?? null;
                if (
                    !self::isClearCacheResetSpec($trackedMethod)
                    || ($preserveExistingRequiredClear && self::isRequiredClearCacheResetSpec($trackedMethod))
                ) {
                    $kept[] = $trackedAttr;
                }
            }
            $definition->clearTag('container.tracked_for_reset');
            foreach ($kept as $trackedAttr) {
                $definition->addTag('container.tracked_for_reset', $trackedAttr);
            }

            return $kept !== [];
        }
        $existingSpecs = [];
        foreach ($definition->getTag('container.tracked_for_reset') as $trackedAttr) {
            if (\is_array($trackedAttr) && array_key_exists('method', $trackedAttr)) {
                $existingSpecs[] = $trackedAttr['method'];
            }
        }
        $reconciledSpecs = self::reconcileClearCacheSpecs($existingSpecs, $clearSpec, $verified, false);
        $definition->clearTag('container.tracked_for_reset');
        foreach ($reconciledSpecs as $spec) {
            $definition->addTag('container.tracked_for_reset', ['method' => $spec]);
        }

        return $reconciledSpecs !== [];
    }

    /**
     * @return list<mixed>
     */
    private static function normalizeResetMethodList(mixed $raw): array
    {
        if (\is_array($raw)) {
            return array_values($raw);
        }

        return is_string($raw) ? [$raw] : [];
    }

    /**
     * @param list<mixed>                             $existingList
     * @param string|array{string, bool, string|null} $methodEntry
     *
     * @return list<mixed>
     */
    private static function reconcileClearCacheSpecs(
        array $existingList,
        string|array $methodEntry,
        bool $verified,
        bool $hasSnapshot,
    ): array {
        $result = [];
        $seenClearCache = false;
        foreach ($existingList as $spec) {
            if (!self::isClearCacheResetSpec($spec)) {
                $result[] = $spec;
                continue;
            }
            if ($seenClearCache) {
                continue;
            }
            $seenClearCache = true;
            if ($hasSnapshot || \is_array($methodEntry)) {
                $result[] = $methodEntry;
            } elseif ($verified && $spec === '?clearCache') {
                $result[] = 'clearCache';
            } elseif ($verified && \is_array($spec) && ($spec[0] ?? null) === 'clearCache' && ($spec[1] ?? null) === true) {
                $result[] = ['clearCache', false, $spec[2] ?? null];
            } elseif ($verified && \is_array($spec) && !isset($spec[0]) && array_key_first($spec) === '?clearCache') {
                $result[] = ['clearCache' => reset($spec)];
            } else {
                $result[] = $spec;
            }
        }
        if (!$seenClearCache) {
            $result[] = $methodEntry;
        }

        return $result;
    }

    private static function isClearCacheResetSpec(mixed $spec): bool
    {
        if (is_string($spec)) {
            return $spec === 'clearCache' || $spec === '?clearCache';
        }
        if (\is_array($spec)) {
            if (isset($spec[0]) && is_string($spec[0])) {
                return $spec[0] === 'clearCache';
            }
            $firstKey = array_key_first($spec);
            if (is_string($firstKey)) {
                return ltrim($firstKey, '?') === 'clearCache';
            }
        }

        return false;
    }

    /**
     * @param list<mixed> $list
     */
    private static function listHasClearCacheResetSpec(array $list): bool
    {
        foreach ($list as $spec) {
            if (self::isClearCacheResetSpec($spec)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return 'verified'|'optional'|'magic'|'unsupported'
     */
    private function classifyClearCacheSupport(ContainerBuilder $container, string $serviceId, Definition $definition): string
    {
        $class = null;
        $hasClass = false;
        $hasFactoryDecision = false;
        $visited = $serviceId !== '' ? [$serviceId => true] : [];
        $cursor = $definition;

        while (true) {
            if ($cursor->hasTag('container.stack') || $cursor->isSynthetic()) {
                return 'optional';
            }

            if (!$hasFactoryDecision) {
                if ($cursor->getFactory() !== null) {
                    return 'optional';
                }
                if (!$cursor instanceof ChildDefinition || isset($cursor->getChanges()['factory'])) {
                    $hasFactoryDecision = true;
                }
            }

            if (!$hasClass) {
                /** @var string|null $cursorClass */
                $cursorClass = $cursor->getClass();
                if ($cursorClass !== null && $cursorClass !== '') {
                    $class = $cursorClass;
                    $hasClass = true;
                } elseif (!$cursor instanceof ChildDefinition || isset($cursor->getChanges()['class'])) {
                    $hasClass = true;
                }
            }

            if (($hasClass && $hasFactoryDecision) || !$cursor instanceof ChildDefinition) {
                break;
            }

            $parentId = $this->resolveAliasTarget($container, $cursor->getParent());
            if ($parentId === null || isset($visited[$parentId]) || !$container->hasDefinition($parentId)) {
                return 'optional';
            }
            $visited[$parentId] = true;
            $cursor = $container->getDefinition($parentId);
        }

        if ($class === null) {
            if ($definition instanceof ChildDefinition || !class_exists($serviceId)) {
                return 'optional';
            }
            $class = $serviceId;
        }
        $ok = true;
        $resolvedClass = $this->resolveStaticValue($container, $class, [], $ok);
        if (!$ok || !is_string($resolvedClass) || $resolvedClass === '' || self::hasUnresolvedInlinePlaceholder($resolvedClass) || !class_exists($resolvedClass)) {
            return 'optional';
        }

        if (!method_exists($resolvedClass, 'clearCache')) {
            if (method_exists($resolvedClass, '__call') && (new \ReflectionMethod($resolvedClass, '__call'))->isPublic()) {
                return 'magic';
            }

            return 'unsupported';
        }
        $method = new \ReflectionMethod($resolvedClass, 'clearCache');

        return ($method->isPublic() && $method->getNumberOfRequiredParameters() === 0) ? 'verified' : 'unsupported';
    }

    private function supportsAddCasters(ContainerBuilder $container, string $serviceId, Definition $definition): bool
    {
        $class = null;
        $hasClass = false;
        $hasFactoryDecision = false;
        $visited = $serviceId !== '' ? [$serviceId => true] : [];
        $cursor = $definition;

        while (true) {
            if ($cursor->isSynthetic()) {
                return false;
            }
            if (!$hasFactoryDecision) {
                if ($cursor->getFactory() !== null) {
                    return false;
                }
                if (!$cursor instanceof ChildDefinition || isset($cursor->getChanges()['factory'])) {
                    $hasFactoryDecision = true;
                }
            }
            if (!$hasClass) {
                /** @var string|null $cursorClass */
                $cursorClass = $cursor->getClass();
                if ($cursorClass !== null && $cursorClass !== '') {
                    $class = $cursorClass;
                    $hasClass = true;
                } elseif (!$cursor instanceof ChildDefinition || isset($cursor->getChanges()['class'])) {
                    $hasClass = true;
                }
            }
            if (($hasClass && $hasFactoryDecision) || !$cursor instanceof ChildDefinition) {
                break;
            }
            $parentId = $this->resolveAliasTarget($container, $cursor->getParent());
            if ($parentId === null || isset($visited[$parentId]) || !$container->hasDefinition($parentId)) {
                return false;
            }
            $visited[$parentId] = true;
            $cursor = $container->getDefinition($parentId);
        }

        if ($class === null) {
            if ($definition instanceof ChildDefinition || !class_exists($serviceId)) {
                return false;
            }
            $class = $serviceId;
        }
        $ok = true;
        $resolvedClass = $this->resolveStaticValue($container, $class, [], $ok);
        if (!$ok || !is_string($resolvedClass) || $resolvedClass === '' || self::hasUnresolvedInlinePlaceholder($resolvedClass) || !class_exists($resolvedClass)) {
            return false;
        }
        if (!method_exists($resolvedClass, 'addCasters')) {
            return false;
        }
        $method = new \ReflectionMethod($resolvedClass, 'addCasters');

        return $method->isPublic() && $method->getNumberOfRequiredParameters() <= 1 && $method->getNumberOfParameters() >= 1;
    }

    /**
     * @param list<string> $envPlaceholders
     *
     * @return list<array{id: string, label: string, template: string, priority: int}>
     */
    private function collectPanels(ContainerBuilder $container, array $envPlaceholders = []): array
    {
        $byId = [];
        foreach ($container->findTaggedServiceIds(self::PANEL_TAG, true) as $tags) {
            foreach ($tags as $attrs) {
                if (!\is_array($attrs)) {
                    continue;
                }

                $id = $this->resolveTagString($container, $attrs['id'] ?? null, $envPlaceholders);
                $template = $this->resolveTagString($container, $attrs['template'] ?? null, $envPlaceholders);
                if ($id === '' || $template === '') {
                    continue;
                }

                $resolvedLabel = $this->resolveTagString($container, $attrs['label'] ?? null, $envPlaceholders);
                $label = $resolvedLabel !== '' ? $resolvedLabel : $id;
                $prioOk = true;
                $resolvedPriority = array_key_exists('priority', $attrs)
                    ? $this->resolveStaticValue($container, $attrs['priority'], [], $prioOk, envPlaceholders: $envPlaceholders)
                    : 0;
                $priority = ($prioOk && is_int($resolvedPriority)) ? $resolvedPriority : 0;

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

    /**
     * @param list<string> $envPlaceholders
     */
    private function resolveTagString(ContainerBuilder $container, mixed $raw, array $envPlaceholders): string
    {
        if (!is_string($raw)) {
            return '';
        }

        $ok = true;
        $resolved = $this->resolveStaticValue($container, $raw, [], $ok, envPlaceholders: $envPlaceholders);
        if (!$ok) {
            return trim($raw);
        }
        if (!is_string($resolved)) {
            return '';
        }
        if (self::hasUnresolvedInlinePlaceholder($resolved)) {
            $expanded = $this->tryExpandInlineParameters($container, $resolved, $envPlaceholders);
            if ($expanded !== null) {
                return trim($expanded);
            }
        }

        return trim($resolved);
    }

    /**
     * @param list<string> $envPlaceholders
     */
    private function tryExpandInlineParameters(ContainerBuilder $container, string $value, array $envPlaceholders): ?string
    {
        $failed = false;
        $expanded = preg_replace_callback('/%%(*SKIP)(*F)|%([^%\s]+)%/', function (array $m) use ($container, $envPlaceholders, &$failed): string {
            if ($failed) {
                return $m[0];
            }
            $ok = true;
            $val = $this->resolveStaticValue($container, $m[0], [], $ok, envPlaceholders: $envPlaceholders);
            if (!$ok || (!is_string($val) && !is_int($val) && !is_float($val)) || (is_string($val) && self::hasUnresolvedInlinePlaceholder($val))) {
                $failed = true;

                return $m[0];
            }

            return (string) $val;
        }, $value);

        return (!$failed && is_string($expanded)) ? $expanded : null;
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
     * @param list<string>                                                            $envPlaceholders
     */
    private function mergeIntoExistingHub(ContainerBuilder $container, string $serviceId, Definition $existingDefinition, array $panels, array $envPlaceholders = []): void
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
