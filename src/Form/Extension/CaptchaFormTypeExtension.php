<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form\Extension;

use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\Form\AbstractTypeExtension;
use Symfony\Component\Form\Extension\Core\EventListener\TrimListener;
use Symfony\Component\Form\Extension\Core\Type\CollectionType;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\Form;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\FormConfigInterface;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormEvent;
use Symfony\Component\Form\FormEvents;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\Form\FormTypeInterface;
use Symfony\Component\Form\RequestHandlerInterface;
use Symfony\Component\Form\Util\ServerParams;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Ensures compound forms (including nested sub-forms) submitted with clearMissing=false
 * (HTTP PATCH or partial submit) cannot bypass an enabled CaptchaType field by omitting its key,
 * and strips auxiliary widget inputs on unnamed root forms so extra-field validation passes.
 */
final class CaptchaFormTypeExtension extends AbstractTypeExtension
{
    private const BACKTRACE_DEPTH = 128;

    /**
     * @var ?\WeakMap<FormInterface, array{
     *     honeypot: string,
     *     honeypotField: string,
     *     honeypotHandled: bool,
     *     hasAuxToken: bool,
     *     auxToken: string,
     *     tokenField: string,
     *     auxTokenConsumed: bool,
     *     hadCaptchaAtPreSubmit: bool,
     *     hadCaptchaMounted: bool,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     hasSentinels: bool,
     *     maxSentinelDepth: int,
     *     cleanTreeAt256: bool,
     *     hadForeignPreSubmit: bool,
     * }>
     */
    private static ?\WeakMap $capturedRootState = null;
    /**
     * @var ?\WeakMap<FormBuilderInterface, true>
     */
    private static ?\WeakMap $initializedBuilders = null;
    /**
     * @var ?\WeakMap<object, true>
     */
    private static ?\WeakMap $ownPreSubmitListeners = null;
    /**
     * @var ?\WeakMap<FormInterface, array{request: \WeakReference<object>, fields: array<string, array{verifier: \WeakReference<CaptchaVerifier>, value: array{token: string, honeypot: string}}>}>
     */
    private static ?\WeakMap $requestFieldsCache = null;
    /**
     * @var ?\WeakMap<FormInterface, list<list<int|string>>>
     */
    private static ?\WeakMap $deferredNestedSentinels = null;
    /**
     * @var ?\WeakMap<FormInterface, true>
     */
    private static ?\WeakMap $nullPatchedCollections = null;
    private static ?object $preserveSentinel = null;

    private readonly ServerParams $serverParams;
    private readonly ?RequestStack $requestStack;
    private readonly string $tokenField;
    private readonly string $honeypotField;
    private readonly ?string $rawTokenField;
    private readonly ?string $rawHoneypotField;

    public function __construct(
        ?ServerParams $serverParams = null,
        ?RequestStack $requestStack = null,
        ?string $tokenField = null,
        ?string $honeypotField = null,
        private readonly ?CaptchaVerifier $captchaVerifier = null,
    ) {
        $this->requestStack = $requestStack;
        $this->serverParams = $serverParams ?? new ServerParams($requestStack);
        $cleanToken = trim((string) $tokenField);
        $cleanHoneypot = trim((string) $honeypotField);
        $this->rawTokenField = $cleanToken !== '' ? $cleanToken : null;
        $this->rawHoneypotField = $cleanHoneypot !== '' ? $cleanHoneypot : null;
        $this->tokenField = $this->rawTokenField ?? $captchaVerifier?->getTokenField() ?? '_captcha_token';
        $this->honeypotField = $this->rawHoneypotField ?? $captchaVerifier?->getHoneypotField() ?? '_hp_website';
    }

    public static function getExtendedTypes(): iterable
    {
        yield FormType::class;
        yield CollectionType::class;
        if (class_exists('Symfony\\Component\\Form\\Extension\\Core\\Type\\PolymorphicCollectionType')) {
            yield 'Symfony\\Component\\Form\\Extension\\Core\\Type\\PolymorphicCollectionType';
        }
    }

    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        if (!($options['compound'] ?? false)) {
            return;
        }

        self::$initializedBuilders ??= new \WeakMap();
        if (isset(self::$initializedBuilders[$builder])) {
            // Second pass runs in the CollectionType / PolymorphicCollectionType slot right after ResizeFormListener (priority 0),
            // stripping internal PATCH preservation sentinels recursively before priority (PHP_INT_MIN, 0) listeners and subsequent priority-0 listeners on allow_delete: true collections see them.
            $stripSentinelListener = static function (FormEvent $event): void {
                if (self::$preserveSentinel === null) {
                    return;
                }
                $form = $event->getForm();
                $submitRoot = self::resolveSubmitRoot($form);
                if (!(self::rootStateMap()[$submitRoot]['hasSentinels'] ?? false)) {
                    return;
                }
                $data = $event->getData();
                if (!is_array($data)) {
                    return;
                }
                $nestedPaths = [];
                $maxDepth = max(64, self::rootStateMap()[$submitRoot]['maxSentinelDepth']);
                $patched = self::stripSentinelsRecursively($data, self::$preserveSentinel, [], $nestedPaths, 0, $maxDepth);
                if ($nestedPaths !== []) {
                    self::$deferredNestedSentinels ??= new \WeakMap();
                    self::$deferredNestedSentinels[$form] = $nestedPaths;
                } elseif (self::$deferredNestedSentinels !== null) {
                    unset(self::$deferredNestedSentinels[$form]);
                }
                if ($patched) {
                    $event->setData($data);
                }
            };
            self::registerOwnPreSubmitListener($stripSentinelListener);
            $builder->addEventListener(FormEvents::PRE_SUBMIT, $stripSentinelListener, 0);

            // Re-insert stripped nested sentinels just before child forms submit so inner ResizeFormListener keeps non-CAPTCHA siblings.
            $restoreSentinelListener = static function (FormEvent $event): void {
                $form = $event->getForm();
                if (self::$preserveSentinel === null || self::$deferredNestedSentinels === null || !isset(self::$deferredNestedSentinels[$form])) {
                    return;
                }
                $nestedPaths = self::$deferredNestedSentinels[$form];
                unset(self::$deferredNestedSentinels[$form]);
                $data = $event->getData();
                if (!is_array($data) || !self::isClearMissingFalse($form) || self::isClearSubmissionFlowClick(self::resolveSubmitRoot($form))) {
                    return;
                }
                if (self::restoreDeferredNestedSentinels($form, $data, $nestedPaths, self::$preserveSentinel)) {
                    $event->setData($data);
                }
            };
            self::registerOwnPreSubmitListener($restoreSentinelListener);
            $builder->addEventListener(FormEvents::PRE_SUBMIT, $restoreSentinelListener, \PHP_INT_MIN);

            return;
        }
        self::$initializedBuilders[$builder] = true;

        $serverParams = $this->serverParams;
        $tokenField = $this->tokenField;
        $honeypotField = $this->honeypotField;
        $rawTokenField = $this->rawTokenField;
        $rawHoneypotField = $this->rawHoneypotField;

        // Record initial CaptchaType presence before priority-0 user PRE_SUBMIT listeners run (e.g. a draft button removing CaptchaType).
        $preSubmit256 = static function (FormEvent $event): void {
            $form = $event->getForm();
            $root = self::resolveSubmitRoot($form);
            if ($root !== $form) {
                $map = self::rootStateMap();
                $entry = $map[$root] ?? null;
                if ($entry !== null && $entry['cleanTreeAt256'] && !$entry['hadForeignPreSubmit']) {
                    return;
                }
                // Record regardless of priority-256 data so later PRE_SUBMIT listeners wiping the collection still fail closed.
                if (self::isResizableCollectionWithDelete($form) && self::hasEnabledCaptchaDescendant($form, false)) {
                    $entry = $map[$root] ?? self::defaultRootStateEntry();
                    $entry['wipedCaptchaNodes'][spl_object_id($form)] = \WeakReference::create($form);
                    $map[$root] = $entry;
                    if ($event->getData() === null && self::isClearMissingFalse($form)) {
                        self::$nullPatchedCollections ??= new \WeakMap();
                        self::$nullPatchedCollections[$form] = true;
                    }
                }

                return;
            }
            $map = self::rootStateMap();
            unset($map[$form]);
            if (self::$requestFieldsCache !== null) {
                unset(self::$requestFieldsCache[$form]);
            }
            $probedTypes = [];
            $probedObjects = [];
            $probedCycleDeps = [];
            $activeKeys = [];
            $activeTypeCounts = [];
            $probeCount = 0;
            $hitProbeBudget = false;
            $hitTypeLimit = false;
            $cycleDeps = [];
            $hitDepthLimit = false;
            $hadCaptcha = self::isCaptchaOrHasDescendant($form, true, $probedTypes, $hitDepthLimit, 0, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit);
            $entry = self::defaultRootStateEntry();
            $entry['hadCaptchaAtPreSubmit'] = $hadCaptcha;
            // Never reuse probe memoization across PRE_SUBMIT passes if probe budget or per-type recursion limit stopped exploration early.
            $discardCache = $hitProbeBudget || $hitTypeLimit;
            $entry['probedTypes'] = $discardCache ? [] : $probedTypes;
            $entry['probedObjects'] = $discardCache ? [] : $probedObjects;
            $cleanTree = !$hadCaptcha && !$hitDepthLimit && !$hitProbeBudget && !$hitTypeLimit;
            $entry['cleanTreeAt256'] = $cleanTree;
            $entry['hadForeignPreSubmit'] = $cleanTree ? self::hasForeignPreSubmitListenerInTree($form) : true;
            if (!$cleanTree && self::isResizableCollectionWithDelete($form) && self::hasEnabledCaptchaDescendant($form, false)) {
                $entry['wipedCaptchaNodes'][spl_object_id($form)] = \WeakReference::create($form);
            }
            $map[$form] = $entry;
        };
        self::registerOwnPreSubmitListener($preSubmit256);
        $builder->addEventListener(FormEvents::PRE_SUBMIT, $preSubmit256, 256);

        // Also record resizable collections at priority 0 (registered in FormType extension before CollectionType's ResizeFormListener and after all priority 1..255 listeners).
        $preSubmit0 = static function (FormEvent $event) use ($serverParams): void {
            $form = $event->getForm();
            if (!self::isResizableCollectionWithDelete($form)) {
                return;
            }
            $root = self::resolveSubmitRoot($form);
            $map = self::rootStateMap();
            $existing = $map[$root] ?? null;
            if ($existing !== null && $existing['cleanTreeAt256'] && !$existing['hadForeignPreSubmit']) {
                return;
            }
            $nodeId = spl_object_id($form);
            $hasEnabledCaptcha = null;
            if (!isset($map[$root]['wipedCaptchaNodes'][$nodeId]) || $map[$root]['wipedCaptchaNodes'][$nodeId]->get() !== $form) {
                $hasEnabledCaptcha = self::hasEnabledCaptchaDescendant($form, false);
                if ($hasEnabledCaptcha) {
                    $rootEntry = $map[$root] ?? self::defaultRootStateEntry();
                    $rootEntry['wipedCaptchaNodes'][$nodeId] = \WeakReference::create($form);
                    $map[$root] = $rootEntry;
                }
            }
            $wasNullPatched = self::$nullPatchedCollections !== null && isset(self::$nullPatchedCollections[$form]);
            if ($wasNullPatched) {
                unset(self::$nullPatchedCollections[$form]);
            }
            $data = $event->getData();
            if ($data !== null && !($wasNullPatched && is_array($data))) {
                return;
            }
            if (
                !in_array(strtoupper($root->getConfig()->getMethod()), ['GET', 'HEAD', 'TRACE'], true)
                && $serverParams->hasPostMaxSizeBeenExceeded()
                && self::isInvokedByRequestHandler()
            ) {
                return;
            }
            if (
                !self::isClearMissingFalse($form)
                || self::isClearSubmissionFlowClick($root)
                || !($hasEnabledCaptcha ?? self::hasEnabledCaptchaDescendant($form, false))
            ) {
                return;
            }
            $emittedSentinel = false;
            $maxSentinelDepth = 0;
            $placeholder = self::missingCompoundPlaceholder($form, $emittedSentinel, $maxSentinelDepth);
            if ($wasNullPatched && is_array($data)) {
                $reinjected = false;
                foreach ($placeholder as $entryKey => $entryPlaceholder) {
                    if (!array_key_exists($entryKey, $data)) {
                        $data[$entryKey] = $entryPlaceholder;
                        $reinjected = true;
                    }
                }
                if (!$reinjected) {
                    return;
                }
                $placeholder = $data;
            }
            if ($emittedSentinel) {
                $entry = $map[$root] ?? self::defaultRootStateEntry();
                $entry['hasSentinels'] = true;
                $entry['maxSentinelDepth'] = max($entry['maxSentinelDepth'], $maxSentinelDepth);
                $map[$root] = $entry;
            }
            $event->setData($placeholder);
        };
        self::registerOwnPreSubmitListener($preSubmit0);
        $builder->addEventListener(FormEvents::PRE_SUBMIT, $preSubmit0, 0);

        // Run at priority -256 so dynamic CaptchaType fields added by user PRE_SUBMIT listeners (priority 0) are also enforced on PATCH.
        $preSubmitNeg256 = static function (FormEvent $event) use ($serverParams, $tokenField, $honeypotField): void {
            $form = $event->getForm();
            $data = $event->getData();
            $submitRoot = self::resolveSubmitRoot($form);
            $isSubmitRoot = $submitRoot === $form;
            if (
                $data === null
                && $isSubmitRoot
                && !in_array(strtoupper($form->getConfig()->getMethod()), ['GET', 'HEAD', 'TRACE'], true)
                && $serverParams->hasPostMaxSizeBeenExceeded()
                && self::isInvokedByRequestHandler()
            ) {
                self::clearRootProbeCache($form);

                return;
            }

            if ($data !== null && !is_array($data)) {
                if ($isSubmitRoot) {
                    self::clearRootProbeCache($form);
                }

                return;
            }

            $isArray = is_array($data);
            $patched = false;
            $hasCaptchaNow = null;

            if (
                $isArray
                && self::$preserveSentinel !== null
                && (self::rootStateMap()[$submitRoot]['hasSentinels'] ?? false)
            ) {
                $sentinel = self::$preserveSentinel;
                foreach ($data as $key => $val) {
                    if ($val === $sentinel) {
                        unset($data[$key]);
                        $patched = true;
                    }
                }
            }

            if ($isArray && $isSubmitRoot) {
                $map = self::rootStateMap();
                $existingEntry = $map[$form] ?? null;
                $hadInitially = $existingEntry !== null && $existingEntry['hadCaptchaAtPreSubmit'];
                $probedTypes = $existingEntry['probedTypes'] ?? [];
                $probedObjects = $existingEntry['probedObjects'] ?? [];
                $wipedCaptchaNodes = $existingEntry['wipedCaptchaNodes'] ?? [];
                $probedCycleDeps = [];
                $activeKeys = [];
                $activeTypeCounts = [];
                $probeCount = 0;
                $hitProbeBudget = false;
                $hitTypeLimit = false;
                $cycleDeps = [];
                $hitDepthLimit = false;
                $knownCleanTree = $existingEntry !== null && $existingEntry['cleanTreeAt256'] && !$existingEntry['hadForeignPreSubmit'];
                $hasCaptchaNow = $hadInitially || (
                    !$knownCleanTree
                    && self::isCaptchaOrHasDescendant($form, true, $probedTypes, $hitDepthLimit, 0, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)
                );
                $capturedHoneypot = '';
                $hasPrimaryAux = false;
                $primaryAux = '';
                $hasTurnstileAux = false;
                $turnstileAux = '';
                $foundAuxKey = false;

                if (!$form->has($tokenField) && array_key_exists($tokenField, $data)) {
                    $rawToken = $data[$tokenField];
                    $hasPrimaryAux = true;
                    $foundAuxKey = true;
                    if ($rawToken === null) {
                        $primaryAux = '';
                    } elseif (is_string($rawToken)) {
                        $primaryAux = strlen($rawToken) > 4096 ? substr($rawToken, 0, 4097) : trim($rawToken);
                    } else {
                        $primaryAux = '__non_string_token__';
                    }
                    if ($hasCaptchaNow) {
                        unset($data[$tokenField]);
                        $patched = true;
                    }
                }
                if ($tokenField !== 'cf-turnstile-response' && !$form->has('cf-turnstile-response') && array_key_exists('cf-turnstile-response', $data)) {
                    $rawTurnstile = $data['cf-turnstile-response'];
                    $hasTurnstileAux = true;
                    $foundAuxKey = true;
                    $turnstileAux = is_string($rawTurnstile)
                        ? (strlen($rawTurnstile) > 4096 ? substr($rawTurnstile, 0, 4097) : trim($rawTurnstile))
                        : '';
                    if ($hasCaptchaNow) {
                        unset($data['cf-turnstile-response']);
                        $patched = true;
                    }
                }
                if (!$form->has($honeypotField) && array_key_exists($honeypotField, $data)) {
                    $rawHoneypot = $data[$honeypotField];
                    $foundAuxKey = true;
                    if ($rawHoneypot !== null && $rawHoneypot !== '') {
                        $capturedHoneypot = is_string($rawHoneypot) ? '__honeypot_triggered__' : '__non_string_honeypot__';
                    }
                    if ($hasCaptchaNow) {
                        unset($data[$honeypotField]);
                        $patched = true;
                    }
                }

                $hasAuxToken = $hasPrimaryAux || $hasTurnstileAux;
                $auxToken = '';
                if ($hasPrimaryAux) {
                    if ($primaryAux !== '__non_string_token__') {
                        $auxToken = $primaryAux !== '' ? $primaryAux : ($hasTurnstileAux ? $turnstileAux : '');
                    }
                } elseif ($hasTurnstileAux) {
                    $auxToken = $turnstileAux;
                }

                $hasCompoundChild = false;
                foreach ($form->all() as $rootChild) {
                    if (!$rootChild->isDisabled() && $rootChild->getConfig()->getCompound()) {
                        $hasCompoundChild = true;
                        break;
                    }
                }
                $keepProbeMemo = $hasCompoundChild && !$hitProbeBudget && !$hitTypeLimit;

                if ($hasCaptchaNow || $capturedHoneypot !== '' || $hasAuxToken || $foundAuxKey || $wipedCaptchaNodes !== [] || ($existingEntry['hasSentinels'] ?? false) || $keepProbeMemo || $knownCleanTree) {
                    $map[$form] = [
                        'honeypot' => $capturedHoneypot,
                        'honeypotField' => $honeypotField,
                        'honeypotHandled' => false,
                        'hasAuxToken' => $hasAuxToken,
                        'auxToken' => $auxToken,
                        'tokenField' => $tokenField,
                        'auxTokenConsumed' => false,
                        'hadCaptchaAtPreSubmit' => $hasCaptchaNow,
                        'hadCaptchaMounted' => $hasCaptchaNow,
                        'deferredStrip' => !$hasCaptchaNow && $foundAuxKey,
                        'spentTokens' => [],
                        'childErrors' => [],
                        'probedTypes' => $keepProbeMemo ? $probedTypes : [],
                        'probedObjects' => $keepProbeMemo ? $probedObjects : [],
                        'wipedCaptchaNodes' => $wipedCaptchaNodes,
                        'hasSentinels' => $existingEntry['hasSentinels'] ?? false,
                        'maxSentinelDepth' => $existingEntry['maxSentinelDepth'] ?? 0,
                        'cleanTreeAt256' => $knownCleanTree && !$hasCaptchaNow,
                        'hadForeignPreSubmit' => $existingEntry['hadForeignPreSubmit'] ?? false,
                    ];
                } else {
                    unset($map[$form]);
                }
            } elseif (!$isSubmitRoot) {
                $map = self::rootStateMap();
                $rootEntry = $map[$submitRoot] ?? null;
                if ($rootEntry !== null && $rootEntry['cleanTreeAt256'] && !$rootEntry['hadForeignPreSubmit']) {
                    return;
                }
                if ($rootEntry === null || (!$rootEntry['hadCaptchaAtPreSubmit'] && !$rootEntry['hadCaptchaMounted'])) {
                    $probedTypes = $rootEntry['probedTypes'] ?? [];
                    $probedObjects = $rootEntry['probedObjects'] ?? [];
                    $probedCycleDeps = [];
                    $activeKeys = [];
                    $activeTypeCounts = [];
                    $probeCount = 0;
                    $hitProbeBudget = false;
                    $hitTypeLimit = false;
                    $cycleDeps = [];
                    $hitDepthLimit = false;
                    $childHasCaptcha = self::isCaptchaOrHasDescendant($form, true, $probedTypes, $hitDepthLimit, 0, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit);
                    $discardCache = $hitProbeBudget || $hitTypeLimit;
                    if (
                        $childHasCaptcha
                        || (
                            !$discardCache
                            && $rootEntry !== null
                            && ($probedTypes !== $rootEntry['probedTypes'] || $probedObjects !== $rootEntry['probedObjects'])
                        )
                    ) {
                        $updated = $rootEntry ?? self::defaultRootStateEntry();
                        if ($childHasCaptcha) {
                            $updated['hadCaptchaMounted'] = true;
                        }
                        $updated['probedTypes'] = $discardCache ? [] : $probedTypes;
                        $updated['probedObjects'] = $discardCache ? [] : $probedObjects;
                        $map[$submitRoot] = $updated;
                    }
                }
            }

            if ($isSubmitRoot && $hasCaptchaNow === false) {
                if ($patched) {
                    $event->setData($data);
                }

                return;
            }

            $shouldEnforceMissing = null;
            $emittedSentinel = false;
            $maxSentinelDepth = 0;
            foreach ($form->all() as $name => $child) {
                if ($child->isDisabled() || ($isArray && array_key_exists($name, $data))) {
                    continue;
                }

                if (self::isCaptchaForm($child)) {
                    $shouldEnforceMissing ??= self::isClearMissingFalse($form) && !self::isClearSubmissionFlowClick($submitRoot);
                    if (!$shouldEnforceMissing) {
                        break;
                    }
                    $data = $isArray ? $data : [];
                    $isArray = true;
                    $data[$name] = '';
                    $patched = true;
                } elseif ($child->getConfig()->getCompound() && self::hasEnabledCaptchaDescendant($child)) {
                    $shouldEnforceMissing ??= self::isClearMissingFalse($form) && !self::isClearSubmissionFlowClick($submitRoot);
                    if (!$shouldEnforceMissing) {
                        break;
                    }
                    $data = $isArray ? $data : [];
                    $isArray = true;
                    $data[$name] = self::isResizableCollectionWithDelete($child)
                        ? null
                        : self::missingCompoundPlaceholder($child, $emittedSentinel, $maxSentinelDepth);
                    $patched = true;
                }
            }

            if ($emittedSentinel) {
                $map = self::rootStateMap();
                $entry = $map[$submitRoot] ?? self::defaultRootStateEntry();
                $entry['hasSentinels'] = true;
                $entry['maxSentinelDepth'] = max($entry['maxSentinelDepth'], $maxSentinelDepth);
                $map[$submitRoot] = $entry;
            }

            if ($patched) {
                $event->setData($data);
            }
        };
        self::registerOwnPreSubmitListener($preSubmitNeg256);
        $builder->addEventListener(FormEvents::PRE_SUBMIT, $preSubmitNeg256, -256);

        // Run before ValidationListener (priority 0) and POST_VALIDATE so deferred extraData cleanup and orphan honeypot errors
        // take effect before FormValidator and PasswordHasherListener inspect root form validity.
        $requestStack = $this->requestStack;
        $captchaVerifier = $this->captchaVerifier;
        $builder->addEventListener(FormEvents::POST_SUBMIT, static function (FormEvent $event) use ($requestStack, $captchaVerifier, $tokenField, $honeypotField, $rawTokenField, $rawHoneypotField): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled() || !self::isSubmitRoot($form)) {
                return;
            }

            self::clearRootProbeCache($form);
            $map = self::rootStateMap();
            $state = $map[$form] ?? null;
            $hasCaptcha = ($state !== null && (
                $state['hadCaptchaAtPreSubmit']
                || $state['hadCaptchaMounted']
                || $state['honeypotHandled']
                || $state['auxTokenConsumed']
                || $state['spentTokens'] !== []
                || $state['childErrors'] !== []
                || $state['wipedCaptchaNodes'] !== []
            )) || self::hasEnabledCaptchaDescendant($form, false);
            if (!$hasCaptcha) {
                unset($map[$form]);

                return;
            }

            if ($state !== null && $state['deferredStrip']) {
                self::stripDeferredExtraData($form, [$tokenField, 'cf-turnstile-response', $honeypotField]);
            }

            if (
                LiveComponentRenderSubscriber::isRenderOnlySubmit($requestStack?->getCurrentRequest())
                || self::isClearSubmissionFlowClick($form)
            ) {
                return;
            }

            if ($state !== null && $state['childErrors'] !== []) {
                $remainingChildErrors = [];
                foreach ($state['childErrors'] as $recorded) {
                    $holderForm = $recorded['holder']->get();
                    if ($holderForm === null || !self::isAttachedToRoot($holderForm, $form)) {
                        self::addErrorToSubmitRoot($form, new FormError($recorded['message']));
                    } else {
                        $remainingChildErrors[] = $recorded;
                    }
                }
                if (count($remainingChildErrors) !== count($state['childErrors'])) {
                    $state['childErrors'] = $remainingChildErrors;
                    $map[$form] = $state;
                }
            }

            self::enforceUnhandledRootHoneypot($form, $state, $requestStack, $captchaVerifier, $honeypotField, $rawTokenField, $rawHoneypotField);
            if (self::$requestFieldsCache !== null) {
                unset(self::$requestFieldsCache[$form]);
            }

            if (
                count($form->getErrors(true)) === 0
                && (
                    self::hasSkippedUnsynchronizedCaptchaSubform($form)
                    || ($form->isSynchronized() && self::hasUnsubmittedEnabledCaptchaDescendant($form, $captchaVerifier))
                )
            ) {
                self::addErrorToSubmitRoot($form, new FormError('Invalid form submission.'));
            }
        }, 64);

        // Run after ValidationListener (0) and TransformationFailureListener (-1024) so validation_groups=false forms with ValidatorExtension
        // still fail closed on scalar-to-compound submissions without duplicating translated transformation errors.
        $builder->addEventListener(FormEvents::POST_SUBMIT, static function (FormEvent $event) use ($requestStack): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled() || !self::isSubmitRoot($form)) {
                return;
            }

            if (
                LiveComponentRenderSubscriber::isRenderOnlySubmit($requestStack?->getCurrentRequest())
                || self::isClearSubmissionFlowClick($form)
            ) {
                return;
            }

            $map = self::rootStateMap();
            $state = $map[$form] ?? null;
            if ($state !== null && $state['childErrors'] !== []) {
                foreach ($state['childErrors'] as $recorded) {
                    $holderForm = $recorded['holder']->get();
                    if ($holderForm === null || !self::isAttachedToRoot($holderForm, $form)) {
                        self::addErrorToSubmitRoot($form, new FormError($recorded['message']));
                    }
                }
                $state['childErrors'] = [];
                $map[$form] = $state;
            }

            if (count($form->getErrors(true)) === 0 && self::hasUnsynchronizedCaptchaBranch($form, $form)) {
                self::addErrorToSubmitRoot($form, new FormError('Invalid form submission.'));
            }
        }, -1025);
    }

    /**
     * @internal
     */
    public static function getCapturedHoneypot(FormInterface $rootForm, ?string $expectedHoneypotField = null): string
    {
        $entry = self::rootStateMap()[$rootForm] ?? null;
        if ($entry === null) {
            return '';
        }
        if ($expectedHoneypotField !== null && $entry['honeypotField'] !== '' && $entry['honeypotField'] !== $expectedHoneypotField) {
            return '';
        }

        return $entry['honeypot'];
    }

    /**
     * @param ?array{
     *     honeypot: string,
     *     honeypotField: string,
     *     honeypotHandled: bool,
     *     hasAuxToken: bool,
     *     auxToken: string,
     *     tokenField: string,
     *     auxTokenConsumed: bool,
     *     hadCaptchaAtPreSubmit: bool,
     *     hadCaptchaMounted: bool,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     hasSentinels: bool,
     *     maxSentinelDepth: int,
     *     cleanTreeAt256: bool,
     *     hadForeignPreSubmit: bool,
     * } $state
     */
    private static function enforceUnhandledRootHoneypot(
        FormInterface $form,
        ?array $state,
        ?RequestStack $requestStack,
        ?CaptchaVerifier $captchaVerifier,
        string $honeypotField,
        ?string $rawTokenField = null,
        ?string $rawHoneypotField = null,
    ): void {
        if (!$form->isSynchronized() || ($state !== null && $state['honeypotHandled'])) {
            return;
        }

        $currentRequest = $requestStack?->getCurrentRequest();
        $requestHoneypot = '';
        if ($currentRequest !== null) {
            if ($captchaVerifier !== null) {
                $requestHoneypot = self::extractRequestFieldsCached($form, $currentRequest, $captchaVerifier, $rawTokenField, $rawHoneypotField)['honeypot'];
            } else {
                $realIsQuery = in_array($currentRequest->getRealMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
                $effectiveIsQuery = in_array($currentRequest->getMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
                $bags = $realIsQuery
                    ? [$currentRequest->query]
                    : ($effectiveIsQuery ? [$currentRequest->request, $currentRequest->query] : [$currentRequest->request]);
                foreach ($bags as $bag) {
                    $raw = $bag->all()[$honeypotField] ?? null;
                    if ($raw !== null && $raw !== '') {
                        $requestHoneypot = is_string($raw) ? $raw : '__non_string_honeypot__';
                        break;
                    }
                }
            }
        }

        $effectiveHoneypot = $requestHoneypot !== '' ? $requestHoneypot : ($state !== null ? $state['honeypot'] : '');
        if ($effectiveHoneypot === '') {
            return;
        }

        self::markHoneypotHandled($form);
        if ($captchaVerifier === null) {
            self::addErrorToSubmitRoot($form, new FormError('Security verification failed. Please refresh the page and try again.'));

            return;
        }
        $startedAtNs = hrtime(true);
        $loaded = $captchaVerifier->loadSettingsForVerification('default', $startedAtNs);
        if (is_string($loaded)) {
            self::addErrorToSubmitRoot($form, new FormError($loaded));

            return;
        }
        if ($loaded->honeypotEnabled) {
            $message = $captchaVerifier->verifyWithSettings($loaded, '', 'default', $currentRequest?->getClientIp(), $effectiveHoneypot, $startedAtNs);
            if ($message !== null) {
                self::addErrorToSubmitRoot($form, new FormError($message));
            }
        }
    }

    /**
     * @internal
     */
    public static function markHoneypotHandled(FormInterface $rootForm): void
    {
        $map = self::rootStateMap();
        $entry = $map[$rootForm] ?? self::defaultRootStateEntry();
        $entry['honeypotHandled'] = true;
        $map[$rootForm] = $entry;
    }

    /**
     * @internal
     */
    public static function peekCapturedToken(FormInterface $rootForm, ?string $expectedTokenField = null): ?string
    {
        $entry = self::rootStateMap()[$rootForm] ?? null;
        if ($entry === null || !$entry['hasAuxToken'] || $entry['auxTokenConsumed']) {
            return null;
        }
        if ($expectedTokenField !== null && $entry['tokenField'] !== '' && $entry['tokenField'] !== $expectedTokenField) {
            return null;
        }

        return $entry['auxToken'];
    }

    /**
     * @internal
     */
    public static function markCapturedTokenConsumed(FormInterface $rootForm): void
    {
        $map = self::rootStateMap();
        if (isset($map[$rootForm])) {
            $entry = $map[$rootForm];
            $entry['auxTokenConsumed'] = true;
            $map[$rootForm] = $entry;
        }
    }

    /**
     * @internal
     */
    public static function isTokenSpentOnRoot(FormInterface $rootForm, string $tokenHash): bool
    {
        return isset(self::rootStateMap()[$rootForm]['spentTokens'][$tokenHash]);
    }

    /**
     * @internal
     */
    public static function markTokenSpentOnRoot(FormInterface $rootForm, string $tokenHash): void
    {
        $map = self::rootStateMap();
        $entry = $map[$rootForm] ?? self::defaultRootStateEntry();
        $entry['spentTokens'][$tokenHash] = true;
        $map[$rootForm] = $entry;
    }

    /**
     * @internal
     */
    public static function markCaptchaMountedOnRoot(FormInterface $rootForm): void
    {
        $map = self::rootStateMap();
        $entry = $map[$rootForm] ?? self::defaultRootStateEntry();
        $entry['hadCaptchaMounted'] = true;
        $map[$rootForm] = $entry;
    }

    private static function isSubmitRoot(FormInterface $form): bool
    {
        $parent = $form->getParent();
        if ($parent === null) {
            return true;
        }

        foreach (debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT | \DEBUG_BACKTRACE_IGNORE_ARGS, self::BACKTRACE_DEPTH) as $frame) {
            if (($frame['object'] ?? null) === $parent && $frame['function'] === 'submit') {
                return false;
            }
        }

        return true;
    }

    /**
     * @internal
     */
    public static function resolveSubmitRoot(FormInterface $form): FormInterface
    {
        if ($form->getParent() === null) {
            return $form;
        }

        $submitting = [];
        foreach (debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT | \DEBUG_BACKTRACE_IGNORE_ARGS, self::BACKTRACE_DEPTH) as $frame) {
            $obj = $frame['object'] ?? null;
            if ($obj instanceof FormInterface && $frame['function'] === 'submit') {
                $submitting[spl_object_id($obj)] = true;
            }
        }

        $submitRoot = $form;
        for ($cursor = $form->getParent(); $cursor !== null; $cursor = $cursor->getParent()) {
            if (!isset($submitting[spl_object_id($cursor)])) {
                break;
            }
            $submitRoot = $cursor;
        }

        return $submitRoot;
    }

    private static function addErrorToSubmitRoot(FormInterface $submitRoot, FormError $error): void
    {
        if ($submitRoot->getParent() === null || !$submitRoot->getConfig()->getErrorBubbling()) {
            $submitRoot->addError($error);

            return;
        }

        if ($submitRoot instanceof Form) {
            try {
                $prop = new \ReflectionProperty(Form::class, 'errors');
                $errors = $prop->getValue($submitRoot);
                if (is_array($errors)) {
                    if ($error->getOrigin() === null) {
                        $error->setOrigin($submitRoot);
                    }
                    $errors[] = $error;
                    $prop->setValue($submitRoot, $errors);

                    return;
                }
            } catch (\Throwable) {
            }
        }

        $submitRoot->addError($error);
    }

    /**
     * @internal
     */
    public static function isClearSubmissionFlowClick(FormInterface $rootForm): bool
    {
        /** @var string $formFlowInterface */
        $formFlowInterface = 'Symfony\\Component\\Form\\Flow\\FormFlowInterface';
        if (!is_a($rootForm, $formFlowInterface) || !method_exists($rootForm, 'getClickedButton')) {
            return false;
        }
        $button = $rootForm->getClickedButton();
        /** @var string $buttonFlowInterface */
        $buttonFlowInterface = 'Symfony\\Component\\Form\\Flow\\ButtonFlowInterface';

        return is_object($button)
            && is_a($button, $buttonFlowInterface)
            && method_exists($button, 'isClearSubmission')
            && $button->isClearSubmission() === true
            && (
                (method_exists($button, 'isPreviousAction') && $button->isPreviousAction() === true)
                || (method_exists($button, 'isResetAction') && $button->isResetAction() === true)
            );
    }

    private static function isClearMissingFalse(FormInterface $form): bool
    {
        foreach (debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT, self::BACKTRACE_DEPTH) as $frame) {
            if (($frame['object'] ?? null) === $form && $frame['function'] === 'submit') {
                $args = $frame['args'] ?? [];

                return array_key_exists(1, $args) && $args[1] === false;
            }
        }

        return strtoupper($form->getConfig()->getMethod()) === 'PATCH';
    }

    /**
     * @internal
     */
    public static function recordChildError(FormInterface $rootForm, FormInterface $childForm, string $message): bool
    {
        $holder = $childForm;
        while ($holder !== $rootForm && $holder->getParent() !== null && $holder->getConfig()->getErrorBubbling()) {
            $holder = $holder->getParent();
        }
        if ($holder === $rootForm) {
            if ($rootForm->getParent() !== null && $rootForm->getConfig()->getErrorBubbling()) {
                self::addErrorToSubmitRoot($rootForm, new FormError($message));

                return true;
            }

            return false;
        }
        $map = self::rootStateMap();
        $entry = $map[$rootForm] ?? self::defaultRootStateEntry();
        $entry['childErrors'][] = [
            'holder' => \WeakReference::create($holder),
            'message' => $message,
        ];
        $map[$rootForm] = $entry;

        return false;
    }

    /**
     * @return array{
     *     honeypot: string,
     *     honeypotField: string,
     *     honeypotHandled: bool,
     *     hasAuxToken: bool,
     *     auxToken: string,
     *     tokenField: string,
     *     auxTokenConsumed: bool,
     *     hadCaptchaAtPreSubmit: bool,
     *     hadCaptchaMounted: bool,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     hasSentinels: bool,
     *     maxSentinelDepth: int,
     *     cleanTreeAt256: bool,
     *     hadForeignPreSubmit: bool,
     * }
     */
    private static function defaultRootStateEntry(): array
    {
        return [
            'honeypot' => '',
            'honeypotField' => '',
            'honeypotHandled' => false,
            'hasAuxToken' => false,
            'auxToken' => '',
            'tokenField' => '',
            'auxTokenConsumed' => false,
            'hadCaptchaAtPreSubmit' => false,
            'hadCaptchaMounted' => false,
            'deferredStrip' => false,
            'spentTokens' => [],
            'childErrors' => [],
            'probedTypes' => [],
            'probedObjects' => [],
            'wipedCaptchaNodes' => [],
            'hasSentinels' => false,
            'maxSentinelDepth' => 0,
            'cleanTreeAt256' => false,
            'hadForeignPreSubmit' => false,
        ];
    }

    /**
     * @return \WeakMap<FormInterface, array{
     *     honeypot: string,
     *     honeypotField: string,
     *     honeypotHandled: bool,
     *     hasAuxToken: bool,
     *     auxToken: string,
     *     tokenField: string,
     *     auxTokenConsumed: bool,
     *     hadCaptchaAtPreSubmit: bool,
     *     hadCaptchaMounted: bool,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     hasSentinels: bool,
     *     maxSentinelDepth: int,
     *     cleanTreeAt256: bool,
     *     hadForeignPreSubmit: bool,
     * }>
     */
    private static function rootStateMap(): \WeakMap
    {
        if (self::$capturedRootState === null) {
            /**
             * @var \WeakMap<FormInterface, array{
             *     honeypot: string,
             *     honeypotField: string,
             *     honeypotHandled: bool,
             *     hasAuxToken: bool,
             *     auxToken: string,
             *     tokenField: string,
             *     auxTokenConsumed: bool,
             *     hadCaptchaAtPreSubmit: bool,
             *     hadCaptchaMounted: bool,
             *     deferredStrip: bool,
             *     spentTokens: array<string, true>,
             *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
             *     probedTypes: array<string, int>,
             *     probedObjects: array<int, object>,
             *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
             *     hasSentinels: bool,
             *     maxSentinelDepth: int,
             *     cleanTreeAt256: bool,
             *     hadForeignPreSubmit: bool,
             * }> $map
             */
            $map = new \WeakMap();
            self::$capturedRootState = $map;
        }

        return self::$capturedRootState;
    }

    private static function registerOwnPreSubmitListener(\Closure $listener): void
    {
        if (self::$ownPreSubmitListeners === null) {
            /** @var \WeakMap<object, true> $listeners */
            $listeners = new \WeakMap();
            self::$ownPreSubmitListeners = $listeners;
        }
        self::$ownPreSubmitListeners[$listener] = true;
    }

    private static function hasForeignPreSubmitListenerInTree(FormInterface $form): bool
    {
        if (self::hasForeignPreSubmitListener($form)) {
            return true;
        }
        foreach ($form->all() as $child) {
            if (self::hasForeignPreSubmitListenerInTree($child)) {
                return true;
            }
        }

        return false;
    }

    private static function hasForeignPreSubmitListener(FormInterface $form): bool
    {
        foreach ($form->getConfig()->getEventDispatcher()->getListeners(FormEvents::PRE_SUBMIT) as $listener) {
            if (is_object($listener) && self::$ownPreSubmitListeners !== null && self::$ownPreSubmitListeners->offsetExists($listener)) {
                continue;
            }
            if (
                is_array($listener)
                && $listener[1] === 'preSubmit'
                && is_object($listener[0])
                && $listener[0]::class === TrimListener::class
            ) {
                continue;
            }

            return true;
        }

        return false;
    }

    private static function preserveEntrySentinel(): object
    {
        return self::$preserveSentinel ??= new \stdClass();
    }

    private static function isResizableCollectionWithDelete(FormInterface $child): bool
    {
        $config = $child->getConfig();
        if (!$config->hasOption('allow_delete') || $config->getOption('allow_delete') !== true) {
            return false;
        }
        for ($type = $config->getType(); $type !== null; $type = $type->getParent()) {
            $inner = $type->getInnerType();
            if ($inner instanceof CollectionType || is_a($inner, 'Symfony\\Component\\Form\\Extension\\Core\\Type\\PolymorphicCollectionType')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int|string, mixed>
     */
    private static function missingCompoundPlaceholder(FormInterface $child, bool &$emittedSentinel = false, int &$maxSentinelDepth = 0, int $depth = 0): array
    {
        if (!self::isResizableCollectionWithDelete($child)) {
            return [];
        }

        $placeholder = [];
        foreach ($child->all() as $entryKey => $entryChild) {
            if (
                $entryChild->isDisabled()
                || (
                    !self::isCaptchaForm($entryChild)
                    && (!$entryChild->getConfig()->getCompound() || !self::hasEnabledCaptchaDescendant($entryChild, false))
                )
            ) {
                $placeholder[$entryKey] = self::preserveEntrySentinel();
                $emittedSentinel = true;
                $maxSentinelDepth = max($maxSentinelDepth, $depth + 1);
                continue;
            }
            $placeholder[$entryKey] = $entryChild->getConfig()->getCompound()
                ? self::missingCompoundPlaceholder($entryChild, $emittedSentinel, $maxSentinelDepth, $depth + 1)
                : '';
        }

        return $placeholder;
    }

    private static function hasSkippedUnsynchronizedCaptchaSubform(FormInterface $submitRoot): bool
    {
        if (!$submitRoot->getConfig()->hasOption('constraints') || !$submitRoot->isSynchronized()) {
            return false;
        }
        if (!$submitRoot->isRoot()) {
            return self::hasUnsynchronizedCaptchaBranch($submitRoot, $submitRoot);
        }

        return self::hasSkippedUnsynchronizedCaptchaInSynchronizedNode($submitRoot, $submitRoot);
    }

    /**
     * Caches CaptchaVerifier::extractRequestFields() per root form submit so multi-CAPTCHA JSON forms decode the body once.
     *
     * @internal
     *
     * @return array{token: string, honeypot: string}
     */
    public static function extractRequestFieldsCached(
        FormInterface $root,
        \Symfony\Component\HttpFoundation\Request $request,
        CaptchaVerifier $verifier,
        ?string $tokenField,
        ?string $honeypotField,
    ): array {
        self::$requestFieldsCache ??= new \WeakMap();
        $key = spl_object_id($verifier) . "\0" . ($tokenField ?? "\x01") . "\0" . ($honeypotField ?? "\x01");
        $cached = self::$requestFieldsCache[$root] ?? null;
        if (
            $cached !== null
            && $cached['request']->get() === $request
            && isset($cached['fields'][$key])
            && $cached['fields'][$key]['verifier']->get() === $verifier
        ) {
            return $cached['fields'][$key]['value'];
        }

        $extracted = $verifier->extractRequestFields($request, $tokenField, $honeypotField);
        $fields = ($cached !== null && $cached['request']->get() === $request) ? $cached['fields'] : [];
        $fields[$key] = [
            'verifier' => \WeakReference::create($verifier),
            'value' => $extracted,
        ];
        self::$requestFieldsCache[$root] = [
            'request' => \WeakReference::create($request),
            'fields' => $fields,
        ];

        return $extracted;
    }

    /**
     * @param array<mixed>           $data
     * @param list<int|string>       $prefix
     * @param list<list<int|string>> $nestedPaths
     */
    private static function stripSentinelsRecursively(array &$data, object $sentinel, array $prefix, array &$nestedPaths, int $depth = 0, int $maxDepth = 64): bool
    {
        if ($depth >= $maxDepth) {
            return false;
        }

        $patched = false;
        foreach ($data as $key => $val) {
            if ($val === $sentinel) {
                unset($data[$key]);
                if ($prefix !== []) {
                    $path = $prefix;
                    $path[] = $key;
                    $nestedPaths[] = $path;
                }
                $patched = true;
            } elseif (is_array($val)) {
                $nextPrefix = $prefix;
                $nextPrefix[] = $key;
                if (self::stripSentinelsRecursively($val, $sentinel, $nextPrefix, $nestedPaths, $depth + 1, $maxDepth)) {
                    $data[$key] = $val;
                    $patched = true;
                }
            }
        }

        return $patched;
    }

    /**
     * @param array<mixed>           $data
     * @param list<list<int|string>> $nestedPaths
     */
    private static function restoreDeferredNestedSentinels(FormInterface $form, array &$data, array $nestedPaths, object $sentinel): bool
    {
        $restored = false;
        foreach ($nestedPaths as $path) {
            $lastIndex = count($path) - 1;
            $cursor = &$data;
            $cursorForm = $form;
            $valid = true;
            for ($i = 0; $i < $lastIndex; ++$i) {
                $segment = $path[$i];
                $childName = (string) $segment;
                if (
                    !array_key_exists($segment, $cursor)
                    || !is_array($cursor[$segment])
                    || $cursor[$segment] === []
                    || !$cursorForm->has($childName)
                ) {
                    $valid = false;
                    break;
                }
                $childForm = $cursorForm->get($childName);
                if ($childForm->isDisabled() || !$childForm->getConfig()->getCompound()) {
                    $valid = false;
                    break;
                }
                if ($i === $lastIndex - 1 && !self::isResizableCollectionWithDelete($childForm)) {
                    $valid = false;
                    break;
                }
                $cursor = &$cursor[$segment];
                $cursorForm = $childForm;
            }
            if ($valid) {
                $leaf = $path[$lastIndex];
                if (!array_key_exists($leaf, $cursor) && $cursorForm->has((string) $leaf)) {
                    $cursor[$leaf] = $sentinel;
                    $restored = true;
                }
            }
            unset($cursor);
        }

        return $restored;
    }

    private static function clearRootProbeCache(FormInterface $root): void
    {
        $map = self::rootStateMap();
        if (!isset($map[$root])) {
            return;
        }
        $entry = $map[$root];
        if ($entry['probedTypes'] === [] && $entry['probedObjects'] === []) {
            return;
        }
        $entry['probedTypes'] = [];
        $entry['probedObjects'] = [];
        $map[$root] = $entry;
    }

    private static function isUnsynchronizedCaptchaNode(FormInterface $node, FormInterface $submitRoot): bool
    {
        if (self::hasEnabledCaptchaDescendant($node, true)) {
            return true;
        }
        $wipedNodes = self::rootStateMap()[$submitRoot]['wipedCaptchaNodes'] ?? [];
        $ref = $wipedNodes[spl_object_id($node)] ?? null;

        return $ref !== null && $ref->get() === $node;
    }

    private static function hasSkippedUnsynchronizedCaptchaInSynchronizedNode(
        FormInterface $node,
        FormInterface $submitRoot,
        bool $inheritedEmptyGroups = false,
    ): bool {
        if (!self::hasUnsynchronizedCaptchaBranch($node, $submitRoot)) {
            return false;
        }

        $mode = self::classifyEffectiveValidationGroups($node, $inheritedEmptyGroups);
        if ($mode === 'skip_children') {
            return true;
        }

        $childInheritsEmpty = $mode === 'skip_grandchildren';
        foreach ($node->all() as $child) {
            if ($child->isDisabled() || !$child->getConfig()->getCompound()) {
                continue;
            }
            if (!$child->isSynchronized()) {
                if ($childInheritsEmpty && self::hasUnsynchronizedCaptchaBranch($child, $submitRoot)) {
                    return true;
                }
                continue;
            }
            if (self::hasSkippedUnsynchronizedCaptchaInSynchronizedNode($child, $submitRoot, $childInheritsEmpty)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return 'descend'|'skip_children'|'skip_grandchildren'
     */
    private static function classifyEffectiveValidationGroups(FormInterface $node, bool $inheritedEmptyGroups): string
    {
        // FormValidator passes resolvedGroups[$node] = [] from an ancestor GroupSequence([[]]) regardless of the child's own validation_groups.
        if ($inheritedEmptyGroups) {
            return 'skip_children';
        }

        $clickedButton = method_exists($node, 'getClickedButton') ? $node->getClickedButton() : null;
        if ($clickedButton instanceof FormInterface && $clickedButton->getConfig()->hasOption('validation_groups')) {
            $btnGroups = $clickedButton->getConfig()->getOption('validation_groups');
            if ($btnGroups !== null) {
                return self::classifyResolvedValidationGroups($btnGroups, $node);
            }
        }

        if ($node->getConfig()->hasOption('validation_groups')) {
            $vg = $node->getConfig()->getOption('validation_groups');
            if ($vg !== null) {
                return self::classifyResolvedValidationGroups($vg, $node);
            }
        }

        return 'descend';
    }

    /**
     * @return 'descend'|'skip_children'|'skip_grandchildren'
     */
    private static function classifyResolvedValidationGroups(mixed $groups, FormInterface $node): string
    {
        if ($groups === false) {
            return 'skip_children';
        }
        if (!is_string($groups) && is_callable($groups)) {
            $resolved = $groups($node);
            if ($resolved === false) {
                return 'descend';
            }
            $groups = $resolved;
        }
        if (is_object($groups)) {
            if (!property_exists($groups, 'groups') || !is_array($groups->groups)) {
                return 'descend';
            }
            if ($groups->groups === []) {
                return 'skip_children';
            }
            foreach ($groups->groups as $step) {
                if (is_object($step) && property_exists($step, 'groups') && is_array($step->groups)) {
                    if (self::classifyResolvedValidationGroups($step, $node) === 'descend') {
                        return 'descend';
                    }
                    continue;
                }
                if (((array) $step) !== []) {
                    return 'descend';
                }
            }

            return 'skip_grandchildren';
        }

        return ((array) $groups) === [] ? 'skip_children' : 'descend';
    }

    private static function hasUnsynchronizedCaptchaBranch(FormInterface $form, FormInterface $submitRoot): bool
    {
        if ($form->isDisabled()) {
            return false;
        }
        if (!$form->isSynchronized() && self::isUnsynchronizedCaptchaNode($form, $submitRoot)) {
            return true;
        }
        foreach ($form->all() as $child) {
            if ($child->getConfig()->getCompound() && self::hasUnsynchronizedCaptchaBranch($child, $submitRoot)) {
                return true;
            }
        }

        return false;
    }

    private static function isAttachedToRoot(FormInterface $child, FormInterface $root): bool
    {
        $cursor = $child;
        while ($cursor !== $root) {
            $parent = $cursor->getParent();
            $name = $cursor->getName();
            if ($parent === null || !$parent->has($name) || $parent->get($name) !== $cursor) {
                return false;
            }
            $cursor = $parent;
        }

        return true;
    }

    /**
     * @param list<string> $keys
     */
    private static function stripDeferredExtraData(FormInterface $form, array $keys): void
    {
        if (!$form instanceof Form || $form->getExtraData() === []) {
            return;
        }

        try {
            $prop = new \ReflectionProperty(Form::class, 'extraData');
            $extra = $prop->getValue($form);
            if (!is_array($extra)) {
                return;
            }
            $changed = false;
            foreach ($keys as $key) {
                if (!$form->has($key) && array_key_exists($key, $extra)) {
                    unset($extra[$key]);
                    $changed = true;
                }
            }
            if ($changed) {
                $prop->setValue($form, $extra);
            }
        } catch (\Throwable) {
        }
    }

    private static function isInvokedByRequestHandler(): bool
    {
        foreach (debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS, self::BACKTRACE_DEPTH) as $frame) {
            $class = $frame['class'] ?? null;
            if ($class !== null && $frame['function'] === 'handleRequest' && is_a($class, RequestHandlerInterface::class, true)) {
                return true;
            }
        }

        return false;
    }

    private static function hasUnsubmittedEnabledCaptchaDescendant(FormInterface $form, ?CaptchaVerifier $captchaVerifier, ?\LiveUX\CaptchaBundle\Model\CaptchaSettings $settings = null): bool
    {
        $settingsLoaded = $settings !== null;
        foreach ($form->all() as $child) {
            if ($child->isDisabled()) {
                continue;
            }
            if (self::isCaptchaForm($child)) {
                if ($child->isSubmitted()) {
                    continue;
                }
                if ($captchaVerifier !== null) {
                    $config = $child->getConfig();
                    $rawFormCode = $config->hasOption('form_code') ? $config->getOption('form_code') : 'default';
                    $formCode = is_string($rawFormCode) ? trim($rawFormCode) : 'default';
                    if ($formCode === '') {
                        $formCode = 'default';
                    }
                    if (!$settingsLoaded) {
                        try {
                            $settings = $captchaVerifier->getSettings();
                            $settingsLoaded = true;
                        } catch (\Throwable) {
                            return true;
                        }
                    }
                    if (!$settings->isFormEnabled($formCode)) {
                        continue;
                    }
                }

                return true;
            }
            if ($child->getConfig()->getCompound() && $child->isSynchronized() && self::hasUnsubmittedEnabledCaptchaDescendant($child, $captchaVerifier, $settings)) {
                return true;
            }
        }

        return false;
    }

    private static function hasEnabledCaptchaDescendant(FormInterface $form, bool $includePrototypes = false): bool
    {
        $probedTypes = [];
        $hitDepthLimit = false;

        return self::scanCaptchaDescendants($form, $includePrototypes, $probedTypes, $hitDepthLimit, 0);
    }

    /**
     * @param array<string, int>                 $probedTypes
     * @param array<int, object>                 $probedObjects
     * @param array<string, true>                $activeKeys
     * @param array<string, true>                $cycleDeps
     * @param array<string, array<string, true>> $probedCycleDeps
     * @param array<string, int>                 $activeTypeCounts
     */
    private static function isCaptchaOrHasDescendant(
        FormInterface $form,
        bool $includePrototypes,
        array &$probedTypes,
        bool &$hitDepthLimit = false,
        int $probeDepth = 0,
        array &$probedObjects = [],
        array &$activeKeys = [],
        array &$cycleDeps = [],
        array &$probedCycleDeps = [],
        array &$activeTypeCounts = [],
        int &$probeCount = 0,
        bool &$hitProbeBudget = false,
        bool &$hitTypeLimit = false,
    ): bool {
        if ($form->isDisabled()) {
            return false;
        }
        if (self::isCaptchaForm($form)) {
            return true;
        }
        if (!$form->getConfig()->getCompound()) {
            return false;
        }

        return self::scanCaptchaDescendants($form, $includePrototypes, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit);
    }

    private static function isCaptchaForm(FormInterface $form): bool
    {
        for ($type = $form->getConfig()->getType(); $type !== null; $type = $type->getParent()) {
            if ($type->getInnerType() instanceof CaptchaType) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, int>                 $probedTypes
     * @param array<int, object>                 $probedObjects
     * @param array<string, true>                $activeKeys
     * @param array<string, true>                $cycleDeps
     * @param array<string, array<string, true>> $probedCycleDeps
     * @param array<string, int>                 $activeTypeCounts
     */
    private static function scanCaptchaDescendants(
        FormInterface $form,
        bool $includePrototypes,
        array &$probedTypes,
        bool &$hitDepthLimit,
        int $probeDepth = 0,
        array &$probedObjects = [],
        array &$activeKeys = [],
        array &$cycleDeps = [],
        array &$probedCycleDeps = [],
        array &$activeTypeCounts = [],
        int &$probeCount = 0,
        bool &$hitProbeBudget = false,
        bool &$hitTypeLimit = false,
    ): bool {
        foreach ($form->all() as $child) {
            if (self::isCaptchaOrHasDescendant($child, $includePrototypes, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                return true;
            }
        }

        if ($includePrototypes) {
            $config = $form->getConfig();
            $canAdd = !$config->hasOption('allow_add') || $config->getOption('allow_add') !== false;
            if (!$canAdd) {
                return false;
            }
            $prototype = $config->getAttribute('prototype');
            if ($prototype instanceof FormInterface) {
                if (self::isCaptchaOrHasDescendant($prototype, true, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                    return true;
                }
            }
            if (
                $config->hasOption('entry_type')
                && (
                    !$prototype instanceof FormInterface
                    || ($config->hasOption('prototype_data') && $config->getOption('prototype_data') !== null)
                )
            ) {
                $entryOptions = $config->hasOption('entry_options') && is_array($config->getOption('entry_options'))
                    ? $config->getOption('entry_options')
                    : [];
                if ($prototype instanceof FormInterface && $config->hasOption('prototype_options') && is_array($config->getOption('prototype_options'))) {
                    $entryOptions = array_replace($entryOptions, $config->getOption('prototype_options'));
                }
                if (self::entryTypeHasEnabledCaptcha($config, $config->getOption('entry_type'), $entryOptions, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                    return true;
                }
            }

            $prototypes = $config->getAttribute('prototypes');
            if (is_array($prototypes)) {
                foreach ($prototypes as $proto) {
                    if ($proto instanceof FormInterface && self::isCaptchaOrHasDescendant($proto, true, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                        return true;
                    }
                }
            }
            if ($config->hasOption('entry_types')) {
                $entryTypes = $config->getOption('entry_types');
                if (is_array($entryTypes)) {
                    $hasPrototypes = is_array($prototypes);
                    $prototypeDataMap = $hasPrototypes && $config->hasOption('prototype_data') && is_array($config->getOption('prototype_data'))
                        ? $config->getOption('prototype_data')
                        : [];
                    $entryOptionsMap = $config->hasOption('entry_options') && is_array($config->getOption('entry_options'))
                        ? $config->getOption('entry_options')
                        : [];
                    $prototypeOptionsMap = $hasPrototypes && $config->hasOption('prototype_options') && is_array($config->getOption('prototype_options'))
                        ? $config->getOption('prototype_options')
                        : [];
                    foreach ($entryTypes as $key => $entryType) {
                        if ($hasPrototypes && ($prototypes[$key] ?? null) instanceof FormInterface && ($prototypeDataMap[$key] ?? null) === null) {
                            continue;
                        }
                        $perEntryOpts = is_array($entryOptionsMap[$key] ?? null) ? $entryOptionsMap[$key] : [];
                        if ($hasPrototypes && is_array($prototypeOptionsMap[$key] ?? null)) {
                            $perEntryOpts = array_replace($perEntryOpts, $prototypeOptionsMap[$key]);
                        }
                        if (self::entryTypeHasEnabledCaptcha($config, $entryType, $perEntryOpts, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array<mixed>                       $options
     * @param array<string, int>                 $probedTypes
     * @param array<int, object>                 $probedObjects
     * @param array<string, true>                $activeKeys
     * @param array<string, true>                $cycleDeps
     * @param array<string, array<string, true>> $probedCycleDeps
     * @param array<string, int>                 $activeTypeCounts
     */
    private static function entryTypeHasEnabledCaptcha(
        FormConfigInterface $parentConfig,
        mixed $entryType,
        array $options,
        array &$probedTypes,
        bool &$hitDepthLimit,
        int $probeDepth = 0,
        array &$probedObjects = [],
        array &$activeKeys = [],
        array &$cycleDeps = [],
        array &$probedCycleDeps = [],
        array &$activeTypeCounts = [],
        int &$probeCount = 0,
        bool &$hitProbeBudget = false,
        bool &$hitTypeLimit = false,
    ): bool {
        if (!is_string($entryType) || $entryType === '' || ($options['disabled'] ?? false) === true) {
            return false;
        }
        if (is_a($entryType, CaptchaType::class, true)) {
            return true;
        }
        $typeKey = strtolower(ltrim($entryType, '\\'));
        if (
            $typeKey === 'symfony\\bridge\\doctrine\\form\\type\\entitytype'
            || (
                str_starts_with($typeKey, 'symfony\\component\\form\\extension\\core\\type\\')
                && !in_array($typeKey, [
                    'symfony\\component\\form\\extension\\core\\type\\formtype',
                    'symfony\\component\\form\\extension\\core\\type\\boundstype',
                    'symfony\\component\\form\\extension\\core\\type\\collectiontype',
                    'symfony\\component\\form\\extension\\core\\type\\polymorphiccollectiontype',
                    'symfony\\component\\form\\extension\\core\\type\\repeatedtype',
                ], true)
            )
        ) {
            return false;
        }
        if (!is_a($entryType, FormTypeInterface::class, true)) {
            return false;
        }
        if ($probeCount >= 128) {
            $hitProbeBudget = true;

            return false;
        }
        if ($probeDepth >= 16) {
            $hitDepthLimit = true;

            return false;
        }
        $cacheable = true;
        $probeKey = self::buildProbeSignature($entryType, $options, $probedObjects, $cacheable);
        if ($cacheable && isset($activeKeys[$probeKey])) {
            $cycleDeps[$probeKey] = true;

            return false;
        }
        if (($activeTypeCounts[$typeKey] ?? 0) >= 2) {
            $hitTypeLimit = true;

            return false;
        }
        if ($cacheable && isset($probedTypes[$probeKey]) && $probedTypes[$probeKey] <= $probeDepth) {
            if ($probedTypes[$probeKey] > 0) {
                $hitDepthLimit = true;
            } elseif (isset($probedCycleDeps[$probeKey])) {
                foreach ($probedCycleDeps[$probeKey] as $depKey => $_) {
                    $cycleDeps[$depKey] = true;
                }
                $cycleDeps[$probeKey] = true;
            }

            return false;
        }

        $localHitLimit = false;
        $localHitBudget = false;
        $localHitTypeLimit = false;
        $usedFallback = false;
        $localCycleDeps = [];
        if ($cacheable) {
            $activeKeys[$probeKey] = true;
        }
        $activeTypeCounts[$typeKey] = ($activeTypeCounts[$typeKey] ?? 0) + 1;
        ++$probeCount;
        try {
            $factory = $parentConfig->getFormFactory();
            /** @var array<string, mixed> $resolvedOptions */
            $resolvedOptions = $options;
            $probe = self::createEntryProbeForm($factory, $entryType, $resolvedOptions, $usedFallback);
            if ($probe === null) {
                return false;
            }

            if (self::isCaptchaOrHasDescendant($probe, true, $probedTypes, $localHitLimit, $probeDepth + 1, $probedObjects, $activeKeys, $localCycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $localHitBudget, $localHitTypeLimit)) {
                return true;
            }
        } finally {
            if ($cacheable) {
                unset($activeKeys[$probeKey]);
            }
            $nextCount = $activeTypeCounts[$typeKey] - 1;
            if ($nextCount <= 0) {
                unset($activeTypeCounts[$typeKey]);
            } else {
                $activeTypeCounts[$typeKey] = $nextCount;
            }
        }

        if ($localHitBudget) {
            // Budget cutoffs depend on sibling traversal order; do not poison $probedTypes with them.
            $hitProbeBudget = true;

            return false;
        }

        if ($localHitTypeLimit) {
            // Per-type recursion cutoffs depend on active ancestor classes, so never store them in $probedTypes.
            $hitTypeLimit = true;
            foreach ($localCycleDeps as $depKey => $_) {
                if (!isset($activeKeys[$depKey])) {
                    unset($probedTypes[$depKey], $probedCycleDeps[$depKey]);
                }
                $cycleDeps[$depKey] = true;
            }

            return false;
        }

        if ($usedFallback) {
            // Optionless fallback probes must not cache results under optioned keys.
            foreach ($localCycleDeps as $depKey => $_) {
                if ($localHitLimit && $depKey !== $probeKey && !isset($activeKeys[$depKey])) {
                    unset($probedTypes[$depKey], $probedCycleDeps[$depKey]);
                }
                if ($depKey !== $probeKey) {
                    $cycleDeps[$depKey] = true;
                }
            }
            if ($localHitLimit) {
                $hitDepthLimit = true;
            }

            return false;
        }

        if ($localHitLimit) {
            $storedDepth = $probeDepth + 1;
            if ($cacheable) {
                // Store $probeDepth + 1 so 0 strictly means fully probed and CAPTCHA-free.
                $probedTypes[$probeKey] = $storedDepth;
                unset($probedCycleDeps[$probeKey]);
            }
            foreach ($localCycleDeps as $depKey => $_) {
                if (!isset($activeKeys[$depKey]) && isset($probedTypes[$depKey])) {
                    $probedTypes[$depKey] = max($probedTypes[$depKey], $storedDepth);
                    unset($probedCycleDeps[$depKey]);
                }
                $cycleDeps[$depKey] = true;
            }
            $hitDepthLimit = true;
        } elseif ($localCycleDeps !== []) {
            foreach ($localCycleDeps as $depKey => $_) {
                if (!$cacheable || $depKey !== $probeKey) {
                    $cycleDeps[$depKey] = true;
                }
            }
            if ($cacheable) {
                // Preserve active back-edge dependencies so cache hits and depth-capped ancestors raise $probeKey above 0.
                $probedTypes[$probeKey] = 0;
                unset($localCycleDeps[$probeKey]);
                if ($localCycleDeps !== []) {
                    $probedCycleDeps[$probeKey] = $localCycleDeps;
                    $cycleDeps[$probeKey] = true;
                }
            }
        } elseif ($cacheable) {
            $probedTypes[$probeKey] = 0;
            unset($probedCycleDeps[$probeKey]);
        }

        return false;
    }

    /**
     * @param array<mixed>       $options
     * @param array<int, object> $probedObjects
     */
    private static function buildProbeSignature(string $entryType, array $options, array &$probedObjects = [], bool &$cacheable = true): string
    {
        if ($options === []) {
            return $entryType;
        }

        return $entryType . '|' . hash('sha256', serialize(self::extractScalarOptionTree($options, 0, $probedObjects, $cacheable)));
    }

    /**
     * @param array<mixed>       $options
     * @param array<int, object> $probedObjects
     *
     * @return array<int|string, mixed>
     */
    private static function extractScalarOptionTree(array $options, int $depth, array &$probedObjects = [], bool &$cacheable = true): array
    {
        if ($depth > 8) {
            $cacheable = false;

            return [];
        }
        $out = [];
        foreach ($options as $key => $value) {
            if ($value === null) {
                $out[$key] = ['n'];
            } elseif (is_scalar($value)) {
                $out[$key] = ['s', $value];
            } elseif ($value instanceof \UnitEnum) {
                $out[$key] = ['e', $value::class, $value->name];
            } elseif (is_array($value)) {
                $out[$key] = ['a', self::extractScalarOptionTree($value, $depth + 1, $probedObjects, $cacheable)];
            } elseif (is_object($value)) {
                $objId = spl_object_id($value);
                // Keep a strong reference for the duration of PRE_SUBMIT so PHP cannot recycle this object ID.
                $probedObjects[$objId] = $value;
                $out[$key] = ['o', $value::class, $objId];
            } else {
                $cacheable = false;
                $out[$key] = ['r', get_debug_type($value)];
            }
        }

        return $out;
    }

    /**
     * @param class-string<FormTypeInterface> $entryType
     * @param array<string, mixed>            $resolvedOptions
     */
    private static function createEntryProbeForm(
        \Symfony\Component\Form\FormFactoryInterface $factory,
        string $entryType,
        array $resolvedOptions,
        bool &$usedFallback = false,
    ): ?FormInterface {
        try {
            return $factory->createNamedBuilder('__name__', $entryType, null, $resolvedOptions)->getForm();
        } catch (\Throwable) {
        }
        try {
            return $factory->createNamedBuilder('__name__', $entryType, null, $resolvedOptions)
                ->setAutoInitialize(false)
                ->getForm();
        } catch (\Throwable) {
        }
        $usedFallback = true;
        try {
            return $factory->createNamedBuilder('__name__', $entryType)->getForm();
        } catch (\Throwable) {
        }
        try {
            return $factory->createNamedBuilder('__name__', $entryType)
                ->setAutoInitialize(false)
                ->getForm();
        } catch (\Throwable) {
            return null;
        }
    }
}
