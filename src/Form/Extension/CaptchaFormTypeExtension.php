<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form\Extension;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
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
use Symfony\Component\Form\FormView;
use Symfony\Component\Form\RequestHandlerInterface;
use Symfony\Component\Form\Util\FormUtil;
use Symfony\Component\Form\Util\InheritDataAwareIterator;
use Symfony\Component\Form\Util\ServerParams;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Ensures compound forms (including nested sub-forms) submitted with clearMissing=false
 * (HTTP PATCH or partial submit) cannot bypass an enabled CaptchaType field by omitting its key,
 * and strips auxiliary widget inputs on unnamed root forms so extra-field validation passes.
 */
final class CaptchaFormTypeExtension extends AbstractTypeExtension implements ResetInterface
{
    private const BACKTRACE_DEPTH = 128;
    private const SAFE_CORE_PRE_SUBMIT_SCOPES = [
        'Symfony\\Component\\Form\\Extension\\Core\\Type\\ChoiceType' => true,
        'Symfony\\Component\\Form\\Extension\\Core\\Type\\ColorType' => true,
        'Symfony\\Component\\Form\\Extension\\Core\\Type\\FileType' => true,
        'Symfony\\Component\\Form\\Extension\\Core\\Type\\TimeType' => true,
        'Symfony\\Component\\Form\\Extension\\HtmlSanitizer\\Type\\TextTypeHtmlSanitizerExtension' => true,
    ];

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
     *     firstFormCode: string,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     nullPatchedScalarNodes: array<int, array{node: \WeakReference<FormInterface>, codes: list<string>}>,
     *     checkedFields: list<array{form: \WeakReference<FormInterface>, code: string, key: string}>,
     *     hasSentinels: bool,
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
     * @var ?\WeakMap<FormInterface, true>
     */
    private static ?\WeakMap $nullPatchedCollections = null;
    /**
     * @var ?\WeakMap<FormInterface, list<int|string>>
     */
    private static ?\WeakMap $synthesizedNullEntries = null;
    /**
     * @var ?\WeakMap<FormInterface, array{root: \WeakReference<FormInterface>, seq: int}>
     */
    private static ?\WeakMap $synthesizedNullTargets = null;
    /**
     * @var ?\WeakMap<FormInterface, int>
     */
    private static ?\WeakMap $rootSubmitSeq = null;
    private static ?object $preserveSentinel = null;
    private static ?\ReflectionProperty $formExtraDataProp = null;
    private static ?\ReflectionProperty $formErrorsProp = null;
    private static ?\ReflectionProperty $formDefaultDataSetProp = null;
    /**
     * @var ?\WeakMap<FormInterface, list<string>>
     */
    private static ?\WeakMap $deleteEmptyGuards = null;
    /**
     * @var ?\WeakMap<FormInterface, list<array{\WeakReference<Form>, FormError}>>
     */
    private static ?\WeakMap $activeDeleteEmptyMarkers = null;
    /**
     * @var array<int, \WeakReference<FormInterface>>
     */
    private static array $activeDeleteEmptyForms = [];
    /**
     * @var ?\WeakMap<\Closure, string>
     */
    private static ?\WeakMap $safeCoreClosureScopes = null;
    /**
     * @var ?\WeakMap<FormInterface, array<int, \WeakReference<FormInterface>>>
     */
    private static ?\WeakMap $cleanRootSnapshots = null;
    /**
     * @var ?\WeakMap<FormInterface, array{norm: mixed}>
     */
    private static ?\WeakMap $synthesizedEmptyCompounds = null;
    /**
     * @var ?\WeakMap<FormInterface, true>
     */
    private static ?\WeakMap $restoredSynthesizedEmptyCompounds = null;
    private static ?\Closure $stripSentinelListener = null;
    private static ?\Closure $preSubmit256Listener = null;
    private static ?\Closure $guardDeleteEmptyListener = null;
    private static ?\Closure $restoreDeleteEmptyListener = null;
    private static ?\Closure $restoreSynthesizedEmptyListener = null;

    private readonly ServerParams $serverParams;
    private readonly ?RequestStack $requestStack;
    private readonly string $tokenField;
    private readonly string $honeypotField;
    private readonly ?string $rawTokenField;
    private readonly ?string $rawHoneypotField;
    private readonly \Closure $preSubmit0Listener;
    private readonly \Closure $preSubmitNeg256Listener;
    private readonly \Closure $postSubmitEarlyListener;
    private readonly \Closure $postSubmitLateListener;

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

        if (self::$stripSentinelListener === null) {
            self::$stripSentinelListener = self::onStripSentinelsPreSubmit(...);
            self::registerOwnPreSubmitListener(self::$stripSentinelListener);
        }
        if (self::$preSubmit256Listener === null) {
            self::$preSubmit256Listener = self::onPreSubmit256(...);
            self::registerOwnPreSubmitListener(self::$preSubmit256Listener);
        }
        self::$guardDeleteEmptyListener ??= self::onGuardDeleteEmptySubmit(...);
        self::$restoreDeleteEmptyListener ??= self::onRestoreDeleteEmptySubmit(...);
        self::$restoreSynthesizedEmptyListener ??= self::onRestoreSynthesizedEmptySubmit(...);

        $this->preSubmit0Listener = $this->onPreSubmit0(...);
        self::registerOwnPreSubmitListener($this->preSubmit0Listener);
        $this->preSubmitNeg256Listener = $this->onPreSubmitNeg256(...);
        self::registerOwnPreSubmitListener($this->preSubmitNeg256Listener);
        $this->postSubmitEarlyListener = $this->onPostSubmitEarly(...);
        $this->postSubmitLateListener = $this->onPostSubmitLate(...);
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
            // stripping flat top-level PATCH preservation sentinels before priority (PHP_INT_MIN, 0) listeners and subsequent priority-0 listeners on allow_delete: true collections see them.
            if (self::$stripSentinelListener !== null) {
                $builder->addEventListener(FormEvents::PRE_SUBMIT, self::$stripSentinelListener, 0);
            }

            return;
        }
        self::$initializedBuilders[$builder] = true;

        if (self::$preSubmit256Listener !== null) {
            $builder->addEventListener(FormEvents::PRE_SUBMIT, self::$preSubmit256Listener, 256);
        }
        $builder->addEventListener(FormEvents::PRE_SUBMIT, $this->preSubmit0Listener, 0);

        // ResizeFormListener::onSubmit() (SUBMIT priority 50) deletes submitted empty entries when delete_empty is set.
        // Entries synthesized only to enforce CAPTCHA on an omitted PATCH collection were never sent by the client, so hide them from that check.
        if (($options['delete_empty'] ?? false) !== false) {
            if (self::$guardDeleteEmptyListener !== null) {
                $builder->addEventListener(FormEvents::SUBMIT, self::$guardDeleteEmptyListener, 51);
            }
            if (self::$restoreDeleteEmptyListener !== null) {
                $builder->addEventListener(FormEvents::SUBMIT, self::$restoreDeleteEmptyListener, 49);
                $builder->addEventListener(FormEvents::POST_SUBMIT, self::$restoreDeleteEmptyListener, 1024);
            }
        }

        $builder->addEventListener(FormEvents::PRE_SUBMIT, $this->preSubmitNeg256Listener, -256);
        if (self::$restoreSynthesizedEmptyListener !== null) {
            $builder->addEventListener(FormEvents::SUBMIT, self::$restoreSynthesizedEmptyListener, -1024);
        }
        $builder->addEventListener(FormEvents::POST_SUBMIT, $this->postSubmitEarlyListener, 64);
        $builder->addEventListener(FormEvents::POST_SUBMIT, $this->postSubmitLateListener, -1025);
    }

    public function buildView(FormView $view, FormInterface $form, array $options): void
    {
        self::drainAllDeleteEmptyMarkers();
        if ($form->getParent() === null) {
            self::clearRootProbeCache($form);
        }
    }

    public function reset(): void
    {
        self::drainAllDeleteEmptyMarkers();
        self::$capturedRootState = null;
        self::$requestFieldsCache = null;
        self::$nullPatchedCollections = null;
        self::$synthesizedNullEntries = null;
        self::$synthesizedNullTargets = null;
        self::$deleteEmptyGuards = null;
        self::$cleanRootSnapshots = null;
        self::$synthesizedEmptyCompounds = null;
        self::$restoredSynthesizedEmptyCompounds = null;
    }

    private static function onStripSentinelsPreSubmit(FormEvent $event): void
    {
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
        $sentinel = self::$preserveSentinel;
        $patched = false;
        foreach ($data as $key => $val) {
            if ($val === $sentinel) {
                unset($data[$key]);
                $patched = true;
            }
        }
        if ($patched) {
            $event->setData($data);
        }
    }

    private static function onPreSubmit256(FormEvent $event): void
    {
        $form = $event->getForm();
        self::drainDeleteEmptyMarkers($form);
        if (self::$nullPatchedCollections !== null) {
            unset(self::$nullPatchedCollections[$form]);
        }
        if (self::$synthesizedNullEntries !== null) {
            unset(self::$synthesizedNullEntries[$form]);
        }
        if (self::$deleteEmptyGuards !== null) {
            unset(self::$deleteEmptyGuards[$form]);
        }
        $root = self::resolveSubmitRoot($form);
        if ($root === $form) {
            self::drainAllDeleteEmptyMarkers();
        }
        if ($root !== $form) {
            $map = self::rootStateMap();
            $entry = $map[$root] ?? null;
            if ($entry !== null && $entry['cleanTreeAt256'] && !$entry['hadForeignPreSubmit']) {
                $snapshot = self::$cleanRootSnapshots !== null ? (self::$cleanRootSnapshots[$root] ?? null) : null;
                if ($snapshot !== null && self::isSubtreeUnchanged($form, $snapshot)) {
                    return;
                }
                $entry['cleanTreeAt256'] = false;
                $map[$root] = $entry;
            }
            if (self::isResizableCollectionWithDelete($form) && $event->getData() === null && self::isClearMissingFalse($form)) {
                self::$nullPatchedCollections ??= new \WeakMap();
                self::$nullPatchedCollections[$form] = true;
            }
            // Record any compound node regardless of priority-256 data so later PRE_SUBMIT listeners wiping or rebuilding its CaptchaType children still fail closed when the node ends up unsynchronized.
            if (self::hasEnabledCaptchaDescendant($form, false)) {
                $entry = $map[$root] ?? self::defaultRootStateEntry();
                $entry['wipedCaptchaNodes'][spl_object_id($form)] = \WeakReference::create($form);
                $map[$root] = $entry;
            }

            return;
        }
        $map = self::rootStateMap();
        unset($map[$form]);
        self::$rootSubmitSeq ??= new \WeakMap();
        self::$rootSubmitSeq[$form] = (self::$rootSubmitSeq[$form] ?? 0) + 1;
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
        $entry['firstFormCode'] = $hadCaptcha ? (self::resolveFirstCaptchaFormCode($form) ?? '') : '';
        // Never reuse probe memoization across PRE_SUBMIT passes if probe budget or per-type recursion limit stopped exploration early.
        $discardCache = $hitProbeBudget || $hitTypeLimit;
        $entry['probedTypes'] = $discardCache ? [] : $probedTypes;
        $entry['probedObjects'] = $discardCache ? [] : $probedObjects;
        $cleanTree = !$hadCaptcha && !$hitDepthLimit && !$hitProbeBudget && !$hitTypeLimit;
        $entry['cleanTreeAt256'] = $cleanTree;
        $cleanNodes = [];
        $entry['hadForeignPreSubmit'] = $cleanTree ? self::hasForeignPreSubmitListenerInTree($form, $cleanNodes) : true;
        if ($cleanTree && !$entry['hadForeignPreSubmit']) {
            self::$cleanRootSnapshots ??= new \WeakMap();
            self::$cleanRootSnapshots[$form] = $cleanNodes;
        } elseif (self::$cleanRootSnapshots !== null) {
            unset(self::$cleanRootSnapshots[$form]);
        }
        if (!$cleanTree || $entry['hadForeignPreSubmit']) {
            if (self::isResizableCollectionWithDelete($form) && $event->getData() === null && self::isClearMissingFalse($form)) {
                self::$nullPatchedCollections ??= new \WeakMap();
                self::$nullPatchedCollections[$form] = true;
            }
            if (!$cleanTree && self::hasEnabledCaptchaDescendant($form, false)) {
                $entry['wipedCaptchaNodes'][spl_object_id($form)] = \WeakReference::create($form);
            }
        }
        $map[$form] = $entry;
    }

    private function onPreSubmit0(FormEvent $event): void
    {
        $form = $event->getForm();
        $wasNullPatched = self::$nullPatchedCollections !== null && isset(self::$nullPatchedCollections[$form]);
        if ($wasNullPatched) {
            unset(self::$nullPatchedCollections[$form]);
        }
        $wasSynthesizedTarget = false;
        if (self::$synthesizedNullTargets !== null && isset(self::$synthesizedNullTargets[$form])) {
            $target = self::$synthesizedNullTargets[$form];
            unset(self::$synthesizedNullTargets[$form]);
            $targetRoot = $target['root']->get();
            // Ignore targets left behind by an earlier submission that aborted before this child was submitted.
            $wasSynthesizedTarget = $targetRoot !== null
                && $targetRoot === self::resolveSubmitRoot($form)
                && (self::$rootSubmitSeq[$targetRoot] ?? 0) === $target['seq'];
        }
        if (!self::isResizableCollectionWithDelete($form)) {
            // Record CaptchaType added at priority 1..255 on non-collection compound forms so a later wipe still fails closed when the node is unsynchronized.
            $root = self::resolveSubmitRoot($form);
            $map = self::rootStateMap();
            $existing = $map[$root] ?? null;
            if ($existing === null || !$existing['cleanTreeAt256'] || $existing['hadForeignPreSubmit']) {
                $nodeId = spl_object_id($form);
                if ((!isset($map[$root]['wipedCaptchaNodes'][$nodeId]) || $map[$root]['wipedCaptchaNodes'][$nodeId]->get() !== $form) && self::hasEnabledCaptchaDescendant($form, false)) {
                    $rootEntry = $map[$root] ?? self::defaultRootStateEntry();
                    $rootEntry['wipedCaptchaNodes'][$nodeId] = \WeakReference::create($form);
                    $map[$root] = $rootEntry;
                }
            }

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
        $data = $event->getData();
        if ($data !== null && !$wasNullPatched) {
            return;
        }
        if (
            !in_array(strtoupper($root->getConfig()->getMethod()), ['GET', 'HEAD', 'TRACE'], true)
            && $this->serverParams->hasPostMaxSizeBeenExceeded()
            && self::isInvokedByRequestHandler()
        ) {
            return;
        }
        if (
            !self::isClearMissingFalse($form)
            || self::isClearSubmissionFlowClick($root)
            || (!($hasEnabledCaptcha ?? self::hasEnabledCaptchaDescendant($form, false)) && !$wasSynthesizedTarget)
        ) {
            return;
        }
        if ($data !== null && !is_array($data)) {
            if ($hasEnabledCaptcha ?? self::hasEnabledCaptchaDescendant($form, false)) {
                $rootEntry = $map[$root] ?? self::defaultRootStateEntry();
                $rootEntry['nullPatchedScalarNodes'][$nodeId] = [
                    'node' => \WeakReference::create($form),
                    'codes' => self::collectCaptchaFormCodes($form),
                ];
                $map[$root] = $rootEntry;
            }

            return;
        }
        $emittedSentinel = false;
        $nullEntryKeys = [];
        $originalData = $data;
        $placeholder = self::missingCompoundPlaceholder($form, $emittedSentinel, $nullEntryKeys);
        if ($wasNullPatched && is_array($data)) {
            $reinjected = false;
            $keptNullKeys = [];
            foreach ($placeholder as $entryKey => $entryPlaceholder) {
                if (!array_key_exists($entryKey, $data)) {
                    $data[$entryKey] = $entryPlaceholder;
                    $reinjected = true;
                    if ($entryPlaceholder === null) {
                        $keptNullKeys[] = $entryKey;
                    }
                }
            }
            if (!$reinjected) {
                return;
            }
            $placeholder = $data;
            $nullEntryKeys = $keptNullKeys;
        }
        if ($nullEntryKeys !== []) {
            self::$synthesizedNullEntries ??= new \WeakMap();
            self::$synthesizedNullEntries[$form] = $nullEntryKeys;
        }
        if ($emittedSentinel) {
            $entry = $map[$root] ?? self::defaultRootStateEntry();
            $entry['hasSentinels'] = true;
            $map[$root] = $entry;
        }
        $config = $form->getConfig();
        if ($config->hasOption('delete_empty') && $config->getOption('delete_empty') !== false) {
            $guardKeys = [];
            foreach ($placeholder as $entryKey => $entryPlaceholder) {
                if ($entryPlaceholder !== self::$preserveSentinel && !(is_array($originalData) && array_key_exists($entryKey, $originalData))) {
                    $guardKeys[] = (string) $entryKey;
                }
            }
            if ($guardKeys !== []) {
                self::$deleteEmptyGuards ??= new \WeakMap();
                self::$deleteEmptyGuards[$form] = $guardKeys;
            }
        }
        $event->setData($placeholder);
    }

    private static function onGuardDeleteEmptySubmit(FormEvent $event): void
    {
        $form = $event->getForm();
        if (self::$deleteEmptyGuards === null || !isset(self::$deleteEmptyGuards[$form])) {
            return;
        }
        $guardKeys = self::$deleteEmptyGuards[$form];
        unset(self::$deleteEmptyGuards[$form]);
        $guarded = [];
        foreach ($guardKeys as $guardKey) {
            if (!$form->has($guardKey)) {
                continue;
            }
            $entryForm = $form->get($guardKey);
            if (!$entryForm instanceof Form || !$entryForm->isSubmitted()) {
                continue;
            }
            $marker = new FormError('');
            if (self::pushRawFormError($entryForm, $marker)) {
                $guarded[] = [\WeakReference::create($entryForm), $marker];
            }
        }
        if ($guarded !== []) {
            self::$activeDeleteEmptyMarkers ??= new \WeakMap();
            self::$activeDeleteEmptyMarkers[$form] = $guarded;
            $formId = spl_object_id($form);
            if (isset(self::$activeDeleteEmptyForms[$formId])) {
                $existing = self::$activeDeleteEmptyForms[$formId]->get();
                if ($existing !== null && $existing !== $form) {
                    self::drainDeleteEmptyMarkers($existing);
                }
            }
            self::$activeDeleteEmptyForms[$formId] = \WeakReference::create($form);
        }
    }

    private static function onRestoreDeleteEmptySubmit(FormEvent $event): void
    {
        self::drainDeleteEmptyMarkers($event->getForm());
    }

    private static function drainAllDeleteEmptyMarkers(): void
    {
        if (self::$activeDeleteEmptyForms === []) {
            return;
        }
        $forms = self::$activeDeleteEmptyForms;
        self::$activeDeleteEmptyForms = [];
        foreach ($forms as $ref) {
            $guardedForm = $ref->get();
            if ($guardedForm !== null) {
                self::drainDeleteEmptyMarkers($guardedForm);
            }
        }
    }

    private static function drainDeleteEmptyMarkers(FormInterface $form): void
    {
        unset(self::$activeDeleteEmptyForms[spl_object_id($form)]);
        if (self::$activeDeleteEmptyMarkers === null || !isset(self::$activeDeleteEmptyMarkers[$form])) {
            return;
        }
        $guarded = self::$activeDeleteEmptyMarkers[$form];
        unset(self::$activeDeleteEmptyMarkers[$form]);
        foreach ($guarded as [$entryRef, $marker]) {
            $entryForm = $entryRef->get();
            if ($entryForm instanceof Form) {
                self::removeRawFormError($entryForm, $marker);
            }
        }
    }

    private function onPreSubmitNeg256(FormEvent $event): void
    {
        $form = $event->getForm();
        $data = $event->getData();
        $submitRoot = self::resolveSubmitRoot($form);
        $isSubmitRoot = $submitRoot === $form;
        if (
            $data === null
            && $isSubmitRoot
            && !in_array(strtoupper($form->getConfig()->getMethod()), ['GET', 'HEAD', 'TRACE'], true)
            && $this->serverParams->hasPostMaxSizeBeenExceeded()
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
        $tokenField = $this->tokenField;
        $honeypotField = $this->honeypotField;

        if (
            $isArray
            && self::$synthesizedNullEntries !== null
            && isset(self::$synthesizedNullEntries[$form])
        ) {
            $synthKeys = self::$synthesizedNullEntries[$form];
            unset(self::$synthesizedNullEntries[$form]);
            foreach ($synthKeys as $synthKey) {
                if (!array_key_exists($synthKey, $data) || $data[$synthKey] !== null) {
                    continue;
                }
                $synthChildName = (string) $synthKey;
                if (!$form->has($synthChildName)) {
                    unset($data[$synthKey]);
                    $patched = true;
                    continue;
                }
                $synthChild = $form->get($synthChildName);
                if (!self::hasEnabledCaptchaDescendant($synthChild, false)) {
                    unset($data[$synthKey]);
                    $patched = true;
                } else {
                    self::$synthesizedNullTargets ??= new \WeakMap();
                    self::$synthesizedNullTargets[$synthChild] = [
                        'root' => \WeakReference::create($submitRoot),
                        'seq' => self::$rootSubmitSeq[$submitRoot] ?? 0,
                    ];
                }
            }
        }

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
            $keepProbeMemo = !$hitProbeBudget && !$hitTypeLimit;
            $resolvedFirstCode = ($existingEntry['firstFormCode'] ?? '') !== ''
                ? $existingEntry['firstFormCode']
                : ($hasCaptchaNow ? (self::resolveFirstCaptchaFormCode($form) ?? '') : '');
            $nullPatchedScalarNodes = $existingEntry['nullPatchedScalarNodes'] ?? [];

            if ($hasCaptchaNow || $capturedHoneypot !== '' || $hasAuxToken || $foundAuxKey || $wipedCaptchaNodes !== [] || $nullPatchedScalarNodes !== [] || ($existingEntry['hasSentinels'] ?? false) || ($hasCompoundChild && $keepProbeMemo) || $knownCleanTree) {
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
                    'firstFormCode' => $resolvedFirstCode,
                    'deferredStrip' => !$hasCaptchaNow && $foundAuxKey,
                    'spentTokens' => [],
                    'childErrors' => [],
                    'probedTypes' => $keepProbeMemo ? $probedTypes : [],
                    'probedObjects' => $keepProbeMemo ? $probedObjects : [],
                    'wipedCaptchaNodes' => $wipedCaptchaNodes,
                    'nullPatchedScalarNodes' => $nullPatchedScalarNodes,
                    'checkedFields' => [],
                    'hasSentinels' => $existingEntry['hasSentinels'] ?? false,
                    'cleanTreeAt256' => $knownCleanTree && !$hasCaptchaNow,
                    'hadForeignPreSubmit' => $existingEntry['hadForeignPreSubmit'] ?? false,
                ];
            } else {
                unset($map[$form]);
            }
        } elseif ($isSubmitRoot) {
            $existingEntry = self::rootStateMap()[$form] ?? null;
            if ($existingEntry !== null && $existingEntry['cleanTreeAt256'] && !$existingEntry['hadForeignPreSubmit']) {
                return;
            }
        } else {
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

        $trackDeleteEmptyGuards = null;
        $guardKeys = [];
        $shouldEnforceMissing = null;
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
                $trackDeleteEmptyGuards ??= !self::isResizableCollectionWithDelete($form)
                    && self::isResizableCollection($form)
                    && $form->getConfig()->hasOption('delete_empty')
                    && $form->getConfig()->getOption('delete_empty') !== false;
                if ($trackDeleteEmptyGuards) {
                    $guardKeys[] = (string) $name;
                }
            } elseif ($child->getConfig()->getCompound() && self::hasEnabledCaptchaDescendant($child, true)) {
                $shouldEnforceMissing ??= self::isClearMissingFalse($form) && !self::isClearSubmissionFlowClick($submitRoot);
                if (!$shouldEnforceMissing) {
                    break;
                }
                $isResizableWithDelete = self::isResizableCollectionWithDelete($child);
                if (!$isResizableWithDelete) {
                    self::recordSynthesizedEmptyCompound($child);
                }
                $data = $isArray ? $data : [];
                $isArray = true;
                $data[$name] = $isResizableWithDelete ? null : [];
                $patched = true;
                $trackDeleteEmptyGuards ??= !self::isResizableCollectionWithDelete($form)
                    && self::isResizableCollection($form)
                    && $form->getConfig()->hasOption('delete_empty')
                    && $form->getConfig()->getOption('delete_empty') !== false;
                if ($trackDeleteEmptyGuards) {
                    $guardKeys[] = (string) $name;
                }
            }
        }
        if ($guardKeys !== []) {
            self::$deleteEmptyGuards ??= new \WeakMap();
            self::$deleteEmptyGuards[$form] = array_values(array_unique([
                ...(self::$deleteEmptyGuards[$form] ?? []),
                ...$guardKeys,
            ]));
        }

        if ($patched) {
            $event->setData($data);
        }
    }

    private function onPostSubmitEarly(FormEvent $event): void
    {
        $form = $event->getForm();
        if (!$form->isSubmitted() || $form->isDisabled() || !self::isSubmitRoot($form)) {
            return;
        }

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
            || $state['nullPatchedScalarNodes'] !== []
            || $state['checkedFields'] !== []
        )) || self::hasEnabledCaptchaDescendant($form, false);
        if (!$hasCaptcha) {
            unset($map[$form]);

            return;
        }

        if ($state !== null && $state['deferredStrip']) {
            self::stripDeferredExtraData($form, [$this->tokenField, 'cf-turnstile-response', $this->honeypotField]);
        }

        if ($state !== null && $state['checkedFields'] !== []) {
            $currentRequest = $this->requestStack?->getCurrentRequest();
            $mainRequest = $this->requestStack?->getMainRequest();
            if ($currentRequest !== null || $mainRequest !== null) {
                foreach ($state['checkedFields'] as $checkedEntry) {
                    $checkedForm = $checkedEntry['form']->get();
                    if ($checkedForm !== null) {
                        $newKey = CaptchaType::checkedKey($checkedForm, $checkedEntry['code']);
                        if ($newKey !== $checkedEntry['key']) {
                            CaptchaType::recordCheckedKeyOnRequests($newKey, $currentRequest, $mainRequest);
                        }
                    }
                }
            }
        }

        if (
            LiveComponentRenderSubscriber::isRenderOnlySubmit($this->requestStack?->getCurrentRequest())
            || self::isClearSubmissionFlowClick($form)
        ) {
            self::clearRootProbeCache($form);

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

        self::enforceUnhandledRootHoneypot($form, $state, $this->requestStack, $this->captchaVerifier, $this->honeypotField, $this->rawTokenField, $this->rawHoneypotField);
        if (self::$requestFieldsCache !== null) {
            unset(self::$requestFieldsCache[$form]);
        }

        $settings = null;
        $settingsLoaded = false;
        self::enforceUnsubmittedEnabledCaptchaDescendants($form, $form, $this->captchaVerifier, $settings, $settingsLoaded);
        if ($state !== null && $state['nullPatchedScalarNodes'] !== []) {
            self::enforceNullPatchedScalarCollections($form, $state['nullPatchedScalarNodes'], $this->captchaVerifier, $settings, $settingsLoaded);
        }
        self::enforceSkippedUnsynchronizedCaptchaSubforms($form, $this->captchaVerifier);
    }

    private function onPostSubmitLate(FormEvent $event): void
    {
        $form = $event->getForm();
        if (!$form->isSubmitted() || $form->isDisabled() || !self::isSubmitRoot($form)) {
            return;
        }

        try {
            if (
                LiveComponentRenderSubscriber::isRenderOnlySubmit($this->requestStack?->getCurrentRequest())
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

            $unsyncMemo = [];
            self::enforceUnsynchronizedCaptchaBranches($form, $form, $unsyncMemo, $this->captchaVerifier);
        } finally {
            self::clearRootProbeCache($form);
        }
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
     *     firstFormCode: string,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     nullPatchedScalarNodes: array<int, array{node: \WeakReference<FormInterface>, codes: list<string>}>,
     *     checkedFields: list<array{form: \WeakReference<FormInterface>, code: string, key: string}>,
     *     hasSentinels: bool,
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
                    ? [$currentRequest->query, $currentRequest->request]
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
        $resolvedFormCode = self::resolveFirstCaptchaFormCode($form)
            ?? (($state !== null && $state['firstFormCode'] !== '') ? $state['firstFormCode'] : 'default');
        $startedAtNs = hrtime(true);
        $loaded = $captchaVerifier->loadSettingsForVerification($resolvedFormCode, $startedAtNs);
        if (is_string($loaded)) {
            self::addErrorToSubmitRoot($form, new FormError($loaded));

            return;
        }
        if ($loaded->honeypotEnabled) {
            $message = $captchaVerifier->verifyWithSettings($loaded, '', $resolvedFormCode, null, $effectiveHoneypot, $startedAtNs);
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

    /**
     * @internal
     */
    public static function recordCheckedCaptchaField(FormInterface $rootForm, FormInterface $captchaForm, string $formCode, string $checkedKey): void
    {
        $map = self::rootStateMap();
        $entry = $map[$rootForm] ?? self::defaultRootStateEntry();
        $entry['checkedFields'][] = [
            'form' => \WeakReference::create($captchaForm),
            'code' => $formCode,
            'key' => $checkedKey,
        ];
        $map[$rootForm] = $entry;
    }

    private static function isSubmitRoot(FormInterface $form): bool
    {
        $parent = $form->getParent();
        if ($parent === null) {
            return true;
        }

        foreach ([16, self::BACKTRACE_DEPTH, 0] as $limit) {
            $frames = debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT | \DEBUG_BACKTRACE_IGNORE_ARGS, $limit);
            foreach ($frames as $frame) {
                if (($frame['object'] ?? null) === $parent && $frame['function'] === 'submit') {
                    return false;
                }
            }
            if ($limit === 0 || count($frames) < $limit) {
                break;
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
        foreach ([32, self::BACKTRACE_DEPTH, 0] as $limit) {
            $frames = debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT | \DEBUG_BACKTRACE_IGNORE_ARGS, $limit);
            $submitting = [];
            foreach ($frames as $frame) {
                $obj = $frame['object'] ?? null;
                if ($obj instanceof FormInterface && $frame['function'] === 'submit') {
                    $submitting[spl_object_id($obj)] = true;
                }
            }
            if ($limit === 0 || count($frames) < $limit) {
                break;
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

    private static function pushRawFormError(Form $form, FormError $error): bool
    {
        try {
            self::$formErrorsProp ??= new \ReflectionProperty(Form::class, 'errors');
            $errors = self::$formErrorsProp->getValue($form);
            if (!is_array($errors)) {
                return false;
            }
            $errors[] = $error;
            self::$formErrorsProp->setValue($form, $errors);

            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    private static function removeRawFormError(Form $form, FormError $error): void
    {
        try {
            self::$formErrorsProp ??= new \ReflectionProperty(Form::class, 'errors');
            $errors = self::$formErrorsProp->getValue($form);
            if (is_array($errors)) {
                self::$formErrorsProp->setValue($form, array_values(array_filter($errors, static fn (mixed $candidate): bool => $candidate !== $error)));
            }
        } catch (\Throwable) {
        }
    }

    private static function addErrorToSubmitRoot(FormInterface $submitRoot, FormError $error): void
    {
        if ($submitRoot->getParent() === null || !$submitRoot->getConfig()->getErrorBubbling()) {
            $submitRoot->addError($error);

            return;
        }

        if ($submitRoot instanceof Form) {
            try {
                $prop = self::$formErrorsProp ??= new \ReflectionProperty(Form::class, 'errors');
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
        foreach ([24, self::BACKTRACE_DEPTH, 0] as $limit) {
            $frames = debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT, $limit);
            foreach ($frames as $frame) {
                if (($frame['object'] ?? null) === $form && $frame['function'] === 'submit') {
                    $args = $frame['args'] ?? [];

                    return array_key_exists(1, $args) && $args[1] === false;
                }
            }
            if ($limit === 0 || count($frames) < $limit) {
                break;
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
                $error = new FormError($message);
                $error->setOrigin($childForm);
                self::addErrorToSubmitRoot($rootForm, $error);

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
     *     firstFormCode: string,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     nullPatchedScalarNodes: array<int, array{node: \WeakReference<FormInterface>, codes: list<string>}>,
     *     checkedFields: list<array{form: \WeakReference<FormInterface>, code: string, key: string}>,
     *     hasSentinels: bool,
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
            'firstFormCode' => '',
            'deferredStrip' => false,
            'spentTokens' => [],
            'childErrors' => [],
            'probedTypes' => [],
            'probedObjects' => [],
            'wipedCaptchaNodes' => [],
            'nullPatchedScalarNodes' => [],
            'checkedFields' => [],
            'hasSentinels' => false,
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
     *     firstFormCode: string,
     *     deferredStrip: bool,
     *     spentTokens: array<string, true>,
     *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
     *     probedTypes: array<string, int>,
     *     probedObjects: array<int, object>,
     *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
     *     nullPatchedScalarNodes: array<int, array{node: \WeakReference<FormInterface>, codes: list<string>}>,
     *     checkedFields: list<array{form: \WeakReference<FormInterface>, code: string, key: string}>,
     *     hasSentinels: bool,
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
             *     firstFormCode: string,
             *     deferredStrip: bool,
             *     spentTokens: array<string, true>,
             *     childErrors: list<array{holder: \WeakReference<FormInterface>, message: string}>,
             *     probedTypes: array<string, int>,
             *     probedObjects: array<int, object>,
             *     wipedCaptchaNodes: array<int, \WeakReference<FormInterface>>,
             *     nullPatchedScalarNodes: array<int, array{node: \WeakReference<FormInterface>, codes: list<string>}>,
             *     checkedFields: list<array{form: \WeakReference<FormInterface>, code: string, key: string}>,
             *     hasSentinels: bool,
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

    /**
     * @param array<int, \WeakReference<FormInterface>> $cleanNodes
     */
    private static function hasForeignPreSubmitListenerInTree(FormInterface $form, array &$cleanNodes = []): bool
    {
        $cleanNodes[spl_object_id($form)] = \WeakReference::create($form);
        if ($form->isDisabled()) {
            return false;
        }
        if (self::hasForeignPreSubmitListener($form)) {
            return true;
        }
        foreach ($form->all() as $child) {
            if (self::hasForeignPreSubmitListenerInTree($child, $cleanNodes)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<int, \WeakReference<FormInterface>> $snapshot
     */
    private static function isSubtreeUnchanged(FormInterface $form, array $snapshot): bool
    {
        $ref = $snapshot[spl_object_id($form)] ?? null;
        if ($ref === null || $ref->get() !== $form) {
            return false;
        }
        foreach ($form->all() as $child) {
            if (!self::isSubtreeUnchanged($child, $snapshot)) {
                return false;
            }
        }

        return true;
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
                && (
                    $listener[0]::class === TrimListener::class
                    || $listener[0]::class === 'Symfony\\Component\\Form\\Extension\\Csrf\\EventListener\\CsrfValidationListener'
                )
            ) {
                continue;
            }
            if ($listener instanceof \Closure && self::isSafeCorePreSubmitClosure($listener, $form)) {
                continue;
            }

            return true;
        }

        return false;
    }

    private static function isSafeCorePreSubmitClosure(\Closure $closure, FormInterface $form): bool
    {
        self::$safeCoreClosureScopes ??= new \WeakMap();
        if (isset(self::$safeCoreClosureScopes[$closure])) {
            $scopeClass = self::$safeCoreClosureScopes[$closure];
        } else {
            try {
                $scopeClass = (new \ReflectionFunction($closure))->getClosureScopeClass()?->getName() ?? '';
            } catch (\Throwable) {
                $scopeClass = '';
            }
            self::$safeCoreClosureScopes[$closure] = $scopeClass;
        }

        if ($scopeClass === '' || !isset(self::SAFE_CORE_PRE_SUBMIT_SCOPES[$scopeClass])) {
            return false;
        }

        // ChoiceType and FileType invoke custom empty_data closures inside PRE_SUBMIT; default non-closure values are side-effect free.
        if (
            (
                $scopeClass === 'Symfony\\Component\\Form\\Extension\\Core\\Type\\ChoiceType'
                || $scopeClass === 'Symfony\\Component\\Form\\Extension\\Core\\Type\\FileType'
            )
            && $form->getConfig()->getEmptyData() instanceof \Closure
        ) {
            return false;
        }

        return true;
    }

    private static function preserveEntrySentinel(): object
    {
        return self::$preserveSentinel ??= new \stdClass();
    }

    private static function isResizableCollection(FormInterface $child): bool
    {
        for ($type = $child->getConfig()->getType(); $type !== null; $type = $type->getParent()) {
            $inner = $type->getInnerType();
            if ($inner instanceof CollectionType || is_a($inner, 'Symfony\\Component\\Form\\Extension\\Core\\Type\\PolymorphicCollectionType')) {
                return true;
            }
        }

        return false;
    }

    private static function isResizableCollectionWithDelete(FormInterface $child): bool
    {
        $config = $child->getConfig();
        if (!$config->hasOption('allow_delete') || $config->getOption('allow_delete') !== true) {
            return false;
        }

        return self::isResizableCollection($child);
    }

    /**
     * @param list<int|string> $nullEntryKeys
     *
     * @return array<int|string, mixed>
     */
    private static function missingCompoundPlaceholder(
        FormInterface $child,
        bool &$emittedSentinel = false,
        array &$nullEntryKeys = [],
    ): array {
        $placeholder = [];
        foreach ($child->all() as $entryKey => $entryChild) {
            $isCaptcha = !$entryChild->isDisabled() && self::isCaptchaForm($entryChild);
            $requiresCaptcha = $isCaptcha
                || (!$entryChild->isDisabled() && $entryChild->getConfig()->getCompound() && self::hasEnabledCaptchaDescendant($entryChild, false));

            if (!$requiresCaptcha) {
                $placeholder[$entryKey] = self::preserveEntrySentinel();
                $emittedSentinel = true;
                continue;
            }
            if ($entryChild->getConfig()->getCompound()) {
                if (self::isResizableCollectionWithDelete($entryChild)) {
                    $placeholder[$entryKey] = null;
                    $nullEntryKeys[] = $entryKey;
                } else {
                    self::recordSynthesizedEmptyCompound($entryChild);
                    $placeholder[$entryKey] = [];
                }
            } else {
                $placeholder[$entryKey] = '';
            }
        }

        return $placeholder;
    }

    private static function enforceSkippedUnsynchronizedCaptchaSubforms(FormInterface $submitRoot, ?CaptchaVerifier $captchaVerifier = null): void
    {
        if (!$submitRoot->getConfig()->hasOption('constraints')) {
            return;
        }
        $unsyncMemo = [];
        if (!$submitRoot->isRoot()) {
            self::enforceUnsynchronizedCaptchaBranches($submitRoot, $submitRoot, $unsyncMemo, $captchaVerifier);

            return;
        }
        if (!$submitRoot->isSynchronized()) {
            return;
        }

        self::enforceSkippedUnsynchronizedCaptchaInSynchronizedNode($submitRoot, $submitRoot, $unsyncMemo, false, $captchaVerifier);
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

    private static function clearRootProbeCache(FormInterface $root): void
    {
        if (self::$requestFieldsCache !== null) {
            unset(self::$requestFieldsCache[$root]);
        }
        if (self::$cleanRootSnapshots !== null) {
            unset(self::$cleanRootSnapshots[$root]);
        }
        self::$synthesizedEmptyCompounds = null;
        self::$restoredSynthesizedEmptyCompounds = null;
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

    /**
     * @param array<int, bool> $unsyncMemo
     */
    private static function isUnsynchronizedCaptchaNode(FormInterface $node, FormInterface $submitRoot, array &$unsyncMemo): bool
    {
        $nodeId = spl_object_id($node);
        if (array_key_exists($nodeId, $unsyncMemo)) {
            return $unsyncMemo[$nodeId];
        }

        $map = self::rootStateMap();
        $rootEntry = $map[$submitRoot] ?? null;
        $wipedNodes = $rootEntry['wipedCaptchaNodes'] ?? [];
        $ref = $wipedNodes[$nodeId] ?? null;
        if ($ref !== null && $ref->get() === $node) {
            $unsyncMemo[$nodeId] = true;

            return true;
        }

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
        $found = self::scanCaptchaDescendants(
            $node,
            true,
            $probedTypes,
            $hitDepthLimit,
            0,
            $probedObjects,
            $activeKeys,
            $cycleDeps,
            $probedCycleDeps,
            $activeTypeCounts,
            $probeCount,
            $hitProbeBudget,
            $hitTypeLimit,
        );
        if (!$hitProbeBudget && !$hitTypeLimit && $rootEntry !== null && ($probedTypes !== $rootEntry['probedTypes'] || $probedObjects !== $rootEntry['probedObjects'])) {
            $rootEntry['probedTypes'] = $probedTypes;
            $rootEntry['probedObjects'] = $probedObjects;
            $map[$submitRoot] = $rootEntry;
        }

        $unsyncMemo[$nodeId] = $found;

        return $found;
    }

    /**
     * @param array<int, bool> $unsyncMemo
     */
    private static function enforceSkippedUnsynchronizedCaptchaInSynchronizedNode(
        FormInterface $node,
        FormInterface $submitRoot,
        array &$unsyncMemo,
        bool $inheritedEmptyGroups = false,
        ?CaptchaVerifier $captchaVerifier = null,
    ): void {
        if (!self::hasUnsynchronizedCaptchaBranch($node, $submitRoot, $unsyncMemo)) {
            return;
        }

        $mode = self::classifyEffectiveValidationGroups($node, $inheritedEmptyGroups);
        if ($mode === 'skip_children') {
            self::enforceUnsynchronizedCaptchaBranches($node, $submitRoot, $unsyncMemo, $captchaVerifier);

            return;
        }

        $childInheritsEmpty = $mode === 'skip_grandchildren';
        foreach ($node->all() as $child) {
            if ($child->isDisabled() || !$child->getConfig()->getCompound()) {
                continue;
            }
            if (!$child->isSynchronized()) {
                if ($childInheritsEmpty) {
                    self::enforceUnsynchronizedCaptchaBranches($child, $submitRoot, $unsyncMemo, $captchaVerifier);
                }
                continue;
            }
            self::enforceSkippedUnsynchronizedCaptchaInSynchronizedNode($child, $submitRoot, $unsyncMemo, $childInheritsEmpty, $captchaVerifier);
        }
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

    /**
     * @param array<int, bool> $unsyncMemo
     */
    private static function hasUnsynchronizedCaptchaBranch(FormInterface $form, FormInterface $submitRoot, array &$unsyncMemo): bool
    {
        if ($form->isDisabled()) {
            return false;
        }
        if (!$form->isSynchronized() && self::isUnsynchronizedCaptchaNode($form, $submitRoot, $unsyncMemo)) {
            return true;
        }
        foreach ($form->all() as $child) {
            if ($child->getConfig()->getCompound() && self::hasUnsynchronizedCaptchaBranch($child, $submitRoot, $unsyncMemo)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<int, bool> $unsyncMemo
     */
    private static function enforceUnsynchronizedCaptchaBranches(
        FormInterface $form,
        FormInterface $submitRoot,
        array &$unsyncMemo,
        ?CaptchaVerifier $captchaVerifier = null,
    ): void {
        if ($form->isDisabled()) {
            return;
        }
        if (!$form->isSynchronized() && self::isUnsynchronizedCaptchaNode($form, $submitRoot, $unsyncMemo)) {
            self::attachBranchSubmissionError($submitRoot, $form, $captchaVerifier);

            return;
        }
        foreach ($form->all() as $child) {
            if ($child->getConfig()->getCompound()) {
                self::enforceUnsynchronizedCaptchaBranches($child, $submitRoot, $unsyncMemo, $captchaVerifier);
            }
        }
    }

    private static function attachBranchSubmissionError(
        FormInterface $submitRoot,
        FormInterface $branch,
        ?CaptchaVerifier $captchaVerifier = null,
    ): void {
        if (self::hasErrorForBranch($submitRoot, $branch)) {
            return;
        }
        $message = $captchaVerifier !== null ? $captchaVerifier->getInvalidSubmissionMessage() : 'Invalid form submission.';
        $error = new FormError($message);
        $error->setOrigin($branch);
        if ($branch === $submitRoot) {
            self::addErrorToSubmitRoot($submitRoot, $error);

            return;
        }
        if (!self::recordChildError($submitRoot, $branch, $message)) {
            $branch->addError($error);
        }
    }

    private static function hasErrorForBranch(FormInterface $submitRoot, FormInterface $branch): bool
    {
        // Count only errors that belong to the branch itself or to a CaptchaType inside it, so unrelated sibling errors cannot mask a missing CAPTCHA error.
        foreach ($branch->getErrors(true) as $error) {
            $origin = self::extractErrorOrigin($error);
            if ($origin === null || $origin === $branch || self::isCaptchaForm($origin)) {
                return true;
            }
        }
        if ($branch === $submitRoot) {
            return false;
        }
        $cursor = $branch->getParent();
        while ($cursor !== null) {
            foreach ($cursor->getErrors(false) as $error) {
                $origin = self::extractErrorOrigin($error);
                if ($origin !== null && ($origin === $branch || (self::isCaptchaForm($origin) && self::isNodeInsideBranch($origin, $branch)))) {
                    return true;
                }
            }
            if ($cursor === $submitRoot) {
                break;
            }
            $cursor = $cursor->getParent();
        }

        return false;
    }

    private static function hasAnySubmittedChild(FormInterface $form): bool
    {
        foreach ($form->all() as $child) {
            if ($child->isSubmitted()) {
                return true;
            }
        }

        return false;
    }

    private static function extractErrorOrigin(mixed $error): ?FormInterface
    {
        return $error instanceof FormError ? $error->getOrigin() : null;
    }

    private static function isNodeInsideBranch(FormInterface $node, FormInterface $branch): bool
    {
        for ($cursor = $node; $cursor !== null; $cursor = $cursor->getParent()) {
            if ($cursor === $branch) {
                return true;
            }
        }

        return false;
    }

    private static function resolveFirstCaptchaFormCode(FormInterface $form): ?string
    {
        self::initializeInheritedChildren($form);
        foreach ($form->all() as $child) {
            if ($child->isDisabled()) {
                continue;
            }
            if (self::isCaptchaForm($child)) {
                $raw = $child->getConfig()->hasOption('form_code') ? $child->getConfig()->getOption('form_code') : 'default';
                $code = is_string($raw) ? trim($raw) : 'default';

                return preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $code) === 1 ? $code : null;
            }
            if ($child->getConfig()->getCompound()) {
                $found = self::resolveFirstCaptchaFormCode($child);
                if ($found !== null) {
                    return $found;
                }
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private static function collectCaptchaFormCodes(FormInterface $form): array
    {
        self::initializeInheritedChildren($form);
        $codes = [];
        foreach ($form->all() as $child) {
            if ($child->isDisabled()) {
                continue;
            }
            if (self::isCaptchaForm($child)) {
                $raw = $child->getConfig()->hasOption('form_code') ? $child->getConfig()->getOption('form_code') : 'default';
                $codes[] = is_string($raw) ? trim($raw) : 'default';
                continue;
            }
            if ($child->getConfig()->getCompound()) {
                foreach (self::collectCaptchaFormCodes($child) as $nestedCode) {
                    $codes[] = $nestedCode;
                }
            }
        }

        return $codes;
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
            $prop = self::$formExtraDataProp ??= new \ReflectionProperty(Form::class, 'extraData');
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
        foreach ([32, self::BACKTRACE_DEPTH, 0] as $limit) {
            $frames = debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS, $limit);
            foreach ($frames as $frame) {
                $class = $frame['class'] ?? null;
                if ($class !== null && $frame['function'] === 'handleRequest' && is_a($class, RequestHandlerInterface::class, true)) {
                    return true;
                }
            }
            if ($limit === 0 || count($frames) < $limit) {
                break;
            }
        }

        return false;
    }

    private static function enforceUnsubmittedEnabledCaptchaDescendants(
        FormInterface $form,
        FormInterface $submitRoot,
        ?CaptchaVerifier $captchaVerifier,
        ?CaptchaSettings &$settings = null,
        bool &$settingsLoaded = false,
    ): void {
        // Form::submit() skips the children loop only for scalar data on compound forms; when children ran, an unsynchronized form must still be inspected.
        if (!$form->isSynchronized() && !self::hasAnySubmittedChild($form)) {
            return;
        }
        self::initializeInheritedChildren($form);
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
                    if (!self::isFormCodeRequired($captchaVerifier, $formCode, $settings, $settingsLoaded)) {
                        continue;
                    }
                }
                self::attachBranchSubmissionError($submitRoot, $child, $captchaVerifier);
                continue;
            }
            if ($child->getConfig()->getCompound() && ($child->isSynchronized() || self::hasAnySubmittedChild($child))) {
                self::enforceUnsubmittedEnabledCaptchaDescendants($child, $submitRoot, $captchaVerifier, $settings, $settingsLoaded);
            }
        }
    }

    /**
     * @param array<int, array{node: \WeakReference<FormInterface>, codes: list<string>}> $scalarNodes
     */
    private static function enforceNullPatchedScalarCollections(
        FormInterface $submitRoot,
        array $scalarNodes,
        ?CaptchaVerifier $captchaVerifier,
        ?CaptchaSettings &$settings = null,
        bool &$settingsLoaded = false,
    ): void {
        foreach ($scalarNodes as $entry) {
            $node = $entry['node']->get();
            if ($node === null || $node->isDisabled() || !$node->isSynchronized()) {
                continue;
            }
            if (!self::isAttachedToRoot($node, $submitRoot)) {
                continue;
            }
            $requiresCaptcha = $entry['codes'] === [];
            foreach ($entry['codes'] as $code) {
                if ($captchaVerifier === null || self::isFormCodeRequired($captchaVerifier, $code, $settings, $settingsLoaded)) {
                    $requiresCaptcha = true;
                    break;
                }
            }
            if (!$requiresCaptcha || self::hasSubmittedCaptchaDescendant($node)) {
                continue;
            }
            self::attachBranchSubmissionError($submitRoot, $node, $captchaVerifier);
        }
    }

    private static function hasSubmittedCaptchaDescendant(FormInterface $form): bool
    {
        foreach ($form->all() as $child) {
            if ($child->isDisabled()) {
                continue;
            }
            if (self::isCaptchaForm($child)) {
                if ($child->isSubmitted()) {
                    return true;
                }
                continue;
            }
            if ($child->getConfig()->getCompound() && self::hasSubmittedCaptchaDescendant($child)) {
                return true;
            }
        }

        return false;
    }

    private static function isFormCodeRequired(
        CaptchaVerifier $captchaVerifier,
        string $formCode,
        ?CaptchaSettings &$settings,
        bool &$settingsLoaded,
    ): bool {
        if (!$settingsLoaded) {
            try {
                $settings = $captchaVerifier->getSettings();
                $settingsLoaded = true;
            } catch (\Throwable) {
                return true;
            }
        }
        if ($settings === null) {
            return true;
        }
        if ($formCode === '' || preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $formCode) !== 1) {
            return $settings->effectiveProvider() !== CaptchaProvider::DISABLED;
        }

        return $settings->isFormEnabled($formCode);
    }

    private static function recordSynthesizedEmptyCompound(FormInterface $form): void
    {
        if ($form->getConfig()->getInheritData() || self::isResizableCollection($form)) {
            return;
        }
        try {
            if (FormUtil::isEmpty($form->getViewData())) {
                self::$synthesizedEmptyCompounds ??= new \WeakMap();
                self::$synthesizedEmptyCompounds[$form] = ['norm' => $form->getNormData()];
            }
        } catch (\Throwable) {
        }
    }

    private static function onRestoreSynthesizedEmptySubmit(FormEvent $event): void
    {
        if (self::$synthesizedEmptyCompounds === null) {
            return;
        }
        $form = $event->getForm();
        if (!isset(self::$synthesizedEmptyCompounds[$form])) {
            return;
        }
        $saved = self::$synthesizedEmptyCompounds[$form];
        unset(self::$synthesizedEmptyCompounds[$form]);
        foreach ($form->all() as $child) {
            if (!$child->isSubmitted()) {
                continue;
            }
            if (
                !self::isCaptchaForm($child)
                && !(self::$restoredSynthesizedEmptyCompounds !== null && isset(self::$restoredSynthesizedEmptyCompounds[$child]))
            ) {
                return;
            }
        }
        $event->setData($saved['norm']);
        self::$restoredSynthesizedEmptyCompounds ??= new \WeakMap();
        self::$restoredSynthesizedEmptyCompounds[$form] = true;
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

    private static function initializeInheritedChildren(FormInterface $form): void
    {
        $isInheritData = $form->getConfig()->getInheritData();
        foreach ($form->all() as $child) {
            if ($isInheritData) {
                self::ensureChildInitialized($child);
                continue;
            }
            if (!$child instanceof Form || $child->isDisabled() || $child->getConfig()->getInheritData()) {
                continue;
            }
            $childConfig = $child->getConfig();
            $dispatcher = $childConfig->getEventDispatcher();
            if (
                $childConfig->getCompound()
                || $dispatcher->hasListeners(FormEvents::PRE_SET_DATA)
                || $dispatcher->hasListeners(FormEvents::POST_SET_DATA)
            ) {
                self::ensureChildInitialized($child);
            }
        }
    }

    /**
     * Form::add() skips mapDataToForms() for children of inherit_data forms, and data_locked / custom DataMapper
     * sub-forms leave defaultDataSet=false until getViewData()/submit(), so run pending *_SET_DATA listeners now.
     */
    private static function ensureChildInitialized(FormInterface $child): void
    {
        if (!$child instanceof Form || $child->isDisabled() || $child->getConfig()->getInheritData()) {
            return;
        }
        try {
            if (self::readDefaultDataSet($child)) {
                return;
            }
        } catch (\Throwable) {
            return;
        }

        $directParent = $child->getParent();
        if ($directParent !== null && $directParent->getConfig()->getInheritData()) {
            $owner = $directParent;
            while ($owner !== null && $owner->getConfig()->getInheritData()) {
                $owner = $owner->getParent();
            }
            if ($owner !== null) {
                $ownerInitialized = true;
                if ($owner instanceof Form) {
                    try {
                        $ownerInitialized = self::readDefaultDataSet($owner);
                    } catch (\Throwable) {
                        $ownerInitialized = false;
                    }
                }
                $mapper = $ownerInitialized ? $owner->getConfig()->getDataMapper() : null;
                if ($mapper !== null) {
                    try {
                        $mapper->mapDataToForms(
                            $owner->getViewData(),
                            new \RecursiveIteratorIterator(new InheritDataAwareIterator(new \ArrayIterator([$child->getName() => $child]))),
                        );
                    } catch (\Throwable) {
                    }
                }
            }
        }

        try {
            if (!self::readDefaultDataSet($child)) {
                $child->getViewData();
            }
        } catch (\Throwable) {
        }
    }

    /**
     * @phpstan-impure
     */
    private static function readDefaultDataSet(Form $form): bool
    {
        self::$formDefaultDataSetProp ??= new \ReflectionProperty(Form::class, 'defaultDataSet');

        return self::$formDefaultDataSetProp->getValue($form) === true;
    }

    private static function isPrototypeInitialized(FormInterface $prototype): bool
    {
        if (!$prototype instanceof Form) {
            return true;
        }

        try {
            return self::readDefaultDataSet($prototype);
        } catch (\Throwable) {
            return false;
        }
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
        self::initializeInheritedChildren($form);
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
            $prototypeInitialized = $prototype instanceof FormInterface && self::isPrototypeInitialized($prototype);
            if ($prototype instanceof FormInterface) {
                if (self::isCaptchaOrHasDescendant($prototype, true, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                    return true;
                }
            }
            if ($config->hasOption('entry_type')) {
                $entryOptions = $config->hasOption('entry_options') && is_array($config->getOption('entry_options'))
                    ? $config->getOption('entry_options')
                    : [];
                if ($prototype instanceof FormInterface && $config->hasOption('prototype_options') && is_array($config->getOption('prototype_options'))) {
                    $entryOptions = array_replace($entryOptions, $config->getOption('prototype_options'));
                }
                // CollectionType::buildForm() injects the collection's `required` and `__name__label__` into $prototype, whereas ResizeFormListener does not.
                $prototypeOptionsDiverge = $prototype instanceof FormInterface && (
                    (!array_key_exists('required', $entryOptions) && $config->hasOption('required') && $config->getOption('required') !== true)
                    || !array_key_exists('label', $entryOptions)
                );
                if (
                    !$prototypeInitialized
                    || $prototypeOptionsDiverge
                    || ($config->hasOption('prototype_data') && $config->getOption('prototype_data') !== null)
                ) {
                    if (self::entryTypeHasEnabledCaptcha($config, $config->getOption('entry_type'), $entryOptions, $probedTypes, $hitDepthLimit, $probeDepth, $probedObjects, $activeKeys, $cycleDeps, $probedCycleDeps, $activeTypeCounts, $probeCount, $hitProbeBudget, $hitTypeLimit)) {
                        return true;
                    }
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
                    $collectionNonDefaultRequired = $config->hasOption('required') && $config->getOption('required') !== true;
                    foreach ($entryTypes as $key => $entryType) {
                        $perEntryOpts = is_array($entryOptionsMap[$key] ?? null) ? $entryOptionsMap[$key] : [];
                        if ($hasPrototypes && is_array($prototypeOptionsMap[$key] ?? null)) {
                            $perEntryOpts = array_replace($perEntryOpts, $prototypeOptionsMap[$key]);
                        }
                        $protoForKey = $hasPrototypes ? ($prototypes[$key] ?? null) : null;
                        $protoDiverges = ($collectionNonDefaultRequired && !array_key_exists('required', $perEntryOpts))
                            || !array_key_exists('label', $perEntryOpts);
                        if ($protoForKey instanceof FormInterface && self::isPrototypeInitialized($protoForKey) && !$protoDiverges && ($prototypeDataMap[$key] ?? null) === null) {
                            continue;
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
        $initOptions = $resolvedOptions;
        unset($initOptions['auto_initialize']);
        try {
            return $factory->createNamedBuilder('__name__', $entryType, null, $initOptions)
                ->setAutoInitialize(true)
                ->getForm();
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
            return $factory->createNamedBuilder('__name__', $entryType)
                ->setAutoInitialize(true)
                ->getForm();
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
