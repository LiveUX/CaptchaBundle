<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form\Extension;

use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\Form\AbstractTypeExtension;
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
     * }>
     */
    private static ?\WeakMap $capturedRootState = null;
    private static ?object $preserveSentinel = null;

    private readonly ServerParams $serverParams;
    private readonly ?RequestStack $requestStack;
    private readonly string $tokenField;
    private readonly string $honeypotField;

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
        $this->tokenField = $cleanToken !== '' ? $cleanToken : '_captcha_token';
        $this->honeypotField = $cleanHoneypot !== '' ? $cleanHoneypot : '_hp_website';
    }

    public static function getExtendedTypes(): iterable
    {
        return [FormType::class];
    }

    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        if (!($options['compound'] ?? false)) {
            return;
        }

        $serverParams = $this->serverParams;
        $tokenField = $this->tokenField;
        $honeypotField = $this->honeypotField;

        // Record initial CaptchaType presence before priority-0 user PRE_SUBMIT listeners run (e.g. a draft button removing CaptchaType).
        $builder->addEventListener(FormEvents::PRE_SUBMIT, static function (FormEvent $event): void {
            $form = $event->getForm();
            if (!$form->isRoot()) {
                return;
            }
            $map = self::rootStateMap();
            unset($map[$form]);
            if (self::hasEnabledCaptchaDescendant($form, true)) {
                $entry = self::defaultRootStateEntry();
                $entry['hadCaptchaAtPreSubmit'] = true;
                $map[$form] = $entry;
            }
        }, 256);

        // Run at priority -256 so dynamic CaptchaType fields added by user PRE_SUBMIT listeners (priority 0) are also enforced on PATCH.
        $builder->addEventListener(FormEvents::PRE_SUBMIT, static function (FormEvent $event) use ($serverParams, $tokenField, $honeypotField): void {
            $form = $event->getForm();
            $data = $event->getData();
            if (
                $data === null
                && $form->isRoot()
                && !in_array(strtoupper($form->getConfig()->getMethod()), ['GET', 'HEAD', 'TRACE'], true)
                && $serverParams->hasPostMaxSizeBeenExceeded()
                && self::isInvokedByRequestHandler()
            ) {
                return;
            }

            if ($data !== null && !is_array($data)) {
                return;
            }

            $isArray = is_array($data);
            $patched = false;

            if ($isArray && !$form->isRoot() && self::$preserveSentinel !== null) {
                $sentinel = self::$preserveSentinel;
                foreach ($data as $key => $val) {
                    if ($val === $sentinel) {
                        unset($data[$key]);
                        $patched = true;
                    }
                }
            }

            if ($isArray && $form->isRoot()) {
                $existingEntry = self::rootStateMap()[$form] ?? null;
                $hadInitially = $existingEntry !== null && $existingEntry['hadCaptchaAtPreSubmit'];
                $hasCaptchaNow = $hadInitially || self::hasEnabledCaptchaDescendant($form, true);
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
                    $primaryAux = $rawToken === null ? '' : (is_string($rawToken) ? trim($rawToken) : '__non_string_token__');
                    if ($hasCaptchaNow) {
                        unset($data[$tokenField]);
                        $patched = true;
                    }
                }
                if ($tokenField !== 'cf-turnstile-response' && !$form->has('cf-turnstile-response') && array_key_exists('cf-turnstile-response', $data)) {
                    $rawTurnstile = $data['cf-turnstile-response'];
                    $hasTurnstileAux = true;
                    $foundAuxKey = true;
                    $turnstileAux = is_string($rawTurnstile) ? trim($rawTurnstile) : '';
                    if ($hasCaptchaNow) {
                        unset($data['cf-turnstile-response']);
                        $patched = true;
                    }
                }
                if (!$form->has($honeypotField) && array_key_exists($honeypotField, $data)) {
                    $rawHoneypot = $data[$honeypotField];
                    $foundAuxKey = true;
                    if ($rawHoneypot !== null && $rawHoneypot !== '') {
                        $capturedHoneypot = is_string($rawHoneypot) ? $rawHoneypot : '__non_string_honeypot__';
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

                if ($hasCaptchaNow || $capturedHoneypot !== '' || $hasAuxToken || $foundAuxKey) {
                    self::rootStateMap()[$form] = [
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
                    ];
                }
            }

            if (!self::isClearMissingFalse($form) || self::isClearSubmissionFlowClick($form->getRoot())) {
                if ($patched) {
                    $event->setData($data);
                }

                return;
            }

            foreach ($form->all() as $name => $child) {
                if ($child->isDisabled() || ($isArray && array_key_exists($name, $data))) {
                    continue;
                }

                if (self::isCaptchaForm($child)) {
                    $data = $isArray ? $data : [];
                    $isArray = true;
                    $data[$name] = '';
                    $patched = true;
                } elseif ($child->getConfig()->getCompound() && self::hasEnabledCaptchaDescendant($child)) {
                    $data = $isArray ? $data : [];
                    $isArray = true;
                    $data[$name] = self::missingCompoundPlaceholder($child);
                    $patched = true;
                }
            }

            if ($patched) {
                $event->setData($data);
            }
        }, -256);

        // Run before ValidationListener (priority 0) and POST_VALIDATE so deferred extraData cleanup and orphan honeypot errors
        // take effect before FormValidator and PasswordHasherListener inspect root form validity.
        $requestStack = $this->requestStack;
        $captchaVerifier = $this->captchaVerifier;
        $builder->addEventListener(FormEvents::POST_SUBMIT, static function (FormEvent $event) use ($requestStack, $captchaVerifier, $tokenField, $honeypotField): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled() || !$form->isRoot()) {
                return;
            }

            $state = self::rootStateMap()[$form] ?? null;
            $hasCaptcha = ($state !== null && (
                $state['hadCaptchaAtPreSubmit']
                || $state['hadCaptchaMounted']
                || $state['honeypotHandled']
                || $state['auxTokenConsumed']
                || $state['spentTokens'] !== []
                || $state['childErrors'] !== []
            )) || self::hasEnabledCaptchaDescendant($form, false);
            if (!$hasCaptcha) {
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

            if ($state !== null) {
                foreach ($state['childErrors'] as $recorded) {
                    $holderForm = $recorded['holder']->get();
                    if ($holderForm === null || !self::isAttachedToRoot($holderForm, $form)) {
                        $form->addError(new FormError($recorded['message']));
                    }
                }
            }

            self::enforceUnhandledRootHoneypot($form, $state, $requestStack, $captchaVerifier, $tokenField, $honeypotField);

            if (count($form->getErrors(true)) === 0 && self::hasSkippedUnsynchronizedCaptchaSubform($form)) {
                $form->addError(new FormError('Invalid form submission.'));
            }
        }, 64);

        // Run after ValidationListener (0) and TransformationFailureListener (-1024) so validation_groups=false forms with ValidatorExtension
        // still fail closed on scalar-to-compound submissions without duplicating translated transformation errors.
        $builder->addEventListener(FormEvents::POST_SUBMIT, static function (FormEvent $event) use ($requestStack): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled() || !$form->isRoot()) {
                return;
            }

            if (
                LiveComponentRenderSubscriber::isRenderOnlySubmit($requestStack?->getCurrentRequest())
                || self::isClearSubmissionFlowClick($form)
            ) {
                return;
            }

            if (count($form->getErrors(true)) === 0 && self::hasUnsynchronizedCaptchaBranch($form)) {
                $form->addError(new FormError('Invalid form submission.'));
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
     * } $state
     */
    private static function enforceUnhandledRootHoneypot(
        FormInterface $form,
        ?array $state,
        ?RequestStack $requestStack,
        ?CaptchaVerifier $captchaVerifier,
        string $tokenField,
        string $honeypotField,
    ): void {
        if (!$form->isSynchronized() || ($state !== null && $state['honeypotHandled'])) {
            return;
        }

        $currentRequest = $requestStack?->getCurrentRequest();
        $requestHoneypot = '';
        if ($currentRequest !== null) {
            if ($captchaVerifier !== null) {
                $requestHoneypot = $captchaVerifier->extractHoneypotValue($currentRequest, $honeypotField, $tokenField);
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
        $honeypotEnabled = true;
        if ($captchaVerifier !== null) {
            try {
                $honeypotEnabled = $captchaVerifier->getSettings()->honeypotEnabled;
            } catch (\Throwable) {
                $honeypotEnabled = true;
            }
        }
        if ($honeypotEnabled) {
            $message = $captchaVerifier !== null
                ? ($captchaVerifier->verify('', 'default', $currentRequest?->getClientIp(), $effectiveHoneypot) ?? 'Security verification failed. Please refresh the page and try again.')
                : 'Security verification failed. Please refresh the page and try again.';
            $form->addError(new FormError($message));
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
        if (isset($map[$rootForm])) {
            $entry = $map[$rootForm];
            $entry['hadCaptchaMounted'] = true;
            $map[$rootForm] = $entry;
        }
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
            && $button->isClearSubmission() === true;
    }

    private static function isClearMissingFalse(FormInterface $form): bool
    {
        foreach (debug_backtrace(\DEBUG_BACKTRACE_PROVIDE_OBJECT, 16) as $frame) {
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
    public static function recordChildError(FormInterface $rootForm, FormInterface $childForm, string $message): void
    {
        $holder = $childForm;
        while ($holder->getParent() !== null && $holder->getConfig()->getErrorBubbling()) {
            $holder = $holder->getParent();
        }
        if ($holder === $rootForm) {
            return;
        }
        $map = self::rootStateMap();
        $entry = $map[$rootForm] ?? self::defaultRootStateEntry();
        $entry['childErrors'][] = [
            'holder' => \WeakReference::create($holder),
            'message' => $message,
        ];
        $map[$rootForm] = $entry;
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
             * }> $map
             */
            $map = new \WeakMap();
            self::$capturedRootState = $map;
        }

        return self::$capturedRootState;
    }

    private static function preserveEntrySentinel(): object
    {
        return self::$preserveSentinel ??= new \stdClass();
    }

    /**
     * @return array<int|string, mixed>
     */
    private static function missingCompoundPlaceholder(FormInterface $child): array
    {
        $innerType = $child->getConfig()->getType()->getInnerType();
        if (!($innerType instanceof CollectionType || $child->getConfig()->hasOption('allow_delete'))) {
            return [];
        }

        $placeholder = [];
        $probedTypes = [];
        foreach ($child->all() as $entryKey => $entryChild) {
            if ($entryChild->isDisabled() || !self::isCaptchaOrHasDescendant($entryChild, false, $probedTypes)) {
                $placeholder[$entryKey] = self::preserveEntrySentinel();
                continue;
            }
            $placeholder[$entryKey] = $entryChild->getConfig()->getCompound()
                ? self::missingCompoundPlaceholder($entryChild)
                : '';
        }

        return $placeholder;
    }

    private static function hasSkippedUnsynchronizedCaptchaSubform(FormInterface $rootForm): bool
    {
        if (!$rootForm->getConfig()->hasOption('constraints') || !$rootForm->isSynchronized()) {
            return false;
        }

        return self::hasSkippedUnsynchronizedCaptchaInSynchronizedNode($rootForm);
    }

    private static function hasSkippedUnsynchronizedCaptchaInSynchronizedNode(FormInterface $node, bool $inheritedEmptyGroups = false): bool
    {
        if (!self::hasUnsynchronizedCaptchaBranch($node)) {
            return false;
        }

        $mode = self::classifyEffectiveValidationGroups($node, $inheritedEmptyGroups);
        if ($mode === 'skip_children') {
            return true;
        }

        $childInheritsEmpty = $mode === 'skip_grandchildren';
        foreach ($node->all() as $child) {
            if ($child->isDisabled() || !$child->getConfig()->getCompound() || !$child->isSynchronized()) {
                continue;
            }
            if (self::hasSkippedUnsynchronizedCaptchaInSynchronizedNode($child, $childInheritsEmpty)) {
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

        return $inheritedEmptyGroups ? 'skip_children' : 'descend';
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
                if (((array) $step) !== []) {
                    return 'descend';
                }
            }

            return 'skip_grandchildren';
        }

        return ((array) $groups) === [] ? 'skip_children' : 'descend';
    }

    private static function hasUnsynchronizedCaptchaBranch(FormInterface $form): bool
    {
        if ($form->isDisabled()) {
            return false;
        }
        if (!$form->isSynchronized() && self::hasEnabledCaptchaDescendant($form, true)) {
            return true;
        }
        foreach ($form->all() as $child) {
            if ($child->getConfig()->getCompound() && self::hasUnsynchronizedCaptchaBranch($child)) {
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
        foreach (debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS, 24) as $frame) {
            $class = $frame['class'] ?? null;
            if ($class !== null && $frame['function'] === 'handleRequest' && is_a($class, RequestHandlerInterface::class, true)) {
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
     * @param array<string, int> $probedTypes
     */
    private static function isCaptchaOrHasDescendant(
        FormInterface $form,
        bool $includePrototypes,
        array &$probedTypes,
        bool &$hitDepthLimit = false,
        int $probeDepth = 0,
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

        return self::scanCaptchaDescendants($form, $includePrototypes, $probedTypes, $hitDepthLimit, $probeDepth);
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
     * @param array<string, int> $probedTypes
     */
    private static function scanCaptchaDescendants(
        FormInterface $form,
        bool $includePrototypes,
        array &$probedTypes,
        bool &$hitDepthLimit,
        int $probeDepth = 0,
    ): bool {
        foreach ($form->all() as $child) {
            if (self::isCaptchaOrHasDescendant($child, $includePrototypes, $probedTypes, $hitDepthLimit, $probeDepth)) {
                return true;
            }
        }

        if ($includePrototypes) {
            $config = $form->getConfig();
            $prototype = $config->getAttribute('prototype');
            if ($prototype instanceof FormInterface) {
                if (self::isCaptchaOrHasDescendant($prototype, true, $probedTypes, $hitDepthLimit, $probeDepth)) {
                    return true;
                }
            } elseif ($config->hasOption('entry_type')) {
                $entryOptions = $config->hasOption('entry_options') && is_array($config->getOption('entry_options'))
                    ? $config->getOption('entry_options')
                    : [];
                if (self::entryTypeHasEnabledCaptcha($config, $config->getOption('entry_type'), $entryOptions, $probedTypes, $hitDepthLimit, $probeDepth)) {
                    return true;
                }
            }

            $prototypes = $config->getAttribute('prototypes');
            if (is_array($prototypes)) {
                foreach ($prototypes as $proto) {
                    if ($proto instanceof FormInterface && self::isCaptchaOrHasDescendant($proto, true, $probedTypes, $hitDepthLimit, $probeDepth)) {
                        return true;
                    }
                }
            } elseif ($config->hasOption('entry_types')) {
                $entryTypes = $config->getOption('entry_types');
                if (is_array($entryTypes)) {
                    $entryOptionsMap = $config->hasOption('entry_options') && is_array($config->getOption('entry_options'))
                        ? $config->getOption('entry_options')
                        : [];
                    foreach ($entryTypes as $key => $entryType) {
                        $perEntryOpts = is_array($entryOptionsMap[$key] ?? null) ? $entryOptionsMap[$key] : [];
                        if (self::entryTypeHasEnabledCaptcha($config, $entryType, $perEntryOpts, $probedTypes, $hitDepthLimit, $probeDepth)) {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array<mixed>       $options
     * @param array<string, int> $probedTypes
     */
    private static function entryTypeHasEnabledCaptcha(
        FormConfigInterface $parentConfig,
        mixed $entryType,
        array $options,
        array &$probedTypes,
        bool &$hitDepthLimit,
        int $probeDepth = 0,
    ): bool {
        if (!is_string($entryType) || $entryType === '' || ($options['disabled'] ?? false) === true) {
            return false;
        }
        if ($probeDepth >= 16) {
            $hitDepthLimit = true;

            return false;
        }
        $probeKey = self::buildProbeSignature($entryType, $options);
        if (isset($probedTypes[$probeKey]) && $probedTypes[$probeKey] <= $probeDepth) {
            return false;
        }
        if (is_a($entryType, CaptchaType::class, true)) {
            return true;
        }
        if (
            str_starts_with($entryType, 'Symfony\\Component\\Form\\Extension\\Core\\Type\\')
            && !in_array($entryType, [
                FormType::class,
                CollectionType::class,
                'Symfony\\Component\\Form\\Extension\\Core\\Type\\PolymorphicCollectionType',
                'Symfony\\Component\\Form\\Extension\\Core\\Type\\RepeatedType',
            ], true)
        ) {
            return false;
        }
        if (!is_a($entryType, FormTypeInterface::class, true)) {
            return false;
        }

        $localHitLimit = false;
        $probedTypes[$probeKey] = 0;
        $factory = $parentConfig->getFormFactory();
        /** @var array<string, mixed> $resolvedOptions */
        $resolvedOptions = $options;
        $probe = self::createEntryProbeForm($factory, $entryType, $resolvedOptions);
        if ($probe === null) {
            return false;
        }

        if (self::isCaptchaOrHasDescendant($probe, true, $probedTypes, $localHitLimit, $probeDepth + 1)) {
            return true;
        }

        if ($localHitLimit) {
            $probedTypes[$probeKey] = $probeDepth;
            $hitDepthLimit = true;
        }

        return false;
    }

    /**
     * @param array<mixed> $options
     */
    private static function buildProbeSignature(string $entryType, array $options): string
    {
        if ($options === []) {
            return $entryType;
        }

        return $entryType . '|' . hash('sha256', serialize(self::extractScalarOptionTree($options, 0)));
    }

    /**
     * @param array<mixed> $options
     *
     * @return array<int|string, mixed>
     */
    private static function extractScalarOptionTree(array $options, int $depth): array
    {
        if ($depth > 8) {
            return [];
        }
        $out = [];
        foreach ($options as $key => $value) {
            if ($value === null || is_scalar($value)) {
                $out[$key] = $value;
            } elseif ($value instanceof \UnitEnum) {
                $out[$key] = $value::class . '::' . $value->name;
            } elseif (is_array($value)) {
                $out[$key] = self::extractScalarOptionTree($value, $depth + 1);
            } elseif (is_object($value)) {
                $out[$key] = $value::class . '#' . spl_object_id($value);
            } else {
                $out[$key] = get_debug_type($value);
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
