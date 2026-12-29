<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\Extension\CaptchaFormTypeExtension;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormEvent;
use Symfony\Component\Form\FormEvents;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\Form\FormView;
use Symfony\Component\HttpFoundation\Exception\ConflictingHeadersException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\OptionsResolver\Options;
use Symfony\Component\OptionsResolver\OptionsResolver;

/**
 * Drop-in Symfony FormType for Hybrid CAPTCHA + Honeypot verification.
 *
 * Example:
 *     $builder->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
 */
final class CaptchaType extends AbstractType
{
    /**
     * Request attribute listing the CAPTCHA fields whose token was checked (and so used up) in this request.
     * It is stored on the request, not on the form, because LiveComponent resetForm() builds a new form after a save.
     */
    private const string CHECKED_ATTRIBUTE = '_liveux_captcha_checked';
    private const string FALLBACK_CONSUMED_ATTRIBUTE = '_liveux_captcha_fallback_consumed';
    private const string SPENT_TOKENS_ATTRIBUTE = '_liveux_captcha_spent_tokens';

    private static bool $detectingLiveForm = false;

    private readonly ?string $tokenField;
    private readonly ?string $honeypotField;

    /**
     * @param ?\Traversable<mixed, mixed> $componentStack
     */
    public function __construct(
        private readonly CaptchaVerifier $captchaVerifier,
        private readonly RequestStack $requestStack,
        ?string $tokenField = null,
        ?string $honeypotField = null,
        private readonly ?\Traversable $componentStack = null,
    ) {
        $cleanToken = trim((string) $tokenField);
        $cleanHoneypot = trim((string) $honeypotField);
        $this->tokenField = $cleanToken !== '' ? $cleanToken : null;
        $this->honeypotField = $cleanHoneypot !== '' ? $cleanHoneypot : null;
    }

    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $formCode = is_string($options['form_code'] ?? null) ? trim($options['form_code']) : 'default';

        $builder->addEventListener(FormEvents::POST_SUBMIT, function (FormEvent $event) use ($formCode): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled()) {
                return;
            }

            $rootForm = CaptchaFormTypeExtension::resolveSubmitRoot($form);
            CaptchaFormTypeExtension::markCaptchaMountedOnRoot($rootForm);

            $request = $this->requestStack->getCurrentRequest();

            // LiveComponent submits the form to re-render it: on the default action and in submitFormOnRender() after other actions.
            // Verifying there would use up the single-use token before the LiveAction that saves the form runs.
            // Symfony FormFlow clear_submission buttons (Previous / Reset) also discard submitted fields without advancing the step.
            if (
                LiveComponentRenderSubscriber::isRenderOnlySubmit($request)
                || CaptchaFormTypeExtension::isClearSubmissionFlowClick($rootForm)
            ) {
                return;
            }
            $requestFields = $request !== null
                ? CaptchaFormTypeExtension::extractRequestFieldsCached($rootForm, $request, $this->captchaVerifier, $this->tokenField, $this->honeypotField)
                : ['token' => '', 'honeypot' => ''];
            $requestHoneypot = $requestFields['honeypot'];
            $capturedHoneypot = CaptchaFormTypeExtension::getCapturedHoneypot($rootForm, $this->honeypotField);
            $honeypot = $requestHoneypot !== '' ? $requestHoneypot : $capturedHoneypot;
            if ($honeypot !== '') {
                CaptchaFormTypeExtension::markHoneypotHandled($rootForm);
            }

            $mainRequest = $this->requestStack->getMainRequest();
            $requestFallbackConsumed = ($request !== null && $request->attributes->get(self::FALLBACK_CONSUMED_ATTRIBUTE) === true)
                || ($mainRequest !== null && $mainRequest->attributes->get(self::FALLBACK_CONSUMED_ATTRIBUTE) === true);
            $capturedToken = CaptchaFormTypeExtension::peekCapturedToken($rootForm, $this->tokenField);

            $submittedToken = $event->getData();
            if (!$form->isSynchronized() || ($submittedToken !== null && !is_string($submittedToken))) {
                $error = $this->captchaVerifier->verify(
                    token: '',
                    formCode: $formCode,
                    clientIp: null,
                    honeypotValue: $honeypot,
                );
            } elseif (is_string($submittedToken) && strlen($submittedToken) > 4096) {
                $error = $this->captchaVerifier->verify(
                    token: substr($submittedToken, 0, 4097),
                    formCode: $formCode,
                    clientIp: null,
                    honeypotValue: $honeypot,
                );
            } elseif (is_string($submittedToken) && ($cleanSubmitted = trim($submittedToken)) !== '') {
                $startedAtNs = hrtime(true);
                $loaded = $this->captchaVerifier->loadSettingsForVerification($formCode, $startedAtNs);
                if (is_string($loaded)) {
                    $error = $loaded;
                } else {
                    $isRequired = $this->isRequiredInSettings($loaded, $formCode);
                    $tokenHash = $isRequired ? hash('sha256', $cleanSubmitted) : '';
                    if ($isRequired && $this->isTokenHashAlreadySpent($tokenHash, $request, $rootForm)) {
                        $error = $this->captchaVerifier->verifyWithSettings(
                            settings: $loaded,
                            token: '',
                            formCode: $formCode,
                            clientIp: null,
                            honeypotValue: $honeypot,
                            startedAtNs: $startedAtNs,
                        );
                    } else {
                        if ($isRequired) {
                            $this->markTokenHashSpent($tokenHash, $request, $rootForm);
                        }
                        $error = $this->captchaVerifier->verifyWithSettings(
                            settings: $loaded,
                            token: $cleanSubmitted,
                            formCode: $formCode,
                            clientIp: self::resolveTurnstileClientIp($request, $loaded),
                            honeypotValue: $honeypot,
                            startedAtNs: $startedAtNs,
                        );
                    }
                }
            } elseif ($capturedToken !== null) {
                $startedAtNs = hrtime(true);
                $loaded = $this->captchaVerifier->loadSettingsForVerification($formCode, $startedAtNs);
                if (is_string($loaded)) {
                    $error = $loaded;
                } else {
                    $isRequired = $this->isRequiredInSettings($loaded, $formCode);
                    $capturedOversized = strlen($capturedToken) > 4096;
                    $capturedHash = ($isRequired && $capturedToken !== '' && !$capturedOversized) ? hash('sha256', $capturedToken) : '';
                    $effectiveCaptured = ($capturedHash !== '' && $this->isTokenHashAlreadySpent($capturedHash, $request, $rootForm))
                        ? ''
                        : $capturedToken;
                    if ($isRequired) {
                        $this->consumeFallbackSlot($request, $rootForm);
                        if ($effectiveCaptured !== '' && $capturedHash !== '') {
                            $this->markTokenHashSpent($capturedHash, $request, $rootForm);
                        }
                    }
                    $error = $this->captchaVerifier->verifyWithSettings(
                        settings: $loaded,
                        token: $effectiveCaptured,
                        formCode: $formCode,
                        clientIp: self::resolveTurnstileClientIp($request, $loaded),
                        honeypotValue: $honeypot,
                        startedAtNs: $startedAtNs,
                    );
                }
            } elseif ($request !== null && !$requestFallbackConsumed) {
                $startedAtNs = hrtime(true);
                $loaded = $this->captchaVerifier->loadSettingsForVerification($formCode, $startedAtNs);
                if (is_string($loaded)) {
                    $error = $loaded;
                } else {
                    $isRequired = $this->isRequiredInSettings($loaded, $formCode);
                    $candidateToken = $requestFields['token'];
                    if ($isRequired) {
                        $this->consumeFallbackSlot($request, $rootForm);
                    }
                    $candidateOversized = strlen($candidateToken) > 4096;
                    $candidateHash = ($isRequired && $candidateToken !== '' && !$candidateOversized) ? hash('sha256', $candidateToken) : '';
                    if ($candidateHash !== '' && $this->isTokenHashAlreadySpent($candidateHash, $request, $rootForm)) {
                        $error = $this->captchaVerifier->verifyWithSettings(
                            settings: $loaded,
                            token: '',
                            formCode: $formCode,
                            clientIp: null,
                            honeypotValue: $honeypot,
                            startedAtNs: $startedAtNs,
                        );
                    } else {
                        if ($candidateHash !== '') {
                            $this->markTokenHashSpent($candidateHash, $request, $rootForm);
                        }
                        $error = $this->captchaVerifier->verifyWithSettings(
                            settings: $loaded,
                            token: $candidateToken,
                            formCode: $formCode,
                            clientIp: self::resolveTurnstileClientIp($request, $loaded),
                            honeypotValue: $honeypot,
                            startedAtNs: $startedAtNs,
                        );
                    }
                }
            } else {
                $error = $this->captchaVerifier->verify(
                    token: '',
                    formCode: $formCode,
                    clientIp: null,
                    honeypotValue: $honeypot,
                );
            }

            if ($error !== null) {
                if (!CaptchaFormTypeExtension::recordChildError($rootForm, $form, $error)) {
                    $form->addError(new FormError($error));
                }
            }

            self::$checkedForms ??= new \WeakMap();
            self::$checkedForms[$form] = true;
            if ($request !== null) {
                $key = self::checkedKey($form, $formCode);
                CaptchaFormTypeExtension::recordCheckedCaptchaField($rootForm, $form, $formCode, $key);
                self::recordCheckedKeyOnRequests($key, $request, $this->requestStack->getMainRequest());
            }
        }, 128);
    }

    public function buildView(FormView $view, FormInterface $form, array $options): void
    {
        $formCode = is_string($options['form_code'] ?? null) ? trim($options['form_code']) : 'default';
        $view->vars['captcha_form_code'] = $formCode;
        $isDisabled = $form->isDisabled();
        $isEnabled = false;
        if (!$isDisabled) {
            try {
                $isEnabled = $this->captchaVerifier->getSettings()->isFormEnabled($formCode);
            } catch (\Throwable) {
            }
        }
        $view->vars['captcha_enabled'] = $isEnabled;
        $view->vars['captcha_mode'] = $options['mode'];
        $view->vars['captcha_skin'] = $options['skin'];
        $view->vars['captcha_theme'] = $options['theme'];
        $view->vars['captcha_turnstile_size'] = $options['turnstile_size'];
        $view->vars['captcha_inline_challenge'] = $options['inline_challenge'];
        $view->vars['captcha_locale'] = $options['locale'];
        $view->vars['captcha_widget_class'] = $options['widget_class'];
        $rootForm = $form;
        while ($rootForm->getParent() !== null) {
            $rootForm = $rootForm->getParent();
        }
        $hasAncestorDataModel = false;
        $rootView = $view;
        while (true) {
            $viewAttr = $rootView->vars['attr'] ?? null;
            if (\is_array($viewAttr) && array_key_exists('data-model', $viewAttr) && $viewAttr['data-model'] !== false) {
                $hasAncestorDataModel = true;
            }
            if (!$rootView->parent instanceof FormView) {
                break;
            }
            $rootView = $rootView->parent;
        }
        $inLiveForm = $hasAncestorDataModel || $this->isLiveComponentRootForm($rootForm, $rootView);
        $view->vars['captcha_in_live_form'] = $inLiveForm;
        $view->vars['captcha_live_form'] = new CaptchaLiveFormProbe($inLiveForm, $rootForm, $this, $rootView, $view);

        $key = self::checkedKey($form, $formCode);
        $currentRequest = $this->requestStack->getCurrentRequest();
        $currentChecked = $currentRequest?->attributes->get(self::CHECKED_ATTRIBUTE);
        $mainChecked = $this->requestStack->getMainRequest()?->attributes->get(self::CHECKED_ATTRIBUTE);
        $submittedDirectly = $form->isSubmitted()
            && !$isDisabled
            && !LiveComponentRenderSubscriber::isRenderOnlySubmit($currentRequest)
            && !CaptchaFormTypeExtension::isClearSubmissionFlowClick($rootForm);
        $view->vars['captcha_token_used'] = $submittedDirectly
            || (self::$checkedForms !== null && isset(self::$checkedForms[$form]))
            || (is_array($currentChecked) && isset($currentChecked[$key]))
            || (is_array($mainChecked) && isset($mainChecked[$key]));
        if ($view->vars['captcha_token_used']) {
            // Clear consumed single-use tokens so LiveComponent extractFormValues() does not keep them in props.
            $view->vars['value'] = '';
        }
    }

    public function finishView(FormView $view, FormInterface $form, array $options): void
    {
        if (($view->vars['captcha_token_used'] ?? false) === true) {
            $view->vars['value'] = '';
        }
    }

    private function isRequiredInSettings(CaptchaSettings $settings, string $formCode): bool
    {
        $cleanCode = trim($formCode);
        if ($cleanCode === '' || preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', $cleanCode) !== 1) {
            return $settings->effectiveProvider() !== CaptchaProvider::DISABLED;
        }

        return $settings->isFormEnabled($cleanCode);
    }

    private function isTokenHashAlreadySpent(string $tokenHash, ?Request $request, FormInterface $rootForm): bool
    {
        if (CaptchaFormTypeExtension::isTokenSpentOnRoot($rootForm, $tokenHash)) {
            return true;
        }
        if ($request !== null) {
            $mainRequest = $this->requestStack->getMainRequest();
            foreach ($mainRequest !== null && $mainRequest !== $request ? [$request, $mainRequest] : [$request] as $targetRequest) {
                $spent = $targetRequest->attributes->get(self::SPENT_TOKENS_ATTRIBUTE);
                if (is_array($spent) && isset($spent[$tokenHash])) {
                    return true;
                }
            }
        }

        return false;
    }

    private function markTokenHashSpent(string $tokenHash, ?Request $request, FormInterface $rootForm): void
    {
        CaptchaFormTypeExtension::markTokenSpentOnRoot($rootForm, $tokenHash);
        if ($request !== null) {
            $mainRequest = $this->requestStack->getMainRequest();
            foreach ($mainRequest !== null && $mainRequest !== $request ? [$request, $mainRequest] : [$request] as $targetRequest) {
                $spent = $targetRequest->attributes->get(self::SPENT_TOKENS_ATTRIBUTE);
                $spent = is_array($spent) ? $spent : [];
                $spent[$tokenHash] = true;
                $targetRequest->attributes->set(self::SPENT_TOKENS_ATTRIBUTE, $spent);
            }
        }
    }

    private function consumeFallbackSlot(?Request $request, FormInterface $rootForm): void
    {
        CaptchaFormTypeExtension::markCapturedTokenConsumed($rootForm);
        if ($request !== null) {
            $mainRequest = $this->requestStack->getMainRequest();
            foreach ($mainRequest !== null && $mainRequest !== $request ? [$request, $mainRequest] : [$request] as $targetRequest) {
                $targetRequest->attributes->set(self::FALLBACK_CONSUMED_ATTRIBUTE, true);
            }
        }
    }

    /**
     * @internal
     */
    public static function checkedKey(FormInterface $form, string $formCode): string
    {
        $segments = [];
        for ($cursor = $form; $cursor !== null; $cursor = $cursor->getParent()) {
            $segments[] = $cursor->getName();
        }

        return implode('.', array_reverse($segments)) . '|' . $formCode;
    }

    /**
     * @internal
     */
    public static function recordCheckedKeyOnRequests(string $key, ?Request $request, ?Request $mainRequest): void
    {
        if ($request === null && $mainRequest === null) {
            return;
        }
        $targets = [];
        if ($request !== null) {
            $targets[] = $request;
        }
        if ($mainRequest !== null && $mainRequest !== $request) {
            $targets[] = $mainRequest;
        }
        foreach ($targets as $targetRequest) {
            $checked = $targetRequest->attributes->get(self::CHECKED_ATTRIBUTE);
            $checked = is_array($checked) ? $checked : [];
            $checked[$key] = true;
            $targetRequest->attributes->set(self::CHECKED_ATTRIBUTE, $checked);
        }
    }

    /**
     * @internal
     */
    public function isLiveComponentRootForm(?FormInterface $rootForm, ?FormView $rootView = null): bool
    {
        if (self::$detectingLiveForm || ($rootForm === null && $rootView === null)) {
            return false;
        }

        self::$detectingLiveForm = true;
        try {
            $candidates = [];
            if ($this->componentStack !== null) {
                foreach ($this->componentStack as $mounted) {
                    $candidates[] = $mounted;
                }
            }
            $currentMounted = $this->requestStack->getCurrentRequest()?->attributes->get('_mounted_component');
            if ($currentMounted !== null) {
                $candidates[] = $currentMounted;
            }
            $mainMounted = $this->requestStack->getMainRequest()?->attributes->get('_mounted_component');
            if ($mainMounted !== null && $mainMounted !== $currentMounted) {
                $candidates[] = $mainMounted;
            }

            foreach ($candidates as $mounted) {
                if (!is_object($mounted) || !method_exists($mounted, 'getComponent')) {
                    continue;
                }
                try {
                    $component = $mounted->getComponent();
                    if (is_object($component) && self::matchesLiveComponentForm($component, $rootForm, $rootView)) {
                        return true;
                    }
                } catch (\Throwable) {
                    continue;
                }
            }
        } finally {
            self::$detectingLiveForm = false;
        }

        return false;
    }

    /**
     * @var ?\WeakMap<FormInterface, true>
     */
    private static ?\WeakMap $checkedForms = null;

    /**
     * @var array<class-string, array{
     *     valid: bool,
     *     form: ?\ReflectionProperty,
     *     formView: ?\ReflectionProperty,
     *     formName: ?\ReflectionProperty,
     * }>
     */
    private static array $liveComponentPropsCache = [];

    private static function matchesLiveComponentForm(object $component, ?FormInterface $rootForm, ?FormView $rootView = null): bool
    {
        if (
            !method_exists($component, 'submitFormOnRender')
            || !method_exists($component, 'getFormName')
        ) {
            return false;
        }
        $meta = self::resolveLiveComponentPropsMeta($component);
        if (!$meta['valid']) {
            return false;
        }

        if ($meta['form'] !== null) {
            $componentForm = self::readCachedProperty($meta['form'], $component);
            if ($componentForm instanceof FormInterface) {
                if ($rootForm !== null && $componentForm === $rootForm) {
                    return true;
                }
                $componentFormView = self::readCachedProperty($meta['formView'], $component);

                return $rootView !== null && $componentFormView instanceof FormView && $componentFormView === $rootView;
            }

            $componentFormView = self::readCachedProperty($meta['formView'], $component);
            if ($rootView !== null && $componentFormView instanceof FormView) {
                return $componentFormView === $rootView;
            }

            // A real ComponentWithFormTrait sets $form or $formView before rendering.
            // Do not match unrelated forms by name when neither object matches.
            return false;
        }

        $expectedName = $rootForm !== null
            ? $rootForm->getName()
            : ($rootView !== null && is_string($rootView->vars['name'] ?? null) ? $rootView->vars['name'] : null);
        if ($expectedName === null) {
            return false;
        }

        if ($meta['formName'] !== null) {
            $componentFormName = self::readCachedProperty($meta['formName'], $component);
            if (is_string($componentFormName)) {
                return $componentFormName === $expectedName;
            }
        }

        // Never call getFormName() when ComponentWithFormTrait::$formView is still null: getFormName() invokes getFormView() -> createView().
        if ($meta['formView'] !== null) {
            $componentFormView = self::readCachedProperty($meta['formView'], $component);
            if ($componentFormView === null) {
                return false;
            }
            if ($rootView !== null && $componentFormView instanceof FormView) {
                return $componentFormView === $rootView;
            }
        }

        return $component->getFormName() === $expectedName;
    }

    /**
     * @return array{
     *     valid: bool,
     *     form: ?\ReflectionProperty,
     *     formView: ?\ReflectionProperty,
     *     formName: ?\ReflectionProperty,
     * }
     */
    private static function resolveLiveComponentPropsMeta(object $component): array
    {
        $class = $component::class;
        if (isset(self::$liveComponentPropsCache[$class])) {
            return self::$liveComponentPropsCache[$class];
        }
        if (count(self::$liveComponentPropsCache) >= 256) {
            self::$liveComponentPropsCache = [];
        }

        $reflection = new \ReflectionClass($class);
        $traitHost = null;
        for ($rc = $reflection; $rc !== false; $rc = $rc->getParentClass()) {
            if (
                $rc->hasProperty('formValues')
                && $rc->getProperty('formValues')->getDeclaringClass()->getName() === $rc->getName()
                && $rc->hasProperty('isValidated')
                && $rc->getProperty('isValidated')->getDeclaringClass()->getName() === $rc->getName()
            ) {
                $traitHost = $rc;
                break;
            }
        }
        $traitHost ??= $reflection->getMethod('submitFormOnRender')->getDeclaringClass();
        $findProp = static fn (string $prop): ?\ReflectionProperty => self::findHierarchyProperty($traitHost, $prop)
            ?? ($traitHost !== $reflection ? self::findHierarchyProperty($reflection, $prop) : null);

        $valid = $findProp('formValues') !== null
            && $findProp('isValidated') !== null;

        $meta = [
            'valid' => $valid,
            'form' => $valid ? $findProp('form') : null,
            'formView' => $valid ? $findProp('formView') : null,
            'formName' => $valid ? $findProp('formName') : null,
        ];
        self::$liveComponentPropsCache[$class] = $meta;

        return $meta;
    }

    /**
     * @template T of object
     *
     * @param \ReflectionClass<T> $reflection
     */
    private static function findHierarchyProperty(\ReflectionClass $reflection, string $property): ?\ReflectionProperty
    {
        for ($rc = $reflection; $rc !== false; $rc = $rc->getParentClass()) {
            if ($rc->hasProperty($property)) {
                return $rc->getProperty($property);
            }
        }

        return null;
    }

    private static function readCachedProperty(?\ReflectionProperty $prop, object $object): mixed
    {
        if ($prop === null || !$prop->isInitialized($object)) {
            return null;
        }

        return $prop->getValue($object);
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'form_code' => 'default',
            'mode' => null,
            'skin' => null,
            'theme' => null,
            'turnstile_size' => null,
            'inline_challenge' => null,
            'locale' => null,
            'widget_class' => '',
            'mapped' => false,
            'label' => false,
            'required' => false,
            'compound' => false,
            'trim' => false,
        ]);

        $resolver->setAllowedTypes('form_code', 'string');
        $resolver->setAllowedTypes('mode', ['null', 'string']);
        $resolver->setAllowedTypes('skin', ['null', 'string']);
        $resolver->setAllowedTypes('theme', ['null', 'string']);
        $resolver->setAllowedTypes('turnstile_size', ['null', 'string']);
        $resolver->setAllowedTypes('inline_challenge', ['null', 'bool']);
        $resolver->setAllowedTypes('locale', ['null', 'string']);
        $resolver->setAllowedTypes('widget_class', 'string');

        $resolver->setAllowedValues(
            'form_code',
            static fn (string $v): bool => preg_match('/^[a-zA-Z0-9_.:-]{1,64}\z/', trim($v)) === 1,
        );
        $resolver->setNormalizer('form_code', static fn (Options $options, string $v): string => trim($v));
        $allowEnum = static fn (array $allowed): \Closure => static fn (?string $v): bool => $v === null || in_array(strtolower(trim($v)), $allowed, true);
        $normalizeEnum = static fn (Options $options, ?string $v): ?string => $v === null ? null : strtolower(trim($v));

        $resolver->setAllowedValues('mode', $allowEnum(['checkbox', 'compact', 'auto', 'invisible']));
        $resolver->setNormalizer('mode', $normalizeEnum);
        $resolver->setAllowedValues('skin', $allowEnum(['default', 'shadcn', 'bootstrap', 'minimal', 'unstyled']));
        $resolver->setNormalizer('skin', $normalizeEnum);
        $resolver->setAllowedValues('theme', $allowEnum(['auto', 'light', 'dark']));
        $resolver->setNormalizer('theme', $normalizeEnum);
        $resolver->setAllowedValues('turnstile_size', $allowEnum(['normal', 'compact', 'flexible']));
        $resolver->setNormalizer('turnstile_size', $normalizeEnum);
        $resolver->setNormalizer('locale', static function (Options $options, ?string $v): ?string {
            if ($v === null) {
                return null;
            }

            $clean = trim($v);

            return $clean !== '' ? $clean : null;
        });
        $resolver->setAllowedValues('compound', [false]);
        $resolver->setAllowedValues('inherit_data', [false]);
        if ($resolver->isDefined('allow_file_upload')) {
            $resolver->setAllowedValues('allow_file_upload', [false]);
        }
    }

    private static function resolveTurnstileClientIp(?Request $request, CaptchaSettings $settings): ?string
    {
        if ($request === null || $settings->effectiveProvider() !== CaptchaProvider::TURNSTILE) {
            return null;
        }

        try {
            return $request->getClientIp();
        } catch (ConflictingHeadersException) {
            return null;
        }
    }

    public function getBlockPrefix(): string
    {
        return 'liveux_captcha';
    }
}
