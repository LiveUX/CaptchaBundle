<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Tests\Form;

use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Form\Extension\CaptchaFormTypeExtension;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Provider\StaticCaptchaSettingsProvider;
use LiveUX\CaptchaBundle\Service\AltchaService;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use LiveUX\CaptchaBundle\Service\TurnstileService;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\Extension\HttpFoundation\HttpFoundationRequestHandler;
use Symfony\Component\Form\Extension\HttpFoundation\Type\FormTypeHttpFoundationExtension;
use Symfony\Component\Form\Forms;
use Symfony\Component\Form\PreloadedExtension;
use Symfony\Component\Form\Util\ServerParams;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ViewEvent;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\OptionsResolver\Exception\InvalidOptionsException;

final class CaptchaTypeTest extends TestCase
{
    public function testFormRejectsMissingTokenAndAcceptsSolvedAltcha(): void
    {
        $altcha = new AltchaService('form-test-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );

        $requestStack = new RequestStack();
        $captchaType = new CaptchaType($verifier, $requestStack);

        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType], []))
            ->getFormFactory();

        // 1. Missing token => invalid form
        $requestStack->push(Request::create('/contact', 'POST', [
            '_captcha_token' => '',
            '_hp_website' => '',
        ]));

        $form1 = $factory->createBuilder(FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $form1->submit(['name' => 'Jane Doe']);

        self::assertFalse($form1->isValid());
        self::assertCount(1, $form1->get('captcha')->getErrors());
        $requestStack->pop();

        // 2. Valid solved ALTCHA token => valid form
        $challenge = $altcha->createChallenge(5000, 'contact');
        $payload = $this->solveChallenge($challenge);
        self::assertNotNull($payload);

        $requestStack->push(Request::create('/contact', 'POST', [
            '_captcha_token' => $payload,
            '_hp_website' => '',
        ]));

        $form2 = $factory->createBuilder(FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $form2->submit(['name' => 'Jane Doe']);

        self::assertTrue($form2->isValid());
        $requestStack->pop();

        // 3. Honeypot filled => invalid form
        $challenge2 = $altcha->createChallenge(5000, 'contact');
        $payload2 = $this->solveChallenge($challenge2);
        self::assertNotNull($payload2);

        $requestStack->push(Request::create('/contact', 'POST', [
            '_captcha_token' => $payload2,
            '_hp_website' => 'https://bot-spam.example',
        ]));

        $form3 = $factory->createBuilder(FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $form3->submit(['name' => 'Bot']);

        self::assertFalse($form3->isValid());
        self::assertCount(1, $form3->get('captcha')->getErrors());
    }

    public function testLiveComponentReRenderDoesNotConsumeSingleUseToken(): void
    {
        $altcha = new AltchaService('form-test-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['contact'],
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack)], []))
            ->getFormFactory();
        $createForm = static fn () => $factory->createBuilder(FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();

        $payload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($payload);

        // Plain re-render (ComponentWithFormTrait::submitFormOnRender) must skip verification and preserve submitted field value.
        $reRender = Request::create('/_components/ContactForm', 'POST');
        $reRender->attributes->set('_component_default_action', true);
        $requestStack->push($reRender);
        $reRenderForm = $createForm();
        $reRenderForm->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertTrue($reRenderForm->isValid());
        $reRenderView = $reRenderForm->createView()['captcha'];
        self::assertFalse($reRenderView->vars['captcha_token_used'], 'An unchecked token must not reset the widget');
        self::assertSame($payload, $reRenderView->vars['value'], 'Unchecked token must stay in FormView so LiveComponent extractFormValues() keeps it');
        $requestStack->pop();

        // The LiveAction that saves the form must accept the same token once and clear FormView value so consumed tokens leave props.
        $requestStack->push(Request::create('/_components/ContactForm/save', 'POST'));
        $saveForm = $createForm();
        $saveForm->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertTrue($saveForm->isValid());
        $saveView = $saveForm->createView()['captcha'];
        self::assertTrue($saveView->vars['captcha_token_used'], 'A checked token is used up, so the widget must reset');
        self::assertSame('', $saveView->vars['value'], 'Consumed single-use token must be cleared from FormView vars');

        // LiveComponent resetForm() builds a new form after a successful save; it must still reset the widget.
        self::assertTrue($createForm()->createView()['captcha']->vars['captcha_token_used'], 'A form rebuilt in the same request must reset the widget');

        $replayForm = $createForm();
        $replayForm->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertFalse($replayForm->isValid());
        $requestStack->pop();

        // LiveComponent BatchActionController executes LiveActions inside a SUB_REQUEST and renders back on the main request
        $batchPayload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($batchPayload);
        $mainRequest = Request::create('/_components/ContactForm/_batch', 'POST');
        $subRequest = $mainRequest->duplicate();
        $requestStack->push($mainRequest);
        $requestStack->push($subRequest);
        $batchSubForm = $createForm();
        $batchSubForm->submit(['name' => 'Jane Doe', 'captcha' => $batchPayload]);
        self::assertTrue($batchSubForm->isValid());
        $requestStack->pop(); // sub-request popped before LiveComponent renders final response on main request

        $mainRenderedView = $createForm()->createView()['captcha'];
        self::assertTrue($mainRenderedView->vars['captcha_token_used'], 'Token checked in a _batch sub-request must reset widget when rendered on main request');
        self::assertSame('', $mainRenderedView->vars['value']);
        $requestStack->pop();
    }

    public function testLiveComponentRenderAfterCustomActionDoesNotConsumeToken(): void
    {
        $altcha = new AltchaService('form-test-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['contact'],
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack)], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack))
            ->getFormFactory();
        $createForm = static fn () => $factory->createBuilder(FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $subscriber = new LiveComponentRenderSubscriber();
        $kernel = self::createStub(HttpKernelInterface::class);

        $payload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($payload);

        // A custom LiveAction (e.g. addCollectionItem) that does not submit the form: ComponentWithFormTrait::submitFormOnRender()
        // submits it during kernel.view, after the action ran. That render-only submit must not verify or spend the token.
        $actionRequest = Request::create('/_components/ContactForm/addItem', 'POST');
        $actionRequest->attributes->set('_live_component', 'ContactForm');
        $actionRequest->attributes->set('_live_action', 'addItem');
        $requestStack->push($actionRequest);
        $subscriber->onKernelView(new ViewEvent($kernel, $actionRequest, HttpKernelInterface::MAIN_REQUEST, null));

        $renderForm = $createForm();
        $renderForm->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertTrue($renderForm->isValid());
        $renderView = $renderForm->createView()['captcha'];
        self::assertFalse($renderView->vars['captcha_token_used'], 'A render-only submit must not reset the widget');
        self::assertSame($payload, $renderView->vars['value']);

        $emptyRenderForm = $createForm();
        $emptyRenderForm->submit(['name' => 'Jane Doe', 'captcha' => '']);
        self::assertTrue($emptyRenderForm->isValid(), 'A render-only submit must not add a CAPTCHA error before the user saves');
        $requestStack->pop();

        // The save LiveAction submits the form in the controller, before kernel.view, so it is still verified.
        $saveRequest = Request::create('/_components/ContactForm/save', 'POST');
        $saveRequest->attributes->set('_live_component', 'ContactForm');
        $saveRequest->attributes->set('_live_action', 'save');
        $requestStack->push($saveRequest);
        $saveForm = $createForm();
        $saveForm->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertTrue($saveForm->isValid(), 'The token kept by the render-only submit must still be accepted on save');

        $replayForm = $createForm();
        $replayForm->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertFalse($replayForm->isValid());
        $requestStack->pop();

        // A non-save LiveAction throwing UnprocessableEntityHttpException skips kernel.view and re-renders in kernel.exception (priority 20);
        // submitFormOnRender() there must also skip CAPTCHA verification while keeping failed save actions reset via CHECKED_ATTRIBUTE.
        $dispatcher = new EventDispatcher();
        $dispatcher->addSubscriber($subscriber);
        $exceptionPayload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($exceptionPayload);

        $promoRequest = Request::create('/_components/ContactForm/applyPromo', 'POST');
        $promoRequest->attributes->set('_live_component', 'ContactForm');
        $promoRequest->attributes->set('_live_action', 'applyPromo');
        $requestStack->push($promoRequest);
        $dispatcher->dispatch(
            new ExceptionEvent($kernel, $promoRequest, HttpKernelInterface::MAIN_REQUEST, new UnprocessableEntityHttpException('Invalid promo code')),
            KernelEvents::EXCEPTION,
        );

        $promoRenderForm = $createForm();
        $promoRenderForm->submit(['name' => 'Jane Doe', 'captcha' => $exceptionPayload]);
        self::assertTrue($promoRenderForm->isValid());
        $promoRenderView = $promoRenderForm->createView()['captcha'];
        self::assertFalse($promoRenderView->vars['captcha_token_used'], 'A 422 render-only submit must not reset the widget');
        self::assertSame($exceptionPayload, $promoRenderView->vars['value']);
        $requestStack->pop();

        // A save LiveAction that already submitted the form before throwing UnprocessableEntityHttpException must still verify and mark the token used.
        $failedSaveRequest = Request::create('/_components/ContactForm/save', 'POST');
        $failedSaveRequest->attributes->set('_live_component', 'ContactForm');
        $failedSaveRequest->attributes->set('_live_action', 'save');
        $requestStack->push($failedSaveRequest);
        $failedSaveForm = $createForm();
        $failedSaveForm->submit(['name' => 'Jane Doe', 'captcha' => $exceptionPayload]);
        self::assertTrue($failedSaveForm->isValid());
        $dispatcher->dispatch(
            new ExceptionEvent($kernel, $failedSaveRequest, HttpKernelInterface::MAIN_REQUEST, new UnprocessableEntityHttpException('Validation failed')),
            KernelEvents::EXCEPTION,
        );
        $failedSaveView = $failedSaveForm->createView()['captcha'];
        self::assertTrue($failedSaveView->vars['captcha_token_used'], 'A save action that submitted before 422 must still reset the consumed token');
        self::assertSame('', $failedSaveView->vars['value']);
        $requestStack->pop();

        // Requests outside LiveComponent are never marked.
        $plainRequest = Request::create('/contact', 'POST');
        $subscriber->onKernelView(new ViewEvent($kernel, $plainRequest, HttpKernelInterface::MAIN_REQUEST, null));
        self::assertFalse(LiveComponentRenderSubscriber::isRenderOnlySubmit($plainRequest));
        self::assertFalse(LiveComponentRenderSubscriber::isRenderOnlySubmit(null));
    }

    public function testTokenSubmittedUnderFieldNameIsVerifiedAndThemeBindsFieldName(): void
    {
        $altcha = new AltchaService('form-test-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['contact'],
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack)], []))
            ->getFormFactory();

        $payload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($payload);

        // A LiveComponent save sends only the bound form values, never a top-level _captcha_token.
        $requestStack->push(Request::create('/_components/ContactForm/save', 'POST'));
        $form = $factory->createNamedBuilder('contact', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $form->submit(['name' => 'Jane Doe', 'captcha' => $payload]);
        self::assertTrue($form->isValid());
        self::assertSame('contact[captcha]', $form->createView()['captcha']->vars['full_name']);

        $root = \dirname(__DIR__, 2);
        $formTheme = (string) file_get_contents($root . '/templates/form/captcha_widget.html.twig');
        self::assertStringContainsString(':tokenName="full_name"', $formTheme);
        self::assertStringContainsString(':liveModel="resolved_live_model"', $formTheme);
        self::assertStringContainsString(':renderHoneypot="not is_live_form"', $formTheme);
        self::assertStringContainsString(':resetToken="captcha_token_used"', $formTheme);
        self::assertStringContainsString(':serverError="is_live_form and captcha_token_used', $formTheme);
        self::assertStringContainsString('captcha_in_live_form', $formTheme);
        self::assertStringContainsString('data-liveux--captcha-server-error-value', (string) file_get_contents($root . '/templates/components/captcha_widget.html.twig'));
        self::assertStringContainsString('data-liveux--captcha-reset-nonce-value', (string) file_get_contents($root . '/templates/components/captcha_widget.html.twig'));
        self::assertStringContainsString('name="{{ this.tokenInputName }}"', (string) file_get_contents($root . '/templates/components/captcha_widget.html.twig'));

        // ComponentWithFormTrait detection via ComponentStack works even when getDataModelValue() returns null (no data-model on root FormView)
        $fakeLiveFormComponent = new class {
            /** @var array<string, mixed> */
            public array $formValues = [];
            public bool $isValidated = false;

            public function submitFormOnRender(): void
            {
            }

            public function getFormName(): string
            {
                return 'contact';
            }
        };
        $fakeMounted = new class($fakeLiveFormComponent) {
            public function __construct(private readonly object $component)
            {
            }

            public function getComponent(): object
            {
                return $this->component;
            }
        };
        $liveStack = new \ArrayObject([$fakeMounted]);
        $liveAwareFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack, componentStack: $liveStack)], []))
            ->getFormFactory();
        $contactLiveForm = $liveAwareFactory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $unrelatedPlainForm = $liveAwareFactory->createNamedBuilder('newsletter', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        self::assertTrue($contactLiveForm->createView()['captcha']->vars['captcha_in_live_form']);
        self::assertFalse($unrelatedPlainForm->createView()['captcha']->vars['captcha_in_live_form']);

        // Real ComponentWithFormTrait lifecycle:
        // 1) PostMount initializeForm() calls getFormView() BEFORE ComponentRenderer pushes MountedComponent onto ComponentStack;
        //    lazy captcha_live_form.active evaluated when Twig renders (after push) must return true.
        // 2) LiveComponent AJAX requests store MountedComponent on $request->attributes->get('_mounted_component') before render.
        // 3) If ComponentWithFormTrait is already on ComponentStack with $formView === null and $formName === null, getFormName()
        //    calls getFormView() -> createView(), which MUST NOT trigger mutual recursion.
        /** @var \ArrayObject<int, object> $realLifecycleStack */
        $realLifecycleStack = new \ArrayObject();
        $lifecycleReqStack = new RequestStack();
        $lifecycleFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $lifecycleReqStack, componentStack: $realLifecycleStack)], []))
            ->getFormFactory();

        $realTraitLikeComponent = new class($lifecycleFactory) {
            /** @var array<string, mixed> */
            public array $formValues = [];
            public bool $isValidated = false;
            public int $getFormNameCalls = 0;
            private ?\Symfony\Component\Form\FormInterface $form = null;
            private ?\Symfony\Component\Form\FormView $formView = null;
            private ?string $formName = null;

            public function __construct(private readonly \Symfony\Component\Form\FormFactoryInterface $factory)
            {
            }

            public function submitFormOnRender(): void
            {
            }

            public function getForm(): \Symfony\Component\Form\FormInterface
            {
                return $this->form ??= $this->factory->createNamedBuilder('contact', FormType::class)
                    ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
                    ->getForm();
            }

            public function getFormView(): \Symfony\Component\Form\FormView
            {
                return $this->formView ??= $this->getForm()->createView();
            }

            public function getFormName(): string
            {
                if (++$this->getFormNameCalls > 3) {
                    throw new \RuntimeException('Infinite recursion detected in getFormName() <-> createView()');
                }

                if ($this->formName === null) {
                    $name = $this->getFormView()->vars['name'] ?? '';
                    $this->formName = is_string($name) ? $name : '';
                }

                return $this->formName;
            }

            public function resetCachedView(): void
            {
                $this->formView = null;
                $this->formName = null;
                $this->getFormNameCalls = 0;
            }
        };
        $realMounted = new class($realTraitLikeComponent) {
            public function __construct(private readonly object $component)
            {
            }

            public function getComponent(): object
            {
                return $this->component;
            }
        };

        // Case A: Component already on ComponentStack while $formView === null and $formName === null (must NOT recurse into getFormName())
        $realLifecycleStack->append($realMounted);
        $stackFirstView = $realTraitLikeComponent->getFormView();
        self::assertSame(0, $realTraitLikeComponent->getFormNameCalls, 'buildView() must not call getFormName() while ComponentWithFormTrait::$formView is null');
        self::assertTrue($stackFirstView['captcha']->vars['captcha_in_live_form']);

        // Case B: Initial <twig:MyForm /> render — PostMount builds FormView while ComponentStack is still empty, then pushes before Twig renders
        $realLifecycleStack->exchangeArray([]);
        $realTraitLikeComponent->resetCachedView();
        $postMountView = $realTraitLikeComponent->getFormView();
        $realLifecycleStack->append($realMounted);
        $lazyDetector = $postMountView['captcha']->vars['captcha_live_form'] ?? null;
        self::assertInstanceOf(\LiveUX\CaptchaBundle\Form\CaptchaLiveFormProbe::class, $lazyDetector);
        self::assertTrue($lazyDetector->isActive(), 'Lazy captcha_live_form.active must detect ComponentWithFormTrait pushed after PostMount');
        self::assertSame(['active' => true], $lazyDetector->__debugInfo());
        $unserializedProbe = unserialize(serialize($lazyDetector));
        self::assertInstanceOf(\LiveUX\CaptchaBundle\Form\CaptchaLiveFormProbe::class, $unserializedProbe);
        self::assertTrue($unserializedProbe->isActive());

        // Case C: LiveComponent AJAX request — _mounted_component is on Request attributes before ComponentStack push
        $realLifecycleStack->exchangeArray([]);
        $realTraitLikeComponent->resetCachedView();
        $ajaxLiveReq = Request::create('/_components/MyForm/save', 'POST');
        $ajaxLiveReq->attributes->set('_mounted_component', $realMounted);
        $lifecycleReqStack->push($ajaxLiveReq);
        $ajaxView = $realTraitLikeComponent->getFormView();
        self::assertTrue($ajaxView['captcha']->vars['captcha_in_live_form'], 'LiveComponent AJAX _mounted_component must be detected even before ComponentStack push');
        $unrelatedAjaxView = $lifecycleFactory->createNamedBuilder('newsletter', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm()
            ->createView();
        self::assertFalse($unrelatedAjaxView['captcha']->vars['captcha_in_live_form']);
        $lifecycleReqStack->pop();

        // Nested sub-forms sharing root and leaf field names must not collide on captcha_token_used
        $requestStack->pop();
        $nestedPayload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($nestedPayload);
        $requestStack->push(Request::create('/checkout', 'POST'));

        $billingGroup = $factory->createNamedBuilder('billing', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
        $shippingGroup = $factory->createNamedBuilder('shipping', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact']);

        $checkoutForm = $factory->createNamedBuilder('checkout', FormType::class)
            ->add($billingGroup)
            ->add($shippingGroup)
            ->getForm();

        $checkoutForm->get('billing')->submit(['captcha' => $nestedPayload]);
        $checkoutView = $checkoutForm->createView();
        self::assertTrue($checkoutView['billing']['captcha']->vars['captcha_token_used']);
        self::assertFalse($checkoutView['shipping']['captcha']->vars['captcha_token_used']);
        $requestStack->pop();

        // Submitting CaptchaType without an active Request in RequestStack still marks captcha_token_used and clears consumed value
        $noReqPayload = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($noReqPayload);
        $noReqForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $noReqForm->submit(['captcha' => $noReqPayload]);
        self::assertTrue($noReqForm->isValid());
        $noReqView = $noReqForm->createView()['captcha'];
        self::assertTrue($noReqView->vars['captcha_token_used']);
        self::assertSame('', $noReqView->vars['value']);

        // Disabled CaptchaType (field or parent form) marks captcha_enabled=false on GET so no active widget blocks submission
        $disabledFieldView = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'disabled' => true])
            ->getForm()
            ->createView()['captcha'];
        self::assertFalse($disabledFieldView->vars['captcha_enabled']);
        self::assertStringContainsString('if not disabled', $formTheme);
        self::assertStringContainsString('merged_widget_class', $formTheme);
    }

    public function testPatchAndClearMissingFalseCannotBypassCaptchaTypeByOmittingField(): void
    {
        $altcha = new AltchaService('form-test-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::ALTCHA,
                altchaDifficulty: 5000,
                enabledForms: ['profile'],
            )),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $requestStack)],
                [FormType::class => [new CaptchaFormTypeExtension()]],
            ))
            ->getFormFactory();

        // 1. Direct partial submit ($clearMissing = false) omitting "captcha" must NOT bypass CAPTCHA
        $requestStack->push(Request::create('/profile', 'PATCH'));
        $partialForm = $factory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $partialForm->submit(['name' => 'Attacker'], false);

        self::assertTrue($partialForm->isSubmitted());
        self::assertFalse($partialForm->isValid(), 'Omitting captcha in PATCH / clearMissing=false must not bypass CaptchaType.');
        self::assertCount(1, $partialForm->get('captcha')->getErrors());
        $requestStack->pop();

        // 2. PATCH submission with a valid solved token passes
        $validToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($validToken);
        $requestStack->push(Request::create('/profile', 'PATCH'));
        $validPatchForm = $factory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $validPatchForm->submit(['name' => 'Jane Doe', 'captcha' => $validToken], false);
        self::assertTrue($validPatchForm->isValid());
        $requestStack->pop();

        // 3. Disabled CaptchaType in PATCH form still skips verification
        $requestStack->push(Request::create('/profile', 'PATCH'));
        $disabledPatchForm = $factory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile', 'disabled' => true])
            ->getForm();
        $disabledPatchForm->submit(['name' => 'Jane Doe'], false);
        self::assertTrue($disabledPatchForm->isValid());
        $requestStack->pop();

        // 4. Nested compound sub-form omitted in PATCH / clearMissing=false must also enforce CaptchaType
        $requestStack->push(Request::create('/checkout', 'PATCH'));
        $shippingSub = $factory->createNamedBuilder('shipping', FormType::class)
            ->add('address', TextType::class);
        $billingSub = $factory->createNamedBuilder('billing', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $nestedPatchForm = $factory->createNamedBuilder('checkout', FormType::class)
            ->setMethod('PATCH')
            ->add($shippingSub)
            ->add($billingSub)
            ->getForm();
        $nestedPatchForm->submit(['shipping' => ['address' => '123 Street']], false);
        self::assertFalse($nestedPatchForm->isValid(), 'Omitting parent sub-form in PATCH must not bypass nested CaptchaType.');
        self::assertCount(1, $nestedPatchForm->get('billing')->get('captcha')->getErrors());
        $requestStack->pop();

        // 5. RequestStack-backed ServerParams reads CONTENT_LENGTH from active Request (Swoole / RoadRunner / WebTestCase):
        //    handleRequest() skips synthetic captcha injection (adding upload_max_size_message itself), whereas direct $form->submit(null, false)
        //    from a JSON/API controller MUST still enforce CaptchaType so forged/oversized CONTENT_LENGTH + "null" body cannot bypass verification.
        $workerStack = new RequestStack();
        $workerServerParams = new ServerParams($workerStack);
        $workerFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $workerStack)],
                [FormType::class => [
                    new FormTypeHttpFoundationExtension(new HttpFoundationRequestHandler($workerServerParams)),
                    new CaptchaFormTypeExtension(serverParams: $workerServerParams, requestStack: $workerStack),
                ]],
            ))
            ->getFormFactory();
        $oversizedPost = Request::create('/profile', 'POST', server: ['CONTENT_LENGTH' => '999999999999']);
        $workerStack->push($oversizedPost);
        $oversizedForm = $workerFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('POST')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $oversizedForm->handleRequest($oversizedPost);
        self::assertTrue($oversizedForm->isSubmitted());
        self::assertFalse($oversizedForm->isValid());
        self::assertFalse($oversizedForm->get('captcha')->isSubmitted(), 'PostMaxSize-exceeded handleRequest() POST must not inject duplicate synthetic captcha data.');
        $workerStack->pop();

        // 5b. PUT/PATCH upload exceeding post_max_size via handleRequest() skips synthetic injection, while direct submit(null, false) and non-null array submit STILL enforce CAPTCHA
        $oversizedPatch = Request::create('/profile', 'PATCH', server: ['CONTENT_LENGTH' => '999999999999']);
        $workerStack->push($oversizedPatch);
        $oversizedPatchNullForm = $workerFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $oversizedPatchNullForm->handleRequest($oversizedPatch);
        self::assertTrue($oversizedPatchNullForm->isSubmitted());
        self::assertFalse($oversizedPatchNullForm->isValid());
        self::assertFalse($oversizedPatchNullForm->get('captcha')->isSubmitted(), 'PostMaxSize-exceeded handleRequest() PATCH must not inject duplicate synthetic captcha error.');

        $directNullPatchForm = $workerFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $directNullPatchForm->submit(null, false);
        self::assertTrue($directNullPatchForm->isSubmitted());
        self::assertFalse($directNullPatchForm->isValid(), 'Direct $form->submit(null, false) with oversized CONTENT_LENGTH must not bypass CaptchaType.');
        self::assertCount(1, $directNullPatchForm->get('captcha')->getErrors());

        $forgedHeaderJsonForm = $workerFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('POST')
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $forgedHeaderJsonForm->submit(['name' => 'Attacker'], false);
        self::assertFalse($forgedHeaderJsonForm->isValid(), 'Forged huge CONTENT_LENGTH header must not bypass CaptchaType when non-null array data is submitted.');
        self::assertCount(1, $forgedHeaderJsonForm->get('captcha')->getErrors());
        $workerStack->pop();

        // 5c. Unnamed root forms (createNamedBuilder('', ...)) strip auxiliary _hp_website, _captcha_token, and cf-turnstile-response keys from extraData while enforcing honeypot
        $unnamedToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($unnamedToken);
        $unnamedHumanReq = Request::create('/profile', 'POST', [
            'name' => 'Jane Doe',
            '_hp_website' => '',
            'captcha' => $unnamedToken,
            'cf-turnstile-response' => 'unused-extra-field',
            '_captcha_token' => $unnamedToken,
        ]);
        $workerStack->push($unnamedHumanReq);
        $unnamedForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $unnamedForm->handleRequest($unnamedHumanReq);
        self::assertTrue($unnamedForm->isSubmitted());
        self::assertTrue($unnamedForm->isValid());
        self::assertSame([], $unnamedForm->getExtraData(), 'Unnamed root form must strip auxiliary honeypot and token keys so FormValidator does not reject extra fields.');
        $workerStack->pop();

        $unnamedBotToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($unnamedBotToken);
        $unnamedProgrammaticBotForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->get('name')->addError(new \Symfony\Component\Form\FormError('Name is invalid.'));
            })
            ->getForm();
        $unnamedProgrammaticBotForm->submit([
            'name' => 'Bot',
            '_hp_website' => 'https://spam.bot',
            'captcha' => $unnamedBotToken,
        ]);
        self::assertFalse($unnamedProgrammaticBotForm->isValid(), 'Programmatic submit() on unnamed form with filled honeypot and no active Request must still fail closed.');
        self::assertCount(1, $unnamedProgrammaticBotForm->get('captcha')->getErrors(), 'Inline honeypot failure must attach directly to CaptchaType even when sibling fields also have errors.');
        self::assertTrue($altcha->verify($unnamedBotToken, 'profile'), 'Honeypot short-circuit on programmatic submit() must not spend the single-use ALTCHA token.');

        // 5d. Wrapped JSON request where _hp_website is inside the sub-payload passed to $form->submit() must still trigger honeypot even when provider is disabled
        $hpOnlySettings = new StaticCaptchaSettingsProvider(new CaptchaSettings(
            provider: CaptchaProvider::DISABLED,
            honeypotEnabled: true,
        ));
        $hpOnlyFormVerifier = new CaptchaVerifier($hpOnlySettings, $altcha, new TurnstileService());
        $wrappedStack = new RequestStack();
        $wrappedJsonReq = Request::create('/api/profile', 'POST', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
        ], '{"payload":{"name":"WrappedBot","_hp_website":"https://wrapped-bot.example"}}');
        $wrappedStack->push($wrappedJsonReq);
        $hpOnlyFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($hpOnlyFormVerifier, $wrappedStack)],
                [FormType::class => [new CaptchaFormTypeExtension(null, $wrappedStack, null, null, $hpOnlyFormVerifier)]],
            ))
            ->getFormFactory();
        $wrappedBotForm = $hpOnlyFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $wrappedBotForm->submit(['name' => 'WrappedBot', '_hp_website' => 'https://wrapped-bot.example']);
        self::assertFalse($wrappedBotForm->isValid(), 'Wrapped JSON sub-payload with filled honeypot must be rejected even when top-level Request JSON lacks _hp_website.');
        self::assertCount(1, $wrappedBotForm->get('captcha')->getErrors());
        $wrappedStack->pop();

        // 5e. Programmatic submit() with auxiliary _captcha_token (no RequestStack) forwards the stripped fallback token once
        $programmaticAuxToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($programmaticAuxToken);
        $unnamedAuxHumanForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $unnamedAuxHumanForm->submit([
            'name' => 'Jane API',
            '_captcha_token' => $programmaticAuxToken,
            '_hp_website' => '',
        ]);
        self::assertTrue($unnamedAuxHumanForm->isValid(), 'Programmatic submit() with auxiliary _captcha_token must forward token to CaptchaType.');
        self::assertSame([], $unnamedAuxHumanForm->getExtraData());

        // 5f. CaptchaType with custom per-instance tokenField and repurposed honeypotField="_captcha_token" verifies solved tokens without false collision
        $repurposedToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($repurposedToken);
        $repurposedStack = new RequestStack();
        $repurposedReq = Request::create('/profile', 'POST', ['_captcha_token' => '']);
        $repurposedStack->push($repurposedReq);
        $repurposedFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $repurposedStack, '_custom_tok', '_captcha_token')],
                [FormType::class => [new CaptchaFormTypeExtension(null, $repurposedStack, '_custom_tok', '_captcha_token', $verifier)]],
            ))
            ->getFormFactory();
        $repurposedForm = $repurposedFactory->createNamedBuilder('profile', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $repurposedForm->submit(['captcha' => $repurposedToken]);
        self::assertTrue($repurposedForm->isValid());
        $repurposedStack->pop();

        // 6. Scalar payload submitted to compound form (e.g. POST "profile=bypass") without ValidatorExtension must NOT leave isValid() true
        $requestStack->push(Request::create('/profile', 'POST'));
        $scalarForm = $factory->createNamedBuilder('profile', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $scalarForm->submit('bypass');
        self::assertTrue($scalarForm->isSubmitted());
        self::assertFalse($scalarForm->isSynchronized());
        self::assertFalse($scalarForm->isValid(), 'Scalar submission triggering TransformationFailedException must not bypass CaptchaType.');
        $requestStack->pop();

        // 7. Array injection on CaptchaType field itself must fail closed even if a valid top-level _captcha_token exists
        $topLevelToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($topLevelToken);
        $requestStack->push(Request::create('/profile', 'POST', ['_captcha_token' => $topLevelToken]));
        $arrayFieldForm = $factory->createNamedBuilder('profile', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->getForm();
        $arrayFieldForm->submit(['name' => 'Bot', 'captcha' => ['injected']]);
        self::assertFalse($arrayFieldForm->isValid(), 'Unsynchronized array injection on CaptchaType must not fall back to top-level _captcha_token.');
        $requestStack->pop();

        // 8. A single top-level fallback token (e.g. cf-turnstile-response) cannot satisfy two CaptchaType fields in one request or trigger duplicate HTTP calls
        $tsCalls = 0;
        $tsClient = new MockHttpClient(static function () use (&$tsCalls): \Symfony\Component\HttpClient\Response\MockResponse {
            ++$tsCalls;

            return new \Symfony\Component\HttpClient\Response\MockResponse('{"success":true}');
        });
        $tsVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(
                provider: CaptchaProvider::TURNSTILE,
                turnstileSiteKey: '1x00000000000000000000AA',
                turnstileSecretKey: '1x0000000000000000000000000000000AA',
                enabledForms: ['checkout'],
            )),
            $altcha,
            new TurnstileService($tsClient),
        );
        $tsStack = new RequestStack();
        $tsStack->push(Request::create('/checkout', 'POST', ['cf-turnstile-response' => 'single-fallback-token']));
        $tsFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($tsVerifier, $tsStack)],
                [FormType::class => [new CaptchaFormTypeExtension()]],
            ))
            ->getFormFactory();
        $multiCaptchaForm = $tsFactory->createNamedBuilder('checkout', FormType::class)
            ->add('captcha_one', CaptchaType::class, ['form_code' => 'checkout'])
            ->add('captcha_two', CaptchaType::class, ['form_code' => 'checkout'])
            ->getForm();
        $multiCaptchaForm->submit(['captcha_one' => '', 'captcha_two' => '']);
        self::assertFalse($multiCaptchaForm->isValid(), 'One top-level fallback token must not satisfy multiple CaptchaType fields.');
        self::assertSame(1, $tsCalls, 'Second CaptchaType field must not send a duplicate outbound Turnstile request for an already-consumed fallback token.');
        $tsStack->pop();

        // 8b. An unenabled CaptchaType field (skipped) must NOT consume the top-level fallback token needed by an enabled sibling CaptchaType field
        $tsCalls = 0;
        $tsStack->push(Request::create('/checkout', 'POST', ['cf-turnstile-response' => 'valid-sibling-fallback']));
        $mixedEnabledForm = $tsFactory->createNamedBuilder('checkout', FormType::class)
            ->add('optional_step_captcha', CaptchaType::class, ['form_code' => 'disabled_step'])
            ->add('payment_captcha', CaptchaType::class, ['form_code' => 'checkout'])
            ->getForm();
        $mixedEnabledForm->submit(['optional_step_captcha' => '', 'payment_captcha' => '']);
        self::assertTrue($mixedEnabledForm->isValid(), 'Unenabled CaptchaType field must not block top-level fallback token for enabled sibling.');
        self::assertSame(1, $tsCalls);
        $tsStack->pop();

        // 8c. Solving Widget 1 (`captcha_one = T1` + Turnstile's `cf-turnstile-response = T1`) while leaving Widget 2 empty (or duplicating T1) must fail closed with only 1 HTTP call
        $tsCalls = 0;
        $tsStack->push(Request::create('/checkout', 'POST', [
            'checkout' => ['captcha_one' => 'T1-solved-widget-1', 'captcha_two' => ''],
            'cf-turnstile-response' => 'T1-solved-widget-1',
        ]));
        $halfSolvedForm = $tsFactory->createNamedBuilder('checkout', FormType::class)
            ->add('captcha_one', CaptchaType::class, ['form_code' => 'checkout'])
            ->add('captcha_two', CaptchaType::class, ['form_code' => 'checkout'])
            ->getForm();
        $halfSolvedForm->submit(['captcha_one' => 'T1-solved-widget-1', 'captcha_two' => '']);
        self::assertFalse($halfSolvedForm->isValid(), 'Widget 1 token mirrored in cf-turnstile-response must not satisfy an unsolved second CaptchaType field.');
        self::assertSame(1, $tsCalls, 'Second CaptchaType field must not re-send Widget 1 token to Cloudflare siteverify.');
        $tsStack->pop();

        $tsCalls = 0;
        $unnamedDupForm = $tsFactory->createNamedBuilder('', FormType::class)
            ->add('captcha_one', CaptchaType::class, ['form_code' => 'checkout'])
            ->add('captcha_two', CaptchaType::class, ['form_code' => 'checkout'])
            ->getForm();
        $unnamedDupForm->submit([
            'captcha_one' => 'T1-dup-token',
            'captcha_two' => 'T1-dup-token',
        ]);
        self::assertFalse($unnamedDupForm->isValid(), 'Submitting the same token string across two CaptchaType fields must fail closed.');
        self::assertSame(1, $tsCalls, 'Duplicate token across two CaptchaType fields must not trigger a second outbound Turnstile request.');

        // 9. Dynamic CaptchaType added in a user PRE_SUBMIT listener (priority 0) must also be enforced on PATCH / clearMissing=false
        $requestStack->push(Request::create('/profile', 'PATCH'));
        $dynamicPatchForm = $factory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
                $event->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
            })
            ->getForm();
        $dynamicPatchForm->submit(['name' => 'Attacker'], false);
        self::assertFalse($dynamicPatchForm->isValid(), 'Dynamically added CaptchaType in PRE_SUBMIT must not be bypassed on PATCH.');
        self::assertCount(1, $dynamicPatchForm->get('captcha')->getErrors());
        $requestStack->pop();

        // 9b. Unnamed root forms with CollectionType (allow_add=true, prototype=true or false) or child PRE_SUBMIT CaptchaType additions must enforce honeypots and strip extraData
        $collectionEntryType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('title', TextType::class)
                    ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
            }
        };
        $collectionFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $workerStack), $collectionEntryType],
                [FormType::class => [new CaptchaFormTypeExtension(null, $workerStack, null, null, $verifier)]],
            ))
            ->getFormFactory();

        foreach ([true, false] as $usePrototype) {
            $colBotToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
            self::assertNotNull($colBotToken);
            $colBotForm = $collectionFactory->createNamedBuilder('', FormType::class)
                ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $collectionEntryType::class,
                    'allow_add' => true,
                    'prototype' => $usePrototype,
                ])
                ->getForm();
            $colBotForm->submit([
                'items' => [0 => ['title' => 'SpamItem', 'captcha' => $colBotToken]],
                '_hp_website' => 'https://collection-spam.bot',
            ]);
            self::assertFalse($colBotForm->isValid(), sprintf('CollectionType (prototype=%s) on unnamed root form must enforce honeypot.', $usePrototype ? 'true' : 'false'));
            self::assertSame([], $colBotForm->getExtraData(), 'CollectionType unnamed root form must strip auxiliary honeypot from extraData.');

            $colHumanToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
            self::assertNotNull($colHumanToken);
            $colHumanForm = $collectionFactory->createNamedBuilder('', FormType::class)
                ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $collectionEntryType::class,
                    'allow_add' => true,
                    'prototype' => $usePrototype,
                ])
                ->getForm();
            $colHumanForm->submit([
                'items' => [0 => ['title' => 'ValidItem', 'captcha' => '']],
                '_captcha_token' => $colHumanToken,
                '_hp_website' => '',
            ]);
            self::assertTrue($colHumanForm->isValid(), sprintf('CollectionType (prototype=%s) on unnamed root form must receive auxiliary _captcha_token.', $usePrototype ? 'true' : 'false'));
            self::assertSame([], $colHumanForm->getExtraData());
        }

        $childDynamicBotToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($childDynamicBotToken);
        $childSubBuilder = $workerFactory->createNamedBuilder('sub', FormType::class)
            ->add('title', TextType::class)
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
            });
        $childDynamicForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add($childSubBuilder)
            ->getForm();
        $childDynamicForm->submit([
            'sub' => ['title' => 'BotSub', 'captcha' => $childDynamicBotToken],
            '_hp_website' => 'https://child-dynamic.bot',
        ]);
        self::assertFalse($childDynamicForm->isValid(), 'Child sub-form PRE_SUBMIT adding CaptchaType must enforce root honeypot.');
        self::assertSame([], $childDynamicForm->getExtraData());

        $plainNonCaptchaForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->getForm();
        $plainNonCaptchaForm->submit(['name' => 'Plain', '_hp_website' => 'kept']);
        self::assertSame(['_hp_website' => 'kept'], $plainNonCaptchaForm->getExtraData(), 'Forms without CaptchaType must preserve native Symfony extraData.');

        // 9c. POST_SUBMIT priorities: standalone root CaptchaType and root orphan honeypot errors must exist BEFORE priority-0 POST_SUBMIT listeners (e.g. ValidationListener / PasswordHasherListener)
        $standaloneSeenValidAtZero = null;
        $standaloneCaptcha = $workerFactory->createBuilder(CaptchaType::class, null, ['form_code' => 'profile'])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$standaloneSeenValidAtZero): void {
                $standaloneSeenValidAtZero = $e->getForm()->isValid();
            }, 0)
            ->getForm();
        $standaloneCaptcha->submit('');
        self::assertFalse($standaloneSeenValidAtZero, 'Standalone root CaptchaType must attach errors before priority-0 POST_SUBMIT listeners run.');

        $orphanSeenValidAtZero = null;
        $orphanRootForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->remove('captcha');
            })
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$orphanSeenValidAtZero): void {
                $orphanSeenValidAtZero = $e->getForm()->isValid();
            }, 0)
            ->getForm();
        $orphanRootForm->submit(['name' => 'Bot', '_hp_website' => 'https://orphan.bot']);
        self::assertFalse($orphanSeenValidAtZero, 'Root orphan honeypot error must attach before priority-0 POST_SUBMIT listeners run.');

        // 9d. Sub-request fallback consumption recorded on main Request must block a sibling sub-request from reusing top-level cf-turnstile-response
        $tsCalls = 0;
        $batchMainReq = Request::create('/batch', 'POST', ['cf-turnstile-response' => 'shared-main-ts-token']);
        $subReq1 = $batchMainReq->duplicate();
        $subReq2 = $batchMainReq->duplicate();
        $tsStack->push($batchMainReq);
        $tsStack->push($subReq1);
        $subForm1 = $tsFactory->createNamedBuilder('', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'checkout'])
            ->getForm();
        $subForm1->submit(['captcha' => '', '_captcha_token' => ['array_injection']]);
        self::assertFalse($subForm1->isValid());
        $tsStack->pop();

        $tsStack->push($subReq2);
        $subForm2 = $tsFactory->createNamedBuilder('checkout', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'checkout'])
            ->getForm();
        $subForm2->submit(['captcha' => '']);
        self::assertFalse($subForm2->isValid(), 'Sibling sub-request must respect FALLBACK_CONSUMED_ATTRIBUTE recorded on main Request.');
        self::assertSame(0, $tsCalls);
        $tsStack->pop();
        $tsStack->pop();

        // 9e. PATCH (clearMissing=false) on a form with a pre-populated CollectionType (allow_delete=true) omitting the collection must NOT delete existing items or bypass CaptchaType
        $patchColForm = $collectionFactory->createNamedBuilder('order', FormType::class, [
            'customer' => 'Alice',
            'items' => [['title' => 'Existing Item 1']],
        ])
            ->setMethod('PATCH')
            ->add('customer', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'allow_delete' => true,
            ])
            ->getForm();
        $patchColForm->submit(['customer' => 'Attacker'], false);
        self::assertFalse($patchColForm->isValid(), 'Omitting pre-populated CollectionType (allow_delete=true) on PATCH must not bypass CaptchaType.');
        /** @var array<string, mixed> $patchColData */
        $patchColData = $patchColForm->getData();
        self::assertSame([['title' => 'Existing Item 1']], $patchColData['items'] ?? null, 'Omitting CollectionType on PATCH (clearMissing=false) must preserve existing items.');

        $postDeleteAllColForm = $collectionFactory->createNamedBuilder('order', FormType::class, [
            'customer' => 'Alice',
            'items' => [['title' => 'Item To Delete']],
        ])
            ->setMethod('POST')
            ->add('customer', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'allow_delete' => true,
            ])
            ->getForm();
        $postDeleteAllColForm->submit(['customer' => 'Alice']);
        self::assertTrue($postDeleteAllColForm->isValid(), 'Deleting all rows of CollectionType (allow_delete=true) on POST (clearMissing=true) must succeed when 0 rows remain.');
        /** @var array<string, mixed> $postDeleteAllData */
        $postDeleteAllData = $postDeleteAllColForm->getData();
        self::assertSame([], $postDeleteAllData['items'] ?? null);

        // 9f. Removing a CaptchaType field configured with error_bubbling=true during SUBMIT must not attach a duplicate FormError on the root form
        $bubblingRemovedForm = $workerFactory->createNamedBuilder('contact', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile', 'error_bubbling' => true])
            ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->remove('captcha');
            })
            ->getForm();
        $bubblingRemovedForm->submit(['name' => 'Bot', 'captcha' => '']);
        self::assertFalse($bubblingRemovedForm->isValid());
        self::assertCount(1, $bubblingRemovedForm->getErrors(true), 'error_bubbling=true CaptchaType removed in SUBMIT must not duplicate its FormError.');

        // 9g. Submitting a scalar to a compound child sub-form containing CaptchaType must produce exactly 1 error (no duplicate with TransformationFailureListener)
        $unsyncSubBuilder = $workerFactory->createNamedBuilder('billing', FormType::class)
            ->add('address', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $unsyncParentForm = $workerFactory->createNamedBuilder('checkout', FormType::class)
            ->add('name', TextType::class)
            ->add($unsyncSubBuilder)
            ->getForm();
        $unsyncParentForm->submit(['name' => 'Jane', 'billing' => 'not-an-array']);
        self::assertFalse($unsyncParentForm->isValid());
        self::assertCount(1, $unsyncParentForm->getErrors(true), 'Unsynchronized compound sub-form must not receive duplicate transformation errors.');

        // 9h. Deferred extraData stripping covers CollectionType(prototype=false, delete_empty=true), user PRE_SUBMIT removing CaptchaType, and LiveComponent render-only submits
        $deleteEmptyToken = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($deleteEmptyToken);
        $deleteEmptyForm = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'allow_delete' => true,
                'prototype' => false,
                'delete_empty' => static fn (mixed $v): bool => !is_array($v) || !is_string($v['title'] ?? null) || trim($v['title']) === '',
            ])
            ->getForm();
        $deleteEmptyForm->submit([
            'items' => [0 => ['title' => '', 'captcha' => '']],
            '_captcha_token' => $deleteEmptyToken,
            '_hp_website' => '',
        ]);
        self::assertTrue($deleteEmptyForm->isValid());
        self::assertSame([], $deleteEmptyForm->getExtraData(), 'delete_empty removing CollectionType entry after verification must still strip auxiliary extraData.');

        $draftForm = $workerFactory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->remove('captcha');
            })
            ->getForm();
        $draftForm->submit(['name' => 'Draft', '_hp_website' => '', 'cf-turnstile-response' => 'unused']);
        self::assertSame([], $draftForm->getExtraData(), 'Unnamed root form whose priority-0 PRE_SUBMIT removes CaptchaType must still strip auxiliary extraData.');

        $liveRenderReq = Request::create('/_components/MyForm', 'POST');
        $liveRenderReq->attributes->set('_component_default_action', true);
        $workerStack->push($liveRenderReq);
        $liveDeferredForm = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $liveDeferredForm->submit([
            'items' => [0 => ['title' => 'Row', 'captcha' => '']],
            '_hp_website' => '',
        ]);
        self::assertSame([], $liveDeferredForm->getExtraData(), 'LiveComponent render-only submit with deferredStrip must still clean extraData.');
        $workerStack->pop();

        // 9i. Symfony 7.3+ FormFlow "Previous" / "Reset" buttons (clear_submission=true) skip CaptchaType verification while "Finish" / "Next" still enforces it
        /** @var string $flowTypeClass */
        $flowTypeClass = 'Symfony\\Component\\Form\\Flow\\Type\\FormFlowType';
        /** @var string $navigatorTypeClass */
        $navigatorTypeClass = 'Symfony\\Component\\Form\\Flow\\Type\\NavigatorFlowType';
        if (class_exists($flowTypeClass) && class_exists($navigatorTypeClass)) {
            $buildWizard = static function () use ($collectionFactory, $flowTypeClass, $navigatorTypeClass, $collectionEntryType): \Symfony\Component\Form\FormInterface {
                /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedFlowType */
                $resolvedFlowType = $flowTypeClass;
                /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedNavType */
                $resolvedNavType = $navigatorTypeClass;
                $fb = $collectionFactory->createNamedBuilder('wizard', $resolvedFlowType, ['currentStep' => 'step2'], [
                    'step_property_path' => '[currentStep]',
                ]);
                if (method_exists($fb, 'addStep')) {
                    $fb->addStep('step1', FormType::class);
                    $fb->addStep('step2', $collectionEntryType::class);
                }
                $fb->add('navigator', $resolvedNavType);

                return $fb->getForm();
            };

            $prevWizard = $buildWizard();
            $prevWizard->submit([
                'step2' => ['title' => 'Draft', 'captcha' => ''],
                'navigator' => ['previous' => ''],
            ]);
            self::assertTrue($prevWizard->isValid(), 'FormFlow Previous button (clear_submission=true) must not be blocked by CaptchaType.');

            $finishWizard = $buildWizard();
            $finishWizard->submit([
                'step2' => ['title' => 'Final', 'captcha' => ''],
                'navigator' => ['finish' => ''],
            ]);
            self::assertFalse($finishWizard->isValid(), 'FormFlow Finish button must still enforce CaptchaType.');

            /** @var string $resetFlowTypeClass */
            $resetFlowTypeClass = 'Symfony\\Component\\Form\\Flow\\Type\\ResetFlowType';
            if (class_exists($resetFlowTypeClass)) {
                /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedResetType */
                $resolvedResetType = $resetFlowTypeClass;
                $nonFlowWithFlowBtn = $collectionFactory->createNamedBuilder('regular', FormType::class)
                    ->add('reset_btn', $resolvedResetType)
                    ->add('name', TextType::class)
                    ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
                    ->getForm();
                $nonFlowWithFlowBtn->submit(['reset_btn' => '', 'name' => 'AttackerPayload', 'captcha' => '']);
                self::assertFalse($nonFlowWithFlowBtn->isValid(), 'ButtonFlowType with clear_submission=true on a regular non-FormFlow FormType must not bypass CaptchaType.');
            }
        }

        // 9j. With ValidatorExtension-style options (constraints defined + validation_groups skipping children via root, SubmitType button, closure, empty GroupSequence, or intermediate sub-form), unsynchronized scalar sub-form must mark root form invalid BEFORE priority-0 POST_SUBMIT / POST_VALIDATE listeners run without duplicating FormValidator errors
        $normalizeValidationGroups = static function (\Symfony\Component\OptionsResolver\Options $options, mixed $groups): mixed {
            if ($groups === false) {
                return [];
            }
            if (!$groups) {
                return null;
            }
            if (is_callable($groups) || is_object($groups)) {
                return $groups;
            }

            return (array) $groups;
        };
        $validatorLikeExtension = new class($normalizeValidationGroups) extends \Symfony\Component\Form\AbstractTypeExtension {
            public function __construct(private readonly \Closure $normalizer)
            {
            }

            public static function getExtendedTypes(): iterable
            {
                return [FormType::class];
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'constraints' => [],
                    'validation_groups' => null,
                ]);
                $resolver->setNormalizer('validation_groups', $this->normalizer);
            }
        };
        $submitValidatorLikeExtension = new class($normalizeValidationGroups) extends \Symfony\Component\Form\AbstractTypeExtension {
            public function __construct(private readonly \Closure $normalizer)
            {
            }

            public static function getExtendedTypes(): iterable
            {
                return [\Symfony\Component\Form\Extension\Core\Type\SubmitType::class];
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'validation_groups' => null,
                ]);
                $resolver->setNormalizer('validation_groups', $this->normalizer);
            }
        };
        $validatorLikeFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $workerStack)],
                [
                    FormType::class => [$validatorLikeExtension, new CaptchaFormTypeExtension(null, $workerStack, null, null, $verifier)],
                    \Symfony\Component\Form\Extension\Core\Type\SubmitType::class => [$submitValidatorLikeExtension],
                ],
            ))
            ->getFormFactory();
        $seenValidDuringPostValidate = null;
        $vgFalseSecSub = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $vgFalseRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class, null, ['validation_groups' => false])
            ->add('plainPassword', TextType::class)
            ->add($vgFalseSecSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidDuringPostValidate): void {
                $seenValidDuringPostValidate = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $vgFalseRoot->submit(['plainPassword' => 'attacker-pw', 'security' => 'scalar-bypass']);
        self::assertFalse($seenValidDuringPostValidate, 'Root form with validation_groups=false and unsynchronized CaptchaType sub-form must be invalid before priority-0 POST_SUBMIT / POST_VALIDATE runs.');
        self::assertCount(1, $vgFalseRoot->getErrors(true));

        // Case A: Unsynchronized root form itself with validation_groups=false must let FormValidator at priority 0 report its single error without duplicating it at priority 64
        $vgFalseUnsyncRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class, null, ['validation_groups' => false])
            ->add('plainPassword', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                if (!$e->getForm()->isSynchronized()) {
                    $e->getForm()->addError(new \Symfony\Component\Form\FormError('This value is not valid.'));
                }
            }, 0)
            ->getForm();
        $vgFalseUnsyncRoot->submit('scalar-bypass');
        self::assertFalse($vgFalseUnsyncRoot->isValid());
        self::assertCount(1, $vgFalseUnsyncRoot->getErrors(true), 'Unsynchronized root form with validation_groups=false must not duplicate FormValidator transformation error.');

        // Case B: Clicked SubmitType button with validation_groups=false must still mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE when CaptchaType sub-form is unsynchronized
        $seenValidOnBtnSkip = null;
        $btnSkipSecSub = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $btnSkipRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class)
            ->add('plainPassword', TextType::class)
            ->add('saveDraft', \Symfony\Component\Form\Extension\Core\Type\SubmitType::class, ['validation_groups' => false])
            ->add($btnSkipSecSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidOnBtnSkip): void {
                $seenValidOnBtnSkip = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $btnSkipRoot->submit(['plainPassword' => 'attacker-pw', 'saveDraft' => '', 'security' => 'scalar-bypass']);
        self::assertFalse($seenValidOnBtnSkip, 'Clicked SubmitType with validation_groups=false must mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE when CaptchaType sub-form is unsynchronized.');
        self::assertCount(1, $btnSkipRoot->getErrors(true));

        // Case C: Closure validation_groups returning [] (or empty GroupSequence) marks root invalid at priority 64, whereas closure returning literal false lets FormValidator report child transformation error at priority 0 without duplication
        $seenValidOnClosureEmpty = null;
        $closureEmptySecSub = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $closureEmptyRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class, null, [
            'validation_groups' => static fn (): array => [],
        ])
            ->add('plainPassword', TextType::class)
            ->add($closureEmptySecSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidOnClosureEmpty): void {
                $seenValidOnClosureEmpty = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $closureEmptyRoot->submit(['plainPassword' => 'attacker-pw', 'security' => 'scalar-bypass']);
        self::assertFalse($seenValidOnClosureEmpty, 'Closure validation_groups returning [] must mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE runs.');
        self::assertCount(1, $closureEmptyRoot->getErrors(true));

        $closureFalseSecSub = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $closureFalseRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class, null, [
            'validation_groups' => static fn (): bool => false,
        ])
            ->add('plainPassword', TextType::class)
            ->add($closureFalseSecSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $sec = $e->getForm()->get('security');
                if (!$sec->isSynchronized()) {
                    $sec->addError(new \Symfony\Component\Form\FormError('This value is not valid.'));
                }
            }, 0)
            ->getForm();
        $closureFalseRoot->submit(['plainPassword' => 'attacker-pw', 'security' => 'scalar-bypass']);
        self::assertFalse($closureFalseRoot->isValid());
        self::assertCount(1, $closureFalseRoot->getErrors(true), 'Closure validation_groups returning literal false must not duplicate FormValidator child transformation error.');

        $seenValidOnEmptySeq = null;
        $emptySeqObj = new class {
            /** @var list<string> */
            public array $groups = [];
        };
        $emptySeqSecSub = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $emptySeqRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class, null, [
            'validation_groups' => $emptySeqObj,
        ])
            ->add('plainPassword', TextType::class)
            ->add($emptySeqSecSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidOnEmptySeq): void {
                $seenValidOnEmptySeq = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $emptySeqRoot->submit(['plainPassword' => 'attacker-pw', 'security' => 'scalar-bypass']);
        self::assertFalse($seenValidOnEmptySeq, 'Empty GroupSequence validation_groups must mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE runs.');
        self::assertCount(1, $emptySeqRoot->getErrors(true));

        // Case D: Intermediate synchronized sub-form with validation_groups=false wrapping an inner unsynchronized CaptchaType sub-form must mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE
        $seenValidOnMidSkip = null;
        $midInnerSecSub = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $midSkipSub = $validatorLikeFactory->createNamedBuilder('section', FormType::class, null, ['validation_groups' => false])
            ->add($midInnerSecSub);
        $midSkipRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class)
            ->add('plainPassword', TextType::class)
            ->add($midSkipSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidOnMidSkip): void {
                $seenValidOnMidSkip = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $midSkipRoot->submit(['plainPassword' => 'attacker-pw', 'section' => ['security' => 'scalar-bypass']]);
        self::assertFalse($seenValidOnMidSkip, 'Intermediate sub-form with validation_groups=false wrapping unsynchronized CaptchaType sub-form must mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE.');
        self::assertCount(1, $midSkipRoot->getErrors(true));

        // Case E: Root validation_groups closure checking $f->isRoot() (mirroring FormValidator::$resolvedGroups inheritance) must not be re-invoked on child sub-forms or duplicate errors
        $rootOnlyClosureInnerSec = $validatorLikeFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $rootOnlyClosureMid = $validatorLikeFactory->createNamedBuilder('section', FormType::class)
            ->add($rootOnlyClosureInnerSec);
        $rootOnlyClosureRoot = $validatorLikeFactory->createNamedBuilder('account', FormType::class, null, [
            'validation_groups' => static fn (\Symfony\Component\Form\FormInterface $f): array => $f->isRoot() ? ['Default'] : [],
        ])
            ->add($rootOnlyClosureMid)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $sec = $e->getForm()->get('section')->get('security');
                if (!$sec->isSynchronized()) {
                    $sec->addError(new \Symfony\Component\Form\FormError('This value is not valid.'));
                }
            }, 0)
            ->getForm();
        $rootOnlyClosureRoot->submit(['section' => ['security' => 'scalar-bypass']]);
        self::assertFalse($rootOnlyClosureRoot->isValid());
        self::assertCount(1, $rootOnlyClosureRoot->getErrors(true), 'Root validation_groups closure must not be re-invoked on child sub-forms.');

        // Case F: FormFlowType default validation_groups closure typed fn(FormFlowInterface $flow) must not crash with TypeError when a step contains an unsynchronized CaptchaType sub-form
        if (class_exists($flowTypeClass) && class_exists($navigatorTypeClass)) {
            $flowStepType = new class extends \Symfony\Component\Form\AbstractType {
                public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
                {
                    $sec = $builder->create('security', FormType::class)
                        ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
                    $builder->add('title', TextType::class)->add($sec);
                }
            };
            $flowValidatorFactory = Forms::createFormFactoryBuilder()
                ->addExtension(new PreloadedExtension(
                    [new CaptchaType($verifier, $workerStack), $flowStepType],
                    [
                        FormType::class => [$validatorLikeExtension, new CaptchaFormTypeExtension(null, $workerStack, null, null, $verifier)],
                        \Symfony\Component\Form\Extension\Core\Type\SubmitType::class => [$submitValidatorLikeExtension],
                    ],
                ))
                ->getFormFactory();
            /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedFlowTypeForVg */
            $resolvedFlowTypeForVg = $flowTypeClass;
            /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedNavTypeForVg */
            $resolvedNavTypeForVg = $navigatorTypeClass;
            $flowVgBuilder = $flowValidatorFactory->createNamedBuilder('wizard', $resolvedFlowTypeForVg, ['currentStep' => 'step2'], [
                'step_property_path' => '[currentStep]',
            ]);
            if (method_exists($flowVgBuilder, 'addStep')) {
                $flowVgBuilder->addStep('step1', FormType::class);
                $flowVgBuilder->addStep('step2', $flowStepType::class);
            }
            $flowVgBuilder->add('navigator', $resolvedNavTypeForVg);
            $flowVgForm = $flowVgBuilder->getForm();
            $flowVgForm->submit([
                'step2' => ['title' => 'Attack', 'security' => 'scalar-bypass'],
                'navigator' => ['finish' => ''],
            ]);
            self::assertFalse($flowVgForm->isValid());
            self::assertCount(1, $flowVgForm->getErrors(true));
        }

        // 9k. Two programmatic unnamed root forms submitted in the same request with distinct valid tokens must both pass (while reusing a spent token still fails)
        $batchReq = Request::create('/api/batch', 'POST');
        $workerStack->push($batchReq);
        try {
            $batchTok1 = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
            $batchTok2 = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
            self::assertNotNull($batchTok1);
            self::assertNotNull($batchTok2);

            $batchForm1 = $workerFactory->createNamedBuilder('', FormType::class)
                ->add('name', TextType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
                ->getForm();
            $batchForm1->submit(['name' => 'Item 1', '_captcha_token' => $batchTok1]);
            self::assertTrue($batchForm1->isValid());

            $batchForm2 = $workerFactory->createNamedBuilder('', FormType::class)
                ->add('name', TextType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
                ->getForm();
            $batchForm2->submit(['name' => 'Item 2', '_captcha_token' => $batchTok2]);
            self::assertTrue($batchForm2->isValid(), 'Second programmatic unnamed root form with its own distinct valid _captcha_token must succeed.');

            $batchFormReplay = $workerFactory->createNamedBuilder('', FormType::class)
                ->add('name', TextType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
                ->getForm();
            $batchFormReplay->submit(['name' => 'Item 3', '_captcha_token' => $batchTok1]);
            self::assertFalse($batchFormReplay->isValid(), 'Reusing a spent _captcha_token on another unnamed root form must still fail.');
        } finally {
            $workerStack->pop();
        }

        // 9l. Symfony 8.2+ PolymorphicCollectionType plural "prototypes" attribute (array<string, FormInterface>) strips empty _hp_website extraData and enforces filled honeypots on 0-entry submissions
        $multiProtoType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $entryClass */
                $entryClass = $options['entry_class'];
                $proto = $builder->create('__name__', $entryClass)->getForm();
                $builder->setAttribute('prototypes', ['comment' => $proto]);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setRequired('entry_class');
                $resolver->setAllowedTypes('entry_class', 'string');
            }
        };

        $polyCleanForm = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('blocks', $multiProtoType::class, ['entry_class' => $collectionEntryType::class])
            ->getForm();
        $polyCleanForm->submit(['blocks' => [], '_hp_website' => '']);
        self::assertSame([], $polyCleanForm->getExtraData(), 'Unnamed root form with plural "prototypes" attribute must strip empty _hp_website from extraData.');
        self::assertTrue($polyCleanForm->isValid());

        $polySpamForm = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('blocks', $multiProtoType::class, ['entry_class' => $collectionEntryType::class])
            ->getForm();
        $polySpamForm->submit(['blocks' => [], '_hp_website' => 'https://spam-bot.example']);
        self::assertFalse($polySpamForm->isValid(), 'Unnamed root form with plural "prototypes" attribute must reject filled honeypot on 0-entry submissions.');

        // Prototype-less CollectionType / LiveCollectionType (prototype=false) with compound entry_type containing CaptchaType
        $noProtoClean = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $noProtoClean->submit(['items' => [], '_hp_website' => '']);
        self::assertSame([], $noProtoClean->getExtraData(), 'Prototype-less CollectionType (LiveCollectionType) with compound entry_type must strip empty _hp_website from extraData on 0-entry submit.');
        self::assertTrue($noProtoClean->isValid());

        $noProtoSpam = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $noProtoSpam->submit(['items' => [], '_hp_website' => 'https://spam-bot.example']);
        self::assertFalse($noProtoSpam->isValid(), 'Prototype-less CollectionType (LiveCollectionType) with compound entry_type must enforce root honeypot on 0-entry submit.');

        $noProtoScalar = $collectionFactory->createNamedBuilder('order', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $collectionEntryType::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $noProtoScalar->submit(['items' => 'scalar-bypass']);
        self::assertFalse($noProtoScalar->isValid(), 'Prototype-less CollectionType with compound entry_type must reject unsynchronized scalar submissions.');

        // Prototype-less CollectionType whose entry_type adds CaptchaType in FormEvents::PRE_SET_DATA (data === null) and has prototype_options=['disabled' => true]
        $preSetDataEntryType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('title', TextType::class);
                $builder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SET_DATA, static function (\Symfony\Component\Form\FormEvent $event): void {
                    if ($event->getData() === null) {
                        $event->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
                    }
                });
            }
        };

        $preSetNoProtoClean = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $preSetDataEntryType::class,
                'allow_add' => true,
                'prototype' => false,
                'prototype_options' => ['disabled' => true],
            ])
            ->getForm();
        $preSetNoProtoClean->submit(['items' => [], '_hp_website' => '']);
        self::assertSame([], $preSetNoProtoClean->getExtraData(), 'Prototype-less CollectionType with PRE_SET_DATA CaptchaType and prototype_options=[disabled=>true] must strip empty _hp_website.');
        self::assertTrue($preSetNoProtoClean->isValid());

        $preSetNoProtoSpam = $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $preSetDataEntryType::class,
                'allow_add' => true,
                'prototype' => false,
                'prototype_options' => ['disabled' => true],
            ])
            ->getForm();
        $preSetNoProtoSpam->submit(['items' => [], '_hp_website' => 'https://spam-bot.example']);
        self::assertFalse($preSetNoProtoSpam->isValid(), 'Prototype-less CollectionType with PRE_SET_DATA CaptchaType and prototype_options=[disabled=>true] must reject filled honeypot.');

        // 9m. Symfony Form form_attr / HTML5 external <form id="..."> association forwards formAttr to CaptchaWidget token and honeypot inputs
        $widgetForFormAttr = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['*'])),
            $altcha,
        );
        $widgetForFormAttr->form = 'contact';
        $widgetForFormAttr->formAttr = '  form_checkout  ';
        self::assertSame('form_checkout', $widgetForFormAttr->getResolvedFormAttr());
        $widgetForFormAttr->formAttr = '   ';
        self::assertNull($widgetForFormAttr->getResolvedFormAttr());

        $bundleRoot = \dirname(__DIR__, 2);
        $latestFormTheme = (string) file_get_contents($bundleRoot . '/templates/form/captcha_widget.html.twig');
        $latestWidgetTwig = (string) file_get_contents($bundleRoot . '/templates/components/captcha_widget.html.twig');
        self::assertStringContainsString(':formAttr=', $latestFormTheme, 'Form theme must forward attr.form to CaptchaWidget formAttr prop.');
        self::assertSame(2, substr_count($latestWidgetTwig, 'form="{{ resolvedFormAttr }}"'), 'Both honeypot and hidden token inputs must render form="{{ resolvedFormAttr }}" when set.');

        // 9n. Named root forms submitted with top-level _hp_website in Request must enforce honeypot even when 0 CollectionType items run CaptchaType::POST_SUBMIT (without duplicating errors when CaptchaType does run)
        $namedHpFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new \Symfony\Component\Form\Extension\HttpFoundation\HttpFoundationExtension())
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $workerStack)],
                [FormType::class => [new CaptchaFormTypeExtension(null, $workerStack, null, null, $verifier)]],
            ))
            ->getFormFactory();

        $namedHpReq = Request::create('/order', 'POST', [
            'order' => ['items' => []],
            '_hp_website' => 'https://spam-bot.example',
        ]);
        $workerStack->push($namedHpReq);
        try {
            $namedZeroItemsForm = $namedHpFactory->createNamedBuilder('order', FormType::class)
                ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $collectionEntryType::class,
                    'allow_add' => true,
                ])
                ->getForm();
            $namedZeroItemsForm->handleRequest($namedHpReq);
            self::assertTrue($namedZeroItemsForm->isSubmitted());
            self::assertFalse($namedZeroItemsForm->isValid(), 'Named root form with 0 submitted CollectionType items must reject top-level _hp_website from Request.');
            self::assertCount(1, $namedZeroItemsForm->getErrors(true));

            $namedDynAddedForm = $namedHpFactory->createNamedBuilder('order', FormType::class)
                ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use ($collectionEntryType): void {
                    $e->getForm()->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => $collectionEntryType::class,
                        'allow_add' => true,
                    ]);
                })
                ->getForm();
            $namedDynAddedForm->handleRequest($namedHpReq);
            self::assertFalse($namedDynAddedForm->isValid(), 'Named root form that adds a CollectionType in PRE_SUBMIT with 0 items must also reject top-level _hp_website.');
            self::assertCount(1, $namedDynAddedForm->getErrors(true));
        } finally {
            $workerStack->pop();
        }

        $namedDirectHpReq = Request::create('/contact', 'POST', [
            'contact' => ['name' => 'Bot', 'captcha' => ''],
            '_hp_website' => 'https://spam-bot.example',
        ]);
        $workerStack->push($namedDirectHpReq);
        try {
            $namedDirectForm = $namedHpFactory->createNamedBuilder('contact', FormType::class)
                ->add('name', TextType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'profile'])
                ->getForm();
            $namedDirectForm->handleRequest($namedDirectHpReq);
            self::assertFalse($namedDirectForm->isValid());
            self::assertCount(1, $namedDirectForm->getErrors(true), 'Top-level _hp_website handled by CaptchaType child must not also attach a duplicate error on root form.');
        } finally {
            $workerStack->pop();
        }

        // 9o. Nested CollectionType (CollectionType -> CollectionType -> entry_type with CaptchaType):
        // (1) PATCH (clearMissing=false) omitting outer collection must preserve pre-populated inner entries and enforce CaptchaType.
        // (2) Nested prototype-less (prototype=false) CollectionType must strip empty _hp_website extraData and reject filled honeypot on 0-entry submits.
        $nestedPatchGridForm = $collectionFactory->createNamedBuilder('grid', FormType::class, [
            'name' => 'Matrix',
            'rows' => [
                0 => [
                    0 => ['title' => 'Existing Cell'],
                ],
            ],
        ])
            ->setMethod('PATCH')
            ->add('name', TextType::class)
            ->add('rows', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => \Symfony\Component\Form\Extension\Core\Type\CollectionType::class,
                'allow_add' => true,
                'allow_delete' => true,
                'entry_options' => [
                    'entry_type' => $collectionEntryType::class,
                    'allow_add' => true,
                    'allow_delete' => true,
                ],
            ])
            ->getForm();
        $nestedPatchGridForm->submit(['name' => 'Attacker'], false);
        self::assertFalse($nestedPatchGridForm->isValid(), 'Partial PATCH omitting outer nested CollectionType must still enforce inner CaptchaType.');
        self::assertCount(1, $nestedPatchGridForm->getErrors(true));
        /** @var array{name: string, rows: array<int, array<int, array{title: string}>>} $nestedPatchData */
        $nestedPatchData = $nestedPatchGridForm->getData();
        self::assertSame('Existing Cell', $nestedPatchData['rows'][0][0]['title'] ?? null, 'Partial PATCH omitting outer nested CollectionType must preserve pre-populated inner entries.');

        $createNestedNoProtoCube = static fn () => $collectionFactory->createNamedBuilder('', FormType::class)
            ->add('cube', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => \Symfony\Component\Form\Extension\Core\Type\CollectionType::class,
                'allow_add' => true,
                'prototype' => false,
                'entry_options' => [
                    'entry_type' => \Symfony\Component\Form\Extension\Core\Type\CollectionType::class,
                    'allow_add' => true,
                    'prototype' => false,
                    'entry_options' => [
                        'entry_type' => $collectionEntryType::class,
                        'allow_add' => true,
                        'prototype' => false,
                    ],
                ],
            ])
            ->getForm();

        $nestedNoProtoClean = $createNestedNoProtoCube();
        $nestedNoProtoClean->submit(['cube' => [], '_hp_website' => '']);
        self::assertSame([], $nestedNoProtoClean->getExtraData(), 'Nested prototype=false CollectionType must strip empty _hp_website from unnamed root form extraData.');
        self::assertTrue($nestedNoProtoClean->isValid());

        $nestedNoProtoSpam = $createNestedNoProtoCube();
        $nestedNoProtoSpam->submit(['cube' => [], '_hp_website' => 'https://spam-bot.example']);
        self::assertFalse($nestedNoProtoSpam->isValid(), 'Nested prototype=false CollectionType must enforce honeypot on 0-entry submission.');

        // 9p. (1) Linear O(N) memoization across nestable prototype=false entry_types registries (preventing O(N!) factorial form-probe explosion)
        //     and UnitEnum / object option differentiation in buildProbeSignature().
        //     (2) Preserving non-CAPTCHA scalar sibling entries (e.g. TextType) bit-for-bit on partial PATCH (clearMissing=false).
        $probeBuildCounter = 0;
        $polyRegistry = [];
        $polyContainerNoProtoType = new class extends \Symfony\Component\Form\AbstractType {
            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'entry_types' => [],
                    'entry_options' => [],
                ]);
            }
        };
        $onBlockBuild = function (\Symfony\Component\Form\FormBuilderInterface $builder) use (&$probeBuildCounter, &$polyRegistry, $polyContainerNoProtoType): void {
            ++$probeBuildCounter;
            $builder->add('children', $polyContainerNoProtoType::class, ['entry_types' => $polyRegistry]);
        };
        $b1 = new class($onBlockBuild) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly \Closure $cb)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $b, array $o): void
            {
                ($this->cb)($b);
            }
        };
        $b2 = new class($onBlockBuild) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly \Closure $cb)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $b, array $o): void
            {
                ($this->cb)($b);
            }
        };
        $b3 = new class($onBlockBuild) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly \Closure $cb)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $b, array $o): void
            {
                ($this->cb)($b);
            }
        };
        $b4 = new class($onBlockBuild) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly \Closure $cb)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $b, array $o): void
            {
                ($this->cb)($b);
            }
        };
        $b5 = new class($onBlockBuild) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly \Closure $cb)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $b, array $o): void
            {
                ($this->cb)($b);
            }
        };
        $b6 = new class($onBlockBuild) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly \Closure $cb)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $b, array $o): void
            {
                ($this->cb)($b);
            }
        };
        $polyRegistry = [
            'b1' => $b1::class,
            'b2' => $b2::class,
            'b3' => $b3::class,
            'b4' => $b4::class,
            'b5' => $b5::class,
            'b6' => $b6::class,
        ];
        self::assertCount(6, array_unique($polyRegistry));
        $enumConditionalType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                if (($options['provider_mode'] ?? null) === CaptchaProvider::ALTCHA) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults(['provider_mode' => CaptchaProvider::DISABLED]);
            }
        };

        $polyProbeFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $workerStack), $polyContainerNoProtoType, $b1, $b2, $b3, $b4, $b5, $b6, $enumConditionalType],
                [FormType::class => [new CaptchaFormTypeExtension(null, $workerStack, null, null, $verifier)]],
            ))
            ->getFormFactory();

        $layoutRoot = $polyProbeFactory->createNamedBuilder('', FormType::class)
            ->add('blocks', $polyContainerNoProtoType::class, ['entry_types' => $polyRegistry])
            ->getForm();
        $layoutRoot->submit(['blocks' => []]);
        self::assertLessThanOrEqual(24, $probeBuildCounter, 'Nestable prototype=false entry_types must memoize in O(N) instead of O(N!) permutations.');

        $enumSpamForm = $polyProbeFactory->createNamedBuilder('', FormType::class)
            ->add('blocks', $polyContainerNoProtoType::class, [
                'entry_types' => [
                    'readonly' => $enumConditionalType::class,
                    'public' => $enumConditionalType::class,
                ],
                'entry_options' => [
                    'readonly' => ['provider_mode' => CaptchaProvider::DISABLED],
                    'public' => ['provider_mode' => CaptchaProvider::ALTCHA],
                ],
            ])
            ->getForm();
        $enumSpamForm->submit(['blocks' => [], '_hp_website' => 'https://spam-bot.example']);
        self::assertFalse($enumSpamForm->isValid(), 'Distinct UnitEnum entry_options cases on the same entry_type class must not collide in buildProbeSignature().');

        // Pre-populated scalar sibling entry alongside a CaptchaType entry in an allow_delete collection omitted on PATCH (clearMissing=false)
        $patchTokForSibling = $this->solveChallenge($altcha->createChallenge(5000, 'profile'));
        self::assertNotNull($patchTokForSibling);
        $mixedCollectionBuilder = $polyProbeFactory->createNamedBuilder('post', FormType::class, [
            'title' => 'Original Title',
            'blocks' => [
                0 => 'Important Existing Note',
            ],
        ])
            ->setMethod('PATCH')
            ->add('title', TextType::class)
            ->add('blocks', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => TextType::class,
                'allow_delete' => true,
            ]);
        $mixedCollectionForm = $mixedCollectionBuilder->getForm();
        $mixedCollectionForm->get('blocks')->add('1', CaptchaType::class, ['form_code' => 'profile']);
        $patchSiblingReq = Request::create('/post', 'PATCH', ['_captcha_token' => $patchTokForSibling]);
        $workerStack->push($patchSiblingReq);
        try {
            $mixedCollectionForm->submit(['title' => 'Updated Title'], false);
            self::assertTrue($mixedCollectionForm->isValid());
            /** @var array{title: string, blocks: array<int, ?string>} $mixedResult */
            $mixedResult = $mixedCollectionForm->getData();
            self::assertSame('Important Existing Note', $mixedResult['blocks'][0] ?? null, 'Partial PATCH omitting collection must not wipe non-CAPTCHA scalar sibling entries to null.');
        } finally {
            $workerStack->pop();
        }

        // 10. Passing inherit_data=true or compound=true to CaptchaType fails fast at form build time
        try {
            $factory->createBuilder(CaptchaType::class, null, ['inherit_data' => true]);
            self::fail('Expected InvalidOptionsException when inherit_data=true is passed to CaptchaType.');
        } catch (InvalidOptionsException) {
            $this->addToAssertionCount(1);
        }

        // 11. Non-CAPTCHA root form with prototype=false PolymorphicCollectionType must not re-probe prototypes in POST_SUBMIT
        $probeBuildCounter = 0;
        $nonCaptchaRoot = $polyProbeFactory->createNamedBuilder('non_captcha', FormType::class)
            ->add('blocks', $polyContainerNoProtoType::class, ['entry_types' => $polyRegistry])
            ->getForm();
        $nonCaptchaRoot->submit(['blocks' => []]);
        self::assertSame(6, $probeBuildCounter, 'Non-CAPTCHA root form must probe prototypes only once per submit (1 * 6 = 6, not 2 * 6 = 12 or 3 * 6 = 18).');

        // 12. CaptchaWidget template must pass explicit locale to |trans calls
        $widgetTemplate = (string) file_get_contents(dirname(__DIR__, 2) . '/templates/components/captcha_widget.html.twig');
        self::assertSame(0, preg_match('/\|trans(?![\s\S]{0,1}\()/', $widgetTemplate), 'All |trans filters in captcha_widget.html.twig must pass explicit this.locale.');

        // 13. Custom form type with getParent() => CaptchaType::class must be enforced on PATCH, empty CollectionType honeypot, and validation_groups=false
        $customCaptchaType = new class extends \Symfony\Component\Form\AbstractType {
            public function getParent(): string
            {
                return CaptchaType::class;
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults(['form_code' => 'profile']);
            }
        };
        $customCaptchaFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $workerStack), $customCaptchaType],
                [FormType::class => [new CaptchaFormTypeExtension(null, $workerStack, null, null, $verifier)]],
            ))
            ->getFormFactory();

        // 13a. Direct PATCH (clearMissing=false) omitting custom CaptchaType child must fail
        $customPatchForm = $customCaptchaFactory->createNamedBuilder('contact', FormType::class)
            ->setMethod('PATCH')
            ->add('email', TextType::class)
            ->add('captcha', $customCaptchaType::class)
            ->getForm();
        $customPatchForm->submit(['email' => 'bot@evil.com'], false);
        self::assertFalse($customPatchForm->isValid(), 'PATCH omitting a custom form type whose getParent() is CaptchaType::class must fail validation.');

        // 13b. Empty prototype=false CollectionType with custom CaptchaType entry must enforce root honeypot and strip extraData
        $customColForm = $customCaptchaFactory->createNamedBuilder('', FormType::class)
            ->add('email', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $customCaptchaType::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $customColForm->submit(['email' => 'bot@evil.com', 'items' => [], '_hp_website' => 'https://bot.example']);
        self::assertFalse($customColForm->isValid(), 'Empty CollectionType with getParent()=CaptchaType::class entry must reject filled root honeypot.');
        self::assertSame([], $customColForm->getExtraData(), 'Auxiliary honeypot key must be stripped from extraData when entry_type inherits from CaptchaType::class.');

        // 14. captcha_widget.html.twig must fall back to English labels when optional symfony/translation is absent (identity translator)
        $twig = new \Twig\Environment(new \Twig\Loader\FilesystemLoader(dirname(__DIR__, 2) . '/templates'));
        $twig->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));
        $noTransSettings = new StaticCaptchaSettingsProvider(new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['*'],
        ));
        $noTransWidget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget($noTransSettings, $altcha);
        $noTransWidget->form = 'profile';
        $renderedNoTrans = $twig->render('components/captcha_widget.html.twig', ['this' => $noTransWidget]);
        self::assertStringNotContainsString('widget.altcha.label_idle', $renderedNoTrans, 'Widget template must not leak raw dotted translation keys when symfony/translation is not installed.');
        self::assertStringContainsString('not a robot', $renderedNoTrans, 'Widget template must render English fallback labels when symfony/translation is absent.');
        self::assertStringNotContainsString('error.token_missing', $renderedNoTrans);
        self::assertStringContainsString('Please complete the security verification.', $renderedNoTrans);

        // 15. CaptchaVerifier::extractRequestFields() extracts token and honeypot in a single call
        $jsonSingleReadReq = Request::create(
            '/api/contact',
            'POST',
            [],
            [],
            [],
            ['CONTENT_TYPE' => 'application/json'],
            json_encode(['_captcha_token' => 'tok-once', '_hp_website' => 'hp-once'], \JSON_THROW_ON_ERROR),
        );
        self::assertSame(
            ['token' => 'tok-once', 'honeypot' => 'hp-once'],
            $verifier->extractRequestFields($jsonSingleReadReq),
        );

        $this->expectException(InvalidOptionsException::class);
        $factory->createBuilder(CaptchaType::class, null, ['compound' => true]);
    }

    public function testLiveComponentFormIdentityAndFormExtensionEdgeCases(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['*'],
            honeypotEnabled: true,
        );
        $altcha = new AltchaService('strong-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(new StaticCaptchaSettingsProvider($settings), $altcha, new TurnstileService());
        $requestStack = new RequestStack();
        $requestStack->push(Request::create('/contact', 'POST'));

        // 1. Pre-built FormView LiveComponent ($form === null, $formView !== null, $formName === 'contact') must NOT falsely match a separate regular form named 'contact'
        $preBuiltViewComponent = new class {
            /** @var array<string, mixed> */
            public array $formValues = [];
            public bool $isValidated = false;
            public ?string $formName = 'contact';
            private ?\Symfony\Component\Form\FormInterface $form = null;
            private ?\Symfony\Component\Form\FormView $formView = null;

            public function setFormRef(?\Symfony\Component\Form\FormInterface $form): void
            {
                $this->form = $form;
            }

            public function setPreBuiltView(\Symfony\Component\Form\FormView $view): void
            {
                $this->formView = $view;
            }

            public function submitFormOnRender(): void
            {
            }

            public function getFormName(): string
            {
                return (string) $this->formName;
            }

            public function getFormRef(): ?\Symfony\Component\Form\FormInterface
            {
                return $this->form;
            }

            public function getViewRef(): ?\Symfony\Component\Form\FormView
            {
                return $this->formView;
            }
        };
        $preBuiltViewComponent->setFormRef(null);
        $preBuiltViewComponent->setPreBuiltView(new \Symfony\Component\Form\FormView());

        // 2. Earlier component with an uninitialized typed FormInterface property must NOT abort detection of the real LiveComponent behind it
        $uninitComponent = new class {
            /** @var array<string, mixed> */
            public array $formValues = [];
            public bool $isValidated = false;
            public \Symfony\Component\Form\FormInterface $form;

            public function submitFormOnRender(): void
            {
            }

            public function getFormName(): string
            {
                return 'other';
            }
        };

        $realOwner = new class {
            /** @var array<string, mixed> */
            public array $formValues = [];
            public bool $isValidated = false;
            public ?string $formName = 'real_live';
            public ?\Symfony\Component\Form\FormInterface $form = null;

            public function submitFormOnRender(): void
            {
            }

            public function getFormName(): string
            {
                return (string) $this->formName;
            }
        };

        $wrap = static fn (object $comp): object => new class($comp) {
            public function __construct(private readonly object $component)
            {
            }

            public function getComponent(): object
            {
                return $this->component;
            }
        };

        $stack = new \ArrayObject([$wrap($preBuiltViewComponent)]);
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack, componentStack: $stack)], [
                FormType::class => [new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier)],
            ]))
            ->getFormFactory();

        $separateRegularForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        self::assertFalse(
            $separateRegularForm->createView()['captcha']->vars['captcha_in_live_form'],
            'Separate regular form named "contact" must not be misclassified as a LiveComponent whose $form is null.',
        );

        $realLiveForm = $factory->createNamedBuilder('real_live', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $realOwner->form = $realLiveForm;
        $stack->exchangeArray([$wrap($uninitComponent), $wrap($realOwner)]);
        self::assertTrue(
            $realLiveForm->createView()['captcha']->vars['captcha_in_live_form'],
            'Uninitialized typed property on an earlier mounted component must not abort LiveComponent detection.',
        );

        // 3. CollectionType with allow_add=false must not probe entry_type on PRE_SUBMIT, and allow_add=true must probe only once per submit
        $countingType = new class extends \Symfony\Component\Form\AbstractType {
            public int $buildCount = 0;

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                ++$this->buildCount;
                $builder->add('label', TextType::class);
            }
        };
        $probeFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $countingType,
            ], [
                FormType::class => [new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier)],
            ]))
            ->getFormFactory();

        $noAddForm = $probeFactory->createNamedBuilder('noadd', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $countingType::class,
                'allow_add' => false,
            ])
            ->getForm();
        $noAddForm->submit(['items' => []]);
        self::assertSame(0, $countingType->buildCount, 'CollectionType with allow_add=false must not probe entry_type during PRE_SUBMIT.');

        $allowAddForm = $probeFactory->createNamedBuilder('withadd', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $countingType::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $allowAddForm->submit(['items' => []]);
        self::assertSame(1, $countingType->buildCount, 'PRE_SUBMIT priority 256 and -256 must share probe memoization so entry_type is built at most once per submit.');

        // 4. GroupSequence([[]]) must mark root invalid before priority-0 POST_SUBMIT / POST_VALIDATE for both direct and nested unsynchronized CAPTCHA branches
        $nestedEmptySeq = new class {
            /** @var list<list<string>> */
            public array $groups = [[]];
        };
        $vgFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
            ], [
                FormType::class => [
                    new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier),
                    new class extends \Symfony\Component\Form\AbstractTypeExtension {
                        public static function getExtendedTypes(): iterable
                        {
                            return [FormType::class];
                        }

                        public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
                        {
                            $resolver->setDefaults([
                                'constraints' => [],
                                'validation_groups' => null,
                            ]);
                        }
                    },
                ],
            ]))
            ->getFormFactory();

        $seenValidDirect = null;
        $directSeqSub = $vgFactory->createNamedBuilder('security', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $directSeqRoot = $vgFactory->createNamedBuilder('account', FormType::class, null, [
            'validation_groups' => $nestedEmptySeq,
        ])
            ->add($directSeqSub)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidDirect): void {
                $seenValidDirect = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $directSeqRoot->submit(['security' => 'scalar-bypass']);
        self::assertFalse($seenValidDirect, 'GroupSequence([[]]) must reject direct unsynchronized CAPTCHA sub-form before priority-0 POST_SUBMIT / POST_VALIDATE.');

        $seenValidGrand = null;
        $grandCaptcha = $vgFactory->createNamedBuilder('grand', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
        $midOverride = $vgFactory->createNamedBuilder('mid', FormType::class, null, [
            'validation_groups' => ['Default'],
        ])->add($grandCaptcha);
        $grandSeqRoot = $vgFactory->createNamedBuilder('account', FormType::class, null, [
            'validation_groups' => $nestedEmptySeq,
        ])
            ->add($midOverride)
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenValidGrand): void {
                $seenValidGrand = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $grandSeqRoot->submit(['mid' => ['grand' => 'scalar-bypass']]);
        self::assertFalse($seenValidGrand, 'GroupSequence([[]]) on root must override child validation_groups and reject unsynchronized grandchild before priority-0 POST_SUBMIT / POST_VALIDATE.');

        // 5. Priority-0 PRE_SUBMIT listener on an omitted PATCH CollectionType (allow_delete=true) must never receive the internal stdClass sentinel
        $seenEntryTypes = [];
        $itemType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('name', TextType::class);
                if ($options['with_captcha']) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('with_captcha', false);
            }
        };
        $patchExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $patchFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $itemType,
            ], [
                FormType::class => [$patchExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$patchExt],
            ]))
            ->getFormFactory();
        $patchItemsBuilder = $patchFactory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'entry_type' => $itemType::class,
            'allow_delete' => true,
        ]);
        $patchItemsBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenEntryTypes): void {
            $d = $e->getData();
            if (is_array($d)) {
                foreach ($d as $k => $v) {
                    $seenEntryTypes[$k] = get_debug_type($v);
                }
            }
        }, 0);
        $patchRoot = $patchFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add($patchItemsBuilder)
            ->getForm();
        $patchRoot->get('items')->add('0', $itemType::class, ['with_captcha' => false]);
        $patchRoot->get('items')->add('1', $itemType::class, ['with_captcha' => true]);
        $patchRoot->submit([], false);
        self::assertFalse($patchRoot->isValid(), 'Omitted PATCH collection entry with CaptchaType must still fail validation.');
        self::assertTrue($patchRoot->get('items')->has('0'), 'Non-CAPTCHA sibling entry must still be preserved by ResizeFormListener.');
        self::assertArrayNotHasKey(0, $seenEntryTypes, 'Internal stdClass sentinel must not leak into priority-0 PRE_SUBMIT listeners.');

        // 6. Custom non-CollectionType with allow_delete=false must not receive stdClass sentinel in priority-0 PRE_SUBMIT listener
        $nonCollSeen = null;
        $allowDeleteSub = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('title', TextType::class);
                $builder->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('allow_delete', false);
            }
        };
        $nonCollExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $nonCollFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $allowDeleteSub,
            ], [
                FormType::class => [$nonCollExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$nonCollExt],
            ]))
            ->getFormFactory();
        $nonCollBuilder = $nonCollFactory->createNamedBuilder('settings', $allowDeleteSub::class);
        $nonCollBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$nonCollSeen): void {
            $nonCollSeen = $e->getData();
        }, 0);
        $nonCollRoot = $nonCollFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add($nonCollBuilder)
            ->getForm();
        $nonCollRoot->submit([], false);
        self::assertFalse($nonCollRoot->isValid());
        self::assertSame([], $nonCollSeen, 'Non-CollectionType with allow_delete=false must receive [] instead of stdClass sentinels.');

        // 7. Priority-256 probedTypes holds strong object references so spl_object_id() reuse during priority-0 replacement cannot hide a new CaptchaType
        $dynamicOptClass = new class(false) {
            public function __construct(public bool $withCaptcha)
            {
            }
        };
        $optClassName = $dynamicOptClass::class;
        $dynamicEntry = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('name', TextType::class);
                $cb = $options['cb'];
                if (is_object($cb) && property_exists($cb, 'withCaptcha') && $cb->withCaptcha) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('cb', null);
            }
        };
        $objReuseExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $objReuseFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $dynamicEntry,
            ], [
                FormType::class => [$objReuseExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$objReuseExt],
            ]))
            ->getFormFactory();
        $oldCb = new $optClassName(false);
        $oldCbId = spl_object_id($oldCb);
        $reusedNewId = null;
        $reuseRoot = $objReuseFactory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $dynamicEntry::class,
                'allow_add' => true,
                'prototype' => false,
                'entry_options' => ['cb' => $oldCb],
            ])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use ($dynamicEntry, $optClassName, $oldCbId, &$reusedNewId): void {
                $form = $e->getForm();
                $form->remove('items');
                $replacement = new $optClassName(true);
                $reusedNewId = spl_object_id($replacement);
                $form->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $dynamicEntry::class,
                    'allow_add' => true,
                    'prototype' => false,
                    'entry_options' => ['cb' => $replacement],
                ]);
                self::assertNotSame($oldCbId, $reusedNewId, 'Strong ref in probedObjects must prevent spl_object_id() reuse during PRE_SUBMIT.');
            }, 0)
            ->getForm();
        unset($oldCb);
        $reuseRoot->submit(['_hp_website' => 'spam', '_captcha_token' => 'tok']);
        self::assertInstanceOf(\Symfony\Component\Form\Form::class, $reuseRoot);
        self::assertSame([], $reuseRoot->getExtraData(), 'Newly added CaptchaType entry_type must strip aux keys from extraData.');

        // 8. Custom non-CollectionType with allow_delete=true must NOT receive stdClass sentinel in priority-0 PRE_SUBMIT listener
        $customTrueSeen = null;
        $allowDeleteTrueSub = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('title', TextType::class);
                $builder->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('allow_delete', true);
            }
        };
        $trueExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $trueFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $allowDeleteTrueSub,
            ], [
                FormType::class => [$trueExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$trueExt],
            ]))
            ->getFormFactory();
        $trueBuilder = $trueFactory->createNamedBuilder('settings', $allowDeleteTrueSub::class);
        $trueBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$customTrueSeen): void {
            $customTrueSeen = $e->getData();
        }, 0);
        $trueRoot = $trueFactory->createNamedBuilder('profile', FormType::class)
            ->setMethod('PATCH')
            ->add($trueBuilder)
            ->getForm();
        $trueRoot->submit([], false);
        self::assertFalse($trueRoot->isValid());
        self::assertSame([], $customTrueSeen, 'Non-collection type with allow_delete=true must not receive stdClass sentinel at priority 0.');

        // 9. Scalar submission wiping CollectionType(allow_add=false, allow_delete=true) must stay marked unsynchronized-CAPTCHA
        $wipedItemType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('captcha', CaptchaType::class, ['form_code' => 'profile']);
            }
        };
        $wipedExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $wipedFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $wipedItemType,
            ], [
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$wipedExt],
                FormType::class => [
                    $wipedExt,
                    new class extends \Symfony\Component\Form\AbstractTypeExtension {
                        public static function getExtendedTypes(): iterable
                        {
                            return [FormType::class];
                        }

                        public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
                        {
                            $resolver->setDefaults(['constraints' => [], 'validation_groups' => null]);
                        }
                    },
                ],
            ]))
            ->getFormFactory();
        $wipedSeenValid = null;
        $wipedRoot = $wipedFactory->createNamedBuilder('profile', FormType::class, ['items' => [['captcha' => '']]], [
            'validation_groups' => false,
        ])
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $wipedItemType::class,
                'allow_add' => false,
                'allow_delete' => true,
            ])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$wipedSeenValid): void {
                $wipedSeenValid = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $wipedRoot->submit(['items' => 'scalar-wipe']);
        self::assertFalse($wipedSeenValid, 'Scalar submission wiping allow_add=false/allow_delete=true CollectionType containing CaptchaType must fail closed before POST_VALIDATE.');

        // 10. GroupSequence([[]]) + scalar wipe on CollectionType(allow_add=false, allow_delete=true) must fail before POST_VALIDATE (priority 0)
        $gsWipedSeq = new class {
            /** @var list<list<string>> */
            public array $groups = [[]];
        };
        $gsWipedValid = null;
        $gsWipedRoot = $wipedFactory->createNamedBuilder('profile', FormType::class, ['items' => [['captcha' => '']]], [
            'validation_groups' => $gsWipedSeq,
        ])
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $wipedItemType::class,
                'allow_add' => false,
                'allow_delete' => true,
            ])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$gsWipedValid): void {
                $gsWipedValid = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $gsWipedRoot->submit(['items' => 'scalar-wipe']);
        self::assertFalse($gsWipedValid, 'GroupSequence([[]]) must fail closed at priority 0 when allow_add=false/allow_delete=true CollectionType is scalar-wiped.');

        // 11. Two-branch recursive FormType with Closure in entry_options must not explode into exponential probing, and null/scalar submit clears probedObjects
        $closureProbeCount = 0;
        $recursiveClosureType = new class($closureProbeCount) extends \Symfony\Component\Form\AbstractType {
            private int $count;

            public function __construct(int &$count)
            {
                $this->count = &$count;
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                ++$this->count;
                $builder
                    ->add('left', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => self::class,
                        'entry_options' => ['cb' => static fn (): bool => true],
                        'allow_add' => true,
                        'prototype' => false,
                    ])
                    ->add('right', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => self::class,
                        'entry_options' => ['cb' => static fn (): bool => true],
                        'allow_add' => true,
                        'prototype' => false,
                    ]);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('cb', null);
            }
        };
        $recExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $recFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $recursiveClosureType,
            ], [
                FormType::class => [$recExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$recExt],
            ]))
            ->getFormFactory();
        $recForm = $recFactory->createNamedBuilder('rec_root', FormType::class)
            ->add('node', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $recursiveClosureType::class,
                'entry_options' => ['cb' => static fn (): bool => true],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $recForm->submit('scalar-not-array');
        self::assertLessThan(10, $closureProbeCount, 'Two-branch recursive FormType with non-capturing closures must hit cycle detection instead of exponential probing.');

        $stateProp = new \ReflectionProperty(CaptchaFormTypeExtension::class, 'capturedRootState');
        /** @var ?\WeakMap<\Symfony\Component\Form\FormInterface, array{probedObjects: array<int, object>}> $stateMap */
        $stateMap = $stateProp->getValue();
        self::assertFalse($stateMap !== null && isset($stateMap[$recForm]), 'Non-CAPTCHA scalar submit must clear and remove root state entry after POST_SUBMIT.');
        // Also verify clearRootProbeCache() directly empties probedObjects when an entry stays present.
        /** @var \WeakMap<\Symfony\Component\Form\FormInterface, array<string, mixed>> $recProbeMap */
        $recProbeMap = new \WeakMap();
        /** @var array<string, mixed> $recEntry */
        $recEntry = (new \ReflectionMethod(CaptchaFormTypeExtension::class, 'defaultRootStateEntry'))->invoke(null);
        $recEntry['probedTypes'] = ['x' => 0];
        $recEntry['probedObjects'] = [spl_object_id($recForm) => $recForm];
        $recProbeMap[$recForm] = $recEntry;
        $stateProp->setValue(null, $recProbeMap);
        try {
            $clearProbeMethod = new \ReflectionMethod(CaptchaFormTypeExtension::class, 'clearRootProbeCache');
            $clearProbeMethod->invoke(null, $recForm);
            self::assertArrayHasKey('probedObjects', $recProbeMap[$recForm]);
            self::assertSame([], $recProbeMap[$recForm]['probedObjects'], 'clearRootProbeCache() must clear probedObjects cache.');
        } finally {
            $stateProp->setValue(null, $stateMap);
        }

        // 12. entry_options differing only at depth > 8 must not collide in probedTypes and bypass root honeypot on unnamed root forms
        $deepOptionType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $cursor = $options['meta'] ?? null;
                foreach (['l1', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7', 'l8', 'has_captcha'] as $step) {
                    $cursor = is_array($cursor) ? ($cursor[$step] ?? null) : null;
                }
                if ($cursor === true) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'deep']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('meta', []);
            }
        };
        $deepExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $deepFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $deepOptionType,
            ], [
                FormType::class => [$deepExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$deepExt],
            ]))
            ->getFormFactory();
        $makeDeepMeta = static fn (bool $flag): array => [
            'l1' => ['l2' => ['l3' => ['l4' => ['l5' => ['l6' => ['l7' => ['l8' => ['has_captcha' => $flag]]]]]]]],
        ];
        $deepRoot = $deepFactory->createBuilder(FormType::class)
            ->add('col_plain', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $deepOptionType::class,
                'entry_options' => ['meta' => $makeDeepMeta(false)],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->add('col_captcha', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $deepOptionType::class,
                'entry_options' => ['meta' => $makeDeepMeta(true)],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $deepRoot->submit(['_hp_website' => 'https://bot.example']);
        self::assertFalse($deepRoot->isValid(), 'entry_options differing past depth 8 must not collide and bypass root honeypot enforcement.');
        self::assertSame([], $deepRoot->getExtraData(), 'Honeypot extraData must be stripped even when entry_options differ past depth 8.');

        // 13. CaptchaWidget template must preserve literal serverError="0"
        $twigZeroErr = new \Twig\Environment(new \Twig\Loader\FilesystemLoader(__DIR__ . '/../../templates'));
        $twigZeroErr->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));
        $zeroErrWidget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['login'])),
            new AltchaService('strong-secret', new ArrayAdapter(), 600),
        );
        $zeroErrWidget->form = 'login';
        $zeroErrWidget->serverError = '0';
        $zeroErrHtml = $twigZeroErr->render('components/captcha_widget.html.twig', ['this' => $zeroErrWidget]);
        self::assertStringContainsString('data-liveux--captcha-server-error-value="0"', $zeroErrHtml);

        // 14. CaptchaWidget template must preserve class="0" on styled skins
        $zeroErrWidget->class = '0';
        $zeroClassHtml = $twigZeroErr->render('components/captcha_widget.html.twig', ['this' => $zeroErrWidget]);
        self::assertStringContainsString('liveux-captcha--mode-checkbox 0"', $zeroClassHtml);

        // 15. Distinct Closure instances capturing different $this state must not collide in probedTypes
        $makeGate = static function (bool $enable): \Closure {
            $holder = new class($enable) {
                public function __construct(public bool $enable)
                {
                }

                public function check(): bool
                {
                    return $this->enable;
                }
            };

            return \Closure::fromCallable([$holder, 'check']);
        };
        $closureGateType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $gate = $options['gate'] ?? null;
                if (is_callable($gate) && $gate() === true) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'closure_gate']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('gate', null);
            }
        };
        $cgExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $cgFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $closureGateType,
            ], [
                FormType::class => [$cgExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$cgExt],
            ]))
            ->getFormFactory();
        $cgRoot = $cgFactory->createBuilder(FormType::class)
            ->add('c1', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $closureGateType::class,
                'entry_options' => ['gate' => $makeGate(false)],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->add('c2', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $closureGateType::class,
                'entry_options' => ['gate' => $makeGate(true)],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $cgRoot->submit(['_hp_website' => 'https://bot.example']);
        self::assertFalse($cgRoot->isValid(), 'Closure instances with different $this state must not collide in probedTypes.');

        // 16. Nested recursive uncacheable (depth > 8) option tree must not collide with itself in $activeKeys
        $deepRecType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $cursor = $options['meta'] ?? null;
                foreach (['l1', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7', 'l8', 'cap'] as $step) {
                    $cursor = is_array($cursor) ? ($cursor[$step] ?? null) : null;
                }
                if ($cursor === true) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'deep_rec']);
                } elseif ($cursor === false) {
                    $builder->add('inner', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => self::class,
                        'entry_options' => ['meta' => ['l1' => ['l2' => ['l3' => ['l4' => ['l5' => ['l6' => ['l7' => ['l8' => ['cap' => true]]]]]]]]]],
                        'allow_add' => true,
                        'prototype' => false,
                    ]);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('meta', []);
            }
        };
        $drExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $drFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $deepRecType,
            ], [
                FormType::class => [$drExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$drExt],
            ]))
            ->getFormFactory();
        $drRoot = $drFactory->createBuilder(FormType::class)
            ->add('outer', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $deepRecType::class,
                'entry_options' => ['meta' => ['l1' => ['l2' => ['l3' => ['l4' => ['l5' => ['l6' => ['l7' => ['l8' => ['cap' => false]]]]]]]]]],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $drRoot->submit(['_hp_website' => 'https://bot.example']);
        self::assertFalse($drRoot->isValid(), 'Uncacheable depth > 8 nested option trees must not falsely hit $activeKeys and skip probing.');

        // 17. Nested GroupSequence([new GroupSequence([])]) must fail closed at POST_SUBMIT priority 0 on scalar-wiped collection
        $innerEmptySeq = new class {
            /** @var list<mixed> */
            public array $groups = [];
        };
        $outerSeq = new class($innerEmptySeq) {
            /** @var list<object> */
            public array $groups;

            public function __construct(object $inner)
            {
                $this->groups = [$inner];
            }
        };
        $nestedGsValid = null;
        $nestedGsRoot = $wipedFactory->createNamedBuilder('profile', FormType::class, ['items' => [['captcha' => '']]], [
            'validation_groups' => $outerSeq,
        ])
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $wipedItemType::class,
                'allow_add' => false,
                'allow_delete' => true,
            ])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$nestedGsValid): void {
                $nestedGsValid = $e->getForm()->getRoot()->isValid();
            }, 0)
            ->getForm();
        $nestedGsRoot->submit(['items' => 'scalar-wipe']);
        self::assertFalse($nestedGsValid, 'Nested empty GroupSequence must fail closed at priority 0.');

        // 18. Per-type recursion limit (activeTypeCounts >= 2) must not poison sibling branch probing at deeper depth
        $recDepthType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $step = $options['step'] ?? 0;
                if ($step === 0) {
                    $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => self::class,
                        'entry_options' => ['step' => 1],
                        'allow_add' => true,
                        'prototype' => false,
                    ]);
                } elseif ($step === 1) {
                    $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => self::class,
                        'entry_options' => ['step' => 2],
                        'allow_add' => true,
                        'prototype' => false,
                    ]);
                } else {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'type_limit']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('step', 0);
            }
        };
        $wrap2Type = new class($recDepthType::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $target)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('rec', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $this->target,
                    'entry_options' => ['step' => 1],
                    'allow_add' => true,
                    'prototype' => false,
                ]);
            }
        };
        $wrap1Type = new class($wrap2Type::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $target)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('w2', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $this->target,
                    'allow_add' => true,
                    'prototype' => false,
                ]);
            }
        };
        $tlExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $tlFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $recDepthType,
                $wrap2Type,
                $wrap1Type,
            ], [
                FormType::class => [$tlExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$tlExt],
            ]))
            ->getFormFactory();
        $tlRoot = $tlFactory->createBuilder(FormType::class)
            ->add('col1', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $recDepthType::class,
                'entry_options' => ['step' => 0],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->add('col2', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $wrap1Type::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $tlRoot->submit(['_captcha_token' => 'tok', '_hp_website' => 'spam']);
        self::assertFalse($tlRoot->isValid(), 'Per-type recursion limit must not poison sibling branch probing.');
        self::assertSame([], $tlRoot->getExtraData());

        // 19. extractRequestFieldsCached() scopes cache entries by verifier identity (WeakReference)
        $vA = new CaptchaVerifier(new StaticCaptchaSettingsProvider($settings), $altcha, new TurnstileService(), tokenField: 'tok_a', honeypotField: 'hp_a');
        $vB = new CaptchaVerifier(new StaticCaptchaSettingsProvider($settings), $altcha, new TurnstileService(), tokenField: 'tok_b', honeypotField: 'hp_b');
        $multiVerReq = Request::create('/x', 'POST', ['tok_a' => 'AAA', 'hp_a' => '', 'tok_b' => 'BBB', 'hp_b' => 'BOT']);
        $multiVerRoot = $tlFactory->createNamedBuilder('mv', FormType::class)->getForm();
        self::assertSame(['token' => 'AAA', 'honeypot' => ''], CaptchaFormTypeExtension::extractRequestFieldsCached($multiVerRoot, $multiVerReq, $vA, null, null));
        self::assertSame(['token' => 'BBB', 'honeypot' => 'BOT'], CaptchaFormTypeExtension::extractRequestFieldsCached($multiVerRoot, $multiVerReq, $vB, null, null));

        // 20. PRE_SUBMIT priority-1 listener turning an allow_delete=true CaptchaType collection into a scalar must still fail closed under validation_groups=false
        $lateWipeBuilder = $wipedFactory->createNamedBuilder('profile', FormType::class, ['items' => [['captcha' => '']]], [
            'validation_groups' => false,
        ]);
        $lateItemsBuilder = $wipedFactory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'entry_type' => $wipedItemType::class,
            'allow_add' => false,
            'allow_delete' => true,
        ]);
        $lateItemsBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
            $e->setData('not-an-array');
        }, 1);
        $lateWipeForm = $lateWipeBuilder->add($lateItemsBuilder)->getForm();
        $lateWipeForm->submit(['items' => [['captcha' => '']]]);
        self::assertFalse($lateWipeForm->isValid(), 'Collection wiped to scalar at PRE_SUBMIT priority 1 must still fail closed under validation_groups=false.');

        // 21. Type-tagged option signatures prevent UnitEnum vs string collisions in probedTypes
        $enumToggleType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                if (($options['flag'] ?? null) === CaptchaProvider::ALTCHA) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'enum_tag']);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefault('flag', null);
            }
        };
        $etExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $etFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $enumToggleType,
            ], [
                FormType::class => [$etExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$etExt],
            ]))
            ->getFormFactory();
        $etRoot = $etFactory->createBuilder(FormType::class)
            ->add('c1', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $enumToggleType::class,
                'entry_options' => ['flag' => CaptchaProvider::class . '::ALTCHA'],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->add('c2', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $enumToggleType::class,
                'entry_options' => ['flag' => CaptchaProvider::ALTCHA],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $etRoot->submit(['_hp_website' => 'spam']);
        self::assertFalse($etRoot->isValid(), 'String option matching UnitEnum::class::name must not collide with UnitEnum in probedTypes.');

        // 22. Nested CollectionType (allow_delete=true) must not leak stdClass sentinel to priority <= 0 listeners on outer collection while still preserving inner non-CAPTCHA sibling
        $nestedInner0 = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('name', TextType::class);
            }
        };
        $nestedInner1 = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('captcha', CaptchaType::class, ['form_code' => 'nested_sentinel']);
            }
        };
        $seenNestedAt0 = null;
        $seenNestedAtNeg100 = null;
        $nsExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $nsFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $nestedInner0,
                $nestedInner1,
            ], [
                FormType::class => [$nsExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$nsExt],
            ]))
            ->getFormFactory();
        $outerBuilder = $nsFactory->createNamedBuilder('outer', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'allow_add' => true,
            'allow_delete' => true,
        ]);
        $outerBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenNestedAt0): void {
            $seenNestedAt0 = $e->getData();
        }, 0);
        $outerBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use (&$seenNestedAtNeg100): void {
            $seenNestedAtNeg100 = $e->getData();
        }, -100);
        $nsRoot = $nsFactory->createNamedBuilder('ns_root', FormType::class)
            ->setMethod('PATCH')
            ->add($outerBuilder)
            ->getForm();
        $innerColForm = $nsFactory->createNamedBuilder('0', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'allow_add' => true,
            'allow_delete' => true,
            'auto_initialize' => false,
        ])->getForm();
        $nsRoot->get('outer')->add($innerColForm);
        $innerColForm->add($nsFactory->createNamedBuilder('0', $nestedInner0::class, ['name' => 'keep'], ['auto_initialize' => false])->getForm());
        $innerColForm->add($nsFactory->createNamedBuilder('1', $nestedInner1::class, null, ['auto_initialize' => false])->getForm());
        $nsRoot->submit([], false);
        self::assertFalse($nsRoot->isValid());
        self::assertTrue($nsRoot->get('outer')->get('0')->has('0'), 'Inner non-CAPTCHA sibling must be preserved on PATCH.');
        self::assertIsArray($seenNestedAt0);
        self::assertIsArray($seenNestedAtNeg100);
        self::assertArrayNotHasKey('0', is_array($seenNestedAt0['0'] ?? null) ? $seenNestedAt0['0'] : [], 'Nested stdClass sentinel must be stripped before priority 0 listener on outer collection.');
        self::assertArrayNotHasKey('0', is_array($seenNestedAtNeg100['0'] ?? null) ? $seenNestedAtNeg100['0'] : [], 'Nested stdClass sentinel must be stripped before priority -100 listener on outer collection.');

        // 23. CaptchaFormTypeExtension with null field overrides inherits custom CaptchaVerifier field names cleanly
        $customHpVerifier = new CaptchaVerifier(new StaticCaptchaSettingsProvider($settings), $altcha, new TurnstileService(), tokenField: 'custom_tok', honeypotField: 'custom_hp');
        $customHpRs = new RequestStack();
        $customHpReq = Request::create('/x', 'POST', ['_hp_website' => 'unrelated_field']);
        $customHpRs->push($customHpReq);
        $customHpExt = new CaptchaFormTypeExtension(null, $customHpRs, null, null, $customHpVerifier);
        $customHpFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($customHpVerifier, $customHpRs),
            ], [
                FormType::class => [$customHpExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$customHpExt],
            ]))
            ->getFormFactory();
        $customHpRoot = $customHpFactory->createNamedBuilder('', FormType::class)
            ->add('col', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => CaptchaType::class,
                'allow_add' => true,
                'allow_delete' => true,
            ])
            ->getForm();
        $customHpRoot->submit($customHpReq->request->all());
        self::assertTrue($customHpRoot->isValid(), 'Unrelated _hp_website field must not falsely trip custom_hp verifier when CaptchaFormTypeExtension receives null overrides.');

        // 24. Lowercased Core compound entry_type is probed, and PreloadedExtension type instances do not collide with leading-backslash/lowercased aliases
        $lowerColRoot = $nsFactory->createBuilder(FormType::class)
            ->add('outer', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => 'Symfony\\Component\\Form\\Extension\\Core\\Type\\collectiontype',
                'entry_options' => [
                    'entry_type' => CaptchaType::class,
                    'entry_options' => ['form_code' => 'default'],
                    'allow_add' => true,
                    'prototype' => false,
                ],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $lowerColRoot->submit(['outer' => [], '_captcha_token' => 'tok', '_hp_website' => '']);
        self::assertSame([], $lowerColRoot->getExtraData(), 'Lowercased CollectionType entry_type must still be probed.');

        $cfgEntry = new class(true) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly bool $withCaptcha = false)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                if ($this->withCaptcha) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'cfg_di']);
                }
            }
        };
        $cfgExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $cfgFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([
                new CaptchaType($verifier, $requestStack),
                $cfgEntry,
            ], [
                FormType::class => [$cfgExt],
                \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$cfgExt],
            ]))
            ->getFormFactory();
        $cfgRoot = $cfgFactory->createBuilder(FormType::class)
            ->add('a', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => '\\' . $cfgEntry::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->add('b', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $cfgEntry::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $cfgRoot->submit(['a' => [], 'b' => [], '_captcha_token' => 'tok', '_hp_website' => '']);
        self::assertSame([], $cfgRoot->getExtraData(), 'Leading-backslash alias must not poison PreloadedExtension probe key.');

        // 25. Symfony 8.2 BoundsType inside prototype-less CollectionType must be probed
        if (class_exists('Symfony\\Component\\Form\\Extension\\Core\\Type\\BoundsType')) {
            $boundsClass = 'Symfony\\Component\\Form\\Extension\\Core\\Type\\BoundsType';
            $boundsRoot = $nsFactory->createBuilder(FormType::class)
                ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $boundsClass,
                    'entry_options' => [
                        'type' => CaptchaType::class,
                        'options' => ['form_code' => 'bounds_form'],
                    ],
                    'allow_add' => true,
                    'prototype' => false,
                ])
                ->getForm();
            $boundsRoot->submit(['items' => [], '_hp_website' => 'bot']);
            self::assertFalse($boundsRoot->isValid(), 'BoundsType wrapping CaptchaType inside prototype-less CollectionType must be probed.');
            self::assertSame([], $boundsRoot->getExtraData());
        }

        // 26. Optionless fallback hitting depth limit must still raise inactive cycle-dependent children above 0 in $probedTypes
        $fbCapWrap = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('captcha', CaptchaType::class, ['form_code' => 'fb_depth']);
            }
        };
        $makeHop = static function (string $next): \Symfony\Component\Form\FormTypeInterface {
            return new class($next) extends \Symfony\Component\Form\AbstractType {
                public function __construct(private readonly string $next)
                {
                }

                public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
                {
                    $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => $this->next,
                        'allow_add' => true,
                        'prototype' => false,
                    ]);
                }
            };
        };
        $fbD13 = $makeHop($fbCapWrap::class);
        $fbD12 = new class($fbD13::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD11 = new class($fbD12::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD10 = new class($fbD11::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD9 = new class($fbD10::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD8 = new class($fbD9::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD7 = new class($fbD8::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD6 = new class($fbD7::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD5 = new class($fbD6::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD4 = new class($fbD5::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD3 = new class($fbD4::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD2 = new class($fbD3::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbD1 = new class($fbD2::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $next)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('next', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, ['entry_type' => $this->next, 'allow_add' => true, 'prototype' => false]);
            }
        };
        $fbChainObjects = [$fbD1, $fbD2, $fbD3, $fbD4, $fbD5, $fbD6, $fbD7, $fbD8, $fbD9, $fbD10, $fbD11, $fbD12, $fbD13];
        $fbD1Class = $fbD1::class;
        $fbA = new class($fbD1Class) extends \Symfony\Component\Form\AbstractType {
            public static string $bClass = '';

            public function __construct(private readonly string $d1)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('b', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => self::$bClass,
                        'allow_add' => true,
                        'prototype' => false,
                    ])
                    ->add('d', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => $this->d1,
                        'allow_add' => true,
                        'prototype' => false,
                    ]);
            }
        };
        $fbB = new class($fbA::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $a)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('a', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $this->a,
                    'entry_options' => ['bad' => 1],
                    'allow_add' => true,
                    'prototype' => false,
                ]);
            }
        };
        $fbA::$bClass = $fbB::class;
        $fbP2 = new class($fbA::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $a)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('a', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $this->a,
                    'entry_options' => ['bad' => 1],
                    'allow_add' => true,
                    'prototype' => false,
                ]);
            }
        };
        $fbP1 = new class($fbP2::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $p2)
            {
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('p2', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                    'entry_type' => $this->p2,
                    'entry_options' => ['bad' => 1],
                    'allow_add' => true,
                    'prototype' => false,
                ]);
            }
        };
        $fbExt = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $fbFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                array_merge([new CaptchaType($verifier, $requestStack), $fbCapWrap, $fbA, $fbB, $fbP2, $fbP1], $fbChainObjects),
                [
                    FormType::class => [$fbExt],
                    \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$fbExt],
                ],
            ))
            ->getFormFactory();
        $fbRoot = $fbFactory->createBuilder(FormType::class)
            ->setMethod('PATCH')
            ->add('col1', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $fbP1::class,
                'entry_options' => ['bad' => 1],
                'allow_add' => true,
                'prototype' => false,
            ])
            ->add('col2', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $fbB::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $fbRoot->submit(['_hp_website' => 'bot'], false);
        self::assertFalse($fbRoot->isValid(), 'Fallback depth cutoff must raise inactive cycle-dependent child above 0 in probedTypes.');
        self::assertSame([], $fbRoot->getExtraData());

        // 28. CaptchaType added in a collection PRE_SUBMIT listener (priority 1..255) before scalar wipe still fails closed on validation_groups=false
        $lateValidatorExt = new class extends \Symfony\Component\Form\AbstractTypeExtension {
            public static function getExtendedTypes(): iterable
            {
                yield FormType::class;
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'constraints' => [],
                    'validation_groups' => null,
                ]);
            }
        };
        $lateFactory = Forms::createFormFactoryBuilder()
            ->addType(new CaptchaType($verifier, $requestStack))
            ->addTypeExtension($lateValidatorExt)
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack))
            ->getFormFactory();
        $seenValidAtZero = null;
        $lateRootBuilder = $lateFactory->createBuilder(FormType::class, null, [
            'validation_groups' => false,
            'constraints' => [],
        ]);
        $lateCollection = $lateFactory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [], [
            'allow_add' => true,
            'allow_delete' => true,
            'prototype' => false,
            'auto_initialize' => false,
        ]);
        $lateCollection->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
            $event->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
        }, 1);
        $lateRootBuilder->add($lateCollection);
        $lateRootBuilder->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event) use (&$seenValidAtZero): void {
            $seenValidAtZero = $event->getForm()->isValid();
        }, 0);
        $lateRoot = $lateRootBuilder->getForm();
        $lateRoot->submit(['items' => 'scalar-wipe']);
        self::assertFalse($seenValidAtZero, 'Scalar-wiped collection with PRE_SUBMIT-added CaptchaType must be invalid at POST_SUBMIT priority 0.');
        self::assertFalse($lateRoot->isValid());

        // 29. CaptchaType::POST_SUBMIT loads settings only once per field submit
        $settingsCalls = 0;
        $countingProvider = new class($settings, $settingsCalls) implements \LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface {
            public function __construct(
                private readonly CaptchaSettings $settings,
                private int &$calls,
            ) {
            }

            public function getSettings(): CaptchaSettings
            {
                ++$this->calls;

                return $this->settings;
            }

            public function clearCache(): void
            {
            }
        };
        $countingVerifier = new CaptchaVerifier($countingProvider, $altcha, new TurnstileService(new MockHttpClient()));
        $countingFactory = Forms::createFormFactoryBuilder()
            ->addType(new CaptchaType($countingVerifier, $requestStack))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $countingVerifier))
            ->getFormFactory();
        $countingForm = $countingFactory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $validToken = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($validToken);
        $countingForm->submit(['captcha' => $validToken]);
        self::assertTrue($countingForm->isValid());
        self::assertSame(1, $settingsCalls, 'Single CaptchaType field submit must call getSettings() once.');

        // 30. entryTypeHasEnabledCaptcha() skips Core non-compound TextType before pinning object options or hitting budget/depth limits
        $probeMethod = new \ReflectionMethod(CaptchaFormTypeExtension::class, 'entryTypeHasEnabledCaptcha');
        $objOpt = new \stdClass();
        $probedTypes = [];
        $probedObjects = [];
        $activeKeys = [];
        $cycleDeps = [];
        $probedCycleDeps = [];
        $activeTypeCounts = [];
        $hitDepth = false;
        $hitBudget = false;
        $hitType = false;
        $probeCount = 128;
        $probeResult = $probeMethod->invokeArgs(null, [
            $countingForm->getConfig(),
            TextType::class,
            ['attr' => ['obj' => $objOpt]],
            &$probedTypes,
            &$hitDepth,
            16,
            &$probedObjects,
            &$activeKeys,
            &$cycleDeps,
            &$probedCycleDeps,
            &$activeTypeCounts,
            &$probeCount,
            &$hitBudget,
            &$hitType,
        ]);
        self::assertFalse($probeResult);
        self::assertSame([], $probedObjects, 'Skipped Core non-compound type must not pin object options.');
        $flags = [$hitDepth, $hitBudget];
        self::assertSame([false, false], $flags, 'Skipped Core non-compound type must not trigger depth or probe budget limits.');

        // 31. liveux_captcha_row preserves literal help="0" when captcha_enabled is false and label is false
        $twig = new \Twig\Environment(new \Twig\Loader\FilesystemLoader([dirname(__DIR__, 2) . '/templates']));
        $twig->addFunction(new \Twig\TwigFunction('form_widget', static fn (mixed $form): string => 'FORM_WIDGET'));
        $twig->addFunction(new \Twig\TwigFunction('form_row', static fn (mixed $form): string => 'FORM_ROW'));
        $twig->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
        $formTemplate = $twig->load('form/captcha_widget.html.twig');
        self::assertSame('FORM_ROW', $formTemplate->renderBlock('liveux_captcha_row', [
            'captcha_enabled' => false,
            'errors' => [],
            'help' => '0',
            'label' => false,
            'form' => 'dummy_form',
        ]));
        self::assertSame('FORM_WIDGET', $formTemplate->renderBlock('liveux_captcha_row', [
            'captcha_enabled' => false,
            'errors' => [],
            'help' => null,
            'label' => false,
            'form' => 'dummy_form',
        ]));

        // 32. Transient getSettings() failure logs once, calls getSettings() once per field, and does not burn fallback/token slots for sibling fields
        $transientCalls = 0;
        $transientProvider = new class($settings, $transientCalls) implements \LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface {
            public function __construct(
                private readonly CaptchaSettings $settings,
                private int &$calls,
            ) {
            }

            public function getSettings(): CaptchaSettings
            {
                ++$this->calls;
                if ($this->calls === 1) {
                    throw new \RuntimeException('Transient DB hiccup');
                }

                return $this->settings;
            }

            public function clearCache(): void
            {
            }
        };
        $loggedErrors = [];
        $logger = new class($loggedErrors) extends \Psr\Log\AbstractLogger {
            /**
             * @param list<string> $logs
             */
            public function __construct(private array &$logs)
            {
            }

            /**
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->logs[] = (string) $message;
            }
        };
        $transientVerifier = new CaptchaVerifier($transientProvider, $altcha, new TurnstileService(new MockHttpClient()), logger: $logger);
        $transientFactory = Forms::createFormFactoryBuilder()
            ->addType(new CaptchaType($transientVerifier, $requestStack))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $transientVerifier))
            ->getFormFactory();
        $transientForm = $transientFactory->createBuilder(FormType::class)
            ->add('opt', CaptchaType::class, ['form_code' => 'optional_off'])
            ->add('req', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $transientToken = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($transientToken);
        $transientForm->submit(['_captcha_token' => $transientToken]);
        self::assertSame(2, $transientCalls, 'Each CaptchaType field must call getSettings() once even on transient failure.');
        self::assertCount(1, $loggedErrors, 'Transient settings failure must be logged.');
        self::assertCount(1, $transientForm->get('opt')->getErrors());
        self::assertCount(0, $transientForm->get('req')->getErrors(), 'Transient failure on sibling field must not burn fallback slot or single-use token.');

        // 33. enforceUnhandledRootHoneypot() loads settings once and avoids TOCTOU errors when honeypot is toggled between reads
        $hpCalls = 0;
        $hpSettingsSequence = [
            new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['default'], honeypotEnabled: true),
            new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: false),
        ];
        $hpSeqProvider = new class($hpSettingsSequence, $hpCalls) implements \LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface {
            /**
             * @param list<CaptchaSettings> $sequence
             */
            public function __construct(
                private readonly array $sequence,
                private int &$calls,
            ) {
            }

            public function getSettings(): CaptchaSettings
            {
                $idx = min($this->calls, count($this->sequence) - 1);
                ++$this->calls;

                return $this->sequence[$idx];
            }

            public function clearCache(): void
            {
            }
        };
        $hpSeqVerifier = new CaptchaVerifier($hpSeqProvider, $altcha, new TurnstileService(new MockHttpClient()));
        $hpSeqFactory = Forms::createFormFactoryBuilder()
            ->addType(new CaptchaType($hpSeqVerifier, $requestStack))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $hpSeqVerifier))
            ->getFormFactory();
        $hpSeqForm = $hpSeqFactory->createBuilder(FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => CaptchaType::class,
                'entry_options' => ['form_code' => 'contact'],
                'allow_add' => true,
                'allow_delete' => true,
                'prototype' => false,
            ])
            ->getForm();
        $hpSeqForm->submit(['items' => [], '_hp_website' => 'bot']);
        self::assertSame(1, $hpCalls, 'enforceUnhandledRootHoneypot() must load settings once.');
        self::assertFalse($hpSeqForm->isValid(), 'Honeypot enabled on single loaded settings must reject submission with 1 settings read.');

        // 34. Default CaptchaType disables Symfony TrimListener so oversized whitespace-padded tokens fail before trim()
        $trimFactory = Forms::createFormFactoryBuilder()
            ->addType(new CaptchaType($verifier, $requestStack))
            ->getFormFactory();
        $paddedValidToken = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($paddedValidToken);

        $oversizedPaddedForm = $trimFactory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $oversizedPaddedForm->submit(['captcha' => str_repeat(' ', 4097) . $paddedValidToken]);
        self::assertFalse($oversizedPaddedForm->isValid(), 'Oversized whitespace-padded token must fail validation before trim().');
        self::assertCount(1, $oversizedPaddedForm->get('captcha')->getErrors());

        $shortPaddedForm = $trimFactory->createBuilder(FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $shortPaddedForm->submit(['captcha' => ' ' . $paddedValidToken]);
        self::assertTrue($shortPaddedForm->isValid(), 'Valid token with normal leading whitespace must still pass.');

        // 35. Root CollectionType and PolymorphicCollectionType (allow_delete: true) fail closed on submit(null/false, false) while keeping full deletion on submit([], false) and POST
        $rootItemWithCaptchaType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('title', TextType::class)
                    ->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
            }
        };
        $rootCollExt = new CaptchaFormTypeExtension(requestStack: $requestStack);
        $rootCollFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $requestStack), $rootItemWithCaptchaType],
                [
                    FormType::class => [$rootCollExt],
                    \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$rootCollExt],
                ],
            ))
            ->getFormFactory();

        // Direct CaptchaType entries on root CollectionType
        $rootDirectColl = $rootCollFactory->create(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [''], [
            'entry_type' => CaptchaType::class,
            'entry_options' => ['form_code' => 'contact'],
            'allow_delete' => true,
            'allow_add' => false,
            'method' => 'PATCH',
        ]);
        $rootDirectColl->submit(null, false);
        self::assertFalse($rootDirectColl->isValid(), 'Root CollectionType(CaptchaType, allow_delete=true) must reject submit(null, false).');
        self::assertCount(1, $rootDirectColl);

        $rootDirectFalseColl = $rootCollFactory->create(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [''], [
            'entry_type' => CaptchaType::class,
            'entry_options' => ['form_code' => 'contact'],
            'allow_delete' => true,
            'allow_add' => false,
            'method' => 'PATCH',
        ]);
        /* @phpstan-ignore argument.type */
        $rootDirectFalseColl->submit(false, false);
        self::assertFalse($rootDirectFalseColl->isValid(), 'Root CollectionType(CaptchaType, allow_delete=true) must reject submit(false, false).');
        self::assertCount(1, $rootDirectFalseColl);

        // Compound entries with CaptchaType on root CollectionType
        $rootCompoundColl = $rootCollFactory->create(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
            ['title' => 'keep-me'],
        ], [
            'entry_type' => $rootItemWithCaptchaType::class,
            'allow_delete' => true,
            'allow_add' => false,
            'method' => 'PATCH',
        ]);
        $rootCompoundColl->submit(null, false);
        self::assertFalse($rootCompoundColl->isValid(), 'Root CollectionType(compound+CaptchaType, allow_delete=true) must reject submit(null, false).');
        self::assertCount(1, $rootCompoundColl);
        self::assertSame('keep-me', $rootCompoundColl->get('0')->get('title')->getData());

        // Explicit [] deletion on PATCH and null on POST (clearMissing: true) still delete all entries
        $rootDeleteExplicit = $rootCollFactory->create(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
            ['title' => 'drop-me'],
        ], [
            'entry_type' => $rootItemWithCaptchaType::class,
            'allow_delete' => true,
            'allow_add' => false,
            'method' => 'PATCH',
        ]);
        $rootDeleteExplicit->submit([], false);
        self::assertTrue($rootDeleteExplicit->isValid(), 'Explicit [] on PATCH root CollectionType must still allow full deletion.');
        self::assertCount(0, $rootDeleteExplicit);

        $rootDeletePost = $rootCollFactory->create(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
            ['title' => 'drop-me'],
        ], [
            'entry_type' => $rootItemWithCaptchaType::class,
            'allow_delete' => true,
            'allow_add' => false,
            'method' => 'POST',
        ]);
        $rootDeletePost->submit(null, true);
        self::assertTrue($rootDeletePost->isValid(), 'POST (clearMissing=true) root CollectionType must still allow full deletion.');
        self::assertCount(0, $rootDeletePost);

        // Symfony 8.2+ root PolymorphicCollectionType with non-CAPTCHA sibling entry preserves data without stdClass leakage
        if (
            class_exists(\Symfony\Component\Form\Extension\Core\Type\PolymorphicCollectionType::class)
            && interface_exists(\Symfony\Component\Form\EntryTypeProviderInterface::class)
        ) {
            $polyProvider = new class implements \Symfony\Component\Form\EntryTypeProviderInterface {
                public function forModelData(mixed $data): string
                {
                    return is_array($data) && array_key_exists('note', $data) ? 'plain' : 'guarded';
                }

                public function forSubmittedData(mixed $data): string
                {
                    return is_array($data) && array_key_exists('note', $data) ? 'plain' : 'guarded';
                }
            };
            $plainNoteType = new class extends \Symfony\Component\Form\AbstractType {
                public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
                {
                    $builder->add('note', TextType::class);
                }
            };
            $rootPolyExt = new CaptchaFormTypeExtension(requestStack: $requestStack);
            $rootPolyFactory = Forms::createFormFactoryBuilder()
                ->addExtension(new PreloadedExtension(
                    [new CaptchaType($verifier, $requestStack), $rootItemWithCaptchaType, $plainNoteType],
                    [
                        FormType::class => [$rootPolyExt],
                        \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$rootPolyExt],
                        \Symfony\Component\Form\Extension\Core\Type\PolymorphicCollectionType::class => [$rootPolyExt],
                    ],
                ))
                ->getFormFactory();

            $rootPolyColl = $rootPolyFactory->create(\Symfony\Component\Form\Extension\Core\Type\PolymorphicCollectionType::class, [
                ['note' => 'keep-sibling'],
                ['title' => 'keep-guarded'],
            ], [
                'entry_types' => [
                    'plain' => $plainNoteType::class,
                    'guarded' => $rootItemWithCaptchaType::class,
                ],
                'entry_type_provider' => $polyProvider,
                'allow_delete' => true,
                'allow_add' => false,
                'method' => 'PATCH',
            ]);
            $rootPolyColl->submit(null, false);
            self::assertFalse($rootPolyColl->isValid(), 'Root PolymorphicCollectionType(allow_delete=true) must reject submit(null, false).');
            self::assertCount(2, $rootPolyColl);
            self::assertSame('keep-sibling', $rootPolyColl->get('0')->get('note')->getData());
            self::assertSame('keep-guarded', $rootPolyColl->get('1')->get('title')->getData());

            // Adding CaptchaType at PRE_SUBMIT priority 10 and removing it at priority -10 on a two-pass root nested collection must not leak stdClass sentinels
            $nestedInnerPolyType = new class($plainNoteType::class, $polyProvider) extends \Symfony\Component\Form\AbstractType {
                public function __construct(
                    private readonly string $plainType,
                    private readonly \Symfony\Component\Form\EntryTypeProviderInterface $provider,
                ) {
                }

                public function getParent(): string
                {
                    return \Symfony\Component\Form\Extension\Core\Type\PolymorphicCollectionType::class;
                }

                public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
                {
                    $resolver->setDefaults([
                        'entry_types' => ['plain' => $this->plainType],
                        'entry_type_provider' => $this->provider,
                        'allow_delete' => true,
                        'allow_add' => false,
                    ]);
                }
            };
            $addRemoveFactory = Forms::createFormFactoryBuilder()
                ->addExtension(new PreloadedExtension(
                    [new CaptchaType($verifier, $requestStack), $plainNoteType, $nestedInnerPolyType],
                    [
                        FormType::class => [$rootPolyExt],
                        \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$rootPolyExt],
                        \Symfony\Component\Form\Extension\Core\Type\PolymorphicCollectionType::class => [$rootPolyExt],
                    ],
                ))
                ->getFormFactory();
            $addRemoveBuilder = $addRemoveFactory->createBuilder(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                [['note' => 'a'], ['note' => 'b']],
            ], [
                'entry_type' => $nestedInnerPolyType::class,
                'allow_delete' => true,
                'allow_add' => false,
                'method' => 'PATCH',
            ]);
            $addRemoveBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $inner = $e->getForm()->get('0');
                $inner->get('1')->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
            }, 10);
            $addRemoveBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $inner = $e->getForm()->get('0');
                $inner->get('1')->remove('captcha');
            }, -10);
            $addRemoveForm = $addRemoveBuilder->getForm();
            $addRemoveForm->submit(null, false);
            self::assertTrue($addRemoveForm->isValid(), 'Removing dynamically added CaptchaType between PRE_SUBMIT 0 and -256 must not leak stdClass sentinels.');
            self::assertSame('a', $addRemoveForm->get('0')->get('0')->get('note')->getData());
            self::assertSame('b', $addRemoveForm->get('0')->get('1')->get('note')->getData());
        }
    }

    public function testSubFormSubmitDynamicCollectionsPrototypeDataSentinelsPrebuiltFormViewAndWidgetTemplates(): void
    {
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact', 'billing'],
            honeypotEnabled: true,
        );
        $altcha = new AltchaService('subform-audit-secret-key!', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $ext = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $captchaType = new CaptchaType($verifier, $requestStack);

        $itemWithCaptchaType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('title', TextType::class, ['required' => false])
                    ->add('captcha', CaptchaType::class, ['form_code' => 'billing']);
            }
        };
        $nullDataOnlyCaptchaType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('title', TextType::class, ['required' => false]);
                $builder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SET_DATA, static function (\Symfony\Component\Form\FormEvent $e): void {
                    if ($e->getData() === null) {
                        $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
                    }
                });
            }
        };

        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [$captchaType, $itemWithCaptchaType, $nullDataOnlyCaptchaType],
                [
                    FormType::class => [$ext],
                    \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$ext],
                ],
            ))
            ->getFormFactory();

        // 1. Direct sub-form submission ($parent->get('billing')->submit(...)) fails closed on scalar bypass, detached child, bubbling CaptchaType, and request honeypot
        $checkoutScalar = $factory->createNamedBuilder('checkout', FormType::class)
            ->add(
                $factory->createNamedBuilder('billing', FormType::class)
                    ->add('name', TextType::class, ['required' => false])
                    ->add('captcha', CaptchaType::class, ['form_code' => 'billing']),
            )
            ->getForm();
        $checkoutScalar->get('billing')->submit('scalar-bypass');
        self::assertFalse($checkoutScalar->get('billing')->isValid(), 'Direct sub-form scalar submission must fail closed on the submitted sub-form.');

        $checkoutDetached = $factory->createNamedBuilder('checkout', FormType::class)
            ->add(
                $factory->createNamedBuilder('billing', FormType::class, null, ['error_bubbling' => false])
                    ->add('captcha', CaptchaType::class, ['form_code' => 'billing'])
                    ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                        $e->getForm()->remove('captcha');
                    }),
            )
            ->getForm();
        $checkoutDetached->get('billing')->submit(['captcha' => '']);
        self::assertFalse($checkoutDetached->get('billing')->isValid(), 'Detached CaptchaType on directly submitted sub-form must recover child error onto sub-form.');

        $checkoutBubbling = $factory->createNamedBuilder('checkout', FormType::class)
            ->add(
                $factory->createNamedBuilder('billing', FormType::class)
                    ->add('captcha', CaptchaType::class, ['form_code' => 'billing', 'error_bubbling' => true]),
            )
            ->getForm();
        $checkoutBubbling->get('billing')->submit(['captcha' => '']);
        self::assertFalse($checkoutBubbling->get('billing')->isValid(), 'CaptchaType with error_bubbling=true on a directly submitted sub-form must still invalidate that sub-form.');

        $botReq = Request::create('/billing', 'POST', ['_hp_website' => 'https://bot.example']);
        $requestStack->push($botReq);
        try {
            $checkoutHp = $factory->createNamedBuilder('checkout', FormType::class)
                ->add(
                    $factory->createNamedBuilder('billing', FormType::class)
                        ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                            'entry_type' => $itemWithCaptchaType::class,
                            'allow_add' => true,
                        ]),
                )
                ->getForm();
            $checkoutHp->get('billing')->submit(['items' => []]);
            self::assertFalse($checkoutHp->get('billing')->isValid(), 'Direct sub-form submission with 0 collection entries must enforce top-level request honeypot.');
        } finally {
            $requestStack->pop();
        }

        // 2. Child sub-form PRE_SUBMIT dynamically adding a CollectionType (0 items) enforces honeypot on named root and strips extraData on unnamed root
        $requestStack->push(Request::create('/order', 'POST', ['_hp_website' => 'https://dyn-sub-bot.example']));
        try {
            $namedDynSub = $factory->createNamedBuilder('order', FormType::class)
                ->add(
                    $factory->createNamedBuilder('sub', FormType::class)
                        ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use ($itemWithCaptchaType): void {
                            $e->getForm()->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                                'entry_type' => $itemWithCaptchaType::class,
                                'allow_add' => true,
                            ]);
                        }),
                )
                ->getForm();
            $namedDynSub->submit(['sub' => ['items' => []]]);
            self::assertFalse($namedDynSub->isValid(), 'Named root form whose child sub-form PRE_SUBMIT adds a 0-item CaptchaType collection must enforce request honeypot.');
        } finally {
            $requestStack->pop();
        }

        $unnamedDynSubClean = $factory->createNamedBuilder('', FormType::class)
            ->add(
                $factory->createNamedBuilder('sub', FormType::class)
                    ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use ($itemWithCaptchaType): void {
                        $e->getForm()->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                            'entry_type' => $itemWithCaptchaType::class,
                            'allow_add' => true,
                        ]);
                    }),
            )
            ->getForm();
        $unnamedDynSubClean->submit(['sub' => ['items' => []], '_hp_website' => '', '_captcha_token' => '']);
        self::assertTrue($unnamedDynSubClean->isValid());
        self::assertSame([], $unnamedDynSubClean->getExtraData(), 'Unnamed root form must strip auxiliary fields when child sub-form PRE_SUBMIT adds a 0-item CaptchaType collection.');

        $unnamedDynSubBot = $factory->createNamedBuilder('', FormType::class)
            ->add(
                $factory->createNamedBuilder('sub', FormType::class)
                    ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use ($itemWithCaptchaType): void {
                        $e->getForm()->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                            'entry_type' => $itemWithCaptchaType::class,
                            'allow_add' => true,
                        ]);
                    }),
            )
            ->getForm();
        $unnamedDynSubBot->submit(['sub' => ['items' => []], '_hp_website' => 'https://unnamed-bot.example']);
        self::assertFalse($unnamedDynSubBot->isValid());

        // 3. CollectionType with prototype=true and non-null prototype_data still probes entry_type with null data
        $protoDataBot = $factory->createNamedBuilder('', FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $nullDataOnlyCaptchaType::class,
                'allow_add' => true,
                'prototype' => true,
                'prototype_data' => ['title' => 'Sample'],
            ])
            ->getForm();
        $protoDataBot->submit(['items' => [], '_hp_website' => 'https://proto-data-bot.example']);
        self::assertFalse($protoDataBot->isValid(), 'CollectionType with non-null prototype_data must still detect PRE_SET_DATA null-data CaptchaType fields.');
        self::assertSame([], $protoDataBot->getExtraData());

        // 4. Nested allow_delete=true CollectionType on PATCH where priority -10 PRE_SUBMIT removes child '0' never leaks stdClass sentinels into extraData
        $innerCollectionType = new class($itemWithCaptchaType::class) extends \Symfony\Component\Form\AbstractType {
            public function __construct(private readonly string $entryType)
            {
            }

            public function getParent(): string
            {
                return \Symfony\Component\Form\Extension\Core\Type\CollectionType::class;
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'entry_type' => $this->entryType,
                    'allow_delete' => true,
                    'allow_add' => false,
                ]);
            }
        };
        $nestedSentinelFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [$captchaType, $itemWithCaptchaType, $innerCollectionType],
                [
                    FormType::class => [$ext],
                    \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$ext],
                ],
            ))
            ->getFormFactory();
        $outerRemoveBuilder = $nestedSentinelFactory->createBuilder(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
            [['title' => 'row-0'], ['title' => 'row-1']],
        ], [
            'entry_type' => $innerCollectionType::class,
            'allow_delete' => true,
            'allow_add' => false,
            'method' => 'PATCH',
        ]);
        $outerRemoveBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
            $e->getForm()->remove('0');
        }, -10);
        $outerRemoveForm = $outerRemoveBuilder->getForm();
        $outerRemoveForm->get('0')->get('0')->remove('captcha');
        $outerRemoveForm->submit(null, false);
        $extraJson = json_encode($outerRemoveForm->getExtraData());
        self::assertIsString($extraJson);
        self::assertStringNotContainsString('{}', $extraJson, 'Removed nested collection child must not receive restored stdClass sentinel in extraData.');

        // 5. CaptchaLiveFormProbe detects ComponentWithFormTrait mounted with pre-built FormView ($form === null) even after FormInterface is GC'd
        $prebuiltViewHolder = new class {
            /** @var array<string, mixed> */
            public array $formValues = [];
            public bool $isValidated = false;
            public ?\Symfony\Component\Form\FormInterface $form = null;
            public ?\Symfony\Component\Form\FormView $formView = null;

            public function submitFormOnRender(): void
            {
            }

            public function getFormName(): string
            {
                return 'live_contact';
            }
        };
        $mountedQueue = new \ArrayObject();
        $liveCaptchaType = new CaptchaType($verifier, $requestStack, componentStack: $mountedQueue);
        $liveFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$liveCaptchaType], [FormType::class => [$ext]]))
            ->getFormFactory();
        $ephemeralForm = $liveFactory->createNamedBuilder('live_contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $prebuiltRootView = $ephemeralForm->createView();
        unset($ephemeralForm);
        gc_collect_cycles();

        $prebuiltViewHolder->formView = $prebuiltRootView;
        $mountedWrapper = new class($prebuiltViewHolder) {
            public function __construct(private readonly object $component)
            {
            }

            public function getComponent(): object
            {
                return $this->component;
            }
        };
        $mountedQueue->append($mountedWrapper);

        $probe = $prebuiltRootView->children['captcha']->vars['captcha_live_form'] ?? null;
        self::assertInstanceOf(\LiveUX\CaptchaBundle\Form\CaptchaLiveFormProbe::class, $probe);
        self::assertTrue($probe->isActive(), 'Pre-built FormView mounted into ComponentWithFormTrait must resolve as live even after FormInterface is GC-collected.');

        $unrelatedForm = $liveFactory->createNamedBuilder('live_contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $unrelatedView = $unrelatedForm->createView();
        $unrelatedProbe = $unrelatedView->children['captcha']->vars['captcha_live_form'] ?? null;
        self::assertInstanceOf(\LiveUX\CaptchaBundle\Form\CaptchaLiveFormProbe::class, $unrelatedProbe);
        self::assertFalse($unrelatedProbe->isActive(), 'Unrelated FormView sharing the same form name must not falsely match ComponentWithFormTrait.');

        // 6. End-to-end Twig form_row / form_label / form_widget rendering: explicit & render-time data-model, valueless <form data-model="">, non-dangling label, role="group", aria-labelledby, and aria-describedby
        $rawFormTwig = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/form/captcha_widget.html.twig');
        $preLexed = (new \Symfony\UX\TwigComponent\Twig\TwigPreLexer())->preLexComponents($rawFormTwig);
        $compiledFormTwig = (string) preg_replace(
            '/\{%\s*component\s+(\'[^\']+\')\s+with\s+(\{[\s\S]*?\})\s*%\}\{%\s*endcomponent\s*%\}/',
            '{{ component($1, $2) }}',
            $preLexed,
        );
        $twigBridgeViews = \dirname((string) (new \ReflectionClass(\Symfony\Bridge\Twig\Extension\FormExtension::class))->getFileName(), 2) . '/Resources/views/Form';
        $arrayLoader = new \Twig\Loader\ArrayLoader([
            'test_captcha_theme.html.twig' => $compiledFormTwig,
            'render_row.html.twig' => '{{ form_row(form.captcha, row_opts|default({})) }}',
            'render_widget_only.html.twig' => '{{ form_widget(form.captcha, widget_opts|default({})) }}',
            'render_label_and_widget.html.twig' => '{{ form_label(form.captcha, "Manual Label") }}{{ form_widget(form.captcha) }}',
        ]);
        $fsLoader = new \Twig\Loader\FilesystemLoader([\dirname(__DIR__, 2) . '/templates', $twigBridgeViews]);
        $makeFormTwig = static function (string $baseTheme) use ($arrayLoader, $fsLoader, $settings, $altcha): \Twig\Environment {
            $env = new \Twig\Environment(new \Twig\Loader\ChainLoader([$arrayLoader, $fsLoader]));
            $env->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
            $env->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
                /**
                 * @param array<string, mixed> $parameters
                 */
                public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
                {
                    return $id;
                }

                public function getLocale(): string
                {
                    return 'en';
                }
            }));
            $engine = new \Symfony\Bridge\Twig\Form\TwigRendererEngine([$baseTheme, 'test_captcha_theme.html.twig'], $env);
            $env->addRuntimeLoader(new class($engine) implements \Twig\RuntimeLoader\RuntimeLoaderInterface {
                public function __construct(private readonly \Symfony\Bridge\Twig\Form\TwigRendererEngine $engine)
                {
                }

                public function load(string $class): ?object
                {
                    return $class === \Symfony\Component\Form\FormRenderer::class ? new \Symfony\Component\Form\FormRenderer($this->engine) : null;
                }
            });
            $env->addExtension(new \Symfony\Bridge\Twig\Extension\FormExtension());
            $env->addFunction(new \Twig\TwigFunction('component', static function (string $name, array $props = []) use ($settings, $altcha, $env): string {
                self::assertSame('LiveUX:CaptchaWidget', $name);
                $widget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
                    new StaticCaptchaSettingsProvider($settings),
                    $altcha,
                );
                foreach ($props as $propKey => $propVal) {
                    if (property_exists($widget, (string) $propKey)) {
                        $widget->{$propKey} = $propVal;
                    }
                }

                return $env->render('components/captcha_widget.html.twig', ['this' => $widget]);
            }, ['is_safe' => ['html']]));

            return $env;
        };
        $e2eTwig = $makeFormTwig('form_div_layout.html.twig');

        // 6a. Twig render-time attr['data-model'] binds norender|captchaToken and omits unbound honeypot
        $renderTimeModelForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $renderTimeHtml = $e2eTwig->render('render_widget_only.html.twig', [
            'form' => $renderTimeModelForm->createView(),
            'widget_opts' => ['attr' => ['data-model' => 'captchaToken']],
        ]);
        self::assertStringContainsString('data-model="norender|captchaToken"', $renderTimeHtml);
        self::assertStringNotContainsString('liveux-captcha__honeypot', $renderTimeHtml);

        // 6b. Valueless <form data-model=""> on ancestor form treats field as live
        $valuelessLiveForm = $factory->createNamedBuilder('contact', FormType::class, null, [
            'attr' => ['data-model' => ''],
        ])
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $valuelessLiveHtml = $e2eTwig->render('render_widget_only.html.twig', [
            'form' => $valuelessLiveForm->createView(),
        ]);
        self::assertStringContainsString('data-model="norender|contact[captcha]"', $valuelessLiveHtml);
        self::assertStringNotContainsString('liveux-captcha__honeypot', $valuelessLiveHtml);

        // 6c. form_row with label + help + error emits non-dangling <div id="..._label">, role="group", aria-labelledby, and aria-describedby (preserving explicit attr.aria-describedby)
        $labelledForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'contact',
                'label' => 'Security Check',
                'help' => 'Verify humanity',
                'attr' => [
                    'aria-describedby' => 'custom_privacy_hint',
                    'form' => 'bad whitespace id',
                ],
            ])
            ->getForm();
        $labelledForm->get('captcha')->addError(new \Symfony\Component\Form\FormError('Verification failed.'));
        $labelledHtml = $e2eTwig->render('render_row.html.twig', [
            'form' => $labelledForm->createView(),
        ]);
        self::assertStringNotContainsString('for="contact_captcha"', $labelledHtml, 'CaptchaType must not emit a dangling <label for="..."> pointing to a non-existent control ID.');
        self::assertStringContainsString('id="contact_captcha_label"', $labelledHtml);
        self::assertStringContainsString('role="group"', $labelledHtml);
        self::assertStringContainsString('aria-labelledby="contact_captcha_label"', $labelledHtml);
        self::assertStringContainsString('custom_privacy_hint', $labelledHtml);
        self::assertStringContainsString('contact_captcha_help', $labelledHtml);
        self::assertStringContainsString('Verification failed.', $labelledHtml);
        self::assertStringNotContainsString('form="bad whitespace id"', $labelledHtml, 'Whitespace-containing HTML5 form IDREFs must be rejected.');

        // 6d. Standalone form_widget without form_row or form_label must NOT emit a dangling aria-labelledby even if PHP configured label
        $widgetOnlyLabelledForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'contact',
                'label' => 'Security Check',
            ])
            ->getForm();
        $widgetOnlyHtml = $e2eTwig->render('render_widget_only.html.twig', [
            'form' => $widgetOnlyLabelledForm->createView(),
        ]);
        self::assertStringNotContainsString('aria-labelledby=', $widgetOnlyHtml);

        // 6e. Separate form_label + form_widget links aria-labelledby accurately, while whitespace/invalid label_attr.id falls back cleanly
        $splitLabelForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $splitLabelHtml = $e2eTwig->render('render_label_and_widget.html.twig', [
            'form' => $splitLabelForm->createView(),
        ]);
        self::assertStringContainsString('id="contact_captcha_label"', $splitLabelHtml);
        self::assertStringContainsString('aria-labelledby="contact_captcha_label"', $splitLabelHtml);

        $wsLabelForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'contact',
                'label' => 'Security Check',
                'label_attr' => ['id' => '   '],
            ])
            ->getForm();
        $wsLabelHtml = $e2eTwig->render('render_row.html.twig', ['form' => $wsLabelForm->createView()]);
        self::assertStringContainsString('id="contact_captcha_label"', $wsLabelHtml);
        self::assertStringNotContainsString('id=""', $wsLabelHtml);

        // 6f. Bootstrap 4 layout renders CaptchaType errors when label=false, and Bootstrap 5 horizontal layout preserves col-sm-2 offset
        $b4Twig = $makeFormTwig('bootstrap_4_layout.html.twig');
        $b4InvalidForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $b4InvalidForm->submit(['captcha' => '']);
        self::assertFalse($b4InvalidForm->isValid());
        $b4Html = $b4Twig->render('render_row.html.twig', ['form' => $b4InvalidForm->createView()]);
        self::assertStringContainsString('Please complete the security verification.', $b4Html, 'Bootstrap 4 form_row must render CaptchaType validation errors when label=false.');

        $b5HorizTwig = $makeFormTwig('bootstrap_5_horizontal_layout.html.twig');
        $b5HorizForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $b5HorizHtml = $b5HorizTwig->render('render_row.html.twig', ['form' => $b5HorizForm->createView()]);
        self::assertStringContainsString('col-sm-2', $b5HorizHtml, 'Bootstrap 5 horizontal layout must preserve col-sm-2 label column spacer.');

        // 7. Defense-in-depth: detaching a failed CaptchaType child during root POST_SUBMIT priority 0 still fails closed via priority -1025 recovery
        $postSubmitRemoveForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->addEventListener(\Symfony\Component\Form\FormEvents::POST_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $root = $e->getForm();
                if ($root instanceof \Symfony\Component\Form\Form) {
                    $childrenProp = new \ReflectionProperty(\Symfony\Component\Form\Form::class, 'children');
                    $childrenProp->setValue($root, new \Symfony\Component\Form\Util\OrderedHashMap());
                }
            }, 0)
            ->getForm();
        $postSubmitRemoveForm->submit(['captcha' => '']);
        self::assertFalse($postSubmitRemoveForm->isValid(), 'Detaching failed CaptchaType at POST_SUBMIT priority 0 must still re-attach the error at priority -1025.');

        // 8. FormFlow clear_submission=true only skips verification for previous/reset actions, never for forward/finish buttons
        /** @var string $flowTypeClass */
        $flowTypeClass = 'Symfony\\Component\\Form\\Flow\\Type\\FormFlowType';
        /** @var string $finishFlowTypeClass */
        $finishFlowTypeClass = 'Symfony\\Component\\Form\\Flow\\Type\\FinishFlowType';
        /** @var string $nextFlowTypeClass */
        $nextFlowTypeClass = 'Symfony\\Component\\Form\\Flow\\Type\\NextFlowType';
        if (class_exists($flowTypeClass) && class_exists($finishFlowTypeClass) && class_exists($nextFlowTypeClass)) {
            /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedFlowType */
            $resolvedFlowType = $flowTypeClass;
            /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedFinishType */
            $resolvedFinishType = $finishFlowTypeClass;
            /** @var class-string<\Symfony\Component\Form\FormTypeInterface> $resolvedNextType */
            $resolvedNextType = $nextFlowTypeClass;

            $finishClearBuilder = $factory->createNamedBuilder('wizard_finish', $resolvedFlowType, ['currentStep' => 'step1'], [
                'step_property_path' => '[currentStep]',
            ]);
            if (method_exists($finishClearBuilder, 'addStep')) {
                $finishClearBuilder->addStep('step1', $itemWithCaptchaType::class);
            }
            $finishClearBuilder->add('finish_btn', $resolvedFinishType, ['clear_submission' => true]);
            $finishClearFlow = $finishClearBuilder->getForm();
            $finishClearFlow->submit(['step1' => ['title' => 'Skip', 'captcha' => ''], 'finish_btn' => '']);
            self::assertFalse($finishClearFlow->isValid(), 'FinishFlowType with clear_submission=true must not bypass CaptchaType verification.');

            $nextClearBuilder = $factory->createNamedBuilder('wizard_next', $resolvedFlowType, ['currentStep' => 'step1'], [
                'step_property_path' => '[currentStep]',
            ]);
            if (method_exists($nextClearBuilder, 'addStep')) {
                $nextClearBuilder->addStep('step1', $itemWithCaptchaType::class);
                $nextClearBuilder->addStep('step2', FormType::class);
            }
            $nextClearBuilder->add('next_btn', $resolvedNextType, ['clear_submission' => true]);
            $nextClearFlow = $nextClearBuilder->getForm();
            $nextClearFlow->submit(['step1' => ['title' => 'Skip', 'captcha' => ''], 'next_btn' => '']);
            self::assertFalse($nextClearFlow->isValid(), 'NextFlowType with clear_submission=true must not bypass CaptchaType verification.');
        }

        // 9. Direct sub-form submission with nested scalar-wiped allow_delete=true collection fails closed via explicit $submitRoot wipedCaptchaNodes lookup
        $directWipeOuter = $nestedSentinelFactory->createNamedBuilder('checkout', FormType::class)
            ->add(
                $nestedSentinelFactory->createNamedBuilder('billing', FormType::class)
                    ->add(
                        $nestedSentinelFactory->createNamedBuilder('group', FormType::class)
                            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                                'entry_type' => $itemWithCaptchaType::class,
                                'allow_add' => false,
                                'allow_delete' => true,
                            ]),
                    ),
            )
            ->getForm();
        $directWipeOuter->setData([
            'billing' => [
                'group' => [
                    'items' => [['title' => 'Prepopulated']],
                ],
            ],
        ]);
        $directWipeOuter->get('billing')->submit(['group' => ['items' => 'scalar_wipe']]);
        self::assertFalse($directWipeOuter->get('billing')->isValid(), 'Direct sub-form submission with nested scalar-wiped CAPTCHA collection must fail closed.');

        // 10. Wildcard and modifier-only liveModel / attr['data-model'] bindings normalize cleanly in CaptchaWidget and liveux_captcha_widget
        $wildcardWidget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
        );
        $wildcardWidget->tokenName = 'contact[captcha]';
        $wildcardWidget->liveModel = 'norender|on(change)|*';
        $wildcardWidget->honeypotLiveModel = '*';
        self::assertSame('on(change)|contact[captcha]', $wildcardWidget->getResolvedLiveModel());
        self::assertSame('_hp_website', $wildcardWidget->getResolvedHoneypotLiveModel());

        $wildcardWidget->liveModel = 'norender';
        self::assertSame('contact[captcha]', $wildcardWidget->getResolvedLiveModel());

        $namedWildcardForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, [
                'form_code' => 'contact',
                'attr' => ['data-model' => 'on(change)|*'],
            ])
            ->getForm();
        $namedWildcardHtml = $e2eTwig->render('render_widget_only.html.twig', ['form' => $namedWildcardForm->createView()]);
        self::assertStringContainsString('data-model="norender|on(change)|contact[captcha]"', $namedWildcardHtml);

        $unnamedWildcardForm = $factory->createNamedBuilder('', CaptchaType::class, null, [
            'form_code' => 'contact',
            'attr' => ['data-model' => '*'],
        ])->getForm();
        $unnamedRootTwig = new \Twig\Environment(new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                'unnamed_root_widget.html.twig' => '{{ form_widget(form) }}',
            ]),
            $arrayLoader,
            $fsLoader,
        ]));
        $unnamedRootTwig->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));
        $unnamedEngine = new \Symfony\Bridge\Twig\Form\TwigRendererEngine(['form_div_layout.html.twig', 'test_captcha_theme.html.twig'], $unnamedRootTwig);
        $unnamedRootTwig->addRuntimeLoader(new class($unnamedEngine) implements \Twig\RuntimeLoader\RuntimeLoaderInterface {
            public function __construct(private readonly \Symfony\Bridge\Twig\Form\TwigRendererEngine $engine)
            {
            }

            public function load(string $class): ?object
            {
                return $class === \Symfony\Component\Form\FormRenderer::class ? new \Symfony\Component\Form\FormRenderer($this->engine) : null;
            }
        });
        $unnamedRootTwig->addExtension(new \Symfony\Bridge\Twig\Extension\FormExtension());
        $unnamedRootTwig->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
        $unnamedRootTwig->addFunction(new \Twig\TwigFunction('component', static function (string $name, array $props = []) use ($settings, $altcha, $unnamedRootTwig): string {
            self::assertSame('LiveUX:CaptchaWidget', $name);
            $widget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
                new StaticCaptchaSettingsProvider($settings),
                $altcha,
            );
            foreach ($props as $propKey => $propVal) {
                if (property_exists($widget, (string) $propKey)) {
                    $widget->{$propKey} = $propVal;
                }
            }

            return $unnamedRootTwig->render('components/captcha_widget.html.twig', ['this' => $widget]);
        }, ['is_safe' => ['html']]));
        $unnamedRendered = $unnamedRootTwig->render('unnamed_root_widget.html.twig', ['form' => $unnamedWildcardForm->createView()]);
        self::assertStringNotContainsString('data-model=', $unnamedRendered, 'Unnamed root CaptchaType with wildcard attr data-model="*" must defer binding to client-side #syncLiveModelBinding().');
        self::assertStringNotContainsString('liveux-captcha__honeypot', $unnamedRendered);

        foreach (['on(change) | *', 'norender | *', 'on(change) | norender', 'on(change)', 'norender|on(change)', 'debounce(300)'] as $spacedWildcardModel) {
            $spacedUnnamedForm = $factory->createNamedBuilder('', CaptchaType::class, null, [
                'form_code' => 'contact',
                'attr' => ['data-model' => $spacedWildcardModel],
            ])->getForm();
            $spacedRendered = $unnamedRootTwig->render('unnamed_root_widget.html.twig', ['form' => $spacedUnnamedForm->createView()]);
            self::assertStringNotContainsString('data-model=', $spacedRendered, sprintf('Unnamed root CaptchaType with pipe-padded or modifier-only attr data-model="%s" must defer binding.', $spacedWildcardModel));
        }

        $modWidget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(new StaticCaptchaSettingsProvider($settings), $altcha);
        $modWidget->form = 'contact';
        $modWidget->tokenName = 'contact[captcha]';
        $modWidget->liveModel = 'norender|on(change)';
        self::assertSame('on(change)|contact[captcha]', $modWidget->getResolvedLiveModel());
        $modWidget->liveModel = 'debounce(300)';
        self::assertSame('debounce(300)|contact[captcha]', $modWidget->getResolvedLiveModel());
        $modWidget->locale = str_repeat('a', 157);
        self::assertNull($modWidget->getResolvedTranslationLocale(), 'Oversized locale >= 65 bytes must return null instead of crashing ext-intl locale_parse().');

        // 11. Disabled CaptchaType inside form_table_layout.html.twig wraps honeypot inside <tr><td colspan="2"> (no table foster-parenting)
        $disabledHpSettings = new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: true);
        $disabledHpVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($disabledHpSettings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $disabledCaptchaType = new CaptchaType($disabledHpVerifier, $requestStack);
        $disabledFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$disabledCaptchaType], [FormType::class => [$ext]]))
            ->getFormFactory();
        $tableForm = $disabledFactory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $tableTwig = new \Twig\Environment(new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                'render_table_form.html.twig' => '{{ form_widget(form) }}',
            ]),
            $arrayLoader,
            $fsLoader,
        ]));
        $tableTwig->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
        $tableTwig->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));
        $tableEngine = new \Symfony\Bridge\Twig\Form\TwigRendererEngine(['form_table_layout.html.twig', 'test_captcha_theme.html.twig'], $tableTwig);
        $tableTwig->addRuntimeLoader(new class($tableEngine) implements \Twig\RuntimeLoader\RuntimeLoaderInterface {
            public function __construct(private readonly \Symfony\Bridge\Twig\Form\TwigRendererEngine $engine)
            {
            }

            public function load(string $class): ?object
            {
                return $class === \Symfony\Component\Form\FormRenderer::class ? new \Symfony\Component\Form\FormRenderer($this->engine) : null;
            }
        });
        $tableTwig->addExtension(new \Symfony\Bridge\Twig\Extension\FormExtension());
        $tableTwig->addFunction(new \Twig\TwigFunction('component', static function (string $name, array $props = []) use ($disabledHpSettings, $altcha, $tableTwig): string {
            self::assertSame('LiveUX:CaptchaWidget', $name);
            $widget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
                new StaticCaptchaSettingsProvider($disabledHpSettings),
                $altcha,
            );
            foreach ($props as $propKey => $propVal) {
                if (property_exists($widget, (string) $propKey)) {
                    $widget->{$propKey} = $propVal;
                }
            }

            return $tableTwig->render('components/captcha_widget.html.twig', ['this' => $widget]);
        }, ['is_safe' => ['html']]));
        $tableHtml = $tableTwig->render('render_table_form.html.twig', ['form' => $tableForm->createView()]);
        self::assertStringContainsString('<td colspan="2">', $tableHtml, 'form_table_layout must wrap inactive CaptchaType honeypot row inside <tr><td colspan="2">.');
        self::assertStringContainsString('liveux-captcha__honeypot', $tableHtml);
    }

    public function testNonRootPatchCollectionNullPreservationAndBubblingDedupAndTwigThemes(): void
    {
        $requestStack = new RequestStack();
        $request = Request::create('/patch-nested', 'PATCH');
        $requestStack->push($request);
        $altcha = new AltchaService('strong-nonroot-patch-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['*'],
        );
        $verifier = new CaptchaVerifier(new StaticCaptchaSettingsProvider($settings), $altcha, new TurnstileService(new MockHttpClient()));
        $ext = new CaptchaFormTypeExtension(null, $requestStack, captchaVerifier: $verifier);
        $captchaType = new CaptchaType($verifier, $requestStack);
        $itemType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('name', TextType::class)
                    ->add('captcha', CaptchaType::class, ['form_code' => 'nested_patch']);
            }
        };
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [$captchaType, $itemType],
                [
                    FormType::class => [$ext],
                    \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$ext],
                ],
            ))
            ->getFormFactory();

        // 1. Non-root CollectionType (allow_delete: true) receiving null on PATCH (clearMissing: false) preserves pre-populated entries.
        $patchForm = $factory->createNamedBuilder('root_patch', FormType::class, [
            'items' => [['name' => 'kept', 'captcha' => null]],
        ], ['method' => 'PATCH'])
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $itemType::class,
                'allow_add' => true,
                'allow_delete' => true,
            ])
            ->getForm();
        $patchForm->submit(['items' => null], false);
        self::assertCount(1, $patchForm->get('items'), 'Non-root allow_delete CollectionType receiving null on PATCH must preserve existing entries.');
        self::assertSame('kept', $patchForm->get('items')->get('0')->get('name')->getData());

        // 2. Non-root bubbling submit root with bubbling CaptchaType attaches exactly one error without duplicating onto outer parent.
        $outer = $factory->createNamedBuilder('outer_bubble', FormType::class)
            ->add('sub', FormType::class, ['error_bubbling' => true])
            ->getForm();
        $outer->get('sub')->add($factory->createNamed('captcha', CaptchaType::class, null, [
            'form_code' => 'bubble_dedup',
            'error_bubbling' => true,
            'auto_initialize' => false,
        ]));
        $outer->get('sub')->submit(['captcha' => '']);
        self::assertCount(1, $outer->get('sub')->getErrors(false), 'Non-root bubbling submit root must hold exactly one error.');
        self::assertCount(0, $outer->getErrors(false), 'Outer unsubmitted parent must not receive a duplicate bubbled error.');

        // 3. liveux_captcha_label renders control-label on Bootstrap 3 theme, and liveux_captcha_widget rejects non-modifier parens.
        $rawWidgetTwig = file_get_contents(\dirname(__DIR__, 2) . '/templates/form/captcha_widget.html.twig');
        self::assertIsString($rawWidgetTwig);
        $preLexedWidgetTwig = (new \Symfony\UX\TwigComponent\Twig\TwigPreLexer())->preLexComponents($rawWidgetTwig);
        $twig = new \Twig\Environment(new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                'form/captcha_widget.html.twig' => $preLexedWidgetTwig,
                'b3_layout.html.twig' => '{% block attributes %}{% for k, v in attr %}{% if v is not same as(false) %} {{ k }}="{{ v }}"{% endif %}{% endfor %}{% endblock %}{% block form_label %}<label class="col-sm-2 control-label">{{ label }}</label>{% endblock %}{% block form_label_content %}{{ label }}{% endblock %}{% block radio_row %}<div>radio</div>{% endblock %}{% block form_label_class %}col-sm-2{% endblock %}',
                'f5_layout.html.twig' => '{% block attributes %}{% for k, v in attr %}{% if v is not same as(false) %} {{ k }}="{{ v }}"{% endif %}{% endfor %}{% endblock %}{% block form_label %}<label>{{ label }}</label>{% endblock %}{% block form_label_content %}{{ label }}{% endblock %}{% block radio_row %}<div>radio</div>{% endblock %}',
                'render_b3.html.twig' => "{% use 'b3_layout.html.twig' %}{% use 'form/captcha_widget.html.twig' %}{{ block('liveux_captcha_label') }}",
                'render_f5.html.twig' => "{% use 'f5_layout.html.twig' %}{% use 'form/captcha_widget.html.twig' %}{{ block('liveux_captcha_label') }}",
                'render_widget_model.html.twig' => "{% use 'form/captcha_widget.html.twig' %}{{ block('liveux_captcha_widget') }}",
            ]),
            new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'),
        ]), ['strict_variables' => true]);
        $twig->addFunction(new \Twig\TwigFunction('form_widget', static fn (): string => ''));
        $twig->addFunction(new \Twig\TwigFunction('form_row', static fn (): string => ''));
        $twig->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
        $capturedLiveModel = null;
        $twig->addFunction(new \Twig\TwigFunction('component', static function (string $name, array $props = []) use (&$capturedLiveModel): string {
            $capturedLiveModel = $props['liveModel'] ?? null;

            return '<div>widget</div>';
        }, ['is_safe' => ['html']]));
        $b3Html = $twig->render('render_b3.html.twig', [
            'label' => 'Security check',
            'id' => 'f_captcha',
            'required' => false,
            'label_attr' => [],
            'errors' => [],
            'row_attr' => ['class' => 'input-group'],
        ]);
        self::assertStringContainsString('control-label', $b3Html, 'Bootstrap 3 horizontal label must render control-label.');
        self::assertStringContainsString('col-sm-2', $b3Html, 'Bootstrap 3 horizontal label must keep col-sm-2 even with input-group row class.');
        self::assertStringNotContainsString('col-form-label', $b3Html);
        $f5Html = $twig->render('render_f5.html.twig', [
            'label' => 'control-label',
            'id' => 'f_control-label_captcha',
            'required' => false,
            'label_attr' => [],
            'errors' => [],
            'row_attr' => [],
        ]);
        self::assertStringNotContainsString('class="control-label"', $f5Html, 'Foundation 5 label must not receive Bootstrap 3 control-label class even when label/id contain that substring.');

        // Real TwigBridge bootstrap_5_layout, foundation_5_layout (with errors), and tailwind_2_layout themes preserve their exact label classes.
        $bridgeViewsDir = \dirname((string) (new \ReflectionClass(\Symfony\Bridge\Twig\Extension\FormExtension::class))->getFileName(), 2) . '/Resources/views/Form';
        $renderThemeLabel = static function (string $theme, array $overrides = []) use ($preLexedWidgetTwig, $bridgeViewsDir): string {
            /** @var array<string, mixed> $overrides */
            $env = new \Twig\Environment(new \Twig\Loader\ChainLoader([
                new \Twig\Loader\ArrayLoader([
                    'form/captcha_widget.html.twig' => $preLexedWidgetTwig,
                    'render_label.html.twig' => '{{ form_label(form) }}',
                ]),
                new \Twig\Loader\FilesystemLoader($bridgeViewsDir),
                new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'),
            ]), ['strict_variables' => true]);
            $env->addExtension(new \Symfony\Bridge\Twig\Extension\FormExtension());
            $env->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
                /**
                 * @param array<string, mixed> $parameters
                 */
                public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
                {
                    return $id;
                }

                public function getLocale(): string
                {
                    return 'en';
                }
            }));
            $env->addFunction(new \Twig\TwigFunction('component', static fn (): string => ''));
            $env->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
            $engine = new \Symfony\Bridge\Twig\Form\TwigRendererEngine([$theme, 'form/captcha_widget.html.twig'], $env);
            $env->addRuntimeLoader(new class($engine) implements \Twig\RuntimeLoader\RuntimeLoaderInterface {
                public function __construct(private readonly \Symfony\Bridge\Twig\Form\TwigRendererEngine $engine)
                {
                }

                public function load(string $class): ?object
                {
                    return $class === \Symfony\Component\Form\FormRenderer::class ? new \Symfony\Component\Form\FormRenderer($this->engine) : null;
                }
            });
            $view = new \Symfony\Component\Form\FormView();
            $view->vars = array_replace([
                'block_prefixes' => ['form', 'liveux_captcha'],
                'unique_block_prefix' => '_f_cap',
                'cache_key' => '_f_cap_liveux_captcha',
                'label' => 'Security',
                'id' => 'f_cap',
                'name' => 'cap',
                'full_name' => 'f[cap]',
                'required' => false,
                'disabled' => false,
                'compound' => false,
                'valid' => ($overrides['errors'] ?? []) === [],
                'submitted' => false,
                'label_attr' => [],
                'label_format' => null,
                'label_html' => false,
                'translation_domain' => 'messages',
                'label_translation_parameters' => [],
                'errors' => [],
                'row_attr' => [],
                'attr' => [],
            ], $overrides);

            return $env->render('render_label.html.twig', ['form' => $view]);
        };
        self::assertStringContainsString('class="form-label"', $renderThemeLabel('bootstrap_5_layout.html.twig'));
        self::assertStringContainsString('class="input-group-text"', $renderThemeLabel('bootstrap_5_layout.html.twig', ['row_attr' => ['class' => 'input-group']]));
        self::assertSame('<div class="col-form-label" id="f_cap_label">Security</div>', trim($renderThemeLabel('bootstrap_5_layout.html.twig', ['label_attr' => ['class' => 'col-form-label']])));
        self::assertStringContainsString('required', $renderThemeLabel('bootstrap_5_layout.html.twig', ['required' => true]));
        self::assertStringContainsString('class="error"', $renderThemeLabel('foundation_5_layout.html.twig', ['errors' => [new \Symfony\Component\Form\FormError('bad')]]));
        self::assertStringContainsString('class="block text-gray-800"', $renderThemeLabel('tailwind_2_layout.html.twig'));
        self::assertStringContainsString('class="font-bold text-slate-900"', $renderThemeLabel('tailwind_2_layout.html.twig', ['label_class' => 'font-bold text-slate-900']));
        self::assertSame('<div class="text-red-500 font-bold" id="f_cap_label">Security</div>', trim($renderThemeLabel('tailwind_2_layout.html.twig', ['label_attr' => ['class' => 'text-red-500 font-bold']])));
        self::assertStringContainsString('a&quot;b c&amp;d', $renderThemeLabel('tailwind_2_layout.html.twig', ['label_class' => 'a"b c&d']));
        self::assertStringNotContainsString('&amp;quot;', $renderThemeLabel('tailwind_2_layout.html.twig', ['label_class' => 'a"b c&d']));
        self::assertSame('my-sq-class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass("<label\n data-x=\"a>b\"\n class='my-sq-class\nmy-sq-class'> </label>"));
        self::assertSame('form-label required', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass('<label data-note="my class=fake" class="form-label required"> </label>'));
        self::assertSame('', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass('<label title="CSS class=foo"> </label>'));
        self::assertSame('foo', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass('<label ' . str_repeat('a="b" ', 4500) . 'class="foo">Hi</label>'), 'Possessive outer regex must handle 4500+ attributes without PCRE2 JIT stack limit failure.');
        self::assertStringContainsString('class="block text-gray-800 required"', $renderThemeLabel('tailwind_2_layout.html.twig', ['required' => true]));
        self::assertStringContainsString('class="font-bold required"', $renderThemeLabel('tailwind_2_layout.html.twig', ['required' => true, 'label_class' => 'font-bold']));

        // bootstrap_5_horizontal_layout with is_form_floating: true (no 'form-floating' in row_class) must still pre-register labelId for role="group" + aria-labelledby
        $bs5FloatEnv = new \Twig\Environment(new \Twig\Loader\ChainLoader([
            new \Twig\Loader\ArrayLoader([
                'form/captcha_widget.html.twig' => $preLexedWidgetTwig,
                'render_float_row.html.twig' => '{{ form_row(form, {is_form_floating: true}) }}',
            ]),
            new \Twig\Loader\FilesystemLoader($bridgeViewsDir),
            new \Twig\Loader\FilesystemLoader(\dirname(__DIR__, 2) . '/templates'),
        ]), ['strict_variables' => true]);
        $bs5FloatEnv->addExtension(new \Symfony\Bridge\Twig\Extension\FormExtension());
        $bs5FloatEnv->addExtension(new \Symfony\Bridge\Twig\Extension\TranslationExtension(new class implements \Symfony\Contracts\Translation\TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        }));
        $bs5FloatEnv->addFunction(new \Twig\TwigFunction('liveux_captcha_extract_label_class', \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass(...)));
        $bs5FloatEnv->addFunction(new \Twig\TwigFunction('component', static function (string $name, array $props = []): string {
            $labelledBy = $props['ariaLabelledby'] ?? null;
            $labelledByStr = is_string($labelledBy) ? $labelledBy : '';

            return $labelledByStr !== ''
                ? '<div role="group" aria-labelledby="' . $labelledByStr . '">widget</div>'
                : '<div>widget</div>';
        }, ['is_safe' => ['html']]));
        $bs5FloatEngine = new \Symfony\Bridge\Twig\Form\TwigRendererEngine(['bootstrap_5_horizontal_layout.html.twig', 'form/captcha_widget.html.twig'], $bs5FloatEnv);
        $bs5FloatEnv->addRuntimeLoader(new class($bs5FloatEngine) implements \Twig\RuntimeLoader\RuntimeLoaderInterface {
            public function __construct(private readonly \Symfony\Bridge\Twig\Form\TwigRendererEngine $engine)
            {
            }

            public function load(string $class): ?object
            {
                return $class === \Symfony\Component\Form\FormRenderer::class ? new \Symfony\Component\Form\FormRenderer($this->engine) : null;
            }
        });
        $bs5FloatForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'label' => 'FloatOpt'])
            ->getForm();
        $bs5FloatHtml = $bs5FloatEnv->render('render_float_row.html.twig', [
            'form' => $bs5FloatForm->createView()->children['captcha'],
        ]);
        self::assertStringContainsString('role="group"', $bs5FloatHtml, 'is_form_floating: true must pre-register labelId and render role="group".');
        self::assertStringContainsString('aria-labelledby="contact_captcha_label"', $bs5FloatHtml, 'is_form_floating: true must bind aria-labelledby to the label rendered after the widget.');
        $twig->render('render_widget_model.html.twig', [
            'disabled' => false,
            'form' => (object) ['parent' => null, 'vars' => ['attr' => []]],
            'attr' => ['data-model' => 'on(change) | foo'],
            'full_name' => 'contact[captcha]',
            'captcha_form_code' => 'contact',
            'captcha_in_live_form' => true,
            'captcha_token_used' => false,
            'errors' => [],
            'captcha_widget_class' => '',
            'captcha_locale' => null,
            'captcha_theme' => 'auto',
            'captcha_mode' => 'checkbox',
            'captcha_turnstile_size' => 'normal',
            'captcha_skin' => 'default',
            'captcha_inline_challenge' => true,
        ]);
        self::assertSame('on(change) | foo', $capturedLiveModel);

        $twig->render('render_widget_model.html.twig', [
            'disabled' => false,
            'form' => (object) ['parent' => null, 'vars' => ['attr' => []]],
            'attr' => ['data-model' => 'on(a)(b)'],
            'full_name' => 'contact[captcha]',
            'captcha_form_code' => 'contact',
            'captcha_in_live_form' => true,
            'captcha_token_used' => false,
            'errors' => [],
            'captcha_widget_class' => '',
            'captcha_locale' => null,
            'captcha_theme' => 'auto',
            'captcha_mode' => 'checkbox',
            'captcha_turnstile_size' => 'normal',
            'captcha_skin' => 'default',
            'captcha_inline_challenge' => true,
        ]);
        self::assertSame('on(a)(b)', $capturedLiveModel, 'Double-paren data-model must not be misclassified as a wildcard modifier.');
    }

    public function testChildForeignPreSubmitAddingCaptchaStillFailsClosed(): void
    {
        $altcha = new AltchaService('dynamic-sub-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['dynamic_sub'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $captchaType = new CaptchaType($verifier, new RequestStack());
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension())
            ->getFormFactory();

        $subBuilder = $factory->createNamedBuilder('sub', FormType::class);
        $subBuilder->add('title', TextType::class);
        $subBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
            $event->getForm()->add('captcha', CaptchaType::class, [
                'form_code' => 'dynamic_sub',
                'mapped' => false,
            ]);
        });

        $form = $factory->createBuilder(FormType::class)
            ->add($subBuilder)
            ->getForm();

        $form->submit([
            'sub' => [
                'title' => 'hello',
            ],
        ]);

        self::assertFalse($form->isValid(), 'Dynamic CaptchaType added by a child PRE_SUBMIT listener must still fail closed with cleanTreeAt256 fast-path active.');
    }

    public function testExtraResizeFormListenerAndStopPropagationCannotBypassPatchOrHoneypot(): void
    {
        $altcha = new AltchaService('bypass-guard-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['dynamic_sub'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $captchaType = new CaptchaType($verifier, new RequestStack());
        $subType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('title', TextType::class);
                $builder->add('captcha', CaptchaType::class, [
                    'form_code' => 'dynamic_sub',
                    'mapped' => false,
                ]);
            }
        };
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType, $subType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension())
            ->getFormFactory();

        // Case 1A: plain FormType with an arbitrary ResizeFormListener adding a sub-form containing CaptchaType
        $plainForm = $factory->createBuilder(FormType::class)
            ->addEventSubscriber(new \Symfony\Component\Form\Extension\Core\EventListener\ResizeFormListener($subType::class, [], allowAdd: true, allowDelete: true))
            ->getForm();
        $plainForm->submit(['0' => ['title' => 'hello']], false);
        self::assertFalse($plainForm->isValid(), 'PATCH with ResizeFormListener on FormType must not bypass added CaptchaType.');

        // Case 1C: CollectionType(allow_add: false) with an extra ResizeFormListener adding CaptchaType
        $collForm = $factory->createBuilder(FormType::class)
            ->add(
                $factory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
                    'entry_type' => TextType::class,
                    'allow_add' => false,
                    'allow_delete' => false,
                ])->addEventSubscriber(new \Symfony\Component\Form\Extension\Core\EventListener\ResizeFormListener($subType::class, [], allowAdd: true, allowDelete: false)),
            )
            ->getForm();
        $collForm->submit(['items' => ['0' => ['title' => 'hello']]], false);
        self::assertFalse($collForm->isValid(), 'PATCH with extra ResizeFormListener on CollectionType must not bypass added CaptchaType.');

        // Case 2A: child priority-257 listener calling stopPropagation() while adding CaptchaType to sibling
        $siblingBuilderA = $factory->createNamedBuilder('a', FormType::class)->add('x', TextType::class);
        $siblingBuilderB = $factory->createNamedBuilder('b', FormType::class)->add('y', TextType::class);
        $siblingBuilderA->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
            $parent = $event->getForm()->getParent();
            $parent?->get('b')->add('captcha', CaptchaType::class, ['form_code' => 'dynamic_sub', 'mapped' => false]);
            $event->stopPropagation();
        }, 257);
        $siblingForm = $factory->createBuilder(FormType::class)
            ->add($siblingBuilderA)
            ->add($siblingBuilderB)
            ->getForm();
        $siblingForm->submit(['a' => ['x' => '1'], 'b' => ['y' => '2']], false);
        self::assertFalse($siblingForm->isValid(), 'Child priority-257 stopPropagation() adding CaptchaType to sibling must still fail closed on PATCH.');

        // Case 2B: child priority-257 listener calling stopPropagation() while adding CaptchaType with honeypot filled
        $hpBuilderA = $factory->createNamedBuilder('a', FormType::class)->add('x', TextType::class);
        $hpBuilderA->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
            $event->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'dynamic_sub', 'mapped' => false]);
            $event->stopPropagation();
        }, 257);
        $hpForm = $factory->createBuilder(FormType::class)
            ->add($hpBuilderA)
            ->getForm();
        $hpForm->submit(['a' => ['x' => '1'], '_hp_website' => 'bot'], false);
        self::assertFalse($hpForm->isValid(), 'Child priority-257 stopPropagation() must not skip POST_SUBMIT honeypot enforcement.');
        self::assertGreaterThan(0, \count($hpForm->getErrors(true)), 'POST_SUBMIT honeypot enforcement must attach an error on the form.');
        self::assertSame([], $hpForm->getExtraData(), 'Honeypot extra data must be stripped when enforced.');

        // FormEvents::SUBMIT listener adding CaptchaType on a form with zero foreign PRE_SUBMIT listeners must still enforce honeypot and deferredStrip
        $submitHpForm = $factory->createBuilder(FormType::class)
            ->add('title', TextType::class)
            ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
                $event->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'dynamic_sub', 'mapped' => false]);
            })
            ->getForm();
        $submitHpForm->submit(['title' => 'ok', '_hp_website' => 'https://bot.example'], false);
        self::assertFalse($submitHpForm->isValid(), 'FormEvents::SUBMIT adding CaptchaType must still enforce root honeypot.');
        self::assertSame([], $submitHpForm->getExtraData(), 'FormEvents::SUBMIT adding CaptchaType must still strip auxiliary honeypot data.');
    }

    public function testUnsubmittedEnabledCaptchaDescendantAlwaysFailsClosed(): void
    {
        $altcha = new AltchaService('unsubmitted-captcha-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact', 'dynamic_sub'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $captchaType = new CaptchaType($verifier, new RequestStack());
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(captchaVerifier: $verifier))
            ->getFormFactory();

        // 1. Static CaptchaType on root + PRE_SUBMIT priority 257 stopPropagation() omitting captcha on PATCH
        $rootStop = $factory->createBuilder(FormType::class)
            ->add('title', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->stopPropagation();
            }, 257)
            ->getForm();
        $rootStop->submit(['title' => 'ok'], false);
        self::assertFalse($rootStop->isValid(), 'Root priority-257 stopPropagation() must not bypass enabled CaptchaType on PATCH.');

        // 2. Static CaptchaType on nested sub-form + PRE_SUBMIT priority 10 stopPropagation()
        $subStop = $factory->createNamedBuilder('sub', FormType::class)
            ->add('title', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->stopPropagation();
            }, 10);
        $nestedStop = $factory->createBuilder(FormType::class)->add($subStop)->getForm();
        $nestedStop->submit(['sub' => ['title' => 'ok']], false);
        self::assertFalse($nestedStop->isValid(), 'Nested sub-form stopPropagation() must not bypass enabled CaptchaType on PATCH.');

        // 3. FormEvents::SUBMIT adding CaptchaType WITHOUT honeypot on POST (clearMissing=true)
        $submitAdd = $factory->createBuilder(FormType::class)
            ->add('title', TextType::class)
            ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'dynamic_sub', 'mapped' => false]);
            })
            ->getForm();
        $submitAdd->submit(['title' => 'ok']);
        self::assertFalse($submitAdd->isValid(), 'FormEvents::SUBMIT adding enabled CaptchaType must fail closed even without honeypot.');

        // 4. PRE_SUBMIT priority -300 adding CaptchaType on PATCH
        $latePreSubmit = $factory->createBuilder(FormType::class)
            ->add('title', TextType::class)
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'dynamic_sub', 'mapped' => false]);
            }, -300)
            ->getForm();
        $latePreSubmit->submit(['title' => 'ok'], false);
        self::assertFalse($latePreSubmit->isValid(), 'PRE_SUBMIT priority -300 adding enabled CaptchaType must fail closed on PATCH.');

        // 5. Non-required CaptchaType (form_code disabled in settings) added in SUBMIT must still pass
        $optionalAdd = $factory->createBuilder(FormType::class)
            ->add('title', TextType::class)
            ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'disabled_form', 'mapped' => false]);
            })
            ->getForm();
        $optionalAdd->submit(['title' => 'ok']);
        self::assertTrue($optionalAdd->isValid(), 'Unsubmitted CaptchaType for a disabled form_code must not reject submission.');
    }

    public function testParentPreSubmitListenerNeverSeesInternalPreserveSentinel(): void
    {
        $altcha = new AltchaService('no-sentinel-leak-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $captchaType = new CaptchaType($verifier, new RequestStack());
        $entryType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('label', TextType::class);
                if ($options['with_captcha']) {
                    $builder->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
                }
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults(['with_captcha' => false]);
            }
        };
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType, $entryType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(captchaVerifier: $verifier))
            ->getFormFactory();

        $sawStdClass = false;
        $form = $factory->createBuilder(FormType::class)
            ->add('name', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $entryType::class,
                'allow_add' => true,
                'allow_delete' => true,
            ])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event) use (&$sawStdClass): void {
                $data = $event->getData();
                if (is_array($data)) {
                    array_walk_recursive($data, static function (mixed $v) use (&$sawStdClass): void {
                        if ($v instanceof \stdClass) {
                            $sawStdClass = true;
                        }
                    });
                }
            }, -500)
            ->getForm();
        $form->get('items')->add('0', $entryType::class, ['with_captcha' => false]);
        $form->get('items')->add('1', $entryType::class, ['with_captcha' => true]);

        $form->submit(['name' => 'updated'], false);
        self::assertFalse($sawStdClass, 'Parent PRE_SUBMIT(-500) listener must never observe raw stdClass preservation sentinels.');
        self::assertTrue($form->get('items')->has('0'), 'Non-CAPTCHA sibling entry must still be preserved on PATCH.');
        self::assertTrue($form->get('items')->has('1'), 'CAPTCHA entry must still be preserved on PATCH.');
        self::assertFalse($form->isValid(), 'Omitted CAPTCHA inside preserved CollectionType entry must still fail closed on PATCH.');
    }

    public function testPriorityPositivePreSubmitRewritingNullCannotBypassPatchOnCollection(): void
    {
        $altcha = new AltchaService('null-rewrite-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $captchaType = new CaptchaType($verifier, new RequestStack());
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(captchaVerifier: $verifier))
            ->getFormFactory();

        $itemsBuilder = $factory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'entry_type' => TextType::class,
            'allow_add' => true,
            'allow_delete' => true,
        ]);
        $itemsBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
            if ($event->getData() === null) {
                $event->setData(['keep' => 'hello']);
            }
        }, 10);

        $form = $factory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('name', TextType::class)
            ->add($itemsBuilder)
            ->getForm();
        $form->get('items')->add('keep', TextType::class);
        $form->get('items')->add('cap', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);

        $form->submit(['name' => 'updated'], false);
        self::assertTrue($form->get('items')->has('cap'), 'CAPTCHA entry deleted by priority-10 null->array rewrite must be preserved on PATCH.');
        self::assertFalse($form->isValid(), 'Priority-10 null->array rewrite must not bypass CAPTCHA verification on PATCH.');
    }

    public function testRootAndDynamicAndTwoStageNullRewritesNestedCleanSentinelsSiblingErrorsFormCodeHoneypotAndDeepLiveProbe(): void
    {
        $altcha = new AltchaService('deep-form-audit-secret-key', new ArrayAdapter(), 600);
        $baseSettings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact', 'checkout_step'],
            honeypotEnabled: true,
        );
        $recorder = new \LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder();
        $requestStack = new RequestStack();
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($baseSettings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
            profilerRecorder: $recorder,
        );
        $captchaType = new CaptchaType($verifier, $requestStack);
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier))
            ->getFormFactory();

        // 1. Direct root CollectionType (allow_delete: true) with priority-10 null -> array rewrite on PATCH fails closed
        $rootColBuilder = $factory->createBuilder(\Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'entry_type' => TextType::class,
            'allow_add' => true,
            'allow_delete' => true,
            'method' => 'PATCH',
        ]);
        $rootColBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
            if ($e->getData() === null) {
                $e->setData(['keep' => 'v']);
            }
        }, 10);
        $rootCol = $rootColBuilder->getForm();
        $rootCol->add('keep', TextType::class);
        $rootCol->add('cap', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
        $rootCol->submit(null, false);
        self::assertTrue($rootCol->has('cap'));
        self::assertFalse($rootCol->isValid(), 'Direct root CollectionType null->array rewrite at priority 10 must fail closed on PATCH.');

        // 2. Dynamic priority-10 CaptchaType addition + null -> array rewrite on CollectionType fails closed on PATCH
        $dynColBuilder = $factory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'entry_type' => TextType::class,
            'allow_add' => true,
            'allow_delete' => true,
        ]);
        $dynColBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
            $e->getForm()->add('cap', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
            if ($e->getData() === null) {
                $e->setData(['keep' => 'ok']);
            }
        }, 10);
        $dynForm = $factory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('title', TextType::class)
            ->add($dynColBuilder)
            ->getForm();
        $dynForm->get('items')->add('keep', TextType::class);
        $dynForm->submit(['title' => 'edited', 'items' => null], false);
        self::assertTrue($dynForm->get('items')->has('cap'));
        self::assertFalse($dynForm->isValid(), 'Priority-10 dynamic CaptchaType + null->array rewrite must fail closed on PATCH.');

        // 3. Two-stage null -> scalar (priority +10) -> [] + remove('cap') (priority -10) fails closed on PATCH
        $twoStageBuilder = $factory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, null, [
            'entry_type' => TextType::class,
            'allow_add' => true,
            'allow_delete' => true,
        ]);
        $twoStageBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
            if ($e->getData() === null) {
                $e->setData('temp-scalar');
            }
        }, 10);
        $twoStageBuilder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
            $e->getForm()->remove('cap');
            $e->setData([]);
        }, -10);
        $twoStageForm = $factory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('title', TextType::class)
            ->add($twoStageBuilder)
            ->getForm();
        $twoStageForm->get('items')->add('cap', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
        $twoStageForm->submit(['title' => 'edited'], false);
        self::assertFalse($twoStageForm->isValid(), 'Two-stage null->scalar->[] rewrite removing CAPTCHA child must fail closed.');

        // 4. Nested CollectionType (allow_delete: true) never leaks stdClass to inner PRE_SUBMIT(+10) or corrupts data on stopPropagation()
        $innerSawStdClass = false;
        $innerColType = new class($innerSawStdClass) extends \Symfony\Component\Form\AbstractType {
            public bool $sawStdClass;

            public function __construct(bool &$sawStdClass)
            {
                $this->sawStdClass = &$sawStdClass;
            }

            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, function (\Symfony\Component\Form\FormEvent $e): void {
                    $d = $e->getData();
                    if (is_array($d)) {
                        array_walk_recursive($d, function (mixed $v): void {
                            if ($v instanceof \stdClass) {
                                $this->sawStdClass = true;
                            }
                        });
                    }
                    $e->stopPropagation();
                }, 10);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'entry_type' => TextType::class,
                    'allow_add' => true,
                    'allow_delete' => true,
                ]);
            }

            public function getParent(): string
            {
                return \Symfony\Component\Form\Extension\Core\Type\CollectionType::class;
            }
        };
        $nestedFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([$captchaType, $innerColType], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier))
            ->getFormFactory();
        $outerNestedForm = $nestedFactory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('name', TextType::class)
            ->add('matrix', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $innerColType::class,
                'allow_add' => true,
                'allow_delete' => true,
            ])
            ->getForm();
        $outerNestedForm->get('matrix')->add('0', $innerColType::class);
        $outerNestedForm->get('matrix')->get('0')->add('keep', TextType::class, ['data' => 'preserved-text']);
        $outerNestedForm->get('matrix')->get('0')->add('cap', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
        $outerNestedForm->submit(['name' => 'patched'], false);
        self::assertFalse($innerSawStdClass, 'Inner CollectionType PRE_SUBMIT(+10) must never see stdClass sentinels.');
        self::assertSame('preserved-text', $outerNestedForm->get('matrix')->get('0')->get('keep')->getData(), 'Inner stopPropagation() must not corrupt sibling data with stdClass.');
        self::assertFalse($outerNestedForm->isValid(), 'Inner stopPropagation() leaving CaptchaType unsubmitted must fail closed.');

        // 5. Sibling error ('age') must not mask unsubmitted CaptchaType or unsynchronized CAPTCHA sub-form errors
        $subBuilder = $factory->createNamedBuilder('secureSub', FormType::class, null, [
            'error_bubbling' => false,
        ])
            ->add('field', TextType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->stopPropagation();
            }, 10);
        $siblingErrForm = $factory->createBuilder(FormType::class)
            ->add('age', \Symfony\Component\Form\Extension\Core\Type\IntegerType::class)
            ->add($subBuilder)
            ->getForm();
        $siblingErrForm->submit(['age' => 'not-an-integer', 'secureSub' => ['field' => 'x']]);
        self::assertFalse($siblingErrForm->get('secureSub')->isValid(), 'secureSub with unsubmitted CaptchaType must be invalid even when sibling age also has an error.');
        $ageField = $siblingErrForm->get('age');
        self::assertInstanceOf(\Symfony\Component\Form\ClearableErrorsInterface::class, $ageField);
        $ageField->clearErrors(true);
        self::assertFalse($siblingErrForm->isValid(), 'Clearing unrelated sibling errors must not make a form with unsubmitted CaptchaType valid.');

        // 6. enforceUnhandledRootHoneypot forwards the form's actual CaptchaType form_code instead of hardcoding 'default'
        $recorder->reset();
        $hpReq = Request::create('/checkout', 'POST', [
            'checkout' => ['email' => 'bot@example.com'],
            '_hp_website' => 'http://spam.invalid',
        ]);
        $requestStack->push($hpReq);
        try {
            $hpCheckoutForm = $factory->createNamedBuilder('checkout', FormType::class)
                ->add('email', TextType::class)
                ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                    $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'checkout_step', 'mapped' => false]);
                })
                ->getForm();
            $hpCheckoutForm->submit(['email' => 'bot@example.com']);
            self::assertFalse($hpCheckoutForm->isValid());
            $verifications = $recorder->getVerifications();
            self::assertNotEmpty($verifications);
            self::assertSame('checkout_step', $verifications[0]['formCode'], 'Unhandled root honeypot enforcement must record the resolved CaptchaType form_code.');
            self::assertSame('honeypot_triggered', $verifications[0]['reason']);
        } finally {
            $requestStack->pop();
        }

        // 7. CaptchaLiveFormProbe detects ancestor FormView attr['data-model'] added after buildView() even beyond depth 16
        $deepBuilder = $factory->createBuilder(FormType::class);
        $cursorBuilder = $deepBuilder;
        for ($d = 1; $d <= 22; ++$d) {
            $next = $factory->createNamedBuilder('lvl_' . $d, FormType::class);
            $cursorBuilder->add($next);
            $cursorBuilder = $next;
        }
        $cursorBuilder->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
        $deepView = $deepBuilder->getForm()->createView();
        // Simulate Twig form_start(form, { attr: { 'data-model': '*' } }) mutating rootView->vars['attr'] at render time
        $deepView->vars['attr'] = ['data-model' => '*'];
        $leafView = $deepView;
        for ($d = 1; $d <= 22; ++$d) {
            $leafView = $leafView->children['lvl_' . $d];
        }
        $captchaView = $leafView->children['captcha'];
        /** @var \LiveUX\CaptchaBundle\Form\CaptchaLiveFormProbe $deepProbe */
        $deepProbe = $captchaView->vars['captcha_live_form'];
        self::assertTrue($deepProbe->isActive(), 'CaptchaLiveFormProbe must detect render-time root FormView data-model past 22 nesting levels.');
    }

    public function testNonStringTokenErrorOriginUnsynchronizedSiblingMaskingAndRenamedEntryTokenReset(): void
    {
        $altcha = new AltchaService('origin-and-rename-audit-secret', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            altchaDifficulty: 5000,
            enabledForms: ['contact'],
            honeypotEnabled: true,
        );
        $verifier = new CaptchaVerifier(new StaticCaptchaSettingsProvider($settings), $altcha, new TurnstileService(new MockHttpClient()));
        $requestStack = new RequestStack();
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack)], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier))
            ->getFormFactory();

        // 1. A non-string value submitted to CaptchaType must fail instead of falling back to the request token
        $requestToken = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
        self::assertNotNull($requestToken);
        $requestStack->push(Request::create('/contact', 'POST', ['_captcha_token' => $requestToken]));
        try {
            $intForm = $factory->createNamedBuilder('contact', FormType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
                ->getForm();
            $intForm->submit(['captcha' => 123]);
            self::assertFalse($intForm->isValid(), 'Non-string CaptchaType value must not fall back to the request token.');
        } finally {
            $requestStack->pop();
        }

        // 2. CaptchaType error recorded on a directly submitted bubbling sub-form keeps the CaptchaType child as origin
        $checkout = $factory->createNamedBuilder('checkout', FormType::class)
            ->add($factory->createNamedBuilder('billing', FormType::class)->add('captcha', CaptchaType::class, ['form_code' => 'contact']))
            ->getForm();
        $checkout->get('billing')->submit(['captcha' => '']);
        $billingErrors = iterator_to_array($checkout->get('billing')->getErrors(true));
        self::assertCount(1, $billingErrors, 'Direct sub-form submission must not attach duplicate CAPTCHA errors.');
        $firstError = $billingErrors[0];
        self::assertInstanceOf(\Symfony\Component\Form\FormError::class, $firstError);
        self::assertSame('captcha', $firstError->getOrigin()?->getName());

        // 3. Unrelated sibling errors inside an unsynchronized sub-form must not mask an unsubmitted CaptchaType
        $subBuilder = $factory->createNamedBuilder('sub', FormType::class, null, ['error_bubbling' => false])
            ->add('age', \Symfony\Component\Form\Extension\Core\Type\IntegerType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false])
            ->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SUBMIT, static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->stopPropagation();
            }, 10);
        $subBuilder->addModelTransformer(new \Symfony\Component\Form\CallbackTransformer(
            static fn (mixed $value): mixed => $value,
            static function (): never {
                throw new \Symfony\Component\Form\Exception\TransformationFailedException('sub model failure');
            },
        ));
        $unsyncForm = $factory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('name', TextType::class)
            ->add($subBuilder)
            ->getForm();
        $unsyncForm->submit(['name' => 'x', 'sub' => ['age' => 'not-an-int']], false);
        self::assertFalse($unsyncForm->get('sub')->isSynchronized());
        $ageField = $unsyncForm->get('sub')->get('age');
        self::assertInstanceOf(\Symfony\Component\Form\ClearableErrorsInterface::class, $ageField);
        $ageField->clearErrors(true);
        self::assertFalse($unsyncForm->isValid(), 'Clearing a sibling error inside an unsynchronized sub-form must not leave an unsubmitted CaptchaType valid.');

        // 4. keep_as_list renaming entry "1" to "0" must still mark the token as used on a LiveComponent re-render (keep_as_list exists since Symfony 7.1)
        $collectionOptions = new \Symfony\Component\OptionsResolver\OptionsResolver();
        (new \Symfony\Component\Form\Extension\Core\Type\CollectionType())->configureOptions($collectionOptions);
        if ($collectionOptions->isDefined('keep_as_list')) {
            $entryType = new class extends \Symfony\Component\Form\AbstractType {
                public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
                {
                    $builder
                        ->add('title', TextType::class)
                        ->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
                }
            };
            $listFactory = Forms::createFormFactoryBuilder()
                ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack), $entryType], []))
                ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier))
                ->getFormFactory();
            $solved = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
            self::assertNotNull($solved);
            $listRequest = Request::create('/order', 'POST');
            $requestStack->push($listRequest);
            try {
                $order = $listFactory->createNamedBuilder('order', FormType::class)
                    ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => $entryType::class,
                        'allow_add' => true,
                        'allow_delete' => true,
                        'keep_as_list' => true,
                    ])
                    ->getForm();
                $order->submit(['items' => ['1' => ['title' => 'B', 'captcha' => $solved]]]);
                self::assertTrue($order->get('items')->has('0'));
                $listRequest->attributes->set(LiveComponentRenderSubscriber::RENDER_ATTRIBUTE, true);
                $capView = $order->createView()['items']['0']['captcha'];
                self::assertTrue($capView->vars['captcha_token_used'], 'Renamed keep_as_list entry must still report the spent token.');
                self::assertSame('', $capView->vars['value'], 'Spent token must not leak back into the FormView.');
            } finally {
                $requestStack->pop();
            }
        }
    }

    public function testInheritDataLateChildAndDeleteEmptyPatchOmission(): void
    {
        $settings = new CaptchaSettings(provider: CaptchaProvider::ALTCHA, altchaDifficulty: 5000, enabledForms: ['contact'], honeypotEnabled: true);
        $altcha = new AltchaService('inherit-delete-audit-secret', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $requestStack = new RequestStack();
        $subType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('note', TextType::class, ['required' => false]);
                $builder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SET_DATA, static function (\Symfony\Component\Form\FormEvent $e): void {
                    $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'contact', 'mapped' => false]);
                });
            }
        };
        $optEntry = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('note', TextType::class, ['required' => false])
                    ->add('captcha', CaptchaType::class, ['form_code' => 'disabled_code']);
            }
        };
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack), $subType, $optEntry], []))
            ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier))
            ->getFormFactory();

        // 1. A child added to an inherit_data form after getForm() has not run PRE_SET_DATA yet; omitting it on PATCH must not skip its CaptchaType
        $form = $factory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('name', TextType::class)
            ->add('wrapper', FormType::class, ['inherit_data' => true])
            ->getForm();
        $form->get('wrapper')->add('sub', $subType::class, ['mapped' => false]);
        $form->submit(['name' => 'patched'], false);
        self::assertTrue($form->get('wrapper')->get('sub')->has('captcha'));
        self::assertFalse($form->isValid(), 'Uninitialized inherit_data child must still enforce CAPTCHA on PATCH.');

        // 2. Omitting a delete_empty collection on PATCH must keep its existing empty rows
        $deleteEmptyForm = $factory->createBuilder(FormType::class, ['bio' => 'old', 'items' => [['note' => '']]], ['method' => 'PATCH'])
            ->add('bio', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $optEntry::class,
                'allow_add' => true,
                'allow_delete' => true,
                'delete_empty' => static fn (?array $item): bool => ($item['note'] ?? '') === '',
            ])
            ->getForm();
        $deleteEmptyForm->submit(['bio' => 'new'], false);
        self::assertTrue($deleteEmptyForm->isValid());
        /** @var array{items: list<array<string, mixed>>} $patchedData */
        $patchedData = $deleteEmptyForm->getData();
        self::assertCount(1, $patchedData['items'], 'Omitted delete_empty collection must keep untouched empty rows on PATCH.');
        self::assertSame([], iterator_to_array($deleteEmptyForm->get('items')->get('0')->getErrors(true)), 'Temporary delete_empty guard markers must be removed.');

        // 3. Client-submitted empty rows are still deleted by delete_empty
        $postForm = $factory->createBuilder(FormType::class, ['bio' => 'old', 'items' => [['note' => 'keep'], ['note' => 'x']]])
            ->add('bio', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $optEntry::class,
                'allow_add' => true,
                'allow_delete' => true,
                'delete_empty' => static fn (?array $item): bool => ($item['note'] ?? '') === '',
            ])
            ->getForm();
        $postForm->submit(['bio' => 'new', 'items' => [['note' => 'keep', 'captcha' => ''], ['note' => '', 'captcha' => '']]]);
        /** @var array{items: array<array-key, array<string, mixed>>} $postData */
        $postData = $postForm->getData();
        self::assertCount(1, $postData['items'], 'delete_empty must still remove client-submitted empty rows.');

        // 4. Object/DTO-backed PATCH form with uninitialized inherit_data child (write-only setter, no getter on DTO) still runs PRE_SET_DATA via getViewData() fallback
        $dto = new class {
            public string $name = 'original';

            public function setSub(mixed $value): void
            {
            }
        };
        $dtoPatchForm = $factory->createBuilder(FormType::class, $dto, ['method' => 'PATCH'])
            ->add('name', TextType::class)
            ->add('wrapper', FormType::class, ['inherit_data' => true])
            ->getForm();
        $dtoPatchForm->get('wrapper')->add('sub', $subType::class, ['by_reference' => false]);
        $dtoPatchForm->submit(['name' => 'patched'], false);
        self::assertTrue($dtoPatchForm->get('wrapper')->get('sub')->has('captcha'), 'getViewData() fallback must initialize inherit_data child when mapDataToForms() throws NoSuchPropertyException.');
        self::assertFalse($dtoPatchForm->isValid(), 'Object-backed PATCH form with late inherit_data CaptchaType must fail closed.');

        // 5. Late inherit_data child added during FormEvents::SUBMIT on PATCH (when wrapper was omitted and an earlier disabled CaptchaType sibling short-circuited PRE_SUBMIT) still fails closed in POST_SUBMIT
        $submitAddedForm = $factory->createBuilder(FormType::class, null, ['method' => 'PATCH'])
            ->add('name', TextType::class)
            ->add('opt_captcha', CaptchaType::class, ['form_code' => 'disabled_code'])
            ->add('wrapper', FormType::class, ['inherit_data' => true])
            ->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $e) use ($subType): void {
                $e->getForm()->get('wrapper')->add('sub', $subType::class, ['mapped' => false]);
            })
            ->getForm();
        $submitAddedForm->submit(['name' => 'submitted', 'opt_captcha' => ''], false);
        self::assertTrue($submitAddedForm->get('wrapper')->get('sub')->has('captcha'));
        self::assertFalse($submitAddedForm->isValid(), 'enforceUnsubmittedEnabledCaptchaDescendants() must initialize late inherit_data children even when PRE_SUBMIT short-circuited on a sibling.');

        // 6. TransformationFailedException thrown at SUBMIT priority 50 drains temporary delete_empty markers in POST_SUBMIT priority 1024
        $txFailForm = $factory->createBuilder(FormType::class, ['bio' => 'old', 'items' => [['note' => '']]], ['method' => 'PATCH'])
            ->add('bio', TextType::class)
            ->add(
                $factory->createNamedBuilder('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [['note' => '']], [
                    'entry_type' => $optEntry::class,
                    'allow_add' => true,
                    'allow_delete' => true,
                    'delete_empty' => true,
                ])->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (): void {
                    throw new \Symfony\Component\Form\Exception\TransformationFailedException('Simulated priority-50 transformer failure.');
                }, 50),
            )
            ->getForm();
        $txFailForm->submit(['bio' => 'new'], false);
        self::assertFalse($txFailForm->get('items')->isSynchronized());
        self::assertSame([], iterator_to_array($txFailForm->get('items')->get('0')->getErrors(true)), 'Temporary delete_empty markers must be drained when SUBMIT priority 50 throws TransformationFailedException.');

        // 7. allow_delete: false + delete_empty: true collection with [null] initial slot keeps untouched slot on omitted PATCH
        $nullSlotForm = $factory->createBuilder(FormType::class, ['bio' => 'old', 'items' => [null]], ['method' => 'PATCH'])
            ->add('bio', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $optEntry::class,
                'allow_add' => false,
                'allow_delete' => false,
                'delete_empty' => true,
            ])
            ->getForm();
        $nullSlotForm->submit(['bio' => 'new'], false);
        self::assertTrue($nullSlotForm->isValid());
        /** @var array{items: array<int, mixed>} $nullSlotData */
        $nullSlotData = $nullSlotForm->getData();
        self::assertCount(1, $nullSlotData['items'], 'Omitted allow_delete: false + delete_empty collection must preserve untouched [null] slots on PATCH.');
        self::assertSame([], iterator_to_array($nullSlotForm->get('items')->get('0')->getErrors(true)));

        // 8. keep_as_list: true entry rename ('1' -> '0') updates _liveux_captcha_checked for fresh resetForm() instances, and finishView() enforces empty value
        $valueMutatingExt = new class extends \Symfony\Component\Form\AbstractTypeExtension {
            public static function getExtendedTypes(): iterable
            {
                yield CaptchaType::class;
            }

            public function buildView(\Symfony\Component\Form\FormView $view, \Symfony\Component\Form\FormInterface $form, array $options): void
            {
                if (($view->vars['captcha_token_used'] ?? false) === true) {
                    $view->vars['value'] = 'reinjected-spent-token';
                }
            }
        };
        $req = new Request();
        $requestStack->push($req);
        try {
            $contactEntry = new class extends \Symfony\Component\Form\AbstractType {
                public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
                {
                    $builder
                        ->add('title', TextType::class)
                        ->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
                }
            };
            $keepFactory = Forms::createFormFactoryBuilder()
                ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $requestStack), $contactEntry], [CaptchaType::class => [$valueMutatingExt]]))
                ->addTypeExtension(new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier))
                ->getFormFactory();

            $solved = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
            self::assertNotNull($solved);

            $plainFinishForm = $keepFactory->createNamedBuilder('contact', FormType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
                ->getForm();
            $plainFinishForm->submit(['captcha' => $solved]);
            self::assertTrue($plainFinishForm->isValid());
            self::assertSame('', $plainFinishForm->createView()['captcha']->vars['value'], 'finishView() must guarantee spent token value stays empty across all Symfony versions.');

            $collectionOptions = new \Symfony\Component\OptionsResolver\OptionsResolver();
            (new \Symfony\Component\Form\Extension\Core\Type\CollectionType())->configureOptions($collectionOptions);
            if ($collectionOptions->isDefined('keep_as_list')) {
                $solvedKeep = $this->solveChallenge($altcha->createChallenge(5000, 'contact'));
                self::assertNotNull($solvedKeep);

                $orderSubmit = $keepFactory->createNamedBuilder('order', FormType::class, ['items' => [['title' => 'A'], ['title' => 'B']]])
                    ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => $contactEntry::class,
                        'allow_add' => true,
                        'allow_delete' => true,
                        'keep_as_list' => true,
                    ])
                    ->getForm();
                $orderSubmit->submit(['items' => ['1' => ['title' => 'B-saved', 'captcha' => $solvedKeep]]]);
                self::assertTrue($orderSubmit->isValid());

                $freshResetOrder = $keepFactory->createNamedBuilder('order', FormType::class, ['items' => [['title' => 'B-saved']]])
                    ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                        'entry_type' => $contactEntry::class,
                        'allow_add' => true,
                        'allow_delete' => true,
                        'keep_as_list' => true,
                    ])
                    ->getForm();
                $freshView = $freshResetOrder->createView();
                self::assertTrue($freshView['items']['0']['captcha']->vars['captcha_token_used'], 'Renamed keep_as_list index 0 must be marked checked on fresh resetForm() instances.');
                self::assertSame('', $freshView['items']['0']['captcha']->vars['value'], 'finishView() must guarantee spent token value stays empty.');
            }
        } finally {
            $requestStack->pop();
        }

        // 9. Concrete LiveComponent subclass shadowing a private $form property still resolves ComponentWithFormTrait's declaring class property
        $shadowComp = new ShadowedConcreteLiveFormComponentStub();
        $liveReq = new Request();
        $liveForm = $factory->createNamedBuilder('contact', FormType::class)
            ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
            ->getForm();
        $shadowComp->bindTraitForm($liveForm);
        self::assertSame('unrelated-shadowed-prop', $shadowComp->readShadow());
        self::assertTrue($shadowComp->readTraitState());
        $mounted = new class($shadowComp) {
            public function __construct(private readonly object $comp)
            {
            }

            public function getComponent(): object
            {
                return $this->comp;
            }
        };
        $liveReq->attributes->set('_mounted_component', $mounted);
        $requestStack->push($liveReq);
        try {
            $captchaTypeService = new CaptchaType($verifier, $requestStack);
            self::assertTrue(
                $captchaTypeService->isLiveComponentRootForm($liveForm),
                'ComponentWithFormTrait private $form must be read from submitFormOnRender() declaring class even when shadowed in a subclass.',
            );
        } finally {
            $requestStack->pop();
        }
    }

    public function testAutoInitializeFalseCollectionEntriesSafeCorePreSubmitFastPathLocalizedInvalidSubmissionAndLabelComments(): void
    {
        // 1. CaptchaExtension::extractLabelClass strips leading HTML comments and reads nested <label> inside unclassed wrappers
        self::assertSame(
            'form-label fw-semibold',
            \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass("  <!-- twig debug -->\n<!-- second --> <label class=\"form-label fw-semibold\" for=\"x\">Label</label>"),
        );
        self::assertSame(
            'text-sm font-medium',
            \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass('<div data-label-wrapper><label class="text-sm font-medium">Security</label></div>'),
        );
        self::assertSame(
            'small-3 columns',
            \LiveUX\CaptchaBundle\Twig\CaptchaExtension::extractLabelClass('<div class="small-3 columns"><label class="right inline">Security</label></div>'),
        );

        // 2. CollectionType (allow_add: true) with entry_options: ['auto_initialize' => false] adding CaptchaType in PRE_SET_DATA must enforce root honeypot and strip aux fields on 0-entry submit
        $altcha = new AltchaService('auto-init-false-collection-secret-1234', new ArrayAdapter(), 600);
        $settings = new CaptchaSettings(
            provider: CaptchaProvider::ALTCHA,
            enabledForms: ['contact'],
            honeypotEnabled: true,
        );
        $trTranslator = new class implements \Symfony\Contracts\Translation\TranslatorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                if ($domain === CaptchaVerifier::TRANSLATION_DOMAIN && $id === 'error.invalid_submission') {
                    return 'Geçersiz form gönderimi.';
                }

                return $id;
            }

            public function getLocale(): string
            {
                return 'tr';
            }
        };
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider($settings),
            $altcha,
            new TurnstileService(new MockHttpClient()),
            translator: $trTranslator,
        );
        $requestStack = new RequestStack();
        $ext = new CaptchaFormTypeExtension(requestStack: $requestStack, captchaVerifier: $verifier);

        $preSetDataEntryType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('title', TextType::class);
                $builder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SET_DATA, static function (\Symfony\Component\Form\FormEvent $e): void {
                    $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
                });
            }
        };

        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension(
                [new CaptchaType($verifier, $requestStack), $preSetDataEntryType],
                [
                    FormType::class => [$ext],
                    \Symfony\Component\Form\Extension\Core\Type\CollectionType::class => [$ext],
                ],
            ))
            ->getFormFactory();

        $zeroEntryForm = $factory->createNamedBuilder('', FormType::class)
            ->add('name', TextType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $preSetDataEntryType::class,
                'allow_add' => true,
                'entry_options' => ['auto_initialize' => false],
            ])
            ->getForm();
        $zeroEntryForm->submit([
            'name' => 'Bot',
            'items' => [],
            '_hp_website' => 'https://spam.example',
        ]);
        self::assertFalse($zeroEntryForm->isValid(), 'CollectionType with auto_initialize: false in entry_options must enforce root honeypot on 0-entry submissions.');
        self::assertSame([], $zeroEntryForm->getExtraData(), 'Unnamed root form must strip _hp_website from extraData even when entry_options sets auto_initialize: false.');

        // 3. Unsubmitted enabled CaptchaType branch (added in FormEvents::SUBMIT) localizes error.invalid_submission via TranslatorInterface
        $lateSubmitCaptchaBuilder = $factory->createBuilder(FormType::class)
            ->add('name', TextType::class);
        $lateSubmitCaptchaBuilder->addEventListener(
            \Symfony\Component\Form\FormEvents::SUBMIT,
            static function (\Symfony\Component\Form\FormEvent $e): void {
                $e->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
            },
        );
        $lateSubmitCaptchaForm = $lateSubmitCaptchaBuilder->getForm();
        $lateSubmitCaptchaForm->submit(['name' => 'Alice']);
        self::assertFalse($lateSubmitCaptchaForm->isValid());
        self::assertStringContainsString('Geçersiz form gönderimi.', (string) $lateSubmitCaptchaForm->getErrors(true));

        // 4. Built-in Symfony ChoiceType on a non-CAPTCHA form hits the cleanTreeAt256 && !hadForeignPreSubmit fast-path
        $plainChoiceForm = $factory->createBuilder(FormType::class)
            ->add('role', \Symfony\Component\Form\Extension\Core\Type\ChoiceType::class, [
                'choices' => ['User' => 'user', 'Admin' => 'admin'],
            ])
            ->getForm();
        $capturedProp = new \ReflectionProperty(CaptchaFormTypeExtension::class, 'capturedRootState');
        $plainChoiceForm->submit(['role' => 'user']);
        /** @var ?\WeakMap<\Symfony\Component\Form\FormInterface, array<string, mixed>> $stateMap */
        $stateMap = $capturedProp->getValue();
        // Because clean non-CAPTCHA forms unset their root state on POST_SUBMIT, inspect right during PRE_SUBMIT via a second form
        $observedFastPath = null;
        $probeChoiceBuilder = $factory->createBuilder(FormType::class)
            ->add('role', \Symfony\Component\Form\Extension\Core\Type\ChoiceType::class, [
                'choices' => ['User' => 'user', 'Admin' => 'admin'],
            ]);
        $probeChoiceBuilder->get('role')->addEventListener(
            \Symfony\Component\Form\FormEvents::SUBMIT,
            static function (\Symfony\Component\Form\FormEvent $e) use ($capturedProp, &$observedFastPath): void {
                $rootForm = $e->getForm()->getParent();
                /** @var ?\WeakMap<\Symfony\Component\Form\FormInterface, array<string, mixed>> $m */
                $m = $capturedProp->getValue();
                $entry = $m !== null && $rootForm !== null && isset($m[$rootForm])
                    ? $m[$rootForm]
                    : null;
                $observedFastPath = is_array($entry)
                    && ($entry['cleanTreeAt256'] ?? false) === true
                    && ($entry['hadForeignPreSubmit'] ?? true) === false;
            },
        );
        $probeChoiceForm = $probeChoiceBuilder->getForm();
        $probeChoiceForm->submit(['role' => 'user']);
        self::assertNull($stateMap !== null && isset($stateMap[$plainChoiceForm]) ? $stateMap[$plainChoiceForm] : null);
        self::assertTrue($observedFastPath, 'Built-in ChoiceType PRE_SUBMIT closures must not defeat the cleanTreeAt256 fast-path.');

        // 5. Non-TransformationFailedException thrown inside delete_empty callback during PATCH drains temporary FormError('') marker on createView()
        $throwingDeleteForm = $factory->createBuilder(FormType::class)
            ->add('items', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $preSetDataEntryType::class,
                'allow_add' => false,
                'allow_delete' => false,
                'delete_empty' => static function (): bool {
                    throw new \RuntimeException('Custom delete_empty failure');
                },
            ])
            ->getForm();
        $throwingDeleteForm->setData(['items' => [null]]);
        try {
            $throwingDeleteForm->submit([], false);
            self::fail('Expected RuntimeException from delete_empty callback.');
        } catch (\RuntimeException) {
        }
        $throwingDeleteForm->createView();
        self::assertDoesNotMatchRegularExpression('/^ERROR:\s*$/m', (string) $throwingDeleteForm->getErrors(true), 'Temporary empty FormError marker must be drained by buildView().');
    }

    public function testChoiceEmptyDataClosureSiblingMutationEntryAutoInitFalseAndAriaMerging(): void
    {
        $altcha = new AltchaService('round2-form-hardening-secret-9999', new ArrayAdapter(), 600);
        $verifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['contact'])),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $stack = new RequestStack();
        $ext = new CaptchaFormTypeExtension(requestStack: $stack, captchaVerifier: $verifier);
        $factory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $stack)], [FormType::class => [$ext]]))
            ->getFormFactory();

        // 1. ChoiceType with custom empty_data closure that mutates the parent form must NOT be skipped by clean-tree fast path
        $choiceClosureForm = $factory->createBuilder(FormType::class)
            ->add('topic', \Symfony\Component\Form\Extension\Core\Type\ChoiceType::class, [
                'choices' => ['Support' => 'support'],
                'required' => false,
                'empty_data' => static function (\Symfony\Component\Form\FormInterface $choiceForm): string {
                    $parent = $choiceForm->getParent();
                    if ($parent !== null && !$parent->has('captcha')) {
                        $parent->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
                    }

                    return '';
                },
            ])
            ->getForm();
        $choiceClosureForm->submit([]);
        self::assertFalse($choiceClosureForm->isValid(), 'CaptchaType dynamically added inside ChoiceType empty_data closure must fail closed when unsubmitted.');

        // 2. Sibling SUBMIT listener adding CaptchaType to an unsubmitted later sibling compound child must fail closed via cleanRootSnapshots verification
        $siblingBuilder = $factory->createBuilder(FormType::class);
        $triggerBuilder = $siblingBuilder->create('trigger', TextType::class, ['required' => false]);
        $triggerBuilder->addEventListener(\Symfony\Component\Form\FormEvents::SUBMIT, static function (\Symfony\Component\Form\FormEvent $event): void {
            $root = $event->getForm()->getParent();
            if ($root !== null && $root->has('meta')) {
                $root->get('meta')->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
            }
        });
        $siblingBuilder->add($triggerBuilder);
        $siblingBuilder->add('meta', FormType::class, ['required' => false]);
        $siblingMutForm = $siblingBuilder->getForm();
        $siblingMutForm->submit(['trigger' => 'hello']);
        self::assertFalse($siblingMutForm->isValid(), 'CaptchaType added to unsubmitted sibling compound child during SUBMIT must fail closed.');

        // 3. Custom entry_type configuring auto_initialize: false in configureOptions() must probe cleanly without LogicException
        $noAutoInitEntry = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults(['auto_initialize' => false]);
            }
        };
        $noAutoEntryFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $stack), $noAutoInitEntry], [FormType::class => [$ext]]))
            ->getFormFactory();
        $colNoAuto = $noAutoEntryFactory->createBuilder(FormType::class)
            ->add('rows', \Symfony\Component\Form\Extension\Core\Type\CollectionType::class, [
                'entry_type' => $noAutoInitEntry::class,
                'allow_add' => true,
                'prototype' => false,
            ])
            ->getForm();
        $colNoAuto->submit(['rows' => [[]]]);
        self::assertFalse($colNoAuto->isValid(), 'CollectionType entry_type with configureOptions auto_initialize=false must probe and enforce CaptchaType.');

        // 4. CaptchaFormTypeExtension implements ResetInterface cleanly
        $ext->reset();

        // 5. CaptchaType handles ConflictingHeadersException on Turnstile verification without crashing
        $prevProxies = Request::getTrustedProxies();
        /** @var int<0, 63> $prevHeaders */
        $prevHeaders = Request::getTrustedHeaderSet();
        Request::setTrustedProxies(['10.20.30.1'], Request::HEADER_FORWARDED | Request::HEADER_X_FORWARDED_FOR);
        try {
            $tsMock = new MockHttpClient([
                new \Symfony\Component\HttpClient\Response\MockResponse('{"success":false,"error-codes":["invalid-input-response"]}'),
            ]);
            $tsVerifier = new CaptchaVerifier(
                new StaticCaptchaSettingsProvider(new CaptchaSettings(
                    provider: CaptchaProvider::TURNSTILE,
                    enabledForms: ['contact'],
                    turnstileSiteKey: '0x4PubSite',
                    turnstileSecretKey: '0x4SecKey',
                )),
                $altcha,
                new TurnstileService($tsMock),
            );
            $conflictReq = Request::create('/contact', 'POST', [], server: [
                'REMOTE_ADDR' => '10.20.30.1',
                'HTTP_FORWARDED' => 'for=198.51.100.1',
                'HTTP_X_FORWARDED_FOR' => '203.0.113.2',
            ]);
            $tsStack = new RequestStack();
            $tsStack->push($conflictReq);
            $tsFactory = Forms::createFormFactoryBuilder()
                ->addExtension(new PreloadedExtension([new CaptchaType($tsVerifier, $tsStack)], []))
                ->getFormFactory();
            $tsForm = $tsFactory->createBuilder(FormType::class)
                ->add('captcha', CaptchaType::class, ['form_code' => 'contact'])
                ->getForm();
            $tsForm->submit(['captcha' => 'dummy_turnstile_token_12345']);
            self::assertFalse($tsForm->isValid());
            self::assertSame(1, $tsMock->getRequestsCount(), 'Turnstile verification must execute with remoteIp=null rather than crashing on ConflictingHeadersException.');
        } finally {
            Request::setTrustedProxies($prevProxies, $prevHeaders);
        }

        // 6. CaptchaWidget normalizes/deduplicates ASCII whitespace in aria-labelledby & aria-describedby; CaptchaLiveFormProbe rejects internal whitespace in useLabelId()
        $widget = new \LiveUX\CaptchaBundle\Twig\Components\CaptchaWidget(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::ALTCHA, enabledForms: ['contact'])),
            $altcha,
        );
        $widget->ariaLabelledby = "  lbl_one\t\nlbl_two   lbl_one\r\f ";
        $widget->ariaDescribedby = "\thint_a\n\rhint_b  hint_a ";
        self::assertSame('lbl_one lbl_two', $widget->getResolvedAriaLabelledby());
        self::assertSame('hint_a hint_b', $widget->getResolvedAriaDescribedby());

        $probe = new \LiveUX\CaptchaBundle\Form\CaptchaLiveFormProbe(true);
        self::assertSame('', $probe->useLabelId("bad\tid"));
        self::assertNull($probe->getLabelId());
        self::assertSame('valid_lbl_id', $probe->useLabelId("  valid_lbl_id\t"));
        self::assertSame('valid_lbl_id', $probe->getLabelId());
        self::assertSame('', $probe->useLabelId(''));
        self::assertNull($probe->getLabelId(), 'Empty useLabelId("") must clear any previously stored label ID.');

        // 7a. PATCH (clearMissing=false) on a non-inherit_data child subform with explicit 'data' (data_locked=true) adding CaptchaType in PRE_SET_DATA must fail closed when omitted
        $lockedSubType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder->add('note', TextType::class, ['required' => false]);
                $builder->addEventListener(\Symfony\Component\Form\FormEvents::PRE_SET_DATA, static function (\Symfony\Component\Form\FormEvent $event): void {
                    $event->getForm()->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
                });
            }
        };
        $patchHardeningFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $stack), $lockedSubType], [FormType::class => [$ext]]))
            ->getFormFactory();
        $lockedPatchForm = $patchHardeningFactory->createBuilder(FormType::class)
            ->add('title', TextType::class, ['required' => false])
            ->add('security', $lockedSubType::class, [
                'mapped' => false,
                'data' => ['note' => 'locked-default'],
            ])
            ->getForm();
        $lockedPatchForm->submit(['title' => 'Edited'], false);
        self::assertFalse($lockedPatchForm->isValid(), 'PATCH omitting a data_locked child subform that adds CaptchaType in PRE_SET_DATA must fail closed.');

        // 7b. PATCH (clearMissing=false) omitting a nullable data_class child subform containing CaptchaType must keep $order->billingAddress === null
        $addressSubType = new class extends \Symfony\Component\Form\AbstractType {
            public function buildForm(\Symfony\Component\Form\FormBuilderInterface $builder, array $options): void
            {
                $builder
                    ->add('city', TextType::class, ['required' => false])
                    ->add('captcha', CaptchaType::class, ['form_code' => 'contact']);
            }

            public function configureOptions(\Symfony\Component\OptionsResolver\OptionsResolver $resolver): void
            {
                $resolver->setDefaults([
                    'data_class' => CaptchaTestNullableAddressStub::class,
                ]);
            }
        };
        $nullablePatchFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($verifier, $stack), $addressSubType], [FormType::class => [$ext]]))
            ->getFormFactory();

        $orderWithoutToken = new CaptchaTestOrderWithNullableAddressStub();
        $nullAddrInvalidForm = $nullablePatchFactory->createBuilder(FormType::class, $orderWithoutToken, [
            'data_class' => CaptchaTestOrderWithNullableAddressStub::class,
        ])
            ->add('reference', TextType::class, ['required' => false])
            ->add('billingAddress', $addressSubType::class, ['required' => false])
            ->getForm();
        $nullAddrInvalidForm->submit(['reference' => 'ORD-1'], false);
        self::assertFalse($nullAddrInvalidForm->isValid(), 'Omitted nullable data_class subform with active CaptchaType must still enforce CAPTCHA on PATCH.');
        self::assertNull($orderWithoutToken->billingAddress, 'Failed PATCH must leave omitted nullable data_class property null.');

        $validPatchTok = $this->solveChallenge($altcha->createChallenge(10, 'contact'));
        self::assertNotNull($validPatchTok);
        $validPatchReq = Request::create('/orders/1', 'PATCH', ['_captcha_token' => $validPatchTok]);
        $stack->push($validPatchReq);
        try {
            $orderWithValidToken = new CaptchaTestOrderWithNullableAddressStub();
            $nullAddrValidForm = $nullablePatchFactory->createBuilder(FormType::class, $orderWithValidToken, [
                'data_class' => CaptchaTestOrderWithNullableAddressStub::class,
            ])
                ->add('reference', TextType::class, ['required' => false])
                ->add('billingAddress', $addressSubType::class, ['required' => false])
                ->getForm();
            $nullAddrValidForm->submit(['reference' => 'ORD-2'], false);
            self::assertTrue($nullAddrValidForm->isValid(), 'PATCH with valid request _captcha_token must pass.');
            self::assertSame('ORD-2', $orderWithValidToken->reference);
            self::assertNull($orderWithValidToken->billingAddress, 'Omitted nullable data_class subform must stay null instead of instantiating an empty object on PATCH.');
        } finally {
            $stack->pop();
        }

        // Also verify provider=DISABLED skips synthesizing omitted subforms altogether and keeps $order->billingAddress === null
        $disabledVerifier = new CaptchaVerifier(
            new StaticCaptchaSettingsProvider(new CaptchaSettings(provider: CaptchaProvider::DISABLED, honeypotEnabled: false)),
            $altcha,
            new TurnstileService(new MockHttpClient()),
        );
        $disabledExt = new CaptchaFormTypeExtension(requestStack: $stack, captchaVerifier: $disabledVerifier);
        $disabledPatchFactory = Forms::createFormFactoryBuilder()
            ->addExtension(new PreloadedExtension([new CaptchaType($disabledVerifier, $stack), $addressSubType], [FormType::class => [$disabledExt]]))
            ->getFormFactory();
        $orderDisabled = new CaptchaTestOrderWithNullableAddressStub();
        $disabledAddrForm = $disabledPatchFactory->createBuilder(FormType::class, $orderDisabled, [
            'data_class' => CaptchaTestOrderWithNullableAddressStub::class,
        ])
            ->add('reference', TextType::class, ['required' => false])
            ->add('billingAddress', $addressSubType::class, ['required' => false])
            ->getForm();
        $disabledAddrForm->submit(['reference' => 'ORD-DISABLED'], false);
        self::assertTrue($disabledAddrForm->isValid());
        self::assertNull($orderDisabled->billingAddress);

        // 7c. CaptchaFormTypeExtension::reset() clears transient static WeakMaps and drains any active delete_empty markers
        $ext->reset();
        $capturedStateRef = new \ReflectionProperty(CaptchaFormTypeExtension::class, 'capturedRootState');
        self::assertNull($capturedStateRef->getValue());

        // 7d. Form theme honors label_attr.id=false, clears probe labelId on label=false, and avoids duplicate col-form-label
        $formThemeSource = (string) file_get_contents(\dirname(__DIR__, 2) . '/templates/form/captcha_widget.html.twig');
        self::assertStringContainsString('label_attr.id is same as(false)', $formThemeSource);
        self::assertStringContainsString("captcha_live_form.useLabelId('')", $formThemeSource);
        self::assertStringContainsString('errors: has_b4_errors ? [] : errors', $formThemeSource);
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

abstract class AbstractBaseLiveFormComponentStub
{
    /** @var array<string, mixed> */
    private array $formValues = [];
    private bool $isValidated = false;
    private ?\Symfony\Component\Form\FormInterface $form = null;
    private ?\Symfony\Component\Form\FormView $formView = null;

    public function bindTraitForm(\Symfony\Component\Form\FormInterface $f, ?\Symfony\Component\Form\FormView $v = null): void
    {
        $this->form = $f;
        $this->formValues = [];
        $this->isValidated = false;
        $this->formView = $v;
    }

    public function readTraitState(): bool
    {
        return $this->form !== null || $this->isValidated || $this->formValues !== [] || $this->formView !== null;
    }

    public function submitFormOnRender(): void
    {
    }

    public function getFormName(): string
    {
        return 'contact';
    }
}

final class ShadowedConcreteLiveFormComponentStub extends AbstractBaseLiveFormComponentStub
{
    private string $form = 'unrelated-shadowed-prop';

    public function readShadow(): string
    {
        return $this->form;
    }
}

final class CaptchaTestNullableAddressStub
{
    public ?string $city = null;
}

final class CaptchaTestOrderWithNullableAddressStub
{
    public ?string $reference = null;
    public ?CaptchaTestNullableAddressStub $billingAddress = null;
}
