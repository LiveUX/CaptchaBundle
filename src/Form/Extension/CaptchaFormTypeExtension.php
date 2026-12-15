<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form\Extension;

use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use Symfony\Component\Form\AbstractTypeExtension;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormEvent;
use Symfony\Component\Form\FormEvents;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\Form\Util\ServerParams;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Ensures compound forms (including nested sub-forms) submitted with clearMissing=false
 * (HTTP PATCH or partial submit) cannot bypass an enabled CaptchaType field by omitting its key.
 */
final class CaptchaFormTypeExtension extends AbstractTypeExtension
{
    private readonly ServerParams $serverParams;
    private readonly ?RequestStack $requestStack;

    public function __construct(
        ?ServerParams $serverParams = null,
        ?RequestStack $requestStack = null,
    ) {
        $this->requestStack = $requestStack;
        $this->serverParams = $serverParams ?? new ServerParams($requestStack);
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
        // Run at priority -256 so dynamic CaptchaType fields added by user PRE_SUBMIT listeners (priority 0) are also enforced on PATCH.
        $builder->addEventListener(FormEvents::PRE_SUBMIT, static function (FormEvent $event) use ($serverParams): void {
            $form = $event->getForm();
            $data = $event->getData();
            if (
                $data === null
                && $form->isRoot()
                && !in_array(strtoupper($form->getConfig()->getMethod()), ['GET', 'HEAD', 'TRACE'], true)
                && $serverParams->hasPostMaxSizeBeenExceeded()
            ) {
                return;
            }

            if ($data !== null && !is_array($data)) {
                return;
            }

            $isArray = is_array($data);
            $patched = false;
            foreach ($form->all() as $name => $child) {
                if ($child->isDisabled() || ($isArray && array_key_exists($name, $data))) {
                    continue;
                }

                if ($child->getConfig()->getType()->getInnerType() instanceof CaptchaType) {
                    $data = $isArray ? $data : [];
                    $isArray = true;
                    $data[$name] = '';
                    $patched = true;
                } elseif ($child->getConfig()->getCompound() && self::hasEnabledCaptchaDescendant($child)) {
                    $data = $isArray ? $data : [];
                    $isArray = true;
                    $data[$name] = [];
                    $patched = true;
                }
            }

            if ($patched) {
                $event->setData($data);
            }
        }, -256);

        // Without symfony/validator (or with validation_groups=false), submitting a scalar string to a compound form
        // triggers TransformationFailedException before child fields run POST_SUBMIT, leaving isValid() true with 0 errors.
        $requestStack = $this->requestStack;
        $builder->addEventListener(FormEvents::POST_SUBMIT, static function (FormEvent $event) use ($requestStack): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled() || $form->isSynchronized()) {
                return;
            }

            if (LiveComponentRenderSubscriber::isRenderOnlySubmit($requestStack?->getCurrentRequest())) {
                return;
            }

            if (self::hasEnabledCaptchaDescendant($form) && count($form->getErrors()) === 0) {
                $form->addError(new FormError('Invalid form submission.'));
            }
        }, -256);
    }

    private static function hasEnabledCaptchaDescendant(FormInterface $form): bool
    {
        foreach ($form->all() as $child) {
            if ($child->isDisabled()) {
                continue;
            }
            if ($child->getConfig()->getType()->getInnerType() instanceof CaptchaType) {
                return true;
            }
            if ($child->getConfig()->getCompound() && self::hasEnabledCaptchaDescendant($child)) {
                return true;
            }
        }

        return false;
    }
}
