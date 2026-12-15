<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form\Extension;

use LiveUX\CaptchaBundle\EventSubscriber\LiveComponentRenderSubscriber;
use LiveUX\CaptchaBundle\Form\CaptchaType;
use LiveUX\CaptchaBundle\Service\CaptchaVerifier;
use Symfony\Component\Form\AbstractTypeExtension;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormEvent;
use Symfony\Component\Form\FormEvents;
use Symfony\Component\Form\FormInterface;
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
        /** @var \WeakMap<FormInterface, string> $inlineHoneypots */
        $inlineHoneypots = new \WeakMap();

        // Run at priority -256 so dynamic CaptchaType fields added by user PRE_SUBMIT listeners (priority 0) are also enforced on PATCH.
        $builder->addEventListener(FormEvents::PRE_SUBMIT, static function (FormEvent $event) use ($serverParams, $tokenField, $honeypotField, $inlineHoneypots): void {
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

            if ($isArray && $form->isRoot() && self::hasEnabledCaptchaDescendant($form)) {
                foreach ([$tokenField, 'cf-turnstile-response'] as $auxKey) {
                    if (!$form->has($auxKey) && array_key_exists($auxKey, $data)) {
                        unset($data[$auxKey]);
                        $patched = true;
                    }
                }
                if (!$form->has($honeypotField) && array_key_exists($honeypotField, $data)) {
                    $rawHoneypot = $data[$honeypotField];
                    if ($rawHoneypot !== null && $rawHoneypot !== '') {
                        $inlineHoneypots[$form] = is_string($rawHoneypot) ? $rawHoneypot : '__non_string_honeypot__';
                    }
                    unset($data[$honeypotField]);
                    $patched = true;
                }
            }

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
        $captchaVerifier = $this->captchaVerifier;
        $builder->addEventListener(FormEvents::POST_SUBMIT, static function (FormEvent $event) use ($requestStack, $captchaVerifier, $inlineHoneypots): void {
            $form = $event->getForm();
            if (!$form->isSubmitted() || $form->isDisabled()) {
                return;
            }

            if (LiveComponentRenderSubscriber::isRenderOnlySubmit($requestStack?->getCurrentRequest())) {
                return;
            }

            if (!$form->isSynchronized()) {
                if (self::hasEnabledCaptchaDescendant($form) && count($form->getErrors()) === 0) {
                    $form->addError(new FormError('Invalid form submission.'));
                }

                return;
            }

            if (isset($inlineHoneypots[$form]) && count($form->getErrors(true)) === 0) {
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
                        ? ($captchaVerifier->verify('', 'default', null, $inlineHoneypots[$form]) ?? 'Security verification failed. Please refresh the page and try again.')
                        : 'Security verification failed. Please refresh the page and try again.';
                    $form->addError(new FormError($message));
                }
            }
        }, -256);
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
