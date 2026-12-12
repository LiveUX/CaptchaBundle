<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form\Extension;

use LiveUX\CaptchaBundle\Form\CaptchaType;
use Symfony\Component\Form\AbstractTypeExtension;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\FormEvent;
use Symfony\Component\Form\FormEvents;

/**
 * Ensures compound forms submitted with clearMissing=false (HTTP PATCH or partial submit)
 * cannot bypass an enabled CaptchaType child by omitting its key from the request payload.
 */
final class CaptchaFormTypeExtension extends AbstractTypeExtension
{
    public static function getExtendedTypes(): iterable
    {
        return [FormType::class];
    }

    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        if (!($options['compound'] ?? false)) {
            return;
        }

        $builder->addEventListener(FormEvents::PRE_SUBMIT, static function (FormEvent $event): void {
            $data = $event->getData();
            if ($data !== null && !is_array($data)) {
                return;
            }

            $patched = false;
            foreach ($event->getForm()->all() as $name => $child) {
                if (
                    !$child->isDisabled()
                    && $child->getConfig()->getType()->getInnerType() instanceof CaptchaType
                    && (!is_array($data) || !array_key_exists($name, $data))
                ) {
                    $data = is_array($data) ? $data : [];
                    $data[$name] = '';
                    $patched = true;
                }
            }

            if ($patched) {
                $event->setData($data);
            }
        });
    }
}
