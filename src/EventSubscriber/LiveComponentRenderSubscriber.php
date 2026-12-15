<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\EventSubscriber;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ViewEvent;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Marks LiveComponent requests once their action has run.
 *
 * ComponentWithFormTrait::submitFormOnRender() is a #[PreReRender] hook. LiveComponentSubscriber runs it during kernel.view
 * (priority 0) and on 422 re-renders in kernel.exception (priority 20) for every action that did not submit the form itself,
 * such as addCollectionItem or a #[LiveListener]. That submit only re-renders the form, so CaptchaType must not spend the
 * single-use token there. A save action calls submitForm() inside the controller, before kernel.view or kernel.exception,
 * so it is still verified.
 */
final class LiveComponentRenderSubscriber implements EventSubscriberInterface
{
    public const string RENDER_ATTRIBUTE = '_liveux_captcha_live_render';

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::VIEW => ['onKernelView', 8],
            KernelEvents::EXCEPTION => ['onKernelException', 28],
        ];
    }

    public function onKernelView(ViewEvent $event): void
    {
        $request = $event->getRequest();
        if ($request->attributes->has('_live_component')) {
            $request->attributes->set(self::RENDER_ATTRIBUTE, true);
        }
    }

    public function onKernelException(ExceptionEvent $event): void
    {
        if (!$event->getThrowable() instanceof UnprocessableEntityHttpException) {
            return;
        }

        $request = $event->getRequest();
        if ($request->attributes->has('_live_component')) {
            $request->attributes->set(self::RENDER_ATTRIBUTE, true);
        }
    }

    public static function isRenderOnlySubmit(?Request $request): bool
    {
        if ($request === null) {
            return false;
        }

        return $request->attributes->get('_component_default_action') === true
            || $request->attributes->get(self::RENDER_ATTRIBUTE) === true;
    }
}
