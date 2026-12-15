<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form;

use Symfony\Component\Form\FormInterface;

/**
 * Lazily checks at Twig render time whether a CaptchaType field belongs to a LiveComponent form.
 *
 * ComponentWithFormTrait builds its FormView during #[PostMount] before ComponentRenderer pushes the MountedComponent
 * onto the Twig component stack, so Twig evaluates isActive() once the component stack is populated.
 *
 * @internal
 */
final class CaptchaLiveFormProbe
{
    private bool $resolved;

    /** @var ?\WeakReference<FormInterface> */
    private ?\WeakReference $rootFormRef;

    /** @var ?\WeakReference<CaptchaType> */
    private ?\WeakReference $typeRef;

    public function __construct(
        bool $initiallyActive,
        ?FormInterface $rootForm = null,
        ?CaptchaType $type = null,
    ) {
        $this->resolved = $initiallyActive;
        $this->rootFormRef = !$initiallyActive && $rootForm !== null ? \WeakReference::create($rootForm) : null;
        $this->typeRef = !$initiallyActive && $type !== null ? \WeakReference::create($type) : null;
    }

    public function isActive(): bool
    {
        if ($this->resolved) {
            return true;
        }

        $rootForm = $this->rootFormRef?->get();
        $type = $this->typeRef?->get();
        if ($rootForm === null || $type === null) {
            return false;
        }

        if ($type->isLiveComponentRootForm($rootForm)) {
            $this->resolved = true;
            $this->rootFormRef = null;
            $this->typeRef = null;

            return true;
        }

        return false;
    }

    /**
     * @return array{active: bool}
     */
    public function __debugInfo(): array
    {
        return ['active' => $this->isActive()];
    }

    /**
     * @return array{resolved: bool}
     */
    public function __serialize(): array
    {
        return ['resolved' => $this->isActive()];
    }

    /**
     * @param array<string, mixed> $data
     */
    public function __unserialize(array $data): void
    {
        $this->resolved = ($data['resolved'] ?? false) === true;
        $this->rootFormRef = null;
        $this->typeRef = null;
    }
}
