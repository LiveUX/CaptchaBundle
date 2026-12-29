<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Form;

use Symfony\Component\Form\FormInterface;
use Symfony\Component\Form\FormView;

/**
 * Lazily checks at Twig render time whether a CaptchaType field belongs to a LiveComponent form,
 * and tracks whether a field label element was rendered so aria-labelledby never references a missing ID.
 *
 * ComponentWithFormTrait builds its FormView during #[PostMount] before ComponentRenderer pushes the MountedComponent
 * onto the Twig component stack, so Twig evaluates isActive() once the component stack is populated.
 *
 * @internal
 */
final class CaptchaLiveFormProbe
{
    private bool $resolved;

    private ?string $labelId = null;

    /** @var ?\WeakReference<FormInterface> */
    private ?\WeakReference $rootFormRef;

    /** @var ?\WeakReference<FormView> */
    private ?\WeakReference $rootViewRef;

    /** @var ?\WeakReference<FormView> */
    private ?\WeakReference $leafViewRef;

    /** @var ?\WeakReference<CaptchaType> */
    private ?\WeakReference $typeRef;

    public function __construct(
        bool $initiallyActive,
        ?FormInterface $rootForm = null,
        ?CaptchaType $type = null,
        ?FormView $rootView = null,
        ?FormView $leafView = null,
    ) {
        $this->resolved = $initiallyActive;
        $this->rootFormRef = !$initiallyActive && $rootForm !== null ? \WeakReference::create($rootForm) : null;
        $this->rootViewRef = !$initiallyActive && $rootView !== null ? \WeakReference::create($rootView) : null;
        $this->leafViewRef = !$initiallyActive && $leafView !== null ? \WeakReference::create($leafView) : null;
        $this->typeRef = !$initiallyActive && $type !== null ? \WeakReference::create($type) : null;
    }

    public function useLabelId(string $id): string
    {
        $clean = trim($id, " \t\r\n\f");
        $this->labelId = ($clean !== '' && preg_match('/[ \t\r\n\f]/', $clean) !== 1) ? $clean : null;

        return $this->labelId ?? '';
    }

    public function getLabelId(): ?string
    {
        return $this->labelId;
    }

    public function isActive(): bool
    {
        if ($this->resolved) {
            return true;
        }

        $leafView = $this->leafViewRef?->get();
        $rootView = $this->rootViewRef?->get();
        for ($cursor = $leafView ?? $rootView; $cursor instanceof FormView; $cursor = $cursor->parent) {
            $attr = $cursor->vars['attr'] ?? null;
            if (\is_array($attr) && array_key_exists('data-model', $attr) && $attr['data-model'] !== false) {
                $this->clearRefsAndResolve();

                return true;
            }
        }

        $rootForm = $this->rootFormRef?->get();
        $type = $this->typeRef?->get();
        if ($type === null || ($rootForm === null && $rootView === null)) {
            return false;
        }

        if ($type->isLiveComponentRootForm($rootForm, $rootView)) {
            $this->clearRefsAndResolve();

            return true;
        }

        return false;
    }

    private function clearRefsAndResolve(): void
    {
        $this->resolved = true;
        $this->rootFormRef = null;
        $this->rootViewRef = null;
        $this->leafViewRef = null;
        $this->typeRef = null;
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
        $this->labelId = null;
        $this->rootFormRef = null;
        $this->rootViewRef = null;
        $this->leafViewRef = null;
        $this->typeRef = null;
    }
}
