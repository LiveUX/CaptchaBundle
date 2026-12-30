<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Twig;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use Psr\Log\LoggerInterface;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

final class CaptchaExtension extends AbstractExtension
{
    public function __construct(
        private readonly CaptchaSettingsProviderInterface $settingsProvider,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return list<TwigFunction>
     */
    public function getFunctions(): array
    {
        return [
            new TwigFunction('liveux_captcha_enabled', $this->isCaptchaEnabled(...)),
            new TwigFunction('liveux_captcha_provider', $this->getEffectiveProvider(...)),
            new TwigFunction('liveux_captcha_extract_label_class', self::extractLabelClass(...)),
        ];
    }

    /**
     * Extracts and decodes the class attribute from the first HTML element (or nested <label>) in a probed form_label output.
     */
    public static function extractLabelClass(string $html): string
    {
        $trimmed = preg_replace('/^(?:[ \t\r\n\f]++|<!--.*?-->)+/s', '', $html) ?? '';
        if (preg_match('/^<[a-zA-Z][\w:-]*((?:[ \t\r\n\f]+[^ \t\r\n\f>"\'\/=]+(?:[ \t\r\n\f]*=[ \t\r\n\f]*(?:"[^"]*"|\'[^\']*\'|[^ \t\r\n\f"\'=<>`]+))?)*+)[ \t\r\n\f]*\/?>/s', $trimmed, $tagMatch) !== 1) {
            return '';
        }

        $firstClass = self::decodeClassAttribute($tagMatch[1]);
        if ($firstClass !== '') {
            return $firstClass;
        }

        $offset = strlen($tagMatch[0]);
        $len = strlen($trimmed);
        $tokenPattern = '/\G(?:<!--.*?-->|<([a-zA-Z][\w:-]*)((?:[ \t\r\n\f]+[^ \t\r\n\f>"\'\/=]+(?:[ \t\r\n\f]*=[ \t\r\n\f]*(?:"[^"]*"|\'[^\']*\'|[^ \t\r\n\f"\'=<>`]+))?)*+)[ \t\r\n\f]*\/?>|<\/[a-zA-Z][\w:-]*[ \t\r\n\f]*>|[^<]++|<)/s';
        while ($offset < $len && preg_match($tokenPattern, $trimmed, $tokenMatch, 0, $offset) === 1) {
            $offset += strlen($tokenMatch[0]);
            if (($tokenMatch[1] ?? '') !== '' && strtolower($tokenMatch[1]) === 'label') {
                return self::decodeClassAttribute($tokenMatch[2]);
            }
        }

        return '';
    }

    private static function decodeClassAttribute(string $attrs): string
    {
        $offset = 0;
        $raw = null;
        $len = strlen($attrs);
        while ($offset < $len && preg_match('/\G[ \t\r\n\f]+([^ \t\r\n\f>"\'\/=]+)(?:[ \t\r\n\f]*=[ \t\r\n\f]*(?:"([^"]*)"|\'([^\']*)\'|([^ \t\r\n\f"\'=<>`]+)))?/s', $attrs, $attrMatch, 0, $offset) === 1) {
            $offset += strlen($attrMatch[0]);
            if (strtolower($attrMatch[1]) === 'class') {
                $raw = ($attrMatch[2] ?? '') !== '' ? $attrMatch[2] : (($attrMatch[3] ?? '') !== '' ? $attrMatch[3] : ($attrMatch[4] ?? ''));
                break;
            }
        }
        if ($raw === null) {
            return '';
        }
        $decoded = html_entity_decode($raw, \ENT_QUOTES | \ENT_HTML5, 'UTF-8');
        $parts = preg_split('/[ \t\r\n\f]+/', trim($decoded, " \t\r\n\f"), -1, \PREG_SPLIT_NO_EMPTY);
        if (!is_array($parts) || $parts === []) {
            return '';
        }

        return implode(' ', array_values(array_unique($parts)));
    }

    public function isCaptchaEnabled(string $formCode): bool
    {
        try {
            return $this->settingsProvider->getSettings()->isFormEnabled($formCode);
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings in liveux_captcha_enabled().', [
                'form_code' => LogSanitizer::sanitizeFormCode($formCode),
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);

            return false;
        }
    }

    public function getEffectiveProvider(): string
    {
        try {
            return $this->settingsProvider->getSettings()->effectiveProvider()->value;
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings in liveux_captcha_provider().', [
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);

            return CaptchaProvider::DISABLED->value;
        }
    }
}
