<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class CaptchaVerifier
{
    public const string TRANSLATION_DOMAIN = 'LiveUXCaptchaBundle';
    private const int MAX_JSON_BYTES = 65536;
    private const string FIELD_PATTERN = '/^[a-zA-Z0-9_-]{1,64}\z/';
    private const string FORM_CODE_PATTERN = '/^[a-zA-Z0-9_.:-]{1,64}\z/';

    private string $tokenField;
    private string $honeypotField;

    public function __construct(
        private CaptchaSettingsProviderInterface $settingsProvider,
        private AltchaService $altchaService,
        private TurnstileService $turnstileService,
        private ?TranslatorInterface $translator = null,
        private ?CaptchaProfilerRecorder $profilerRecorder = null,
        ?string $tokenField = '_captcha_token',
        ?string $honeypotField = '_hp_website',
        private ?LoggerInterface $logger = null,
    ) {
        $cleanTokenField = trim($tokenField ?? '_captcha_token');
        $cleanHoneypotField = trim($honeypotField ?? '_hp_website');
        if ($cleanTokenField === '' || $cleanHoneypotField === '') {
            throw new \InvalidArgumentException('CAPTCHA token_field and honeypot_field cannot be empty.');
        }
        if (preg_match(self::FIELD_PATTERN, $cleanTokenField) !== 1 || preg_match(self::FIELD_PATTERN, $cleanHoneypotField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA token_field and honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        if ($cleanTokenField === $cleanHoneypotField) {
            throw new \InvalidArgumentException('CAPTCHA token_field and honeypot_field must not be identical.');
        }
        if (strtolower($cleanHoneypotField) === 'cf-turnstile-response') {
            throw new \InvalidArgumentException('CAPTCHA honeypot_field cannot be "cf-turnstile-response".');
        }
        $this->tokenField = $cleanTokenField;
        $this->honeypotField = $cleanHoneypotField;
    }

    public function getSettings(): CaptchaSettings
    {
        return $this->settingsProvider->getSettings();
    }

    public function isRequiredForForm(string $formCode): bool
    {
        try {
            $settings = $this->settingsProvider->getSettings();
            $cleanCode = trim($formCode);
            if ($cleanCode === '' || preg_match(self::FORM_CODE_PATTERN, $cleanCode) !== 1) {
                return $settings->effectiveProvider() !== CaptchaProvider::DISABLED;
            }

            return $settings->isFormEnabled($cleanCode);
        } catch (\Throwable $e) {
            // Fail closed so callers guarding verifyRequest() behind isRequiredForForm() never bypass verification on DB errors.
            $this->logger?->error('Failed to load CAPTCHA settings in isRequiredForForm(); failing closed.', [
                'form_code' => $formCode,
                'error' => $e->getMessage(),
            ]);

            return true;
        }
    }

    /**
     * Safely extracts CAPTCHA token and honeypot values from an HTTP request without throwing
     * BadRequestException on non-scalar array payloads, and verifies them.
     *
     * @return non-empty-string|null
     */
    public function verifyRequest(
        Request $request,
        string $formCode,
        ?string $tokenField = null,
        ?string $honeypotField = null,
    ): ?string {
        $payload = $this->payloadOf($request);
        [$primaryKey, $token] = $this->extractTokenFromPayload($payload, $tokenField);
        $honeypot = $this->extractHoneypotFromRequest($request, $payload, $honeypotField, $primaryKey);

        return $this->verify(
            token: $token,
            formCode: $formCode,
            clientIp: $request->getClientIp(),
            honeypotValue: $honeypot,
        );
    }

    /**
     * Safely extracts the CAPTCHA token value from an HTTP request without throwing BadRequestException on array payloads.
     */
    public function extractTokenValue(Request $request, ?string $tokenField = null): string
    {
        [, $token] = $this->extractTokenFromPayload($this->payloadOf($request), $tokenField);

        return $token;
    }

    /**
     * @param array<mixed> $payload
     *
     * @return array{string, string}
     */
    private function extractTokenFromPayload(array $payload, ?string $tokenField = null): array
    {
        $customTokenField = $tokenField !== null ? trim($tokenField) : '';
        if ($customTokenField !== '' && preg_match(self::FIELD_PATTERN, $customTokenField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA token_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        $primaryKey = $customTokenField !== '' ? $customTokenField : $this->tokenField;

        $rawPrimary = $payload[$primaryKey] ?? null;
        if ($rawPrimary !== null && !is_string($rawPrimary)) {
            $token = '';
        } else {
            $primaryToken = $this->extractString($rawPrimary);
            $token = $primaryToken !== ''
                ? $primaryToken
                : $this->extractString($payload['cf-turnstile-response'] ?? null);
        }

        return [$primaryKey, $token];
    }

    /**
     * @internal extracts both the primary/Turnstile token and honeypot value in a single request payload read
     *
     * @return array{token: string, honeypot: string}
     */
    public function extractRequestFields(Request $request, ?string $tokenField = null, ?string $honeypotField = null): array
    {
        $payload = $this->payloadOf($request);
        [$activeTokenField, $token] = $this->extractTokenFromPayload($payload, $tokenField);

        return [
            'token' => $token,
            'honeypot' => $this->extractHoneypotFromRequest($request, $payload, $honeypotField, $activeTokenField),
        ];
    }

    /**
     * Safely extracts the honeypot value without throwing BadRequestException on array payloads.
     */
    public function extractHoneypotValue(Request $request, ?string $honeypotField = null, ?string $tokenField = null): string
    {
        $customTokenField = $tokenField !== null ? trim($tokenField) : '';
        if ($customTokenField !== '' && preg_match(self::FIELD_PATTERN, $customTokenField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA token_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        $primaryKey = $customTokenField !== '' ? $customTokenField : $this->tokenField;

        return $this->extractHoneypotFromRequest($request, $this->payloadOf($request), $honeypotField, $primaryKey);
    }

    /**
     * @param array<mixed> $payload
     */
    private function extractHoneypotFromRequest(Request $request, array $payload, ?string $honeypotField, string $activeTokenField): string
    {
        $honeypot = $this->extractHoneypotFromPayload($payload, $honeypotField, $activeTokenField);
        if ($honeypot === '') {
            $realIsQuery = \in_array($request->getRealMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
            $effectiveIsQuery = \in_array($request->getMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
            $bags = $realIsQuery
                ? [$request->query]
                : ($effectiveIsQuery ? [$request->request, $request->query] : [$request->request]);
            foreach ($bags as $bag) {
                if ($bag->count() > 0) {
                    $candidate = $this->extractHoneypotFromPayload($bag->all(), $honeypotField, $activeTokenField);
                    if ($candidate !== '') {
                        return $candidate;
                    }
                }
            }
        }

        return $honeypot;
    }

    /**
     * @param array<mixed> $payload
     */
    private function extractHoneypotFromPayload(array $payload, ?string $honeypotField = null, ?string $activeTokenField = null): string
    {
        $customHoneypotField = $honeypotField !== null ? trim($honeypotField) : '';
        if ($customHoneypotField !== '' && preg_match(self::FIELD_PATTERN, $customHoneypotField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        $honeypotKey = $customHoneypotField !== '' ? $customHoneypotField : $this->honeypotField;
        if (strtolower($honeypotKey) === 'cf-turnstile-response' || $honeypotKey === ($activeTokenField ?? $this->tokenField)) {
            throw new \InvalidArgumentException('CAPTCHA honeypot_field must not collide with token_field or "cf-turnstile-response".');
        }
        $rawHoneypot = $payload[$honeypotKey] ?? null;

        if ($rawHoneypot === null || $rawHoneypot === '') {
            return '';
        }

        if (is_string($rawHoneypot)) {
            return $rawHoneypot;
        }

        // Any boolean, number, or array (including false, 0, or []) on a text honeypot input is a synthetic bot signal.
        return '__non_string_honeypot__';
    }

    private function extractString(mixed $value): string
    {
        return is_string($value) ? trim($value) : '';
    }

    /**
     * Returns form fields, or the decoded JSON body for json_login style requests.
     * Invalid, oversized, or deeply nested JSON gives an empty payload instead of an exception.
     *
     * @return array<mixed>
     */
    private function payloadOf(Request $request): array
    {
        $essence = self::contentTypeEssence($request);
        $isQueryMethod = \in_array($request->getRealMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true)
            || ($request->request->count() === 0 && \in_array($request->getMethod(), ['GET', 'HEAD'], true));
        if (!$this->isJsonRequest($request, $essence)) {
            return $isQueryMethod ? $request->query->all() : $request->request->all();
        }

        $form = $isQueryMethod ? $request->query->all() : $request->request->all();
        $fallback = ($essence === 'application/x-www-form-urlencoded' || ($isQueryMethod && $essence === '')) ? $form : [];

        // Reject malformed, differing, or oversized Content-Length headers (RFC 9110 Section 8.6: 1*DIGIT) before reading php://input.
        $seenLength = null;
        foreach ($request->headers->all('content-length') as $rawLength) {
            if (!is_string($rawLength)) {
                return [];
            }
            $trimmedLength = trim($rawLength);
            $normalizedLength = ltrim($trimmedLength, '0');
            if ($trimmedLength === '' || !ctype_digit($trimmedLength)) {
                return [];
            }
            $canonicalLength = $normalizedLength === '' ? '0' : $normalizedLength;
            if ($seenLength !== null && $seenLength !== $canonicalLength) {
                return [];
            }
            $seenLength = $canonicalLength;
            if (strlen($normalizedLength) > 5 || ($normalizedLength !== '' && (int) $normalizedLength > self::MAX_JSON_BYTES)) {
                return $fallback;
            }
        }

        // Stream at most MAX_JSON_BYTES + 1 bytes so chunked requests without Content-Length cannot exhaust memory.
        try {
            $stream = $request->getContent(true);
            if (!is_resource($stream)) {
                return $form;
            }
            $content = stream_get_contents($stream, self::MAX_JSON_BYTES + 1);
        } catch (\Throwable) {
            return $fallback;
        }
        if (!is_string($content) || strlen($content) > self::MAX_JSON_BYTES) {
            return $fallback;
        }
        if ($content === '') {
            return $form;
        }

        try {
            $data = json_decode($content, true, 16, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return $fallback;
        }

        if (!is_array($data)) {
            return $fallback;
        }

        if ($form === []) {
            return $data;
        }

        // Merge when an upstream listener populated $request->request on a JSON request, without letting empty form keys mask a JSON honeypot.
        $merged = array_replace($form, $data);
        foreach ($form as $key => $value) {
            if (($merged[$key] ?? '') === '' && $value !== null && $value !== '') {
                $merged[$key] = $value;
            }
        }

        return $merged;
    }

    private static function contentTypeEssence(Request $request): string
    {
        $raw = (string) $request->headers->get('Content-Type', '');

        return strtolower(trim(explode(';', $raw, 2)[0]));
    }

    private function isJsonRequest(Request $request, string $essence): bool
    {
        if ($essence === 'multipart/form-data') {
            return false;
        }

        if ($essence === 'application/json' || $essence === 'text/json' || str_ends_with($essence, '+json')) {
            return true;
        }

        if ($essence !== 'application/x-www-form-urlencoded') {
            $format = $request->getContentTypeFormat();
            if ($format !== null && str_contains(strtolower($format), 'json')) {
                return true;
            }
        }

        $requestFormat = $request->getRequestFormat(null);

        return $requestFormat !== null && str_contains(strtolower($requestFormat), 'json');
    }

    /**
     * Returns null when verification succeeds, or a non-empty user-facing error message when it fails.
     *
     * @return non-empty-string|null
     */
    public function verify(
        #[\SensitiveParameter]
        ?string $token,
        string $formCode,
        ?string $clientIp = null,
        ?string $honeypotValue = null,
    ): ?string {
        $startedAtNs = hrtime(true);
        $cleanFormCode = trim($formCode);
        try {
            $settings = $this->settingsProvider->getSettings();
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings during verification; failing closed.', [
                'form_code' => $cleanFormCode,
                'error' => $e->getMessage(),
            ]);
            $this->record($cleanFormCode, 'unavailable', false, 'settings_error', $startedAtNs);

            return $this->translate(
                'error.service_unavailable',
                'Security verification is temporarily unavailable. Please try again later.',
            );
        }
        $effectiveProvider = $settings->effectiveProvider();

        if ($settings->honeypotEnabled && $honeypotValue !== null && $honeypotValue !== '') {
            $this->record($cleanFormCode, $effectiveProvider->value, false, 'honeypot_triggered', $startedAtNs);

            return $this->translate(
                'error.honeypot_triggered',
                'Security verification failed. Please refresh the page and try again.',
            );
        }

        if (($cleanFormCode === '' || preg_match(self::FORM_CODE_PATTERN, $cleanFormCode) !== 1) && $effectiveProvider !== CaptchaProvider::DISABLED) {
            $this->record($cleanFormCode, $effectiveProvider->value, false, 'invalid_form_code', $startedAtNs);

            return $this->translate(
                'error.token_invalid',
                'Security verification is invalid or expired. Please verify again.',
            );
        }

        if (!$settings->isFormEnabled($cleanFormCode)) {
            $this->record($cleanFormCode, $effectiveProvider->value, true, 'skipped', $startedAtNs);

            return null;
        }

        $cleanToken = trim((string) $token);
        if ($cleanToken === '') {
            $this->record($cleanFormCode, $effectiveProvider->value, false, 'token_missing', $startedAtNs);

            return $this->translate(
                'error.token_missing',
                'Please complete the security verification.',
            );
        }

        $isValid = match ($effectiveProvider) {
            CaptchaProvider::ALTCHA => $this->altchaService->verify($cleanToken, $cleanFormCode),
            CaptchaProvider::TURNSTILE => $this->turnstileService->verify(
                (string) $settings->turnstileSecretKey,
                $cleanToken,
                $clientIp,
                $cleanFormCode,
            ),
            CaptchaProvider::DISABLED => true,
        };

        if (!$isValid) {
            $this->record($cleanFormCode, $effectiveProvider->value, false, 'token_invalid', $startedAtNs);

            return $this->translate(
                'error.token_invalid',
                'Security verification is invalid or expired. Please verify again.',
            );
        }

        $this->record($cleanFormCode, $effectiveProvider->value, true, 'verified', $startedAtNs);

        return null;
    }

    private function record(string $formCode, string $provider, bool $passed, string $reason, int $startedAtNs): void
    {
        $this->profilerRecorder?->recordVerification(
            formCode: $formCode,
            provider: $provider,
            passed: $passed,
            reason: $reason,
            durationMs: (hrtime(true) - $startedAtNs) / 1_000_000.0,
        );
    }

    /**
     * @param non-empty-string $fallback
     *
     * @return non-empty-string
     */
    private function translate(string $key, string $fallback): string
    {
        if ($this->translator === null) {
            return $fallback;
        }

        try {
            $translated = trim($this->translator->trans($key, [], self::TRANSLATION_DOMAIN));
        } catch (\Throwable) {
            return $fallback;
        }

        // Never return empty or "0" (falsy in PHP) so callers checking truthiness cannot accidentally bypass failures.
        return ($translated === '' || $translated === '0' || $translated === $key) ? $fallback : $translated;
    }
}
