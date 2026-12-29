<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use LiveUX\CaptchaBundle\Contract\CaptchaSettingsProviderInterface;
use LiveUX\CaptchaBundle\Enum\CaptchaProvider;
use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use LiveUX\CaptchaBundle\Model\CaptchaSettings;
use LiveUX\CaptchaBundle\Profiler\CaptchaProfilerRecorder;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class CaptchaVerifier
{
    public const string TRANSLATION_DOMAIN = 'LiveUXCaptchaBundle';
    private const int MAX_JSON_BYTES = 65536;
    private const int MAX_TOKEN_LENGTH = 4096;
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

    public function getTokenField(): string
    {
        return $this->tokenField;
    }

    public function getHoneypotField(): string
    {
        return $this->honeypotField;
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
                'form_code' => LogSanitizer::sanitizeFormCode($formCode),
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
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
        $this->validateFieldOverrides($tokenField, $honeypotField);
        $startedAtNs = hrtime(true);
        $cleanFormCode = trim($formCode);
        $loaded = $this->loadSettingsForVerification($cleanFormCode, $startedAtNs);
        if (is_string($loaded)) {
            return $loaded;
        }
        if (!$loaded->honeypotEnabled && !$loaded->isFormEnabled($cleanFormCode)) {
            return $this->verifyWithSettings(
                settings: $loaded,
                token: null,
                formCode: $cleanFormCode,
                clientIp: $request->getClientIp(),
                honeypotValue: null,
                startedAtNs: $startedAtNs,
            );
        }

        ['payload' => $payload, 'unreadableJson' => $unreadableJson, 'scannedBag' => $scannedBag] = $this->readPayload($request);
        [$primaryKey, $token] = $this->extractTokenFromPayload($payload, $tokenField);
        $honeypot = $this->extractHoneypotFromRequest($request, $payload, $honeypotField, $primaryKey, $unreadableJson, $scannedBag);

        return $this->verifyWithSettings(
            settings: $loaded,
            token: $token,
            formCode: $cleanFormCode,
            clientIp: $request->getClientIp(),
            honeypotValue: $honeypot,
            startedAtNs: $startedAtNs,
        );
    }

    private function validateFieldOverrides(?string $tokenField, ?string $honeypotField): void
    {
        $customTokenField = $tokenField !== null ? trim($tokenField) : '';
        if ($customTokenField !== '' && preg_match(self::FIELD_PATTERN, $customTokenField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA token_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        $primaryKey = $customTokenField !== '' ? $customTokenField : $this->tokenField;

        $customHoneypotField = $honeypotField !== null ? trim($honeypotField) : '';
        if ($customHoneypotField !== '' && preg_match(self::FIELD_PATTERN, $customHoneypotField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        $honeypotKey = $customHoneypotField !== '' ? $customHoneypotField : $this->honeypotField;
        if (strtolower($honeypotKey) === 'cf-turnstile-response' || $honeypotKey === $primaryKey) {
            throw new \InvalidArgumentException('CAPTCHA honeypot_field must not collide with token_field or "cf-turnstile-response".');
        }
    }

    /**
     * Safely extracts the CAPTCHA token value from an HTTP request without throwing BadRequestException on array payloads.
     */
    public function extractTokenValue(Request $request, ?string $tokenField = null): string
    {
        $this->validateFieldOverrides($tokenField, null);
        ['payload' => $payload] = $this->readPayload($request);
        [, $token] = $this->extractTokenFromPayload($payload, $tokenField);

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
        } elseif (is_string($rawPrimary) && strlen($rawPrimary) > self::MAX_TOKEN_LENGTH) {
            // Preserve oversized primary token as a bounded >4096-byte string so verify() reports token_invalid without falling back to Turnstile.
            $token = substr($rawPrimary, 0, self::MAX_TOKEN_LENGTH + 1);
        } else {
            $primaryToken = $this->extractString($rawPrimary);
            if ($primaryToken !== '') {
                $token = $primaryToken;
            } else {
                $rawTurnstile = $payload['cf-turnstile-response'] ?? null;
                $token = is_string($rawTurnstile) && strlen($rawTurnstile) > self::MAX_TOKEN_LENGTH
                    ? substr($rawTurnstile, 0, self::MAX_TOKEN_LENGTH + 1)
                    : $this->extractString($rawTurnstile);
            }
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
        $this->validateFieldOverrides($tokenField, $honeypotField);
        ['payload' => $payload, 'unreadableJson' => $unreadableJson, 'scannedBag' => $scannedBag] = $this->readPayload($request);
        [$activeTokenField, $token] = $this->extractTokenFromPayload($payload, $tokenField);

        return [
            'token' => $token,
            'honeypot' => $this->extractHoneypotFromRequest($request, $payload, $honeypotField, $activeTokenField, $unreadableJson, $scannedBag),
        ];
    }

    /**
     * Safely extracts the honeypot value without throwing BadRequestException on array payloads.
     */
    public function extractHoneypotValue(Request $request, ?string $honeypotField = null, ?string $tokenField = null): string
    {
        $this->validateFieldOverrides($tokenField, $honeypotField);
        $customTokenField = $tokenField !== null ? trim($tokenField) : '';
        $primaryKey = $customTokenField !== '' ? $customTokenField : $this->tokenField;
        ['payload' => $payload, 'unreadableJson' => $unreadableJson, 'scannedBag' => $scannedBag] = $this->readPayload($request);

        return $this->extractHoneypotFromRequest($request, $payload, $honeypotField, $primaryKey, $unreadableJson, $scannedBag);
    }

    /**
     * @param array<mixed> $payload
     */
    private function extractHoneypotFromRequest(
        Request $request,
        array $payload,
        ?string $honeypotField,
        string $activeTokenField,
        bool $unreadableJson = false,
        ?object $scannedBag = null,
    ): string {
        $honeypot = $this->extractHoneypotFromPayload($payload, $honeypotField, $activeTokenField);
        if ($honeypot === '') {
            $realIsQuery = \in_array($request->getRealMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
            $effectiveIsQuery = \in_array($request->getMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
            $bags = $realIsQuery
                ? [$request->query, $request->request]
                : ($effectiveIsQuery ? [$request->request, $request->query] : [$request->request]);
            foreach ($bags as $bag) {
                if ($bag === $scannedBag) {
                    continue;
                }
                if ($bag->count() > 0) {
                    $candidate = $this->extractHoneypotFromPayload($bag->all(), $honeypotField, $activeTokenField);
                    if ($candidate !== '') {
                        return $candidate;
                    }
                }
            }
            if ($unreadableJson) {
                return '__unreadable_json_honeypot__';
            }
        }

        return $honeypot;
    }

    /**
     * @param array<mixed> $payload
     */
    private function extractHoneypotFromPayload(array $payload, ?string $honeypotField, string $activeTokenField): string
    {
        $customHoneypotField = $honeypotField !== null ? trim($honeypotField) : '';
        if ($customHoneypotField !== '' && preg_match(self::FIELD_PATTERN, $customHoneypotField) !== 1) {
            throw new \InvalidArgumentException('CAPTCHA honeypot_field must contain 1 to 64 alphanumeric, underscore, or hyphen characters.');
        }
        $honeypotKey = $customHoneypotField !== '' ? $customHoneypotField : $this->honeypotField;
        if (strtolower($honeypotKey) === 'cf-turnstile-response' || $honeypotKey === $activeTokenField) {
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
        if (!is_string($value) || strlen($value) > self::MAX_TOKEN_LENGTH) {
            return '';
        }

        return trim($value);
    }

    /**
     * Returns form fields or decoded JSON body for json_login style requests, plus whether a JSON body was rejected
     * (malformed/conflicting Content-Length, oversized > 64 KB, read error, or invalid/overly nested JSON) so
     * honeypot-only verification fails closed without throwing exceptions.
     *
     * @return array{payload: array<mixed>, unreadableJson: bool, scannedBag: ?object}
     */
    private function readPayload(Request $request): array
    {
        $contentTypes = $request->headers->all('content-type');
        $essences = [];
        $essence = '';
        $hasEmptyEssence = false;
        foreach ($contentTypes as $rawHeader) {
            if (!is_string($rawHeader)) {
                return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
            }
            $headerEssence = strtolower(trim(explode(';', $rawHeader, 2)[0]));
            if ($headerEssence !== '') {
                $essences[$headerEssence] = true;
                $essence = $headerEssence;
            } else {
                $hasEmptyEssence = true;
            }
        }
        if (count($essences) > 1 || ($hasEmptyEssence && $essences !== [])) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }
        $requestFormat = $request->getRequestFormat(null);
        $isJsonFormat = $requestFormat !== null && str_contains(strtolower($requestFormat), 'json');
        $multipartBoundary = '';
        if (
            $essence === 'multipart/form-data'
            && $contentTypes !== []
            && (count($contentTypes) > 1 || str_contains((string) reset($contentTypes), ';'))
        ) {
            $multipartBoundary = self::extractMultipartBoundary($request, $isJsonFormat);
            if ($multipartBoundary === '') {
                return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
            }
        }
        $realIsQuery = \in_array($request->getRealMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
        if ($essence === 'multipart/form-data' && ($request->request->count() > 0 || $request->files->count() > 0)) {
            $bag = $realIsQuery ? $request->query : $request->request;
            $bagAll = $bag->all();

            return $this->inspectMultipartJsonOverride($request, $bagAll, $bag, $multipartBoundary, $isJsonFormat);
        }
        if (!$this->isJsonRequest($request, $essence, $isJsonFormat)) {
            return $this->inspectPotentialJsonBody($request, $realIsQuery, $essence);
        }

        // Never pull tokens from query parameters on real POST JSON requests even if X-HTTP-Method-Override rewrites getMethod().
        $sourceBag = $realIsQuery ? $request->query : $request->request;
        $form = $sourceBag->all();
        $isExplicitJson = $this->hasExplicitJsonContentType($request, $essence);
        $isFormUrlEncoded = $essence === 'application/x-www-form-urlencoded';
        $hasFallbackBag = $isFormUrlEncoded || ($realIsQuery && $essence === '');
        $fallback = $hasFallbackBag ? $form : [];
        $fallbackBag = $hasFallbackBag ? $sourceBag : null;

        $lengthCheck = $this->validateContentLength($request, true);
        if (!$lengthCheck['valid']) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }
        if ($lengthCheck['oversized']) {
            return [
                'payload' => $fallback,
                'unreadableJson' => !$isFormUrlEncoded || $this->isOversizedFormUrlEncodedJson($request, $form),
                'scannedBag' => $fallbackBag,
            ];
        }

        // Stream at most MAX_JSON_BYTES + 1 bytes so chunked requests without Content-Length cannot exhaust memory.
        try {
            $stream = $request->getContent(true);
            if (!is_resource($stream)) {
                return [
                    'payload' => $fallback,
                    'unreadableJson' => $isExplicitJson || !$isFormUrlEncoded || $this->looksLikeJsonObjectFallback($form),
                    'scannedBag' => $fallbackBag,
                ];
            }
            $content = stream_get_contents($stream, self::MAX_JSON_BYTES + 1);
        } catch (\Throwable) {
            return [
                'payload' => $fallback,
                'unreadableJson' => $isExplicitJson || !$isFormUrlEncoded || $this->looksLikeJsonObjectFallback($form),
                'scannedBag' => $fallbackBag,
            ];
        }
        if (!is_string($content) || strlen($content) > self::MAX_JSON_BYTES) {
            $trimmedPrefix = is_string($content) ? ltrim($content, " \t\r\n") : '';
            $looksJson = $trimmedPrefix === ''
                || str_starts_with($trimmedPrefix, '{')
                || str_starts_with($trimmedPrefix, '[')
                || $this->looksLikeJsonObjectFallback($form);

            return [
                'payload' => $fallback,
                'unreadableJson' => $isExplicitJson || !$isFormUrlEncoded || $looksJson,
                'scannedBag' => $fallbackBag,
            ];
        }
        if ($content === '') {
            return ['payload' => $form, 'unreadableJson' => false, 'scannedBag' => $sourceBag];
        }

        try {
            $data = json_decode($content, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            $trimmedContent = ltrim($content, " \t\r\n");
            $looksJson = str_starts_with($trimmedContent, '{')
                || (
                    str_starts_with($trimmedContent, '[')
                    && !($e->getCode() !== \JSON_ERROR_DEPTH && $isFormUrlEncoded && !$realIsQuery && $request->request->count() > 0)
                );

            return [
                'payload' => $fallback,
                'unreadableJson' => $isExplicitJson || $looksJson,
                'scannedBag' => $fallbackBag,
            ];
        }

        if (!is_array($data)) {
            return ['payload' => $fallback, 'unreadableJson' => false, 'scannedBag' => $fallbackBag];
        }

        return [
            'payload' => $this->mergeFormAndJsonPayload($form, $data),
            'unreadableJson' => false,
            'scannedBag' => null,
        ];
    }

    /**
     * Inspects a bounded body prefix on non-JSON-typed routes so raw JSON object or array bodies are decoded
     * consistently with Symfony Request::getPayload() and Request::toArray() regardless of HTTP method or Content-Type.
     *
     * @return array{payload: array<mixed>, unreadableJson: bool, scannedBag: ?object}
     */
    private function inspectPotentialJsonBody(Request $request, bool $realIsQuery, string $essence): array
    {
        $jsonFormBag = $realIsQuery ? $request->query : $request->request;
        $jsonForm = $jsonFormBag->all();

        $lengthCheck = $this->validateContentLength($request, true);
        if (!$lengthCheck['valid']) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }

        try {
            $stream = $request->getContent(true);
            if (!is_resource($stream)) {
                return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
            }
            $peek = stream_get_contents($stream, 4096);
            if (!is_string($peek)) {
                return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
            }
            if ($peek === '') {
                return ['payload' => $jsonForm, 'unreadableJson' => false, 'scannedBag' => $jsonFormBag];
            }
            $trimmedPeek = ltrim($peek, " \t\r\n");
            if ($trimmedPeek !== '' && $trimmedPeek[0] !== '{' && $trimmedPeek[0] !== '[') {
                return ['payload' => $jsonForm, 'unreadableJson' => false, 'scannedBag' => $jsonFormBag];
            }
            if ($lengthCheck['oversized'] && $trimmedPeek !== '') {
                return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
            }
            $remainingBudget = (self::MAX_JSON_BYTES + 1) - strlen($peek);
            $rest = $remainingBudget > 0 ? stream_get_contents($stream, $remainingBudget) : '';
            if (!is_string($rest)) {
                return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
            }
            $content = $peek . $rest;
        } catch (\Throwable) {
            return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
        }

        $trimmed = ltrim($content, " \t\r\n");
        if ($trimmed === '') {
            if ($lengthCheck['oversized'] || strlen($content) > self::MAX_JSON_BYTES) {
                return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
            }

            return ['payload' => $jsonForm, 'unreadableJson' => false, 'scannedBag' => $jsonFormBag];
        }
        if ($trimmed[0] !== '{' && $trimmed[0] !== '[') {
            return ['payload' => $jsonForm, 'unreadableJson' => false, 'scannedBag' => $jsonFormBag];
        }
        if ($lengthCheck['oversized'] || strlen($content) > self::MAX_JSON_BYTES) {
            return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
        }

        try {
            $data = json_decode($content, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            if (
                $trimmed[0] === '['
                && $e->getCode() !== \JSON_ERROR_DEPTH
                && $essence === 'application/x-www-form-urlencoded'
                && !$realIsQuery
                && $request->request->count() > 0
            ) {
                return ['payload' => $jsonForm, 'unreadableJson' => false, 'scannedBag' => $jsonFormBag];
            }

            return ['payload' => $jsonForm, 'unreadableJson' => true, 'scannedBag' => $jsonFormBag];
        }

        if (!is_array($data)) {
            return ['payload' => $jsonForm, 'unreadableJson' => false, 'scannedBag' => $jsonFormBag];
        }

        return [
            'payload' => $this->mergeFormAndJsonPayload($jsonForm, $data),
            'unreadableJson' => false,
            'scannedBag' => null,
        ];
    }

    /**
     * Checks whether an oversized (> 64 KB) application/x-www-form-urlencoded body on a _format=json route carries
     * a JSON object or array, including when PHP max_input_nesting_level drops the leading key from $_POST.
     *
     * @param array<mixed> $form
     */
    private function isOversizedFormUrlEncodedJson(Request $request, array $form): bool
    {
        if ($this->looksLikeJsonObjectFallback($form)) {
            return true;
        }

        try {
            $stream = $request->getContent(true);
            if (!is_resource($stream)) {
                return true;
            }
            $peek = stream_get_contents($stream, 4096);
            if (!is_string($peek)) {
                return true;
            }
            if ($peek === '') {
                return false;
            }
            $trimmedPeek = ltrim($peek, " \t\r\n");
            if ($trimmedPeek !== '') {
                return $trimmedPeek[0] === '{' || $trimmedPeek[0] === '[';
            }
            $prefix = stream_get_contents($stream, (self::MAX_JSON_BYTES + 1) - strlen($peek));
        } catch (\Throwable) {
            return true;
        }

        if (!is_string($prefix)) {
            return true;
        }
        $trimmedPrefix = ltrim($prefix, " \t\r\n");

        return $trimmedPrefix === '' || str_starts_with($trimmedPrefix, '{') || str_starts_with($trimmedPrefix, '[');
    }

    /**
     * Validates RFC 9110 Section 8.6 Content-Length headers (1*DIGIT, SP/HTAB OWS, identical canonical duplicates).
     *
     * @return array{valid: bool, oversized: bool}
     */
    private function validateContentLength(Request $request, bool $checkSizeLimit): array
    {
        $seenLength = null;
        $isOversized = false;
        foreach ($request->headers->all('content-length') as $rawLength) {
            if (!is_string($rawLength)) {
                return ['valid' => false, 'oversized' => false];
            }
            $trimmedLength = trim($rawLength, " \t");
            $normalizedLength = ltrim($trimmedLength, '0');
            if ($trimmedLength === '' || !ctype_digit($trimmedLength)) {
                return ['valid' => false, 'oversized' => false];
            }
            $canonicalLength = $normalizedLength === '' ? '0' : $normalizedLength;
            if ($seenLength !== null && $seenLength !== $canonicalLength) {
                return ['valid' => false, 'oversized' => false];
            }
            $seenLength = $canonicalLength;
            if ($checkSizeLimit && (strlen($normalizedLength) > 5 || ($normalizedLength !== '' && (int) $normalizedLength > self::MAX_JSON_BYTES))) {
                $isOversized = true;
            }
        }

        return ['valid' => true, 'oversized' => $isOversized];
    }

    private static function extractMultipartBoundary(Request $request, bool $strictTokens = true): string
    {
        $resolved = null;
        foreach ($request->headers->all('content-type') as $rawHeader) {
            if (!is_string($rawHeader)) {
                return '';
            }
            $parsed = self::parseMultipartBoundaryHeader($rawHeader, $strictTokens);
            if ($parsed === '' || ($resolved !== null && $resolved !== $parsed)) {
                return '';
            }
            $resolved = $parsed;
        }

        return $resolved ?? '';
    }

    private static function parseMultipartBoundaryHeader(string $header, bool $strictTokens = true): string
    {
        $raw = rtrim($header, " \t");
        $semiPos = strpos($raw, ';');
        if ($semiPos === false) {
            return '';
        }

        // Allow RFC 2046 bcharsnospace (excluding ',' to keep comma-joined headers rejected) for the boundary parameter,
        // while keeping non-boundary unquoted parameters strict RFC 9110 tchar on JSON routes.
        $boundaryValuePattern = '[!#$%&\'*+\-.^_`|~0-9A-Za-z=:\/()?]+';
        $strictTokenPattern = '/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+\z/';
        // Use possessive quantifiers with unescaped-run batching to prevent PCRE2 JIT stack exhaustion on long quoted parameters.
        $paramRegex = '/\G[ \t]*;[ \t]*([!#$%&\'*+\-.^_`|~0-9A-Za-z]+)=(?:"((?:[^"\\\\]++|\\\\.)*+)"|(' . $boundaryValuePattern . '))(?=[ \t]*(?:;|\z))/';

        $offset = $semiPos;
        $length = strlen($raw);
        $boundary = null;
        while ($offset < $length) {
            if (preg_match('/\G[ \t]*;[ \t]*(?=(?:;|\z))/', $raw, $emptyMatch, 0, $offset) === 1) {
                $offset += strlen($emptyMatch[0]);
                continue;
            }
            if (preg_match($paramRegex, $raw, $matches, 0, $offset) !== 1) {
                return '';
            }
            $paramName = strtolower($matches[1]);
            if ($paramName === 'boundary') {
                if ($boundary !== null) {
                    return '';
                }
                $boundary = ($matches[2] ?? '') !== '' ? (preg_replace('/\\\\(.)/', '$1', $matches[2]) ?? '') : ($matches[3] ?? '');
            } elseif ($strictTokens && ($matches[3] ?? '') !== '' && preg_match($strictTokenPattern, $matches[3]) !== 1) {
                return '';
            }
            $offset += strlen($matches[0]);
        }

        return $boundary ?? '';
    }

    /**
     * Inspects a bounded stream prefix when a route receives multipart/form-data with populated request/files bags,
     * so raw JSON bodies in PSR-7 bridges or synthetic requests cannot bypass checks while real PHP-FPM uploads
     * (empty php://input) and genuine multipart streams pass through untouched.
     *
     * @param array<mixed> $defaultForm
     *
     * @return array{payload: array<mixed>, unreadableJson: bool, scannedBag: ?object}
     */
    private function inspectMultipartJsonOverride(
        Request $request,
        array $defaultForm,
        object $defaultBag,
        string $boundary,
        bool $isJsonFormat,
    ): array {
        if (!$this->validateContentLength($request, false)['valid']) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }

        try {
            $stream = $request->getContent(true);
            if (!is_resource($stream)) {
                return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
            }
            $content = stream_get_contents($stream, self::MAX_JSON_BYTES + 1);
        } catch (\Throwable) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }

        if (!is_string($content)) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }
        if ($content === '') {
            return ['payload' => $defaultForm, 'unreadableJson' => false, 'scannedBag' => $defaultBag];
        }

        $trimmed = ltrim($content, " \t\r\n");
        $isJsonStart = $trimmed !== '' && ($trimmed[0] === '{' || $trimmed[0] === '[');
        $lineEnd = strlen($content) > self::MAX_JSON_BYTES ? '\r?\n' : '(?:\r?\n|\z)';
        if (
            $trimmed !== ''
            && !$isJsonStart
            && $boundary !== ''
            && preg_match('/(?:^|\r?\n)--' . preg_quote($boundary, '/') . '(?:--)?[ \t]*' . $lineEnd . '/', $content) === 1
        ) {
            return ['payload' => $defaultForm, 'unreadableJson' => false, 'scannedBag' => $defaultBag];
        }

        if (!$isJsonFormat && $trimmed !== '' && !$isJsonStart) {
            return ['payload' => $defaultForm, 'unreadableJson' => false, 'scannedBag' => $defaultBag];
        }

        if (strlen($content) > self::MAX_JSON_BYTES) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }
        if ($trimmed === '') {
            return ['payload' => $defaultForm, 'unreadableJson' => false, 'scannedBag' => $defaultBag];
        }

        try {
            $data = json_decode($content, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }

        if (!is_array($data)) {
            return ['payload' => [], 'unreadableJson' => true, 'scannedBag' => null];
        }

        return [
            'payload' => $this->mergeFormAndJsonPayload($defaultForm, $data),
            'unreadableJson' => false,
            'scannedBag' => null,
        ];
    }

    /**
     * Merges upstream-populated form fields with decoded JSON without letting empty form keys mask a JSON honeypot.
     *
     * @param array<mixed> $form
     * @param array<mixed> $data
     *
     * @return array<mixed>
     */
    private function mergeFormAndJsonPayload(array $form, array $data): array
    {
        if ($form === []) {
            return $data;
        }

        $merged = array_replace($form, $data);
        foreach ($form as $key => $value) {
            if (($merged[$key] ?? '') === '' && $value !== null && $value !== '') {
                $merged[$key] = $value;
            }
        }

        return $merged;
    }

    /**
     * @param array<mixed> $form
     */
    private function looksLikeJsonObjectFallback(array $form): bool
    {
        if ($form === []) {
            return true;
        }

        $firstKey = array_key_first($form);
        if (!is_string($firstKey)) {
            return false;
        }
        $trimmedKey = ltrim($firstKey, " \t\r\n");

        return str_starts_with($trimmedKey, '{') || str_starts_with($trimmedKey, '[');
    }

    private function hasExplicitJsonContentType(Request $request, string $essence): bool
    {
        if ($essence === 'application/json' || $essence === 'text/json' || str_ends_with($essence, '+json')) {
            return true;
        }

        if ($essence !== 'application/x-www-form-urlencoded' && $essence !== 'multipart/form-data') {
            $format = $request->getContentTypeFormat();
            if ($format !== null && str_contains(strtolower($format), 'json')) {
                return true;
            }
        }

        return false;
    }

    private function isJsonRequest(Request $request, string $essence, bool $isJsonFormat): bool
    {
        return $this->hasExplicitJsonContentType($request, $essence) || $isJsonFormat;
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
        $loaded = $this->loadSettingsForVerification($cleanFormCode, $startedAtNs);
        if (is_string($loaded)) {
            return $loaded;
        }

        return $this->verifyWithSettings($loaded, $token, $cleanFormCode, $clientIp, $honeypotValue, $startedAtNs);
    }

    /**
     * Loads CAPTCHA settings once for verification, logging and recording settings_error on failure.
     *
     * @internal
     *
     * @return CaptchaSettings|non-empty-string
     */
    public function loadSettingsForVerification(string $formCode, int|float|null $startedAtNs = null): CaptchaSettings|string
    {
        $startedAtNs ??= hrtime(true);
        $cleanFormCode = trim($formCode);
        try {
            return $this->settingsProvider->getSettings();
        } catch (\Throwable $e) {
            $this->logger?->error('Failed to load CAPTCHA settings during verification; failing closed.', [
                'form_code' => LogSanitizer::sanitizeFormCode($cleanFormCode),
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);
            $this->record($cleanFormCode, 'unavailable', false, 'settings_error', $startedAtNs);

            return $this->translate(
                'error.service_unavailable',
                'Security verification is temporarily unavailable. Please try again later.',
            );
        }
    }

    /**
     * @internal verifies using already-loaded settings so CaptchaType avoids calling getSettings() twice per submit
     *
     * @return non-empty-string|null
     */
    public function verifyWithSettings(
        CaptchaSettings $settings,
        #[\SensitiveParameter]
        ?string $token,
        string $formCode,
        ?string $clientIp = null,
        ?string $honeypotValue = null,
        int|float|null $startedAtNs = null,
    ): ?string {
        $startedAtNs ??= hrtime(true);
        $cleanFormCode = trim($formCode);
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

        if ($token !== null && strlen($token) > self::MAX_TOKEN_LENGTH) {
            $this->record($cleanFormCode, $effectiveProvider->value, false, 'token_invalid', $startedAtNs);

            return $this->translate(
                'error.token_invalid',
                'Security verification is invalid or expired. Please verify again.',
            );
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

    private function record(string $formCode, string $provider, bool $passed, string $reason, int|float $startedAtNs): void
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
