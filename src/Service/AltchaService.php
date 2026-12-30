<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use LiveUX\CaptchaBundle\Internal\LogSanitizer;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\Lock\LockFactory;

/**
 * Self-hosted ALTCHA (SHA-256 Proof-of-Work + HMAC-SHA256 + lock-safe single-use replay protection).
 */
final readonly class AltchaService
{
    // Keep PSR-6 cache and Lock keys within 64 characters (the PSR-6 guaranteed minimum length).
    private const string CACHE_PREFIX = 'liveux_altcha_';
    private const string LOCK_PREFIX = 'liveux_altcha_lock_';
    private const string SCOPE_PATTERN = '/^[a-zA-Z0-9_.:-]{1,64}\z/';
    private const int MAX_NUMBER = 200_000;

    private const array KNOWN_WEAK_SECRETS = [
        'thistokenisnotsosecretchangeit',
        'changeme',
        'change_me',
        'change-me',
        'secret',
        'app_secret',
        'your_secret_here',
    ];

    private int $ttl;
    private string $derivedHmacKey;
    private bool $hasValidSecret;
    private bool $weakSecret;

    public function __construct(
        #[\SensitiveParameter]
        ?string $secret,
        private CacheItemPoolInterface $cachePool,
        ?int $ttl = 600,
        ?string $hmacNamespace = 'liveux_captcha_altcha_hmac_v1',
        private ?ClockInterface $clock = null,
        private ?LockFactory $lockFactory = null,
        private ?LoggerInterface $logger = null,
    ) {
        $this->ttl = $ttl ?? 600;
        $cleanSecret = trim((string) $secret);
        $rawNamespace = trim((string) $hmacNamespace);
        $cleanNamespace = $rawNamespace !== '' ? $rawNamespace : 'liveux_captcha_altcha_hmac_v1';
        $this->hasValidSecret = $cleanSecret !== '';
        $this->weakSecret = $this->hasValidSecret && (
            strlen($cleanSecret) < 16
            || in_array(strtolower($cleanSecret), self::KNOWN_WEAK_SECRETS, true)
        );
        $this->derivedHmacKey = $this->hasValidSecret
            ? hash_hkdf('sha256', $cleanSecret, 32, $cleanNamespace)
            : '';
    }

    public function hasReplayLock(): bool
    {
        return $this->lockFactory !== null;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        /** @var array<string, mixed> $info */
        $info = get_mangled_object_vars($this);
        $hasValidKey = "\0" . self::class . "\0hasValidSecret";
        $hmacKey = "\0" . self::class . "\0derivedHmacKey";
        $info[$hmacKey] = (($info[$hasValidKey] ?? false) === true || ($info[$hmacKey] ?? '') !== '') ? '[REDACTED]' : '';

        return $info;
    }

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Cannot serialize ' . self::class);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function __unserialize(#[\SensitiveParameter] array $data): void
    {
        throw new \BadMethodCallException('Cannot unserialize ' . self::class);
    }

    public function hasValidSecret(): bool
    {
        return $this->hasValidSecret;
    }

    public function hasWeakSecret(): bool
    {
        return $this->weakSecret;
    }

    /**
     * @param ?string $scope optional form code bound into the HMAC signature to prevent cross-form replay
     *
     * @return array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string}
     */
    public function createChallenge(int $maxNumber = 20000, ?string $scope = null): array
    {
        if (!$this->hasValidSecret) {
            throw new \LogicException('LiveUX CaptchaBundle requires a non-empty secret (APP_SECRET / kernel.secret) to sign ALTCHA challenges.');
        }

        $safeMax = max(5000, min(self::MAX_NUMBER, $maxNumber));
        $secretNumber = random_int(100, $safeMax);
        $expires = $this->nowTimestamp() + max(60, min(3600, $this->ttl));
        $cleanScope = $scope !== null ? trim($scope) : '';
        if ($cleanScope !== '' && preg_match(self::SCOPE_PATTERN, $cleanScope) !== 1) {
            throw new \InvalidArgumentException('ALTCHA scope must be 1 to 64 characters matching [a-zA-Z0-9_.:-].');
        }
        // Terminate salt with "&" so the appended integer solution can never merge with the last parameter value.
        $salt = bin2hex(random_bytes(12)) . '?expires=' . $expires . ($cleanScope !== '' ? '&s=1&' : '&');

        $challenge = hash('sha256', $salt . $secretNumber);
        $signatureInput = $cleanScope !== '' ? $challenge . '|' . $cleanScope : $challenge;
        $signature = hash_hmac('sha256', $signatureInput, $this->derivedHmacKey);

        return [
            'algorithm' => 'SHA-256',
            'challenge' => $challenge,
            'maxnumber' => $safeMax,
            'salt' => $salt,
            'signature' => $signature,
        ];
    }

    public function verify(
        #[\SensitiveParameter]
        string $payloadBase64,
        ?string $expectedScope = null,
    ): bool {
        if (!$this->hasValidSecret) {
            return false;
        }

        $decoded = $this->decodePayload($payloadBase64);
        if ($decoded === null) {
            return false;
        }

        $now = $this->nowTimestamp();
        $expiresAt = $decoded['expiresAt'];
        $maxFuture = max(60, min(3600, $this->ttl)) + 60;
        if ($expiresAt < $now || $expiresAt > $now + $maxFuture) {
            return false;
        }

        $isScoped = $decoded['scoped'];
        $cleanScope = $expectedScope !== null ? trim($expectedScope) : '';
        if ($cleanScope !== '' && preg_match(self::SCOPE_PATTERN, $cleanScope) !== 1) {
            return false;
        }
        // Enforce strict symmetric scope matching so unscoped tokens cannot be replayed into scoped forms.
        if ($isScoped !== ($cleanScope !== '')) {
            return false;
        }

        $signatureInput = $isScoped ? $decoded['challenge'] . '|' . $cleanScope : $decoded['challenge'];
        $expectedSignature = hash_hmac('sha256', $signatureInput, $this->derivedHmacKey);
        if (!hash_equals($expectedSignature, $decoded['signature'])) {
            return false;
        }

        $computedChallenge = hash('sha256', $decoded['salt'] . $decoded['number']);
        if (!hash_equals($decoded['challenge'], $computedChallenge)) {
            return false;
        }

        return $this->consumeSingleUseSignature($decoded['signature'], $expiresAt, $now);
    }

    /**
     * @return array{algorithm: string, challenge: string, number: int, salt: string, signature: string, expiresAt: int, scoped: bool}|null
     */
    private function decodePayload(#[\SensitiveParameter] string $payloadBase64): ?array
    {
        if ($payloadBase64 === '' || strlen($payloadBase64) > 4096) {
            return null;
        }
        $clean = trim($payloadBase64);
        if (
            $clean === ''
            || strlen($clean) % 4 !== 0
            || preg_match('/^[A-Za-z0-9+\/]+={0,2}\z/', $clean) !== 1
        ) {
            return null;
        }

        $json = base64_decode($clean, true);
        if ($json === false || base64_encode($json) !== $clean) {
            return null;
        }

        try {
            $data = json_decode($json, true, 8, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        if (!is_array($data)) {
            return null;
        }

        $algorithm = is_string($data['algorithm'] ?? null) ? $data['algorithm'] : '';
        $challenge = is_string($data['challenge'] ?? null) ? $data['challenge'] : '';
        $salt = is_string($data['salt'] ?? null) ? $data['salt'] : '';
        $signature = is_string($data['signature'] ?? null) ? $data['signature'] : '';
        $number = $data['number'] ?? null;

        if (
            $algorithm !== 'SHA-256'
            || preg_match('/^[0-9a-f]{64}\z/', $challenge) !== 1
            || preg_match('/^[0-9a-f]{64}\z/', $signature) !== 1
            || preg_match('/^[0-9a-f]{24}\?expires=(\d{1,12})(&s=1)?&\z/', $salt, $saltMatches) !== 1
            || !is_int($number)
            || $number < 0
            || $number > self::MAX_NUMBER
        ) {
            return null;
        }

        return [
            'algorithm' => $algorithm,
            'challenge' => $challenge,
            'number' => $number,
            'salt' => $salt,
            'signature' => $signature,
            'expiresAt' => (int) $saltMatches[1],
            'scoped' => ($saltMatches[2] ?? '') === '&s=1',
        ];
    }

    private function nowTimestamp(): int
    {
        return $this->clock !== null ? $this->clock->now()->getTimestamp() : time();
    }

    private function consumeSingleUseSignature(string $signature, int $expiresAt, int $now): bool
    {
        $sigHash = hash('sha256', $signature);
        $lock = null;
        $lockAcquired = false;

        try {
            if ($this->lockFactory !== null) {
                $lock = $this->lockFactory->createLock(self::LOCK_PREFIX . substr($sigHash, 0, 45), 5.0);
                // Non-blocking acquire rejects concurrent single-use replays immediately without stalling PHP-FPM workers.
                if (!$lock->acquire(false)) {
                    return false;
                }
                $lockAcquired = true;
            }

            $key = self::CACHE_PREFIX . substr($sigHash, 0, 48);
            $item = $this->cachePool->getItem($key);
            if ($item->isHit()) {
                return false;
            }

            // Keep replay marker until expiration + 60s skew buffer, capped at 2 hours to prevent unbounded cache TTLs.
            $cacheTtl = min(7200, max(60, $expiresAt - $now + 60));
            $item->set(true);
            $item->expiresAfter($cacheTtl);

            if (!$this->cachePool->save($item)) {
                $this->logger?->warning('ALTCHA replay protection cache pool returned false on save(); rejecting challenge.');

                return false;
            }

            return true;
        } catch (\Throwable $e) {
            $this->logger?->warning('ALTCHA replay protection storage failed; rejecting challenge.', [
                'exception_class' => $e::class,
                'error' => LogSanitizer::sanitizeException($e),
            ]);

            return false;
        } finally {
            if ($lockAcquired && $lock !== null) {
                try {
                    $lock->release();
                } catch (\Throwable) {
                    // Do not mask the verification result if lock release fails.
                }
            }
        }
    }
}
