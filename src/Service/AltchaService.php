<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\Lock\LockFactory;

/**
 * Self-hosted ALTCHA (SHA-256 Proof-of-Work + HMAC-SHA256 + lock-safe single-use replay protection).
 */
final readonly class AltchaService
{
    private const string CACHE_PREFIX = 'liveux_captcha_altcha_used_sig_';
    private const string LOCK_PREFIX = 'liveux_captcha_altcha_lock_';

    private string $derivedHmacKey;
    private bool $hasValidSecret;

    public function __construct(
        string $secret,
        private CacheItemPoolInterface $cachePool,
        private int $ttl = 600,
        string $hmacNamespace = 'liveux_captcha_altcha_hmac_v1',
        private ?ClockInterface $clock = null,
        private ?LockFactory $lockFactory = null,
        private ?LoggerInterface $logger = null,
    ) {
        $cleanSecret = trim($secret);
        $this->hasValidSecret = $cleanSecret !== '';
        $this->derivedHmacKey = $this->hasValidSecret
            ? hash_hkdf('sha256', $cleanSecret, 32, $hmacNamespace)
            : '';
    }

    public function hasReplayLock(): bool
    {
        return $this->lockFactory !== null;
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

        $safeMax = max(5000, min(200000, $maxNumber));
        $secretNumber = random_int(100, $safeMax);
        $expires = $this->nowTimestamp() + max(60, min(3600, $this->ttl));
        $cleanScope = $scope !== null ? trim($scope) : '';
        $salt = bin2hex(random_bytes(12)) . '?expires=' . $expires . ($cleanScope !== '' ? '&s=1' : '');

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

    public function verify(string $payloadBase64, ?string $expectedScope = null): bool
    {
        if (!$this->hasValidSecret) {
            return false;
        }

        $decoded = $this->decodePayload($payloadBase64);
        if ($decoded === null) {
            return false;
        }

        $now = $this->nowTimestamp();
        $expiresAt = $this->extractExpiresTimestamp($decoded['salt']);
        if ($expiresAt === null || $expiresAt < $now) {
            return false;
        }

        $isScoped = str_contains($decoded['salt'], '&s=1');
        $cleanScope = $expectedScope !== null ? trim($expectedScope) : '';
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
     * @return array{algorithm: string, challenge: string, number: int, salt: string, signature: string}|null
     */
    private function decodePayload(string $payloadBase64): ?array
    {
        $clean = trim($payloadBase64);
        if ($clean === '' || strlen($clean) > 4096) {
            return null;
        }

        $json = base64_decode($clean, true);
        if ($json === false) {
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
            || preg_match('/^[a-zA-Z0-9?=&._:-]{1,128}\z/', $salt) !== 1
            || !is_int($number)
            || $number < 0
            || $number > 1_000_000
        ) {
            return null;
        }

        return [
            'algorithm' => $algorithm,
            'challenge' => $challenge,
            'number' => $number,
            'salt' => $salt,
            'signature' => $signature,
        ];
    }

    private function extractExpiresTimestamp(string $salt): ?int
    {
        $parts = explode('?expires=', $salt, 2);
        if (count($parts) !== 2) {
            return null;
        }

        $expiresRaw = explode('&', $parts[1], 2)[0];
        if ($expiresRaw === '' || strlen($expiresRaw) > 12 || !ctype_digit($expiresRaw)) {
            return null;
        }

        return (int) $expiresRaw;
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
                $lock = $this->lockFactory->createLock(self::LOCK_PREFIX . $sigHash, 5.0);
                if (!$lock->acquire(true)) {
                    return false;
                }
                $lockAcquired = true;
            }

            $key = self::CACHE_PREFIX . $sigHash;
            $item = $this->cachePool->getItem($key);
            if ($item->isHit()) {
                return false;
            }

            // Keep replay marker until expiration + 60s skew buffer, capped at 2 hours to prevent unbounded cache TTLs.
            $cacheTtl = min(7200, max(60, $expiresAt - $now + 60));
            $item->set(true);
            $item->expiresAfter($cacheTtl);

            return $this->cachePool->save($item);
        } catch (\Throwable $e) {
            $this->logger?->warning('ALTCHA replay protection storage failed; rejecting challenge.', [
                'error' => $e->getMessage(),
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
