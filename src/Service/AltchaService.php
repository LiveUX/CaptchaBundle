<?php

declare(strict_types=1);

namespace LiveUX\CaptchaBundle\Service;

use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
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
    ) {
        $cleanSecret = trim($secret);
        $this->hasValidSecret = $cleanSecret !== '';
        $this->derivedHmacKey = $this->hasValidSecret
            ? hash('sha256', $hmacNamespace . '|' . $cleanSecret)
            : '';
    }

    /**
     * @return array{algorithm: string, challenge: string, maxnumber: int, salt: string, signature: string}
     */
    public function createChallenge(int $maxNumber = 20000): array
    {
        if (!$this->hasValidSecret) {
            throw new \LogicException('LiveUX CaptchaBundle requires a non-empty secret (APP_SECRET / kernel.secret) to sign ALTCHA challenges.');
        }

        $safeMax = max(5000, min(200000, $maxNumber));
        $secretNumber = random_int(100, $safeMax);
        $expires = $this->nowTimestamp() + max(60, $this->ttl);
        $salt = bin2hex(random_bytes(12)) . '?expires=' . $expires;

        $challenge = hash('sha256', $salt . $secretNumber);
        $signature = hash_hmac('sha256', $challenge, $this->derivedHmacKey);

        return [
            'algorithm' => 'SHA-256',
            'challenge' => $challenge,
            'maxnumber' => $safeMax,
            'salt' => $salt,
            'signature' => $signature,
        ];
    }

    public function verify(string $payloadBase64): bool
    {
        if (!$this->hasValidSecret) {
            return false;
        }

        $decoded = $this->decodePayload($payloadBase64);
        if ($decoded === null) {
            return false;
        }

        if (!$this->isNotExpired($decoded['salt'])) {
            return false;
        }

        $expectedSignature = hash_hmac('sha256', $decoded['challenge'], $this->derivedHmacKey);
        if (!hash_equals($expectedSignature, $decoded['signature'])) {
            return false;
        }

        $computedChallenge = hash('sha256', $decoded['salt'] . $decoded['number']);
        if (!hash_equals($decoded['challenge'], $computedChallenge)) {
            return false;
        }

        return $this->consumeSingleUseSignature($decoded['signature']);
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
            || strlen($challenge) !== 64
            || !ctype_xdigit($challenge)
            || strlen($signature) !== 64
            || !ctype_xdigit($signature)
            || $salt === ''
            || strlen($salt) > 128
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

    private function isNotExpired(string $salt): bool
    {
        $parts = explode('?expires=', $salt, 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return false;
        }

        return (int) $parts[1] >= $this->nowTimestamp();
    }

    private function nowTimestamp(): int
    {
        return $this->clock !== null ? $this->clock->now()->getTimestamp() : time();
    }

    private function consumeSingleUseSignature(string $signature): bool
    {
        $sigHash = hash('sha256', $signature);
        $lock = $this->lockFactory?->createLock(self::LOCK_PREFIX . $sigHash, 5.0);

        if ($lock !== null && !$lock->acquire(true)) {
            return false;
        }

        try {
            $key = self::CACHE_PREFIX . $sigHash;
            $item = $this->cachePool->getItem($key);
            if ($item->isHit()) {
                return false;
            }

            $item->set(true);
            $item->expiresAfter(max(60, $this->ttl) + 60);

            return $this->cachePool->save($item);
        } finally {
            $lock?->release();
        }
    }
}
