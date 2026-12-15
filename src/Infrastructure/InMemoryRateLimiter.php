<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\RateLimiterInterface;

/** 僅供測試或單程序使用。 */
final class InMemoryRateLimiter implements RateLimiterInterface
{
    /** @var array<string,array{int,int}> */
    private array $hits = [];

    public function hit(string $key, int $maxAttempts, int $windowSeconds): bool
    {
        $now = time();
        if (!isset($this->hits[$key]) || $this->hits[$key][1] <= $now) {
            $this->hits[$key] = [0, $now + $windowSeconds];
        }
        if ($this->hits[$key][0] >= $maxAttempts) {
            return false;
        }
        $this->hits[$key][0]++;
        return true;
    }

    public function clear(string $key): void
    {
        unset($this->hits[$key]);
    }
}
