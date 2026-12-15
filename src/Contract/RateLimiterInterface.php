<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

interface RateLimiterInterface
{
    /** 記一次嘗試；未超過上限回傳 true，超過回傳 false */
    public function hit(string $key, int $maxAttempts, int $windowSeconds): bool;

    public function clear(string $key): void;
}
