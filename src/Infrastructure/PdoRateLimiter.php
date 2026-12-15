<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\RateLimiterInterface;

final class PdoRateLimiter implements RateLimiterInterface
{
    public function __construct(private readonly \PDO $pdo)
    {
    }

    public function hit(string $key, int $maxAttempts, int $windowSeconds): bool
    {
        $key = substr(hash('sha256', $key), 0, 64);
        $now = time();
        $this->pdo->beginTransaction();
        try {
            $s = $this->pdo->prepare('SELECT hits, reset_at FROM rate_limits WHERE k=?');
            $s->execute([$key]);
            $row = $s->fetch(\PDO::FETCH_ASSOC);
            if (!$row || (int) $row['reset_at'] <= $now) {
                $this->pdo->prepare('DELETE FROM rate_limits WHERE k=?')->execute([$key]);
                $this->pdo->prepare('INSERT INTO rate_limits (k, hits, reset_at) VALUES (?,1,?)')->execute([$key, $now + $windowSeconds]);
                $allowed = true;
            } elseif ((int) $row['hits'] >= $maxAttempts) {
                $allowed = false;
            } else {
                $this->pdo->prepare('UPDATE rate_limits SET hits = hits + 1 WHERE k=?')->execute([$key]);
                $allowed = true;
            }
            $this->pdo->commit();
            return $allowed;
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }

    public function clear(string $key): void
    {
        $this->pdo->prepare('DELETE FROM rate_limits WHERE k=?')->execute([substr(hash('sha256', $key), 0, 64)]);
    }
}
