<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

interface AuditLoggerInterface
{
    /** @param array<string,scalar|null> $context */
    public function log(string $event, ?int $userId, array $context = []): void;
}
