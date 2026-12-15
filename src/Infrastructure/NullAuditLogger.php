<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\AuditLoggerInterface;

final class NullAuditLogger implements AuditLoggerInterface
{
    public function log(string $event, ?int $userId, array $context = []): void
    {
    }
}
