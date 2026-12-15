<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\AuditLoggerInterface;

final class ErrorLogAuditLogger implements AuditLoggerInterface
{
    public function log(string $event, ?int $userId, array $context = []): void
    {
        error_log('[login-audit] ' . json_encode(['event' => $event, 'user_id' => $userId] + $context, JSON_UNESCAPED_UNICODE));
    }
}
