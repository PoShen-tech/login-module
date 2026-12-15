<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

interface SmsSenderInterface
{
    /** @param string $phoneE164 例如 +886912345678 */
    public function send(string $phoneE164, string $message): void;
}
