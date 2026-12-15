<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\SmsSenderInterface;

/** 開發用：把簡訊寫到檔案。切勿用於正式環境。 */
final class LogSmsSender implements SmsSenderInterface
{
    public function __construct(private readonly string $file)
    {
    }

    public function send(string $phoneE164, string $message): void
    {
        file_put_contents($this->file, sprintf("[%s] SMS to=%s\n%s\n\n", date('c'), $phoneE164, $message), FILE_APPEND | LOCK_EX);
    }
}
