<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\MailerInterface;

/** 開發用：把信件內容寫到檔案，方便取得驗證連結與 OTP。切勿用於正式環境。 */
final class LogMailer implements MailerInterface
{
    public function __construct(private readonly string $file)
    {
    }

    public function send(string $to, string $subject, string $textBody): void
    {
        file_put_contents($this->file, sprintf("[%s] MAIL to=%s subject=%s\n%s\n\n", date('c'), $to, $subject, $textBody), FILE_APPEND | LOCK_EX);
    }
}
