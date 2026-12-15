<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\MailerInterface;

/** 以 PHP mail() 寄信；正式環境建議自行實作 MailerInterface 接 SMTP / SendGrid / SES。 */
final class NativeMailer implements MailerInterface
{
    public function __construct(private readonly string $from)
    {
    }

    public function send(string $to, string $subject, string $textBody): void
    {
        if (preg_match('/[\r\n]/', $to . $subject . $this->from)) {
            throw new \InvalidArgumentException('Header injection attempt');
        }
        $headers = "From: {$this->from}\r\nContent-Type: text/plain; charset=UTF-8\r\nMIME-Version: 1.0";
        mail($to, '=?UTF-8?B?' . base64_encode($subject) . '?=', $textBody, $headers);
    }
}
