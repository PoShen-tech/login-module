<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

interface MailerInterface
{
    public function send(string $to, string $subject, string $textBody): void;
}
