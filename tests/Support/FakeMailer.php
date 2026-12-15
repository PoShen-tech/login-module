<?php
declare(strict_types=1);

namespace PoShen\Login\Tests\Support;

use PoShen\Login\Contract\MailerInterface;

final class FakeMailer implements MailerInterface
{
    /** @var list<array{to:string,subject:string,body:string}> */
    public array $sent = [];

    public function send(string $to, string $subject, string $textBody): void
    {
        $this->sent[] = ['to' => $to, 'subject' => $subject, 'body' => $textBody];
    }

    public function lastToken(): string
    {
        preg_match('/token=([0-9a-f]+)/', (string) end($this->sent)['body'], $m);
        return $m[1];
    }

    public function lastCode(): string
    {
        preg_match('/：(\d+)/', (string) end($this->sent)['body'], $m);
        return $m[1];
    }
}
