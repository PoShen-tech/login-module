<?php
declare(strict_types=1);

namespace PoShen\Login\Tests\Support;

use PoShen\Login\Contract\SmsSenderInterface;

final class FakeSms implements SmsSenderInterface
{
    /** @var list<array{to:string,body:string}> */
    public array $sent = [];

    public function send(string $phoneE164, string $message): void
    {
        $this->sent[] = ['to' => $phoneE164, 'body' => $message];
    }

    public function lastCode(): string
    {
        preg_match('/：(\d+)/', (string) end($this->sent)['body'], $m);
        return $m[1];
    }
}
