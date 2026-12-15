<?php
declare(strict_types=1);

namespace PoShen\Login\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use PoShen\Login\Config;
use PoShen\Login\Enum\LoginMethod;
use PoShen\Login\Support\RedirectGuard;

final class RedirectGuardTest extends TestCase
{
    private function guard(): RedirectGuard
    {
        return new RedirectGuard(new Config([
            'secret_key' => base64_encode(str_repeat('k', 32)),
            'redirect' => ['default' => '/home', 'by_method' => ['apple' => '/apple'], 'allowed_hosts' => ['app.example.com']],
        ]));
    }

    /** @return array<string,array{string,bool}> */
    public static function urls(): array
    {
        return [
            'relative' => ['/dashboard?x=1', true],
            'allowed https host' => ['https://app.example.com/a', true],
            'other host' => ['https://evil.com/', false],
            'http not allowed' => ['http://app.example.com/', false],
            'protocol-relative' => ['//evil.com', false],
            'backslash trick' => ['/\\evil.com', false],
            'userinfo trick' => ['https://app.example.com@evil.com/', false],
            'javascript' => ['javascript:alert(1)', false],
            'newline' => ["/a\r\nSet-Cookie: x=1", false],
            'empty' => ['', false],
        ];
    }

    #[DataProvider('urls')]
    public function testIsSafe(string $url, bool $expected): void
    {
        self::assertSame($expected, $this->guard()->isSafe($url));
    }

    public function testResolveFallbacks(): void
    {
        $g = $this->guard();
        self::assertSame('/dashboard', $g->resolve('/dashboard', LoginMethod::Password));
        self::assertSame('/home', $g->resolve('https://evil.com', LoginMethod::Password));
        self::assertSame('/apple', $g->resolve(null, LoginMethod::Apple));
    }
}
