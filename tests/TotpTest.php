<?php
declare(strict_types=1);

namespace PoShen\Login\Tests;

use PHPUnit\Framework\TestCase;
use PoShen\Login\Mfa\Totp;

final class TotpTest extends TestCase
{
    public function testRfc6238Vector(): void
    {
        // RFC 6238 附錄 B：SHA-1，時間 59 秒 → 8 位數 94287082，末 6 位 287082
        $secret = Totp::base32Encode('12345678901234567890');
        $t = new Totp();
        self::assertSame('287082', $t->code($secret, $t->currentStep(59)));
        self::assertSame('081804', $t->code($secret, $t->currentStep(1111111109)));
    }

    public function testVerifyWindowAndReplay(): void
    {
        $t = new Totp();
        $secret = $t->generateSecret();
        $now = 1_700_000_000;
        $step = $t->currentStep($now);
        self::assertSame($step, $t->verify($secret, $t->code($secret, $step), 0, 1, $now));
        self::assertSame($step - 1, $t->verify($secret, $t->code($secret, $step - 1), 0, 1, $now));
        self::assertNull($t->verify($secret, $t->code($secret, $step - 2), 0, 1, $now), '超出視窗');
        self::assertNull($t->verify($secret, $t->code($secret, $step), $step, 1, $now), '重放');
        self::assertNull($t->verify($secret, 'abcdef', 0, 1, $now));
    }

    public function testBase32RoundTrip(): void
    {
        $bin = random_bytes(20);
        self::assertSame($bin, Totp::base32Decode(Totp::base32Encode($bin)));
    }
}
