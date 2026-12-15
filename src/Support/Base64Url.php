<?php
declare(strict_types=1);

namespace PoShen\Login\Support;

final class Base64Url
{
    public static function encode(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function decode(string $s): string
    {
        $r = base64_decode(strtr($s, '-_', '+/'), true);
        if ($r === false) {
            throw new \InvalidArgumentException('Invalid base64url');
        }
        return $r;
    }
}
