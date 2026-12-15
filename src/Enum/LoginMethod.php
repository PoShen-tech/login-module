<?php
declare(strict_types=1);

namespace PoShen\Login\Enum;

enum LoginMethod: string
{
    case Password = 'password';
    case Google = 'google';
    case Apple = 'apple';

    public function isOAuth(): bool
    {
        return $this !== self::Password;
    }
}
