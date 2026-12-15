<?php
declare(strict_types=1);

namespace PoShen\Login\Enum;

enum MfaMethod: string
{
    case EmailOtp = 'email';
    case SmsOtp = 'sms';
    case Totp = 'totp';
    case BackupCode = 'backup';

    /** 需要伺服器端寄送驗證碼的方式 */
    public function isDelivered(): bool
    {
        return $this === self::EmailOtp || $this === self::SmsOtp;
    }
}
