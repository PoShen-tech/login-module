<?php
declare(strict_types=1);

namespace PoShen\Login\Enum;

enum LoginStatus: string
{
    /** 已完成登入，可導向 redirectUrl */
    case Success = 'success';
    /** 第一階段通過，仍須二次驗證 */
    case MfaRequired = 'mfa_required';
    /** 已登入，但站方強制 MFA 而使用者尚未設定 */
    case MfaSetupRequired = 'mfa_setup_required';
}
