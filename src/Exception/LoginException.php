<?php
declare(strict_types=1);

namespace PoShen\Login\Exception;

/**
 * 所有可預期的登入錯誤。$errorCode 為穩定的機器可讀代碼，方便前端對應訊息。
 *
 * 代碼：invalid_credentials, rate_limited, email_not_verified, email_taken,
 * invalid_email, weak_password, invalid_token, provider_disabled, oauth_state_invalid,
 * oauth_failed, oauth_email_missing, account_link_denied, not_authenticated,
 * mfa_not_pending, mfa_expired, mfa_invalid_code, mfa_not_enrolled, invalid_phone
 */
final class LoginException extends \RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message = '', ?\Throwable $previous = null)
    {
        parent::__construct($message !== '' ? $message : $errorCode, 0, $previous);
    }
}
