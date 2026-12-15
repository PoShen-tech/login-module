<?php
declare(strict_types=1);

namespace PoShen\Login\Result;

use PoShen\Login\Entity\User;
use PoShen\Login\Enum\LoginStatus;
use PoShen\Login\Enum\MfaMethod;

final readonly class LoginResult
{
    /**
     * @param list<MfaMethod> $mfaMethods 狀態為 MfaRequired 時，使用者可選用的方式
     * @param ?string $trustedDeviceToken 勾選「記住此裝置」時，呼叫端須存成 cookie（HttpOnly、Secure）
     */
    public function __construct(
        public LoginStatus $status,
        public ?User $user = null,
        public ?string $redirectUrl = null,
        public array $mfaMethods = [],
        public ?string $trustedDeviceToken = null,
    ) {
    }

    public function isSuccess(): bool
    {
        return $this->status === LoginStatus::Success;
    }
}
