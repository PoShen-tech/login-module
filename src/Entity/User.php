<?php
declare(strict_types=1);

namespace PoShen\Login\Entity;

use PoShen\Login\Enum\MfaMethod;

final class User
{
    /**
     * @param list<string> $backupCodeHashes
     */
    public function __construct(
        public ?int $id,
        public string $email,
        public ?int $emailVerifiedAt = null,
        public ?string $passwordHash = null,
        public ?string $name = null,
        public ?string $phone = null,
        public bool $phoneVerified = false,
        public ?string $totpSecretEnc = null,
        public bool $totpEnabled = false,
        public int $totpLastStep = 0,
        public bool $emailOtpEnabled = false,
        public bool $smsOtpEnabled = false,
        public array $backupCodeHashes = [],
        public int $createdAt = 0,
        public ?int $lastLoginAt = null,
    ) {
    }

    public function isEmailVerified(): bool
    {
        return $this->emailVerifiedAt !== null;
    }

    /**
     * 使用者已啟用的 MFA 方式（備用碼只在至少有一種其他方式時才算）。
     *
     * @return list<MfaMethod>
     */
    public function mfaMethods(): array
    {
        $methods = [];
        if ($this->totpEnabled) {
            $methods[] = MfaMethod::Totp;
        }
        if ($this->emailOtpEnabled && $this->isEmailVerified()) {
            $methods[] = MfaMethod::EmailOtp;
        }
        if ($this->smsOtpEnabled && $this->phoneVerified && $this->phone !== null) {
            $methods[] = MfaMethod::SmsOtp;
        }
        if ($methods !== [] && $this->backupCodeHashes !== []) {
            $methods[] = MfaMethod::BackupCode;
        }
        return $methods;
    }

    public function hasMfa(): bool
    {
        return $this->mfaMethods() !== [];
    }
}
