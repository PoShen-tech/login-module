<?php
declare(strict_types=1);

namespace PoShen\Login\Support;

/** AES-256-GCM 加解密（保護資料庫中的 TOTP 密鑰）與 HMAC 輔助。 */
final class Crypto
{
    public function __construct(private readonly string $key)
    {
    }

    public function encrypt(string $plain): string
    {
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) {
            throw new \RuntimeException('encrypt failed');
        }
        return Base64Url::encode($iv . $tag . $cipher);
    }

    public function decrypt(string $blob): string
    {
        $raw = Base64Url::decode($blob);
        $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
        if ($plain === false) {
            throw new \RuntimeException('decrypt failed');
        }
        return $plain;
    }

    /** 權杖/驗證碼的伺服器端雜湊（含金鑰，資料庫外洩也無法離線比對） */
    public function hash(string $purpose, string $value): string
    {
        return hash_hmac('sha256', $purpose . "\0" . $value, $this->key);
    }
}
