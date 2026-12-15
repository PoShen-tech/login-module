<?php
declare(strict_types=1);

namespace PoShen\Login;

/**
 * 以巢狀陣列保存設定，用 "a.b.c" 取值。必填：secret_key（base64 的 32 位元組）。
 */
final class Config
{
    private const array DEFAULTS = [
        'app_name' => 'MyApp',
        'secret_key' => '',
        // 啟用的登入方式
        'methods' => ['password' => true, 'google' => false, 'apple' => false],
        'google' => ['client_id' => '', 'client_secret' => '', 'redirect_uri' => ''],
        'apple' => ['client_id' => '', 'team_id' => '', 'key_id' => '', 'private_key' => '', 'redirect_uri' => ''],
        'password' => ['min_length' => 10, 'require_verified_email' => true],
        // 驗證後導流：by_method 可為各登入方式指定目的地；return_to 通過白名單才採用
        'redirect' => [
            'default' => '/',
            'by_method' => [],
            'allowed_hosts' => [],
            'allow_return_to' => true,
        ],
        'mfa' => [
            'required' => false,         // 站方是否強制每位使用者設定 MFA
            'apply_to_oauth' => false,   // 第三方登入後是否仍需 MFA
            'otp_length' => 6,
            'otp_ttl' => 300,
            'otp_max_attempts' => 5,
            'otp_resend_cooldown' => 60,
            'trusted_device_days' => 30,
            'issuer' => null,            // TOTP 顯示名稱，預設 app_name
        ],
        'rate_limit' => [
            'login_max' => 5, 'login_window' => 900,
            'mfa_max' => 8, 'mfa_window' => 600,
            'mail_max' => 5, 'mail_window' => 3600,
        ],
        // 郵件中的連結（需為完整 URL，權杖以 ?token= 附加）
        'urls' => ['verify_email' => '', 'reset_password' => ''],
        'token_ttl' => ['verify_email' => 86400, 'reset_password' => 3600],
    ];

    /** @var array<string,mixed> */
    private array $data;

    /** @param array<string,mixed> $overrides */
    public function __construct(array $overrides = [])
    {
        $this->data = self::merge(self::DEFAULTS, $overrides);
        $key = base64_decode((string) $this->data['secret_key'], true);
        if ($key === false || strlen($key) !== 32) {
            throw new \InvalidArgumentException('secret_key 必須是 32 位元組的 base64 字串（例如 base64_encode(random_bytes(32))）');
        }
    }

    public function get(string $path, mixed $default = null): mixed
    {
        $node = $this->data;
        foreach (explode('.', $path) as $segment) {
            if (!is_array($node) || !array_key_exists($segment, $node)) {
                return $default;
            }
            $node = $node[$segment];
        }
        return $node;
    }

    public function secretKey(): string
    {
        return base64_decode((string) $this->data['secret_key'], true);
    }

    /**
     * @param array<string,mixed> $base
     * @param array<string,mixed> $over
     * @return array<string,mixed>
     */
    private static function merge(array $base, array $over): array
    {
        foreach ($over as $k => $v) {
            if (is_array($v) && isset($base[$k]) && is_array($base[$k]) && !array_is_list($v)) {
                $base[$k] = self::merge($base[$k], $v);
            } else {
                $base[$k] = $v;
            }
        }
        return $base;
    }
}
