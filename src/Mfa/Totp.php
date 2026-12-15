<?php
declare(strict_types=1);

namespace PoShen\Login\Mfa;

/** RFC 6238 TOTP（SHA-1、6 位數、30 秒），相容 Google Authenticator / Authy / 1Password。 */
final class Totp
{
    private const string ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public function __construct(private readonly int $digits = 6, private readonly int $period = 30)
    {
    }

    public function generateSecret(int $bytes = 20): string
    {
        return self::base32Encode(random_bytes($bytes));
    }

    public function uri(string $issuer, string $account, string $secret): string
    {
        return sprintf(
            'otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
            rawurlencode($issuer . ':' . $account),
            $secret,
            rawurlencode($issuer),
            $this->digits,
            $this->period,
        );
    }

    public function code(string $secret, int $step): string
    {
        $hash = hash_hmac('sha1', pack('J', $step), self::base32Decode($secret), true);
        $o = ord($hash[19]) & 0x0f;
        $bin = ((ord($hash[$o]) & 0x7f) << 24) | (ord($hash[$o + 1]) << 16) | (ord($hash[$o + 2]) << 8) | ord($hash[$o + 3]);
        return str_pad((string) ($bin % (10 ** $this->digits)), $this->digits, '0', STR_PAD_LEFT);
    }

    public function currentStep(?int $time = null): int
    {
        return intdiv($time ?? time(), $this->period);
    }

    /**
     * 驗證並回傳符合的時間步（供防重放用），不符合回傳 null。容許前後各 $window 步的時鐘誤差。
     */
    public function verify(string $secret, string $code, int $lastUsedStep = 0, int $window = 1, ?int $time = null): ?int
    {
        $code = preg_replace('/\s+/', '', $code) ?? '';
        if (!preg_match('/^\d{' . $this->digits . '}$/', $code)) {
            return null;
        }
        $now = $this->currentStep($time);
        $matched = null;
        for ($i = -$window; $i <= $window; $i++) {
            $step = $now + $i;
            if (hash_equals($this->code($secret, $step), $code) && $step > $lastUsedStep) {
                $matched = $step;
            }
        }
        return $matched;
    }

    public static function base32Encode(string $bin): string
    {
        $bits = '';
        foreach (str_split($bin) as $c) {
            $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::ALPHABET[bindec(str_pad($chunk, 5, '0'))];
        }
        return $out;
    }

    public static function base32Decode(string $s): string
    {
        $bits = '';
        foreach (str_split(strtoupper(rtrim($s, '='))) as $c) {
            $p = strpos(self::ALPHABET, $c);
            if ($p === false) {
                throw new \InvalidArgumentException('Invalid base32');
            }
            $bits .= str_pad(decbin($p), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr((int) bindec($byte));
            }
        }
        return $out;
    }
}
