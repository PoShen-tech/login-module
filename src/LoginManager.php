<?php
declare(strict_types=1);

namespace PoShen\Login;

use PoShen\Login\Contract\AuditLoggerInterface;
use PoShen\Login\Contract\MailerInterface;
use PoShen\Login\Contract\OAuthProviderInterface;
use PoShen\Login\Contract\RateLimiterInterface;
use PoShen\Login\Contract\SessionInterface;
use PoShen\Login\Contract\SmsSenderInterface;
use PoShen\Login\Contract\UserRepositoryInterface;
use PoShen\Login\Entity\User;
use PoShen\Login\Enum\LoginMethod;
use PoShen\Login\Enum\LoginStatus;
use PoShen\Login\Enum\MfaMethod;
use PoShen\Login\Exception\LoginException;
use PoShen\Login\Infrastructure\InMemoryRateLimiter;
use PoShen\Login\Infrastructure\NullAuditLogger;
use PoShen\Login\Mfa\Totp;
use PoShen\Login\Result\LoginResult;
use PoShen\Login\Support\Base64Url;
use PoShen\Login\Support\Crypto;
use PoShen\Login\Support\RedirectGuard;

/**
 * 登入模組的單一入口：註冊、密碼 / Google / Apple 登入、Email・簡訊 OTP、TOTP、備用碼、導流。
 * 本類別不碰 $_GET/$_POST/header()/cookie，由呼叫端（框架或範例頁）負責 HTTP 層。
 */
final class LoginManager
{
    private const int PENDING_TTL = 600;
    private const int OAUTH_TTL = 600;

    private readonly Crypto $crypto;
    private readonly RedirectGuard $redirects;
    private readonly RateLimiterInterface $limiter;
    private readonly AuditLoggerInterface $audit;
    private readonly Totp $totp;
    private ?string $dummyHash = null;

    /**
     * @param array<string,OAuthProviderInterface> $providers 以 LoginMethod 的 value 為鍵，例如 ['google' => ...]
     */
    public function __construct(
        private readonly Config $config,
        private readonly UserRepositoryInterface $users,
        private readonly SessionInterface $session,
        private readonly MailerInterface $mailer,
        private readonly ?SmsSenderInterface $sms = null,
        ?RateLimiterInterface $limiter = null,
        ?AuditLoggerInterface $audit = null,
        private readonly array $providers = [],
    ) {
        $this->crypto = new Crypto($config->secretKey());
        $this->redirects = new RedirectGuard($config);
        $this->limiter = $limiter ?? new InMemoryRateLimiter();
        $this->audit = $audit ?? new NullAuditLogger();
        $this->totp = new Totp();
    }

    // ───────────────────────── 可用登入方式 ─────────────────────────

    /** 站方啟用、且（第三方）已設定 provider 的登入方式，供登入頁顯示按鈕。 */
    public function enabledMethods(): array
    {
        $out = [];
        foreach (LoginMethod::cases() as $m) {
            if (!$this->config->get('methods.' . $m->value, false)) {
                continue;
            }
            if ($m->isOAuth() && !isset($this->providers[$m->value])) {
                continue;
            }
            $out[] = $m;
        }
        return $out;
    }

    // ───────────────────────── 註冊 / Email 驗證 / 重設密碼 ─────────────────────────

    public function register(string $email, string $password, ?string $name = null, string $ip = ''): User
    {
        $this->assertMethodEnabled(LoginMethod::Password);
        $email = $this->normalizeEmail($email);
        $this->assertPasswordPolicy($password, $email);
        $this->throttle('register:' . $ip, 10, 3600);

        if ($this->users->findByEmail($email) !== null) {
            throw new LoginException('email_taken', '此 Email 已被註冊');
        }
        try {
            $user = $this->users->insert(new User(null, $email, null, $this->hashPassword($password), $name, createdAt: time()));
        } catch (\RuntimeException $e) {
            throw new LoginException('email_taken', '此 Email 已被註冊', $e);
        }
        $this->audit->log('register', $user->id, ['ip' => $ip]);
        $this->sendVerificationEmail($user);
        return $user;
    }

    public function resendVerification(string $email): void
    {
        $user = $this->users->findByEmail($this->normalizeEmail($email));
        // 不論帳號是否存在都靜默成功，避免帳號探測
        if ($user !== null && !$user->isEmailVerified() && $user->passwordHash !== null) {
            $this->sendVerificationEmail($user);
        }
    }

    public function verifyEmail(string $token): User
    {
        $id = $this->users->consumeToken('verify_email', $this->crypto->hash('verify_email', $token));
        $user = $id !== null ? $this->users->findById($id) : null;
        if ($user === null) {
            throw new LoginException('invalid_token', '驗證連結無效或已過期');
        }
        $user->emailVerifiedAt ??= time();
        $this->users->update($user);
        $this->audit->log('email_verified', $user->id);
        return $user;
    }

    public function requestPasswordReset(string $email, string $ip = ''): void
    {
        $this->throttle('reset:' . $ip, (int) $this->config->get('rate_limit.mail_max'), (int) $this->config->get('rate_limit.mail_window'));
        $user = $this->users->findByEmail($this->normalizeEmail($email));
        if ($user === null) {
            return; // 靜默，避免帳號探測
        }
        $token = $this->issueToken($user, 'reset_password');
        $this->mailer->send($user->email, '重設您的 ' . $this->appName() . ' 密碼', "請於 1 小時內開啟下方連結重設密碼：\n" . $this->link('reset_password', $token) . "\n\n若非本人操作，請忽略此信。");
        $this->audit->log('reset_requested', $user->id, ['ip' => $ip]);
    }

    public function resetPassword(string $token, string $newPassword): void
    {
        $id = $this->users->consumeToken('reset_password', $this->crypto->hash('reset_password', $token));
        $user = $id !== null ? $this->users->findById($id) : null;
        if ($user === null) {
            throw new LoginException('invalid_token', '重設連結無效或已過期');
        }
        $this->assertPasswordPolicy($newPassword, $user->email);
        $user->passwordHash = $this->hashPassword($newPassword);
        // 能收到重設信，代表擁有該信箱
        $user->emailVerifiedAt ??= time();
        $this->users->update($user);
        $this->users->clearTrustedDevices((int) $user->id);
        $this->audit->log('password_reset', $user->id);
    }

    // ───────────────────────── 第一階段：密碼登入 ─────────────────────────

    public function loginWithPassword(string $email, string $password, ?string $returnTo = null, string $ip = '', ?string $trustedDeviceToken = null): LoginResult
    {
        $this->assertMethodEnabled(LoginMethod::Password);
        $email = strtolower(trim($email));
        $max = (int) $this->config->get('rate_limit.login_max');
        $win = (int) $this->config->get('rate_limit.login_window');
        if (!$this->limiter->hit('login:email:' . $email, $max, $win) || !$this->limiter->hit('login:ip:' . $ip, $max * 4, $win)) {
            $this->audit->log('login_throttled', null, ['ip' => $ip]);
            throw new LoginException('rate_limited', '嘗試次數過多，請稍後再試');
        }

        $user = $this->users->findByEmail($email);
        $hash = $user?->passwordHash ?? $this->dummyHash();
        $ok = password_verify($password, $hash) && $user !== null && $user->passwordHash !== null;
        if (!$ok) {
            $this->audit->log('login_failed', $user?->id, ['ip' => $ip]);
            throw new LoginException('invalid_credentials', 'Email 或密碼錯誤');
        }
        if (password_needs_rehash($user->passwordHash, $this->passwordAlgo())) {
            $user->passwordHash = $this->hashPassword($password);
            $this->users->update($user);
        }
        if ($this->config->get('password.require_verified_email', true) && !$user->isEmailVerified()) {
            throw new LoginException('email_not_verified', '請先完成 Email 驗證');
        }
        $this->limiter->clear('login:email:' . $email);

        // 二次驗證：已啟用 MFA 且此裝置不在信任名單
        if ($user->hasMfa()) {
            $trusted = $trustedDeviceToken !== null
                && $this->users->isTrustedDevice((int) $user->id, $this->crypto->hash('trusted', $trustedDeviceToken));
            if (!$trusted) {
                $this->session->set('auth.pending', [
                    'user_id' => $user->id,
                    'return_to' => $returnTo,
                    'method' => LoginMethod::Password->value,
                    'expires' => time() + self::PENDING_TTL,
                ]);
                $this->session->remove('mfa.otp');
                $this->audit->log('mfa_required', $user->id, ['ip' => $ip]);
                return new LoginResult(LoginStatus::MfaRequired, $user, null, $user->mfaMethods());
            }
        }
        return $this->finalize($user, LoginMethod::Password, $returnTo, $ip);
    }

    // ───────────────────────── 第一階段：Google / Apple ─────────────────────────

    /** 產生要導去第三方的授權網址（呼叫端負責 302 轉址）。 */
    public function beginOAuth(LoginMethod $method, ?string $returnTo = null): string
    {
        $provider = $this->provider($method);
        $state = bin2hex(random_bytes(24));
        $nonce = bin2hex(random_bytes(24));
        $verifier = $provider->usesPkce() ? Base64Url::encode(random_bytes(48)) : null;
        $this->session->set('oauth.state', [
            'method' => $method->value,
            'state' => $state,
            'nonce' => $nonce,
            'verifier' => $verifier,
            'return_to' => $this->redirects->isSafe($returnTo) ? $returnTo : null,
            'expires' => time() + self::OAUTH_TTL,
        ]);
        $challenge = $verifier !== null ? Base64Url::encode(hash('sha256', $verifier, true)) : null;
        return $provider->authorizationUrl($state, $nonce, $challenge);
    }

    /**
     * 處理第三方回呼。$params 為合併後的 GET/POST 參數（code、state、error、user…）。
     * 依站方設定（mfa.apply_to_oauth，預設 false）決定第三方登入後是否仍要 MFA。
     */
    public function handleOAuthCallback(LoginMethod $method, array $params, string $ip = ''): LoginResult
    {
        $provider = $this->provider($method);
        $saved = $this->session->get('oauth.state');
        $this->session->remove('oauth.state');

        if (!is_array($saved) || ($saved['method'] ?? '') !== $method->value || ($saved['expires'] ?? 0) < time()
            || !isset($params['state']) || !is_string($params['state']) || !hash_equals((string) $saved['state'], $params['state'])) {
            throw new LoginException('oauth_state_invalid', '登入請求已失效，請重新操作');
        }
        if (isset($params['error']) || !isset($params['code']) || !is_string($params['code'])) {
            $this->audit->log('oauth_denied', null, ['method' => $method->value, 'ip' => $ip]);
            throw new LoginException('oauth_failed', '第三方登入已取消或失敗');
        }

        $claims = $provider->fetchClaims($params['code'], (string) $saved['nonce'], $saved['verifier'], $params);
        $user = $this->resolveOAuthUser($method, $claims);

        if ($this->config->get('mfa.apply_to_oauth', false) && $user->hasMfa()) {
            $this->session->set('auth.pending', [
                'user_id' => $user->id,
                'return_to' => $saved['return_to'],
                'method' => $method->value,
                'expires' => time() + self::PENDING_TTL,
            ]);
            $this->session->remove('mfa.otp');
            return new LoginResult(LoginStatus::MfaRequired, $user, null, $user->mfaMethods());
        }
        return $this->finalize($user, $method, $saved['return_to'], $ip);
    }

    // ───────────────────────── 第二階段：MFA ─────────────────────────

    /** 寄出 Email / 簡訊驗證碼（TOTP、備用碼不需寄送）。 */
    public function sendLoginMfaCode(MfaMethod $method): void
    {
        [$user] = $this->pendingUser();
        if (!$method->isDelivered() || !in_array($method, $user->mfaMethods(), true)) {
            throw new LoginException('mfa_not_enrolled', '未啟用此驗證方式');
        }
        $this->deliverOtp($user, $method, 'login', $method === MfaMethod::SmsOtp ? (string) $user->phone : $user->email);
    }

    public function verifyLoginMfa(MfaMethod $method, string $code, bool $rememberDevice = false, string $ip = ''): LoginResult
    {
        [$user, $pending] = $this->pendingUser();
        $uid = (int) $user->id;
        if (!in_array($method, $user->mfaMethods(), true)) {
            throw new LoginException('mfa_not_enrolled', '未啟用此驗證方式');
        }
        $this->throttle('mfa:' . $uid, (int) $this->config->get('rate_limit.mfa_max'), (int) $this->config->get('rate_limit.mfa_window'));

        $ok = match ($method) {
            MfaMethod::Totp => $this->checkTotp($user, $code),
            MfaMethod::BackupCode => $this->consumeBackupCode($user, $code),
            MfaMethod::EmailOtp, MfaMethod::SmsOtp => $this->checkOtp($user, $method, 'login', $code),
        };
        if (!$ok) {
            $this->audit->log('mfa_failed', $uid, ['method' => $method->value, 'ip' => $ip]);
            throw new LoginException('mfa_invalid_code', '驗證碼錯誤或已過期');
        }
        $this->limiter->clear('mfa:' . $uid);
        $this->audit->log('mfa_passed', $uid, ['method' => $method->value, 'ip' => $ip]);

        $deviceToken = null;
        if ($rememberDevice) {
            $deviceToken = bin2hex(random_bytes(32));
            $days = (int) $this->config->get('mfa.trusted_device_days');
            $this->users->addTrustedDevice($uid, $this->crypto->hash('trusted', $deviceToken), time() + $days * 86400);
        }
        $login = LoginMethod::from((string) $pending['method']);
        $result = $this->finalize($user, $login, $pending['return_to'], $ip);
        return new LoginResult($result->status, $result->user, $result->redirectUrl, [], $deviceToken);
    }

    /** 尚在等待 MFA 的使用者（供 MFA 頁面顯示可用方式）。 */
    public function pendingMfaUser(): ?User
    {
        try {
            return $this->pendingUser()[0];
        } catch (LoginException) {
            return null;
        }
    }

    // ───────────────────────── 已登入：狀態與 MFA 設定 ─────────────────────────

    public function currentUser(): ?User
    {
        $id = $this->session->get('auth.user_id');
        return is_int($id) ? $this->users->findById($id) : null;
    }

    public function isMfaSetupRequired(): bool
    {
        return (bool) $this->session->get('auth.mfa_setup_required', false);
    }

    public function logout(): void
    {
        $user = $this->currentUser();
        $this->session->destroy();
        $this->audit->log('logout', $user?->id);
    }

    /** @return array{secret:string, uri:string} 呼叫端以 uri 產生 QR Code；secret 供手動輸入 */
    public function beginTotpEnrollment(): array
    {
        $user = $this->requireUser();
        $secret = $this->totp->generateSecret();
        $this->session->set('mfa.enroll.totp', $this->crypto->encrypt($secret));
        return [
            'secret' => $secret,
            'uri' => $this->totp->uri((string) ($this->config->get('mfa.issuer') ?? $this->appName()), $user->email, $secret),
        ];
    }

    /** @return list<string> 一次性顯示的備用碼（僅於首次啟用任何 MFA 時產生） */
    public function confirmTotpEnrollment(string $code): array
    {
        $user = $this->requireUser();
        $enc = $this->session->get('mfa.enroll.totp');
        if (!is_string($enc)) {
            throw new LoginException('mfa_not_pending', '請先開始設定');
        }
        $this->throttle('mfa-enroll:' . $user->id, 10, 600);
        $secret = $this->crypto->decrypt($enc);
        $step = $this->totp->verify($secret, $code);
        if ($step === null) {
            throw new LoginException('mfa_invalid_code', '驗證碼錯誤');
        }
        $this->session->remove('mfa.enroll.totp');
        $user->totpSecretEnc = $this->crypto->encrypt($secret);
        $user->totpEnabled = true;
        $user->totpLastStep = $step;
        $codes = $this->ensureBackupCodes($user);
        $this->users->update($user);
        $this->audit->log('mfa_enabled', $user->id, ['method' => 'totp']);
        return $codes;
    }

    /** @return list<string> */
    public function enableEmailOtp(): array
    {
        $user = $this->requireUser();
        if (!$user->isEmailVerified()) {
            throw new LoginException('email_not_verified', '請先驗證 Email');
        }
        $user->emailOtpEnabled = true;
        $codes = $this->ensureBackupCodes($user);
        $this->users->update($user);
        $this->audit->log('mfa_enabled', $user->id, ['method' => 'email']);
        return $codes;
    }

    /** 送出簡訊以驗證手機號碼；成功後請呼叫 confirmSmsEnrollment()。 */
    public function beginSmsEnrollment(string $phoneE164): void
    {
        $user = $this->requireUser();
        $phone = preg_replace('/[\s-]/', '', $phoneE164) ?? '';
        if (!preg_match('/^\+[1-9]\d{7,14}$/', $phone)) {
            throw new LoginException('invalid_phone', '請輸入國際格式手機號碼，例如 +886912345678');
        }
        $this->deliverOtp($user, MfaMethod::SmsOtp, 'enroll_sms', $phone);
    }

    /** @return list<string> */
    public function confirmSmsEnrollment(string $code): array
    {
        $user = $this->requireUser();
        $this->throttle('mfa-enroll:' . $user->id, 10, 600);
        $phone = $this->session->get('mfa.otp')['target'] ?? null;
        if (!$this->checkOtp($user, MfaMethod::SmsOtp, 'enroll_sms', $code) || !is_string($phone)) {
            throw new LoginException('mfa_invalid_code', '驗證碼錯誤或已過期');
        }
        $this->session->remove('mfa.otp');
        $user->phone = $phone;
        $user->phoneVerified = true;
        $user->smsOtpEnabled = true;
        $codes = $this->ensureBackupCodes($user);
        $this->users->update($user);
        $this->audit->log('mfa_enabled', $user->id, ['method' => 'sms']);
        return $codes;
    }

    /**
     * 停用某種 MFA。敏感操作：呼叫端應先要求重新輸入密碼或再做一次 MFA。
     */
    public function disableMfa(MfaMethod $method): void
    {
        $user = $this->requireUser();
        match ($method) {
            MfaMethod::Totp => [$user->totpEnabled, $user->totpSecretEnc] = [false, null],
            MfaMethod::EmailOtp => $user->emailOtpEnabled = false,
            MfaMethod::SmsOtp => [$user->smsOtpEnabled, $user->phoneVerified] = [false, false],
            MfaMethod::BackupCode => throw new LoginException('mfa_not_enrolled', '備用碼隨其他 MFA 方式存在'),
        };
        if (!$user->totpEnabled && !$user->emailOtpEnabled && !$user->smsOtpEnabled) {
            $user->backupCodeHashes = [];
        }
        $this->users->update($user);
        $this->users->clearTrustedDevices((int) $user->id);
        $this->audit->log('mfa_disabled', $user->id, ['method' => $method->value]);
    }

    /** @return list<string> 新的備用碼（舊的全部作廢） */
    public function regenerateBackupCodes(): array
    {
        $user = $this->requireUser();
        if (!$user->hasMfa()) {
            throw new LoginException('mfa_not_enrolled', '請先啟用任一 MFA 方式');
        }
        $user->backupCodeHashes = [];
        $codes = $this->ensureBackupCodes($user);
        $this->users->update($user);
        return $codes;
    }

    // ───────────────────────── 內部 ─────────────────────────

    private function finalize(User $user, LoginMethod $method, ?string $returnTo, string $ip): LoginResult
    {
        $this->session->regenerate();
        $this->session->remove('auth.pending');
        $this->session->remove('mfa.otp');
        $this->session->set('auth.user_id', (int) $user->id);
        $this->session->set('auth.method', $method->value);
        $user->lastLoginAt = time();
        $this->users->update($user);
        $this->audit->log('login', $user->id, ['method' => $method->value, 'ip' => $ip]);

        $needSetup = $this->config->get('mfa.required', false) && !$user->hasMfa()
            && ($method === LoginMethod::Password || $this->config->get('mfa.apply_to_oauth', false));
        $this->session->set('auth.mfa_setup_required', $needSetup);

        return new LoginResult(
            $needSetup ? LoginStatus::MfaSetupRequired : LoginStatus::Success,
            $user,
            $this->redirects->resolve($returnTo, $method),
        );
    }

    private function resolveOAuthUser(LoginMethod $method, Provider\IdentityClaims $c): User
    {
        $provider = $method->value;
        $user = $this->users->findByIdentity($provider, $c->subject);
        if ($user !== null) {
            return $user;
        }
        if ($c->email === null) {
            throw new LoginException('oauth_email_missing', '第三方帳號未提供 Email，無法建立帳號');
        }
        $existing = $this->users->findByEmail($c->email);
        if ($existing === null) {
            $user = $this->users->insert(new User(null, $c->email, $c->emailVerified ? time() : null, null, $c->name, createdAt: time()));
            $this->users->linkIdentity((int) $user->id, $provider, $c->subject, $c->email);
            $this->audit->log('register', $user->id, ['method' => $provider]);
            return $user;
        }
        // 只有在第三方明確證明 Email 已驗證時才綁定到既有帳號
        if (!$c->emailVerified) {
            throw new LoginException('account_link_denied', '此 Email 已有帳號，但第三方未驗證該 Email，無法自動綁定。請先用原方式登入後再綁定。');
        }
        if (!$existing->isEmailVerified()) {
            // 本站帳號從未驗證信箱：可能是他人搶註冊。清除其密碼與信任裝置後再綁定，防止預先佔用攻擊。
            $existing->passwordHash = null;
            $existing->emailVerifiedAt = time();
            $this->users->update($existing);
            $this->users->clearTrustedDevices((int) $existing->id);
        }
        $this->users->linkIdentity((int) $existing->id, $provider, $c->subject, $c->email);
        $this->audit->log('identity_linked', $existing->id, ['method' => $provider]);
        return $existing;
    }

    private function deliverOtp(User $user, MfaMethod $method, string $purpose, string $target): void
    {
        $cur = $this->session->get('mfa.otp');
        $cooldown = (int) $this->config->get('mfa.otp_resend_cooldown');
        if (is_array($cur) && ($cur['purpose'] ?? '') === $purpose && ($cur['sent_at'] ?? 0) > time() - $cooldown) {
            throw new LoginException('rate_limited', "請稍候 {$cooldown} 秒後再重新寄送");
        }
        $this->throttle('otp-send:' . $user->id, (int) $this->config->get('rate_limit.mail_max'), (int) $this->config->get('rate_limit.mail_window'));

        $len = (int) $this->config->get('mfa.otp_length');
        $code = str_pad((string) random_int(0, 10 ** $len - 1), $len, '0', STR_PAD_LEFT);
        $ttl = (int) $this->config->get('mfa.otp_ttl');
        $this->session->set('mfa.otp', [
            'purpose' => $purpose,
            'method' => $method->value,
            'hash' => $this->crypto->hash('otp:' . $user->id . ':' . $purpose, $code),
            'target' => $target,
            'expires' => time() + $ttl,
            'sent_at' => time(),
            'attempts' => 0,
        ]);
        $minutes = intdiv($ttl, 60);
        $text = "您的 {$this->appName()} 驗證碼：{$code}（{$minutes} 分鐘內有效）。請勿告知他人。";
        if ($method === MfaMethod::SmsOtp) {
            if ($this->sms === null) {
                throw new \LogicException('未設定 SmsSenderInterface');
            }
            $this->sms->send($target, $text);
        } else {
            $this->mailer->send($target, $this->appName() . ' 登入驗證碼', $text);
        }
        $this->audit->log('otp_sent', $user->id, ['method' => $method->value]);
    }

    private function checkOtp(User $user, MfaMethod $method, string $purpose, string $code): bool
    {
        $otp = $this->session->get('mfa.otp');
        if (!is_array($otp) || $otp['purpose'] !== $purpose || $otp['method'] !== $method->value || $otp['expires'] < time()) {
            return false;
        }
        $otp['attempts']++;
        if ($otp['attempts'] > (int) $this->config->get('mfa.otp_max_attempts')) {
            $this->session->remove('mfa.otp');
            return false;
        }
        $this->session->set('mfa.otp', $otp);
        $code = preg_replace('/\D/', '', $code) ?? '';
        if (!hash_equals($otp['hash'], $this->crypto->hash('otp:' . $user->id . ':' . $purpose, $code))) {
            return false;
        }
        if ($purpose === 'login') {
            $this->session->remove('mfa.otp');
        }
        return true;
    }

    private function checkTotp(User $user, string $code): bool
    {
        if ($user->totpSecretEnc === null) {
            return false;
        }
        $step = $this->totp->verify($this->crypto->decrypt($user->totpSecretEnc), $code, $user->totpLastStep);
        if ($step === null) {
            return false;
        }
        $user->totpLastStep = $step; // 防重放：同一個碼不能用兩次
        $this->users->update($user);
        return true;
    }

    private function consumeBackupCode(User $user, string $code): bool
    {
        $h = $this->crypto->hash('backup', $this->normalizeBackup($code));
        foreach ($user->backupCodeHashes as $i => $stored) {
            if (hash_equals($stored, $h)) {
                unset($user->backupCodeHashes[$i]);
                $user->backupCodeHashes = array_values($user->backupCodeHashes);
                $this->users->update($user);
                return true;
            }
        }
        return false;
    }

    /** @return list<string> 明碼（僅此一次）；若已有備用碼則回傳空陣列 */
    private function ensureBackupCodes(User $user): array
    {
        if ($user->backupCodeHashes !== []) {
            return [];
        }
        $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        $codes = [];
        for ($i = 0; $i < 10; $i++) {
            $raw = '';
            for ($j = 0; $j < 10; $j++) {
                $raw .= $alphabet[random_int(0, 31)];
            }
            $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5);
            $user->backupCodeHashes[] = $this->crypto->hash('backup', $raw);
        }
        return $codes;
    }

    private function normalizeBackup(string $code): string
    {
        return strtoupper(preg_replace('/[\s-]/', '', $code) ?? '');
    }

    /** @return array{0:User,1:array<string,mixed>} */
    private function pendingUser(): array
    {
        $p = $this->session->get('auth.pending');
        if (!is_array($p)) {
            throw new LoginException('mfa_not_pending', '請重新登入');
        }
        if ($p['expires'] < time()) {
            $this->session->remove('auth.pending');
            throw new LoginException('mfa_expired', '驗證逾時，請重新登入');
        }
        $user = $this->users->findById((int) $p['user_id']);
        if ($user === null) {
            throw new LoginException('mfa_not_pending', '請重新登入');
        }
        return [$user, $p];
    }

    private function requireUser(): User
    {
        return $this->currentUser() ?? throw new LoginException('not_authenticated', '請先登入');
    }

    private function provider(LoginMethod $method): OAuthProviderInterface
    {
        $this->assertMethodEnabled($method);
        return $this->providers[$method->value] ?? throw new LoginException('provider_disabled', '此登入方式未啟用');
    }

    private function assertMethodEnabled(LoginMethod $method): void
    {
        if (!$this->config->get('methods.' . $method->value, false)) {
            throw new LoginException('provider_disabled', '此登入方式未啟用');
        }
    }

    private function throttle(string $key, int $max, int $window): void
    {
        if (!$this->limiter->hit($key, $max, $window)) {
            throw new LoginException('rate_limited', '嘗試次數過多，請稍後再試');
        }
    }

    private function normalizeEmail(string $email): string
    {
        $email = strtolower(trim($email));
        if (strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new LoginException('invalid_email', 'Email 格式不正確');
        }
        return $email;
    }

    private function assertPasswordPolicy(string $password, string $email): void
    {
        $min = (int) $this->config->get('password.min_length');
        if (mb_strlen($password) < $min || strlen($password) > 1024 || strtolower($password) === $email) {
            throw new LoginException('weak_password', "密碼至少 {$min} 個字元，且不可與 Email 相同");
        }
    }

    private function passwordAlgo(): string
    {
        return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
    }

    private function hashPassword(string $password): string
    {
        return password_hash($password, $this->passwordAlgo());
    }

    private function dummyHash(): string
    {
        return $this->dummyHash ??= $this->hashPassword(bin2hex(random_bytes(8)));
    }

    private function sendVerificationEmail(User $user): void
    {
        $this->throttle('verify-mail:' . $user->id, (int) $this->config->get('rate_limit.mail_max'), (int) $this->config->get('rate_limit.mail_window'));
        $token = $this->issueToken($user, 'verify_email');
        $this->mailer->send($user->email, '請驗證您的 ' . $this->appName() . ' 帳號', "歡迎加入 {$this->appName()}！請開啟下方連結完成 Email 驗證：\n" . $this->link('verify_email', $token));
    }

    private function issueToken(User $user, string $purpose): string
    {
        $token = bin2hex(random_bytes(32));
        $ttl = (int) $this->config->get('token_ttl.' . $purpose);
        $this->users->storeToken((int) $user->id, $purpose, $this->crypto->hash($purpose, $token), time() + $ttl);
        return $token;
    }

    private function link(string $urlKey, string $token): string
    {
        $base = (string) $this->config->get('urls.' . $urlKey);
        return $base . (str_contains($base, '?') ? '&' : '?') . 'token=' . $token;
    }

    private function appName(): string
    {
        return (string) $this->config->get('app_name');
    }
}
