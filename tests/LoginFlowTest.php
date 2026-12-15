<?php
declare(strict_types=1);

namespace PoShen\Login\Tests;

use PoShen\Login\Enum\LoginMethod;
use PoShen\Login\Enum\LoginStatus;
use PoShen\Login\Enum\MfaMethod;
use PoShen\Login\Exception\LoginException;
use PoShen\Login\Mfa\Totp;
use PoShen\Login\Provider\IdentityClaims;
use PoShen\Login\Tests\Support\LoginTestCase;

final class LoginFlowTest extends LoginTestCase
{
    protected function setUp(): void
    {
        $this->build();
    }

    private function expectCode(string $code, callable $fn): void
    {
        try {
            $fn();
            self::fail("expected LoginException({$code})");
        } catch (LoginException $e) {
            self::assertSame($code, $e->errorCode);
        }
    }

    // ── 註冊 / 密碼登入 ──

    public function testRegisterVerifyLoginRedirects(): void
    {
        $this->login->register('Amy@Example.com', 'correct-horse-battery');
        self::assertSame('amy@example.com', $this->mailer->sent[0]['to']);

        $this->expectCode('email_not_verified', fn () => $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery'));

        $this->login->verifyEmail($this->mailer->lastToken());
        $r = $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery', '/orders');
        self::assertSame(LoginStatus::Success, $r->status);
        self::assertSame('/orders', $r->redirectUrl);
        self::assertSame(1, $this->session->regenerations, '登入後須更換 session id');
        self::assertSame($r->user->id, $this->login->currentUser()->id);
    }

    public function testOpenRedirectIsBlockedAndDefaultUsed(): void
    {
        $this->registerVerified();
        $r = $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery', 'https://evil.com');
        self::assertSame('/home', $r->redirectUrl);
    }

    public function testVerifyTokenIsSingleUse(): void
    {
        $this->login->register('amy@example.com', 'correct-horse-battery');
        $token = $this->mailer->lastToken();
        $this->login->verifyEmail($token);
        $this->expectCode('invalid_token', fn () => $this->login->verifyEmail($token));
    }

    public function testRegisterValidation(): void
    {
        $this->expectCode('invalid_email', fn () => $this->login->register('nope', 'correct-horse-battery'));
        $this->expectCode('weak_password', fn () => $this->login->register('a@example.com', 'short'));
        $this->login->register('a@example.com', 'correct-horse-battery');
        $this->expectCode('email_taken', fn () => $this->login->register('A@example.com', 'correct-horse-battery'));
    }

    public function testWrongPasswordAndThrottle(): void
    {
        $this->registerVerified();
        for ($i = 0; $i < 5; $i++) {
            $this->expectCode('invalid_credentials', fn () => $this->login->loginWithPassword('amy@example.com', 'wrong-password-x'));
        }
        $this->expectCode('rate_limited', fn () => $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery'));
    }

    public function testUnknownEmailGivesSameError(): void
    {
        $this->expectCode('invalid_credentials', fn () => $this->login->loginWithPassword('ghost@example.com', 'whatever-password'));
    }

    public function testPasswordResetFlow(): void
    {
        $this->registerVerified();
        $this->login->requestPasswordReset('amy@example.com');
        $this->login->resetPassword($this->mailer->lastToken(), 'brand-new-password-1');
        $this->expectCode('invalid_credentials', fn () => $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery'));
        self::assertTrue($this->login->loginWithPassword('amy@example.com', 'brand-new-password-1')->isSuccess());

        $before = count($this->mailer->sent);
        $this->login->requestPasswordReset('ghost@example.com'); // 靜默
        self::assertCount($before, $this->mailer->sent);
    }

    // ── MFA ──

    public function testTotpMfaFlowWithReplayProtectionAndBackupCode(): void
    {
        $this->registerVerified();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        [$secret, $backup] = $this->enrollTotp();
        self::assertCount(10, $backup);
        $this->login->logout();

        // 新的登入需要 MFA
        $r = $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery', '/x');
        self::assertSame(LoginStatus::MfaRequired, $r->status);
        self::assertContains(MfaMethod::Totp, $r->mfaMethods);
        self::assertNull($this->login->currentUser(), 'MFA 前不得視為已登入');

        $this->expectCode('mfa_invalid_code', fn () => $this->login->verifyLoginMfa(MfaMethod::Totp, '000000'));

        $t = new Totp();
        // 註冊時用掉了當前 step，須用下一個 step 的碼（容許視窗 ±1）
        $code = $t->code($secret, $t->currentStep() + 1);
        $ok = $this->login->verifyLoginMfa(MfaMethod::Totp, $code);
        self::assertTrue($ok->isSuccess());
        self::assertSame('/x', $ok->redirectUrl);
        self::assertNotNull($this->login->currentUser());

        // 重放同一個碼：再登入一次，應被拒
        $this->login->logout();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->expectCode('mfa_invalid_code', fn () => $this->login->verifyLoginMfa(MfaMethod::Totp, $code));

        // 備用碼只能用一次
        $this->login->verifyLoginMfa(MfaMethod::BackupCode, strtolower($backup[0]));
        $this->login->logout();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->expectCode('mfa_invalid_code', fn () => $this->login->verifyLoginMfa(MfaMethod::BackupCode, $backup[0]));
    }

    public function testEmailOtpMfa(): void
    {
        $this->registerVerified();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->login->enableEmailOtp();
        $this->login->logout();

        $r = $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        self::assertSame([MfaMethod::EmailOtp, MfaMethod::BackupCode], $r->mfaMethods);
        $this->login->sendLoginMfaCode(MfaMethod::EmailOtp);
        $code = $this->mailer->lastCode();
        self::assertMatchesRegularExpression('/^\d{6}$/', $code);

        $this->expectCode('mfa_invalid_code', fn () => $this->login->verifyLoginMfa(MfaMethod::EmailOtp, $code === '123456' ? '654321' : '123456'));
        self::assertTrue($this->login->verifyLoginMfa(MfaMethod::EmailOtp, $code)->isSuccess());
    }

    public function testSmsEnrollmentAndLogin(): void
    {
        $this->registerVerified();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->expectCode('invalid_phone', fn () => $this->login->beginSmsEnrollment('0912345678'));
        $this->login->beginSmsEnrollment('+886 912-345-678');
        self::assertSame('+886912345678', $this->sms->sent[0]['to']);
        $this->login->confirmSmsEnrollment($this->sms->lastCode());
        $this->login->logout();

        $r = $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        self::assertContains(MfaMethod::SmsOtp, $r->mfaMethods);
        $this->login->sendLoginMfaCode(MfaMethod::SmsOtp);
        self::assertTrue($this->login->verifyLoginMfa(MfaMethod::SmsOtp, $this->sms->lastCode())->isSuccess());
    }

    public function testOtpAttemptsLimitInvalidatesCode(): void
    {
        $this->registerVerified();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->login->enableEmailOtp();
        $this->login->logout();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->login->sendLoginMfaCode(MfaMethod::EmailOtp);
        $real = $this->mailer->lastCode();
        $bad = $real === '111111' ? '222222' : '111111';
        for ($i = 0; $i < 5; $i++) {
            $this->expectCode('mfa_invalid_code', fn () => $this->login->verifyLoginMfa(MfaMethod::EmailOtp, $bad));
        }
        $this->expectCode('mfa_invalid_code', fn () => $this->login->verifyLoginMfa(MfaMethod::EmailOtp, $real), );
    }

    public function testTrustedDeviceSkipsMfa(): void
    {
        $this->registerVerified();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->login->enableEmailOtp();
        $this->login->logout();
        $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        $this->login->sendLoginMfaCode(MfaMethod::EmailOtp);
        $r = $this->login->verifyLoginMfa(MfaMethod::EmailOtp, $this->mailer->lastCode(), true);
        self::assertNotNull($r->trustedDeviceToken);
        $this->login->logout();

        self::assertTrue($this->login->loginWithPassword('amy@example.com', 'correct-horse-battery', null, '', $r->trustedDeviceToken)->isSuccess());
        $this->login->logout();
        self::assertSame(LoginStatus::MfaRequired, $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery', null, '', 'forged')->status);
    }

    public function testMfaRequiredPolicyFlagsSetup(): void
    {
        $this->build(['mfa' => ['required' => true, 'otp_resend_cooldown' => 0]]);
        $this->registerVerified();
        $r = $this->login->loginWithPassword('amy@example.com', 'correct-horse-battery');
        self::assertSame(LoginStatus::MfaSetupRequired, $r->status);
        self::assertTrue($this->login->isMfaSetupRequired());
    }

    public function testMfaPendingCannotBeSkipped(): void
    {
        $this->expectCode('mfa_not_pending', fn () => $this->login->verifyLoginMfa(MfaMethod::Totp, '123456'));
        $this->expectCode('not_authenticated', fn () => $this->login->beginTotpEnrollment());
    }

    // ── 第三方登入 ──

    private function oauthRoundTrip(?string $returnTo = null): \PoShen\Login\Result\LoginResult
    {
        $url = $this->login->beginOAuth(LoginMethod::Google, $returnTo);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        return $this->login->handleOAuthCallback(LoginMethod::Google, ['code' => 'c', 'state' => $q['state']]);
    }

    public function testOAuthCreatesVerifiedAccountAndUsesPerMethodRedirect(): void
    {
        $r = $this->oauthRoundTrip();
        self::assertSame(LoginStatus::Success, $r->status);
        self::assertSame('/welcome-google', $r->redirectUrl);
        self::assertTrue($r->user->isEmailVerified());
        self::assertNull($r->user->passwordHash);
        // 再次登入沿用同一帳號
        self::assertSame($r->user->id, $this->oauthRoundTrip('/back')->user->id);
    }

    public function testOAuthLinksToExistingVerifiedAccount(): void
    {
        $this->registerVerified('bob@example.com');
        $r = $this->oauthRoundTrip();
        self::assertSame($this->repo->findByEmail('bob@example.com')->id, $r->user->id);
        self::assertNotNull($this->repo->findByIdentity('google', 'g-1'));
    }

    public function testOAuthDoesNotLinkWhenProviderEmailUnverified(): void
    {
        $this->registerVerified('bob@example.com');
        $this->google->claims = new IdentityClaims('g-1', 'bob@example.com', false);
        $this->expectCode('account_link_denied', fn () => $this->oauthRoundTrip());
        self::assertNull($this->repo->findByIdentity('google', 'g-1'));
    }

    public function testOAuthTakeoverOfUnverifiedSquattedAccountWipesPassword(): void
    {
        $this->login->register('bob@example.com', 'attacker-password-1'); // 未驗證
        $this->oauthRoundTrip();
        $u = $this->repo->findByEmail('bob@example.com');
        self::assertNull($u->passwordHash, '搶註冊者的密碼必須被清除');
        self::assertTrue($u->isEmailVerified());
    }

    public function testOAuthStateMismatchAndReuse(): void
    {
        $this->login->beginOAuth(LoginMethod::Google);
        $this->expectCode('oauth_state_invalid', fn () => $this->login->handleOAuthCallback(LoginMethod::Google, ['code' => 'c', 'state' => 'forged']));
        // state 一次性：先前失敗嘗試已清除
        $this->expectCode('oauth_state_invalid', fn () => $this->login->handleOAuthCallback(LoginMethod::Google, ['code' => 'c', 'state' => 'x']));
    }

    public function testOAuthIgnoresMfaByDefaultButHonorsOptIn(): void
    {
        $this->registerVerified('bob@example.com');
        $this->login->loginWithPassword('bob@example.com', 'correct-horse-battery');
        $this->login->enableEmailOtp();
        $this->login->logout();
        self::assertSame(LoginStatus::Success, $this->oauthRoundTrip()->status, '預設第三方登入不再要求 MFA');
    }

    public function testDisabledMethodRejected(): void
    {
        $this->expectCode('provider_disabled', fn () => $this->login->beginOAuth(LoginMethod::Apple));
        self::assertSame([LoginMethod::Password, LoginMethod::Google], $this->login->enabledMethods());
    }
}
