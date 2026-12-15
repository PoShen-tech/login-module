<?php
declare(strict_types=1);

namespace PoShen\Login\Tests\Support;

use PHPUnit\Framework\TestCase;
use PoShen\Login\Config;
use PoShen\Login\Enum\LoginMethod;
use PoShen\Login\Infrastructure\ArraySession;
use PoShen\Login\Infrastructure\InMemoryRateLimiter;
use PoShen\Login\Infrastructure\PdoUserRepository;
use PoShen\Login\LoginManager;
use PoShen\Login\Mfa\Totp;
use PoShen\Login\Provider\IdentityClaims;

abstract class LoginTestCase extends TestCase
{
    protected \PDO $pdo;
    protected PdoUserRepository $repo;
    protected ArraySession $session;
    protected FakeMailer $mailer;
    protected FakeSms $sms;
    protected FakeOAuthProvider $google;
    protected LoginManager $login;

    /** @param array<string,mixed> $config */
    protected function build(array $config = []): void
    {
        $this->pdo = new \PDO('sqlite::memory:');
        $this->pdo->exec((string) file_get_contents(__DIR__ . '/../../sql/sqlite.sql'));
        $this->repo = new PdoUserRepository($this->pdo);
        $this->session = new ArraySession();
        $this->mailer = new FakeMailer();
        $this->sms = new FakeSms();
        $this->google = new FakeOAuthProvider(new IdentityClaims('g-1', 'bob@example.com', true, 'Bob'));
        $cfg = new Config($config + [
            'secret_key' => base64_encode(str_repeat('k', 32)),
            'app_name' => 'Test',
            'methods' => ['password' => true, 'google' => true, 'apple' => false],
            'redirect' => ['default' => '/home', 'by_method' => ['google' => '/welcome-google']],
            'urls' => ['verify_email' => 'https://t.example/verify', 'reset_password' => 'https://t.example/reset'],
            'mfa' => ['otp_resend_cooldown' => 0],
        ]);
        $this->login = new LoginManager(
            $cfg, $this->repo, $this->session, $this->mailer, $this->sms,
            new InMemoryRateLimiter(), null, ['google' => $this->google],
        );
    }

    protected function registerVerified(string $email = 'amy@example.com', string $pw = 'correct-horse-battery'): void
    {
        $this->login->register($email, $pw);
        $this->login->verifyEmail($this->mailer->lastToken());
    }

    /** 以目前 session 內的 TOTP 密鑰註冊一個已啟用的使用者，回傳 [secret, backupCodes] */
    protected function enrollTotp(): array
    {
        $enroll = $this->login->beginTotpEnrollment();
        $t = new Totp();
        $codes = $this->login->confirmTotpEnrollment($t->code($enroll['secret'], $t->currentStep()));
        return [$enroll['secret'], $codes];
    }
}
