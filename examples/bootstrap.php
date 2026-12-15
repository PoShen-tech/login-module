<?php
declare(strict_types=1);

use PoShen\Login\Config;
use PoShen\Login\Enum\LoginMethod;
use PoShen\Login\Infrastructure\{CurlHttpClient, ErrorLogAuditLogger, LogMailer, LogSmsSender, NativeSession, PdoRateLimiter, PdoUserRepository};
use PoShen\Login\LoginManager;
use PoShen\Login\Provider\{AppleProvider, GoogleProvider};
use PoShen\Login\Support\Csrf;

require __DIR__ . '/../vendor/autoload.php';

$dataDir = __DIR__ . '/data';

// 開發用：自動產生並保存 secret_key。正式環境請改放環境變數 / 密鑰管理服務。
$keyFile = $dataDir . '/secret.key';
if (!is_file($keyFile)) {
    file_put_contents($keyFile, base64_encode(random_bytes(32)));
    chmod($keyFile, 0600);
}
$settings = is_file(__DIR__ . '/config.php') ? require __DIR__ . '/config.php' : [];
if (empty($settings['secret_key'])) {
    $settings['secret_key'] = trim((string) file_get_contents($keyFile));
}
$settings['urls'] = ($settings['urls'] ?? []) + [
    'verify_email' => 'http://localhost:8080/verify-email',
    'reset_password' => 'http://localhost:8080/reset',
];
$settings['redirect'] = ($settings['redirect'] ?? []) + ['default' => '/dashboard'];
$config = new Config($settings);

$pdo = new PDO('sqlite:' . $dataDir . '/app.sqlite');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
if ($pdo->query("SELECT name FROM sqlite_master WHERE name='users'")->fetch() === false) {
    $pdo->exec((string) file_get_contents(__DIR__ . '/../sql/sqlite.sql'));
}

$http = new CurlHttpClient();
$providers = [];
if ($config->get('methods.google')) {
    $providers[LoginMethod::Google->value] = new GoogleProvider($http, $config);
}
if ($config->get('methods.apple')) {
    $providers[LoginMethod::Apple->value] = new AppleProvider($http, $config);
}

$session = new NativeSession();
$login = new LoginManager(
    $config,
    new PdoUserRepository($pdo),
    $session,
    new LogMailer($dataDir . '/mail.log'),   // 開發用：信件寫入 examples/data/mail.log
    new LogSmsSender($dataDir . '/sms.log'), // 開發用：簡訊寫入 examples/data/sms.log
    new PdoRateLimiter($pdo),
    new ErrorLogAuditLogger(),
    $providers,
);
$csrf = new Csrf($session);
