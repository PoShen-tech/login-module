<?php
declare(strict_types=1);

// 啟動：php -S 127.0.0.1:8080 examples/public/index.php
use PoShen\Login\Enum\{LoginMethod, LoginStatus, MfaMethod};
use PoShen\Login\Exception\LoginException;

require __DIR__ . '/../bootstrap.php';
/** @var PoShen\Login\LoginManager $login */
/** @var PoShen\Login\Support\Csrf $csrf */

function e(?string $s): string { return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function redirect(string $to): never { header('Location: ' . $to, true, 303); exit; }
function view(string $name, array $vars = []): never
{
    extract($vars);
    ob_start();
    require __DIR__ . '/../views/' . $name . '.php';
    $content = ob_get_clean();
    header('Content-Type: text/html; charset=UTF-8');
    header('X-Frame-Options: DENY');
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'");
    require __DIR__ . '/../views/layout.php';
    exit;
}
function secureCookie(): bool { return !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'; }
function setTrustedCookie(string $token, int $days): void
{
    setcookie('trusted_device', $token, ['expires' => time() + $days * 86400, 'path' => '/', 'secure' => secureCookie(), 'httponly' => true, 'samesite' => 'Lax']);
}
function ip(): string { return $_SERVER['REMOTE_ADDR'] ?? ''; }
function requireCsrf(PoShen\Login\Support\Csrf $csrf): void
{
    if (!$csrf->verify($_POST['_csrf'] ?? null)) {
        http_response_code(419);
        exit('CSRF token mismatch');
    }
}
function loginSuccess(PoShen\Login\Result\LoginResult $r): never
{
    redirect($r->status === LoginStatus::MfaSetupRequired ? '/account/security?setup=1' : (string) $r->redirectUrl);
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'];
$isPost = $method === 'POST';
$error = null;
$notice = null;

try {
    switch ($path) {
        case '/':
        case '/login':
            $returnTo = $_GET['return_to'] ?? $_POST['return_to'] ?? null;
            if ($isPost) {
                requireCsrf($csrf);
                $r = $login->loginWithPassword((string) $_POST['email'], (string) $_POST['password'], $returnTo, ip(), $_COOKIE['trusted_device'] ?? null);
                $r->status === LoginStatus::MfaRequired ? redirect('/mfa') : loginSuccess($r);
            }
            view('login', ['methods' => $login->enabledMethods(), 'csrf' => $csrf->token(), 'returnTo' => $returnTo, 'error' => $error]);

        case '/register':
            if ($isPost) {
                requireCsrf($csrf);
                $login->register((string) $_POST['email'], (string) $_POST['password'], $_POST['name'] ?? null, ip());
                view('message', ['title' => '請查收驗證信', 'text' => '驗證信已寄出（開發模式請查看 examples/data/mail.log）。']);
            }
            view('register', ['csrf' => $csrf->token(), 'error' => $error]);

        case '/verify-email':
            $login->verifyEmail((string) ($_GET['token'] ?? ''));
            view('message', ['title' => 'Email 驗證完成', 'text' => '現在可以登入了。', 'link' => ['/login', '前往登入']]);

        case '/forgot':
            if ($isPost) {
                requireCsrf($csrf);
                $login->requestPasswordReset((string) $_POST['email'], ip());
                view('message', ['title' => '已受理', 'text' => '若該 Email 已註冊，重設連結已寄出。']);
            }
            view('forgot', ['csrf' => $csrf->token(), 'error' => $error]);

        case '/reset':
            if ($isPost) {
                requireCsrf($csrf);
                $login->resetPassword((string) $_POST['token'], (string) $_POST['password']);
                view('message', ['title' => '密碼已更新', 'text' => '請用新密碼登入。', 'link' => ['/login', '前往登入']]);
            }
            view('reset', ['csrf' => $csrf->token(), 'token' => (string) ($_GET['token'] ?? ''), 'error' => $error]);

        case '/oauth/google':
        case '/oauth/apple':
            redirect($login->beginOAuth(LoginMethod::from(basename($path)), $_GET['return_to'] ?? null));

        case '/oauth/google/callback':
        case '/oauth/apple/callback':
            $provider = LoginMethod::from(basename(dirname($path)));
            // Apple 以跨站 POST 回呼，SameSite=Lax 的 session cookie 不會被帶上；
            // 先 303 轉成同站 GET（頂層導覽會帶 Lax cookie）再處理。
            if ($isPost) {
                redirect($path . '?' . http_build_query($_POST));
            }
            $r = $login->handleOAuthCallback($provider, $_GET, ip());
            $r->status === LoginStatus::MfaRequired ? redirect('/mfa') : loginSuccess($r);

        case '/mfa':
            $pending = $login->pendingMfaUser() ?? redirect('/login');
            if ($isPost) {
                requireCsrf($csrf);
                $m = MfaMethod::from((string) $_POST['method']);
                if (isset($_POST['send'])) {
                    $login->sendLoginMfaCode($m);
                    $notice = '驗證碼已寄出（開發模式請查看 examples/data/mail.log 或 sms.log）。';
                } else {
                    $r = $login->verifyLoginMfa($m, (string) $_POST['code'], !empty($_POST['remember']), ip());
                    if ($r->trustedDeviceToken !== null) {
                        setTrustedCookie($r->trustedDeviceToken, 30);
                    }
                    loginSuccess($r);
                }
            }
            view('mfa', ['methods' => $pending->mfaMethods(), 'csrf' => $csrf->token(), 'error' => $error, 'notice' => $notice]);

        case '/account/security':
            $user = $login->currentUser() ?? redirect('/login');
            $data = [];
            if ($isPost) {
                requireCsrf($csrf);
                switch ($_POST['action'] ?? '') {
                    case 'totp_begin': $data['totp'] = $login->beginTotpEnrollment(); break;
                    case 'totp_confirm': $data['codes'] = $login->confirmTotpEnrollment((string) $_POST['code']); break;
                    case 'email_enable': $data['codes'] = $login->enableEmailOtp(); break;
                    case 'sms_begin': $login->beginSmsEnrollment((string) $_POST['phone']); $data['smsPending'] = true; break;
                    case 'sms_confirm': $data['codes'] = $login->confirmSmsEnrollment((string) $_POST['code']); break;
                    case 'backup_regen': $data['codes'] = $login->regenerateBackupCodes(); break;
                    case 'disable': $login->disableMfa(MfaMethod::from((string) $_POST['method'])); break;
                }
                $user = $login->currentUser();
            }
            view('security', $data + ['user' => $user, 'csrf' => $csrf->token(), 'error' => $error, 'setup' => isset($_GET['setup']) || $login->isMfaSetupRequired()]);

        case '/dashboard':
            $user = $login->currentUser() ?? redirect('/login?return_to=' . rawurlencode('/dashboard'));
            view('dashboard', ['user' => $user, 'csrf' => $csrf->token()]);

        case '/logout':
            if ($isPost) {
                requireCsrf($csrf);
                $login->logout();
            }
            redirect('/login');

        default:
            http_response_code(404);
            view('message', ['title' => '404', 'text' => '找不到頁面']);
    }
} catch (LoginException $ex) {
    // 失敗時回到來源頁並顯示錯誤（簡化處理：重新渲染對應表單）
    $error = $ex->getMessage();
    http_response_code($ex->errorCode === 'rate_limited' ? 429 : 400);
    $back = match ($path) {
        '/register' => ['register', []],
        '/forgot' => ['forgot', []],
        '/reset' => ['reset', ['token' => (string) ($_POST['token'] ?? $_GET['token'] ?? '')]],
        '/mfa' => ['mfa', ['methods' => ($login->pendingMfaUser()?->mfaMethods() ?? []), 'notice' => null]],
        '/account/security' => ['security', ['user' => $login->currentUser(), 'setup' => false]],
        '/login', '/', '/oauth/google/callback', '/oauth/apple/callback', '/oauth/google', '/oauth/apple' => ['login', ['methods' => $login->enabledMethods(), 'returnTo' => null]],
        default => ['message', ['title' => '發生錯誤', 'text' => $error, 'link' => ['/login', '回登入頁']]],
    };
    view($back[0], $back[1] + ['csrf' => $csrf->token(), 'error' => $error]);
}
