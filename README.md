# login-module

可重用的 PHP 網站登入模組（PHP **8.5+**）。引入後，站方可自行選擇要開放哪些登入方式，驗證完成後導向指定頁面。

| 功能 | 說明 |
|---|---|
| 註冊 / 密碼登入 | 以 Email 為帳號，Argon2id 雜湊，Email 驗證信，忘記/重設密碼 |
| Google 登入 | OIDC Authorization Code + PKCE，驗證 id_token 簽章、iss、aud、exp、nonce |
| Apple 登入 | ES256 client secret、form_post 回呼、首次授權才有的姓名 |
| 二次驗證 / MFA | Email OTP、簡訊 OTP、TOTP（Google Authenticator）、備用碼、記住此裝置 |
| 導流 | 全站預設 / 依登入方式指定 / `return_to`（白名單，防 Open Redirect） |
| 安全 | 登入與 OTP 限速、CSRF、session 更換、TOTP 防重放、TOTP 密鑰 AES-256-GCM 加密、稽核日誌 |

## 安裝

```bash
composer require poshen-tech/login-module
```

建立資料表：`sql/mysql.sql` 或 `sql/sqlite.sql`。

## 最小使用範例

```php
use PoShen\Login\{Config, LoginManager};
use PoShen\Login\Infrastructure\{NativeSession, PdoUserRepository, PdoRateLimiter, NativeMailer, CurlHttpClient};
use PoShen\Login\Provider\GoogleProvider;

$config = new Config([
    'secret_key' => getenv('LOGIN_SECRET_KEY'),            // base64 的 32 位元組
    'methods'    => ['password' => true, 'google' => true, 'apple' => false],
    'google'     => ['client_id' => '…', 'client_secret' => '…', 'redirect_uri' => 'https://site/oauth/google/callback'],
    'redirect'   => ['default' => '/dashboard', 'by_method' => ['google' => '/welcome']],
    'urls'       => ['verify_email' => 'https://site/verify-email', 'reset_password' => 'https://site/reset'],
]);

$login = new LoginManager(
    $config, new PdoUserRepository($pdo), new NativeSession(), new NativeMailer('noreply@site'),
    sms: $smsSender, limiter: new PdoRateLimiter($pdo),
    providers: ['google' => new GoogleProvider(new CurlHttpClient(), $config)],
);

$result = $login->loginWithPassword($email, $password, $_GET['return_to'] ?? null, $_SERVER['REMOTE_ADDR']);
if ($result->status === LoginStatus::MfaRequired) { /* 導到 MFA 頁 */ }
else { header('Location: ' . $result->redirectUrl); }
```

完整可執行範例（登入、註冊、MFA、設定頁、Google/Apple 回呼）在 `examples/`：

```bash
composer install
php -S 127.0.0.1:8080 examples/public/index.php
```

開發模式下寄出的信與簡訊會寫入 `examples/data/mail.log`、`sms.log`。

## 流程

```
loginWithPassword ─┬─ 無 MFA 或信任裝置 ──────────────▶ Success(redirectUrl)
                   └─ 已啟用 MFA ─▶ MfaRequired ─ sendLoginMfaCode / verifyLoginMfa ─▶ Success
beginOAuth ─▶ (Google/Apple) ─▶ handleOAuthCallback ─▶ Success   （預設第三方登入後不再要 MFA）
```

## 可抽換的介面（`src/Contract`）

`UserRepositoryInterface`（預設 PDO）、`SessionInterface`、`MailerInterface`、`SmsSenderInterface`（附 Twilio；台灣簡訊商請自行實作）、
`RateLimiterInterface`、`AuditLoggerInterface`、`HttpClientInterface`、`OAuthProviderInterface`（要加 Facebook、LINE 等請實作它）。

## 設計決定與注意事項

- **帳號合併**：第三方登入的 Email 若與既有帳號相同，只在「第三方已驗證 Email」時才自動綁定；若本站該帳號從未驗證過信箱，會清除其密碼再綁定（防搶註冊）。
- **Apple 回呼**是跨站 POST，Lax cookie 不會帶上，範例先 303 轉成同站 GET 再處理（見 `examples/public/index.php`）。Apple 要求 https 網域與 Services ID。
- **敏感操作**（停用 MFA、重新產生備用碼）建議呼叫端先要求重新輸入密碼或再做一次 MFA，模組本身不強制。
- `email_taken` 會洩漏 Email 是否已註冊；若要避免，可在呼叫端統一顯示「已寄出驗證信」。
- 簡訊 OTP 成本與被濫用（SMS pumping）風險高，請搭配 `rate_limit.*` 設定與簡訊商的地區限制。
- `LogMailer` / `LogSmsSender` 只供開發，會把驗證碼寫進檔案。
- 正式環境請使用 HTTPS，並把 `secret_key` 放在環境變數或密鑰管理服務；更換金鑰會使既有 TOTP 與備用碼失效。

## 測試

```bash
composer install && vendor/bin/phpunit
```
