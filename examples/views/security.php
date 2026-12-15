<?php use PoShen\Login\Enum\MfaMethod; ?>
<h1>帳號安全 / MFA</h1>
<?php if (!empty($setup)): ?><div class="err">本站要求啟用二次驗證，請至少設定一種方式。</div><?php endif ?>
<?php if ($error): ?><div class="err"><?= e($error) ?></div><?php endif ?>
<?php if (!empty($codes)): ?>
  <div class="ok"><strong>請妥善保存備用碼（只會顯示這一次）：</strong>
    <div class="codes"><?php foreach ($codes as $c): ?><div><?= e($c) ?></div><?php endforeach ?></div></div>
<?php endif ?>

<?php
function postForm(string $csrf, string $action, string $label, array $extra = [], string $style = ''): void { ?>
  <form method="post" action="/account/security">
    <input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="<?= e($action) ?>">
    <?php foreach ($extra as $k => $v): ?><input type="hidden" name="<?= e($k) ?>" value="<?= e($v) ?>"><?php endforeach ?>
    <button type="submit" class="<?= e($style) ?>"><?= e($label) ?></button>
  </form>
<?php } ?>

<h3>驗證 App（TOTP）</h3>
<?php if ($user->totpEnabled): ?>
  <p class="muted">已啟用</p><?php postForm($csrf, 'disable', '停用', ['method' => 'totp'], 'alt') ?>
<?php elseif (!empty($totp)): ?>
  <p>用 Google Authenticator / Authy 等 App 加入此密鑰，再輸入 6 位數驗證碼：</p>
  <p><code><?= e($totp['secret']) ?></code></p>
  <p class="muted">otpauth 連結（可用任何 QR 產生工具轉成 QR Code）：<br><code><?= e($totp['uri']) ?></code></p>
  <form method="post" action="/account/security">
    <input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="totp_confirm">
    <input type="text" name="code" inputmode="numeric" required><button type="submit">確認並啟用</button>
  </form>
<?php else: ?>
  <?php postForm($csrf, 'totp_begin', '設定驗證 App') ?>
<?php endif ?>

<h3>Email 驗證碼</h3>
<?php if ($user->emailOtpEnabled): ?>
  <p class="muted">已啟用（<?= e($user->email) ?>）</p><?php postForm($csrf, 'disable', '停用', ['method' => 'email'], 'alt') ?>
<?php else: ?><?php postForm($csrf, 'email_enable', '啟用 Email 驗證碼') ?><?php endif ?>

<h3>簡訊驗證碼</h3>
<?php if ($user->smsOtpEnabled): ?>
  <p class="muted">已啟用（<?= e($user->phone) ?>）</p><?php postForm($csrf, 'disable', '停用', ['method' => 'sms'], 'alt') ?>
<?php elseif (!empty($smsPending)): ?>
  <form method="post" action="/account/security">
    <input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="sms_confirm">
    <label>輸入簡訊中的驗證碼</label><input type="text" name="code" inputmode="numeric" required><button type="submit">確認並啟用</button>
  </form>
<?php else: ?>
  <form method="post" action="/account/security">
    <input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="sms_begin">
    <label>手機（國際格式）</label><input type="tel" name="phone" placeholder="+886912345678" required><button type="submit">寄送驗證簡訊</button>
  </form>
<?php endif ?>

<?php if ($user->hasMfa()): ?><hr><?php postForm($csrf, 'backup_regen', '重新產生備用碼', [], 'alt') ?><?php endif ?>
<hr><a class="btn alt" href="/dashboard">回首頁</a>
