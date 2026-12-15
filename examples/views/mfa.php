<?php use PoShen\Login\Enum\MfaMethod; ?>
<h1>二次驗證</h1>
<?php if ($error): ?><div class="err"><?= e($error) ?></div><?php endif ?>
<?php if ($notice): ?><div class="ok"><?= e($notice) ?></div><?php endif ?>
<?php if (!$methods): ?><p>驗證已逾時。<a href="/login">重新登入</a></p><?php endif ?>
<?php
$labels = [MfaMethod::Totp->value => '驗證 App（TOTP）', MfaMethod::EmailOtp->value => 'Email 驗證碼',
           MfaMethod::SmsOtp->value => '簡訊驗證碼', MfaMethod::BackupCode->value => '備用碼'];
foreach ($methods as $m): ?>
  <form method="post" action="/mfa">
    <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="method" value="<?= e($m->value) ?>">
    <label><?= e($labels[$m->value]) ?></label>
    <div class="row">
      <input type="text" name="code" inputmode="<?= $m === MfaMethod::BackupCode ? 'text' : 'numeric' ?>" autocomplete="one-time-code" required>
      <?php if ($m->isDelivered()): ?><button type="submit" name="send" value="1" formnovalidate style="width:auto;margin:0" class="alt">寄送</button><?php endif ?>
    </div>
    <label style="font-size:.85rem"><input type="checkbox" name="remember" value="1"> 記住此裝置 30 天</label>
    <button type="submit">驗證</button>
  </form>
  <hr>
<?php endforeach ?>
