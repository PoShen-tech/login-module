<h1>重設密碼</h1>
<?php if ($error): ?><div class="err"><?= e($error) ?></div><?php endif ?>
<form method="post" action="/reset">
  <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
  <input type="hidden" name="token" value="<?= e($token) ?>">
  <label>新密碼</label><input type="password" name="password" required minlength="10" autocomplete="new-password">
  <button type="submit">更新密碼</button>
</form>
