<h1>註冊</h1>
<?php if ($error): ?><div class="err"><?= e($error) ?></div><?php endif ?>
<form method="post" action="/register">
  <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
  <label>姓名（選填）</label><input type="text" name="name" autocomplete="name">
  <label>Email</label><input type="email" name="email" required autocomplete="username">
  <label>密碼（至少 10 字元）</label><input type="password" name="password" required minlength="10" autocomplete="new-password">
  <button type="submit">建立帳號</button>
</form>
<p><small><a href="/login">已有帳號？登入</a></small></p>
