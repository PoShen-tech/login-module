<h1>登入</h1>
<?php if ($error): ?><div class="err"><?= e($error) ?></div><?php endif ?>
<?php foreach ($methods as $m): ?>
  <?php if ($m === PoShen\Login\Enum\LoginMethod::Password): ?>
    <form method="post" action="/login">
      <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="return_to" value="<?= e($returnTo) ?>">
      <label>Email</label><input type="email" name="email" required autocomplete="username">
      <label>密碼</label><input type="password" name="password" required autocomplete="current-password">
      <button type="submit">登入</button>
    </form>
    <p><small><a href="/forgot">忘記密碼？</a>　<a href="/register">註冊新帳號</a></small></p>
  <?php endif ?>
<?php endforeach ?>
<?php $oauth = array_filter($methods, fn ($m) => $m->isOAuth()); if ($oauth): ?>
  <hr>
  <?php foreach ($oauth as $m): ?>
    <a class="btn <?= $m->value === 'apple' ? 'apple' : 'alt' ?>" href="/oauth/<?= e($m->value) ?><?= $returnTo ? '?return_to=' . rawurlencode($returnTo) : '' ?>">
      使用 <?= $m->value === 'google' ? 'Google' : 'Apple' ?> 登入
    </a>
  <?php endforeach ?>
<?php endif ?>
