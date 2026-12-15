<h1>歡迎，<?= e($user->name ?: $user->email) ?></h1>
<p class="muted">這是登入後導向的範例頁面。</p>
<ul>
  <li>Email：<?= e($user->email) ?>（<?= $user->isEmailVerified() ? '已驗證' : '未驗證' ?>）</li>
  <li>MFA：<?= $user->hasMfa() ? e(implode('、', array_map(fn ($m) => $m->value, $user->mfaMethods()))) : '未啟用' ?></li>
</ul>
<a class="btn alt" href="/account/security">帳號安全 / MFA 設定</a>
<form method="post" action="/logout"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>"><button type="submit">登出</button></form>
