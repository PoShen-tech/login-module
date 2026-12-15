<h1>忘記密碼</h1>
<?php if ($error): ?><div class="err"><?= e($error) ?></div><?php endif ?>
<form method="post" action="/forgot">
  <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
  <label>Email</label><input type="email" name="email" required>
  <button type="submit">寄送重設連結</button>
</form>
