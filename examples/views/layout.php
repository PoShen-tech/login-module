<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登入模組範例</title>
<style>
  body{font-family:system-ui,"Noto Sans TC",sans-serif;background:#f4f5f7;margin:0;color:#1f2933}
  main{max-width:420px;margin:48px auto;background:#fff;padding:32px;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
  h1{font-size:1.4rem;margin-top:0} label{display:block;margin:14px 0 4px;font-size:.9rem}
  input[type=email],input[type=password],input[type=text],input[type=tel]{width:100%;padding:10px;border:1px solid #cbd2d9;border-radius:6px;box-sizing:border-box;font-size:1rem}
  button,.btn{display:block;width:100%;margin-top:16px;padding:11px;border:0;border-radius:6px;background:#2f6fed;color:#fff;font-size:1rem;cursor:pointer;text-align:center;text-decoration:none;box-sizing:border-box}
  .btn.alt{background:#fff;color:#1f2933;border:1px solid #cbd2d9} .btn.apple{background:#000}
  .err{background:#fde8e8;color:#9b1c1c;padding:10px;border-radius:6px;margin-bottom:12px}
  .ok{background:#e6f6ec;color:#146c2e;padding:10px;border-radius:6px;margin-bottom:12px}
  small,.muted{color:#616e7c} hr{border:0;border-top:1px solid #e4e7eb;margin:20px 0}
  code{background:#f0f2f5;padding:2px 5px;border-radius:4px;word-break:break-all} .row{display:flex;gap:8px}
  .codes{columns:2;font-family:monospace}
</style>
</head>
<body><main><?= $content ?></main></body>
</html>
