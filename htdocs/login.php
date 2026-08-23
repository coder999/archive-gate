<?php
// Fail CLOSED here too -- this is a PUBLIC page. An unhandled fatal
// (e.g. the identity DB being unreachable) would otherwise render a
// raw PHP stack trace exposing the DB host/name to any visitor during
// exactly the kind of incident when that's least wanted (password
// values are redacted by PHP 8.4's #[\SensitiveParameter], so this
// isn't a credential leak, but it's still real information disclosure).
try {
    require_once __DIR__ . '/lib/auth.php';
    start_session();
} catch (Throwable $e) {
    http_response_code(503);
    header('Content-Type: text/plain');
    echo 'Archive temporarily unavailable (identity service unreachable).';
    exit;
}

// If already logged in and a `return` URL was given, go straight there
// instead of showing the form again.
$return = $_GET['return'] ?? ($_POST['return'] ?? '');
$safeReturn = (is_string($return) && preg_match('#^https://[a-z0-9.-]+\.marktuttle\.dev/#', $return)) ? $return : null;

if (current_user() !== null) {
    header('Location: ' . ($safeReturn ?? 'https://archive.marktuttle.dev/'));
    exit;
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (login_throttled()) {
        $error = 'Too many failed attempts. Please wait 15 minutes and try again.';
    } elseif (attempt_login(trim($_POST['username'] ?? ''), (string) ($_POST['password'] ?? ''))) {
        header('Location: ' . ($safeReturn ?? 'https://archive.marktuttle.dev/'));
        exit;
    } else {
        $error = 'Incorrect username or password.';
    }
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sign in — legacy archive</title>
<style>
  body { font-family: system-ui, sans-serif; background: #f4f4f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 1px 3px rgba(0,0,0,.1); padding: 2.5em; width: 100%; max-width: 22em; }
  h1 { font-size: 1.25em; margin: 0 0 1em; color: #333; }
  label { display: block; margin-bottom: 1em; font-size: .9em; color: #555; }
  input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: .6em; margin-top: .3em; border: 1px solid #ccc; border-radius: 6px; font-size: 1em; }
  button { width: 100%; padding: .7em; background: #2563eb; color: #fff; border: 0; border-radius: 6px; font-size: 1em; cursor: pointer; }
  button:hover { background: #1d4ed8; }
  .err { background: #fef2f2; color: #b91c1c; padding: .7em 1em; border-radius: 6px; margin-bottom: 1em; font-size: .9em; }
</style>
</head>
<body>
<div class="card">
  <h1>Sign in to the archive</h1>
  <?php if ($error): ?><div class="err"><?= htmlspecialchars($error) ?></div><?php endif; ?>
  <form method="post">
    <?= csrf_field() ?>
    <?php if ($safeReturn): ?><input type="hidden" name="return" value="<?= htmlspecialchars($safeReturn) ?>"><?php endif; ?>
    <label>Username
      <input type="text" name="username" autocomplete="username" required autofocus>
    </label>
    <label>Password
      <input type="password" name="password" autocomplete="current-password" required>
    </label>
    <button type="submit">Sign in</button>
  </form>
</div>
</body>
</html>
