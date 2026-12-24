<?php

if (current_user()) {
    redirect('index.php');
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (login(trim((string) ($_POST['email'] ?? '')), (string) ($_POST['password'] ?? ''), !empty($_POST['remember']))) {
        redirect(empty($_SESSION['pending_2fa']) ? 'index.php' : 'index.php?page=login_2fa');
    }
    $error = t('Nieprawidłowy login lub hasło.');
    log_event('auth', 'login_failed', 'Nieudana próba logowania', 'warning', ['email' => trim((string) ($_POST['email'] ?? ''))]);
}
?>
<!doctype html>
<html lang="<?= e(i18n_lang()) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e(app_name()) ?> | <?= te('Logowanie') ?></title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
    <link rel="stylesheet" href="assets/lang.css?v=2">
</head>
<body class="hold-transition login-page">
<div class="login-box">
    <div class="login-logo"><b>SIEM</b>DB</div>
    <?= render_language_switch('justify-content-center mb-3') ?>
    <div class="card">
        <div class="card-body login-card-body">
            <p class="login-box-msg"><?= te('Dokumentacja systemów IT') ?></p>
            <?php if (!empty($_SESSION['login_notice'])): ?><div class="alert alert-success"><?= e($_SESSION['login_notice']) ?></div><?php unset($_SESSION['login_notice']); endif; ?>
            <?php if ($error): ?>
                <div class="alert alert-danger"><?= e($error) ?></div>
            <?php endif; ?>
            <form method="post">
                <div class="input-group mb-3">
                    <input type="email" name="email" class="form-control" placeholder="<?= te('E-mail') ?>" autocomplete="username" autofocus required>
                    <div class="input-group-append"><div class="input-group-text"><span class="fas fa-envelope"></span></div></div>
                </div>
                <div class="input-group mb-3">
                    <input type="password" name="password" class="form-control" placeholder="<?= te('Hasło') ?>" required>
                    <div class="input-group-append"><div class="input-group-text"><span class="fas fa-lock"></span></div></div>
                </div>
                <div class="custom-control custom-checkbox mb-3">
                    <input type="checkbox" class="custom-control-input" id="login-remember" name="remember" value="1"<?= !empty($_POST['remember']) ? ' checked' : '' ?>>
                    <label class="custom-control-label font-weight-normal" for="login-remember"><?= te('Zapamiętaj mnie na 48h') ?></label>
                </div>
                <button type="submit" class="btn btn-primary btn-block"><?= te('Zaloguj') ?></button>
            </form>
            <?php if (password_reset_available()): ?><p class="text-center mt-3 mb-0"><a href="index.php?page=login_reset"><?= te('Nie pamiętam hasła') ?></a></p><?php endif; ?>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.6.2/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/js/adminlte.min.js"></script>
</body>
</html>

