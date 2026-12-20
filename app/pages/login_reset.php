<?php

/** Reset hasła: bez tokenu - formularz z adresem e-mail, z tokenem z wiadomości - ustawienie nowego hasła. */

if (current_user()) {
    redirect('index.php');
}
header('Referrer-Policy: no-referrer');       // token z adresu nie może wyciec do zewnętrznych bibliotek
header('Cache-Control: no-store');

$error = '';
$sent = false;
$token = (string) ($_POST['token'] ?? $_GET['token'] ?? '');
$user = $token !== '' ? password_reset_user($token) : null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $error = t('Formularz wygasł - odśwież stronę i spróbuj ponownie.');
    } elseif ($user) {
        try {
            $password = (string) ($_POST['password'] ?? '');
            if ($password !== (string) ($_POST['password2'] ?? '')) {
                throw new RuntimeException(t('Hasła nie są takie same.'));
            }
            password_require($password, (string) $user['email']);
            password_set((int) $user['id'], $password);
            log_event('auth', 'password_reset', 'Ustawiono nowe hasło linkiem z e-maila', 'warning', ['email' => $user['email']]);
            $_SESSION['login_notice'] = t('Hasło zmienione. Zaloguj się nowym hasłem.');
            redirect('index.php?page=login');
        } catch (Throwable $e) {
            $error = $e->getMessage();
        }
    } elseif ($token === '') {
        password_reset_request(trim((string) ($_POST['email'] ?? '')));
        $sent = true;
    }
}
?>
<!doctype html>
<html lang="<?= e(i18n_lang()) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e(app_name()) ?> | <?= te('Zmiana hasła') ?></title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
    <link rel="stylesheet" href="assets/lang.css?v=2">
</head>
<body class="hold-transition login-page">
<div class="login-box">
    <div class="login-logo"><b>SIEM</b>DB</div>
    <?= $token === '' ? render_language_switch('justify-content-center mb-3') : '' ?>
    <div class="card"><div class="card-body login-card-body">
        <?php if ($error !== ''): ?><div class="alert alert-danger"><?= e($error) ?></div><?php endif; ?>
        <?php if (!password_reset_available() && !$user): ?>
            <p class="login-box-msg"><?= te('Reset hasła przez e-mail jest wyłączony. Poproś administratora o nowe hasło.') ?></p>
        <?php elseif ($sent): ?>
            <p class="login-box-msg"><?= te('Jeśli istnieje konto z tym adresem, wysłaliśmy na nie link do zmiany hasła. Sprawdź też spam.') ?></p>
        <?php elseif ($token !== '' && !$user): ?>
            <p class="login-box-msg"><?= te('Link wygasł albo został już użyty.') ?></p>
            <a class="btn btn-primary btn-block" href="index.php?page=login_reset"><?= te('Wyślij nowy link') ?></a>
        <?php elseif ($user): ?>
            <p class="login-box-msg"><?= te('Ustaw nowe hasło dla') ?> <strong><?= e($user['email']) ?></strong></p>
            <form method="post" action="index.php?page=login_reset">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="token" value="<?= e($token) ?>">
                <div class="form-group"><label for="r-pass"><?= te('Nowe hasło') ?></label><input class="form-control" type="password" id="r-pass" name="password" autocomplete="new-password" autofocus required></div>
                <div class="form-group"><?= render_password_rules('r-pass') ?></div>
                <div class="form-group"><label for="r-pass2"><?= te('Powtórz nowe hasło') ?></label><input class="form-control" type="password" id="r-pass2" name="password2" autocomplete="new-password" required></div>
                <button class="btn btn-primary btn-block"><?= te('Zmień hasło') ?></button>
            </form>
        <?php else: ?>
            <p class="login-box-msg"><?= te('Podaj adres e-mail swojego konta. Wyślemy link do zmiany hasła.') ?></p>
            <form method="post" action="index.php?page=login_reset">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <div class="input-group mb-3"><input type="email" name="email" class="form-control" placeholder="<?= te('E-mail') ?>" aria-label="<?= te('E-mail') ?>" autocomplete="username" autofocus required><div class="input-group-append"><div class="input-group-text"><span class="fas fa-envelope"></span></div></div></div>
                <button class="btn btn-primary btn-block"><?= te('Wyślij link') ?></button>
            </form>
        <?php endif; ?>
        <p class="text-center mt-3 mb-0"><a href="index.php?page=login"><?= te('Wróć do logowania') ?></a></p>
    </div></div>
</div>
<script src="assets/password.js?v=1"></script>
</body>
</html>
