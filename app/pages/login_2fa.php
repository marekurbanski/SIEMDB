<?php

/**
 * Drugi etap logowania. Przy pierwszym logowaniu po włączeniu 2FA pokazuje kod QR do zeskanowania
 * w aplikacji uwierzytelniającej (np. Microsoft Authenticator); potem wymaga tylko kodu z aplikacji.
 * Konto ustawione na SMS dostaje kod na telefon - sposób wybiera administrator na koncie albo użytkownik w „Moje konto”.
 */

if (current_user()) {
    redirect('index.php');
}

$pending = $_SESSION['pending_2fa'] ?? null;
if (!$pending) {
    redirect('index.php?page=login');
}

$pdo = db();
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? AND active = 1');
$stmt->execute([(int) $pending['id']]);
$user = $stmt->fetch();
if (!$user) {
    unset($_SESSION['pending_2fa']);
    redirect('index.php?page=login');
}

$bySms = $user['twofa_method'] === 'sms';
$error = '';
if ($bySms && (empty($_SESSION['sms_login']) || (int) $_SESSION['sms_login']['user'] !== (int) $user['id'])) {
    unset($_SESSION['sms_login']);
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        $error = sms_code_send('sms_login', (int) $user['id'], (string) $user['phone']);
    }
}

$enrolling = !$bySms && empty($user['totp_secret_enc']);
$secretB32 = '';
$lastStep = null;
if ($bySms) {
    // Kod przychodzi SMS-em - sekret aplikacji nie jest potrzebny.
} elseif ($enrolling) {
    // Nowy sekret trzymamy w sesji do chwili poprawnego kodu; dopiero wtedy zapisujemy go w bazie.
    if (empty($_SESSION['pending_2fa']['new_secret'])) {
        $_SESSION['pending_2fa']['new_secret'] = totp_secret_new();
    }
    $secretB32 = (string) $_SESSION['pending_2fa']['new_secret'];
} else {
    $secretB32 = (string) totp_secret_from_db($user['totp_secret_enc']);
    $lastStep = $user['totp_last_step'] !== null ? (int) $user['totp_last_step'] : null;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_POST['cancel'])) {
        unset($_SESSION['pending_2fa'], $_SESSION['sms_login']);
        redirect('index.php?page=login');
    }

    if ($bySms && isset($_POST['resend'])) {
        if (sms_code_wait('sms_login') === 0) {
            $_SESSION['sms_login_error'] = sms_code_send('sms_login', (int) $user['id'], (string) $user['phone']);
        }
        redirect('index.php?page=login_2fa');
    }
    if ($bySms && sms_code_check('sms_login', (int) $user['id'], (string) ($_POST['code'] ?? ''))) {
        complete_login($user);
        redirect('index.php');
    }

    $step = $bySms ? null : totp_match(totp_base32_decode($secretB32), (string) ($_POST['code'] ?? ''), $lastStep);
    if ($step !== null) {
        if ($enrolling) {
            $pdo->prepare('UPDATE users SET totp_secret_enc = ?, totp_last_step = ? WHERE id = ?')
                ->execute([scan_encrypt($secretB32), $step, (int) $user['id']]);
            log_event('auth', '2fa_enrolled', 'Dodano dwuetapowe logowanie (skan kodu QR)', 'info', ['email' => $user['email']]);
        } else {
            $pdo->prepare('UPDATE users SET totp_last_step = ? WHERE id = ?')->execute([$step, (int) $user['id']]);
        }
        complete_login($user);
        redirect('index.php');
    }

    $_SESSION['pending_2fa']['tries'] = (int) ($_SESSION['pending_2fa']['tries'] ?? 0) + 1;
    log_event('auth', 'login_2fa_failed', 'Nieprawidłowy kod 2FA', 'warning', ['email' => $user['email']]);
    if ($_SESSION['pending_2fa']['tries'] >= TOTP_MAX_TRIES) {
        unset($_SESSION['pending_2fa'], $_SESSION['sms_login']);
        redirect('index.php?page=login');
    }
    $error = t('Nieprawidłowy kod. Spróbuj ponownie (pozostało prób: {n}).', ['n' => TOTP_MAX_TRIES - $_SESSION['pending_2fa']['tries']]);
}

if (!empty($_SESSION['sms_login_error'])) {
    $error = (string) $_SESSION['sms_login_error'];
}
unset($_SESSION['sms_login_error']);
$smsWait = $bySms ? sms_code_wait('sms_login') : 0;
$uri = totp_uri($user['email'], $secretB32);
$spaced = trim(chunk_split($secretB32, 4, ' '));
?>
<!doctype html>
<html lang="<?= e(i18n_lang()) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e(app_name()) ?> | <?= te('Kod 2FA') ?></title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
    <link rel="stylesheet" href="assets/lang.css?v=2">
</head>
<body class="hold-transition login-page">
<div class="login-box" style="width: 420px;">
    <div class="login-logo"><b>SIEM</b>DB</div>
    <?= render_language_switch('justify-content-center mb-3') ?>
    <div class="card">
        <div class="card-body login-card-body">
            <?php if ($enrolling): ?>
                <p class="login-box-msg"><strong><?= te('Pierwsze logowanie z kodem 2FA') ?></strong></p>
                <ol class="small pl-3">
                    <li><?= th('W aplikacji uwierzytelniającej (np. Microsoft Authenticator) wybierz <em>Dodaj konto</em> → <em>Konto służbowe lub szkolne / inne</em>.') ?></li>
                    <li><?= te('Zeskanuj poniższy kod QR.') ?></li>
                    <li><?= te('Wpisz 6-cyfrowy kod z aplikacji.') ?></li>
                </ol>
                <div class="text-center mb-2"><div id="totp-qr" class="d-inline-block bg-white p-2"></div></div>
                <p class="small text-muted text-center mb-1"><?= te('Bez skanera wpisz klucz ręcznie:') ?></p>
                <p class="text-center font-monospace small mb-3"><?= e($spaced) ?></p>
            <?php elseif ($bySms): ?>
                <p class="login-box-msg"><?= isset($_SESSION['sms_login']) ? te('Wpisz 6-cyfrowy kod z SMS wysłanego na numer {phone}', ['phone' => phone_mask((string) $user['phone'])]) : te('Logowanie kodem z SMS') ?></p>
            <?php else: ?>
                <p class="login-box-msg"><?= te('Wpisz 6-cyfrowy kod z aplikacji uwierzytelniającej') ?></p>
            <?php endif; ?>

            <?php if ($error): ?>
                <div class="alert alert-danger"><?= e($error) ?></div>
            <?php endif; ?>

            <form method="post" autocomplete="off">
                <div class="input-group mb-3">
                    <input type="text" name="code" class="form-control text-center" placeholder="123456" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" autofocus required>
                    <div class="input-group-append"><div class="input-group-text"><span class="fas fa-mobile-alt"></span></div></div>
                </div>
                <button type="submit" class="btn btn-primary btn-block"><?= te('Potwierdź') ?></button>
            </form>
            <?php if ($bySms): ?>
            <form method="post" class="mt-2">
                <button type="submit" name="resend" value="1" class="btn btn-default btn-block btn-sm" id="sms-resend" data-wait="<?= $smsWait ?>"<?= $smsWait ? ' disabled' : '' ?>><?= te('Wyślij nowy kod') ?> <span></span></button>
            </form>
            <script>
                (function () {
                    var button = document.getElementById('sms-resend'), left = Number(button.dataset.wait), label = button.querySelector('span');
                    (function tick() {
                        label.textContent = left > 0 ? '(' + left + ' s)' : '';
                        button.disabled = left > 0;
                        if (left-- > 0) { setTimeout(tick, 1000); }
                    })();
                })();
            </script>
            <?php endif; ?>
            <form method="post" class="mt-2">
                <button type="submit" name="cancel" value="1" class="btn btn-link btn-block btn-sm"><?= te('Wróć do logowania') ?></button>
            </form>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.6.2/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/js/adminlte.min.js"></script>
<?php if ($enrolling): ?>
<script src="https://cdn.jsdelivr.net/npm/qrcodejs@1.0.0/qrcode.min.js"></script>
<script>
    new QRCode(document.getElementById('totp-qr'), {
        text: <?= json_encode($uri, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?>,
        width: 200,
        height: 200,
        correctLevel: QRCode.CorrectLevel.M
    });
</script>
<?php endif; ?>
</body>
</html>
