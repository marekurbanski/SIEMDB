<?php

/**
 * Drugi etap logowania. Przy pierwszym logowaniu po włączeniu 2FA pokazuje kod QR do zeskanowania
 * w aplikacji uwierzytelniającej (np. Microsoft Authenticator); potem wymaga tylko kodu z aplikacji.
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

$enrolling = empty($user['totp_secret_enc']);
if ($enrolling) {
    // Nowy sekret trzymamy w sesji do chwili poprawnego kodu; dopiero wtedy zapisujemy go w bazie.
    if (empty($_SESSION['pending_2fa']['new_secret'])) {
        $_SESSION['pending_2fa']['new_secret'] = totp_secret_new();
    }
    $secretB32 = (string) $_SESSION['pending_2fa']['new_secret'];
    $lastStep = null;
} else {
    $secretB32 = (string) totp_secret_from_db($user['totp_secret_enc']);
    $lastStep = $user['totp_last_step'] !== null ? (int) $user['totp_last_step'] : null;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_POST['cancel'])) {
        unset($_SESSION['pending_2fa']);
        redirect('index.php?page=login');
    }

    $step = totp_match(totp_base32_decode($secretB32), (string) ($_POST['code'] ?? ''), $lastStep);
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
        unset($_SESSION['pending_2fa']);
        redirect('index.php?page=login');
    }
    $error = 'Nieprawidłowy kod. Spróbuj ponownie (pozostało prób: ' . (TOTP_MAX_TRIES - $_SESSION['pending_2fa']['tries']) . ').';
}

$uri = totp_uri($user['email'], $secretB32);
$spaced = trim(chunk_split($secretB32, 4, ' '));
?>
<!doctype html>
<html lang="pl">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e(app_name()) ?> | Kod 2FA</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
</head>
<body class="hold-transition login-page">
<div class="login-box" style="width: 420px;">
    <div class="login-logo"><b>SysMon</b> CMDB</div>
    <div class="card">
        <div class="card-body login-card-body">
            <?php if ($enrolling): ?>
                <p class="login-box-msg"><strong>Pierwsze logowanie z kodem 2FA</strong></p>
                <ol class="small pl-3">
                    <li>W aplikacji uwierzytelniającej (np. Microsoft Authenticator) wybierz <em>Dodaj konto</em> → <em>Konto służbowe lub szkolne / inne</em>.</li>
                    <li>Zeskanuj poniższy kod QR.</li>
                    <li>Wpisz 6-cyfrowy kod z aplikacji.</li>
                </ol>
                <div class="text-center mb-2"><div id="totp-qr" class="d-inline-block bg-white p-2"></div></div>
                <p class="small text-muted text-center mb-1">Bez skanera wpisz klucz ręcznie:</p>
                <p class="text-center font-monospace small mb-3"><?= e($spaced) ?></p>
            <?php else: ?>
                <p class="login-box-msg">Wpisz 6-cyfrowy kod z aplikacji uwierzytelniającej</p>
            <?php endif; ?>

            <?php if ($error): ?>
                <div class="alert alert-danger"><?= e($error) ?></div>
            <?php endif; ?>

            <form method="post" autocomplete="off">
                <div class="input-group mb-3">
                    <input type="text" name="code" class="form-control text-center" placeholder="123456" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autofocus required>
                    <div class="input-group-append"><div class="input-group-text"><span class="fas fa-mobile-alt"></span></div></div>
                </div>
                <button type="submit" class="btn btn-primary btn-block">Potwierdź</button>
            </form>
            <form method="post" class="mt-2">
                <button type="submit" name="cancel" value="1" class="btn btn-link btn-block btn-sm">Wróć do logowania</button>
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
