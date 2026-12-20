<?php

/** Moje konto: własne hasło, numer telefonu i sposób drugiego etapu logowania (aplikacja albo SMS). */

$me = current_user_record();
$pdo = db();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=account', function (string $action) use ($me, $pdo): array {
        $id = (int) $me['id'];
        $confirm = function () use ($me, $id): void {
            if (!throttle_ok('account:' . $id, 10, 900)) {
                throw new RuntimeException(t('Za dużo prób. Spróbuj ponownie za kwadrans.'));
            }
            if (!password_verify((string) ($_POST['current'] ?? ''), (string) $me['password_hash'])) {
                throw new RuntimeException(t('Nieprawidłowe obecne hasło.'));
            }
        };
        if ($action === 'password') {
            $confirm();
            $new = (string) ($_POST['password'] ?? '');
            if ($new !== (string) ($_POST['password2'] ?? '')) {
                throw new RuntimeException(t('Hasła nie są takie same.'));
            }
            password_require($new, (string) $me['email']);
            password_set($id, $new);
            $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = ?');
            $stmt->execute([$id]);
            $_SESSION['user']['mark'] = password_session_mark((string) $stmt->fetchColumn());
            log_event('auth', 'password_change', 'Zmieniono własne hasło', 'warning');
            return [t('Hasło zmienione. W innych przeglądarkach trzeba zalogować się ponownie.')];
        }
        if ($action === 'sms_start') {
            $confirm();
            $phone = phone_normalize((string) ($_POST['phone'] ?? ''));
            if ($phone === null) {
                throw new RuntimeException(t('Niepoprawny numer telefonu.'));
            }
            if (($error = sms_code_send('sms_setup', $id, $phone)) !== '') {
                throw new RuntimeException($error);
            }
            return [t('Wysłano kod na numer {phone}. Wpisz go poniżej.', ['phone' => phone_mask($phone)]), 'index.php?page=account&step=sms'];
        }
        if ($action === 'sms_confirm') {
            $phone = (string) ($_SESSION['sms_setup']['phone'] ?? '');
            if (!sms_code_check('sms_setup', $id, (string) ($_POST['code'] ?? ''))) {
                return isset($_SESSION['sms_setup']) ? throw new RuntimeException(t('Nieprawidłowy albo przeterminowany kod.')) : throw new RuntimeException(t('Wyślij kod jeszcze raz.'));
            }
            $pdo->prepare("UPDATE users SET phone = ?, twofa_method = 'sms', totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?")->execute([$phone, $id]);
            log_event('auth', '2fa_method', 'Zmieniono sposób logowania na SMS', 'warning');
            return [t('Od teraz logujesz się kodem z SMS.')];
        }
        if ($action === 'app_start') {
            $confirm();
            $_SESSION['app_setup'] = ['secret' => totp_secret_new(), 'at' => time(), 'tries' => 0];
            return ['', 'index.php?page=account&step=app'];
        }
        if ($action === 'app_confirm') {
            $setup = $_SESSION['app_setup'] ?? null;
            if (!$setup || time() - $setup['at'] > 900 || $setup['tries'] >= TOTP_MAX_TRIES) {
                unset($_SESSION['app_setup']);
                throw new RuntimeException(t('Zacznij od nowa – kod QR stracił ważność.'));
            }
            $_SESSION['app_setup']['tries']++;
            $step = totp_match(totp_base32_decode($setup['secret']), (string) ($_POST['code'] ?? ''), null);
            if ($step === null) {
                flash_set('danger', t('Nieprawidłowy kod. Sprawdź, czy telefon ma poprawny czas.'));
                return ['', 'index.php?page=account&step=app'];
            }
            unset($_SESSION['app_setup']);
            $pdo->prepare("UPDATE users SET twofa_method = 'app', totp_secret_enc = ?, totp_last_step = ? WHERE id = ?")->execute([scan_encrypt($setup['secret']), $step, $id]);
            log_event('auth', '2fa_method', 'Ustawiono logowanie kodem z aplikacji', 'warning');
            return [t('Od teraz logujesz się kodem z aplikacji.')];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$csrf = sysmon_csrf();
$step = (string) ($_GET['step'] ?? '');
$bySms = $me['twofa_method'] === 'sms';
$hidden = '<input type="hidden" name="csrf" value="' . e($csrf) . '">';
ob_start();
?>
<?= flash_render() ?>
<div class="row">
    <div class="col-lg-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-user mr-1"></i><?= e($me['name']) ?></h3></div>
            <div class="card-body">
                <dl class="row mb-0">
                    <dt class="col-sm-4"><?= te('E-mail (login)') ?></dt><dd class="col-sm-8"><?= e($me['email']) ?></dd>
                    <dt class="col-sm-4"><?= te('Profil') ?></dt><dd class="col-sm-8"><?= e(profile_label(current_profile())) ?></dd>
                    <dt class="col-sm-4"><?= te('Telefon') ?></dt><dd class="col-sm-8 mb-0"><?= $me['phone'] ? e('+' . $me['phone']) : '<span class="text-muted">' . te('nie podano') . '</span>' ?></dd>
                </dl>
            </div>
        </div>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-key mr-1"></i><?= te('Zmiana hasła') ?></h3></div>
            <form method="post" action="index.php?page=account">
                <?= $hidden ?><input type="hidden" name="action" value="password">
                <div class="card-body">
                    <div class="form-group"><label for="a-current"><?= te('Obecne hasło') ?></label><input class="form-control" type="password" id="a-current" name="current" autocomplete="current-password" required></div>
                    <div class="form-group mb-2"><label for="a-pass"><?= te('Nowe hasło') ?></label><input class="form-control" type="password" id="a-pass" name="password" autocomplete="new-password" required></div>
                    <div class="mb-3"><?= render_password_rules('a-pass') ?></div>
                    <div class="form-group mb-0"><label for="a-pass2"><?= te('Powtórz nowe hasło') ?></label><input class="form-control" type="password" id="a-pass2" name="password2" autocomplete="new-password" required></div>
                </div>
                <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zmień hasło') ?></button></div>
            </form>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-mobile-alt mr-1"></i><?= te('Drugi etap logowania') ?></h3></div>
            <div class="card-body">
                <p><?= te('Teraz') ?>: <strong><?= $bySms ? te('kod z SMS') . ' (' . e(phone_mask((string) $me['phone'])) . ')' : te('kod z aplikacji (np. Microsoft Authenticator)') ?></strong></p>
                <?php if ($step === 'sms' && isset($_SESSION['sms_setup'])): ?>
                    <form method="post" action="index.php?page=account" autocomplete="off">
                        <?= $hidden ?><input type="hidden" name="action" value="sms_confirm">
                        <div class="form-group"><label for="a-code"><?= te('Kod z SMS') ?></label><input class="form-control" id="a-code" name="code" inputmode="numeric" maxlength="7" autocomplete="one-time-code" autofocus required style="max-width: 12rem"></div>
                        <button class="btn btn-primary"><?= te('Potwierdź') ?></button> <a class="btn btn-default" href="index.php?page=account"><?= te('Anuluj') ?></a>
                    </form>
                <?php elseif ($step === 'app' && isset($_SESSION['app_setup'])): ?>
                    <?php $secret = (string) $_SESSION['app_setup']['secret']; ?>
                    <p><?= te('Zeskanuj poniższy kod QR.') ?></p>
                    <div id="totp-qr" class="d-inline-block bg-white p-2 mb-2" data-uri="<?= e(totp_uri((string) $me['email'], $secret)) ?>"></div>
                    <p class="small text-muted"><?= te('Bez skanera wpisz klucz ręcznie:') ?> <code><?= e(trim(chunk_split($secret, 4, ' '))) ?></code></p>
                    <form method="post" action="index.php?page=account" autocomplete="off">
                        <?= $hidden ?><input type="hidden" name="action" value="app_confirm">
                        <div class="form-group"><label for="a-code"><?= te('Wpisz 6-cyfrowy kod z aplikacji.') ?></label><input class="form-control" id="a-code" name="code" inputmode="numeric" maxlength="7" autocomplete="one-time-code" autofocus required style="max-width: 12rem"></div>
                        <button class="btn btn-primary"><?= te('Potwierdź') ?></button> <a class="btn btn-default" href="index.php?page=account"><?= te('Anuluj') ?></a>
                    </form>
                    <?php layout_add_script('https://cdn.jsdelivr.net/npm/qrcodejs@1.0.0/qrcode.min.js'); layout_add_script('assets/account.js?v=1'); ?>
                <?php else: ?>
                    <form method="post" action="index.php?page=account">
                        <?= $hidden ?>
                        <div class="form-group"><label for="a-cur2"><?= te('Obecne hasło') ?></label><input class="form-control" type="password" id="a-cur2" name="current" autocomplete="current-password" required></div>
                        <div class="form-group"><label for="a-phone"><?= te('Numer telefonu (dla SMS)') ?></label><input class="form-control" type="tel" id="a-phone" name="phone" value="<?= $me['phone'] ? e('+' . $me['phone']) : '' ?>" placeholder="+48 600 000 000"<?= sms_configured() ? '' : ' disabled' ?>></div>
                        <button class="btn btn-default" name="action" value="app_start"><i class="fas fa-qrcode mr-1"></i><?= $bySms ? te('Przejdź na aplikację') : te('Przenieś aplikację na nowy telefon') ?></button>
                        <button class="btn btn-default" name="action" value="sms_start"<?= sms_configured() ? '' : ' disabled' ?>><i class="fas fa-sms mr-1"></i><?= $bySms ? te('Zmień numer') : te('Przejdź na SMS') ?></button>
                        <?php if (!sms_configured()): ?><p class="small text-muted mt-2 mb-0"><?= te('SMS będzie dostępny, gdy administrator go skonfiguruje.') ?></p><?php endif; ?>
                    </form>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>
<?php
layout_add_script('assets/password.js?v=1');
render_layout(t('Moje konto'), (string) ob_get_clean(), 'account');
