<?php

/** Konfiguracja poczty (SMTP) i SMS (SMSAPI). Hasło i token są w bazie zaszyfrowane i nigdy nie wracają do przeglądarki. */

if (!user_is_admin_role()) {
    render_forbidden(t('E-mail i SMS'), t('ustawień aplikacji'), 'messaging');
    return;
}
$me = current_user_record();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=messaging', function (string $action) use ($me): array {
        if ($action === 'save_mail') {
            $host = trim((string) ($_POST['smtp_host'] ?? ''));
            $port = (int) ($_POST['smtp_port'] ?? 587);
            $security = (string) ($_POST['smtp_security'] ?? 'starttls');
            $from = trim((string) ($_POST['smtp_from'] ?? ''));
            $user = trim((string) ($_POST['smtp_user'] ?? ''));
            if ($host !== '' && !preg_match('/^[A-Za-z0-9._-]+$/', $host)) {
                throw new RuntimeException(t('Serwer SMTP: sam adres lub nazwa hosta, bez schematu i portu.'));
            }
            if ($port < 1 || $port > 65535 || !isset(MAIL_SECURITY[$security])) {
                throw new RuntimeException(t('Podaj port od 1 do 65535.'));
            }
            if ($host !== '' && !filter_var($from, FILTER_VALIDATE_EMAIL)) {
                throw new RuntimeException(t('Podaj poprawny adres nadawcy.'));
            }
            // Zmiana serwera albo loginu bez podania hasła wysłałaby stare hasło pod nowy adres.
            $changed = $host !== (string) setting_get('smtp_host', '') || $user !== (string) setting_get('smtp_user', '');
            $password = (string) ($_POST['smtp_password'] ?? '');
            if ($password !== '') {
                setting_set('smtp_password_enc', scan_encrypt($password));
            } elseif ($changed || $user === '') {
                setting_set('smtp_password_enc', null);
            }
            foreach (['smtp_host' => $host ?: null, 'smtp_port' => (string) $port, 'smtp_security' => $security, 'smtp_verify' => !empty($_POST['smtp_verify']) ? '1' : '0', 'smtp_user' => $user ?: null, 'smtp_from' => $from ?: null,
                'smtp_from_name' => mb_substr(trim((string) ($_POST['smtp_from_name'] ?? '')), 0, 100) ?: null] as $name => $value) {
                setting_set($name, $value);
            }
            log_event('settings', 'mail_save', 'Zmieniono konfigurację poczty');
            return [t('Zapisano konfigurację poczty.') . ($changed && $password === '' && $user !== '' ? ' ' . t('Serwer albo login się zmienił, więc wpisz hasło ponownie.') : '')];
        }
        if ($action === 'save_portal') {
            $url = rtrim(trim((string) ($_POST['portal_url'] ?? '')), '/');
            if ($url !== '' && !preg_match('~^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[\w./\-]*)?$~', $url)) {
                throw new RuntimeException(t('Adres portalu: pełny adres, np. https://sysmon.firma.pl albo http://192.168.0.10:8080.'));
            }
            setting_set('portal_url', $url ?: null);
            return [t('Zapisano adres portalu.')];
        }
        if ($action === 'save_sms') {
            $from = trim((string) ($_POST['sms_from'] ?? ''));
            if ($from !== '' && !preg_match('/^[A-Za-z0-9 .&@_+-]{3,11}$/', $from)) {
                throw new RuntimeException(t('Nazwa nadawcy SMS: od 3 do 11 znaków, bez polskich liter.'));
            }
            $token = trim((string) ($_POST['sms_token'] ?? ''));
            if (!empty($_POST['sms_clear'])) {
                setting_set('sms_token_enc', null);
            } elseif ($token !== '') {
                if (!preg_match('/^[\x21-\x7E]{10,255}$/', $token)) {
                    throw new RuntimeException(t('Token SMSAPI ma niepoprawny zapis.'));
                }
                setting_set('sms_token_enc', scan_encrypt($token));
            }
            setting_set('sms_from', $from ?: null);
            setting_set('sms_normalize', !empty($_POST['sms_normalize']) ? '1' : '0');
            log_event('settings', 'sms_save', 'Zmieniono konfigurację SMS');
            return [t('Zapisano konfigurację SMS.')];
        }
        if ($action === 'test_mail') {
            $to = trim((string) ($_POST['to'] ?? ''));
            mail_send($to, t('Wiadomość próbna z {app}', ['app' => app_name()]), t('Jeśli to czytasz, wysyłka e-maili z portalu działa.'));
            return [t('Wysłano wiadomość próbną na {to}.', ['to' => $to])];
        }
        if ($action === 'test_sms') {
            $to = trim((string) ($_POST['to'] ?? ''));
            $dry = !empty($_POST['dry']);
            sms_send($to, t('Wiadomość próbna z {app}', ['app' => app_name()]), $dry);
            return [$dry ? t('SMSAPI przyjął wiadomość w trybie testowym (nic nie wysłano).') : t('Wysłano SMS na {to}.', ['to' => $to])];
        }
        if ($action === 'sms_balance') {
            $account = sms_account();
            return [t('Konto SMSAPI: {name}, punktów: {points}', ['name' => $account['name'], 'points' => number_format($account['points'], 2, i18n_dec(), ' ')])];
        }
        if ($action === 'retry') {
            db()->prepare("UPDATE outbox SET status = 'queued', tries = 0, next_at = NOW(), error = NULL WHERE id = ? AND status = 'failed' AND payload_enc IS NOT NULL")->execute([(int) ($_POST['id'] ?? 0)]);
            return [t('Wiadomość wróciła do kolejki.')];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$csrf = sysmon_csrf();
$mail = mail_config();
$hasPassword = (string) setting_get('smtp_password_enc', '') !== '';
$log = db()->query('SELECT o.*, n.name AS notification FROM outbox o LEFT JOIN notifications n ON n.id = o.notification_id ORDER BY o.id DESC LIMIT 200')->fetchAll();
$statusBadge = ['queued' => [t('czeka'), 'warning'], 'sent' => [t('wysłano'), 'success'], 'failed' => [t('błąd'), 'danger']];
$kinds = ['alert' => t('alarm'), 'test' => t('próba'), 'reset' => t('reset hasła')];
$hidden = '<input type="hidden" name="csrf" value="' . e($csrf) . '">';
ob_start();
?>
<?= flash_render() ?>
<div class="row">
    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-envelope mr-1"></i><?= te('E-mail (SMTP)') ?></h3><div class="card-tools"><?= mail_configured() ? badge(t('skonfigurowany'), 'success') : badge(t('nie ustawiono'), 'secondary') ?></div></div>
            <form method="post" action="index.php?page=messaging" autocomplete="off">
                <?= $hidden ?><input type="hidden" name="action" value="save_mail">
                <div class="card-body">
                    <div class="form-row">
                        <div class="form-group col-md-6"><label for="m-host"><?= te('Serwer SMTP') ?></label><input class="form-control" id="m-host" name="smtp_host" value="<?= e($mail['host']) ?>" placeholder="smtp.example.com"></div>
                        <div class="form-group col-md-2"><label for="m-port"><?= te('Port') ?></label><input class="form-control" type="number" id="m-port" name="smtp_port" min="1" max="65535" value="<?= $mail['port'] ?>"></div>
                        <div class="form-group col-md-4"><label for="m-sec"><?= te('Szyfrowanie') ?></label><select class="form-control" id="m-sec" name="smtp_security"><?php foreach (['starttls' => 'STARTTLS (587)', 'tls' => 'SSL/TLS (465)', 'none' => t('brak (25)')] as $key => $label): ?><option value="<?= $key ?>"<?= $mail['security'] === $key ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
                    </div>
                    <div class="form-row">
                        <div class="form-group col-md-6"><label for="m-user"><?= te('Login') ?></label><input class="form-control" id="m-user" name="smtp_user" value="<?= e($mail['user']) ?>" autocomplete="off"></div>
                        <div class="form-group col-md-6"><label for="m-pass"><?= te('Hasło') ?></label><input class="form-control" type="password" id="m-pass" name="smtp_password" autocomplete="new-password" placeholder="<?= $hasPassword ? te('zapisane – wpisz, żeby zmienić') : '' ?>"></div>
                    </div>
                    <div class="form-row">
                        <div class="form-group col-md-6"><label for="m-from"><?= te('Adres nadawcy') ?></label><input class="form-control" type="email" id="m-from" name="smtp_from" value="<?= e($mail['from']) ?>"></div>
                        <div class="form-group col-md-6"><label for="m-name"><?= te('Nazwa nadawcy') ?></label><input class="form-control" id="m-name" name="smtp_from_name" value="<?= e((string) setting_get('smtp_from_name', '')) ?>" placeholder="<?= e(app_name()) ?>"></div>
                    </div>
                    <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="m-verify" name="smtp_verify" value="1"<?= $mail['verify'] ? ' checked' : '' ?>><label class="custom-control-label" for="m-verify"><?= te('Sprawdzaj certyfikat serwera (wyłącz tylko dla własnego serwera w sieci lokalnej)') ?></label></div>
                </div>
                <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
            </form>
            <form method="post" action="index.php?page=messaging" class="card-footer border-top form-inline">
                <?= $hidden ?><input type="hidden" name="action" value="test_mail">
                <label class="mr-2" for="m-to"><?= te('Wyślij próbę na') ?></label><input class="form-control form-control-sm mr-2" type="email" id="m-to" name="to" value="<?= e($me['email']) ?>" required>
                <button class="btn btn-sm btn-default"<?= mail_configured() ? '' : ' disabled' ?>><i class="fas fa-paper-plane mr-1"></i><?= te('Wyślij') ?></button>
            </form>
        </div>
    </div>
    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-sms mr-1"></i>SMS (SMSAPI.pl)</h3><div class="card-tools"><?= sms_configured() ? badge(t('skonfigurowany'), 'success') : badge(t('nie ustawiono'), 'secondary') ?></div></div>
            <form method="post" action="index.php?page=messaging" autocomplete="off">
                <?= $hidden ?><input type="hidden" name="action" value="save_sms">
                <div class="card-body">
                    <div class="form-group"><label for="s-token"><?= te('Token API') ?></label><input class="form-control" type="password" id="s-token" name="sms_token" autocomplete="new-password" placeholder="<?= sms_configured() ? te('zapisany – wpisz, żeby zmienić') : '' ?>"><small class="form-text text-muted"><?= te('Utwórz go w panelu SMSAPI: Ustawienia API → Tokeny API, z uprawnieniem do SMS i do profilu.') ?></small></div>
                    <div class="form-group"><label for="s-from"><?= te('Nazwa nadawcy (pole nadawcy)') ?></label><input class="form-control" id="s-from" name="sms_from" maxlength="11" value="<?= e((string) setting_get('sms_from', '')) ?>"><small class="form-text text-muted"><?= te('Tylko nazwa zatwierdzona w SMSAPI. Puste = domyślna z konta.') ?></small></div>
                    <div class="custom-control custom-checkbox mb-2"><input type="checkbox" class="custom-control-input" id="s-norm" name="sms_normalize" value="1"<?= setting_int('sms_normalize', 1) ? ' checked' : '' ?>><label class="custom-control-label" for="s-norm"><?= te('Zamieniaj polskie znaki na zwykłe (SMS mieści 160 zamiast 70 znaków)') ?></label></div>
                    <?php if (sms_configured()): ?><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="s-clear" name="sms_clear" value="1"><label class="custom-control-label" for="s-clear"><?= te('Usuń zapisany token') ?></label></div><?php endif; ?>
                </div>
                <div class="card-footer d-flex justify-content-between"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button><?php if (sms_configured()): ?><button class="btn btn-default" name="action" value="sms_balance"><i class="fas fa-coins mr-1"></i><?= te('Sprawdź konto i punkty') ?></button><?php endif; ?></div>
            </form>
            <form method="post" action="index.php?page=messaging" class="card-footer border-top form-inline">
                <?= $hidden ?><input type="hidden" name="action" value="test_sms">
                <label class="mr-2" for="s-to"><?= te('Wyślij próbę na') ?></label><input class="form-control form-control-sm mr-2" type="tel" id="s-to" name="to" value="<?= e((string) ($me['phone'] ?? '')) ?>" required>
                <div class="custom-control custom-checkbox mr-2"><input type="checkbox" class="custom-control-input" id="s-dry" name="dry" value="1" checked><label class="custom-control-label" for="s-dry"><?= te('tylko sprawdź (nie wysyłaj)') ?></label></div>
                <button class="btn btn-sm btn-default"<?= sms_configured() ? '' : ' disabled' ?>><i class="fas fa-paper-plane mr-1"></i><?= te('Wyślij') ?></button>
            </form>
        </div>
    </div>
</div>
<div class="card">
    <form method="post" action="index.php?page=messaging" class="card-body">
        <?= $hidden ?><input type="hidden" name="action" value="save_portal">
        <div class="form-row align-items-end">
            <div class="form-group col-md-6 mb-0"><label for="p-url"><?= te('Adres portalu w wiadomościach') ?></label><input class="form-control" id="p-url" name="portal_url" value="<?= e(portal_url()) ?>" placeholder="https://sysmon.firma.pl"><small class="form-text text-muted"><?= te('Z niego powstają linki w e-mailach i powiadomieniach. Bez niego nie działa reset hasła.') ?></small></div>
            <div class="form-group col-md-3 mb-0"><button class="btn btn-primary mb-4"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
        </div>
    </form>
</div>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Ostatnie wiadomości') ?></h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="25">
            <thead><tr><th><?= te('Czas') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Sposób') ?></th><th><?= te('Odbiorca') ?></th><th><?= te('Temat') ?></th><th><?= te('Status') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($log as $row): ?>
                <tr>
                    <td class="text-nowrap"><?= e($row['created_at']) ?></td>
                    <td><?= e($kinds[$row['kind']] ?? $row['kind']) ?><?= $row['notification'] ? '<br><small class="text-muted">' . e($row['notification']) . '</small>' : '' ?></td>
                    <td><?= e(outbox_channel_label($row['channel'])) ?></td>
                    <td class="text-break"><?= e($row['recipient']) ?></td>
                    <td class="text-wrap"><?= e((string) $row['subject']) ?></td>
                    <td><?= badge(...($statusBadge[$row['status']] ?? [$row['status'], 'secondary'])) ?><?= $row['error'] ? '<div class="small text-danger text-wrap">' . e(td($row['error'])) . '</div>' : '' ?></td>
                    <td><?php if ($row['status'] === 'failed' && $row['payload_enc'] !== null): ?><form method="post" action="index.php?page=messaging"><?= $hidden ?><input type="hidden" name="id" value="<?= (int) $row['id'] ?>"><button class="btn btn-xs btn-default text-nowrap" name="action" value="retry"><i class="fas fa-redo mr-1"></i><?= te('Ponów') ?></button></form><?php endif; ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout(t('E-mail i SMS'), (string) ob_get_clean(), 'messaging');
