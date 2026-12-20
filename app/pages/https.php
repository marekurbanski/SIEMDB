<?php

/** HTTPS portalu: certyfikat własny, prośba o certyfikat (CSR), wgranie certyfikatu domeny, przekierowanie z HTTP. */

if (!user_is_admin_role()) {
    render_forbidden(t('HTTPS i domena'), t('ustawień aplikacji'), 'https');
    return;
}

if (($file = (string) ($_GET['download'] ?? '')) !== '') {
    $pem = (string) setting_get($file === 'csr' ? 'https_csr' : 'https_cert', '');
    if ($pem === '') {
        redirect('index.php?page=https');
    }
    header('Content-Type: application/x-pem-file');
    header('Content-Disposition: attachment; filename="' . ($file === 'csr' ? 'siemdb.csr' : 'siemdb.crt') . '"');
    echo $pem;
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=https', function (string $action): array {
        $applied = fn (string $text): array => [$text . ' ' . (tls_wait_applied() ? t('Serwer WWW już go używa.') : t('Serwer WWW jeszcze go nie wczytał – odśwież stronę za chwilę.'))];
        $upload = function (string $field): string {
            $f = $_FILES[$field] ?? null;
            if (!$f || ($f['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
                return '';
            }
            if ($f['error'] !== UPLOAD_ERR_OK || $f['size'] > 200000 || !is_uploaded_file($f['tmp_name'])) {
                throw new RuntimeException(t('Nie udało się wczytać pliku.'));
            }
            return (string) file_get_contents($f['tmp_name']);
        };
        if ($action === 'self_signed') {
            $names = tls_parse_names((string) ($_POST['names'] ?? ''));
            [$cert, $key] = tls_self_signed($names);
            tls_store($cert, $key, 'self');
            log_event('settings', 'https_self', 'Utworzono własny certyfikat HTTPS: ' . implode(', ', $names), 'warning');
            return $applied(t('Utworzono własny certyfikat.'));
        }
        if ($action === 'csr') {
            $names = tls_parse_names((string) ($_POST['names'] ?? ''));
            tls_create_csr($names);
            log_event('settings', 'https_csr', 'Utworzono prośbę o certyfikat: ' . implode(', ', $names));
            return [t('Prośba o certyfikat jest gotowa. Pobierz ją i wyślij do urzędu certyfikacji.')];
        }
        if ($action === 'upload') {
            $cert = $upload('cert');
            if ($cert === '') {
                throw new RuntimeException(t('Wybierz plik certyfikatu.'));
            }
            $keyText = $upload('key');
            if ($keyText !== '') {
                $key = tls_read_key($keyText, (string) ($_POST['key_password'] ?? ''));
                $chain = tls_check_pair($cert . "\n" . $upload('chain'), $key);
            } else {
                // Bez pliku klucza: klucz z prośby o certyfikat albo dotychczasowy (odnowienie tym samym kluczem).
                $keys = array_filter([setting_get('https_csr_key_enc'), setting_get('https_key_enc')]);
                $all = $cert . "\n" . $upload('chain');
                $chain = null;
                foreach ($keys as $enc) {
                    try {
                        $chain = tls_check_pair($all, $key = scan_decrypt($enc));
                        break;
                    } catch (RuntimeException $e) {
                        $problem = $e;
                    }
                }
                if ($chain === null) {
                    throw ($problem ?? null) && $problem->getMessage() !== t('Certyfikat nie pasuje do klucza.') ? $problem : new RuntimeException(t('Certyfikat nie pasuje do klucza z prośby ani do obecnego. Dołącz plik klucza.'));
                }
            }
            tls_store($chain, $key, 'upload');
            setting_set('https_csr', null);
            setting_set('https_csr_key_enc', null);
            log_event('settings', 'https_upload', 'Wgrano certyfikat HTTPS: ' . implode(', ', tls_current()['names'] ?? []), 'warning');
            return $applied(t('Wgrano certyfikat.'));
        }
        if ($action === 'redirect') {
            $on = !empty($_POST['https_redirect']);
            if ($on && !request_is_https()) {
                throw new RuntimeException(t('Otwórz portal po HTTPS i włącz przekierowanie stamtąd – to sprawdza, że HTTPS działa z Twojej przeglądarki.'));
            }
            setting_set('https_redirect', $on ? '1' : '0');
            log_event('settings', 'https_redirect', 'Przekierowanie HTTP na HTTPS: ' . ($on ? 'włączone' : 'wyłączone'), 'warning');
            return [$on ? t('Przekierowanie włączone.') : t('Przekierowanie wyłączone.')];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$info = tls_current();
$state = tls_server_state();
$host = tls_request_host() ?: 'localhost';
$url = request_is_https() ? 'https://' . $_SERVER['HTTP_HOST'] : tls_url($host);
$csrInfo = setting_get('https_csr');
$hidden = '<input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '">';
$names = array_values(array_unique(array_merge([$host], $info['names'] ?? ['localhost'])));
ob_start();
?>
<?= flash_render() ?>
<?php if (!$state): ?>
    <div class="alert alert-warning"><?= th('Kontener portalu jest w starszej wersji, bez HTTPS. Na serwerze uruchom <code>./run.sh</code>.') ?></div>
<?php elseif (($state['error'] ?? '') === 'port'): ?>
    <div class="alert alert-danger"><?= th('Port {port} jest zajęty przez inny program, więc HTTPS jest wyłączony. Na serwerze uruchom <code>./install.sh --https-port INNY_PORT</code>.', ['port' => tls_port()]) ?></div>
<?php elseif (($state['error'] ?? '') === 'config'): ?>
    <div class="alert alert-danger"><?= te('Serwer WWW odrzucił zapisany certyfikat i używa poprzedniego.') ?></div>
<?php endif; ?>
<div class="row">
<div class="col-lg-6">
    <div class="card">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-lock mr-1"></i><?= te('Obecny certyfikat') ?></h3></div>
        <div class="card-body">
            <p><?= te('Adres HTTPS:') ?> <a href="<?= e($url) ?>"><?= e($url) ?></a><?php if (request_is_https()): ?> <span class="badge badge-success"><?= te('używasz go teraz') ?></span><?php endif; ?></p>
            <?php if ($info): ?>
                <dl class="row mb-0">
                    <dt class="col-sm-4"><?= te('Rodzaj') ?></dt><dd class="col-sm-8"><?= $info['self'] ? te('własny (self-signed)') : te('wydany przez: {issuer}', ['issuer' => $info['issuer']]) ?></dd>
                    <dt class="col-sm-4"><?= te('Nazwy i adresy') ?></dt><dd class="col-sm-8"><?= e(implode(', ', $info['names'])) ?></dd>
                    <dt class="col-sm-4"><?= te('Ważny do') ?></dt><dd class="col-sm-8"><?= e(date('Y-m-d', $info['to'])) ?> <span class="badge badge-<?= $info['days'] < 0 ? 'danger' : ($info['days'] <= TLS_RENEW_DAYS ? 'warning' : 'light border') ?>"><?= $info['days'] < 0 ? te('wygasł') : te('{n} dni', ['n' => $info['days']]) ?></span></dd>
                    <dt class="col-sm-4">SHA-256</dt><dd class="col-sm-8 small text-break"><code><?= e(strtoupper(implode(':', str_split($info['fingerprint'], 2)))) ?></code></dd>
                </dl>
                <?php if ($info['self']): ?><p class="text-muted small mt-2 mb-0"><?= te('Przeglądarka ostrzega przed własnym certyfikatem, dopóki nie dodasz go do zaufanych. Odnawia się sam.') ?></p><?php endif; ?>
            <?php else: ?>
                <p class="text-muted mb-0"><?= te('Jeszcze go nie ma.') ?></p>
            <?php endif; ?>
        </div>
        <?php if ($info): ?><div class="card-footer"><a class="btn btn-default btn-sm" href="index.php?page=https&amp;download=cert"><i class="fas fa-download mr-1"></i><?= te('Pobierz certyfikat') ?></a></div><?php endif; ?>
    </div>
    <div class="card">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-random mr-1"></i><?= te('Przekierowanie') ?></h3></div>
        <form method="post">
            <?= $hidden ?><input type="hidden" name="action" value="redirect">
            <div class="card-body">
                <div class="custom-control custom-checkbox">
                    <input type="checkbox" class="custom-control-input" id="https-redirect" name="https_redirect" value="1"<?= setting_get('https_redirect') === '1' ? ' checked' : '' ?>>
                    <label class="custom-control-label" for="https-redirect"><?= te('Przekierowuj strony z HTTP na HTTPS') ?></label>
                    <div class="form-help"><?= te('Włączysz je tylko wtedy, gdy otworzysz portal po HTTPS. Agenty i API dalej mogą używać HTTP.') ?></div>
                </div>
            </div>
            <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
        </form>
    </div>
</div>
<div class="col-lg-6">
    <div class="card">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-magic mr-1"></i><?= te('Wygeneruj') ?></h3></div>
        <form method="post">
            <?= $hidden ?>
            <div class="card-body">
                <div class="form-group mb-0">
                    <label for="tls-names"><?= te('Nazwy i adresy portalu') ?></label>
                    <textarea class="form-control" id="tls-names" name="names" rows="3" required><?= e(implode("\n", $names)) ?></textarea>
                    <small class="form-text text-muted"><?= te('Jedna w wierszu: domena, nazwa hosta albo adres IP. Pierwsza jest nazwą główną.') ?></small>
                </div>
            </div>
            <div class="card-footer">
                <button class="btn btn-primary" name="action" value="self_signed" onclick="return confirm(<?= tj('Zastąpić obecny certyfikat nowym, własnym?') ?>)"><i class="fas fa-certificate mr-1"></i><?= te('Utwórz własny certyfikat') ?></button>
                <button class="btn btn-default" name="action" value="csr"><i class="fas fa-file-signature mr-1"></i><?= te('Utwórz prośbę (CSR)') ?></button>
                <p class="text-muted small mt-2 mb-0"><?= te('CSR wysyłasz do urzędu certyfikacji, gdy chcesz certyfikat dla domeny, a nie masz jeszcze klucza. Klucz zostaje w portalu.') ?></p>
                <?php if ($csrInfo): ?><p class="mt-2 mb-0"><a href="index.php?page=https&amp;download=csr"><i class="fas fa-download mr-1"></i><?= te('Pobierz prośbę (CSR)') ?></a> <span class="text-muted small"><?= te('czeka na certyfikat') ?></span></p><?php endif; ?>
            </div>
        </form>
    </div>
    <div class="card">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-upload mr-1"></i><?= te('Wgraj certyfikat domeny') ?></h3></div>
        <form method="post" enctype="multipart/form-data">
            <?= $hidden ?><input type="hidden" name="action" value="upload">
            <div class="card-body">
                <div class="form-group"><label for="tls-cert"><?= te('Certyfikat (PEM: .crt, .pem, .cer)') ?></label><input class="form-control-file" type="file" id="tls-cert" name="cert" required></div>
                <div class="form-group"><label for="tls-chain"><?= te('Certyfikaty pośrednie (jeśli są w osobnym pliku)') ?></label><input class="form-control-file" type="file" id="tls-chain" name="chain"></div>
                <div class="form-group"><label for="tls-key"><?= te('Klucz prywatny (.key)') ?></label><input class="form-control-file" type="file" id="tls-key" name="key"><small class="form-text text-muted"><?= te('Pomiń, jeśli prośbę (CSR) utworzył portal. Klucz jest zapisywany zaszyfrowany i nie da się go stąd pobrać.') ?></small></div>
                <div class="form-group mb-0"><label for="tls-key-pass"><?= te('Hasło klucza (jeśli ma)') ?></label><input class="form-control" type="password" id="tls-key-pass" name="key_password" autocomplete="new-password"></div>
            </div>
            <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-upload mr-1"></i><?= te('Wgraj') ?></button></div>
        </form>
    </div>
</div>
</div>
<?php
render_layout(t('HTTPS i domena'), (string) ob_get_clean(), 'https');
