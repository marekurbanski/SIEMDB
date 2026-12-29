<?php

/** Eksport bazy do pliku i czyszczenie całej bazy. Pobranie i czyszczenie wymagają ponownego wpisania hasła. */

if (!user_is_admin_role()) {
    render_forbidden(t('Eksport i czyszczenie'), t('ustawień aplikacji'), 'backup');
    return;
}
$me = current_user_record();
$checkPassword = function () use ($me): void {
    if (!throttle_ok('backup:' . $me['id'], 10, 900)) {
        throw new RuntimeException(t('Za dużo prób. Spróbuj ponownie za kwadrans.'));
    }
    if (!password_verify((string) ($_POST['password'] ?? ''), (string) $me['password_hash'])) {
        throw new RuntimeException(t('Nieprawidłowe hasło.'));
    }
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=backup', function (string $action) use ($me, $checkPassword): array {
        if ($action === 'export') {
            $checkPassword();
            $groups = backup_groups_pick(array_keys((array) ($_POST['groups'] ?? [])));
            $name = backup_create('export', !empty($_POST['history']), $groups ?? array_keys(backup_groups()));
            log_event('settings', 'export', 'Wyeksportowano bazę do pliku', 'warning', ['plik' => $name, 'grupy' => $groups === null ? 'wszystkie' : implode(', ', $groups)]);
            return [t('Kopia gotowa: {name}. Pobierz ją z listy poniżej.', ['name' => $name])];
        }
        if ($action === 'download') {
            $checkPassword();
            $path = backup_path((string) ($_POST['file'] ?? ''));
            log_event('settings', 'export_download', 'Pobrano kopię bazy', 'warning', ['plik' => basename($path)]);
            session_write_close();
            while (ob_get_level()) {
                ob_end_clean();
            }
            header('Content-Type: application/gzip');
            header('Content-Disposition: attachment; filename="' . basename($path) . '"');
            header('Content-Length: ' . filesize($path));
            header('Cache-Control: no-store');
            readfile($path);
            exit;
        }
        if ($action === 'delete') {
            $path = backup_path((string) ($_POST['file'] ?? ''));
            unlink($path);
            log_event('settings', 'export_delete', 'Usunięto kopię bazy z serwera', 'warning', ['plik' => basename($path)]);
            return [t('Usunięto kopię z serwera.')];
        }
        if ($action === 'wipe_prepare') {
            unset($_SESSION['wipe']);
            $mode = (string) ($_POST['mode'] ?? '');
            if (!in_array($mode, ['devices', 'data', 'all'], true)) {
                throw new RuntimeException(t('Wybierz, co ma zostać wyczyszczone.'));
            }
            $checkPassword();
            $_SESSION['wipe'] = ['mode' => $mode, 'at' => time(), 'nonce' => bin2hex(random_bytes(16))];
            return ['', 'index.php?page=backup&confirm=1#wipe'];
        }
        if ($action === 'wipe_run') {
            $wipe = $_SESSION['wipe'] ?? null;
            if (!$wipe || time() - $wipe['at'] > 300 || !hash_equals($wipe['nonce'], (string) ($_POST['nonce'] ?? ''))) {
                unset($_SESSION['wipe']);
                throw new RuntimeException(t('Minęło 5 minut od wpisania hasła. Zacznij od nowa.'));
            }
            if (empty($_POST['sure']) || trim((string) ($_POST['phrase'] ?? '')) !== WIPE_PHRASE) {
                throw new RuntimeException(t('Nic nie usunięto: zaznacz potwierdzenie i przepisz dokładnie {phrase}.', ['phrase' => WIPE_PHRASE]));
            }
            unset($_SESSION['wipe']);
            [$backup, $rows] = wipe_database($wipe['mode'], (int) $me['id']);
            log_event('settings', 'wipe', 'Wyczyszczono bazę (' . (['devices' => 'same urządzenia', 'data' => 'same dane', 'all' => 'wszystko'][$wipe['mode']] ?? $wipe['mode']) . '), kopia: ' . $backup, 'warning', ['wierszy' => $rows]);
            return [t('Baza wyczyszczona. Kopia sprzed czyszczenia: {name}.', ['name' => $backup])];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$csrf = sysmon_csrf();
$wipe = $_SESSION['wipe'] ?? null;
$confirm = !empty($_GET['confirm']) && $wipe && time() - $wipe['at'] <= 300;
$files = backup_list();
ob_start();
?>
<?= flash_render() ?>
<div class="row">
    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-download mr-1"></i><?= te('Eksport bazy do pliku') ?></h3></div>
            <form method="post" action="index.php?page=backup">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="export">
                <div class="card-body">
                    <p><?= te('Plik zawiera całą bazę, klucz szyfrujący i załączniki. Da się go wczytać poleceniem') ?> <code>./run.sh import plik.tar.gz</code>.</p>
                    <p class="text-danger"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('Z takiego pliku można odczytać wszystkie zapisane hasła. Trzymaj go w bezpiecznym miejscu.') ?></p>
                    <p class="text-muted small"><?= th('Bez pliku <code>.env</code> i kluczy tunelu agentów – te ma tylko kopia z polecenia <code>./run.sh export</code>.') ?></p>
                    <p class="mb-1"><strong><?= te('Co ma trafić do pliku') ?></strong></p>
                    <?php foreach (backup_groups() as $code => [$label, $hint]): ?>
                        <div class="custom-control custom-checkbox mb-1"><input type="checkbox" class="custom-control-input" id="b-g-<?= e($code) ?>" name="groups[<?= e($code) ?>]" value="1" checked><label class="custom-control-label" for="b-g-<?= e($code) ?>"><?= e($label) ?><br><span class="text-muted small font-weight-normal"><?= e($hint) ?></span></label></div>
                    <?php endforeach; ?>
                    <p class="text-muted small mt-2"><?= th('Wszystko zaznaczone = pełna kopia. Kopia części danych przy imporcie podmienia tylko swoje tabele, resztę bazy i klucz szyfrujący zostawia, a zapisane w niej hasła przeszyfrowuje na klucz docelowego portalu. Wczytuj ją na portal w tej samej wersji; powiązania z danymi, których w pliku nie ma (np. automatyzacja wskazująca urządzenie), trafią w pustkę albo w inny wpis.') ?></p>
                    <div class="custom-control custom-checkbox mb-3"><input type="checkbox" class="custom-control-input" id="b-history" name="history" value="1" checked><label class="custom-control-label" for="b-history"><?= te('z historią (wykresy, dostępność, logi)') ?></label></div>
                    <div class="form-group mb-0" style="max-width: 20rem"><label for="b-pass"><?= te('Twoje hasło') ?></label><input class="form-control" type="password" id="b-pass" name="password" autocomplete="current-password" required></div>
                </div>
                <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-file-archive mr-1"></i><?= te('Utwórz kopię') ?></button></div>
            </form>
        </div>
    </div>
    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-archive mr-1"></i><?= te('Kopie na serwerze') ?></h3></div>
            <div class="card-body p-0">
                <?php if (!$files): ?><p class="text-muted p-3 mb-0"><?= te('Nie ma jeszcze żadnej kopii.') ?></p><?php endif; ?>
                <?php foreach ($files as $name => $file): ?>
                    <form method="post" action="index.php?page=backup" class="backup-row">
                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="file" value="<?= e($name) ?>">
                        <div class="backup-name"><strong><?= date('Y-m-d H:i', $file['at']) ?></strong> <span class="text-muted"><?= e(number_format($file['size'] / 1048576, 1, i18n_dec(), ' ')) ?> MB</span><div class="small text-muted text-break"><?= e($name) ?></div></div>
                        <input class="form-control form-control-sm" type="password" name="password" autocomplete="current-password" placeholder="<?= te('Twoje hasło') ?>" aria-label="<?= te('Twoje hasło') ?>">
                        <button class="btn btn-sm btn-primary" name="action" value="download"><i class="fas fa-download mr-1"></i><?= te('Pobierz') ?></button>
                        <button class="btn btn-sm btn-outline-danger" name="action" value="delete" aria-label="<?= te('Usuń') ?>" onclick="return confirm(<?= tj('Usunąć tę kopię z serwera? Nie da się tego cofnąć.') ?>);"><i class="fas fa-trash"></i></button>
                    </form>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
</div>

<div class="card card-outline card-danger" id="wipe">
    <div class="card-header"><h3 class="card-title text-danger"><i class="fas fa-bomb mr-1"></i><?= te('Czyszczenie całej bazy') ?></h3></div>
    <?php if ($confirm): ?>
        <?php $tables = array_filter(wipe_tables($wipe['mode'])); arsort($tables); ?>
        <form method="post" action="index.php?page=backup">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="wipe_run"><input type="hidden" name="nonce" value="<?= e($wipe['nonce']) ?>">
            <div class="card-body">
                <p class="mb-1"><strong><?= te('Krok 2 z 2. Zostanie usunięte:') ?></strong> <?= $wipe['mode'] === 'all' ? te('wszystko poza Twoim kontem') : ($wipe['mode'] === 'devices' ? te('urządzenia i zebrane o nich dane, reszta zostaje') : te('wszystkie dane, konta i ustawienia zostają')) ?></p>
                <p><?= te('Wierszy w bazie') ?>: <strong><?= number_format(array_sum($tables), 0, '', ' ') ?></strong>, <?= te('tabel') ?>: <strong><?= count($tables) ?></strong>. <?= te('Usunięte zostaną też pliki załączników.') ?></p>
                <details class="mb-3"><summary><?= te('Pokaż tabele') ?></summary><div class="small text-muted mt-1"><?php foreach ($tables as $table => $count): ?><span class="mr-3 text-nowrap"><?= e($table) ?>: <?= number_format($count, 0, '', ' ') ?></span> <?php endforeach; ?></div></details>
                <div class="custom-control custom-checkbox mb-2"><input type="checkbox" class="custom-control-input" id="w-sure" name="sure" value="1" required><label class="custom-control-label" for="w-sure"><?= te('Rozumiem, że dane znikną z portalu i odzyskam je tylko z kopii.') ?></label></div>
                <div class="form-group mb-0" style="max-width: 24rem"><label for="w-phrase"><?= te('Przepisz') ?>: <code><?= WIPE_PHRASE ?></code></label><input class="form-control" id="w-phrase" name="phrase" autocomplete="off" required></div>
            </div>
            <div class="card-footer"><button class="btn btn-danger"><i class="fas fa-trash mr-1"></i><?= te('Wyczyść bazę') ?></button> <a class="btn btn-default" href="index.php?page=backup"><?= te('Anuluj') ?></a></div>
        </form>
    <?php else: ?>
        <form method="post" action="index.php?page=backup">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="wipe_prepare">
            <div class="card-body">
                <p><?= te('Przed czyszczeniem portal sam zapisze pełną kopię na serwerze. Jeśli kopia się nie uda, nic nie zostanie usunięte.') ?></p>
                <div class="custom-control custom-radio mb-2"><input type="radio" class="custom-control-input" id="w-devices" name="mode" value="devices" required><label class="custom-control-label" for="w-devices"><strong><?= te('Tylko urządzenia') ?></strong><br><span class="text-muted font-weight-normal"><?= te('Znikają urządzenia i wszystko, co o nich zebrano: skany, wykryte hosty, porty, oprogramowanie, historia, monitory, aplikacje, dane dostępowe i konta zapisane przy urządzeniach. Zostają dostępy skanujące, hasła i skrypty RCE, automatyzacje i wykluczenia, projekty, zadania, dokumenty, sieci, VLAN-y, incydenty, użytkownicy i ustawienia.') ?></span></label></div>
                <div class="custom-control custom-radio mb-2"><input type="radio" class="custom-control-input" id="w-data" name="mode" value="data"><label class="custom-control-label" for="w-data"><strong><?= te('Same dane') ?></strong><br><span class="text-muted font-weight-normal"><?= te('Znika cała ewidencja: projekty, urządzenia, sieci, dokumenty, zadania, hasła, skrypty, wyniki skanów, historia i logi. Zostają użytkownicy, profile, ustawienia, powiadomienia, harmonogramy, tłumaczenia, tokeny API i połączenia agentów relay.') ?></span></label></div>
                <div class="custom-control custom-radio mb-3"><input type="radio" class="custom-control-input" id="w-all" name="mode" value="all"><label class="custom-control-label" for="w-all"><strong><?= te('Wszystko') ?></strong><br><span class="text-muted font-weight-normal"><?= te('Jak wyżej, a do tego pozostali użytkownicy, własne profile, ustawienia (także e-mail i SMS), powiadomienia, tokeny i agenty. Zostaje Twoje konto, słowniki i katalog podatności CVE.') ?></span></label></div>
                <div class="form-group mb-0" style="max-width: 20rem"><label for="w-pass"><?= te('Twoje hasło') ?></label><input class="form-control" type="password" id="w-pass" name="password" autocomplete="current-password" required></div>
            </div>
            <div class="card-footer"><button class="btn btn-outline-danger"><?= te('Dalej') ?> <i class="fas fa-chevron-right ml-1"></i></button> <span class="text-muted small ml-2"><?= te('Krok 1 z 2 – jeszcze nic nie usuwa.') ?></span></div>
        </form>
    <?php endif; ?>
</div>
<?php
render_layout(t('Eksport i czyszczenie'), (string) ob_get_clean(), 'backup');
