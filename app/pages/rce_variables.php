<?php

/**
 * RCE → Variables: wgrywanie zestawów (CSV/XLSX) z przypisaniem kolumn, lista zestawów, podgląd, usuwanie.
 * Wymaga manage_inventory (jak cały RCE). Wartości zmiennych są w bazie zaszyfrowane i tu zamaskowane.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (!user_has('manage_inventory')) {
    render_layout('Variables', '<div class="alert alert-warning m-3">' . te('Brak uprawnienia do RCE (wymaga „zarządzanie ewidencją”).') . '</div>', 'rce_variables');
    return;
}

$csrf = sysmon_csrf();
$user = (string) (current_user()['name'] ?? '');
$flash = $_SESSION['rce_flash'] ?? null;
unset($_SESSION['rce_flash']);
$tmpDir = scan_storage_dir() . '/rce-variables-tmp';
if (!is_dir($tmpDir)) {
    @mkdir($tmpDir, 0770, true);
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Formularz wygasł - odśwież stronę i spróbuj ponownie.')];
        redirect('index.php?page=rce_variables');
    }

    if ($action === 'variables_upload') {
        $file = $_FILES['file'] ?? null;
        if (!$file || ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Nie udało się wgrać pliku.')];
            redirect('index.php?page=rce_variables');
        }
        if ($file['size'] > 2 * 1024 * 1024) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Plik jest za duży (limit 2 MB).')];
            redirect('index.php?page=rce_variables');
        }
        try {
            $rows = rce_var_read_file($file['tmp_name'], (string) $file['name']);
        } catch (RuntimeException $e) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
            redirect('index.php?page=rce_variables');
        }
        if (count($rows) < 2) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Plik musi mieć wiersz nagłówków i przynajmniej jeden wiersz danych.')];
            redirect('index.php?page=rce_variables');
        }
        $token = bin2hex(random_bytes(12));
        $headers = array_shift($rows);
        file_put_contents($tmpDir . '/' . $token . '.json', json_encode([
            'file' => (string) $file['name'], 'headers' => $headers, 'rows' => $rows, 'user' => $user, 'at' => date('Y-m-d H:i:s'),
        ], JSON_UNESCAPED_UNICODE));
        redirect('index.php?page=rce_variables&map=' . $token);
    }

    if ($action === 'variables_save') {
        $token = preg_replace('/[^a-f0-9]/', '', (string) ($_POST['token'] ?? ''));
        $path = $tmpDir . '/' . $token . '.json';
        $state = is_file($path) ? json_decode((string) file_get_contents($path), true) : null;
        if (!$state) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Wgrany plik wygasł - wgraj go ponownie.')];
            redirect('index.php?page=rce_variables');
        }
        $name = trim((string) ($_POST['name'] ?? ''));
        $map = [];
        foreach ((array) ($_POST['map'] ?? []) as $col => $slot) {
            $map[(int) $col] = (string) $slot;
        }
        $validSlots = array_keys(rce_var_slot_options());
        foreach ($map as $slot) {
            if (!in_array($slot, $validSlots, true)) {
                $map = null;
                break;
            }
        }
        $built = $map === null ? ['rows' => [], 'pairs' => 0, 'errors' => [t('Nieprawidłowe przypisanie kolumny.')]] : rce_var_build($state['rows'], $map);
        if ($name === '' || mb_strlen($name) > 190) {
            $built['errors'][] = t('Podaj nazwę zestawu (do 190 znaków).');
        }
        if ($built['errors']) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Nie zapisano') . ': ' . implode(' ', $built['errors'])];
            redirect('index.php?page=rce_variables&map=' . $token);
        }
        $setId = rce_var_save_set($name, (string) $state['file'], $built, $user);
        @unlink($path);
        log_event('data', 'variables_upload', 'Wgrano zestaw Variables „' . $name . '”: ' . count($built['rows']) . ' wierszy, ' . $built['pairs'] . ' par', 'info', ['set_id' => $setId, 'file' => $state['file']]);
        $_SESSION['rce_flash'] = ['class' => 'success', 'text' => t('Zapisano zestaw „{name}” ({n} wierszy). Można go teraz wybrać w skrypcie RCE.', ['name' => $name, 'n' => count($built['rows'])])];
        redirect('index.php?page=rce_variables&set=' . $setId);
    }

    if ($action === 'variables_delete') {
        $setId = (int) ($_POST['id'] ?? 0);
        $name = (string) db()->query('SELECT name FROM rce_variable_sets WHERE id = ' . $setId)->fetchColumn();
        if ($name !== '') {
            rce_var_delete_set($setId);
            log_event('data', 'variables_delete', 'Usunięto zestaw Variables „' . $name . '”', 'warning', ['set_id' => $setId]);
            $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => t('Usunięto zestaw „{name}”. Skrypty, które go używały, działają bez zestawu.', ['name' => $name])];
        }
        redirect('index.php?page=rce_variables');
    }
    redirect('index.php?page=rce_variables');
}

ob_start();
?>
<?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?> m-3"><?= e($flash['text']) ?></div><?php endif; ?>

<?php
$mapToken = preg_replace('/[^a-f0-9]/', '', (string) ($_GET['map'] ?? ''));
$mapState = $mapToken !== '' && is_file($tmpDir . '/' . $mapToken . '.json') ? json_decode((string) file_get_contents($tmpDir . '/' . $mapToken . '.json'), true) : null;
?>
<?php if ($mapState): ?>
<?php
    $slotOptions = rce_var_slot_options();
    $guess = rce_var_guess_mapping($mapState['headers']);
?>
<div class="card card-outline card-primary">
    <div class="card-header font-weight-bold"><i class="fas fa-columns mr-1"></i><?= te('Przypisz kolumny pliku') ?> <?= te('„') ?><?= e($mapState['file']) ?><?= te('”') ?></div>
    <form method="post" action="index.php?page=rce_variables">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="variables_save">
        <input type="hidden" name="token" value="<?= e($mapToken) ?>">
        <div class="card-body">
            <p class="small text-muted mb-2"><?= te('Wskaż, która kolumna jest czym. Wymagane: dokładnie jedno IP. Pary variable / value (do') ?> <?= RCE_VAR_MAX_PAIRS ?>) <?= te('podajesz w parze: nazwa zmiennej i jej wartość dla urządzenia. Serial, Model i OS version są opcjonalne - służą do dopasowania skryptu.') ?></p>
            <div class="form-group" style="max-width:420px">
                <label class="small mb-0"><?= te('Nazwa zestawu') ?></label>
                <input class="form-control" name="name" maxlength="190" required value="<?= e(pathinfo((string) $mapState['file'], PATHINFO_FILENAME)) ?>">
            </div>
            <div class="table-responsive">
                <table class="table table-sm">
                    <thead>
                        <tr>
                            <?php foreach ($mapState['headers'] as $i => $h): ?>
                            <th class="text-nowrap">
                                <div class="small text-muted mb-1"><?= e((string) $h) ?: te('kolumna') . ' ' . ($i + 1) ?></div>
                                <select class="form-control form-control-sm" name="map[<?= (int) $i ?>]">
                                    <?php foreach ($slotOptions as $key => $label): ?>
                                        <option value="<?= e($key) ?>"<?= ($guess[$i] ?? '') === $key ? ' selected' : '' ?>><?= e($label) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </th>
                            <?php endforeach; ?>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach (array_slice($mapState['rows'], 0, 5) as $r): ?>
                        <tr><?php foreach ($mapState['headers'] as $i => $_h): ?><td class="small"><?= e((string) ($r[$i] ?? '')) ?></td><?php endforeach; ?></tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="small text-muted"><?= te('Podgląd: 5 z') ?> <?= count($mapState['rows']) ?> <?= te('wierszy. Wartości zmiennych zostaną zaszyfrowane.') ?></div>
        </div>
        <div class="card-footer">
            <button class="btn btn-primary" type="submit"><i class="fas fa-save mr-1"></i><?= te('Zapisz zestaw') ?></button>
            <a class="btn btn-link" href="index.php?page=rce_variables"><?= te('anuluj') ?></a>
        </div>
    </form>
</div>
<?php else: ?>
<?php
    $setView = (int) ($_GET['set'] ?? 0);
    $sets = rce_var_sets();
?>
<div class="callout callout-info py-2 m-3">
    <p class="mb-0 small"><?= te('Zestaw Variables to tabela per urządzenie: IP, Serial, Model, OS version i do') ?> <?= RCE_VAR_MAX_PAIRS ?> <?= te('par zmienna / wartość (np. login i nowe hasło). Skrypt RCE wybiera zestaw i pola, które muszą się zgadzać z urządzeniem; przy wykonaniu [VALUEn] jest zamieniane na wartość n-tej pary.') ?></p>
</div>

<div class="card">
    <div class="card-header font-weight-bold"><i class="fas fa-table mr-1"></i><?= te('Zestawy Variables') ?> (<?= count($sets) ?>)</div>
    <div class="card-body p-0">
        <?php if (!$sets): ?>
            <div class="p-3 text-muted"><?= te('Brak zestawów. Wgraj pierwszy poniżej.') ?></div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Plik') ?></th><th><?= te('Wierszy') ?></th><th><?= te('Par') ?></th><th><?= te('Skryptów') ?></th><th><?= te('Wgrał') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($sets as $s): ?>
                    <tr<?= $setView === (int) $s['id'] ? ' class="table-info"' : '' ?>>
                        <td><strong><?= e((string) $s['name']) ?></strong></td>
                        <td class="small"><?= e((string) $s['source_file']) ?></td>
                        <td><?= (int) $s['row_count'] ?></td>
                        <td><?= (int) $s['pair_count'] ?></td>
                        <td><?= (int) $s['scripts'] ?></td>
                        <td class="small"><?= e((string) $s['uploaded_by']) ?><div class="text-muted"><?= e((string) $s['uploaded_at']) ?></div></td>
                        <td class="text-nowrap">
                            <a class="btn btn-xs btn-outline-secondary" href="index.php?page=rce_variables&set=<?= (int) $s['id'] ?>"><?= te('Podgląd') ?></a>
                            <form method="post" action="index.php?page=rce_variables" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć zestaw razem z wartościami zmiennych?') ?>);">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="variables_delete">
                                <input type="hidden" name="id" value="<?= (int) $s['id'] ?>">
                                <button class="btn btn-xs btn-outline-danger" type="submit"><?= te('Usuń') ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>
</div>

<?php if ($setView): ?>
<?php
    $set = db()->prepare('SELECT * FROM rce_variable_sets WHERE id = ?');
    $set->execute([$setView]);
    $set = $set->fetch(PDO::FETCH_ASSOC);
    $setRows = [];
    if ($set) {
        $stmt = db()->prepare('SELECT * FROM rce_variable_rows WHERE set_id = ? ORDER BY row_no LIMIT 500');
        $stmt->execute([$setView]);
        $setRows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    }
?>
<?php if ($set): ?>
<div class="card">
    <div class="card-header font-weight-bold"><?= te('Podgląd:') ?> <?= e((string) $set['name']) ?> <span class="small text-muted">(<?= te('wartości zamaskowane, pierwsze 500 wierszy)') ?></span></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm mb-0 small">
            <thead><tr><th>#</th><th>IP</th><th><?= te('Serial') ?></th><th><?= te('Model') ?></th><th><?= te('OS version') ?></th><th><?= te('Pary (nazwa = wartość)') ?></th></tr></thead>
            <tbody>
            <?php foreach ($setRows as $r): ?>
                <tr>
                    <td><?= (int) $r['row_no'] ?></td>
                    <td><?= e((string) $r['ip']) ?></td>
                    <td><?= e((string) $r['serial']) ?></td>
                    <td><?= e((string) $r['model']) ?></td>
                    <td><?= e((string) $r['os_version']) ?></td>
                    <td>
                        <?php foreach (json_decode((string) $r['pairs_json'], true) ?: [] as $p): ?>
                            <span class="badge badge-light border mr-1">[VALUE<?= (int) $p['n'] ?>] <?= e((string) $p['name']) ?> = <code>••••</code></span>
                        <?php endforeach; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>
<?php endif; ?>

<div class="card card-outline card-primary">
    <div class="card-header font-weight-bold"><i class="fas fa-file-upload mr-1"></i><?= te('Wgraj zestaw (CSV albo XLSX)') ?></div>
    <form method="post" action="index.php?page=rce_variables" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="variables_upload">
        <div class="card-body">
            <div class="form-group">
                <input type="file" name="file" accept=".csv,.xlsx" required class="form-control-file">
                <small class="text-muted"><?= te('W następnym kroku wskażesz, która kolumna to IP, Serial, Model, OS version, variable1 / value1 itd. Limit 2 MB. Kolumny nie muszą być w tej kolejności.') ?></small>
            </div>
        </div>
        <div class="card-footer"><button class="btn btn-primary" type="submit"><i class="fas fa-upload mr-1"></i><?= te('Dalej - przypisz kolumny') ?></button></div>
    </form>
</div>
<?php endif; ?>
<?php
render_layout('RCE - Variables', (string) ob_get_clean(), 'rce_variables');
