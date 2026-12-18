<?php

/**
 * RCE: biblioteka skryptów (rodzaj, wersja, połączenie), wybór elementów z listy i kolejka wykonań.
 * Akcje: domyślnie lista i historia; ?edit=ID formularz; ?script=ID historia skryptu;
 * ?action=pick&type=...&ids=... wybór skryptów dla zaznaczonych elementów (POST action=queue dodaje do kolejki).
 * Wymaga uprawnienia manage_inventory - kod wykonuje się na urządzeniach.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (!user_has('manage_inventory')) {
    render_layout('RCE', '<div class="alert alert-warning m-3">Brak uprawnienia do RCE (wymaga „zarządzanie ewidencją”).</div>', 'rce');
    return;
}

$pdo = db();
$csrf = sysmon_csrf();
$user = (string) (current_user()['name'] ?? '');
$flash = $_SESSION['rce_flash'] ?? null;
unset($_SESSION['rce_flash']);

/* ---------- zapisy ---------- */
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => 'Formularz wygasł - odśwież stronę i spróbuj ponownie.'];
        redirect('index.php?page=rce');
    }
    $action = (string) ($_POST['action'] ?? '');
    if ($action === 'save_script') {
        $id = (int) ($_POST['id'] ?? 0);
        $name = trim((string) ($_POST['name'] ?? ''));
        $kind = (string) ($_POST['device_kind'] ?? '');
        $connection = (string) ($_POST['connection'] ?? '');
        $pattern = trim((string) ($_POST['version_pattern'] ?? ''));
        $body = str_replace("\r\n", "\n", (string) ($_POST['body'] ?? ''));
        $description = trim((string) ($_POST['description'] ?? ''));
        $enabled = !empty($_POST['enabled']) ? 1 : 0;
        $setId = (int) ($_POST['variables_set_id'] ?? 0);
        $matchFields = array_values(array_intersect(array_keys(RCE_VAR_MATCH_FIELDS), (array) ($_POST['match'] ?? [])));
        $error = null;
        $placeholders = rce_var_placeholders($body);
        if ($setId > 0 && !db()->query('SELECT id FROM rce_variable_sets WHERE id = ' . $setId)->fetchColumn()) {
            $setId = 0;
        }
        if (!$setId) {
            $matchFields = [];
        }
        if ($name === '' || mb_strlen($name) > 190) {
            $error = 'Podaj nazwę skryptu (do 190 znaków).';
        } elseif (!isset(RCE_KINDS[$kind])) {
            $error = 'Wybierz rodzaj urządzenia.';
        } elseif (!isset(RCE_CONNECTIONS[$connection])) {
            $error = 'Wybierz połączenie: SSH, Telnet albo API.';
        } elseif (mb_strlen($pattern) > 120) {
            $error = 'Wzorzec wersji jest za długi (do 120 znaków).';
        } elseif (trim($body) === '' || strlen($body) > 100000) {
            $error = 'Treść skryptu nie może być pusta (do 100 KB).';
        } elseif ($placeholders && max($placeholders) > RCE_VAR_MAX_PAIRS) {
            $error = 'Zmienne w skrypcie mogą mieć numery od 1 do ' . RCE_VAR_MAX_PAIRS . '.';
        } elseif ($placeholders && !$setId) {
            $error = 'Skrypt używa zmiennych [VALUEn] - wybierz zestaw Variables.';
        }
        if ($error) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => $error];
            redirect('index.php?page=rce&edit=' . $id . '#script-form');
        }
        if ($id > 0) {
            $pdo->prepare('UPDATE rce_scripts SET name = ?, description = ?, device_kind = ?, version_pattern = ?, connection = ?, body = ?, enabled = ?, variables_set_id = ?, match_fields = ?, updated_by = ?, updated_at = NOW() WHERE id = ?')
                ->execute([$name, $description ?: null, $kind, $pattern ?: null, $connection, $body, $enabled, $setId ?: null, $matchFields ? implode(',', $matchFields) : null, $user, $id]);
            $_SESSION['rce_flash'] = ['class' => 'success', 'text' => 'Zapisano zmiany skryptu „' . $name . '”. Zlecenia już w kolejce używają treści z chwili zlecenia.'];
        } else {
            $pdo->prepare('INSERT INTO rce_scripts (name, description, device_kind, version_pattern, connection, body, enabled, variables_set_id, match_fields, created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, NOW())')
                ->execute([$name, $description ?: null, $kind, $pattern ?: null, $connection, $body, $enabled, $setId ?: null, $matchFields ? implode(',', $matchFields) : null, $user, $user]);
            $_SESSION['rce_flash'] = ['class' => 'success', 'text' => 'Dodano skrypt „' . $name . '”.'];
        }
        redirect('index.php?page=rce');
    }
    if ($action === 'delete_script') {
        $id = (int) ($_POST['id'] ?? 0);
        $name = (string) $pdo->query('SELECT name FROM rce_scripts WHERE id = ' . $id)->fetchColumn();
        $pdo->prepare('DELETE FROM rce_scripts WHERE id = ?')->execute([$id]);
        $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => 'Usunięto skrypt „' . $name . '”. Jego historia zostaje w zleceniach.'];
        redirect('index.php?page=rce');
    }
    if ($action === 'queue') {
        $elements = [];
        foreach ((array) ($_POST['el'] ?? []) as $ref) {
            [$type, $id] = array_pad(explode(':', (string) $ref, 2), 2, '');
            if (in_array($type, RCE_ELEMENT_TYPES, true) && (int) $id > 0) {
                $elements[] = [$type, (int) $id];
            }
        }
        $scripts = array_map('intval', (array) ($_POST['script_id'] ?? []));
        try {
            $summary = rce_queue($scripts, $elements, $user);
            $text = 'Dodano do kolejki: ' . $summary['queued'] . ' (bezpośrednio: ' . $summary['queued_by_route']['direct']
                . ', przez agenta: ' . $summary['queued_by_route']['agent'] . ').';
            if ($summary['skipped']) {
                $text .= ' Pominięto: ' . count($summary['skipped']) . ' - ' . implode('; ', array_map(fn ($s) => $s[0] . ' (' . $s[1] . ')', array_slice($summary['skipped'], 0, 8)))
                    . (count($summary['skipped']) > 8 ? '…' : '') . '.';
            }
            $_SESSION['rce_flash'] = ['class' => $summary['queued'] ? 'success' : 'warning', 'text' => $text];
        } catch (RuntimeException $e) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => $e->getMessage()];
        }
        redirect('index.php?page=rce&script=' . (count($scripts) === 1 ? $scripts[0] : ''));
    }
    redirect('index.php?page=rce');
}

/* ---------- widok: wybór skryptów dla zaznaczonych elementów ---------- */
if (($_GET['action'] ?? '') === 'pick') {
    $type = (string) ($_GET['type'] ?? '');
    $ids = array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_GET['ids'] ?? ''))), fn ($v) => $v > 0)));
    $ids = array_slice($ids, 0, 500);
    if (!in_array($type, RCE_ELEMENT_TYPES, true) || !$ids) {
        $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => 'Zaznacz najpierw elementy w tabeli.'];
        redirect('index.php?page=rce');
    }
    $elements = [];
    foreach ($ids as $id) {
        $row = rce_element_row($type, $id);
        if (!$row) {
            continue;
        }
        $ip = trim((string) ($row['ip'] ?? ''));
        $elements[] = [
            'type' => $type, 'id' => $id, 'name' => (string) ($row['name'] ?? ''), 'ip' => $ip,
            'kind' => $ip !== '' ? rce_kind($type, $row) : '', 'version' => rce_version($type, $row),
            'serial' => (string) ($row['serial'] ?? ''), 'model' => (string) ($row['model'] ?? ''),
        ];
    }
    $scripts = $pdo->query('SELECT * FROM rce_scripts WHERE enabled = 1 ORDER BY device_kind, name')->fetchAll(PDO::FETCH_ASSOC);

    // Dla każdego skryptu: ile elementów pasuje (rodzaj, wersja, droga) i dlaczego reszta odpada.
    $plan = [];
    foreach ($scripts as $script) {
        $match = 0;
        $reasons = [];
        foreach ($elements as $el) {
            if ($el['ip'] === '' || !filter_var($el['ip'], FILTER_VALIDATE_IP)) {
                $reasons[] = 'brak adresu IP';
                continue;
            }
            if ($el['kind'] === '' || $el['kind'] !== $script['device_kind']) {
                $reasons[] = 'rodzaj';
                continue;
            }
            if (!rce_version_matches($script['version_pattern'], $el['version'])) {
                $reasons[] = 'wersja';
                continue;
            }
            if (rce_route($el['ip'], (string) $script['connection']) === null) {
                $reasons[] = 'brak drogi ' . RCE_CONNECTIONS[$script['connection']];
                continue;
            }
            $vars = rce_var_resolve($script, rce_var_device_fields($el['ip'], $el['serial'], $el['model'], $el['version']));
            if (isset($vars['reason'])) {
                $reasons[] = 'zmienne: ' . $vars['reason'];
                continue;
            }
            $match++;
        }
        $plan[(int) $script['id']] = ['match' => $match, 'reasons' => array_count_values($reasons)];
    }

    ob_start();
    ?>
    <div class="card">
        <div class="card-header font-weight-bold"><i class="fas fa-code mr-1"></i>Wykonanie skryptów RCE – wybór skryptu (<?= count($elements) ?> elementów)</div>
        <div class="card-body">
            <?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div><?php endif; ?>
            <div class="alert alert-warning small">
                Skrypt wykona się na urządzeniach z listy, tylko gdy rodzaj (i wersja, jeśli skrypt ją podaje) się zgadzają
                oraz portal albo agent ma dostęp. Każde wykonanie trafia do historii skryptu i urządzenia.
            </div>
            <h6>Elementy</h6>
            <table class="table table-sm mb-3">
                <thead><tr><th>Element</th><th>Adres</th><th>Rodzaj</th><th>Wersja</th></tr></thead>
                <tbody>
                <?php foreach ($elements as $el): ?>
                    <tr>
                        <td><?= rce_element_link($el['type'], $el['id'], $el['name']) ?></td>
                        <td><?= e($el['ip'] ?: '-') ?></td>
                        <td><?= $el['kind'] !== '' ? e(RCE_KINDS[$el['kind']] ?? $el['kind']) : '<span class="text-warning">nieznany</span>' ?></td>
                        <td><?= e($el['version'] ?: '-') ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            <?php if (!$scripts): ?>
                <div class="text-muted">Brak włączonych skryptów. <a href="index.php?page=rce#script-form">Dodaj skrypt w bibliotece RCE</a>.</div>
            <?php else: ?>
            <form method="post" action="index.php?page=rce">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="queue">
                <?php foreach ($elements as $el): ?><input type="hidden" name="el[]" value="<?= e($el['type'] . ':' . $el['id']) ?>"><?php endforeach; ?>
                <table class="table table-sm">
                    <thead><tr><th></th><th>Skrypt</th><th>Rodzaj</th><th>Wersja</th><th>Połączenie</th><th>Pasuje</th><th>Pominięte</th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($scripts as $script):
                        $p = $plan[(int) $script['id']];
                        $skipText = [];
                        foreach ($p['reasons'] as $why => $n) {
                            $skipText[] = $n . '× ' . $why;
                        }
                    ?>
                        <tr>
                            <td><input type="checkbox" name="script_id[]" value="<?= (int) $script['id'] ?>" <?= $p['match'] > 0 ? 'checked' : '' ?>></td>
                            <td><strong><?= e((string) $script['name']) ?></strong><?= $script['description'] ? '<div class="small text-muted">' . e((string) $script['description']) . '</div>' : '' ?></td>
                            <td><?= e(RCE_KINDS[$script['device_kind']] ?? (string) $script['device_kind']) ?></td>
                            <td><?= $script['version_pattern'] ? e((string) $script['version_pattern']) : '<span class="text-muted">dowolna</span>' ?></td>
                            <td><?= e(RCE_CONNECTIONS[$script['connection']] ?? (string) $script['connection']) ?></td>
                            <td><?= $p['match'] ?> z <?= count($elements) ?></td>
                            <td class="small text-muted"><?= $skipText ? e(implode(', ', $skipText)) : '-' ?></td>
                            <td><details><summary class="small">treść</summary><pre class="small bg-light p-2 mb-0" style="max-height:240px;overflow:auto"><?= e((string) $script['body']) ?></pre></details></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                <button type="submit" class="btn btn-warning"><i class="fas fa-play mr-1"></i>Dodaj do kolejki</button>
                <a class="btn btn-link" href="index.php?page=rce">anuluj</a>
            </form>
            <?php endif; ?>
        </div>
    </div>
    <?php
    render_layout('RCE - wybór skryptu', (string) ob_get_clean(), 'rce');
    return;
}

/* ---------- widok główny: biblioteka, formularz, historia ---------- */
$editId = (int) ($_GET['edit'] ?? 0);
$scriptFilter = (int) ($_GET['script'] ?? 0);
$editing = $editId ? $pdo->query('SELECT * FROM rce_scripts WHERE id = ' . $editId)->fetch(PDO::FETCH_ASSOC) : null;
$scripts = $pdo->query('SELECT s.*, (SELECT COUNT(*) FROM rce_runs r WHERE r.script_id = s.id) AS runs,
        (SELECT MAX(r.requested_at) FROM rce_runs r WHERE r.script_id = s.id) AS last_run
    FROM rce_scripts s ORDER BY s.device_kind, s.name')->fetchAll(PDO::FETCH_ASSOC);
if ($scriptFilter) {
    $runs = $pdo->prepare('SELECT * FROM rce_runs WHERE script_id = ? ORDER BY id DESC LIMIT 300');
    $runs->execute([$scriptFilter]);
    $runs = $runs->fetchAll(PDO::FETCH_ASSOC);
    $filterName = (string) $pdo->query('SELECT name FROM rce_scripts WHERE id = ' . $scriptFilter)->fetchColumn();
} else {
    $runs = $pdo->query('SELECT * FROM rce_runs ORDER BY id DESC LIMIT 300')->fetchAll(PDO::FETCH_ASSOC);
    $filterName = '';
}
// Podpowiedzi wersji: wszystkie wartości wersji z ewidencji (lista do wyboru w formularzu).
$versionHints = [];
foreach (['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines'] as $t) {
    foreach ($pdo->query('SELECT * FROM ' . $t)->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $v = rce_version($t, $row);
        if ($v !== '') {
            $versionHints[$v] = true;
        }
    }
}
$versionHints = array_keys($versionHints);
sort($versionHints);
$variableSets = rce_var_sets();
$variableSetNames = array_column($variableSets, 'name', 'id');

ob_start();
?>
<?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?> m-3"><?= e($flash['text']) ?></div><?php endif; ?>
<div class="callout callout-warning py-2 m-3">
    <p class="mb-0 small">Skrypty wykonują się na urządzeniach z ewidencji. Zaznacz elementy w tabeli (Urządzenia, Serwery, Wirtualizatory, VM, Wykryte hosty) i kliknij <strong>RCE</strong>, żeby wybrać skrypt.
    Wykonanie bezpośrednie idzie z portalu, a elementy za agentem - przez jego łańcuch.</p>
</div>

<div class="card">
    <div class="card-header font-weight-bold"><i class="fas fa-book mr-1"></i>Biblioteka skryptów (<?= count($scripts) ?>)</div>
    <div class="card-body p-0">
        <?php if (!$scripts): ?>
            <div class="p-3 text-muted">Brak skryptów. Dodaj pierwszy poniżej.</div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th>Nazwa i opis</th><th>Rodzaj</th><th>Wersja</th><th>Połączenie</th><th>Variables</th><th>Stan</th><th>Dodany</th><th>Wykonań</th><th></th></tr></thead>
                <tbody>
                <?php foreach ($scripts as $s): ?>
                    <tr>
                        <td><strong><?= e((string) $s['name']) ?></strong>
                            <?php if ($s['description']): ?><div class="small text-muted"><?= e((string) $s['description']) ?></div><?php endif; ?></td>
                        <td><?= e(RCE_KINDS[$s['device_kind']] ?? (string) $s['device_kind']) ?></td>
                        <td><?= $s['version_pattern'] ? e((string) $s['version_pattern']) : '<span class="text-muted">dowolna</span>' ?></td>
                        <td><?= e(RCE_CONNECTIONS[$s['connection']] ?? (string) $s['connection']) ?></td>
                        <td class="small"><?= $s['variables_set_id'] ? e((string) ($variableSetNames[(int) $s['variables_set_id']] ?? '(usunięty)')) . '<div class="text-muted">' . e(str_replace(',', ', ', (string) $s['match_fields'])) . '</div>' : '<span class="text-muted">–</span>' ?></td>
                        <td><?= $s['enabled'] ? '<span class="badge badge-success">włączony</span>' : '<span class="badge badge-secondary">wyłączony</span>' ?></td>
                        <td class="small"><?= e((string) $s['created_by']) ?><div class="text-muted"><?= e((string) $s['created_at']) ?></div></td>
                        <td class="small"><a href="index.php?page=rce&script=<?= (int) $s['id'] ?>"><?= (int) $s['runs'] ?></a>
                            <?php if ($s['last_run']): ?><div class="text-muted">ostatnio <?= e((string) $s['last_run']) ?></div><?php endif; ?></td>
                        <td class="text-nowrap">
                            <a class="btn btn-xs btn-outline-secondary" href="index.php?page=rce&edit=<?= (int) $s['id'] ?>#script-form">Edytuj</a>
                            <a class="btn btn-xs btn-outline-secondary" href="index.php?page=rce&script=<?= (int) $s['id'] ?>">Historia</a>
                            <form method="post" action="index.php?page=rce" class="d-inline" onsubmit="return confirm('Usunąć skrypt? Historia zleceń zostanie.');">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="delete_script">
                                <input type="hidden" name="id" value="<?= (int) $s['id'] ?>">
                                <button class="btn btn-xs btn-outline-danger" type="submit">Usuń</button>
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

<div class="card card-outline card-primary" id="script-form">
    <div class="card-header font-weight-bold"><i class="fas fa-plus mr-1"></i><?= $editing ? 'Edycja skryptu: ' . e((string) $editing['name']) : 'Nowy skrypt' ?></div>
    <div class="card-body">
        <form method="post" action="index.php?page=rce">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="save_script">
            <input type="hidden" name="id" value="<?= (int) ($editing['id'] ?? 0) ?>">
            <div class="form-row">
                <div class="form-group col-md-4"><label class="small mb-0">Nazwa</label>
                    <input class="form-control" name="name" maxlength="190" required value="<?= e((string) ($editing['name'] ?? '')) ?>"></div>
                <div class="form-group col-md-4"><label class="small mb-0">Opis (do czego służy)</label>
                    <input class="form-control" name="description" maxlength="500" value="<?= e((string) ($editing['description'] ?? '')) ?>"></div>
                <div class="form-group col-md-2"><label class="small mb-0">Rodzaj urządzenia</label>
                    <select class="form-control" name="device_kind" required>
                        <?php foreach (RCE_KINDS as $k => $label): ?>
                            <option value="<?= e($k) ?>" <?= ($editing['device_kind'] ?? '') === $k ? 'selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select></div>
                <div class="form-group col-md-2"><label class="small mb-0">Połączenie</label>
                    <select class="form-control" name="connection" required>
                        <?php foreach (RCE_CONNECTIONS as $k => $label): ?>
                            <option value="<?= e($k) ?>" <?= ($editing['connection'] ?? 'ssh') === $k ? 'selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select></div>
            </div>
            <div class="form-row">
                <div class="form-group col-md-4"><label class="small mb-0">Wersja (wzorzec, puste = każda)</label>
                    <input class="form-control" name="version_pattern" list="rce-versions" maxlength="120" placeholder="np. 7.* albo 15.2*" value="<?= e((string) ($editing['version_pattern'] ?? '')) ?>">
                    <datalist id="rce-versions"><?php foreach ($versionHints as $v): ?><option value="<?= e($v) ?>"><?php endforeach; ?></datalist>
                    <small class="text-muted">Z listy wersji z ewidencji. Znak * oznacza dowolny ciąg.</small></div>
                <div class="form-group col-md-2 pt-4"><div class="custom-control custom-checkbox">
                    <input class="custom-control-input" type="checkbox" id="rce-enabled" name="enabled" value="1" <?= !$editing || !empty($editing['enabled']) ? 'checked' : '' ?>>
                    <label class="custom-control-label" for="rce-enabled">Włączony</label></div></div>
            </div>
            <div class="form-row">
                <div class="form-group col-md-4"><label class="small mb-0">Zestaw Variables</label>
                    <select class="form-control" name="variables_set_id">
                        <option value="0">— brak —</option>
                        <?php foreach ($variableSets as $vs): ?>
                            <option value="<?= (int) $vs['id'] ?>" <?= (int) ($editing['variables_set_id'] ?? 0) === (int) $vs['id'] ? 'selected' : '' ?>><?= e((string) $vs['name']) ?> (<?= (int) $vs['row_count'] ?> wierszy)</option>
                        <?php endforeach; ?>
                    </select>
                    <small class="text-muted">Skrypt dostaje wartości z wiersza zestawu pasującego do urządzenia.</small></div>
                <div class="form-group col-md-8"><label class="small mb-0 d-block">Musi się zgadzać z urządzeniem (zaznaczone pola)</label>
                    <?php $editMatch = array_filter(explode(',', (string) ($editing['match_fields'] ?? ''))); ?>
                    <?php foreach (RCE_VAR_MATCH_FIELDS as $mk => $ml): ?>
                        <div class="custom-control custom-checkbox custom-control-inline">
                            <input class="custom-control-input" type="checkbox" id="rce-match-<?= e($mk) ?>" name="match[]" value="<?= e($mk) ?>" <?= in_array($mk, $editMatch, true) ? 'checked' : '' ?>>
                            <label class="custom-control-label" for="rce-match-<?= e($mk) ?>"><?= e($ml) ?></label>
                        </div>
                    <?php endforeach; ?>
                    <small class="text-muted d-block">W wierszu zestawu wartość może zawierać * (maska, np. SN-*). Wiersz pasuje, gdy wszystkie zaznaczone pola się zgadzają.</small></div>
            </div>
            <div class="form-group"><label class="small mb-0">Treść</label>
                <textarea class="form-control text-monospace" name="body" rows="8" required placeholder="SSH/Linux: skrypt sh (cały naraz). Cisco/MikroTik/FortiGate: jedno polecenie w linii. API: METODA /ścieżka [json] w linii. Linie z # są komentarzem. Zmienne: [VALUE1]…[VALUE10] podstawiane z zestawu Variables."><?= e((string) ($editing['body'] ?? '')) ?></textarea></div>
            <button class="btn btn-primary" type="submit"><?= $editing ? 'Zapisz zmiany' : 'Dodaj skrypt' ?></button>
            <?php if ($editing): ?><a class="btn btn-link" href="index.php?page=rce">anuluj</a><?php endif; ?>
        </form>
    </div>
</div>

<div class="card" id="history">
    <div class="card-header font-weight-bold">
        <i class="fas fa-history mr-1"></i>Historia wykonań<?= $filterName !== '' ? ' – skrypt „' . e($filterName) . '”' : '' ?> (<?= count($runs) ?>)
        <?php if ($scriptFilter): ?><a class="btn btn-xs btn-link float-right" href="index.php?page=rce">wszystkie</a><?php endif; ?>
    </div>
    <div class="card-body p-0"><?= render_rce_runs_table($runs, true) ?></div>
</div>
<?php
render_layout('RCE', (string) ob_get_clean(), 'rce');
