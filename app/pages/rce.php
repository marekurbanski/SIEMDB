<?php

/**
 * RCE: skrypty uruchamiane na urządzeniach z ewidencji i wykrytych hostach. Menu RCE ma podstrony (parametr view):
 *  - (brak)        Skrypty: tabela skryptów, zaznaczenie skryptów, wybór elementów i danych logowania → ekran sprawdzenia,
 *  - runs          Historia uruchomień (&script=ID - jednego skryptu),
 *  - edit          formularz skryptu (&id=ID - edycja, bez id - nowy),
 *  - credentials   zestawy danych logowania (&id=ID - edycja); wybrany przy uruchomieniu zastępuje dane urządzenia,
 *  - action=pick   ekran sprawdzenia dla elementów zaznaczonych na liście (Urządzenia, VM, Wykryte hosty...).
 * Wymaga uprawnienia manage_inventory - kod wykonuje się na urządzeniach.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (!user_has('manage_inventory')) {
    render_layout('RCE', '<div class="alert alert-warning m-3">' . te('Brak uprawnienia do RCE (wymaga „zarządzanie ewidencją”).') . '</div>', 'rce');
    return;
}

$pdo = db();
$csrf = sysmon_csrf();
$user = (string) (current_user()['name'] ?? '');
$flash = $_SESSION['rce_flash'] ?? null;
unset($_SESSION['rce_flash']);
$view = (string) ($_GET['view'] ?? '');
if (isset($_GET['edit'])) {                       // stare odnośniki ?page=rce&edit=ID
    $view = 'edit';
    $_GET['id'] = $_GET['edit'];
} elseif (isset($_GET['script']) && $view === '') { // stare odnośniki ?page=rce&script=ID
    $view = 'runs';
}
$pick = null;   // ekran sprawdzenia: ['elements' => [[type, id]], 'scripts' => [id], 'credential' => id]

/* ---------- zapisy ---------- */
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => t('Formularz wygasł - odśwież stronę i spróbuj ponownie.')];
        redirect('index.php?page=rce');
    }
    $action = (string) ($_POST['action'] ?? '');
    $postedElements = function (): array {
        $elements = [];
        foreach ((array) ($_POST['el'] ?? []) as $ref) {
            [$type, $id] = array_pad(explode(':', (string) $ref, 2), 2, '');
            if (in_array($type, RCE_ELEMENT_TYPES, true) && (int) $id > 0) {
                $elements[$type . ':' . (int) $id] = [$type, (int) $id];
            }
        }
        return array_slice(array_values($elements), 0, 500);
    };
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
            $error = t('Podaj nazwę skryptu (do 190 znaków).');
        } elseif (!isset(RCE_KINDS[$kind])) {
            $error = t('Wybierz rodzaj urządzenia.');
        } elseif (!isset(RCE_CONNECTIONS[$connection])) {
            $error = t('Wybierz połączenie: SSH, Telnet albo API.');
        } elseif (mb_strlen($pattern) > 120) {
            $error = t('Wzorzec wersji jest za długi (do 120 znaków).');
        } elseif (trim($body) === '' || strlen($body) > 100000) {
            $error = t('Treść skryptu nie może być pusta (do 100 KB).');
        } elseif ($placeholders && max($placeholders) > RCE_VAR_MAX_PAIRS) {
            $error = t('Zmienne w skrypcie mogą mieć numery od 1 do') . ' ' . RCE_VAR_MAX_PAIRS . '.';
        } elseif ($placeholders && !$setId) {
            $error = t('Skrypt używa zmiennych [VALUEn] - wybierz zestaw Variables.');
        }
        if ($error) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => $error];
            redirect('index.php?page=rce&view=edit' . ($id ? '&id=' . $id : ''));
        }
        if ($id > 0) {
            $pdo->prepare('UPDATE rce_scripts SET name = ?, description = ?, device_kind = ?, version_pattern = ?, connection = ?, body = ?, enabled = ?, variables_set_id = ?, match_fields = ?, updated_by = ?, updated_at = NOW() WHERE id = ?')
                ->execute([$name, $description ?: null, $kind, $pattern ?: null, $connection, $body, $enabled, $setId ?: null, $matchFields ? implode(',', $matchFields) : null, $user, $id]);
            $_SESSION['rce_flash'] = ['class' => 'success', 'text' => t('Zapisano zmiany skryptu „{name}”. Zlecenia już w kolejce używają treści z chwili zlecenia.', ['name' => $name])];
        } else {
            $pdo->prepare('INSERT INTO rce_scripts (name, description, device_kind, version_pattern, connection, body, enabled, variables_set_id, match_fields, created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, NOW())')
                ->execute([$name, $description ?: null, $kind, $pattern ?: null, $connection, $body, $enabled, $setId ?: null, $matchFields ? implode(',', $matchFields) : null, $user, $user]);
            $_SESSION['rce_flash'] = ['class' => 'success', 'text' => t('Dodano skrypt „{name}”.', ['name' => $name])];
        }
        redirect('index.php?page=rce');
    }
    if ($action === 'delete_script') {
        $id = (int) ($_POST['id'] ?? 0);
        $name = (string) $pdo->query('SELECT name FROM rce_scripts WHERE id = ' . $id)->fetchColumn();
        $pdo->prepare('DELETE FROM rce_scripts WHERE id = ?')->execute([$id]);
        $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => t('Usunięto skrypt „{name}”. Jego historia zostaje w zleceniach.', ['name' => $name])];
        redirect('index.php?page=rce');
    }
    if ($action === 'save_credential') {
        $id = (int) ($_POST['id'] ?? 0);
        $name = trim((string) ($_POST['name'] ?? ''));
        $username = trim((string) ($_POST['username'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');
        $port = trim((string) ($_POST['port'] ?? ''));
        $description = trim((string) ($_POST['description'] ?? ''));
        $old = $id > 0 ? rce_credential($id) : null;
        $error = null;
        if ($name === '' || mb_strlen($name) > 190) {
            $error = t('Podaj nazwę zestawu (do 190 znaków).');
        } elseif ($username === '' || mb_strlen($username) > 190) {
            $error = t('Podaj login (do 190 znaków).');
        } elseif ($port !== '' && (!ctype_digit($port) || (int) $port < 1 || (int) $port > 65535)) {
            $error = t('Nieprawidłowy port.');
        } elseif ($password === '' && !$old) {
            $error = t('Podaj hasło.');
        } elseif ($id > 0 && !$old) {
            $error = t('Zestaw nie istnieje.');
        }
        if ($error) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => $error];
            redirect('index.php?page=rce&view=credentials' . ($id ? '&id=' . $id : '') . '#cred-form');
        }
        $secret = $password !== '' ? scan_encrypt($password) : (string) $old['secret_enc'];
        if ($old) {
            $pdo->prepare('UPDATE rce_credentials SET name = ?, description = ?, username = ?, secret_enc = ?, port = ?, updated_by = ?, updated_at = NOW() WHERE id = ?')
                ->execute([$name, $description ?: null, $username, $secret, $port !== '' ? (int) $port : null, $user, $id]);
        } else {
            $pdo->prepare('INSERT INTO rce_credentials (name, description, username, secret_enc, port, created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, NOW(), ?, NOW())')
                ->execute([$name, $description ?: null, $username, $secret, $port !== '' ? (int) $port : null, $user, $user]);
        }
        log_event('rce', 'credential', 'Zestaw danych logowania „' . $name . '” (login ' . $username . ') ' . ($old ? 'zmieniony' : 'dodany') . ($password !== '' && $old ? ', nowe hasło' : ''));
        $_SESSION['rce_flash'] = ['class' => 'success', 'text' => t('Zapisano zestaw danych logowania „{name}”.', ['name' => $name])];
        redirect('index.php?page=rce&view=credentials');
    }
    if ($action === 'delete_credential') {
        $id = (int) ($_POST['id'] ?? 0);
        $cred = rce_credential($id);
        if ($cred) {
            $pdo->prepare('DELETE FROM rce_credentials WHERE id = ?')->execute([$id]);
            log_event('rce', 'credential', 'Usunięto zestaw danych logowania „' . $cred['name'] . '”', 'warning');
            $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => t('Usunięto zestaw danych logowania „{name}”. Zlecenia czekające w kolejce z tym zestawem zakończą się błędem.', ['name' => $cred['name']])];
        }
        redirect('index.php?page=rce&view=credentials');
    }
    if ($action === 'preview') {
        $pick = ['elements' => $postedElements(), 'scripts' => array_map('intval', (array) ($_POST['script_id'] ?? [])), 'credential' => (int) ($_POST['credential_id'] ?? 0)];
        if (!$pick['elements']) {
            $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => t('Wybierz co najmniej jedno urządzenie.')];
            redirect('index.php?page=rce#rce-run');
        }
    }
    if ($action === 'queue') {
        $elements = $postedElements();
        $scripts = array_map('intval', (array) ($_POST['script_id'] ?? []));
        try {
            $summary = rce_queue($scripts, $elements, $user, (int) ($_POST['credential_id'] ?? 0));
            $text = t('Dodano do kolejki: {queued} (bezpośrednio: {direct}, przez agenta', ['queued' => $summary['queued'], 'direct' => $summary['queued_by_route']['direct']]) . ': ' . $summary['queued_by_route']['agent'] . ').';
            if ($summary['skipped']) {
                $text .= ' ' . t('Pominięto') . ': ' . count($summary['skipped']) . ' - ' . implode('; ', array_map(fn ($s) => $s[0] . ' (' . $s[1] . ')', array_slice($summary['skipped'], 0, 8)))
                     . (count($summary['skipped']) > 8 ? '…' : '') . '.';
            }
            $_SESSION['rce_flash'] = ['class' => $summary['queued'] ? 'success' : 'warning', 'text' => $text];
        } catch (RuntimeException $e) {
            $_SESSION['rce_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
        }
        redirect('index.php?page=rce&view=runs' . (count($scripts) === 1 ? '&script=' . $scripts[0] : ''));
    }
    if ($pick === null) {
        redirect('index.php?page=rce');
    }
}

/* ---------- ekran sprawdzenia: elementy z listy (GET) albo z formularza Skrypty (POST preview) ---------- */
if ($pick === null && ($_GET['action'] ?? '') === 'pick') {
    $type = (string) ($_GET['type'] ?? '');
    $ids = array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_GET['ids'] ?? ''))), fn ($v) => $v > 0)));
    if (!in_array($type, RCE_ELEMENT_TYPES, true) || !$ids) {
        $_SESSION['rce_flash'] = ['class' => 'warning', 'text' => t('Zaznacz najpierw elementy w tabeli.')];
        redirect('index.php?page=rce');
    }
    $pick = ['elements' => array_map(fn ($id) => [$type, $id], array_slice($ids, 0, 500)), 'scripts' => [], 'credential' => 0];
}
if ($pick !== null) {
    render_layout(t('RCE - wybór skryptu'), rce_render_pick($pick, $csrf, $flash), 'rce');
    return;
}

$credentials = rce_credentials();

/* ---------- Historia uruchomień ---------- */
if ($view === 'runs') {
    $scriptFilter = (int) ($_GET['script'] ?? 0);
    if ($scriptFilter) {
        $stmt = $pdo->prepare('SELECT * FROM rce_runs WHERE script_id = ? ORDER BY id DESC LIMIT 2000');
        $stmt->execute([$scriptFilter]);
        $runs = $stmt->fetchAll(PDO::FETCH_ASSOC);
        $filterName = (string) $pdo->query('SELECT name FROM rce_scripts WHERE id = ' . $scriptFilter)->fetchColumn();
    } else {
        $runs = $pdo->query('SELECT * FROM rce_runs ORDER BY id DESC LIMIT 2000')->fetchAll(PDO::FETCH_ASSOC);
        $filterName = '';
    }
    ob_start();
    ?>
    <?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div><?php endif; ?>
    <div class="card">
        <div class="card-header d-flex align-items-center flex-wrap">
            <h3 class="card-title mr-auto mb-0"><i class="fas fa-history mr-1"></i><?= te('Historia uruchomień') ?><?= $filterName !== '' ? ' – ' . tf('skrypt „{filter_name}”', ['filter_name' => e($filterName)]) : '' ?> <span class="badge badge-light"><?= count($runs) ?></span></h3>
            <?php if ($scriptFilter): ?><a class="btn btn-sm btn-outline-secondary" href="index.php?page=rce&view=runs"><?= te('Pokaż wszystkie skrypty') ?></a><?php endif; ?>
        </div>
        <div class="card-body"><?= render_rce_runs_table($runs, true) ?></div>
    </div>
    <?php if (array_filter($runs, fn ($r) => in_array($r['status'], ['queued', 'sent', 'running'], true))): ?>
        <script>setTimeout(function () { if (!document.querySelector('.js-select-row:checked') && !document.querySelector('details[open]')) { location.reload(); } }, 15000);</script>
    <?php endif; ?>
    <?php
    render_layout(t('RCE - historia uruchomień'), (string) ob_get_clean(), 'rce_runs');
    return;
}

/* ---------- Dodaj / edytuj skrypt ---------- */
if ($view === 'edit') {
    $editId = (int) ($_GET['id'] ?? 0);
    $editing = $editId ? ($pdo->query('SELECT * FROM rce_scripts WHERE id = ' . $editId)->fetch(PDO::FETCH_ASSOC) ?: null) : null;
    ob_start();
    ?>
    <?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div><?php endif; ?>
    <?= rce_render_script_form($editing, $csrf) ?>
    <?php
    render_layout($editing ? t('RCE - edycja skryptu') : t('RCE - dodaj skrypt'), (string) ob_get_clean(), $editing ? 'rce' : 'rce_add');
    return;
}

/* ---------- Credentials ---------- */
if ($view === 'credentials') {
    $editCred = rce_credential((int) ($_GET['id'] ?? 0));
    ob_start();
    ?>
    <?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div><?php endif; ?>
    <div class="callout callout-info py-2">
        <p class="mb-0 small"><?= te('Zestawy danych logowania do uruchamiania skryptów. Zestaw wybrany przy uruchomieniu zastępuje login i hasło przypisane do urządzenia (a port, jeśli zestaw go podaje). Hasła są zaszyfrowane i nie są tu pokazywane.') ?></p>
    </div>
    <div class="card">
        <div class="card-header d-flex align-items-center">
            <h3 class="card-title mr-auto mb-0"><i class="fas fa-key mr-1"></i><?= te('Credentials') ?> <span class="badge badge-light"><?= count($credentials) ?></span></h3>
            <a class="btn btn-sm btn-primary" href="index.php?page=rce&view=credentials#cred-form"><i class="fas fa-plus mr-1"></i><?= te('Dodaj zestaw') ?></a>
        </div>
        <div class="card-body">
            <div class="table-responsive">
                <table class="table table-sm table-striped sysmon-data-table" data-page-size="50" data-view="rce:credentials">
                    <thead><tr><th><?= te('Nazwa i opis') ?></th><th><?= te('Login') ?></th><th><?= te('Hasło') ?></th><th><?= te('Port') ?></th><th><?= te('Uruchomienia') ?></th><th><?= te('Zmieniony') ?></th><th data-col="actions"><?= te('Akcje') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($credentials as $c): ?>
                        <tr data-id="<?= (int) $c['id'] ?>">
                            <td><strong><?= e((string) $c['name']) ?></strong><?php if ($c['description']): ?><div class="small text-muted"><?= e((string) $c['description']) ?></div><?php endif; ?></td>
                            <td><code><?= e((string) $c['username']) ?></code></td>
                            <td><?= !empty($c['secret_enc']) ? '<span class="text-muted">••••••</span>' : '<span class="badge badge-warning">' . te('brak') . '</span>' ?></td>
                            <td><?= $c['port'] ? (int) $c['port'] : '<span class="text-muted small">' . te('jak urządzenie') . '</span>' ?></td>
                            <td><?= (int) $c['runs'] ?></td>
                            <td class="small"><?= e((string) $c['updated_by']) ?><div class="text-muted"><?= e((string) $c['updated_at']) ?></div></td>
                            <td class="text-nowrap">
                                <a class="btn btn-xs btn-outline-secondary" href="index.php?page=rce&view=credentials&id=<?= (int) $c['id'] ?>#cred-form"><?= te('Edytuj') ?></a>
                                <form method="post" action="index.php?page=rce" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć zestaw danych logowania? Historia uruchomień zostanie.') ?>);">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="action" value="delete_credential">
                                    <input type="hidden" name="id" value="<?= (int) $c['id'] ?>">
                                    <button class="btn btn-xs btn-outline-danger" type="submit"><?= te('Usuń') ?></button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$credentials): ?><tr><td colspan="7" class="text-muted"><?= te('Brak zestawów. Dodaj pierwszy poniżej.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <div class="card card-outline card-primary" id="cred-form">
        <div class="card-header font-weight-bold"><i class="fas fa-key mr-1"></i><?= $editCred ? te('Edycja zestawu') . ': ' . e((string) $editCred['name']) : te('Nowy zestaw danych logowania') ?></div>
        <div class="card-body">
            <form method="post" action="index.php?page=rce" autocomplete="off">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="save_credential">
                <input type="hidden" name="id" value="<?= (int) ($editCred['id'] ?? 0) ?>">
                <div class="form-row">
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Nazwa') ?></label>
                        <input class="form-control" name="name" maxlength="190" required value="<?= e((string) ($editCred['name'] ?? '')) ?>" placeholder="<?= te('np. admin switchy') ?>"></div>
                    <div class="form-group col-md-8"><label class="small mb-0"><?= te('Opis') ?></label>
                        <input class="form-control" name="description" maxlength="500" value="<?= e((string) ($editCred['description'] ?? '')) ?>"></div>
                </div>
                <div class="form-row">
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Login') ?></label>
                        <input class="form-control" name="username" maxlength="190" required autocomplete="off" value="<?= e((string) ($editCred['username'] ?? '')) ?>"></div>
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Hasło') ?></label>
                        <input class="form-control" type="password" name="password" autocomplete="new-password" <?= $editCred ? '' : 'required' ?> placeholder="<?= $editCred ? te('puste = bez zmian') : '' ?>"></div>
                    <div class="form-group col-md-2"><label class="small mb-0"><?= te('Port') ?></label>
                        <input class="form-control" name="port" inputmode="numeric" maxlength="5" value="<?= e((string) ($editCred['port'] ?? '')) ?>" placeholder="<?= te('jak urządzenie') ?>"></div>
                </div>
                <button class="btn btn-primary" type="submit"><?= $editCred ? te('Zapisz zmiany') : te('Dodaj zestaw') ?></button>
                <?php if ($editCred): ?><a class="btn btn-link" href="index.php?page=rce&view=credentials"><?= te('anuluj') ?></a><?php endif; ?>
            </form>
        </div>
    </div>
    <?php
    render_layout(t('RCE - Credentials'), (string) ob_get_clean(), 'rce_credentials');
    return;
}

/* ---------- Skrypty: tabela + uruchomienie zaznaczonych ---------- */
$scripts = $pdo->query('SELECT s.*, (SELECT COUNT(*) FROM rce_runs r WHERE r.script_id = s.id) AS runs,
        (SELECT MAX(r.requested_at) FROM rce_runs r WHERE r.script_id = s.id) AS last_run
    FROM rce_scripts s ORDER BY s.device_kind, s.name')->fetchAll(PDO::FETCH_ASSOC);
$variableSetNames = array_column(rce_var_sets(), 'name', 'id');
$pickLists = rce_element_choices();

ob_start();
?>
<?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div><?php endif; ?>
<div class="card">
    <div class="card-header d-flex align-items-center">
        <h3 class="card-title mr-auto mb-0"><i class="fas fa-code mr-1"></i><?= te('Skrypty') ?> <span class="badge badge-light"><?= count($scripts) ?></span></h3>
        <a class="btn btn-sm btn-outline-secondary mr-2" href="index.php?page=rce&view=runs"><i class="fas fa-history mr-1"></i><?= te('Historia uruchomień') ?></a>
        <a class="btn btn-sm btn-primary" href="index.php?page=rce&view=edit"><i class="fas fa-plus mr-1"></i><?= te('Dodaj skrypt') ?></a>
    </div>
    <div class="card-body">
        <p class="small text-muted mb-2"><?= te('Zaznacz skrypty polem na początku wiersza, poniżej wybierz urządzenia i (opcjonalnie) dane logowania, potem „Sprawdź i uruchom”.') ?></p>
        <div class="table-responsive">
            <table class="table table-sm table-striped sysmon-data-table" id="rce-scripts" data-page-size="50" data-view="rce:scripts">
                <thead><tr><th><?= te('Nazwa i opis') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Wersja') ?></th><th><?= te('Połączenie') ?></th><th><?= te('Variables') ?></th><th><?= te('Stan') ?></th><th><?= te('Dodany') ?></th><th><?= te('Uruchomienia') ?></th><th data-col="actions"><?= te('Akcje') ?></th></tr></thead>
                <tbody>
                <?php foreach ($scripts as $s): ?>
                    <tr data-id="<?= (int) $s['id'] ?>">
                        <td><strong><?= e((string) $s['name']) ?></strong>
                            <?php if ($s['description']): ?><div class="small text-muted"><?= e((string) $s['description']) ?></div><?php endif; ?></td>
                        <td><?= e(RCE_KINDS[$s['device_kind']] ?? (string) $s['device_kind']) ?></td>
                        <td><?= $s['version_pattern'] ? e((string) $s['version_pattern']) : '<span class="text-muted">' . te('dowolna') . '</span>' ?></td>
                        <td><?= e(RCE_CONNECTIONS[$s['connection']] ?? (string) $s['connection']) ?></td>
                        <td class="small"><?= $s['variables_set_id'] ? e((string) ($variableSetNames[(int) $s['variables_set_id']] ?? '(' . t('usunięty') . ')')) . '<div class="text-muted">' . e(str_replace(',', ', ', (string) $s['match_fields'])) . '</div>' : '<span class="text-muted">–</span>' ?></td>
                        <td><?= $s['enabled'] ? '<span class="badge badge-success">' . te('włączony') . '</span>' : '<span class="badge badge-secondary">' . te('wyłączony') . '</span>' ?></td>
                        <td class="small"><?= e((string) $s['created_by']) ?><div class="text-muted"><?= e((string) $s['created_at']) ?></div></td>
                        <td class="small"><a href="index.php?page=rce&view=runs&script=<?= (int) $s['id'] ?>" title="<?= te('Historia uruchomień') ?>"><i class="fas fa-history mr-1"></i><?= (int) $s['runs'] ?></a>
                            <?php if ($s['last_run']): ?><div class="text-muted"><?= te('ostatnio') ?> <?= e((string) $s['last_run']) ?></div><?php endif; ?></td>
                        <td class="text-nowrap">
                            <a class="btn btn-xs btn-outline-secondary" href="index.php?page=rce&view=edit&id=<?= (int) $s['id'] ?>"><?= te('Edytuj') ?></a>
                            <form method="post" action="index.php?page=rce" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć skrypt? Historia zleceń zostanie.') ?>);">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="delete_script">
                                <input type="hidden" name="id" value="<?= (int) $s['id'] ?>">
                                <button class="btn btn-xs btn-outline-danger" type="submit"><?= te('Usuń') ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$scripts): ?><tr><td colspan="9" class="text-muted"><?= te('Brak skryptów.') ?> <a href="index.php?page=rce&view=edit"><?= te('Dodaj skrypt') ?></a></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<div class="card card-outline card-warning" id="rce-run">
    <div class="card-header font-weight-bold"><i class="fas fa-play mr-1"></i><?= te('Uruchom zaznaczone skrypty') ?> <span class="badge badge-warning" id="rce-picked-scripts">0</span></div>
    <div class="card-body">
        <form method="post" action="index.php?page=rce" id="rce-run-form">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="preview">
            <div class="form-row">
                <div class="form-group col-md-5"><label class="small mb-0"><?= te('Dane logowania') ?></label>
                    <select class="form-control" name="credential_id">
                        <option value="0"><?= te('— przypisane do urządzenia —') ?></option>
                        <?php foreach ($credentials as $c): ?><option value="<?= (int) $c['id'] ?>"><?= e($c['name'] . ' (' . $c['username'] . ')') ?></option><?php endforeach; ?>
                    </select>
                    <small class="text-muted"><?= te('Zestaw z RCE → Credentials zastępuje login i hasło, które urządzenie ma przypisane.') ?> <a href="index.php?page=rce&view=credentials"><?= te('Zarządzaj') ?></a></small></div>
            </div>
            <label class="small mb-1 d-block"><?= te('Urządzenia (wiele naraz: Ctrl / Cmd albo Shift; pole nad listą zawęża ją)') ?></label>
            <p class="small text-muted mb-1"><?= te('Szukanie: kropka to zwykła kropka, * = dowolny ciąg, _ = jeden znak. Pełny adres IP pasuje w całości (10.0.0.1 nie znajdzie 10.0.0.10), niepełny - do początku adresu (10.0.0. to cała podsieć). Nowe wyszukiwanie czyści zaznaczenie w tej liście.') ?></p>
            <div class="form-row">
                <?php foreach ($pickLists as $type => $list): ?>
                    <div class="form-group col-xl col-lg-4 col-md-6">
                        <label class="small mb-1"><i class="<?= e($list['icon']) ?> text-primary mr-1"></i><?= e($list['title']) ?> <span class="badge badge-light js-pick-count">0 / <?= count($list['rows']) ?></span></label>
                        <input type="search" class="form-control form-control-sm mb-1 js-pick-filter" placeholder="<?= te('Szukaj: nazwa, IP…') ?>" title="<?= te('Kropka to zwykła kropka. * = dowolny ciąg, _ = jeden znak. Pełny adres IP pasuje w całości (10.0.0.1 nie znajdzie 10.0.0.10), niepełny - do początku adresu (10.0.0. to cała podsieć). Zmiana wyszukiwania czyści zaznaczenie w tej liście.') ?>">
                        <select class="form-control js-pick" name="el[]" multiple size="10">
                            <?php foreach ($list['rows'] as $row): ?><option value="<?= e($type . ':' . (int) $row['id']) ?>"><?= e($row['label']) ?></option><?php endforeach; ?>
                        </select>
                    </div>
                <?php endforeach; ?>
            </div>
            <button type="submit" class="btn btn-warning"><i class="fas fa-search mr-1"></i><?= te('Sprawdź i uruchom') ?></button>
            <span class="small text-muted ml-2"><?= te('Następny ekran pokaże, które skrypty pasują do których urządzeń - dopiero tam zlecenie trafia do kolejki.') ?></span>
        </form>
    </div>
</div>
<script>
document.addEventListener('DOMContentLoaded', function () {
    var form = document.getElementById('rce-run-form');
    function checked() {
        return Array.prototype.map.call(document.querySelectorAll('#rce-scripts .js-select-row:checked'), function (box) { return box.closest('tr').getAttribute('data-id'); }).filter(Boolean);
    }
    document.addEventListener('change', function (ev) {
        if (ev.target.closest && ev.target.closest('#rce-scripts')) { document.getElementById('rce-picked-scripts').textContent = checked().length; }
    });
    // Szukanie w listach urządzeń: znaki dosłownie (kropka to kropka), * = dowolny ciąg, _ = jeden znak.
    // Adres IP: pełny pasuje w całości, niepełny - do początku adresu; reszta pasuje do fragmentu nazwy.
    function matcher(word) {
        var rx = word.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/_/g, '.');
        if (/^[0-9.*_]+$/.test(word) && word.indexOf('.') !== -1) {
            // Adres IPv4: pełny (4 liczby) pasuje w całości, niepełny - do początku adresu (wynik już w trakcie pisania).
            var full = word.split('.').length === 4;
            return new RegExp('(^|[\\s(])' + rx + (full ? '($|[\\s)])' : ''));
        }
        return new RegExp(rx);
    }
    form.querySelectorAll('.js-pick').forEach(function (select) {
        var group = select.closest('.form-group'), count = group.querySelector('.js-pick-count'), total = select.options.length;
        function recount() { count.textContent = select.selectedOptions.length + ' / ' + total; }
        select.addEventListener('change', function () {
            // Shift + klik zaznacza też ukryte pozycje między klikniętymi - ukryte nie mogą być wybrane.
            Array.prototype.forEach.call(select.options, function (opt) { if (opt.hidden) { opt.selected = false; } });
            recount();
        });
        group.querySelector('.js-pick-filter').addEventListener('input', function () {
            var tests = this.value.toLowerCase().split(/\s+/).filter(Boolean).map(matcher);
            Array.prototype.forEach.call(select.options, function (opt) {
                var text = opt.text.toLowerCase();
                opt.hidden = !tests.every(function (rx) { return rx.test(text); });
                opt.selected = false;      // nowe wyszukiwanie = nowy wybór, żeby nie dołączyć pozycji z poprzedniego
            });
            recount();
        });
    });
    form.addEventListener('submit', function (ev) {
        var ids = checked();
        if (!ids.length) { ev.preventDefault(); alert(<?= json_encode(t('Zaznacz w tabeli co najmniej jeden skrypt.'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>); return; }
        if (!form.querySelector('.js-pick option:checked')) { ev.preventDefault(); alert(<?= json_encode(t('Wybierz co najmniej jedno urządzenie.'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>); return; }
        form.querySelectorAll('input[name="script_id[]"]').forEach(function (el) { el.remove(); });
        ids.forEach(function (id) {
            var input = document.createElement('input');
            input.type = 'hidden'; input.name = 'script_id[]'; input.value = id;
            form.appendChild(input);
        });
    });
});
</script>
<?php
render_layout(t('RCE - skrypty'), (string) ob_get_clean(), 'rce');

/* ====================== Widoki pomocnicze ====================== */

/** Elementy do wyboru na stronie Skrypty: [typ => [title, icon, rows => [id, label]]] (tylko te, które użytkownik widzi). */
function rce_element_choices(): array
{
    $defs = [
        'hypervisors' => [t('Wirtualizatory'), 'fas fa-layer-group', 'SELECT id, name, management_ip AS ip FROM hypervisors ORDER BY name'],
        'virtual_machines' => [t('Maszyny VM'), 'fas fa-desktop', 'SELECT id, name, ip_address AS ip FROM virtual_machines ORDER BY name'],
        'network_devices' => [t('Urządzenia sieciowe'), 'fas fa-network-wired', 'SELECT id, name, management_ip AS ip FROM network_devices ORDER BY name'],
        'physical_servers' => [t('Serwery fizyczne'), 'fas fa-microchip', 'SELECT id, hostname AS name, management_ip AS ip FROM physical_servers ORDER BY hostname'],
        'discovered_hosts' => [t('Wykryte hosty'), 'fas fa-search-location', 'SELECT id, hostname AS name, ip FROM discovered_hosts ORDER BY INET_ATON(ip), ip'],
    ];
    $out = [];
    foreach ($defs as $type => [$title, $icon, $sql]) {
        $rows = [];
        foreach (db()->query($sql)->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if ($type !== 'discovered_hosts' && !user_can_row('view', $type, $row)) {
                continue;
            }
            $name = trim((string) ($row['name'] ?? ''));
            $ip = trim((string) ($row['ip'] ?? ''));
            $label = $type === 'discovered_hosts'
                ? ($ip . ($name !== '' && $name !== $ip ? ' – ' . $name : ''))
                : (($name !== '' ? $name : '#' . $row['id']) . ($ip === '' ? ' – ' . t('brak IP') : ($ip !== $name ? ' (' . $ip . ')' : '')));
            $rows[] = ['id' => (int) $row['id'], 'label' => $label];
        }
        $out[$type] = ['title' => $title, 'icon' => $icon, 'rows' => $rows];
    }
    return $out;
}

/** Formularz skryptu (nowy albo edycja). */
function rce_render_script_form(?array $editing, string $csrf): string
{
    $pdo = db();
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
    ob_start();
    ?>
    <div class="card card-outline card-primary" id="script-form">
        <div class="card-header font-weight-bold"><i class="fas fa-<?= $editing ? 'edit' : 'plus' ?> mr-1"></i><?= $editing ? te('Edycja skryptu') . ': ' . e((string) $editing['name']) : te('Nowy skrypt') ?>
            <?php if ($editing): ?><a class="btn btn-xs btn-outline-secondary float-right" href="index.php?page=rce&view=runs&script=<?= (int) $editing['id'] ?>"><i class="fas fa-history mr-1"></i><?= te('Historia uruchomień') ?></a><?php endif; ?></div>
        <div class="card-body">
            <form method="post" action="index.php?page=rce">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="save_script">
                <input type="hidden" name="id" value="<?= (int) ($editing['id'] ?? 0) ?>">
                <div class="form-row">
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Nazwa') ?></label>
                        <input class="form-control" name="name" maxlength="190" required value="<?= e((string) ($editing['name'] ?? '')) ?>"></div>
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Opis (do czego służy)') ?></label>
                        <input class="form-control" name="description" maxlength="500" value="<?= e((string) ($editing['description'] ?? '')) ?>"></div>
                    <div class="form-group col-md-2"><label class="small mb-0"><?= te('Rodzaj urządzenia') ?></label>
                        <select class="form-control" name="device_kind" required>
                            <?php foreach (RCE_KINDS as $k => $label): ?>
                                <option value="<?= e($k) ?>" <?= ($editing['device_kind'] ?? '') === $k ? 'selected' : '' ?>><?= e($label) ?></option>
                            <?php endforeach; ?>
                        </select></div>
                    <div class="form-group col-md-2"><label class="small mb-0"><?= te('Połączenie') ?></label>
                        <select class="form-control" name="connection" required>
                            <?php foreach (RCE_CONNECTIONS as $k => $label): ?>
                                <option value="<?= e($k) ?>" <?= ($editing['connection'] ?? 'ssh') === $k ? 'selected' : '' ?>><?= e($label) ?></option>
                            <?php endforeach; ?>
                        </select></div>
                </div>
                <div class="form-row">
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Wersja (wzorzec, puste = każda)') ?></label>
                        <input class="form-control" name="version_pattern" list="rce-versions" maxlength="120" placeholder="<?= te('np. 7.* albo 15.2*') ?>" value="<?= e((string) ($editing['version_pattern'] ?? '')) ?>">
                        <datalist id="rce-versions"><?php foreach ($versionHints as $v): ?><option value="<?= e($v) ?>"><?php endforeach; ?></datalist>
                        <small class="text-muted"><?= te('Z listy wersji z ewidencji. Znak * oznacza dowolny ciąg.') ?></small></div>
                    <div class="form-group col-md-2 pt-4"><div class="custom-control custom-checkbox">
                        <input class="custom-control-input" type="checkbox" id="rce-enabled" name="enabled" value="1" <?= !$editing || !empty($editing['enabled']) ? 'checked' : '' ?>>
                        <label class="custom-control-label" for="rce-enabled"><?= te('Włączony') ?></label></div></div>
                </div>
                <div class="form-row">
                    <div class="form-group col-md-4"><label class="small mb-0"><?= te('Zestaw Variables') ?></label>
                        <select class="form-control" name="variables_set_id">
                            <option value="0">— <?= te('brak') ?> —</option>
                            <?php foreach ($variableSets as $vs): ?>
                                <option value="<?= (int) $vs['id'] ?>" <?= (int) ($editing['variables_set_id'] ?? 0) === (int) $vs['id'] ? 'selected' : '' ?>><?= e((string) $vs['name']) ?> (<?= (int) $vs['row_count'] ?> <?= te('wierszy)') ?></option>
                            <?php endforeach; ?>
                        </select>
                        <small class="text-muted"><?= te('Skrypt dostaje wartości z wiersza zestawu pasującego do urządzenia.') ?></small></div>
                    <div class="form-group col-md-8"><label class="small mb-0 d-block"><?= te('Musi się zgadzać z urządzeniem (zaznaczone pola)') ?></label>
                        <?php $editMatch = array_filter(explode(',', (string) ($editing['match_fields'] ?? ''))); ?>
                        <?php foreach (RCE_VAR_MATCH_FIELDS as $mk => $ml): ?>
                            <div class="custom-control custom-checkbox custom-control-inline">
                                <input class="custom-control-input" type="checkbox" id="rce-match-<?= e($mk) ?>" name="match[]" value="<?= e($mk) ?>" <?= in_array($mk, $editMatch, true) ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="rce-match-<?= e($mk) ?>"><?= e($ml) ?></label>
                            </div>
                        <?php endforeach; ?>
                        <small class="text-muted d-block"><?= te('W wierszu zestawu wartość może zawierać * (maska, np. SN-*). Wiersz pasuje, gdy wszystkie zaznaczone pola się zgadzają.') ?></small></div>
                </div>
                <div class="form-group"><label class="small mb-0"><?= te('Treść') ?></label>
                    <textarea class="form-control text-monospace" name="body" rows="12" required placeholder="<?= te('SSH/Linux: skrypt sh (cały naraz). Cisco/MikroTik/FortiGate: jedno polecenie w linii. API: METODA /ścieżka [json] w linii. Linie z # są komentarzem. Zmienne: [VALUE1]…[VALUE10] podstawiane z zestawu Variables.') ?>"><?= e((string) ($editing['body'] ?? '')) ?></textarea></div>
                <button class="btn btn-primary" type="submit"><?= $editing ? te('Zapisz zmiany') : te('Dodaj skrypt') ?></button>
                <a class="btn btn-link" href="index.php?page=rce"><?= te('anuluj') ?></a>
            </form>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/**
 * Ekran sprawdzenia przed kolejką: elementy, dane logowania, skrypty z liczbą pasujących elementów i powodami pominięć.
 * $pick: ['elements' => [[type, id]], 'scripts' => [id zaznaczonych wcześniej], 'credential' => id zestawu albo 0].
 */
function rce_render_pick(array $pick, string $csrf, ?array $flash): string
{
    $pdo = db();
    $cred = rce_credential((int) $pick['credential']);
    $elements = [];
    foreach ($pick['elements'] as [$type, $id]) {
        $row = rce_element_row($type, (int) $id);
        if (!$row) {
            continue;
        }
        $ip = trim((string) ($row['ip'] ?? ''));
        $elements[] = [
            'type' => $type, 'id' => (int) $id, 'name' => (string) ($row['name'] ?? ''), 'ip' => $ip,
            'kind' => $ip !== '' ? rce_kind($type, $row) : '', 'version' => rce_version($type, $row),
            'serial' => (string) ($row['serial'] ?? ''), 'model' => (string) ($row['model'] ?? ''),
        ];
    }
    $scripts = $pdo->query('SELECT * FROM rce_scripts WHERE enabled = 1 ORDER BY device_kind, name')->fetchAll(PDO::FETCH_ASSOC);
    $chosen = array_flip($pick['scripts']);
    if ($chosen) {   // skrypty zaznaczone w tabeli na górze, reszta niżej
        usort($scripts, fn ($a, $b) => (int) !isset($chosen[(int) $a['id']]) <=> (int) !isset($chosen[(int) $b['id']]));
    }

    // Dla każdego skryptu: ile elementów pasuje (rodzaj, wersja, droga) i dlaczego reszta odpada.
    $plan = [];
    foreach ($scripts as $script) {
        $match = 0;
        $reasons = [];
        foreach ($elements as $el) {
            if ($el['ip'] === '' || !filter_var($el['ip'], FILTER_VALIDATE_IP)) {
                $reasons[] = t('brak adresu IP');
                continue;
            }
            if ($el['kind'] === '' || $el['kind'] !== $script['device_kind']) {
                $reasons[] = t('rodzaj');
                continue;
            }
            if (!rce_version_matches($script['version_pattern'], $el['version'])) {
                $reasons[] = t('wersja');
                continue;
            }
            $route = rce_route_with_credential($el['ip'], (string) $script['connection'], $el['type'] . ':' . $el['id'], $cred);
            if (is_string($route)) {
                $reasons[] = RCE_CONNECTIONS[$script['connection']] . ': ' . $route;
                continue;
            }
            $vars = rce_var_resolve($script, rce_var_device_fields($el['ip'], $el['serial'], $el['model'], $el['version']));
            if (isset($vars['reason'])) {
                $reasons[] = t('zmienne') . ': ' . $vars['reason'];
                continue;
            }
            $match++;
        }
        $plan[(int) $script['id']] = ['match' => $match, 'reasons' => array_count_values($reasons)];
    }
    $credentials = rce_credentials();

    ob_start();
    ?>
    <div class="card">
        <div class="card-header font-weight-bold"><i class="fas fa-code mr-1"></i><?= te('Wykonanie skryptów RCE – wybór skryptu') ?> (<?= count($elements) ?> <?= te('elementów)') ?></div>
        <div class="card-body">
            <?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div><?php endif; ?>
            <div class="alert alert-warning small">
                <?= te('Skrypt wykona się na urządzeniach z listy, tylko gdy rodzaj (i wersja, jeśli skrypt ją podaje) się zgadzają oraz portal albo agent ma dostęp. Każde wykonanie trafia do historii skryptu i urządzenia.') ?>
            </div>
            <form method="post" action="index.php?page=rce" id="rce-pick-form">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="queue">
                <?php foreach ($elements as $el): ?><input type="hidden" name="el[]" value="<?= e($el['type'] . ':' . $el['id']) ?>"><?php endforeach; ?>
                <div class="form-row">
                    <div class="form-group col-md-5"><label class="small mb-0"><?= te('Dane logowania') ?></label>
                        <select class="form-control" name="credential_id" id="rce-pick-cred">
                            <option value="0"><?= te('— przypisane do urządzenia —') ?></option>
                            <?php foreach ($credentials as $c): ?><option value="<?= (int) $c['id'] ?>" <?= $cred && (int) $cred['id'] === (int) $c['id'] ? 'selected' : '' ?>><?= e($c['name'] . ' (' . $c['username'] . ')') ?></option><?php endforeach; ?>
                        </select>
                        <small class="text-muted"><?= $cred ? te('Login i hasło z zestawu zastąpią dane urządzeń. Urządzenie bez danych dostępowych dostanie połączenie wprost z portalu.') : te('Każde urządzenie użyje swoich danych dostępowych (cel skanu albo agent relay).') ?></small></div>
                </div>
                <h6><?= te('Elementy') ?></h6>
                <div class="table-responsive">
                <table class="table table-sm table-striped mb-3 sysmon-data-table" data-page-size="25" data-view="rce:pick-elements">
                    <thead><tr><th><?= te('Element') ?></th><th><?= te('Adres') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Wersja') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($elements as $el): ?>
                        <tr>
                            <td><?= rce_element_link($el['type'], $el['id'], $el['name']) ?></td>
                            <td><?= e($el['ip'] ?: '-') ?></td>
                            <td><?= $el['kind'] !== '' ? e(RCE_KINDS[$el['kind']] ?? $el['kind']) : '<span class="text-warning">' . te('nieznany') . '</span>' ?></td>
                            <td><?= e($el['version'] ?: '-') ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                </div>
                <?php if (!$scripts): ?>
                    <div class="text-muted"><?= te('Brak włączonych skryptów.') ?> <a href="index.php?page=rce&view=edit"><?= te('Dodaj skrypt w bibliotece RCE') ?></a>.</div>
                <?php else: ?>
                <h6><?= te('Skrypty') ?></h6>
                <div class="table-responsive">
                <table class="table table-sm">
                    <thead><tr><th></th><th><?= te('Skrypt') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Wersja') ?></th><th><?= te('Połączenie') ?></th><th><?= te('Pasuje') ?></th><th><?= te('Pominięte') ?></th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($scripts as $script):
                        $p = $plan[(int) $script['id']];
                        $skipText = [];
                        foreach ($p['reasons'] as $why => $n) {
                            $skipText[] = $n . '× ' . $why;
                        }
                        $on = $chosen ? isset($chosen[(int) $script['id']]) : $p['match'] > 0;
                    ?>
                        <tr>
                            <td><input type="checkbox" name="script_id[]" value="<?= (int) $script['id'] ?>" <?= $on ? 'checked' : '' ?>></td>
                            <td><strong><?= e((string) $script['name']) ?></strong><?= $script['description'] ? '<div class="small text-muted">' . e((string) $script['description']) . '</div>' : '' ?></td>
                            <td><?= e(RCE_KINDS[$script['device_kind']] ?? (string) $script['device_kind']) ?></td>
                            <td><?= $script['version_pattern'] ? e((string) $script['version_pattern']) : '<span class="text-muted">' . te('dowolna') . '</span>' ?></td>
                            <td><?= e(RCE_CONNECTIONS[$script['connection']] ?? (string) $script['connection']) ?></td>
                            <td><span class="badge badge-<?= $p['match'] > 0 ? 'success' : 'secondary' ?>"><?= $p['match'] ?> <?= te('z') ?> <?= count($elements) ?></span></td>
                            <td class="small text-muted"><?= $skipText ? e(implode(', ', $skipText)) : '-' ?></td>
                            <td><details><summary class="small"><?= te('treść') ?></summary><pre class="small bg-light p-2 mb-0" style="max-height:240px;overflow:auto"><?= e((string) $script['body']) ?></pre></details></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                </div>
                <button type="submit" class="btn btn-warning"><i class="fas fa-play mr-1"></i><?= te('Dodaj do kolejki') ?></button>
                <?php endif; ?>
                <a class="btn btn-link" href="index.php?page=rce"><?= te('anuluj') ?></a>
            </form>
        </div>
    </div>
    <script>
    // Zmiana danych logowania przelicza dopasowanie (droga zależy od zestawu) - ten sam ekran, bez kolejki.
    document.getElementById('rce-pick-cred').addEventListener('change', function () {
        var form = document.getElementById('rce-pick-form');
        form.querySelector('input[name="action"]').value = 'preview';
        form.submit();
    });
    </script>
    <?php
    return (string) ob_get_clean();
}
