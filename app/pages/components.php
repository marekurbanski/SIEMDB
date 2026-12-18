<?php

/**
 * Komponenty urządzeń: lista (nazwa, opis, typ, miejsce instalacji) oraz szczegóły z nazwą i opisem użytkownika.
 * Nazwa i opis na liście prowadzą do szczegółów. Adres IP jest domyślnie ukryty (włączasz go przyciskiem nad tabelą).
 * Nazwę użytkownika i opis użytkownika może zmieniać osoba z prawem edycji komponentu; dane ze skanu nie są nadpisywane.
 */

$pdo = db();
$id = (int) ($_GET['id'] ?? 0);

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $id) {
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['components_flash'] = ['class' => 'danger', 'text' => 'Formularz wygasł - odśwież stronę i spróbuj ponownie.'];
        redirect('index.php?page=components&id=' . $id);
    }
    $stmt = $pdo->prepare('SELECT * FROM server_components WHERE id = ?');
    $stmt->execute([$id]);
    $found = $stmt->fetch();
    if (!$found || !user_can_row('edit', 'server_components', $found)) {
        render_forbidden('Komponenty urządzeń', 'edycji tego komponentu', 'server_components');
        return;
    }
    $customName = trim((string) ($_POST['custom_name'] ?? ''));
    $userDescription = trim((string) ($_POST['user_description'] ?? ''));
    $seais = trim((string) ($_POST['seais_id'] ?? ''));
    $pdo->prepare('UPDATE server_components SET custom_name = ?, user_description = ?, seais_id = ? WHERE id = ?')
        ->execute([
            $customName === '' ? null : mb_substr($customName, 0, 190),
            $userDescription === '' ? null : $userDescription,
            $seais === '' ? null : mb_substr($seais, 0, 120),
            $id,
        ]);
    $_SESSION['components_flash'] = ['class' => 'success', 'text' => 'Zapisano nazwę i opis.'];
    redirect('index.php?page=components&id=' . $id);
}

$flash = null;
if (!empty($_SESSION['components_flash'])) {
    $flash = $_SESSION['components_flash'];
    unset($_SESSION['components_flash']);
}
$flashHtml = $flash ? '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>' : '';

$types = device_component_types();
$baseSql = 'SELECT c.*, ps.hostname AS ps_host, ps.model AS ps_model, ps.management_ip AS ps_ip, nd.name AS nd_name, nd.model AS nd_model, nd.management_ip AS nd_ip
    FROM server_components c
    LEFT JOIN physical_servers ps ON ps.id = c.physical_server_id
    LEFT JOIN network_devices nd ON nd.id = c.network_device_id';

/** Miejsce instalacji: nazwa sprzętu (bez IP) i link do jego karty. */
if (!function_exists('components_place')) {
function components_place(array $row): array
{
    if (!empty($row['physical_server_id'])) {
        return ['label' => components_hardware_label($row['ps_host'] ?? '', $row['ps_model'] ?? '', $row['ps_ip'] ?? '', 'Serwer #' . $row['physical_server_id']), 'url' => entity_url('physical_servers', (int) $row['physical_server_id']), 'ip' => (string) ($row['ps_ip'] ?? '')];
    }
    if (!empty($row['network_device_id'])) {
        return ['label' => components_hardware_label($row['nd_name'] ?? '', $row['nd_model'] ?? '', $row['nd_ip'] ?? '', 'Urządzenie #' . $row['network_device_id']), 'url' => entity_url('network_devices', (int) $row['network_device_id']), 'ip' => (string) ($row['nd_ip'] ?? '')];
    }
    return ['label' => '—', 'url' => '', 'ip' => ''];
}
}

if ($id) {
    $stmt = $pdo->prepare($baseSql . ' WHERE c.id = ?');
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row || !user_can_row('view', 'server_components', $row) || !scope_filter_row('server_components', $row)) {
        render_forbidden('Komponenty urządzeń', 'tego komponentu', 'server_components');
        return;
    }
    $canEdit = user_can_row('edit', 'server_components', $row);
    $place = components_place($row);
    $displayName = $row['custom_name'] !== null && $row['custom_name'] !== '' ? $row['custom_name'] : $row['name'];
    $extra = $row['extra_json'] ? json_decode((string) $row['extra_json'], true) : null;
    $rawText = (string) ($row['raw_json'] ?? '');

    $scanFields = [
        'Nazwa ze skanu' => $row['name'],
        'Opis ze skanu' => $row['description'],
        'Typ' => $types[$row['component_type']] ?? $row['component_type'],
        'Miejsce instalacji' => $place['url'] !== '' ? '<a href="' . e($place['url']) . '">' . e($place['label']) . '</a>' : e($place['label']),
        'IP zarządzania' => $place['ip'],
        'Producent' => $row['vendor'],
        'Model / PID' => $row['model'],
        'Numer seryjny (Serial)' => $row['serial_number'],
        'Gniazdo / pozycja' => $row['slot'],
        'Interfejs / port' => $row['interface_name'],
        'Parametry' => $row['capacity'],
        'Temperatura °C' => $row['temperature_c'] !== null ? rtrim(rtrim((string) $row['temperature_c'], '0'), '.') : null,
        'Stan' => $row['status'],
        'Źródło' => $row['source'] === 'scan' ? 'skan' : 'ręcznie',
        'Ostatnio widziano' => $row['last_seen_at'],
        'Notatki' => $row['notes'],
    ];
    $dl = '<dl class="row mb-0">';
    foreach ($scanFields as $label => $value) {
        if ($value === null || $value === '') {
            continue;
        }
        $dl .= '<dt class="col-sm-4 text-muted small">' . e($label) . '</dt><dd class="col-sm-8">' . (str_starts_with((string) $value, '<a ') ? $value : e((string) $value)) . '</dd>';
    }
    if (is_array($extra)) {
        foreach ($extra as $key => $value) {
            if (is_scalar($value) && $value !== '') {
                $dl .= '<dt class="col-sm-4 text-muted small">' . e((string) $key) . '</dt><dd class="col-sm-8 small">' . e((string) $value) . '</dd>';
            }
        }
    }
    $dl .= '</dl>';
    $dl .= '<div class="mt-3"><div class="small text-muted mb-1">RAW (wszystkie dane ze skanu)</div>'
        . ($rawText !== '' ? '<pre class="bg-light border rounded p-2 small mb-0" style="max-height:420px;overflow:auto;white-space:pre-wrap">' . e($rawText) . '</pre>' : '<span class="text-muted small">Brak - komponent dodany ręcznie albo przed dodaniem RAW (zostanie uzupełnione po następnym skanie).</span>')
        . '</div>';

    $form = '';
    if ($canEdit) {
        $form = '<form method="post" action="index.php?page=components&id=' . $id . '">
            <input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '">
            <div class="form-group">
                <label for="cmp-name">Nazwa <small class="text-muted">(możesz zmienić; zostawienie pustego przywraca nazwę ze skanu)</small></label>
                <input class="form-control" id="cmp-name" name="custom_name" maxlength="190" value="' . e((string) ($row['custom_name'] ?? '')) . '" placeholder="' . e((string) $row['name']) . '">
            </div>
            <div class="form-group">
                <label for="cmp-desc">Opis użytkownika</label>
                <textarea class="form-control" id="cmp-desc" name="user_description" rows="4">' . e((string) ($row['user_description'] ?? '')) . '</textarea>
            </div>
            <div class="form-group">
                <label for="cmp-seais">SEAiS ID</label>
                <input class="form-control" id="cmp-seais" name="seais_id" maxlength="120" value="' . e((string) ($row['seais_id'] ?? '')) . '">
            </div>
            <button class="btn btn-primary"><i class="fas fa-save mr-1"></i>Zapisz nazwę i opis</button>
        </form>';
    } else {
        $form = '<dl class="row mb-0">'
            . '<dt class="col-sm-4 text-muted small">Nazwa</dt><dd class="col-sm-8">' . e($displayName) . '</dd>'
            . '<dt class="col-sm-4 text-muted small">Opis użytkownika</dt><dd class="col-sm-8">' . nl2br(e((string) ($row['user_description'] ?? ''))) . '</dd>'
            . '</dl>';
    }

    $html = $flashHtml
        . '<div class="d-flex flex-wrap align-items-center mb-3">'
        . '<a class="btn btn-sm btn-default mr-3" href="index.php?page=components"><i class="fas fa-chevron-left mr-1"></i>Komponenty</a>'
        . '<h4 class="mb-0">' . e($displayName) . '</h4>'
        . '<span class="ml-2">' . badge($types[$row['component_type']] ?? $row['component_type'], 'info') . '</span>'
        . ($canEdit ? '<a class="btn btn-sm btn-outline-secondary ml-auto" href="' . e(entity_url('server_components', $id)) . '"><i class="fas fa-edit mr-1"></i>Pełna edycja w ewidencji</a>' : '')
        . '</div>'
        . '<div class="row"><div class="col-lg-7"><div class="card"><div class="card-header"><strong>Dane komponentu</strong></div><div class="card-body">' . $dl . '</div></div></div>'
        . '<div class="col-lg-5"><div class="card"><div class="card-header"><strong>Nazwa i opis użytkownika</strong></div><div class="card-body">' . $form . '</div></div></div></div>';
    render_layout('Komponent: ' . $displayName, $html, 'server_components');
    return;
}

// ---- Lista: ta sama tabela co w ewidencji (sortowanie, filtry kolumn, Kolumny, eksport, stronicowanie) ----
$rows = $pdo->query($baseSql . ' ORDER BY c.component_type, c.name, c.id')->fetchAll();
$rows = array_values(array_filter($rows, fn ($r) => user_can_row('view', 'server_components', $r)));
$rows = scope_filter_rows('server_components', $rows);

// Kolumny: klucz => nagłówek. IP i reszta są ukryte domyślnie (użytkownik włącza w menu „Kolumny”).
$columns = [
    'name' => 'Nazwa',
    'description' => 'Opis',
    'type' => 'Typ',
    'place' => 'Miejsce instalacji',
    'serial' => 'Serial',
    'seais' => 'SEAiS ID',
    'port' => 'Interfejs / gniazdo',
    'temp' => 'Temp. °C',
    'ip' => 'IP',
    'model' => 'Model / PID',
    'capacity' => 'Parametry',
    'status' => 'Stan',
    'source' => 'Źródło',
    'seen' => 'Ostatnio widziano',
];
$hiddenByDefault = ['ip', 'model', 'capacity', 'status', 'source', 'seen'];

$head = '';
foreach ($columns as $key => $label) {
    $head .= '<th data-col="' . $key . '">' . e($label) . '</th>';
}

$body = '';
foreach ($rows as $r) {
    $place = components_place($r);
    $name = $r['custom_name'] !== null && $r['custom_name'] !== '' ? $r['custom_name'] : $r['name'];
    $detail = 'index.php?page=components&id=' . (int) $r['id'];
    $cells = [
        'name' => '<a href="' . e($detail) . '"><strong>' . e($name) . '</strong></a>' . ($r['user_description'] ? '<br><small class="text-muted">' . e(mb_substr((string) $r['user_description'], 0, 80)) . '</small>' : ''),
        'description' => $r['description'] ? '<a href="' . e($detail) . '">' . e($r['description']) . '</a>' : '<span class="text-muted">—</span>',
        'type' => e($types[$r['component_type']] ?? $r['component_type']),
        'place' => $place['url'] !== '' ? '<a href="' . e($place['url']) . '">' . e($place['label']) . '</a>' : e($place['label']),
        'serial' => '<code>' . e((string) $r['serial_number']) . '</code>',
        'seais' => e((string) ($r['seais_id'] ?? '')),
        'port' => e((string) ($r['interface_name'] ?: $r['slot'])),
        'temp' => $r['temperature_c'] !== null ? e(rtrim(rtrim((string) $r['temperature_c'], '0'), '.')) : '',
        'ip' => e($place['ip']),
        'model' => e((string) $r['model']),
        'capacity' => e((string) $r['capacity']),
        'status' => e((string) $r['status']),
        'source' => $r['source'] === 'scan' ? '<span class="badge badge-info">skan</span>' : '<span class="badge badge-secondary">ręcznie</span>',
        'seen' => '<span class="small text-nowrap">' . e((string) $r['last_seen_at']) . '</span>',
    ];
    $body .= '<tr>';
    foreach ($columns as $key => $_label) {
        $body .= '<td>' . $cells[$key] . '</td>';
    }
    $body .= '</tr>';
}

$html = $flashHtml
    . '<div class="card">'
    . '<div class="card-header"><h3 class="card-title">Komponenty urządzeń</h3>'
    . '<div class="card-tools"><a class="btn btn-sm btn-primary" href="index.php?page=entity&type=server_components&action=new"><i class="fas fa-plus mr-1"></i>Dodaj</a></div></div>'
    . '<div class="card-body table-responsive p-0">'
    . '<table class="table table-hover text-nowrap sysmon-data-table" data-view="entity:server_components" data-title="Komponenty urządzeń" data-hidden-cols="' . e(implode(',', $hiddenByDefault)) . '">'
    . '<thead><tr>' . $head . '</tr></thead><tbody>' . $body . '</tbody></table>'
    . '</div></div>';

render_layout('Komponenty urządzeń', $html, 'server_components');
