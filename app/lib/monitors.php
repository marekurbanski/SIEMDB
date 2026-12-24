<?php

/**
 * Monitorowanie wartości urządzeń: dzwonek przy wartości (albo zakładka „Monitorowanie”) ustawia warunki >, <, ≠ i powiadomienia.
 *
 * monitor_params() zna wszystkie wartości, które da się pilnować na danym elemencie. Nowa ważna wartość ze skanu = nowy wpis tam
 * i monitor_bell() w miejscu, gdzie jest pokazywana.
 * Warunek porównuje się z podaną liczbą / tekstem albo z wartością wzorcową (ikona gwiazdki zapisuje bieżącą jako wzorzec).
 * Sprawdza monitors_check() z cli/notify.php co minutę; liczy się każdy nowy odczyt, nie każda minuta.
 */

const MONITOR_TYPES = ['virtual_machines' => 'virtual_machine', 'hypervisors' => 'hypervisor', 'physical_servers' => 'physical_server', 'network_devices' => 'network_device'];
const MONITOR_OPS = ['gt' => '>', 'lt' => '<', 'ne' => '≠'];

function migrate_monitors(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS monitors (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        param VARCHAR(190) NOT NULL,
        label VARCHAR(255) NOT NULL,
        kind VARCHAR(10) NOT NULL DEFAULT 'num',
        unit VARCHAR(20) NOT NULL DEFAULT '',
        ref_value TEXT NULL,
        ref_at DATETIME NULL,
        conditions TEXT NULL,
        confirm_count INT NOT NULL DEFAULT 1,
        active TINYINT(1) NOT NULL DEFAULT 1,
        state VARCHAR(10) NOT NULL DEFAULT 'new',
        streak INT NOT NULL DEFAULT 0,
        reason VARCHAR(500) NULL,
        cur_value TEXT NULL,
        last_at DATETIME NULL,
        state_since DATETIME NULL,
        created_by VARCHAR(120) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_monitor (entity_type, entity_id, param),
        INDEX idx_monitor_state (state)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS monitor_notifications (
        monitor_id INT NOT NULL,
        notification_id INT NOT NULL,
        sent_state VARCHAR(10) NULL,
        sent_at DATETIME NULL,
        PRIMARY KEY (monitor_id, notification_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS alert_events (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        monitor_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        label VARCHAR(255) NOT NULL,
        state VARCHAR(10) NOT NULL,
        value TEXT NULL,
        reason VARCHAR(500) NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_alert_time (created_at),
        INDEX idx_alert_entity (entity_type, entity_id)
    ) {$charset}");
}

/* ====================== Co da się monitorować ====================== */

/** Opis próbki z metric_samples: [etykieta, jednostka]. */
function monitor_metric_label(string $metric): array
{
    [$name, $suffix] = array_pad(explode(':', $metric, 2), 2, '');
    $known = [
        'cpu_percent' => ['CPU', '%'], 'mem_percent' => ['RAM', '%'], 'storage_percent' => [t('Datastore – zajętość razem'), '%'], 'ds_used_percent' => ['Datastore', '%'],
        'disk_percent' => [t('Dysk'), '%'], 'disk_used_percent' => [t('Partycja'), '%'], 'power_watts' => [t('Pobór mocy'), 'W'], 'cpu_mhz' => ['CPU', 'MHz'],
        'mem_used_mb' => [t('Zajęta pamięć'), 'MB'], 'mem_guest_mb' => [t('RAM aktywna (gość)'), 'MB'], 'mem_host_mb' => [t('RAM zajęta na hoście'), 'MB'], 'mem_host_percent' => [t('RAM zajęta na hoście'), '%'],
        'storage_used_gb' => [t('Zajęte miejsce na datastore'), 'GB'], 'storage_gb' => [t('Miejsce zajęte przez VM'), 'GB'], 'vm_running' => [t('Uruchomione VM'), ''], 'vm_total' => [t('Wszystkie VM'), ''],
        'load1' => ['Load (1 min)', ''], 'if_rx_mbps' => [t('Ruch przychodzący'), 'Mb/s'], 'if_tx_mbps' => [t('Ruch wychodzący'), 'Mb/s'],
    ];
    [$label, $unit] = $known[$name] ?? [$name, str_ends_with($name, '_percent') ? '%' : ''];
    return [$label . ($suffix !== '' ? ' ' . $suffix : ''), $unit];
}

/** Nazwa wartości zapisana w bazie (po polsku) w języku patrzącego. */
function monitor_label(string $key, string $stored): string
{
    if (str_starts_with($key, 'm:')) {
        return monitor_metric_label(substr($key, 2))[0];
    }
    return str_starts_with($key, 'p:') ? t('Partycja') . ' ' . substr($key, 2) : td($stored);
}

/**
 * Wszystkie wartości elementu, które można pilnować:
 * [klucz => ['group', 'label', 'value' (surowa), 'show' (do wyświetlenia), 'kind' => num|text, 'unit', 'at']].
 */
function monitor_params(string $type, int $id, bool $refresh = false): array
{
    static $cache = [];
    $lang = i18n_lang();
    $short = MONITOR_TYPES[$type] ?? null;
    if ($short === null) {
        return [];
    }
    if (isset($cache[$lang][$type][$id]) && !$refresh) {
        return $cache[$lang][$type][$id];
    }
    $pdo = db();
    $all = function (string $sql, array $params) use ($pdo): array {
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->fetchAll();
    };
    $row = $all("SELECT * FROM {$type} WHERE id = ?", [$id])[0] ?? null;
    if (!$row) {
        return $cache[$lang][$type][$id] = [];
    }
    $scanAt = (string) (max((string) ($row['last_agent_scan_at'] ?? ''), (string) ($row['last_hypervisor_scan_at'] ?? ''), (string) ($row['last_scan_at'] ?? ''), (string) ($row['stats_at'] ?? '')) ?: $row['updated_at'] ?? $row['created_at']);
    $out = [];
    $add = function (string $key, string $group, string $label, mixed $value, string $unit = '', ?string $at = null, ?string $show = null) use (&$out, $scanAt): void {
        if ($value === null || $value === '') {
            return;
        }
        $kind = is_int($value) || is_float($value) ? 'num' : 'text';
        $out[$key] = ['group' => $group, 'label' => $label, 'value' => (string) $value, 'kind' => $kind, 'unit' => $unit, 'at' => $at ?: $scanAt, 'show' => $show ?? monitor_value_text((string) $value, $kind, $unit)];
    };

    // Stan: działa / nie działa.
    $gState = t('Stan');
    $span = $all('SELECT state, detail, last_at FROM availability_spans WHERE entity_type = ? AND entity_id = ? ORDER BY last_at DESC, id DESC LIMIT 1', [$type, $id])[0] ?? null;
    if ($span) {
        $add('avail', $gState, t('Dostępność'), (string) $span['state'], '', (string) $span['last_at'], availability_state_label($type, (string) $span['state'], $span['detail']));
    }
    if ($type === 'virtual_machines') {
        $add('f:power_state', $gState, t('Stan zasilania'), (string) $row['power_state']);
        $add('f:tools_status', $gState, 'VMware Tools', (string) $row['tools_status']);
    }
    if (isset(versions_types()[$type]) && function_exists('cve_reports')) {
        $report = cve_reports($type, $id)[$id] ?? null;
        if ($report && isset($report['level'])) {
            $add('cve', $gState, t('Podatności (CVE)'), (string) $report['level'], '', null, cve_badge_text($report));
            $add('cve:alerts', $gState, t('Liczba groźnych podatności (CVE)'), (int) $report['alerts']);
        }
    }

    // Zużycie: ostatnia próbka każdej metryki.
    $usage = t('Zużycie i wydajność');
    foreach ($all('SELECT s.metric, s.value, s.sampled_at FROM metric_samples s JOIN (SELECT metric, MAX(sampled_at) AS at FROM metric_samples WHERE entity_type = ? AND entity_id = ? GROUP BY metric) m ON m.metric = s.metric AND m.at = s.sampled_at WHERE s.entity_type = ? AND s.entity_id = ? ORDER BY s.metric', [$short, $id, $short, $id]) as $sample) {
        [$label, $unit] = monitor_metric_label((string) $sample['metric']);
        $traffic = str_starts_with((string) $sample['metric'], 'if_');
        $add('m:' . $sample['metric'], $traffic ? t('Interfejsy') : $usage, $label, round((float) $sample['value'], 2), $unit, (string) $sample['sampled_at']);
    }

    // Sprzęt i system: zmiana którejkolwiek z tych wartości zwykle znaczy, że ktoś coś wymienił albo zaktualizował.
    $hardware = t('Sprzęt i system');
    foreach (['hostname' => 'Hostname', 'management_ip' => t('IP zarządzania'), 'ip_address' => t('Adres IP'), 'os_name' => t('System'), 'guest_os' => t('System (wg wirtualizatora)'), 'os_version' => t('Wersja systemu'), 'version' => t('Wersja'),
        'firmware_version' => 'Firmware', 'hardware_version' => t('Wersja sprzętu'), 'vendor' => t('Producent'), 'model' => 'Model', 'serial_number' => t('Numer seryjny'), 'cpu' => t('Procesor')] as $field => $label) {
        $add('f:' . $field, $hardware, $label, trim((string) ($row[$field] ?? '')));
    }
    foreach (['cpu_count' => ['vCPU', ''], 'ram_gb' => ['RAM', 'GB'], 'storage_gb' => [t('Dyski razem'), 'GB']] as $field => [$label, $unit]) {
        $add('f:' . $field, $hardware, $label . ($field === 'ram_gb' ? ' ' . t('(przydzielona)') : ''), isset($row[$field]) ? (int) $row[$field] : null, $unit);
    }
    $inventory = json_decode((string) ($row['inventory_json'] ?? ''), true) ?: [];
    if ($type === 'hypervisors') {
        $s = $inventory['summary'] ?? [];
        $add('h:memory_total', $hardware, t('RAM zainstalowana'), !empty($s['memory_total_mb']) ? (int) round($s['memory_total_mb'] / 1024) : null, 'GB');
        $add('h:cpu_cores', $hardware, t('Rdzenie procesora'), !empty($s['cpu_cores']) ? (int) $s['cpu_cores'] : null);
        $add('h:cpu_packages', $hardware, t('Procesory'), !empty($s['cpu_packages']) ? (int) $s['cpu_packages'] : null);
        $add('h:uptime', $gState, t('Czas pracy bez restartu'), !empty($s['uptime_seconds']) ? round($s['uptime_seconds'] / 86400, 2) : null, t('dni'));
        foreach ($inventory['sensors'] ?? [] as $sensor) {
            $name = (string) ($sensor['name'] ?? '');
            $add('s:' . $name, t('Czujniki'), $name, is_numeric($sensor['value'] ?? null) ? round((float) $sensor['value'], 2) : null, (string) ($sensor['unit'] ?? ''));
            $add('ss:' . $name, t('Czujniki'), $name . ' – ' . t('stan'), (string) ($sensor['state'] ?? ''));
        }
    }

    // Komponenty (RAM, dyski, zasilacze, wentylatory...): stan, temperatura, numer seryjny oraz liczba sztuk każdego rodzaju.
    $ownerCol = ['physical_servers' => 'physical_server_id', 'network_devices' => 'network_device_id'][$type] ?? null;
    if ($ownerCol !== null) {
        $components = t('Komponenty');
        $types = device_component_types();
        $count = [];
        foreach ($all("SELECT * FROM server_components WHERE {$ownerCol} = ? ORDER BY component_type, slot, name", [$id]) as $c) {
            $name = ($types[$c['component_type']] ?? $c['component_type']) . ': ' . ($c['custom_name'] ?: $c['name']) . ($c['slot'] !== null && $c['slot'] !== '' && $c['slot'] !== $c['name'] ? ' (' . $c['slot'] . ')' : '');
            $at = (string) ($c['last_seen_at'] ?? '') ?: null;
            $add('c:' . $c['id'] . ':status', $components, $name . ' – ' . t('stan'), (string) $c['status'], '', $at);
            $add('c:' . $c['id'] . ':temp', $components, $name . ' – ' . t('temperatura'), $c['temperature_c'] !== null ? (float) $c['temperature_c'] : null, '°C', $at);
            $add('c:' . $c['id'] . ':serial', $components, $name . ' – ' . t('numer seryjny'), (string) $c['serial_number'], '', $at);
            $add('c:' . $c['id'] . ':capacity', $components, $name . ' – ' . t('pojemność / odczyt'), (string) $c['capacity'], '', $at);
            $count[$c['component_type']] = ($count[$c['component_type']] ?? 0) + 1;
        }
        foreach ($count as $componentType => $n) {
            $add('n:' . $componentType, $components, t('Liczba') . ': ' . ($types[$componentType] ?? $componentType), $n, t('szt.'));
        }
    }

    // Partycje (agent w systemie).
    $partitionTable = ['virtual_machines' => ['virtual_machine_partitions', 'virtual_machine_id'], 'physical_servers' => ['physical_server_partitions', 'physical_server_id']][$type] ?? null;
    if ($partitionTable) {
        foreach ($all("SELECT * FROM {$partitionTable[0]} WHERE {$partitionTable[1]} = ?", [$id]) as $p) {
            $mount = (string) ($p['mount_point'] ?: $p['filesystem']);
            if (!isset($out['m:disk_used_percent:' . $mount])) {
                $add('p:' . $mount, $usage, t('Partycja') . ' ' . $mount, $p['used_percent'] !== null ? (int) $p['used_percent'] : null, '%', (string) ($p['last_seen_at'] ?? '') ?: null);
            }
        }
    }

    // Interfejsy urządzeń sieciowych: status łącza i VLAN.
    if ($type === 'network_devices') {
        foreach ($all('SELECT * FROM network_device_interfaces WHERE network_device_id = ? ORDER BY name', [$id]) as $i) {
            $at = (string) ($i['last_seen_at'] ?? '') ?: null;
            $add('i:' . $i['id'] . ':status', t('Interfejsy'), $i['name'] . ' – ' . t('stan'), (string) $i['status'], '', $at);
            $add('i:' . $i['id'] . ':vlan', t('Interfejsy'), $i['name'] . ' – VLAN', $i['access_vlan'] !== null ? (int) $i['access_vlan'] : null, '', $at);
            $add('i:' . $i['id'] . ':trunk', t('Interfejsy'), $i['name'] . ' – ' . t('dozwolone VLANy'), (string) $i['allowed_vlans'], '', $at);
        }
    }

    // Otwarte porty: jedna wartość tekstowa, więc „różne od wzorca” wyłapie każdy nowy i każdy zamknięty port.
    $portCol = ['virtual_machines' => 'virtual_machine_id', 'physical_servers' => 'physical_server_id', 'hypervisors' => 'hypervisor_id', 'network_devices' => 'network_device_id'][$type];
    $ports = $all("SELECT DISTINCT port, protocol FROM discovered_ports WHERE {$portCol} = ? ORDER BY port, protocol", [$id]);
    if ($ports) {
        $list = implode(', ', array_map(fn ($p) => $p['port'] . '/' . $p['protocol'], $ports));
        $add('ports', t('Porty'), t('Lista otwartych portów'), $list, '', null, mb_strimwidth($list, 0, 90, '…'));
        $add('n:ports', t('Porty'), t('Liczba otwartych portów'), count($ports));
    }
    return $cache[$lang][$type][$id] = $out;
}

/** Wartości będące stanem mają w bazie kod, a na ekranie nazwę: [kod => nazwa]. */
function monitor_codes(string $type, string $key): array
{
    if ($key === 'avail') {
        $codes = [];
        foreach (['up', 'down', 'paused'] as $state) {
            $codes[$state] = availability_state_label($type, $state);
        }
        return $codes;
    }
    return $key === 'cve' ? array_map(fn ($meta) => $meta[0], cve_level_meta()) : [];
}

/** Wartość monitora (bieżąca, wzorcowa albo z warunku) do pokazania. */
function monitor_show(array $monitor, ?string $value, int $max = 60): string
{
    $codes = $value !== null ? monitor_codes((string) $monitor['entity_type'], (string) $monitor['param']) : [];
    return mb_strimwidth($codes[$value] ?? monitor_value_text($value, (string) $monitor['kind'], (string) $monitor['unit']), 0, $max, '…');
}

/** Liczba z jednostką albo tekst. */
function monitor_value_text(?string $value, string $kind, string $unit): string
{
    if ($value === null || $value === '') {
        return '–';
    }
    if ($kind === 'num') {
        $text = number_format((float) $value, 2, i18n_dec(), ' ');
        return rtrim(rtrim($text, '0'), i18n_dec()) . ($unit !== '' ? ' ' . $unit : '');
    }
    return $value;
}

/* ====================== Zapis ====================== */

/** Monitory elementu: [param => wiersz z 'conditions' jako tablicą i 'notifications' => [id, ...]]. */
function monitors_for(string $type, int $id, bool $refresh = false): array
{
    static $cache = [];
    if (!isset($cache[$type][$id]) || $refresh) {
        $cache[$type][$id] = [];
        $stmt = db()->prepare('SELECT * FROM monitors WHERE entity_type = ? AND entity_id = ?');
        $stmt->execute([$type, $id]);
        foreach ($stmt as $row) {
            $row['conditions'] = json_decode((string) $row['conditions'], true) ?: [];
            $row['notifications'] = permission_ids(db(), 'SELECT notification_id FROM monitor_notifications WHERE monitor_id = ?', [(int) $row['id']]);
            $cache[$type][$id][$row['param']] = $row;
        }
    }
    return $cache[$type][$id];
}

/** Liczba wpisana przez użytkownika ("90", "90,5", "1 200") albo null. */
function monitor_number(string $text): ?float
{
    $text = str_replace([' ', "\u{00A0}", ','], ['', '', '.'], trim($text));
    return is_numeric($text) ? (float) $text : null;
}

/**
 * Zapisuje monitor z formularza. Warunek z pustą wartością porównuje się z wzorcem.
 * @param array $input ['op' => ['gt' => 1], 'value' => ['gt' => '90'], 'notifications' => [], 'confirm' => 1, 'set_ref' => 1]
 */
function monitor_save(string $type, int $id, string $key, array $input): void
{
    $param = monitor_params($type, $id)[$key] ?? null;
    $existing = monitors_for($type, $id)[$key] ?? null;
    if (!$param && !$existing) {
        throw new RuntimeException(t('Tej wartości nie ma w ostatnim skanie.'));
    }
    $kind = $param['kind'] ?? $existing['kind'];
    // W bazie nazwa wartości jest po polsku; przy wyświetlaniu tłumaczy ją monitor_label().
    $label = i18n_lang() === I18N_DEFAULT ? ($param['label'] ?? null) : (i18n_with(I18N_DEFAULT, fn () => monitor_params($type, $id))[$key]['label'] ?? null);
    $reference = $existing['ref_value'] ?? null;
    $referenceAt = $existing['ref_at'] ?? null;
    if (!empty($input['set_ref']) && $param) {
        $reference = $param['value'];
        $referenceAt = date('Y-m-d H:i:s');
    }
    $conditions = [];
    foreach (array_keys(MONITOR_OPS) as $op) {
        if (empty($input['op'][$op]) || ($kind === 'text' && $op !== 'ne')) {
            continue;
        }
        $value = trim((string) ($input['value'][$op] ?? ''));
        if ($value === '') {
            if ($reference === null) {
                // Pusta wartość = porównuj z wzorcem; gdy go jeszcze nie ma, wzorcem staje się wartość bieżąca.
                $reference = $param['value'] ?? null;
                $referenceAt = date('Y-m-d H:i:s');
            }
            $conditions[$op] = null;
            continue;
        }
        if ($kind === 'num') {
            $number = monitor_number($value);
            if ($number === null) {
                throw new RuntimeException(t('Warunek „{op}”: podaj liczbę albo zostaw puste (porównanie z wzorcem).', ['op' => MONITOR_OPS[$op]]));
            }
            $value = (string) $number;
        }
        $conditions[$op] = mb_substr($value, 0, 2000);
    }
    if (!$conditions) {
        if (empty($input['set_ref'])) {
            throw new RuntimeException(t('Zaznacz przynajmniej jeden warunek.'));
        }
        $conditions = ['ne' => null];       // samo „ustaw jako wzorcową”: alarm, gdy wartość będzie inna
    }
    $notifications = array_values(array_intersect(array_map('intval', (array) ($input['notifications'] ?? [])), array_keys(notifications_all())));
    $pdo = db();
    $pdo->beginTransaction();
    try {
        $pdo->prepare("INSERT INTO monitors (entity_type, entity_id, param, label, kind, unit, ref_value, ref_at, conditions, confirm_count, created_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id), label = VALUES(label), kind = VALUES(kind), unit = VALUES(unit), ref_value = VALUES(ref_value), ref_at = VALUES(ref_at), conditions = VALUES(conditions),
                confirm_count = VALUES(confirm_count), active = 1, last_at = NULL, streak = 0")
            ->execute([$type, $id, $key, mb_substr($label ?? $existing['label'], 0, 255), $kind, mb_substr($param['unit'] ?? $existing['unit'], 0, 20), $reference, $referenceAt, json_encode($conditions, JSON_UNESCAPED_UNICODE),
                max(1, min(20, (int) ($input['confirm'] ?? 1))), current_user()['name'] ?? null]);
        $monitorId = (int) $pdo->lastInsertId();
        $old = permission_ids($pdo, 'SELECT notification_id FROM monitor_notifications WHERE monitor_id = ?', [$monitorId]);
        $delete = $pdo->prepare('DELETE FROM monitor_notifications WHERE monitor_id = ? AND notification_id = ?');
        foreach (array_diff($old, $notifications) as $notificationId) {
            $delete->execute([$monitorId, $notificationId]);
        }
        $insert = $pdo->prepare('INSERT INTO monitor_notifications (monitor_id, notification_id) VALUES (?, ?)');
        foreach (array_diff($notifications, $old) as $notificationId) {
            $insert->execute([$monitorId, $notificationId]);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    monitors_for($type, $id, true);
    monitor_evaluate($pdo, monitor_row($monitorId), $param);      // od razu wiadomo, czy warunek jest spełniony
    monitors_for($type, $id, true);
}

function monitor_row(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM monitors WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}

function monitor_delete(int $id): void
{
    db()->prepare('DELETE FROM monitor_notifications WHERE monitor_id = ?')->execute([$id]);
    db()->prepare('DELETE FROM monitors WHERE id = ?')->execute([$id]);
}

/* ====================== Sprawdzanie ====================== */

/** Pierwszy spełniony warunek jako tekst ("> 90 %") albo ''. Brak wartości w nowym skanie spełnia tylko „≠”. */
function monitor_reason(array $monitor, ?string $value): string
{
    $conditions = is_array($monitor['conditions']) ? $monitor['conditions'] : (json_decode((string) $monitor['conditions'], true) ?: []);
    foreach ($conditions as $op => $threshold) {
        $limit = $threshold ?? $monitor['ref_value'];
        if ($limit === null) {
            continue;
        }
        $numeric = $monitor['kind'] === 'num' && is_numeric($value) && is_numeric($limit);
        $hit = match ($op) {
            'gt' => $numeric && (float) $value > (float) $limit,
            'lt' => $numeric && (float) $value < (float) $limit,
            'ne' => $numeric ? abs((float) $value - (float) $limit) > 0.000001 : mb_strtolower(trim((string) $value)) !== mb_strtolower(trim((string) $limit)),
            default => false,
        };
        if ($hit) {
            return MONITOR_OPS[$op] . ' ' . monitor_show($monitor, (string) $limit, 400);
        }
    }
    return '';
}

/** Porównuje jeden monitor z bieżącą wartością i zapisuje stan. Nie wysyła - to robi monitors_notify(). */
function monitor_evaluate(PDO $pdo, array $monitor, ?array $param, ?string $scanAt = null): void
{
    $at = $param['at'] ?? $scanAt;
    $value = $param['value'] ?? null;
    if ($at === null || ($monitor['last_at'] !== null && $at <= $monitor['last_at'] && $value === $monitor['cur_value'])) {
        return;      // nie było nowego odczytu ani ręcznej zmiany
    }
    $reason = monitor_reason($monitor, $value);
    $streak = $reason !== '' ? (int) $monitor['streak'] + 1 : 0;
    $state = $reason === '' ? 'ok' : ($streak >= (int) $monitor['confirm_count'] || $monitor['state'] === 'alert' ? 'alert' : ($monitor['state'] === 'new' ? 'ok' : $monitor['state']));
    $changed = $state !== $monitor['state'];
    $pdo->prepare('UPDATE monitors SET state = ?, streak = ?, reason = ?, cur_value = ?, last_at = ?' . ($changed ? ', state_since = NOW()' : '') . ' WHERE id = ?')
        ->execute([$state, $streak, $reason ?: null, $value, $at, (int) $monitor['id']]);
    if ($changed && ($state === 'alert' || $monitor['state'] === 'alert')) {
        $pdo->prepare('INSERT INTO alert_events (monitor_id, entity_type, entity_id, label, state, value, reason) VALUES (?, ?, ?, ?, ?, ?, ?)')
            ->execute([(int) $monitor['id'], $monitor['entity_type'], (int) $monitor['entity_id'], $monitor['label'], $state, $value, $reason ?: null]);
        log_event('system', 'alert_' . $state, ($state === 'alert' ? 'Alarm' : 'Koniec alarmu') . ': ' . entity_display_name($monitor['entity_type'], (int) $monitor['entity_id']) . ' – ' . $monitor['label'], $state === 'alert' ? 'warning' : 'info',
            ['monitor' => (int) $monitor['id'], 'condition' => $reason]);
        automation_emit($state === 'alert' ? 'alert.raised' : 'alert.resolved', ['monitor_id' => (int) $monitor['id'], 'entity_type' => $monitor['entity_type'], 'entity_id' => (int) $monitor['entity_id'],
            'element' => entity_display_name((string) $monitor['entity_type'], (int) $monitor['entity_id']), 'param' => $monitor['label'], 'value' => $value, 'condition' => $reason ?: null,
            'link' => portal_url() !== '' ? portal_url() . '/index.php?page=entity&type=' . $monitor['entity_type'] . '&action=edit&id=' . (int) $monitor['entity_id'] : '']);
    }
}

/** Sprawdza wszystkie monitory i odkłada należne powiadomienia. Zwraca [sprawdzone, odłożone wiadomości]. */
function monitors_check(): array
{
    $pdo = db();
    $groups = [];
    foreach ($pdo->query('SELECT * FROM monitors WHERE active = 1 ORDER BY entity_type, entity_id') as $monitor) {
        $groups[$monitor['entity_type'] . ':' . $monitor['entity_id']][] = $monitor;
    }
    $checked = 0;
    foreach ($groups as $group => $monitors) {
        [$type, $id] = explode(':', $group);
        $params = monitor_params($type, (int) $id, true);
        if (!$params) {
            $exists = $pdo->prepare('SELECT 1 FROM ' . $type . ' WHERE id = ?');
            $exists->execute([(int) $id]);
            if (!$exists->fetchColumn()) {
                array_map(fn ($m) => monitor_delete((int) $m['id']), $monitors);      // element usunięty z ewidencji
            }
            continue;
        }
        $scanAt = max(array_column($params, 'at'));
        foreach ($monitors as $monitor) {
            monitor_evaluate($pdo, $monitor, $params[$monitor['param']] ?? null, $scanAt);
            $checked++;
        }
    }
    return [$checked, monitors_notify()];
}

/** Wartości pól powiadomienia dla monitora. */
function monitor_notification_values(array $monitor): array
{
    $type = (string) $monitor['entity_type'];
    $id = (int) $monitor['entity_id'];
    $params = monitor_params($type, $id);
    $param = $params[$monitor['param']] ?? null;
    $ip = $params['f:management_ip']['value'] ?? $params['f:ip_address']['value'] ?? '';
    return [
        'element' => entity_display_name($type, $id), 'type' => power_entity_types()[$type][1] ?? $type, 'param' => $param['label'] ?? monitor_label($monitor['param'], $monitor['label']),
        'value' => $monitor['cur_value'] === null ? t('brak w skanie') : ($param && $param['value'] === $monitor['cur_value'] ? $param['show'] : monitor_show($monitor, $monitor['cur_value'], 1000)),
        'condition' => (string) $monitor['reason'], 'reference' => monitor_show($monitor, $monitor['ref_value'], 1000),
        'state' => $monitor['state'] === 'alert' ? t('ALARM') : 'OK', 'time' => date('Y-m-d H:i', strtotime((string) ($monitor['state_since'] ?? 'now'))),
        'ip' => $ip, 'link' => portal_url() !== '' ? portal_url() . '/index.php?page=entity&type=' . $type . '&action=edit&id=' . $id : '',
    ];
}

/**
 * Wysyła to, czego jeszcze nie wysłano: nowy alarm, jego koniec i przypomnienia.
 * Poza godzinami harmonogramu nic nie ginie - jeśli alarm trwa, powiadomienie wyjdzie, gdy tylko harmonogram pozwoli.
 */
function monitors_notify(): int
{
    $pdo = db();
    $notifications = notifications_all(true);
    schedules_all(true);
    $sent = 0;
    $mark = $pdo->prepare('UPDATE monitor_notifications SET sent_state = ?, sent_at = NOW() WHERE monitor_id = ? AND notification_id = ?');
    foreach ($pdo->query("SELECT m.*, mn.notification_id, mn.sent_state, mn.sent_at, TIMESTAMPDIFF(MINUTE, mn.sent_at, NOW()) AS sent_min
        FROM monitor_notifications mn JOIN monitors m ON m.id = mn.monitor_id WHERE m.active = 1 AND (m.state = 'alert' OR mn.sent_state = 'alert')")->fetchAll() as $row) {
        $notification = $notifications[(int) $row['notification_id']] ?? null;
        if (!$notification || !$notification['active']) {
            continue;
        }
        if ($row['state'] === 'alert') {
            $repeat = (int) $notification['repeat_minutes'];
            if ($row['sent_state'] === 'alert' && ($repeat === 0 || (int) $row['sent_min'] < $repeat)) {
                continue;
            }
        } elseif (!$notification['on_recovery']) {
            $mark->execute(['ok', (int) $row['id'], (int) $row['notification_id']]);
            continue;
        }
        if (!schedule_open($notification['schedule_id'] !== null ? (int) $notification['schedule_id'] : null)) {
            continue;
        }
        $sent += count(i18n_with((string) $notification['lang'], fn () => notification_queue($notification, monitor_notification_values($row))));
        $mark->execute([$row['state'], (int) $row['id'], (int) $row['notification_id']]);
    }
    return $sent;
}

/** Usuwa stare zdarzenia i wysłane wiadomości - ten sam okres co logi. */
function alerts_purge(): int
{
    $days = setting_int('log_retention_days', 30);
    if ($days <= 0) {
        return 0;
    }
    $total = 0;
    foreach (['alert_events' => '', 'outbox' => " AND status <> 'queued'"] as $table => $extra) {
        $stmt = db()->prepare("DELETE FROM {$table} WHERE created_at < NOW() - INTERVAL ? DAY{$extra}");
        $stmt->execute([$days]);
        $total += $stmt->rowCount();
    }
    return $total;
}

/* ====================== Widok ====================== */

function monitor_assets(): void
{
    layout_add_style('assets/monitor.css?v=1');
    layout_add_script('assets/monitor.js?v=2');
}

/** Dzwonek przy wartości. Pokazuje się tylko temu, kto może edytować element, i tylko gdy wartość jest w skanie. */
function monitor_bell(string $type, int $id, string $key): string
{
    if (!isset(MONITOR_TYPES[$type])) {
        return '';
    }
    $monitor = monitors_for($type, $id)[$key] ?? null;
    $canEdit = user_can('edit', $type, $id);
    if (!$monitor && (!$canEdit || !isset(monitor_params($type, $id)[$key]))) {
        return '';
    }
    monitor_assets();
    $state = $monitor ? (string) $monitor['state'] : 'off';
    $title = ['off' => t('Monitoruj tę wartość'), 'new' => t('Monitorowane'), 'ok' => t('Monitorowane – w normie'), 'alert' => t('Alarm') . ': ' . ($monitor['reason'] ?? '')][$state] ?? t('Monitorowane');
    return '<button type="button" class="monitor-bell is-' . e($state) . '" data-type="' . e($type) . '" data-id="' . $id . '" data-key="' . e($key) . '" title="' . e($title) . '" aria-label="' . e($title) . '"' . ($canEdit ? '' : ' disabled') . '><i class="' . ($state === 'off' ? 'far' : 'fas') . ' fa-bell" aria-hidden="true"></i></button>';
}

/** Zakładka „Monitorowanie”: wszystkie wartości elementu z dzwonkiem i gwiazdką (wzorzec). */
function render_monitor_tab(string $type, int $id): string
{
    $params = monitor_params($type, $id);
    $monitors = monitors_for($type, $id);
    foreach ($monitors as $key => $monitor) {
        if (!isset($params[$key])) {       // monitorowana wartość zniknęła ze skanu - musi być widać, że jest pilnowana
            $params[$key] = ['group' => t('Brak w ostatnim skanie'), 'label' => monitor_label($key, $monitor['label']), 'value' => '', 'show' => t('brak w skanie'), 'kind' => $monitor['kind'], 'unit' => $monitor['unit'], 'at' => $monitor['last_at']];
        }
    }
    if (!$params) {
        return '';
    }
    monitor_assets();
    $canEdit = user_can('edit', $type, $id);
    $groups = [];
    foreach ($params as $key => $param) {
        $groups[$param['group']][$key] = $param;
    }
    ob_start();
    ?>
    <p class="text-muted"><?= th('Dzwonek ustawia warunki i powiadomienia. Gwiazdka zapisuje bieżącą wartość jako <strong>wzorcową</strong>: alarm pojawi się, gdy następny skan pokaże inną.') ?></p>
    <div class="form-inline mb-2">
        <input type="search" class="form-control form-control-sm mr-3 js-monitor-filter" placeholder="<?= te('Szukaj wartości') ?>" aria-label="<?= te('Szukaj wartości') ?>">
        <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input js-monitor-only" id="monitor-only"><label class="custom-control-label" for="monitor-only"><?= te('tylko monitorowane') ?> (<?= count($monitors) ?>)</label></div>
    </div>
    <?php foreach ($groups as $group => $items): ?>
        <div class="monitor-group">
            <h6 class="mt-3"><?= e($group) ?></h6>
            <div class="table-responsive"><table class="table table-sm mb-0 monitor-table">
                <thead><tr><th><?= te('Wartość') ?></th><th><?= te('Teraz') ?></th><th><?= te('Wzorzec') ?></th><th><?= te('Warunki') ?></th><th class="text-right"><?= te('Monitorowanie') ?></th></tr></thead>
                <tbody>
                <?php foreach ($items as $key => $param): ?>
                    <?php $m = $monitors[$key] ?? null; ?>
                    <tr<?= $m ? ' data-monitored="1"' : '' ?>>
                        <td><?= e($param['label']) ?></td>
                        <td class="<?= $m && $m['state'] === 'alert' ? 'text-danger font-weight-bold' : '' ?>"><?= e($param['show']) ?></td>
                        <td><?= $m && $m['ref_value'] !== null ? e(monitor_show($m, $m['ref_value'])) : '<span class="text-muted">–</span>' ?></td>
                        <td><?= $m ? e(monitor_conditions_text($m)) : '<span class="text-muted">–</span>' ?><?php if ($m && !$m['notifications']): ?> <span class="badge badge-light border"><?= te('bez powiadomień') ?></span><?php endif; ?></td>
                        <td class="text-right text-nowrap">
                            <?php if ($canEdit && $param['value'] !== ''): ?><button type="button" class="monitor-star<?= $m && $m['ref_value'] !== null && $m['ref_value'] === $param['value'] ? ' is-set' : '' ?>" data-type="<?= e($type) ?>" data-id="<?= $id ?>" data-key="<?= e($key) ?>" title="<?= te('Ustaw bieżącą wartość jako wzorcową') ?>" aria-label="<?= te('Ustaw bieżącą wartość jako wzorcową') ?>"><i class="<?= $m && $m['ref_value'] !== null && $m['ref_value'] === $param['value'] ? 'fas' : 'far' ?> fa-star" aria-hidden="true"></i></button><?php endif; ?>
                            <?= monitor_bell($type, $id, $key) ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table></div>
        </div>
    <?php endforeach; ?>
    <?php
    return (string) ob_get_clean();
}

function monitor_conditions_text(array $monitor): string
{
    $parts = [];
    foreach ($monitor['conditions'] as $op => $threshold) {
        $parts[] = MONITOR_OPS[$op] . ' ' . ($threshold === null ? t('wzorzec') : monitor_show($monitor, (string) $threshold, 40));
    }
    return implode(' ' . t('lub') . ' ', $parts);
}

/** Okienko dzwonka (fragment HTML dla assets/monitor.js). */
function render_monitor_form(string $type, int $id, string $key): string
{
    $param = monitor_params($type, $id)[$key] ?? null;
    $monitor = monitors_for($type, $id)[$key] ?? null;
    if (!$param && !$monitor) {
        return '<p class="text-muted mb-0">' . te('Tej wartości nie ma w ostatnim skanie.') . '</p>';
    }
    $kind = $param['kind'] ?? $monitor['kind'];
    $unit = $param['unit'] ?? $monitor['unit'];
    $conditions = $monitor['conditions'] ?? [];
    $reference = $monitor['ref_value'] ?? null;
    $codes = monitor_codes($type, $key);
    $opLabels = ['gt' => t('większe niż'), 'lt' => t('mniejsze niż'), 'ne' => t('różne od')];
    $notifications = notifications_all();
    ob_start();
    ?>
    <form class="monitor-form" data-type="<?= e($type) ?>" data-id="<?= $id ?>" data-key="<?= e($key) ?>">
        <div class="d-flex justify-content-between align-items-start mb-2">
            <div><strong><?= e($param['label'] ?? monitor_label($key, $monitor['label'])) ?></strong><div class="small text-muted"><?= te('Teraz') ?>: <?= e($param['show'] ?? t('brak w skanie')) ?></div></div>
            <button type="button" class="close js-monitor-close" aria-label="<?= te('Zamknij') ?>">&times;</button>
        </div>
        <div class="monitor-form-title"><?= te('Alarm, gdy wartość jest') ?></div>
        <?php foreach (MONITOR_OPS as $op => $sign): ?>
            <?php if ($kind === 'text' && $op !== 'ne') { continue; } ?>
            <?php $on = array_key_exists($op, $conditions); ?>
            <div class="monitor-op">
                <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="mop-<?= $op ?>" name="op[<?= $op ?>]" value="1"<?= $on ? ' checked' : '' ?>><label class="custom-control-label" for="mop-<?= $op ?>"><span class="monitor-sign"><?= $sign ?></span> <?= e($opLabels[$op]) ?></label></div>
                <?php if ($codes): ?><select class="form-control form-control-sm js-monitor-value" name="value[<?= $op ?>]" aria-label="<?= e($opLabels[$op]) ?>"><option value=""><?= te('wzorzec') ?></option><?php foreach ($codes as $code => $label): ?><option value="<?= e((string) $code) ?>"<?= $on && $conditions[$op] === (string) $code ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select>
                <?php else: ?><div class="input-group input-group-sm"><input class="form-control js-monitor-value" name="value[<?= $op ?>]" value="<?= e($on && $conditions[$op] !== null ? ($kind === 'num' ? str_replace('.', i18n_dec(), (string) $conditions[$op]) : (string) $conditions[$op]) : '') ?>" placeholder="<?= te('wzorzec') ?>" aria-label="<?= e($opLabels[$op]) ?>"<?= $kind === 'num' ? ' inputmode="decimal"' : '' ?>><?php if ($unit !== ''): ?><div class="input-group-append"><span class="input-group-text"><?= e($unit) ?></span></div><?php endif; ?></div><?php endif; ?>
            </div>
        <?php endforeach; ?>
        <div class="small text-muted mb-2"><?= te('Puste pole = porównanie z wartością wzorcową.') ?></div>
        <div class="monitor-ref">
            <div><i class="<?= $reference !== null ? 'fas' : 'far' ?> fa-star mr-1 text-warning" aria-hidden="true"></i><?= te('Wzorzec') ?>: <strong><?= $reference !== null ? e(monitor_show($monitor, $reference, 80)) : te('nie ustawiono') ?></strong></div>
            <?php if ($param): ?><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="mon-ref" name="set_ref" value="1"><label class="custom-control-label" for="mon-ref"><?= te('Ustaw bieżącą wartość jako wzorcową') ?></label></div><?php endif; ?>
        </div>
        <div class="monitor-form-title"><?= te('Powiadomienia') ?></div>
        <div class="monitor-notifications">
            <?php foreach ($notifications as $notification): ?>
                <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="mon-n<?= (int) $notification['id'] ?>" name="notifications[]" value="<?= (int) $notification['id'] ?>"<?= in_array((int) $notification['id'], $monitor['notifications'] ?? [], true) ? ' checked' : '' ?>><label class="custom-control-label" for="mon-n<?= (int) $notification['id'] ?>"><?= e($notification['name']) ?> <span class="text-muted small"><?= e(outbox_channel_label($notification['channel'])) ?><?= $notification['active'] ? '' : ', ' . te('wyłączone') ?></span></label></div>
            <?php endforeach; ?>
            <?php if (!$notifications): ?><div class="small text-muted"><?= te('Nie ma jeszcze żadnego powiadomienia. Alarm będzie widać w portalu.') ?><?php if (menu_allowed('notifications')): ?> <a href="index.php?page=notifications&action=new"><?= te('Dodaj powiadomienie') ?></a><?php endif; ?></div><?php endif; ?>
        </div>
        <label class="small d-flex align-items-center mt-2 mb-2"><?= te('Alarm dopiero po kolejnych odczytach:') ?> <input type="number" class="form-control form-control-sm ml-2" style="width:5rem" name="confirm" min="1" max="20" value="<?= (int) ($monitor['confirm_count'] ?? 1) ?>"></label>
        <div class="monitor-error text-danger small" role="alert" hidden></div>
        <div class="d-flex justify-content-between">
            <button type="submit" class="btn btn-sm btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
            <?php if ($monitor): ?><button type="button" class="btn btn-sm btn-outline-danger js-monitor-delete"><?= te('Przestań monitorować') ?></button><?php endif; ?>
        </div>
    </form>
    <?php
    return (string) ob_get_clean();
}

/** Aktywne alarmy, które bieżący użytkownik może zobaczyć. */
function alerts_active(): array
{
    static $rows = null;
    if ($rows === null) {
        $rows = array_values(array_filter(db()->query("SELECT * FROM monitors WHERE state = 'alert' AND active = 1 ORDER BY state_since DESC")->fetchAll(), fn ($m) => user_can('view', (string) $m['entity_type'], (int) $m['entity_id'])));
    }
    return $rows;
}
