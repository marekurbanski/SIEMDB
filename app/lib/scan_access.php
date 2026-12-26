<?php

/**
 * Dostęp do skanowania (SSH / Telnet / SNMP / API) dopisywany z wykrytych hostów i z list ewidencji - pojedynczo i hurtem.
 * Skaner i hop podpowiada to, kto host wykrył: host znaleziony w sieci dodatkowej Linuksa / Proxmoxa idzie przez to urządzenie,
 * host z tablicy ARP urządzenia skanowanego przez agenta relay albo sondę - przez ten sam skaner, host widziany przez agenta relay - przez agenta.
 */

const SCAN_ACCESS_EXTRA_VIA = 'sieć dodatkowa przeszukana z urządzenia';

/** Adres jest już na liście urządzeń skanowanych (zmiana hurtowa liczy go jako „bez zmian”). */
class ScanAccessExistsException extends RuntimeException
{
}

/**
 * Podpowiedź drogi do adresu: ['probe_id' => '0' | 'N' | 'relay:ID', 'via_target_id' => 0 | id, 'why' => opis].
 * $skipTarget - urządzenie, które ma dostać tę drogę (nie może być pośrednikiem samego siebie).
 */
function scan_access_route(PDO $pdo, string $ip, int $skipTarget = 0): array
{
    $route = ['probe_id' => '0', 'via_target_id' => 0, 'why' => t('portal – host widoczny z serwera')];
    $hosts = $pdo->prepare('SELECT id, net FROM discovered_hosts WHERE ip = ? ORDER BY last_seen_at DESC');
    $hosts->execute([$ip]);
    $hosts = $hosts->fetchAll();
    if (!$hosts) {
        return $route;
    }
    $obs = $pdo->prepare('SELECT o.seen_via, t.* FROM discovered_host_observations o JOIN scan_targets t ON t.id = o.scan_target_id
        WHERE o.discovered_host_id = ? AND t.enabled = 1 ORDER BY o.checked_at DESC');
    $byTarget = null;
    foreach ($hosts as $host) {
        $obs->execute([(int) $host['id']]);
        foreach ($obs->fetchAll() as $t) {
            if ((int) $t['id'] === $skipTarget) {
                continue;
            }
            // Host znaleziony w sieci dodatkowej: do niego prowadzi tylko to urządzenie, więc idziemy przez nie (hop).
            if ((string) $t['seen_via'] === SCAN_ACCESS_EXTRA_VIA && scan_hop_can_jump($t)) {
                return ['probe_id' => scan_access_scanner_of($t), 'via_target_id' => (int) $t['id'],
                    'why' => t('przez urządzenie {name} – to ono znalazło host w swojej sieci dodatkowej', ['name' => $t['name'] ?: $t['host']])];
            }
            $byTarget ??= $t;
        }
    }
    if ($byTarget !== null && scan_access_scanner_of($byTarget) !== '0') {
        return ['probe_id' => scan_access_scanner_of($byTarget), 'via_target_id' => 0,
            'why' => t('ten sam skaner co urządzenie {name}, które wykryło host', ['name' => $byTarget['name'] ?: $byTarget['host']])];
    }
    $net = (string) $hosts[0]['net'];
    if (str_starts_with($net, 'agent:') && isset(scan_access_choices()['scanners']['relay:' . substr($net, 6)])) {
        return ['probe_id' => 'relay:' . substr($net, 6), 'via_target_id' => 0, 'why' => t('agent relay, który widzi ten host')];
    }
    if (str_starts_with($net, 'probe:') && isset(scan_access_choices()['scanners'][substr($net, 6)])) {
        return ['probe_id' => substr($net, 6), 'via_target_id' => 0, 'why' => t('sonda, która widzi ten host')];
    }
    return $route;
}

/** Skaner urządzenia w zapisie pola „Kto skanuje”: '0' (portal), 'N' (sonda) albo 'relay:ID'. */
function scan_access_scanner_of(array $target): string
{
    if (empty($target['probe_id'])) {
        return '0';
    }
    $relay = scan_target_relay_agent($target);
    return $relay !== null ? 'relay:' . $relay : (string) (int) $target['probe_id'];
}

/** Wybór skanera i pośrednika: ['scanners' => [wartość => opis], 'jumps' => [id => opis]]. */
function scan_access_choices(): array
{
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $scanners = ['0' => t('Portal')];
    foreach (probe_all() as $probe) {
        if (empty($probe['relay_agent_id'])) {
            $scanners[(string) (int) $probe['id']] = t('Sonda:') . ' ' . $probe['name'];
        }
    }
    foreach (db()->query("SELECT agent_id FROM relay_agents ORDER BY COALESCE(NULLIF(display_name, ''), agent_id)")->fetchAll(PDO::FETCH_COLUMN) as $agent) {
        $scanners['relay:' . $agent] = t('Agent relay:') . ' ' . relay_agent_label((string) $agent);
    }
    $jumps = [];
    $types = "'" . implode("', '", SCAN_HOP_JUMP_TYPES) . "'";
    foreach (db()->query("SELECT id, name, host FROM scan_targets WHERE device_type IN ({$types}) AND connection_type = 'ssh' AND via_target_id IS NULL ORDER BY name, host")->fetchAll() as $jump) {
        $jumps[(int) $jump['id']] = ($jump['name'] ?: $jump['host']) . ' (' . $jump['host'] . ')';
    }
    return $cache = ['scanners' => $scanners, 'jumps' => $jumps];
}

/** Pola „Kto skanuje” i „Połączenie przez urządzenie (hop)”. $auto = pierwsza opcja „automatycznie” (zmiana hurtowa). */
function render_scan_access_route_fields(string $probe, int $via, bool $auto, string $why = ''): string
{
    $choices = scan_access_choices();
    $html = '<div class="form-row">';
    $html .= '<div class="form-group col-md-6 mb-2"><label class="small mb-1">' . te('Kto skanuje') . '</label><select class="form-control form-control-sm js-access-probe" name="probe_id">';
    if ($auto) {
        $html .= '<option value="auto" selected>' . te('Automatycznie – jak host został wykryty') . '</option>';
    }
    foreach ($choices['scanners'] as $value => $label) {
        $html .= '<option value="' . e((string) $value) . '"' . (!$auto && (string) $value === $probe ? ' selected' : '') . '>' . e($label) . '</option>';
    }
    $html .= '</select></div>';
    $html .= '<div class="form-group col-md-6 mb-2"><label class="small mb-1">' . te('Połączenie przez urządzenie (hop)') . '</label><select class="form-control form-control-sm js-access-via" name="via_target_id">';
    if ($auto) {
        $html .= '<option value="auto" selected>' . te('Automatycznie – jak host został wykryty') . '</option>';
    }
    $html .= '<option value="0"' . (!$auto && $via === 0 ? ' selected' : '') . '>' . te('Wprost (bez pośrednika)') . '</option>';
    foreach ($choices['jumps'] as $id => $label) {
        $html .= '<option value="' . (int) $id . '"' . (!$auto && $via === (int) $id ? ' selected' : '') . '>' . e($label) . '</option>';
    }
    $html .= '</select></div></div>';
    $help = $auto
        ? te('Automatycznie: host znaleziony w sieci dodatkowej Linuksa / Proxmoxa łączy się przez to urządzenie, host wykryty przez agenta relay albo sondę – przez ten sam skaner, reszta – z portalu.')
        : te('Podpowiedź na podstawie tego, kto wykrył host') . ($why !== '' ? ': ' . e($why) . '.' : '.');
    return $html . '<p class="form-help mb-2">' . $help . ' ' . te('Gdy wybrano urządzenie pośredniczące, skanuje ten sam skaner co ono.') . '</p>';
}

/** Typy połączeń do wyboru w zmianie hurtowej. */
function scan_access_connections(): array
{
    return ['ssh' => 'SSH', 'telnet' => 'Telnet', 'snmp' => 'SNMP', 'api' => 'API'];
}

/** Sekcja okna zmian hurtowych: dostęp do skanowania. */
function render_scan_access_bulk_section(): string
{
    $html = '<div class="bulk-section" data-bulk-ops="scan_access">';
    $html .= '<div class="form-row"><div class="form-group col-md-6 mb-2"><label class="small mb-1">' . te('Urządzenie') . '</label><select class="form-control form-control-sm" name="device_type">';
    foreach (scan_device_types() as $key => $type) {
        $html .= '<option value="' . e($key) . '">' . e($type['label']) . '</option>';
    }
    $html .= '</select></div><div class="form-group col-md-3 mb-2"><label class="small mb-1">' . te('Połączenie') . '</label><select class="form-control form-control-sm" name="connection_type">';
    foreach (scan_access_connections() as $key => $label) {
        $html .= '<option value="' . e($key) . '">' . e($label) . '</option>';
    }
    $html .= '</select></div><div class="form-group col-md-3 mb-2"><label class="small mb-1">' . te('Port') . '</label><input class="form-control form-control-sm" type="number" min="1" max="65535" name="port" placeholder="' . te('domyślny') . '"></div></div>';
    $html .= '<div class="form-row"><div class="form-group col-md-4 mb-2"><label class="small mb-1">' . te('Login') . '</label><input class="form-control form-control-sm" name="username" autocomplete="off"></div>'
        . '<div class="form-group col-md-5 mb-2"><label class="small mb-1">' . te('Hasło / token / community') . '</label><input class="form-control form-control-sm" type="password" name="password" autocomplete="new-password"></div>'
        . '<div class="form-group col-md-3 mb-2"><label class="small mb-1">SNMP</label><select class="form-control form-control-sm" name="snmp_version"><option value="2c">v2c</option><option value="1">v1</option></select></div></div>';
    $html .= render_scan_access_route_fields('auto', 0, true);
    $html .= '<div class="custom-control custom-checkbox mb-1"><input class="custom-control-input" type="checkbox" id="bulk-access-discover" name="discover_enabled" value="1" checked><label class="custom-control-label small" for="bulk-access-discover">' . te('Używaj tych urządzeń także do skanowania ich otoczenia') . '</label></div>';
    $html .= '<div class="custom-control custom-checkbox mb-2"><input class="custom-control-input" type="checkbox" id="bulk-access-now" name="scan_now" value="1"><label class="custom-control-label small" for="bulk-access-now">' . te('Skanuj od razu (w tle)') . '</label></div>';
    $html .= '<p class="text-muted small mb-0">' . te('Każdy zaznaczony adres trafia do „Agentów skanujących” z tym samym dostępem. Adresy, które już tam są, zostają bez zmian – ich dostęp zmienisz w edycji urządzenia. SNMP v3 ustawisz pojedynczo.') . ' <i class="fas fa-lock ml-1"></i>' . te('Hasło jest szyfrowane w bazie.') . '</p>';
    return $html . '</div>';
}

/**
 * Dopisuje jeden adres do urządzeń skanowanych. $post: pola z formularza (device_type, connection_type, port, username, password,
 * snmp_version, probe_id / via_target_id - liczba albo 'auto', discover_enabled). Zwraca id nowego urządzenia; RuntimeException przy błędzie.
 */
function scan_access_add(PDO $pdo, string $ip, string $name, array $post, array $extra = []): int
{
    $exists = $pdo->prepare('SELECT name FROM scan_targets WHERE host = ? LIMIT 1');
    $exists->execute([$ip]);
    if (($old = $exists->fetchColumn()) !== false) {
        throw new ScanAccessExistsException(t('Ten adres jest już na liście skanowanych urządzeń („{name}”).', ['name' => $old]));
    }
    $probe = (string) ($post['probe_id'] ?? 'auto');
    $via = (string) ($post['via_target_id'] ?? 'auto');
    if ($probe === 'auto' || $via === 'auto') {
        $route = scan_access_route($pdo, $ip);
        $probe = $probe === 'auto' ? $route['probe_id'] : $probe;
        $via = $via === 'auto' ? (string) $route['via_target_id'] : $via;
    }
    $data = [
        'target_id' => 0,
        'device_type' => (string) ($post['device_type'] ?? ''),
        'connection_type' => (string) ($post['connection_type'] ?? ''),
        'host' => $ip,
        'port' => (int) ($post['port'] ?? 0),
        'username' => (string) ($post['username'] ?? ''),
        'password' => (string) ($post['password'] ?? ''),
        'snmp_version' => (string) ($post['snmp_version'] ?? '2c'),
        'name' => $name !== '' ? $name : $ip,
        'verify_tls' => !empty($post['verify_tls']) ? 1 : 0,
        'discover_enabled' => !empty($post['discover_enabled']) ? 1 : 0,
        'probe_id' => $probe,
        'via_target_id' => (int) $via,
    ] + $extra;
    return agents_save_target($data, scan_device_types());
}

/**
 * Zmiana hurtowa: [[ip, nazwa, dodatkowe pola], …] → ['changed', 'unchanged', 'skipped', 'error', 'what', 'errors' => [ip => tekst]].
 * Każdy adres osobno: błąd jednego (np. agent relay bez Telnetu) nie zatrzymuje pozostałych.
 */
function scan_access_bulk(PDO $pdo, array $items, array $post): array
{
    $result = ['changed' => 0, 'unchanged' => 0, 'skipped' => 0, 'error' => null, 'what' => '', 'errors' => []];
    if (!user_has('manage_inventory')) {
        return ['error' => t('Do dodawania urządzeń skanowanych potrzebne jest uprawnienie „Zarządza skanami”.')] + $result;
    }
    $connection = (string) ($post['connection_type'] ?? '');
    $result['what'] = t('dostęp do skanowania') . ': ' . (scan_access_connections()[$connection] ?? strtoupper($connection));
    $added = [];
    foreach ($items as [$ip, $name, $extra]) {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $result['skipped']++;
            continue;
        }
        try {
            $added[] = scan_access_add($pdo, $ip, $name, $post, $extra);
            $result['changed']++;
        } catch (ScanAccessExistsException) {
            $result['unchanged']++;
        } catch (RuntimeException $e) {
            $result['errors'][$ip] = $e->getMessage();
        }
    }
    if (!$added && $result['errors']) {
        $result['error'] = implode(' ', array_slice(array_map(fn ($ip, $msg) => $ip . ': ' . $msg, array_keys($result['errors']), $result['errors']), 0, 3));
        return $result;
    }
    if ($added) {
        log_event('scan_targets', 'bulk_add', 'Hurtowo dodano dostęp do skanowania (' . $connection . '): ' . count($added) . ' urządzeń');
        if (!empty($post['scan_now'])) {
            foreach ($added as $id) {
                scan_queue_request($id);
            }
        }
    }
    $result['skipped'] += count($result['errors']);
    return $result;
}

/** Opis wyniku zmiany hurtowej dostępu (dopisek o błędach poszczególnych adresów). */
function scan_access_bulk_errors_text(array $result): string
{
    if (empty($result['errors'])) {
        return '';
    }
    $lines = array_map(fn ($ip, $msg) => $ip . ' – ' . td($msg), array_keys($result['errors']), $result['errors']);
    return ' ' . t('Nie dodano') . ': ' . implode('; ', array_slice($lines, 0, 5)) . (count($lines) > 5 ? ' …' : '') . '.';
}


/* ====================== Karta elementu: dostęp do skanowania ====================== */

const SCAN_ACCESS_ENTITY_TYPES = ['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines'];

/** Adres, pod którym skanować element (zarządzania / główny IP maszyny), pusty gdy brak. */
function scan_access_entity_ip(PDO $pdo, string $type, int $id): string
{
    $column = $type === 'virtual_machines' ? 'ip_address' : 'management_ip';
    if (!in_array($type, SCAN_ACCESS_ENTITY_TYPES, true)) {
        return '';
    }
    $stmt = $pdo->prepare("SELECT {$column} FROM {$type} WHERE id = ?");
    $stmt->execute([$id]);
    $ip = trim((string) $stmt->fetchColumn());
    if ($ip === '' && $type === 'virtual_machines') {
        $stmt = $pdo->prepare('SELECT ip_address FROM virtual_machine_networks WHERE virtual_machine_id = ? AND ip_address <> "" ORDER BY id LIMIT 1');
        $stmt->execute([$id]);
        $ip = trim((string) $stmt->fetchColumn());
    }
    return $ip;
}

/** Podpowiedź rodzaju urządzenia skanowanego dla elementu (MikroTik, Cisco, FortiGate, Linux, Windows, ESXi...). */
function scan_access_entity_device_type(PDO $pdo, string $type, int $id): string
{
    $text = '';
    if ($type === 'network_devices') {
        $stmt = $pdo->prepare('SELECT CONCAT_WS(" ", vendor, model, firmware, os_name) FROM network_devices WHERE id = ?');
        $stmt->execute([$id]);
        $text = (string) $stmt->fetchColumn();
        return match (true) {
            (bool) preg_match('/mikrotik|routeros/i', $text) => 'mikrotik',
            (bool) preg_match('/cisco/i', $text) => 'cisco',
            (bool) preg_match('/forti/i', $text) => 'fortigate',
            default => 'snmp',
        };
    }
    if ($type === 'hypervisors') {
        $stmt = $pdo->prepare('SELECT type FROM hypervisors WHERE id = ?');
        $stmt->execute([$id]);
        return strtolower((string) $stmt->fetchColumn()) === 'proxmox' ? 'proxmox' : 'esxi';
    }
    if ($type === 'virtual_machines') {
        $stmt = $pdo->prepare('SELECT CONCAT_WS(" ", os_type, guest_os, os_name) FROM virtual_machines WHERE id = ?');
        $stmt->execute([$id]);
        $text = (string) $stmt->fetchColumn();
    } else {
        $stmt = $pdo->prepare('SELECT CONCAT_WS(" ", os_name, os_version) FROM physical_servers WHERE id = ?');
        $stmt->execute([$id]);
        $text = (string) $stmt->fetchColumn();
    }
    return preg_match('/windows/i', $text) ? 'windows' : 'linux';
}

/** Dostępy skanujące przypięte do elementu albo ustawione na jego adres. */
function scan_access_entity_targets(PDO $pdo, string $type, int $id, string $ip): array
{
    $stmt = $pdo->prepare('SELECT * FROM scan_targets WHERE (linked_type = ? AND linked_id = ?) OR (? <> "" AND host = ?) ORDER BY id');
    $stmt->execute([$type, $id, $ip, $ip]);
    return $stmt->fetchAll();
}

/**
 * Karta „Skanowanie” w Przeglądzie elementu: istniejący dostęp skanujący (stan, edycja) albo formularz loginu i hasła,
 * po którego zapisaniu element trafia do „Agentów skanujących”. Dla serwerów i maszyn - też odnośnik do agenta.
 */
function render_entity_scan_card(string $type, int $id): string
{
    if (!in_array($type, SCAN_ACCESS_ENTITY_TYPES, true) || !user_has('manage_inventory')) {
        return '';
    }
    $pdo = db();
    $ip = scan_access_entity_ip($pdo, $type, $id);
    $targets = scan_access_entity_targets($pdo, $type, $id, $ip);
    $types = scan_device_types();
    ob_start();
    ?>
    <div class="card card-outline card-secondary mt-3" id="entity-scan">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-satellite-dish mr-1"></i><?= te('Skanowanie tego urządzenia') ?></h3></div>
        <div class="card-body">
        <?php if ($targets): ?>
            <table class="table table-sm mb-2">
                <thead><tr><th><?= te('Dostęp') ?></th><th><?= te('Kto skanuje') ?></th><th><?= te('Ostatni skan') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($targets as $t):
                    $status = ['never' => t('jeszcze nie skanowano'), 'running' => t('skan w toku'), 'ok' => t('ostatni skan OK'), 'warning' => t('ostatni skan z uwagami'), 'error' => t('ostatni skan nieudany')][(string) $t['last_status']] ?? (string) $t['last_status'];
                    $class = ['ok' => 'success', 'warning' => 'warning', 'error' => 'danger', 'running' => 'info'][(string) $t['last_status']] ?? 'secondary';
                    $scanner = scan_access_choices()['scanners'][scan_access_scanner_of($t)] ?? t('Portal'); ?>
                    <tr>
                        <td><?= e(($types[(string) $t['device_type']]['label'] ?? (string) $t['device_type']) . ' · ' . strtoupper((string) $t['connection_type']) . ' ' . $t['host'] . ':' . (int) $t['port']) ?><?= $t['username'] !== null && $t['username'] !== '' ? ' <span class="text-muted small">(' . e((string) $t['username']) . ')</span>' : '' ?><?= empty($t['enabled']) ? ' <span class="badge badge-secondary">' . te('wyłączony') . '</span>' : '' ?></td>
                        <td class="small"><?= e($scanner) ?></td>
                        <td><span class="badge badge-<?= e($class) ?>"><?= e($status) ?></span> <span class="small text-muted"><?= e(substr((string) $t['last_scan_at'], 0, 16)) ?></span><?= (string) $t['last_status'] === 'error' && $t['last_message'] ? '<div class="small text-danger">' . e(mb_strimwidth(td((string) $t['last_message']), 0, 160, '…')) . '</div>' : '' ?></td>
                        <td class="text-nowrap"><a class="btn btn-xs btn-default" href="index.php?page=agents&amp;edit=<?= (int) $t['id'] ?>"><i class="fas fa-edit mr-1"></i><?= te('Zmień login i hasło') ?></a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        <?php elseif ($ip === ''): ?>
            <p class="text-muted mb-2"><?= te('Element nie ma adresu IP zarządzania – wpisz go w „Dane i edycja”, żeby dodać dostęp do skanowania.') ?></p>
        <?php else: $defaultType = scan_access_entity_device_type($pdo, $type, $id); $route = scan_access_route($pdo, $ip); ?>
            <p class="text-muted small"><?= te('Podaj dane logowania, a urządzenie {ip} trafi do „Agentów skanujących” i będzie skanowane (system, interfejsy, wersje, konfiguracja, podatności).', ['ip' => $ip]) ?></p>
            <form method="post" action="index.php?page=discovery">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <input type="hidden" name="action" value="entity_scan_add">
                <input type="hidden" name="entity_type" value="<?= e($type) ?>">
                <input type="hidden" name="entity_id" value="<?= (int) $id ?>">
                <div class="form-row">
                    <div class="form-group col-md-5 mb-2"><label class="small mb-1"><?= te('Urządzenie') ?></label><select class="form-control form-control-sm" name="device_type">
                        <?php foreach ($types as $key => $t): ?><option value="<?= e($key) ?>" <?= $key === $defaultType ? 'selected' : '' ?>><?= e($t['label']) ?></option><?php endforeach; ?>
                    </select></div>
                    <div class="form-group col-md-4 mb-2"><label class="small mb-1"><?= te('Połączenie') ?></label><select class="form-control form-control-sm" name="connection_type">
                        <?php foreach (scan_access_connections() + ['winrm' => 'WinRM'] as $key => $label): ?><option value="<?= e($key) ?>"><?= e($label) ?></option><?php endforeach; ?>
                    </select></div>
                    <div class="form-group col-md-3 mb-2"><label class="small mb-1"><?= te('Port') ?></label><input class="form-control form-control-sm" type="number" min="1" max="65535" name="port" placeholder="<?= te('domyślny') ?>"></div>
                </div>
                <div class="form-row">
                    <div class="form-group col-md-4 mb-2"><label class="small mb-1"><?= te('Login') ?></label><input class="form-control form-control-sm" name="username" autocomplete="off"></div>
                    <div class="form-group col-md-5 mb-2"><label class="small mb-1"><?= te('Hasło / token / community') ?></label><input class="form-control form-control-sm" type="password" name="password" autocomplete="new-password"></div>
                    <div class="form-group col-md-3 mb-2"><label class="small mb-1">SNMP</label><select class="form-control form-control-sm" name="snmp_version"><option value="2c">v2c</option><option value="1">v1</option></select></div>
                </div>
                <?= render_scan_access_route_fields((string) $route['probe_id'], (int) $route['via_target_id'], false, (string) $route['why']) ?>
                <div class="custom-control custom-checkbox mb-1"><input class="custom-control-input" type="checkbox" id="es-discover" name="discover_enabled" value="1" <?= $type === 'network_devices' ? 'checked' : '' ?>><label class="custom-control-label small" for="es-discover"><?= te('Używaj tego urządzenia także do skanowania jego otoczenia') ?></label></div>
                <div class="custom-control custom-checkbox mb-2"><input class="custom-control-input" type="checkbox" id="es-now" name="scan_now" value="1" checked><label class="custom-control-label small" for="es-now"><?= te('Skanuj od razu (w tle)') ?></label></div>
                <button class="btn btn-sm btn-primary"><i class="fas fa-plus mr-1"></i><?= te('Dodaj do skanowania') ?></button>
                <span class="small text-muted ml-2"><i class="fas fa-lock mr-1"></i><?= te('Hasło jest szyfrowane w bazie.') ?></span>
            </form>
        <?php endif; ?>
        <?php if ($type !== 'network_devices'): ?>
            <p class="small text-muted mb-0 mt-2"><i class="fas fa-download mr-1"></i><?= te('Zamiast loginu i hasła możesz uruchomić agenta na samym hoście – sam wyśle wynik do portalu:') ?> <a href="index.php?page=agents#agent-linux"><?= te('agent Linux') ?></a> · <a href="index.php?page=agents#agent-windows"><?= te('agent Windows') ?></a></p>
        <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Zapis z karty elementu: nowy dostęp skanujący na adres elementu, od razu przypięty do elementu. Zwraca id. */
function scan_access_entity_add(PDO $pdo, string $type, int $id, array $post): int
{
    if (!in_array($type, SCAN_ACCESS_ENTITY_TYPES, true) || !user_can('edit', $type, $id)) {
        throw new RuntimeException(t('Brak prawa edycji tego elementu.'));
    }
    if (!user_has('manage_inventory')) {
        throw new RuntimeException(t('Do dodawania urządzeń skanowanych potrzebne jest uprawnienie „Zarządza skanami”.'));
    }
    $ip = scan_access_entity_ip($pdo, $type, $id);
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        throw new RuntimeException(t('Element nie ma adresu IP zarządzania – wpisz go w „Dane i edycja”, żeby dodać dostęp do skanowania.'));
    }
    $name = entity_display_name($type, $id) ?: $ip;
    $targetId = scan_access_add($pdo, $ip, $name, $post, ['notes' => 'Dodane z karty elementu (' . date('Y-m-d') . ').']);
    $pdo->prepare('UPDATE scan_targets SET linked_type = ?, linked_id = ? WHERE id = ?')->execute([$type, $id, $targetId]);
    log_event('scan_targets', 'entity_add', 'Dodano dostęp do skanowania z karty elementu ' . $type . ' #' . $id . ' (' . $ip . ', ' . (string) ($post['connection_type'] ?? '') . ')');
    if (!empty($post['scan_now'])) {
        scan_queue_request($targetId);
    }
    return $targetId;
}
