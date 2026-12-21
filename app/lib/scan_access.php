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
