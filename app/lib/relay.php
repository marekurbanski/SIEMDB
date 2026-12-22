<?php

/**
 * Agenty relay: agent skanuje swoją sieć i wysyła wyniki do portalu po API, przez tunel SSH (relay_tunnel.php).
 *
 * Paczka (POST /v1/relay/ingest, JSON, może być gzip z nagłówkiem X-Sysmon-Encoding: gzip):
 *   { "sent_by": "agent-a", "records": [ { "origin": "agent-a", "path": ["agent-a"], "collected_at": "...",
 *       "target": {...}, "status": "ok", "message": "", "warnings": [], "log": [], "collected": [...], "duration_ms": 0 } ] }
 *
 * Uwierzytelnienie: nagłówek X-Sysmon-Agent i Authorization: Bearer <token>, gdzie token = HMAC-SHA256(klucz tego agenta,
 * "ID|RRRRMMDDGG") (godzina UTC). Ważny bieżąca i poprzednia godzina.
 *
 * Portal zapisuje każdy rekord tak samo jak wynik sondy: agent staje się „sondą” (scan_probes.relay_agent_id),
 * a urządzenie z jego sieci - celem skanu z probe_id tego agenta.
 */

const RELAY_DEVICE_TYPES = ['esxi', 'proxmox', 'linux', 'windows', 'cisco', 'mikrotik', 'fortigate'];

function migrate_relay(PDO $pdo): void
{
    // Każdy agent ma własny klucz (secret_enc, zaszyfrowany) i flagę aktywności (odcięcie bez usuwania).
    $agentCols = [
        'secret_enc' => 'ADD COLUMN secret_enc TEXT NULL',
        'active' => 'ADD COLUMN active TINYINT NOT NULL DEFAULT 1',
        'mode' => "ADD COLUMN mode VARCHAR(8) NOT NULL DEFAULT 'uplink'",
        'address' => 'ADD COLUMN address VARCHAR(255) NULL',
        'pending_ack' => 'ADD COLUMN pending_ack TEXT NULL',
        'last_pull_at' => 'ADD COLUMN last_pull_at DATETIME NULL',
        'last_pull_error' => 'ADD COLUMN last_pull_error VARCHAR(500) NULL',
        'display_name' => 'ADD COLUMN display_name VARCHAR(120) NULL',
    ];
    $hasTable = (int) $pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'relay_agents'")->fetchColumn();
    if ($hasTable) {
        foreach ($agentCols as $col => $ddl) {
            $has = (int) $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'relay_agents' AND COLUMN_NAME = '{$col}'")->fetchColumn();
            if (!$has) {
                $pdo->exec("ALTER TABLE relay_agents {$ddl}");
            }
        }
    }
    if (!$pdo->query("SHOW COLUMNS FROM scan_probes LIKE 'relay_agent_id'")->fetch()) {
        $pdo->exec('ALTER TABLE scan_probes ADD COLUMN relay_agent_id VARCHAR(64) NULL DEFAULT NULL, ADD UNIQUE KEY uq_scan_probes_relay (relay_agent_id)');
    }
    // Agenty relay.
    $pdo->exec("CREATE TABLE IF NOT EXISTS relay_agents (
        agent_id VARCHAR(64) NOT NULL PRIMARY KEY,
        route VARCHAR(500) NOT NULL DEFAULT '',
        networks VARCHAR(255) NOT NULL DEFAULT '',
        gateway VARCHAR(64) NOT NULL DEFAULT '',
        last_seen_at DATETIME NULL,
        created_at DATETIME NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Sieci dodatkowe (routowane), które agent przeszukuje oprócz własnych - jedna w wierszu.
    if (!$pdo->query("SHOW COLUMNS FROM relay_agents LIKE 'extra_networks'")->fetch()) {
        $pdo->exec('ALTER TABLE relay_agents ADD COLUMN extra_networks TEXT NULL');
    }
    // Z sieciami dodatkowymi lista przeszukanych sieci bywa dłuższa niż 255 znaków.
    $type = (string) $pdo->query("SELECT DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'relay_agents' AND COLUMN_NAME = 'networks'")->fetchColumn();
    if ($type === 'varchar') {
        $pdo->exec('ALTER TABLE relay_agents MODIFY networks TEXT NULL');
    }
    // Dane dostępowe do hostów wpisane w portalu. Hasło: scan_encrypt (klucz portalu) - agent dostaje je zaszyfrowane swoim kluczem.
    $pdo->exec("CREATE TABLE IF NOT EXISTS relay_credentials (
        id INT AUTO_INCREMENT PRIMARY KEY,
        agent_id VARCHAR(64) NOT NULL,
        ip VARCHAR(45) NOT NULL,
        port INT NOT NULL DEFAULT 22,
        device_type VARCHAR(32) NOT NULL,
        connection_type VARCHAR(8) NOT NULL DEFAULT 'ssh',
        username VARCHAR(190) NOT NULL DEFAULT '',
        password_enc TEXT NULL,
        verify_tls TINYINT NOT NULL DEFAULT 0,
        updated_at DATETIME NULL,
        UNIQUE KEY uq_relay_cred (agent_id, ip, connection_type, port)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Hosty znalezione przez agenty (ping, ARP).
    $pdo->exec("CREATE TABLE IF NOT EXISTS relay_hosts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        agent_id VARCHAR(64) NOT NULL,
        ip VARCHAR(45) NOT NULL,
        mac VARCHAR(32) NOT NULL DEFAULT '',
        network VARCHAR(64) NOT NULL DEFAULT '',
        first_seen_at DATETIME NULL,
        last_seen_at DATETIME NULL,
        UNIQUE KEY uq_relay_host (agent_id, ip)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
}

/** Zapisuje w relay_agents każdy agent z trasy (nadawca i pośrednie hopy) - każdy z nich „komunikował się” z portalem. */
function relay_touch_path(array $path): void
{
    $pdo = db();
    $stmt = $pdo->prepare('INSERT INTO relay_agents (agent_id, route, created_at, last_seen_at) VALUES (?, ?, NOW(), NOW())
        ON DUPLICATE KEY UPDATE route = VALUES(route), last_seen_at = NOW()');
    foreach ($path as $i => $hop) {
        $stmt->execute([$hop, implode(' → ', array_slice($path, 0, $i + 1))]);
    }
}

/** Token agenta na daną godzinę (UTC). */
function relay_token(string $agentId, string $secret, int $time): string
{
    return hash_hmac('sha256', $agentId . '|' . gmdate('YmdH', $time), $secret);
}

function relay_clean_id(string $value): string
{
    $value = trim($value);
    if (!preg_match('/^[A-Za-z0-9._-]{1,64}$/', $value)) {
        throw new ApiError(400, 'bad_agent_id', 'Nieprawidłowe ID agenta (dozwolone: litery, cyfry, . _ -, do 64 znaków).');
    }
    return $value;
}

/** Wiersz agenta z relay_agents (albo null). */
function relay_agent_row(string $agentId): ?array
{
    $stmt = db()->prepare('SELECT * FROM relay_agents WHERE agent_id = ?');
    $stmt->execute([$agentId]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Klucz tego agenta (każdy ma własny, zaszyfrowany w bazie). Null, gdy agent nie ma klucza. */
function relay_agent_secret(?array $row): ?string
{
    if (!$row || empty($row['secret_enc'])) {
        return null;
    }
    $secret = scan_decrypt((string) $row['secret_enc']);
    return $secret !== '' ? $secret : null;
}

/**
 * Sprawdza token agenta: jego własny klucz, aktywny wpis i bieżąca albo poprzednia godzina.
 * Agent bez klucza (stary, z jednym wspólnym sekretem) albo odcięty - odrzucany.
 */
function relay_verify(string $agentId, string $token): void
{
    $row = relay_agent_row($agentId);
    $secret = relay_agent_secret($row);
    if ($secret === null) {
        log_event('relay', 'reject', 'Odrzucono agenta „' . $agentId . '”: nieznany albo bez klucza', 'warning');
        throw new ApiError(401, 'unknown_agent', 'Nieznany agent albo agent bez własnego klucza - pobierz paczkę agenta w portalu (Agent relay).');
    }
    if (empty($row['active'])) {
        log_event('relay', 'reject', 'Odrzucono agenta „' . $agentId . '”: odcięty', 'warning');
        throw new ApiError(403, 'agent_disabled', 'Agent jest odcięty w portalu.');
    }
    $now = time();
    foreach ([$now, $now - 3600] as $time) {
        if (hash_equals(relay_token($agentId, $secret, $time), $token)) {
            return;
        }
    }
    log_event('relay', 'reject', 'Odrzucono agenta „' . $agentId . '”: zły token', 'warning');
    throw new ApiError(401, 'unauthorized', 'Token agenta jest nieprawidłowy albo wygasł (sprawdź zegar i klucz agenta).');
}

function relay_api_route(string $method, array $segments, array $query, array &$ctx): array
{
    // Adresy agentów działają tylko przez tunel SSH (dopisuje ten nagłówek kontener sysmon_tunnel).
    $key = (string) getenv('SYSMON_TERM_KEY');
    if ($key === '' || !hash_equals($key, (string) ($_SERVER['HTTP_X_SYSMON_TUNNEL'] ?? ''))) {
        throw new ApiError(403, 'tunnel_only', 'Agenty relay łączą się tylko przez tunel SSH. Stary agent: pobierz nową paczkę w portalu (Agent relay).');
    }
    if (($segments[1] ?? '') === 'credentials' && count($segments) === 2) {
        if ($method !== 'GET') {
            throw new ApiError(405, 'method_not_allowed', 'Lista danych dostępowych: tylko GET.');
        }
        $sender = relay_clean_id((string) ($_SERVER['HTTP_X_SYSMON_AGENT'] ?? ''));
        relay_verify($sender, api_request_token());
        $list = relay_credentials_for_agents($sender);
        $ctx['summary'] = 'dane dostępowe dla agenta „' . $sender . '”: ' . count($list);
        // Sieci dodatkowe (routowane) do przeszukania - agent bierze je razem z danymi dostępowymi.
        return [200, ['status' => 'ok', 'credentials' => $list, 'networks' => relay_extra_networks($sender), 'settings' => relay_effective_settings($sender), 'time' => date('c')]];
    }
    if (($segments[1] ?? '') === 'jobs' && count($segments) === 2) {
        if ($method !== 'GET') {
            throw new ApiError(405, 'method_not_allowed', 'Zlecenia RCE: tylko GET.');
        }
        $sender = relay_clean_id((string) ($_SERVER['HTTP_X_SYSMON_AGENT'] ?? ''));
        relay_verify($sender, api_request_token());
        relay_note_version($sender, relay_version_header());
        db()->prepare('UPDATE relay_agents SET last_seen_at = NOW() WHERE agent_id = ?')->execute([$sender]);
        $list = rce_jobs_for_agents($sender);
        $ctx['summary'] = 'zlecenia RCE dla agenta „' . $sender . '”: ' . count($list);
        $reply = ['status' => 'ok', 'jobs' => $list, 'time' => date('c')];
        return [200, $reply];
    }
    if (($segments[1] ?? '') !== 'ingest' || count($segments) !== 2) {
        throw new ApiError(404, 'not_found', 'Dostępne: POST /v1/relay/ingest, GET /v1/relay/credentials, GET /v1/relay/jobs.');
    }
    if ($method !== 'POST') {
        throw new ApiError(405, 'method_not_allowed', 'Relay przyjmuje tylko POST.');
    }
    $sender = relay_clean_id((string) ($_SERVER['HTTP_X_SYSMON_AGENT'] ?? ''));
    relay_verify($sender, api_request_token());
    ini_set('memory_limit', '512M');     // paczka ma do 4 MB JSON-a, a tablice w PHP zajmują kilkanaście razy tyle
    $body = api_json_body();
    if (array_key_exists('syslog', $body)) {
        $count = relay_syslog_forward($sender, is_array($body['syslog']) ? $body['syslog'] : [], (int) ($body['sent_at'] ?? 0));
        $ctx['summary'] = 'logi od agenta „' . $sender . '”: ' . $count;
        return [200, ['status' => 'ok', 'accepted' => $count]];
    }
    $out = relay_store_packet($sender, $body);
    $ctx['summary'] = 'relay od agenta „' . $sender . '”: przyjęto ' . $out['accepted'] . ' rekordów';
    return [200, $out];
}

function relay_store_packet(string $sender, array $body): array
{
    log_event('relay', 'ingest', 'Dane od agenta „' . $sender . '”: ' . count((array) ($body['records'] ?? [])) . ' rekordów');
    $records = $body['records'] ?? null;
    if (!is_array($records)) {
        throw new ApiError(400, 'bad_request', 'Brak listy „records”.');
    }
    $accepted = 0;
    $errors = [];
    foreach ($records as $index => $record) {
        try {
            relay_store_record($sender, is_array($record) ? $record : [], (string) ($body['sent_at'] ?? ''));
            $accepted++;
        } catch (Throwable $e) {
            $errors[] = ['index' => $index, 'message' => $e->getMessage()];
        }
    }
    return [
        'status' => $errors ? 'partial' : 'ok',
        'accepted' => $accepted,
        'rejected' => count($errors),
        'errors' => array_slice($errors, 0, 20),
        'time' => date('c'),
    ];
}

function relay_store_record(string $sender, array $record, string $sentAt = ''): void
{
    $origin = relay_clean_id((string) ($record['origin'] ?? ''));
    $path = [];
    foreach ((array) ($record['path'] ?? []) as $hop) {
        $path[] = relay_clean_id((string) $hop);
    }
    // Ostatni hop musi być nadawcą paczki - inaczej paczka jest źle złożona albo podszyta.
    if (!$path || $path[0] !== $origin || end($path) !== $sender) {
        throw new RuntimeException('Trasa nie zaczyna się agentem źródłowym albo nie kończy nadawcą.');
    }
    relay_touch_path($path);
    relay_use_record_time((string) ($record['collected_at'] ?? ''), $sentAt);
    try {
        relay_store_record_data($origin, $path, $record);
    } finally {
        db()->exec('SET timestamp = DEFAULT');
    }
}

/**
 * Wynik, który czekał u agenta (zerwany tunel), zapisujemy z czasem zebrania, a nie odebrania - inaczej na wykresach
 * byłaby dziura, a potem kilka próbek w jednej chwili. SET timestamp zmienia NOW() tylko w tym połączeniu z bazą.
 * Wiek liczymy z dwóch czasów agenta (wysłania i zebrania), więc źle ustawiony zegar agenta nie przesuwa danych.
 */
function relay_use_record_time(string $collectedAt, string $sentAt): void
{
    $collected = strtotime($collectedAt);
    $sent = strtotime($sentAt);
    $age = $collected && $sent ? $sent - $collected : 0;
    if ($age > 30 && $age < 90 * 86400) {
        db()->exec('SET timestamp = ' . (time() - $age));
    }
}

function relay_store_record_data(string $origin, array $path, array $record): void
{
    if (($record['kind'] ?? '') === 'discovery') {
        relay_store_discovery($origin, $record, $path);
        relay_net_apply_soft($origin);
        return;
    }
    if (($record['kind'] ?? '') === 'health') {
        health_store_relay($origin, $record);     // szybkie sprawdzanie (agent 2.1.9+)
        return;
    }
    if (($record['kind'] ?? '') === 'rce_result') {
        rce_store_agent_result($origin, $record);
        return;
    }
    if (!is_array($record['target'] ?? null)) {
        throw new RuntimeException('Brak danych celu skanu.');
    }
    $probe = relay_agent_probe($origin);
    $targetId = relay_mirror_target($probe, $record['target']);
    $status = in_array($record['status'] ?? '', ['ok', 'warning', 'error'], true) ? (string) $record['status'] : 'error';
    $log = array_merge(
        ['Trasa: ' . implode(' → ', $path) . ' → portal (agent ' . $origin . ')'],
        is_array($record['log'] ?? null) ? $record['log'] : []
    );
    probe_store_result($probe, [
        'target_id' => $targetId,
        'status' => $status,
        'message' => (string) ($record['message'] ?? ''),
        'warnings' => is_array($record['warnings'] ?? null) ? $record['warnings'] : [],
        'log' => $log,
        'collected' => $status === 'error' ? [] : ($record['collected'] ?? []),
        'duration_ms' => (int) ($record['duration_ms'] ?? 0),
    ]);
    relay_net_apply_soft($origin);
}

/** Ustawienia sieci agenta (relay_nets.php) po wyniku od agenta - błąd nie może zatrzymać przyjęcia danych. */
function relay_net_apply_soft(string $agentId): void
{
    try {
        relay_net_apply($agentId);
    } catch (Throwable $e) {
        error_log('relay_net_apply ' . $agentId . ': ' . $e->getMessage());
    }
}

/** Agent jako „sonda” portalu: jeden wpis na agenta, tworzony przy pierwszej paczce. */
function relay_agent_probe(string $origin): array
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM scan_probes WHERE relay_agent_id = ?');
    $stmt->execute([$origin]);
    $probe = $stmt->fetch();
    if ($probe) {
        $pdo->prepare('UPDATE scan_probes SET last_seen_at = NOW() WHERE id = ?')->execute([(int) $probe['id']]);
        return $probe;
    }
    $pdo->prepare('INSERT INTO scan_probes (name, relay_agent_id, notes, created_at, last_seen_at) VALUES (?, ?, ?, NOW(), NOW())')
        ->execute(['Agent ' . $origin, $origin, 'Agent relay']);
    $stmt->execute([$origin]);
    return (array) $stmt->fetch();
}

/** Cel skanu z agenta: wpis w scan_targets przypisany do jego sondy (scheduler portalu go nie rusza). */
function relay_mirror_target(array $probe, array $target): int
{
    $pdo = db();
    $name = mb_substr(trim((string) ($target['name'] ?? '')), 0, 190);
    $host = mb_substr(trim((string) ($target['host'] ?? '')), 0, 190);
    $type = (string) ($target['device_type'] ?? '');
    $connection = (string) ($target['connection_type'] ?? 'ssh');
    $port = (int) ($target['port'] ?? 22);
    if ($host === '' || !in_array($type, RELAY_DEVICE_TYPES, true) || !in_array($connection, ['ssh', 'api'], true)) {
        throw new RuntimeException('Nieprawidłowy cel skanu: ' . ($host !== '' ? $host : '(brak adresu)') . ' / ' . $type);
    }
    if ($name === '') {
        $name = $host;
    }
    // Cel dodany w portalu („Kto skanuje: agent relay”) ma własną nazwę - wynik trafia do niego, a nie do nowego wpisu.
    $stmt = $pdo->prepare('SELECT id FROM scan_targets WHERE probe_id = ? AND host = ? AND device_type = ? ORDER BY name = ? DESC, port = ? DESC, id LIMIT 1');
    $stmt->execute([(int) $probe['id'], $host, $type, $name, $port]);
    $id = $stmt->fetchColumn();
    if ($id) {
        $pdo->prepare('UPDATE scan_targets SET port = ?, connection_type = ? WHERE id = ?')->execute([$port, $connection, (int) $id]);
        return (int) $id;
    }
    $pdo->prepare('INSERT INTO scan_targets (name, device_type, host, port, connection_type, username, verify_tls, enabled, probe_id, notes)
        VALUES (?, ?, ?, ?, ?, "z agenta", 0, 1, ?, ?)')
        ->execute([$name, $type, $host, $port, $connection, (int) $probe['id'], 'Skanowany przez agenta ' . $probe['relay_agent_id'] . ' (relay).']);
    return (int) $pdo->lastInsertId();
}

/**
 * Wynik wykrywania sieci z agenta. Hosty trafiają do tych samych tabel co skan z portalu (discovered_hosts,
 * discovered_host_observations, discovered_ports) i dostają te same przeliczenia (system, rodzaj, dopasowanie
 * do urządzeń). Różnica: obserwacja nosi etykietę „agent <ID>” i trasę zamiast nazwy celu skanu.
 */
function relay_store_discovery(string $origin, array $record, array $path): void
{
    $pdo = db();
    $networks = mb_substr(trim((string) ($record['network'] ?? '')), 0, 4000);
    $gateway = mb_substr(trim((string) ($record['gateway'] ?? '')), 0, 64);
    $pdo->prepare('UPDATE relay_agents SET networks = ?, gateway = ? WHERE agent_id = ?')
        ->execute([$networks, $gateway, $origin]);

    $now = vlan_db_now($pdo);
    $label = mb_substr('agent ' . $origin, 0, 190);
    $via = mb_substr(implode(' → ', $path), 0, 120);
    $net = host_net_for_agent($origin);
    host_net_element_map(true);
    $selectHost = $pdo->prepare('SELECT * FROM discovered_hosts WHERE net = ? AND ip = ?');
    $insertHost = $pdo->prepare('INSERT INTO discovered_hosts (ip, net, mac, hostname, hostname_source, vendor, status, entity_type, entity_id, first_source, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $observe = $pdo->prepare('INSERT INTO discovered_host_observations (discovered_host_id, scan_target_id, source_label, ping_ok, ttl, rtt_ms, seen_via, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE scan_target_id = VALUES(scan_target_id), ttl = IF(VALUES(ping_ok) IS NULL, ttl, VALUES(ttl)), rtt_ms = IF(VALUES(ping_ok) IS NULL, rtt_ms, VALUES(rtt_ms)), ping_ok = COALESCE(VALUES(ping_ok), ping_ok), seen_via = COALESCE(VALUES(seen_via), seen_via), checked_at = IF(VALUES(ping_ok) IS NULL, checked_at, VALUES(checked_at))');
    $updateHost = $pdo->prepare('UPDATE discovered_hosts SET mac = COALESCE(?, mac), vendor = COALESCE(?, vendor), ttl = COALESCE(?, ttl), last_ping_ok = COALESCE(?, last_ping_ok), last_ping_at = IF(? IS NULL, last_ping_at, ?), ports_probed_at = IF(? = 1, ?, ports_probed_at), entity_type = ?, entity_id = ?, status = ?, last_seen_at = ? WHERE id = ?');
    $updateGuess = $pdo->prepare('UPDATE discovered_hosts SET hostname = ?, hostname_source = ?, description = COALESCE(?, description), os_guess = ?, device_kind = ?, os_confidence = ?, guess_reason = ? WHERE id = ?');
    $portsOf = $pdo->prepare('SELECT port, banner FROM discovered_ports WHERE ip_address = ? AND protocol = "tcp" AND state = "open" AND (discovered_host_id = ? OR (discovered_host_id IS NULL AND ? = ""))');
    $pingsForAvailability = [];

    foreach ((array) ($record['hosts'] ?? []) as $host) {
        if (!is_array($host)) {
            continue;
        }
        $ip = trim((string) ($host['ip'] ?? ''));
        if (!discovery_scannable_ip($ip)) {
            continue;   // tylko zwykłe adresy IPv4 hostów, jak na portalu
        }
        $mac = netdev_mac((string) ($host['mac'] ?? ''));
        $ping = is_array($host['ping'] ?? null) ? $host['ping'] : null;
        $pingOk = $ping === null ? null : (!empty($ping['ok']) ? 1 : 0);
        $ttl = isset($ping['ttl']) ? (int) $ping['ttl'] : null;
        $rtt = isset($ping['rtt']) ? (float) $ping['rtt'] : null;
        $hostname = mb_substr(trim((string) ($host['hostname'] ?? '')), 0, 190);
        $hostnameSource = $hostname !== '' ? 'DNS przez agenta' : '';
        $probed = array_key_exists('ports', $host) ? 1 : 0;
        $at = host_net_resolve($pdo, $ip, $mac, $net, $label);
        $row = $at['row'];
        $element = discovery_match_element($ip, $mac, $at['net']);
        if ($at['alias']) {
            // Adres dodatkowy scalonego hosta: jak na portalu, tylko odnotowujemy, że nadal jest widziany.
            $pdo->prepare('UPDATE discovered_hosts SET last_seen_at = ? WHERE id = ?')->execute([$now, $at['alias']]);
            continue;
        }
        if (!$row) {
            [$vendor] = discovery_mac_vendor($mac);
            $insertHost->execute([$ip, $at['net'], $mac ?: null, $hostname ?: null, $hostnameSource ?: null, $vendor ?: null, $element ? 'known' : 'new', $element['type'] ?? null, $element['id'] ?? null, $label, $now, $now]);
            $selectHost->execute([$at['net'], $ip]);
            $row = $selectHost->fetch();
        }
        $observe->execute([(int) $row['id'], null, $label, $pingOk, $ttl, $rtt, $via, $now]);
        host_net_seen($pdo, (int) $row['id'], $ip, $label, $mac, $now);

        // Ta sama logika statusu i dopasowania do urządzeń co w discovery_run_for_target.
        $entityType = $row['entity_type'] ?: ($element['type'] ?? null);
        $entityId = $row['entity_id'] ?: ($element['id'] ?? null);
        $status = $row['status'] === 'ignored' ? 'ignored' : ($entityType ? 'known' : $row['status']);
        [$vendor] = discovery_mac_vendor($mac);
        $updateHost->execute([$mac ?: null, $vendor ?: null, $ttl, $pingOk, $pingOk, $now, $probed, $now, $entityType, $entityId, $status, $now, (int) $row['id']]);

        if ($pingOk !== null) {
            $pingsForAvailability[(int) $row['id']] = ['ok' => $pingOk === 1, 'entity_type' => $entityType, 'entity_id' => $entityId];
        }

        $openPorts = [];
        foreach ((array) ($host['ports'] ?? []) as $port => $banner) {
            $port = (int) $port;
            if ($port > 0 && $port <= 65535) {
                $openPorts[$port] = mb_substr(trim((string) $banner), 0, 250);   // certyfikat TLS / strona WWW bywa dłuższy niż baner
            }
        }
        if ($probed) {
            discovery_store_ports($pdo, ['id' => (int) $row['id'], 'ip' => $ip, 'entity_type' => $entityType, 'entity_id' => $entityId], $openPorts, $label, null, $now);
        }

        if ($row['os_confidence'] === 'confirmed' && $row['confirmed_by']) {
            continue;   // potwierdzone przez użytkownika - nie nadpisujemy nazwy ani systemu
        }
        $portsOf->execute([$ip, (int) $row['id'], (string) $row['net']]);
        $allOpen = [];
        $banners = [];
        foreach ($portsOf->fetchAll() as $p) {
            $allOpen[] = (int) $p['port'];
            if (!empty($p['banner'])) {
                $banners[] = (string) $p['banner'];
            }
        }
        $hostnameNow = $hostname !== '' ? $hostname : (string) $row['hostname'];
        $hostnameSourceNow = $hostname !== '' ? $hostnameSource : (string) $row['hostname_source'];
        // Certyfikat TLS i strona WWW, które agent przeczytał (te same reguły co na portalu).
        discovery_apply_fingerprint($pdo, $row, $banners, $hostnameNow, $hostnameSourceNow);
        $facts = $entityType ? discovery_known_facts((string) $entityType, (int) $entityId) : null;
        if ($facts) {
            [$os, $kind, $why] = [$facts[0], $facts[1], 'pewne: ' . $facts[2]];
            $confidence = 'confirmed';
        } else {
            $ttlNow = $ttl ?? ($row['ttl'] !== null ? (int) $row['ttl'] : null);
            [$os, $kind, $why] = discovery_guess($ttlNow, array_values(array_unique($allOpen)), $banners, $hostnameNow, $mac);
            $confidence = 'guess';
        }
        $updateGuess->execute([$hostnameNow !== '' ? $hostnameNow : null, $hostnameSourceNow !== '' ? $hostnameSourceNow : null, null, $os !== '' ? $os : null, $kind !== '' ? $kind : null, $confidence, $why !== '' ? $why : null, (int) $row['id']]);
    }

    if ($pingsForAvailability && function_exists('availability_record_pings')) {
        try {
            availability_record_pings($pdo, $pingsForAvailability, $now);
        } catch (Throwable $e) {
            // historia dostępności jest dodatkiem - błąd nie blokuje zapisu hostów
        }
    }
}

/**
 * Dane dostępowe dla jednego agenta: tylko jego wpisy, hasło zaszyfrowane JEGO kluczem (relay_pack_secret).
 * Inny agent nie dostaje cudzych danych i nie odczyta ich swoim kluczem.
 */
function relay_credentials_for_agents(string $agentId): array
{
    $secret = relay_agent_secret(relay_agent_row($agentId));
    if ($secret === null) {
        return [];
    }
    $stmt = db()->prepare('SELECT * FROM relay_credentials WHERE agent_id = ? ORDER BY ip, port');
    $stmt->execute([$agentId]);
    $out = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $plain = scan_decrypt($row['password_enc']);
        $out[] = [
            'origin' => $row['agent_id'],
            'host' => $row['ip'],
            'port' => (int) $row['port'],
            'device_type' => $row['device_type'],
            'connection_type' => $row['connection_type'],
            'username' => $row['username'],
            'verify_tls' => (int) $row['verify_tls'],
            'password_enc' => $plain === '' ? '' : relay_pack_secret($plain, $secret),
        ] + relay_hop_field(relay_security_fields($agentId, $row), $secret);
    }
    return $out;
}

/**
 * Zlecenia dla hosta skanowanego przez agenta (z jego lustrzanego celu skanu): narzędzia bezpieczeństwa i sieci
 * dodatkowe (Linux, Proxmox przez SSH) oraz plan skanu otoczenia z poprzedniego skanu (każdy typ urządzenia).
 */
function relay_security_fields(string $agentId, array $cred): array
{
    $stmt = db()->prepare('SELECT t.* FROM scan_targets t JOIN scan_probes p ON p.id = t.probe_id WHERE p.relay_agent_id = ? AND t.host = ? ORDER BY t.port = ? DESC, t.id LIMIT 1');
    $stmt->execute([$agentId, $cred['ip'], (int) $cred['port']]);
    $target = $stmt->fetch();
    if (!$target) {
        return [];
    }
    $out = [];
    if ($cred['connection_type'] === 'ssh' && in_array($cred['device_type'], ['linux', 'proxmox'], true)) {
        $out += probe_security_fields($target);
        $nets = discovery_sweep_networks($target);
        if ($nets && sweep_due($target)) {      // odstęp między przeszukaniami z ustawień (domyślny albo urządzenia)
            $out['extra_networks'] = implode("\n", $nets);
            $out['sweep_workers'] = sweep_effective($target)[0];
        }
    }
    $plan = !empty($target['discover_enabled']) ? json_decode((string) ($target['discovery_plan'] ?? ''), true) : null;
    if (is_array($plan) && !empty($plan['ips'])) {
        $out['discovery_plan'] = $plan;
    }
    if ($cred['connection_type'] === 'snmp') {
        $out['snmp_version'] = in_array((string) $target['snmp_version'], ['1', '2c'], true) ? (string) $target['snmp_version'] : '2c';
    }
    // Hop: urządzenie pośredniczące skanuje ten sam agent - jego hasło leży w danych dostępowych agenta.
    $hop = scan_hop_for_target($target);
    if ($hop) {
        $pw = db()->prepare('SELECT password_enc FROM relay_credentials WHERE agent_id = ? AND ip = ? LIMIT 1');
        $pw->execute([$agentId, $hop['host']]);
        $enc = $pw->fetchColumn();
        $hop['secret'] = $enc ? scan_decrypt((string) $enc) : '';
        $out['_hop'] = $hop;
    }
    return $out;
}

/** Hop dla agenta: hasło urządzenia pośredniczącego zaszyfrowane kluczem agenta (jak hasła urządzeń). */
function relay_hop_field(array $fields, string $secret): array
{
    $hop = $fields['_hop'] ?? null;
    unset($fields['_hop']);
    if (is_array($hop) && (string) $hop['secret'] !== '') {
        $fields['hop'] = ['id' => (int) $hop['id'], 'name' => (string) $hop['name'], 'host' => (string) $hop['host'], 'port' => (int) $hop['port'],
            'username' => (string) $hop['username'], 'password_enc' => relay_pack_secret((string) $hop['secret'], $secret)];
    }
    return $fields;
}

/**
 * Zapisuje dane dostępowe do hosta z agenta. Jeden zestaw na host: nowy zapis zastępuje poprzedni.
 * Puste hasło zostawia dotychczasowe (przy tym samym hoście).
 */
function relay_save_credential(array $in): void
{
    $agent = relay_clean_id((string) ($in['agent_id'] ?? ''));
    $ip = trim((string) ($in['ip'] ?? ''));
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        throw new RuntimeException(t('Nieprawidłowy adres IP hosta.'));
    }
    $type = (string) ($in['device_type'] ?? '');
    $connection = (string) ($in['connection_type'] ?? 'ssh');
    $port = (int) ($in['port'] ?? 0);
    // Urządzenie za hopem (połączenie przez inne urządzenie): dowolny typ, SSH / Telnet / SNMP.
    $hop = !empty($in['hop']);
    if (!$hop && !in_array($type, RELAY_DEVICE_TYPES, true)) {
        throw new RuntimeException(t('Nieznany typ urządzenia.'));
    }
    if (!in_array($connection, $hop ? SCAN_HOP_CONNECTIONS : ['ssh', 'api'], true)) {
        throw new RuntimeException(t('Połączenie: ssh albo api.'));
    }
    if ($port < 1 || $port > 65535) {
        throw new RuntimeException(t('Nieprawidłowy port.'));
    }
    $username = mb_substr(trim((string) ($in['username'] ?? '')), 0, 190);
    $password = (string) ($in['password'] ?? '');
    $verify = !empty($in['verify_tls']) ? 1 : 0;
    $pdo = db();
    $stmt = $pdo->prepare('SELECT password_enc FROM relay_credentials WHERE agent_id = ? AND ip = ? LIMIT 1');
    $stmt->execute([$agent, $ip]);
    $old = $stmt->fetchColumn();
    $enc = $password !== '' ? scan_encrypt($password) : ($old !== false ? (string) $old : null);
    $pdo->prepare('DELETE FROM relay_credentials WHERE agent_id = ? AND ip = ?')->execute([$agent, $ip]);
    $pdo->prepare('INSERT INTO relay_credentials (agent_id, ip, port, device_type, connection_type, username, password_enc, verify_tls, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())')
        ->execute([$agent, $ip, $port, $type, $connection, $username, $enc, $verify]);
}


/** Nazwy własne agentów relay: [agent_id => nazwa] (tylko nadane). */
function relay_agent_names(bool $reload = false): array
{
    static $names = null;
    if ($names === null || $reload) {
        try {
            $names = db()->query("SELECT agent_id, display_name FROM relay_agents WHERE display_name IS NOT NULL AND display_name <> ''")->fetchAll(PDO::FETCH_KEY_PAIR);
        } catch (Throwable) {
            $names = [];
        }
    }
    return $names;
}

/** Agent relay do wyświetlenia: „nazwa własna (identyfikator)” albo sam identyfikator. */
function relay_agent_label(string $agentId): string
{
    $name = relay_agent_names()[$agentId] ?? '';
    return $name !== '' ? $name . ' (' . $agentId . ')' : $agentId;
}

/** Nazwa własna z formularza: bez znaków sterujących, najwyżej 120 znaków. */
function relay_clean_display_name(mixed $value): ?string
{
    $name = trim(preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string) $value) ?? '');
    return $name === '' ? null : mb_substr($name, 0, 120);
}
