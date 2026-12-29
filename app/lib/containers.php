<?php

/**
 * Kontenery (Docker i zgodne): zawsze przypięte do hosta, na którym działają.
 *
 * Źródła: agent i skan SSH (ten sam skrypt) przysyłają listę kontenerów hosta, a wykryty host z własnym adresem w sieci
 * (macvlan/ipvlan) można ręcznie albo automatycznie (ten sam MAC) wskazać jako kontener na hoście. Porty hosta dostają nazwę
 * kontenera (opublikowane porty, proces w cgroup kontenera), a ocena wskazuje porty baz i paneli wystawione na wszystkie adresy.
 */

const CONTAINER_HOST_TYPES = ['virtual_machines', 'physical_servers', 'network_devices', 'hypervisors'];
/** Porty usług, które zwykle nie powinny być wystawione na wszystkie adresy hosta. */
const CONTAINER_SENSITIVE_PORTS = [
    2375 => 'Docker API', 2376 => 'Docker API', 3306 => 'MySQL/MariaDB', 5432 => 'PostgreSQL', 6379 => 'Redis', 27017 => 'MongoDB', 9200 => 'Elasticsearch/OpenSearch',
    9300 => 'Elasticsearch/OpenSearch', 5601 => 'Kibana/OpenSearch Dashboards', 11211 => 'Memcached', 5672 => 'RabbitMQ', 15672 => 'RabbitMQ', 8086 => 'InfluxDB',
    9090 => 'Prometheus', 9093 => 'Alertmanager', 2379 => 'etcd', 1433 => 'MS SQL', 1521 => 'Oracle', 9000 => 'panel / MinIO', 8500 => 'Consul',
];

function migrate_containers(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS host_containers (
        id INT AUTO_INCREMENT PRIMARY KEY,
        host_type VARCHAR(40) NOT NULL,
        host_id INT NOT NULL,
        agent_host_id INT NULL,
        source ENUM('agent', 'manual') NOT NULL DEFAULT 'agent',
        container_id VARCHAR(64) NOT NULL,
        name VARCHAR(190) NOT NULL,
        image VARCHAR(255) NULL,
        image_id VARCHAR(80) NULL,
        image_version VARCHAR(80) NULL,
        state VARCHAR(20) NULL,
        health VARCHAR(20) NULL,
        restarts INT NULL,
        exit_code INT NULL,
        oom TINYINT(1) NOT NULL DEFAULT 0,
        created_ct DATETIME NULL,
        started_ct DATETIME NULL,
        project VARCHAR(190) NULL,
        service VARCHAR(190) NULL,
        network_mode VARCHAR(190) NULL,
        restart_policy VARCHAR(40) NULL,
        networks TEXT NULL,
        ports TEXT NULL,
        mounts TEXT NULL,
        privileged TINYINT(1) NOT NULL DEFAULT 0,
        run_user VARCHAR(80) NULL,
        cpu_percent DECIMAL(7,2) NULL,
        mem_text VARCHAR(80) NULL,
        engine_version VARCHAR(40) NULL,
        application_id INT NULL,
        discovered_host_id INT NULL,
        logs_wanted TINYINT(1) NOT NULL DEFAULT 0,
        notes VARCHAR(500) NULL,
        first_seen_at DATETIME NULL,
        last_seen_at DATETIME NULL,
        gone_at DATETIME NULL,
        UNIQUE KEY uq_host_containers (host_type, host_id, container_id),
        INDEX idx_host_containers_agent (agent_host_id),
        INDEX idx_host_containers_dh (discovered_host_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS host_container_events (
        id INT AUTO_INCREMENT PRIMARY KEY,
        container_row_id INT NOT NULL,
        event VARCHAR(30) NOT NULL,
        detail VARCHAR(500) NULL,
        created_at DATETIME NOT NULL,
        INDEX idx_host_container_events (container_row_id, id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if (!$pdo->query("SHOW COLUMNS FROM discovered_ports LIKE 'container_ref'")->fetch()) {
        $pdo->exec('ALTER TABLE discovered_ports ADD COLUMN container_ref VARCHAR(64) NULL');
    }
    // Historia przy hoście (nie przy wierszu kontenera): usunięty kontener znika z portalu, a jego historia zostaje.
    if (!$pdo->query("SHOW COLUMNS FROM host_container_events LIKE 'host_type'")->fetch()) {
        $pdo->exec('ALTER TABLE host_container_events ADD COLUMN host_type VARCHAR(40) NULL AFTER container_row_id, ADD COLUMN host_id INT NULL AFTER host_type, ADD COLUMN name VARCHAR(190) NULL AFTER host_id, ADD INDEX idx_host_container_events_host (host_type, host_id, id)');
        $pdo->exec('UPDATE host_container_events e JOIN host_containers c ON c.id = e.container_row_id SET e.host_type = c.host_type, e.host_id = c.host_id, e.name = c.name');
        $pdo->exec('DELETE FROM host_container_events WHERE host_type IS NULL');
        $pdo->exec('DELETE FROM host_containers WHERE gone_at IS NOT NULL AND source = "agent"');
    }
}

/** Kontenery z raportu agenta (tablica z sekcji <containers>). */
function containers_parse_xml(SimpleXMLElement $xml): ?array
{
    if (!isset($xml->containers)) {
        return null;
    }
    $list = ['engine_version' => (string) $xml->containers['version'], 'items' => []];
    foreach ($xml->containers->container ?? [] as $c) {
        $row = [];
        foreach (['id', 'name', 'image', 'image_id', 'state', 'health', 'restarts', 'created', 'started', 'project', 'service', 'network_mode', 'restart_policy', 'networks', 'ports', 'mounts', 'privileged', 'user', 'exit_code', 'oom', 'image_version', 'cpu', 'mem'] as $key) {
            $row[$key] = (string) $c[$key];
        }
        $list['items'][] = $row;
    }
    return $list;
}

/** "net=ip/mac;..." => [[name, ip, mac], ...] */
function containers_split_networks(string $text): array
{
    $out = [];
    foreach (array_filter(explode(';', $text)) as $part) {
        [$name, $rest] = array_pad(explode('=', $part, 2), 2, '');
        [$ip, $mac] = array_pad(explode('/', $rest, 2), 2, '');
        $out[] = ['name' => mb_substr($name, 0, 120), 'ip' => filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '', 'mac' => strtolower(preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $mac) ? $mac : '')];
    }
    return $out;
}

/** "0.0.0.0:3000>3000/tcp,>5432/tcp,..." => [[host_ip, host_port, port, proto], ...]; host_port 0 = tylko udostępniony w sieci Dockera. */
function containers_split_ports(string $text): array
{
    $out = [];
    foreach (array_filter(explode(',', $text)) as $part) {
        [$host, $inner] = array_pad(explode('>', $part, 2), 2, '');
        [$port, $proto] = array_pad(explode('/', $inner, 2), 2, 'tcp');
        $hostIp = '';
        $hostPort = 0;
        if ($host !== '') {
            $pos = strrpos($host, ':');
            $hostIp = $pos === false ? '' : substr($host, 0, $pos);
            $hostPort = (int) ($pos === false ? $host : substr($host, $pos + 1));
        }
        $key = $hostIp . '|' . $hostPort . '|' . (int) $port . '|' . $proto;
        if ((int) $port > 0 && !isset($out[$key])) {
            $out[$key] = ['host_ip' => $hostIp, 'host_port' => $hostPort, 'port' => (int) $port, 'proto' => $proto === 'udp' ? 'udp' : 'tcp'];
        }
    }
    return array_values($out);
}

function containers_split_mounts(string $text): array
{
    $out = [];
    foreach (array_filter(explode(';', $text)) as $part) {
        [$typeSource, $dest] = array_pad(explode('>', $part, 2), 2, '');
        [$type, $source] = array_pad(explode(':', $typeSource, 2), 2, '');
        $out[] = ['type' => mb_substr($type, 0, 20), 'source' => mb_substr($source, 0, 255), 'dest' => mb_substr($dest, 0, 255)];
    }
    return array_slice($out, 0, 40);
}

function containers_datetime(string $text): ?string
{
    if ($text === '' || str_starts_with($text, '0001-')) {
        return null;
    }
    $ts = strtotime(preg_replace('/\.\d+/', '', $text));
    return $ts ? date('Y-m-d H:i:s', $ts) : null;
}

/** Zdarzenie w historii kontenera. */
function containers_event(PDO $pdo, int $rowId, string $event, string $detail = ''): void
{
    $pdo->prepare('INSERT INTO host_container_events (container_row_id, host_type, host_id, name, event, detail, created_at) SELECT id, host_type, host_id, name, ?, ?, NOW() FROM host_containers WHERE id = ?')
        ->execute([$event, mb_substr($detail, 0, 500) ?: null, $rowId]);
}

/** Usuwa wpisy wykrytych hostów (z danymi skanu), które były adresami kontenera - bez elementów ewidencji i wpisów „ignoruj”. */
function containers_forget_discovered(PDO $pdo, array $ids): int
{
    $done = 0;
    foreach (array_unique(array_map('intval', $ids)) as $id) {
        $stmt = $pdo->prepare('SELECT id FROM discovered_hosts WHERE id = ? AND entity_type IS NULL AND status <> "ignored"');
        $stmt->execute([$id]);
        if (!$stmt->fetchColumn()) {
            continue;
        }
        $manual = $pdo->prepare('SELECT COUNT(*) FROM host_containers WHERE source = "manual" AND discovered_host_id = ?');
        $manual->execute([$id]);
        if ((int) $manual->fetchColumn() > 0) {
            continue;
        }
        $pdo->prepare('DELETE FROM discovered_host_observations WHERE discovered_host_id = ?')->execute([$id]);
        $pdo->prepare('DELETE FROM discovered_ports WHERE discovered_host_id = ?')->execute([$id]);
        if (function_exists('discovery_assign_forget')) {
            discovery_assign_forget($pdo, $id);
        }
        try {
            $pdo->prepare('DELETE FROM discovered_host_aliases WHERE discovered_host_id = ?')->execute([$id]);
        } catch (Throwable) {
        }
        $pdo->prepare('UPDATE host_containers SET discovered_host_id = NULL WHERE discovered_host_id = ?')->execute([$id]);
        $pdo->prepare('DELETE FROM discovered_hosts WHERE id = ?')->execute([$id]);
        $done++;
    }
    return $done;
}

/** Wykryte hosty z podanymi adresami MAC (małe litery) - kandydaci do usunięcia albo poprawienia. */
function containers_discovered_by_mac(PDO $pdo, array $macs): array
{
    $macs = array_values(array_unique(array_filter(array_map('strtolower', $macs))));
    if (!$macs) {
        return [];
    }
    $stmt = $pdo->prepare('SELECT id, ip, LOWER(mac) AS mac FROM discovered_hosts WHERE LOWER(mac) IN (' . implode(',', array_fill(0, count($macs), '?')) . ') AND entity_type IS NULL');
    $stmt->execute($macs);
    return $stmt->fetchAll();
}

/**
 * Kontener odtworzony (te same sieci, nowe MAC): wpis wykrytego hosta z tym samym IP dostaje nowy MAC,
 * a wpisy starych adresów, których kontener już nie używa, są usuwane.
 */
function containers_networks_changed(PDO $pdo, array $oldNets, array $newNets): void
{
    $newByMac = $newByIp = [];
    foreach ($newNets as $net) {
        if (($net['mac'] ?? '') !== '') {
            $newByMac[strtolower($net['mac'])] = $net;
        }
        if (($net['ip'] ?? '') !== '') {
            $newByIp[$net['ip']] = $net;
        }
    }
    $stale = [];
    foreach ($oldNets as $net) {
        $mac = strtolower((string) ($net['mac'] ?? ''));
        if ($mac === '' || isset($newByMac[$mac])) {
            continue;
        }
        foreach (containers_discovered_by_mac($pdo, [$mac]) as $host) {
            $now = $newByIp[$host['ip']] ?? null;
            if ($now && ($now['mac'] ?? '') !== '') {
                $pdo->prepare('UPDATE discovered_hosts SET mac = ? WHERE id = ?')->execute([strtolower($now['mac']), (int) $host['id']]);
            } else {
                $stale[] = (int) $host['id'];
            }
        }
    }
    containers_forget_discovered($pdo, $stale);
}

/**
 * Stare wpisy z tablicy ARP hosta: adresy w wewnętrznych sieciach Dockera tego hosta (prywatna podsieć /24 z jego kontenerami,
 * bez elementów ewidencji i bez kontenerów innych hostów), których nie ma żaden obecny kontener. Brama sieci (.1) zostaje.
 */
function containers_cleanup_discovered(PDO $pdo, string $hostType, int $hostId): int
{
    $subnets = $ips = $macs = [];
    foreach ($pdo->query('SELECT host_type, host_id, networks FROM host_containers WHERE gone_at IS NULL')->fetchAll() as $row) {
        $mine = $row['host_type'] === $hostType && (int) $row['host_id'] === $hostId;
        foreach (json_decode((string) $row['networks'], true) ?: [] as $net) {
            $ip = (string) ($net['ip'] ?? '');
            $ips[$ip] = true;
            $macs[strtolower((string) ($net['mac'] ?? ''))] = true;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {
                $net24 = preg_replace('/\.\d+$/', '', $ip);
                $subnets[$net24] = ($subnets[$net24] ?? true) && $mine;
            }
        }
    }
    $subnets = array_keys(array_filter($subnets));
    if (!$subnets) {
        return 0;
    }
    $lan = array_flip($pdo->query('SELECT DISTINCT SUBSTRING_INDEX(ip, ".", 3) FROM discovered_hosts WHERE entity_type IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN));
    $stale = [];
    foreach ($subnets as $net24) {
        if (isset($lan[$net24])) {
            continue;
        }
        $stmt = $pdo->prepare('SELECT id, ip, LOWER(mac) AS mac FROM discovered_hosts WHERE ip LIKE ? AND entity_type IS NULL AND status <> "ignored"');
        $stmt->execute([$net24 . '.%']);
        foreach ($stmt->fetchAll() as $host) {
            // Tylko adresy MAC lokalnie administrowane (Docker nadaje wyłącznie takie) - prawdziwe urządzenie w tej podsieci zostaje.
            $laa = (string) $host['mac'] === '' || (hexdec(substr((string) $host['mac'], 0, 2)) & 2) === 2;
            if ($laa && !str_ends_with((string) $host['ip'], '.1') && !isset($ips[$host['ip']]) && !isset($macs[(string) $host['mac']])) {
                $stale[] = (int) $host['id'];
            }
        }
    }
    return containers_forget_discovered($pdo, $stale);
}

/**
 * Zapis listy kontenerów hosta z raportu agenta. Kontenery, których w raporcie już nie ma, dostają datę zniknięcia;
 * zmiana obrazu, zatrzymanie i restarty w pętli trafiają do historii, a pętla restartów i zatrzymanie po błędzie - do incydentów.
 */
function containers_import(PDO $pdo, int $agentHostId, string $hostType, int $hostId, array $list, string $hostName = '', string $hostIp = ''): int
{
    if (!in_array($hostType, CONTAINER_HOST_TYPES, true) || $hostId <= 0) {
        return 0;
    }
    // Dwa raporty tego samego hosta naraz (agent i skan, równoległe skany) zapisałyby każde zdarzenie dwa razy.
    $lock = 'sysmon_containers_' . $hostType . '_' . $hostId;
    $pdo->prepare('SELECT GET_LOCK(?, 30)')->execute([$lock]);
    try {
        return containers_import_locked($pdo, $agentHostId, $hostType, $hostId, $list, $hostName, $hostIp);
    } finally {
        $pdo->prepare('SELECT RELEASE_LOCK(?)')->execute([$lock]);
    }
}

function containers_import_locked(PDO $pdo, int $agentHostId, string $hostType, int $hostId, array $list, string $hostName, string $hostIp): int
{
    $stmt = $pdo->prepare('SELECT * FROM host_containers WHERE host_type = ? AND host_id = ? AND source = "agent"');
    $stmt->execute([$hostType, $hostId]);
    $existing = $byName = [];
    foreach ($stmt->fetchAll() as $row) {
        $existing[$row['container_id']] = $row;
        $byName[$row['name']] = $row;
    }
    // Identyfikatory z raportu - kontener o tej samej nazwie, ale nowym ID, to ta sama usługa odtworzona (docker compose up, aktualizacja obrazu).
    $reportIds = [];
    foreach ($list['items'] ?? [] as $c) {
        $reportIds[substr(strtolower(preg_replace('/[^0-9a-f]/i', '', (string) $c['id'])), 0, 12)] = true;
    }
    $seen = [];
    $known = $existing || containers_host_known($pdo, $hostType, $hostId);
    $insert = $pdo->prepare('INSERT INTO host_containers (host_type, host_id, agent_host_id, source, container_id, name, image, image_id, image_version, state, health, restarts, exit_code, oom, created_ct, started_ct, project, service, network_mode, restart_policy, networks, ports, mounts, privileged, run_user, cpu_percent, mem_text, engine_version, first_seen_at, last_seen_at)
        VALUES (?, ?, ?, "agent", ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())');
    $update = $pdo->prepare('UPDATE host_containers SET agent_host_id = ?, name = ?, image = ?, image_id = ?, image_version = ?, state = ?, health = ?, restarts = ?, exit_code = ?, oom = ?, created_ct = ?, started_ct = ?, project = ?, service = ?, network_mode = ?, restart_policy = ?, networks = ?, ports = ?, mounts = ?, privileged = ?, run_user = ?, cpu_percent = ?, mem_text = ?, engine_version = ?, last_seen_at = NOW(), gone_at = NULL WHERE id = ?');
    foreach ($list['items'] ?? [] as $c) {
        $cid = strtolower(preg_replace('/[^0-9a-f]/i', '', (string) $c['id']));
        $name = mb_substr(trim((string) $c['name']), 0, 190);
        if ($cid === '' || $name === '') {
            continue;
        }
        $cid = substr($cid, 0, 12);
        $cpu = is_numeric(rtrim((string) $c['cpu'], '%')) ? (float) rtrim((string) $c['cpu'], '%') : null;
        $values = [
            $name, mb_substr((string) $c['image'], 0, 255) ?: null, mb_substr((string) $c['image_id'], 0, 80) ?: null, mb_substr((string) $c['image_version'], 0, 80) ?: null,
            mb_substr((string) $c['state'], 0, 20) ?: null, mb_substr((string) $c['health'], 0, 20) ?: null, is_numeric($c['restarts']) ? (int) $c['restarts'] : null,
            is_numeric($c['exit_code']) ? (int) $c['exit_code'] : null, $c['oom'] === 'true' ? 1 : 0, containers_datetime((string) $c['created']), containers_datetime((string) $c['started']),
            mb_substr((string) $c['project'], 0, 190) ?: null, mb_substr((string) $c['service'], 0, 190) ?: null, mb_substr((string) $c['network_mode'], 0, 190) ?: null,
            mb_substr((string) $c['restart_policy'], 0, 40) ?: null,
            json_encode(containers_split_networks((string) $c['networks']), JSON_UNESCAPED_SLASHES), json_encode(containers_split_ports((string) $c['ports']), JSON_UNESCAPED_SLASHES),
            json_encode(containers_split_mounts((string) $c['mounts']), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            $c['privileged'] === 'true' ? 1 : 0, mb_substr((string) $c['user'], 0, 80) ?: null, $cpu, mb_substr((string) $c['mem'], 0, 80) ?: null, mb_substr((string) ($list['engine_version'] ?? ''), 0, 40) ?: null,
        ];
        $old = $existing[$cid] ?? null;
        $recreated = false;
        if (!$old && isset($byName[$name]) && !isset($reportIds[$byName[$name]['container_id']]) && !isset($seen[(int) $byName[$name]['id']])) {
            $old = $byName[$name];
            $recreated = true;
        }
        if (!$old) {
            $insert->execute(array_merge([$hostType, $hostId, $agentHostId ?: null, $cid], $values));
            $rowId = (int) $pdo->lastInsertId();
            $seen[$rowId] = true;
            if ($known) {
                containers_event($pdo, $rowId, 'new', (string) $c['image']);
            }
            continue;
        }
        $rowId = (int) $old['id'];
        $seen[$rowId] = true;
        $update->execute(array_merge([$agentHostId ?: null], $values, [$rowId]));
        if ($recreated) {
            // Ten sam wiersz (aplikacja, logi do SIEM, powiązania zostają), nowy identyfikator i - zwykle - nowe adresy MAC.
            $pdo->prepare('UPDATE host_containers SET container_id = ?, first_seen_at = NOW() WHERE id = ?')->execute([$cid, $rowId]);
            containers_event($pdo, $rowId, 'recreated', $old['container_id'] . ' → ' . $cid);
        }
        containers_networks_changed($pdo, json_decode((string) $old['networks'], true) ?: [], containers_split_networks((string) $c['networks']));
        if ($old['gone_at'] !== null) {
            containers_event($pdo, $rowId, 'back', '');
        }
        if ((string) $old['image_id'] !== '' && (string) $old['image_id'] !== (string) $c['image_id']) {
            containers_event($pdo, $rowId, 'image', trim($old['image'] . ' → ' . $c['image']));
        }
        if ((string) $old['state'] !== (string) $c['state'] && $c['state'] !== '') {
            containers_event($pdo, $rowId, 'state', $old['state'] . ' → ' . $c['state'] . ($c['state'] === 'exited' ? ' (kod ' . $c['exit_code'] . ')' : ''));
            if ($c['state'] === 'exited' && (int) $c['exit_code'] !== 0 && $old['state'] === 'running') {
                containers_incident($hostType, $hostId, $name, 'stopped', 'Kontener ' . $name . ' zatrzymał się z błędem', 'medium', ['exit_code' => (int) $c['exit_code'], 'oom' => $c['oom'] === 'true', 'image' => $c['image']], $hostName, $hostIp);
            }
        }
        $grew = (int) $c['restarts'] - (int) $old['restarts'];
        if ($grew >= 3 || ($c['state'] === 'restarting' && $old['state'] === 'restarting' && $grew > 0)) {
            containers_event($pdo, $rowId, 'restarts', '+' . $grew);
            containers_incident($hostType, $hostId, $name, 'restart-loop', 'Kontener ' . $name . ' restartuje się w kółko', 'medium', ['restarts' => (int) $c['restarts'], 'grew' => $grew, 'image' => $c['image']], $hostName, $hostIp);
        }
    }
    // Kontenera nie ma już na hoście: znika z portalu razem z wpisami wykrytych hostów jego adresów; w historii hosta zostaje zdarzenie.
    // Pusty raport przy niepustej liście to raczej błąd odczytu niż usunięcie wszystkiego - wtedy nic nie usuwamy.
    if (!empty($list['items']) || !$existing) {
        foreach ($existing as $old) {
            if (isset($seen[(int) $old['id']])) {
                continue;
            }
            $macs = array_map(fn ($n) => (string) ($n['mac'] ?? ''), json_decode((string) $old['networks'], true) ?: []);
            $hosts = array_column(containers_discovered_by_mac($pdo, $macs), 'id');
            if ($old['discovered_host_id']) {
                $hosts[] = (int) $old['discovered_host_id'];
            }
            containers_event($pdo, (int) $old['id'], 'gone', (string) $old['image']);
            $pdo->prepare('DELETE FROM host_containers WHERE id = ?')->execute([(int) $old['id']]);
            containers_forget_discovered($pdo, $hosts);
        }
    }
    $pdo->prepare('DELETE FROM host_container_events WHERE host_type = ? AND host_id = ? AND created_at < NOW() - INTERVAL 365 DAY')->execute([$hostType, $hostId]);
    containers_mark_known($pdo, $hostType, $hostId);
    containers_link_discovered($pdo);
    containers_cleanup_discovered($pdo, $hostType, $hostId);
    return count($seen);
}

/** Czy portal widział już listę kontenerów tego hosta (pierwszy raport nie zapisuje „nowy kontener” dla każdego). */
function containers_host_known(PDO $pdo, string $hostType, int $hostId): bool
{
    return setting_get('containers_seen_' . $hostType . '_' . $hostId, '') === '1';
}

function containers_mark_known(PDO $pdo, string $hostType, int $hostId): void
{
    static $done = [];
    if (!isset($done[$hostType . $hostId])) {
        $done[$hostType . $hostId] = true;
        setting_set('containers_seen_' . $hostType . '_' . $hostId, '1');
    }
}

function containers_incident(string $hostType, int $hostId, string $name, string $key, string $title, string $level, array $details, string $hostName, string $hostIp): void
{
    if (!function_exists('siem_incident_raise') || (SIEM_LEVELS[$level] ?? 0) < (SIEM_LEVELS[(string) setting_get('siem_min_level', 'medium')] ?? 2)) {
        return;
    }
    try {
        siem_incident_raise([
            'rule_id' => 'container-' . $key . '-' . substr(hash('sha1', $name), 0, 8), 'rule_name' => $title, 'level' => $level, 'log_type' => 'linux', 'host' => $hostName, 'ip' => $hostIp,
            'entity_type' => $hostType, 'entity_id' => $hostId, 'source' => '', 'sample' => ['container' => $name] + $details, 'at' => date('Y-m-d H:i:s'),
        ]);
    } catch (Throwable) {
        // incydent nie może zatrzymać importu raportu
    }
}

/**
 * Wykryte hosty z MAC-iem kontenera (macvlan/ipvlan - kontener ma własny adres w sieci): wiązanie z wierszem kontenera.
 * Adresy z sieci mostkowej Dockera nigdy nie pojawiają się w sieci, więc zgodny MAC jest pewny.
 */
function containers_link_discovered(PDO $pdo): void
{
    $rows = $pdo->query('SELECT id, networks FROM host_containers WHERE gone_at IS NULL AND source = "agent" AND networks LIKE "%:%"')->fetchAll();
    $byMac = [];
    foreach ($rows as $row) {
        foreach (json_decode((string) $row['networks'], true) ?: [] as $net) {
            if (($net['mac'] ?? '') !== '') {
                $byMac[$net['mac']] = (int) $row['id'];
            }
        }
    }
    if (!$byMac) {
        return;
    }
    $in = implode(',', array_fill(0, count($byMac), '?'));
    $stmt = $pdo->prepare('SELECT id, LOWER(mac) AS mac FROM discovered_hosts WHERE LOWER(mac) IN (' . $in . ')');
    $stmt->execute(array_keys($byMac));
    foreach ($stmt->fetchAll() as $host) {
        $pdo->prepare('UPDATE host_containers SET discovered_host_id = ? WHERE id = ? AND (discovered_host_id IS NULL OR discovered_host_id <> ?)')->execute([(int) $host['id'], $byMac[$host['mac']], (int) $host['id']]);
        $pdo->prepare('UPDATE discovered_hosts SET status = "known" WHERE id = ? AND status = "new"')->execute([(int) $host['id']]);
    }
}

/** Element ewidencji hosta agenta (VM albo serwer fizyczny). */
function containers_agent_element(int $vmId, int $physicalId): array
{
    return $vmId > 0 ? ['virtual_machines', $vmId] : ($physicalId > 0 ? ['physical_servers', $physicalId] : ['', 0]);
}

/* ====================== Odczyt ====================== */

function containers_of_host(string $hostType, int $hostId, bool $withGone = true): array
{
    $stmt = db()->prepare('SELECT * FROM host_containers WHERE host_type = ? AND host_id = ?' . ($withGone ? '' : ' AND gone_at IS NULL') . ' ORDER BY gone_at IS NOT NULL, COALESCE(project, ""), name');
    $stmt->execute([$hostType, $hostId]);
    return $stmt->fetchAll();
}

function containers_count(string $hostType, int $hostId): int
{
    try {
        $stmt = db()->prepare('SELECT COUNT(*) FROM host_containers WHERE host_type = ? AND host_id = ? AND gone_at IS NULL');
        $stmt->execute([$hostType, $hostId]);
        return (int) $stmt->fetchColumn();
    } catch (Throwable) {
        return 0;
    }
}

/**
 * Mapa „port hosta => kontener” dla hosta: porty opublikowane (docker-proxy / NAT) i porty procesów z cgroup kontenera
 * (kontenery w sieci hosta). Klucz: "tcp/3000".
 */
function containers_port_map(string $hostType, int $hostId): array
{
    $map = [];
    $byId = [];
    foreach (containers_of_host($hostType, $hostId, false) as $c) {
        $byId[$c['container_id']] = $c;
        foreach (json_decode((string) $c['ports'], true) ?: [] as $p) {
            if ((int) $p['host_port'] > 0) {
                $map[$p['proto'] . '/' . (int) $p['host_port']] = $c;
            }
        }
    }
    if ($byId && in_array($hostType, ['virtual_machines', 'physical_servers'], true)) {
        $col = $hostType === 'virtual_machines' ? 'virtual_machine_id' : 'physical_server_id';
        $stmt = db()->prepare('SELECT protocol, port, container_ref FROM discovered_ports WHERE ' . $col . ' = ? AND container_ref IS NOT NULL AND source = "agent"');
        $stmt->execute([$hostId]);
        foreach ($stmt->fetchAll() as $p) {
            if (isset($byId[$p['container_ref']]) && !isset($map[$p['protocol'] . '/' . (int) $p['port']])) {
                $map[$p['protocol'] . '/' . (int) $p['port']] = $byId[$p['container_ref']];
            }
        }
    }
    return $map;
}

/** Uwagi bezpieczeństwa kontenera: [[poziom, tekst], ...]. */
function containers_findings(array $c): array
{
    $out = [];
    foreach (json_decode((string) $c['ports'], true) ?: [] as $p) {
        $open = in_array($p['host_ip'], ['', '0.0.0.0', '::', '[::]'], true);
        if ((int) $p['host_port'] > 0 && $open && isset(CONTAINER_SENSITIVE_PORTS[(int) $p['port']])) {
            $out[] = ['warning', t('{service} na porcie {port} jest wystawiony na wszystkie adresy hosta – jeśli korzystają z niego tylko inne kontenery, opublikuj go na 127.0.0.1 albo wcale.', ['service' => CONTAINER_SENSITIVE_PORTS[(int) $p['port']], 'port' => (int) $p['host_port']])];
        }
    }
    if (!empty($c['privileged'])) {
        $out[] = ['danger', t('Kontener uprzywilejowany (--privileged) ma pełny dostęp do hosta.')];
    }
    foreach (json_decode((string) $c['mounts'], true) ?: [] as $m) {
        if (str_ends_with((string) $m['source'], 'docker.sock')) {
            $out[] = ['danger', t('Ma dostęp do gniazda Dockera hosta ({path}) – to w praktyce root na hoście.', ['path' => $m['source']])];
            break;
        }
    }
    if ((string) $c['network_mode'] === 'host') {
        $out[] = ['info', t('Działa w sieci hosta – jego porty są portami hosta.')];
    }
    if (!empty($c['oom'])) {
        $out[] = ['warning', t('Ostatnio zabity z braku pamięci (OOM).')];
    }
    return $out;
}

/** Aplikacja z ewidencji pasująca do kontenera (nazwa aplikacji w nazwie, usłudze albo obrazie). */
function containers_app_suggestion(array $c, array $apps): ?array
{
    $hay = mb_strtolower($c['name'] . ' ' . $c['service'] . ' ' . preg_replace('/[@:].*$/', '', (string) $c['image']));
    $best = null;
    foreach ($apps as $app) {
        $name = mb_strtolower(trim((string) $app['name']));
        if (mb_strlen($name) >= 3 && preg_match('/(^|[^a-z0-9])' . preg_quote($name, '/') . '([^a-z0-9]|$)/u', $hay) && (!$best || mb_strlen($name) > mb_strlen((string) $best['name']))) {
            $best = $app;
        }
    }
    return $best;
}

/** Nazwy kontenerów hosta agenta, których logi mają iść do SIEM (dla odpowiedzi trybu --security i skanu SSH). */
function containers_log_names(int $agentHostId): array
{
    try {
        $stmt = db()->prepare('SELECT name FROM host_containers WHERE agent_host_id = ? AND logs_wanted = 1 AND gone_at IS NULL ORDER BY name LIMIT 50');
        $stmt->execute([$agentHostId]);
        return array_values(array_filter($stmt->fetchAll(PDO::FETCH_COLUMN), fn ($n) => preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/', (string) $n)));
    } catch (Throwable) {
        return [];
    }
}

/** Linie logów kontenerów z agenta => dokumenty SIEM (jedna linia = jedno zdarzenie, poziom z treści). */
function containers_log_docs(array $byContainer): array
{
    $docs = [];
    foreach ($byContainer as $name => $lines) {
        foreach (array_slice($lines, -3000) as $line) {
            $line = mb_scrub(trim((string) $line));
            if ($line === '') {
                continue;
            }
            $at = null;
            if (preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z\s+(.*)$/s', $line, $m)) {
                $at = $m[1] . 'Z';
                $line = $m[3];
            }
            $level = preg_match('/\b(fatal|panic|critical|emerg)/i', $line) ? 'high' : (preg_match('/\b(error|err|exception|fail(ed|ure)?)\b/i', $line) ? 'medium' : 'low');
            $docs[] = ['@timestamp' => $at ?? gmdate('Y-m-d\TH:i:s\Z'), 'index_kind' => 'tools', 'event_tool' => 'docker', 'event_name' => 'container_log', 'container' => (string) $name,
                'tool_severity' => $level, 'message' => mb_substr($line, 0, 4000)];
        }
    }
    return $docs;
}

/* ====================== Widok ====================== */

/** Obraz bez skrótu sha256 (pełna nazwa zostaje w podpowiedzi). */
function containers_image_short(string $image): string
{
    return (string) preg_replace('/@sha256:[0-9a-f]+$/', '', $image);
}

function containers_state_badge(array $c): string
{
    if ($c['gone_at']) {
        return badge(t('usunięty'), 'secondary');
    }
    if ($c['source'] === 'manual') {
        return badge(t('przypisany ręcznie'), 'light');
    }
    $state = (string) $c['state'];
    $html = badge(td($state ?: '?'), match ($state) { 'running' => 'success', 'restarting' => 'warning', 'exited', 'dead' => 'danger', default => 'secondary' });
    if ($c['health'] && in_array($state, ['running', 'restarting'], true)) {
        $html .= ' ' . badge(td((string) $c['health']), match ((string) $c['health']) { 'healthy' => 'success', 'unhealthy' => 'danger', default => 'warning' });
    }
    return $html;
}

function containers_ports_text(array $c): string
{
    $parts = [];
    foreach (json_decode((string) $c['ports'], true) ?: [] as $p) {
        if ((int) $p['host_port'] > 0) {
            $open = in_array($p['host_ip'], ['', '0.0.0.0', '::', '[::]'], true);
            $parts[] = '<span class="text-nowrap' . ($open && isset(CONTAINER_SENSITIVE_PORTS[(int) $p['port']]) ? ' text-warning' : '') . '">' . e(($open ? '' : $p['host_ip'] . ':') . $p['host_port']) . ' → ' . (int) $p['port'] . '/' . e($p['proto']) . '</span>';
        }
    }
    $inner = count(array_filter(json_decode((string) $c['ports'], true) ?: [], fn ($p) => (int) $p['host_port'] === 0));
    if ($inner) {
        $parts[] = '<span class="text-muted small">' . te('{n} tylko w sieci Dockera', ['n' => $inner]) . '</span>';
    }
    return implode('<br>', $parts);
}

/** Zakładka „Kontenery” hosta (VM, serwer, urządzenie sieciowe, wirtualizator). */
function containers_render_tab(string $hostType, int $hostId): string
{
    $rows = containers_of_host($hostType, $hostId);
    $pdo = db();
    $evStmt = $pdo->prepare('SELECT * FROM host_container_events WHERE host_type = ? AND host_id = ? ORDER BY id DESC LIMIT 60');
    $evStmt->execute([$hostType, $hostId]);
    $events = $evStmt->fetchAll();
    if (!$rows && !$events) {
        return '';
    }
    $canEdit = user_can('edit', $hostType, $hostId);
    $apps = $pdo->query('SELECT id, name FROM applications ORDER BY name')->fetchAll();
    $appNames = array_column($apps, 'name', 'id');
    $csrf = sysmon_csrf();
    $siem = logs_syslog_config() !== null;
    $agentLogs = (bool) array_filter($rows, fn ($r) => $r['source'] === 'agent');
    $groups = [];
    foreach ($rows as $r) {
        $groups[(string) ($r['project'] ?? '')][] = $r;
    }
    $engine = '';
    foreach ($rows as $r) {
        if ($r['engine_version']) {
            $engine = (string) $r['engine_version'];
            break;
        }
    }
    $eventLabels = ['new' => t('nowy'), 'recreated' => t('odtworzony'), 'gone' => t('usunięty'), 'back' => t('wrócił'), 'image' => t('zmiana obrazu'), 'state' => t('zmiana stanu'), 'restarts' => t('restarty'), 'manual' => t('przypisany ręcznie')];
    ob_start();
    ?>
    <p class="small text-muted mb-2"><?= te('Kontenery działające na tym hoście – z raportu agenta albo skanu SSH, a te z własnym adresem w sieci także z wykrytych hostów.') ?><?= $engine !== '' ? ' Docker ' . e($engine) . '.' : '' ?></p>
    <form method="post" action="index.php?page=containers">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="save">
        <input type="hidden" name="host_type" value="<?= e($hostType) ?>"><input type="hidden" name="host_id" value="<?= $hostId ?>">
        <div class="table-responsive"><table class="table table-sm mb-2">
            <thead><tr><th><?= te('Kontener') ?></th><th><?= te('Obraz') ?></th><th><?= te('Stan') ?></th><th><?= te('Restarty') ?></th><th><?= te('Porty hosta') ?></th><th><?= te('Sieci') ?></th><th><?= te('CPU / RAM') ?></th><th><?= te('Aplikacja') ?></th><?php if ($agentLogs): ?><th title="<?= te('Nowe linie logów kontenera trafiają do SIEM co minutę (tryb bezpieczeństwa agenta) albo przy każdym skanie SSH.') ?>"><?= te('Logi do SIEM') ?></th><?php endif; ?></tr></thead>
            <?php foreach ($groups as $project => $list): ?>
            <tbody>
                <tr class="table-light"><td colspan="<?= $agentLogs ? 9 : 8 ?>" class="small font-weight-bold"><i class="fas fa-layer-group mr-1 text-muted"></i><?= $project !== '' ? te('Projekt compose') . ': ' . e($project) : te('Bez projektu compose') ?> <span class="text-muted font-weight-normal">(<?= count($list) ?>)</span></td></tr>
                <?php foreach ($list as $c): $findings = containers_findings($c); $suggest = !$c['application_id'] ? containers_app_suggestion($c, $apps) : null; ?>
                <tr class="<?= $c['gone_at'] ? 'text-muted' : '' ?>">
                    <td class="text-wrap"><strong><?= e($c['name']) ?></strong><?= $c['service'] && $c['service'] !== $c['name'] ? '<div class="small text-muted">' . te('usługa') . ': ' . e($c['service']) . '</div>' : '' ?>
                        <?= $c['discovered_host_id'] ? '<div class="small"><a href="index.php?page=discovery&status=all&host=' . (int) $c['discovered_host_id'] . '#host-form"><i class="fas fa-search-plus mr-1"></i>' . te('wykryty host') . '</a></div>' : '' ?>
                        <?php foreach ($findings as [$level, $text]): ?><div class="small text-<?= e($level) ?>"><i class="fas fa-exclamation-triangle mr-1"></i><?= e($text) ?></div><?php endforeach; ?>
                        <?= $c['notes'] ? '<div class="small text-muted">' . e($c['notes']) . '</div>' : '' ?></td>
                    <td class="text-wrap small" title="<?= e((string) $c['image']) ?>"><?= e(containers_image_short((string) $c['image'])) ?><?= $c['image_version'] ? '<div class="text-muted">' . te('wersja') . ' ' . e($c['image_version']) . '</div>' : '' ?></td>
                    <td class="text-nowrap"><?= containers_state_badge($c) ?><?= $c['started_ct'] && !$c['gone_at'] && $c['state'] === 'running' ? '<div class="small text-muted">' . te('od') . ' ' . e(substr((string) $c['started_ct'], 0, 16)) . '</div>' : '' ?><?= $c['gone_at'] ? '<div class="small">' . e(substr((string) $c['gone_at'], 0, 16)) . '</div>' : '' ?></td>
                    <td><?= $c['restarts'] !== null ? (int) $c['restarts'] : '' ?><?= $c['restart_policy'] && $c['restart_policy'] !== 'no' ? '<div class="small text-muted">' . e($c['restart_policy']) . '</div>' : '' ?></td>
                    <td class="small"><?= containers_ports_text($c) ?></td>
                    <td class="small text-wrap"><?php foreach (json_decode((string) $c['networks'], true) ?: [] as $n): ?><div><?= e($n['name']) ?><?= $n['ip'] ? ': ' . e($n['ip']) : '' ?><?= $n['mac'] ? ' <code class="small">' . e($n['mac']) . '</code>' : '' ?></div><?php endforeach; ?><?= !$c['networks'] || $c['networks'] === '[]' ? e((string) $c['network_mode']) : '' ?></td>
                    <td class="small text-nowrap"><?= $c['cpu_percent'] !== null && !$c['gone_at'] ? e(rtrim(rtrim((string) $c['cpu_percent'], '0'), '.')) . ' %' : '' ?><?= $c['mem_text'] && !$c['gone_at'] ? '<div class="text-muted">' . e(explode(' / ', (string) $c['mem_text'])[0]) . '</div>' : '' ?></td>
                    <td class="small" style="min-width: 170px">
                        <?php if ($canEdit): ?>
                            <select class="form-control form-control-sm" name="app[<?= (int) $c['id'] ?>]" aria-label="<?= te('Aplikacja') ?>">
                                <option value="0">–</option>
                                <?php foreach ($apps as $a): ?><option value="<?= (int) $a['id'] ?>"<?= (int) $c['application_id'] === (int) $a['id'] ? ' selected' : '' ?>><?= e($a['name']) ?></option><?php endforeach; ?>
                            </select>
                            <?php if ($suggest): ?><div class="text-info mt-1"><i class="fas fa-lightbulb mr-1"></i><?= te('pasuje') ?>: <?= e($suggest['name']) ?> <button class="btn btn-xs btn-default ml-1" name="suggest" value="<?= (int) $c['id'] ?>:<?= (int) $suggest['id'] ?>"><?= te('powiąż') ?></button></div><?php endif; ?>
                        <?php else: ?>
                            <?= $c['application_id'] && isset($appNames[$c['application_id']]) ? entity_link('applications', (int) $c['application_id']) : '' ?>
                        <?php endif; ?>
                    </td>
                    <?php if ($agentLogs): ?><td class="text-center"><?php if ($c['source'] === 'agent' && !$c['gone_at']): ?><input type="checkbox" name="logs[<?= (int) $c['id'] ?>]" value="1"<?= $c['logs_wanted'] ? ' checked' : '' ?><?= $canEdit ? '' : ' disabled' ?> aria-label="<?= te('Logi do SIEM') ?> <?= e($c['name']) ?>"><?php endif; ?></td><?php endif; ?>
                </tr>
                <?php endforeach; ?>
            </tbody>
            <?php endforeach; ?>
        </table></div>
        <?php if ($canEdit): ?>
            <button class="btn btn-sm btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
            <?php if ($agentLogs): ?><span class="small text-muted ml-2"><?= $siem ? te('Logi zaznaczonych kontenerów zbiera tryb bezpieczeństwa agenta (sysmon-agent.sh --security-install) albo skan SSH z rootem; pierwsza wysyłka zaczyna od bieżącej chwili.') : te('Najpierw skonfiguruj SIEM (Ustawienia → SIEM) – bez niego logi nie mają dokąd iść.') ?></span><?php endif; ?>
        <?php endif; ?>
    </form>
    <?php if ($events): ?>
        <h6 class="mt-4"><?= te('Historia kontenerów') ?></h6>
        <div class="table-responsive"><table class="table table-sm table-striped mb-0">
            <tbody>
            <?php foreach ($events as $ev): ?>
                <tr><td class="small text-muted text-nowrap"><?= e(substr((string) $ev['created_at'], 0, 16)) ?></td><td><?= e($ev['name']) ?></td><td><?= badge($eventLabels[$ev['event']] ?? $ev['event'], in_array($ev['event'], ['gone', 'restarts'], true) ? 'warning' : 'light') ?></td><td class="small text-wrap"><?= e(td((string) $ev['detail'])) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Wykryte hosty jako kontenery ====================== */

/**
 * Rozpoznanie wykrytych hostów jako kontenerów, od najpewniejszego:
 *  'manual' / 'mac' - wiersz powiązany (ręcznie albo po MAC z raportu agenta) albo MAC jednej z sieci obecnego kontenera,
 *  'ip'     - adres IP obecnego kontenera w sieci Dockera (MAC inny: kontener odtworzony, w ARP został stary adres),
 *  'subnet' - adres w podsieci /24, w której jakiś host ma kontenery, a żaden wykryty host nie jest elementem ewidencji
 *             (sieć wewnętrzna Dockera, nie LAN z macvlan).
 * Zwraca [id wykrytego hosta => ['how', 'row' (wiersz kontenera albo null), 'host_type', 'host_id', 'network']].
 */
function containers_lookup_discovered(array $hosts): array
{
    if (!$hosts) {
        return [];
    }
    try {
        $rows = db()->query('SELECT * FROM host_containers WHERE gone_at IS NULL ORDER BY source = "manual" DESC, id')->fetchAll();
    } catch (Throwable) {
        return [];
    }
    $byLink = $byMac = $byIp = $bySubnet = [];
    foreach ($rows as $row) {
        if ($row['discovered_host_id'] !== null) {
            $byLink[(int) $row['discovered_host_id']] ??= $row;
        }
        foreach (json_decode((string) $row['networks'], true) ?: [] as $net) {
            $mac = strtolower((string) ($net['mac'] ?? ''));
            $ip = (string) ($net['ip'] ?? '');
            if ($mac !== '') {
                $byMac[$mac] ??= [$row, (string) ($net['name'] ?? '')];
            }
            if ($row['source'] === 'agent' && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $byIp[$ip][$row['host_type'] . ':' . $row['host_id']] = [$row, (string) ($net['name'] ?? '')];
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {
                    $bySubnet[preg_replace('/\.\d+$/', '', $ip)][$row['host_type'] . ':' . $row['host_id']] = [$row, (string) ($net['name'] ?? '')];
                }
            }
        }
    }
    // Podsieć z elementem ewidencji (router, serwer, VM) to zwykły LAN, a nie sieć wewnętrzna Dockera.
    if ($bySubnet) {
        foreach (db()->query('SELECT DISTINCT SUBSTRING_INDEX(ip, ".", 3) FROM discovered_hosts WHERE entity_type IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN) as $lan) {
            unset($bySubnet[$lan]);
        }
    }
    $out = [];
    foreach ($hosts as $host) {
        $id = (int) $host['id'];
        if (!empty($host['entity_type'])) {
            continue;
        }
        $mac = strtolower((string) $host['mac']);
        $ip = (string) $host['ip'];
        $subnet = preg_replace('/\.\d+$/', '', $ip);
        if (isset($byLink[$id])) {
            $out[$id] = ['how' => $byLink[$id]['source'] === 'manual' ? 'manual' : 'mac', 'row' => $byLink[$id], 'network' => ''];
        } elseif ($mac !== '' && isset($byMac[$mac])) {
            $out[$id] = ['how' => 'mac', 'row' => $byMac[$mac][0], 'network' => $byMac[$mac][1]];
        } elseif (isset($byIp[$ip]) && count($byIp[$ip]) === 1) {
            $hit = reset($byIp[$ip]);
            $out[$id] = ['how' => 'ip', 'row' => $hit[0], 'network' => $hit[1]];
        } elseif (isset($bySubnet[$subnet]) && count($bySubnet[$subnet]) === 1) {
            $hit = reset($bySubnet[$subnet]);
            $out[$id] = ['how' => 'subnet', 'row' => null, 'network' => $hit[1], 'host_type' => $hit[0]['host_type'], 'host_id' => (int) $hit[0]['host_id']];
            continue;
        } else {
            continue;
        }
        $out[$id]['host_type'] = $out[$id]['row']['host_type'];
        $out[$id]['host_id'] = (int) $out[$id]['row']['host_id'];
    }
    return $out;
}

/** Krótki opis rozpoznania do listy wykrytych hostów (HTML). */
function containers_lookup_html(?array $hit): string
{
    if (!$hit) {
        return '';
    }
    $host = entity_link($hit['host_type'], (int) $hit['host_id']);
    if ($hit['how'] === 'manual' || $hit['how'] === 'mac') {
        return '<div class="small text-nowrap"><i class="fab fa-docker mr-1 text-info"></i>' . e((string) $hit['row']['name']) . ' · ' . $host . '</div>';
    }
    $title = $hit['how'] === 'ip'
        ? t('Ten adres ma teraz kontener {name}, ale MAC się różni – kontener został odtworzony albo adres przejął inny kontener.', ['name' => (string) $hit['row']['name']])
        : t('Adres w sieci Dockera {network} na tym hoście – kontenera o tym adresie już nie ma albo nie zgłosił go agent.', ['network' => $hit['network']]);
    return '<div class="small text-info" title="' . e($title) . '"><i class="fab fa-docker mr-1"></i>' . te('prawdopodobnie kontener na') . ' ' . $host . '</div>';
}

/** Wiersz kontenera powiązany z wykrytym hostem (ręcznie albo po MAC). */
function containers_for_discovered(int $discoveredHostId): ?array
{
    try {
        $stmt = db()->prepare('SELECT * FROM host_containers WHERE discovered_host_id = ? ORDER BY gone_at IS NOT NULL, id DESC LIMIT 1');
        $stmt->execute([$discoveredHostId]);
        return $stmt->fetch() ?: null;
    } catch (Throwable) {
        return null;
    }
}

/**
 * Wskazówka z adresu MAC: 02:42:… nadaje Docker (starsze wersje), inne adresy lokalnie administrowane mają kontenery,
 * maszyny wirtualne, ale też telefony z losowym MAC - dlatego to tylko podpowiedź.
 */
function containers_mac_hint(string $mac): string
{
    $mac = strtolower(trim($mac));
    if (!preg_match('/^([0-9a-f]{2})[:-]/', $mac, $m)) {
        return '';
    }
    if (str_starts_with(str_replace('-', ':', $mac), '02:42:')) {
        return 'docker';
    }
    return (hexdec($m[1]) & 0x02) ? 'local' : '';
}

/**
 * Host, na którym prawdopodobnie działa kontener bez agenta: urządzenie sieciowe widzi MAC kontenera na tym samym porcie
 * co MAC znanego hosta (serwera, VM, wirtualizatora). Zwraca [typ, id, opis] albo null.
 */
function containers_host_from_switch(string $mac): ?array
{
    $mac = strtolower($mac);
    if ($mac === '') {
        return null;
    }
    try {
        $pdo = db();
        $stmt = $pdo->prepare('SELECT network_device_id, interface_name FROM l2_links WHERE LOWER(peer_mac) = ? AND kind = "port" AND interface_name <> "" LIMIT 5');
        $stmt->execute([$mac]);
        foreach ($stmt->fetchAll() as $port) {
            $peers = $pdo->prepare('SELECT peer_type, peer_id FROM l2_links WHERE network_device_id = ? AND interface_name = ? AND kind = "port" AND LOWER(peer_mac) <> ? AND peer_type IN ("virtual_machines", "physical_servers", "hypervisors") AND peer_id IS NOT NULL GROUP BY peer_type, peer_id');
            $peers->execute([(int) $port['network_device_id'], $port['interface_name'], $mac]);
            $list = $peers->fetchAll();
            if (count($list) === 1) {
                $stmt2 = $pdo->prepare('SELECT name FROM network_devices WHERE id = ?');
                $stmt2->execute([(int) $port['network_device_id']]);
                return [(string) $list[0]['peer_type'], (int) $list[0]['peer_id'], t('ten sam port {port} na {device}', ['port' => $port['interface_name'], 'device' => (string) $stmt2->fetchColumn()])];
            }
        }
    } catch (Throwable) {
    }
    return null;
}

/** Ręczne przypisanie wykrytego hosta jako kontenera na wskazanym hoście. */
function containers_assign_discovered(PDO $pdo, array $host, string $hostType, int $hostId, string $name): int
{
    if (!in_array($hostType, CONTAINER_HOST_TYPES, true) || $hostId <= 0) {
        throw new RuntimeException(t('Wybierz host, na którym działa kontener.'));
    }
    $def = entity_definition($hostType);
    $stmt = $pdo->prepare('SELECT id FROM ' . $def['table'] . ' WHERE id = ?');
    $stmt->execute([$hostId]);
    if (!$stmt->fetchColumn()) {
        throw new RuntimeException(t('Wybranego hosta już nie ma w ewidencji.'));
    }
    $name = mb_substr(trim($name) ?: ((string) $host['hostname'] ?: (string) $host['ip']), 0, 190);
    $cid = 'dh' . (int) $host['id'];
    $networks = json_encode([['name' => 'LAN', 'ip' => (string) $host['ip'], 'mac' => strtolower((string) $host['mac'])]], JSON_UNESCAPED_SLASHES);
    $pdo->prepare('DELETE FROM host_containers WHERE source = "manual" AND discovered_host_id = ?')->execute([(int) $host['id']]);
    $pdo->prepare('INSERT INTO host_containers (host_type, host_id, source, container_id, name, state, networks, ports, discovered_host_id, first_seen_at, last_seen_at) VALUES (?, ?, "manual", ?, ?, NULL, ?, "[]", ?, NOW(), NOW())')
        ->execute([$hostType, $hostId, $cid, $name, $networks, (int) $host['id']]);
    $rowId = (int) $pdo->lastInsertId();
    containers_event($pdo, $rowId, 'manual', (string) $host['ip']);
    $pdo->prepare('UPDATE discovered_hosts SET status = "known" WHERE id = ?')->execute([(int) $host['id']]);
    return $rowId;
}

/** Hosty, na których może działać kontener (do listy wyboru): VM, serwery, urządzenia sieciowe, wirtualizatory. */
function containers_host_choices(): array
{
    $pdo = db();
    $out = [];
    foreach (['virtual_machines' => ['name', 'ip_address'], 'physical_servers' => ['hostname', 'management_ip'], 'network_devices' => ['name', 'management_ip'], 'hypervisors' => ['name', 'management_ip']] as $type => [$label, $ip]) {
        foreach ($pdo->query('SELECT id, ' . $label . ' AS label, ' . $ip . ' AS ip FROM ' . $type . ' ORDER BY ' . $label . ' LIMIT 2000')->fetchAll() as $row) {
            if (user_can('edit', $type, (int) $row['id'])) {
                $out[t(entity_definition($type)['title'] ?? $type)][$type . ':' . (int) $row['id']] = trim($row['label'] . ($row['ip'] ? ' (' . $row['ip'] . ')' : ''));
            }
        }
    }
    return $out;
}

/** Karta wykrytego hosta: sekcja „Kontener” - powiązanie, podpowiedzi i ręczne przypisanie. */
function containers_discovered_html(array $host, bool $canManage): string
{
    $row = containers_for_discovered((int) $host['id']);
    $hit = containers_lookup_discovered([$host])[(int) $host['id']] ?? null;
    if (!$row && $hit && $hit['how'] === 'mac') {
        $row = $hit['row'];
    }
    $guess = !$row && $hit && in_array($hit['how'], ['ip', 'subnet'], true) ? $hit : null;
    $hint = containers_mac_hint((string) $host['mac']);
    $switch = !$row && !$guess && $hint !== '' ? containers_host_from_switch((string) $host['mac']) : null;
    if ($guess) {
        $switch = [$guess['host_type'], $guess['host_id'], $guess['how'] === 'ip'
            ? t('ten adres ma teraz kontener {name} (inny MAC – kontener odtworzony)', ['name' => (string) $guess['row']['name']])
            : t('adres w sieci Dockera {network} na tym hoście', ['network' => $guess['network']])];
    }
    if (!$row && !$guess && $hint === '' && !$canManage) {
        return '';
    }
    ob_start();
    ?>
    <div class="border rounded p-2 mb-3" id="host-container">
        <h6 class="mb-2"><i class="fab fa-docker mr-1 text-muted"></i><?= te('Kontener') ?></h6>
        <?php if ($row): ?>
            <p class="mb-1"><?= te('To kontener {name} na hoście', ['name' => $row['name']]) ?> <?= entity_link($row['host_type'], (int) $row['host_id']) ?>
                <span class="text-muted small">(<?= $row['source'] === 'agent' ? te('rozpoznany po adresie MAC z raportu agenta') : te('przypisany ręcznie') ?>)</span></p>
        <?php elseif ($guess): ?>
            <p class="mb-1 text-info"><i class="fas fa-lightbulb mr-1"></i><?= te('To prawie na pewno kontener – zapisz go poniżej jako kontener na podpowiedzianym hoście.') ?></p>
        <?php elseif ($hint === 'docker'): ?>
            <p class="mb-1 text-info"><i class="fas fa-lightbulb mr-1"></i><?= te('Adres MAC zaczyna się od 02:42 – taki nadaje Docker. To prawie na pewno kontener z własnym adresem w sieci (macvlan).') ?></p>
        <?php elseif ($hint === 'local'): ?>
            <p class="mb-1 text-muted small"><i class="fas fa-info-circle mr-1"></i><?= te('Adres MAC jest lokalnie administrowany – mają takie kontenery i maszyny wirtualne, ale też telefony z losowym MAC.') ?></p>
        <?php endif; ?>
        <?php if ($switch): ?>
            <p class="mb-1 text-info small"><i class="fas fa-network-wired mr-1"></i><?= te('Prawdopodobnie działa na') ?> <?= entity_link($switch[0], $switch[1]) ?> – <?= e($switch[2]) ?>.</p>
        <?php endif; ?>
        <?php if ($canManage): ?>
            <form method="post" action="index.php?page=containers" class="form-inline mt-2">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <input type="hidden" name="action" value="<?= $row && $row['source'] === 'manual' ? 'reassign' : 'assign' ?>">
                <input type="hidden" name="discovered_host_id" value="<?= (int) $host['id'] ?>">
                <label class="mr-2 small" for="ct-host"><?= $row ? te('Przenieś na host') : te('Przypisz jako kontener na hoście') ?></label>
                <select class="form-control form-control-sm mr-2" name="host" id="ct-host" required style="max-width: 320px">
                    <option value="">- <?= te('wybierz') ?> -</option>
                    <?php foreach (containers_host_choices() as $group => $options): ?>
                        <optgroup label="<?= e($group) ?>">
                        <?php foreach ($options as $key => $label): ?><option value="<?= e($key) ?>"<?= ($switch && $key === $switch[0] . ':' . $switch[1]) || ($row && $key === $row['host_type'] . ':' . $row['host_id']) ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                        </optgroup>
                    <?php endforeach; ?>
                </select>
                <input class="form-control form-control-sm mr-2" name="name" maxlength="190" value="<?= e($row['name'] ?? ($guess['row']['name'] ?? ($host['hostname'] ?: ''))) ?>" placeholder="<?= te('nazwa kontenera') ?>" aria-label="<?= te('nazwa kontenera') ?>">
                <button class="btn btn-sm btn-default"><i class="fab fa-docker mr-1"></i><?= te('Zapisz') ?></button>
                <?php if ($row && $row['source'] === 'manual'): ?><button class="btn btn-sm btn-link text-danger" name="action" value="unassign"><?= te('Odepnij') ?></button><?php endif; ?>
            </form>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}
