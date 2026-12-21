<?php

/**
 * Sieć wykrytego hosta. Ten sam adres IP w dwóch sieciach to dwa różne hosty, więc host to para (sieć, adres).
 *
 * Wartości kolumny `net`:
 *  - ''          sieć portalu: hosty widziane z urządzeń, które skanuje portal,
 *  - 'agent:ID'  sieć za agentem relay (można ją połączyć z siecią portalu albo innego agenta: relay_agents.net_shared),
 *  - 'probe:N'   sieć za sondą,
 *  - 'target:N'  segment za jednym urządzeniem, gdy inne urządzenie w tej samej sieci stale widzi pod tym adresem inny MAC.
 *
 * Hosty z różnych sieci są tym samym hostem tylko wtedy, gdy mają ten sam adres IP i ten sam adres MAC.
 */

function migrate_host_nets(PDO $pdo): void
{
    static $done = false;
    if ($done) {
        return;
    }
    $done = true;
    $have = [];
    foreach ($pdo->query("SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
        AND TABLE_NAME IN ('discovered_hosts', 'discovered_host_aliases', 'discovered_host_observations', 'relay_agents')") as $row) {
        $have[$row['TABLE_NAME']][$row['COLUMN_NAME']] = true;
    }
    $run = function (string $sql) use ($pdo): void {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // równoległe żądanie zrobiło to samo
        }
    };
    if (!isset($have['relay_agents']['net_shared'])) {
        $run("ALTER TABLE relay_agents ADD COLUMN net_shared VARCHAR(80) NULL COMMENT 'NULL = osobna sieć, pusty = sieć portalu, agent:ID = sieć innego agenta'");
    }
    if (!isset($have['discovered_host_observations']['mac'])) {
        $run('ALTER TABLE discovered_host_observations ADD COLUMN mac VARCHAR(20) NULL, ADD COLUMN mac_at DATETIME NULL');
        $run('ALTER TABLE scan_targets ADD INDEX idx_scan_targets_linked (linked_type, linked_id)');
    }
    if (!isset($have['discovered_host_aliases']['net'])) {
        $run("ALTER TABLE discovered_host_aliases ADD COLUMN net VARCHAR(80) NOT NULL DEFAULT '' AFTER ip, DROP INDEX uq_host_alias_ip, ADD UNIQUE KEY uq_host_alias_net_ip (net, ip)");
    }
    if (!isset($have['discovered_hosts']['net'])) {
        $run("ALTER TABLE discovered_hosts ADD COLUMN net VARCHAR(80) NOT NULL DEFAULT '' AFTER ip, DROP INDEX uq_discovered_hosts_ip,
            ADD UNIQUE KEY uq_discovered_hosts_net_ip (net, ip), ADD INDEX idx_discovered_hosts_ip (ip)");
        // Hosty widziane dotąd tylko przez jednego agenta należą do jego sieci. Wspólne wpisy rozdzieli najbliższy skan agenta.
        $run("UPDATE discovered_hosts h JOIN (SELECT discovered_host_id AS id, MIN(source_label) AS label FROM discovered_host_observations
            GROUP BY discovered_host_id HAVING COUNT(*) = 1 AND MIN(source_label) LIKE 'agent %') o ON o.id = h.id
            SET h.net = CONCAT('agent:', SUBSTRING(o.label, 7))");
    }
}

/** Sieć, do której trafiają hosty agenta (z uwzględnieniem ustawienia „wspólna z”). */
function host_net_for_agent(string $agentId): string
{
    static $shared = null;
    $shared ??= array_column(db()->query('SELECT agent_id, net_shared FROM relay_agents WHERE net_shared IS NOT NULL')->fetchAll(PDO::FETCH_ASSOC), 'net_shared', 'agent_id');
    for ($i = 0; $i < 5 && isset($shared[$agentId]); $i++) {
        if (!str_starts_with((string) $shared[$agentId], 'agent:')) {
            return '';
        }
        $agentId = substr((string) $shared[$agentId], 6);
    }
    return 'agent:' . $agentId;
}

/** Sieć celu skanu: portal, agent relay albo sonda. */
function host_net_for_probe(?int $probeId): string
{
    static $agents = [];
    if (!$probeId) {
        return '';
    }
    if (!array_key_exists($probeId, $agents)) {
        $stmt = db()->prepare('SELECT relay_agent_id FROM scan_probes WHERE id = ?');
        $stmt->execute([$probeId]);
        $agents[$probeId] = (string) $stmt->fetchColumn();
    }
    return $agents[$probeId] !== '' ? host_net_for_agent($agents[$probeId]) : 'probe:' . $probeId;
}

function host_net_for_target_id(?int $targetId): string
{
    if (!$targetId) {
        return '';
    }
    $stmt = db()->prepare('SELECT probe_id FROM scan_targets WHERE id = ?');
    $stmt->execute([$targetId]);
    return host_net_for_probe((int) $stmt->fetchColumn());
}

/** Opis sieci dla użytkownika; dla sieci portalu pusty. */
function host_net_label(string $net): string
{
    static $names = [];
    if ($net === '') {
        return '';
    }
    [$kind, $id] = array_pad(explode(':', $net, 2), 2, '');
    if ($kind === 'agent') {
        return t('sieć agenta') . ' ' . relay_agent_label($id);
    }
    if (!isset($names[$net])) {
        $stmt = db()->prepare($kind === 'probe' ? 'SELECT name FROM scan_probes WHERE id = ?' : 'SELECT name FROM scan_targets WHERE id = ?');
        $stmt->execute([(int) $id]);
        $names[$net] = ($kind === 'probe' ? t('sieć sondy') . ' ' : t('sieć za') . ' ') . ((string) $stmt->fetchColumn() ?: '#' . $id);
    }
    return $names[$net];
}

function host_net_badge(string $net): string
{
    return $net === '' ? '' : '<span class="badge badge-light border font-weight-normal" title="' . te('Osobna sieć - taki sam adres w innej sieci to inny host') . '">' . e(host_net_label($net)) . '</span>';
}

/**
 * Wiersz hosta dla adresu widzianego w danej sieci.
 * Zwraca ['row' => wiersz|null, 'net' => sieć dla nowego wpisu, 'alias' => id hosta, którego to adres dodatkowy | null].
 * $label to punkt widzenia (nazwa celu skanu albo „agent ID”), $mac - '' gdy nieznany lub nieprzydatny do rozpoznania.
 */
function host_net_resolve(PDO $pdo, string $ip, string $mac, string $net, string $label, ?int $targetId = null): array
{
    $stmt = $pdo->prepare('SELECT * FROM discovered_hosts WHERE ip = ?');
    $stmt->execute([$ip]);
    $rows = array_column($stmt->fetchAll(), null, 'net');
    $mac = discovery_mac_usable($mac) ? strtolower($mac) : '';
    if ($mac !== '') {
        // Najpierw własna sieć, potem pozostałe.
        foreach (array_merge([$rows[$net] ?? null], array_values($rows)) as $row) {
            if ($row && strtolower((string) $row['mac']) === $mac) {
                return ['row' => $row, 'net' => (string) $row['net'], 'alias' => null];
            }
        }
    }
    if ($targetId) {
        $own = 'target:' . $targetId;
        if (isset($rows[$own])) {
            return ['row' => $rows[$own], 'net' => $own, 'alias' => null];
        }
        // Użytkownik scalił rozdzielone wpisy (np. most WiFi podmienia MAC) - nie rozdzielamy ponownie.
        if ($main = hostmerge_main_for_ip($ip, $own)) {
            return ['row' => $main, 'net' => (string) $main['net'], 'alias' => null];
        }
        if ($mac !== '' && isset($rows[$net]) && host_net_conflict($pdo, (int) $rows[$net]['id'], $label, $mac)) {
            return ['row' => null, 'net' => $own, 'alias' => null];
        }
    }
    if (isset($rows[$net])) {
        return ['row' => $rows[$net], 'net' => $net, 'alias' => null];
    }
    $main = hostmerge_main_for_ip($ip, $net);
    if ($main) {
        return (string) $main['ip'] === $ip
            ? ['row' => $main, 'net' => (string) $main['net'], 'alias' => null]
            : ['row' => null, 'net' => $net, 'alias' => (int) $main['id']];
    }
    return ['row' => null, 'net' => $net, 'alias' => null];
}

/**
 * Dwa urządzenia na zmianę widzą pod tym adresem dwa różne adresy MAC: są to dwa hosty w dwóch segmentach.
 * Jednorazowa różnica nie wystarcza - to zwykle adres z DHCP przydzielony innemu urządzeniu.
 */
function host_net_conflict(PDO $pdo, int $hostId, string $label, string $mac): bool
{
    $stmt = $pdo->prepare('SELECT source_label, mac, mac_at FROM discovered_host_observations WHERE discovered_host_id = ? AND mac IS NOT NULL');
    $stmt->execute([$hostId]);
    $seen = array_column($stmt->fetchAll(PDO::FETCH_ASSOC), null, 'source_label');
    $mine = $seen[$label] ?? null;
    if (!$mine || $mine['mac'] !== $mac) {
        return false;
    }
    foreach ($seen as $from => $other) {
        if ((string) $from !== $label && $other['mac'] !== $mac && $other['mac_at'] > $mine['mac_at']) {
            return true;
        }
    }
    return false;
}

/** Zapamiętuje MAC widziany z tego miejsca i zabiera ten punkt widzenia z wpisów tego samego adresu w innych sieciach. */
function host_net_seen(PDO $pdo, int $hostId, string $ip, string $label, string $mac, string $now): void
{
    if (discovery_mac_usable($mac)) {
        $pdo->prepare('UPDATE discovered_host_observations SET mac = ?, mac_at = ? WHERE discovered_host_id = ? AND source_label = ?')
            ->execute([strtolower($mac), $now, $hostId, $label]);
    }
    $stmt = $pdo->prepare('DELETE o FROM discovered_host_observations o JOIN discovered_hosts h ON h.id = o.discovered_host_id WHERE h.ip = ? AND h.id <> ? AND o.source_label = ?');
    $stmt->execute([$ip, $hostId, $label]);
    if ($stmt->rowCount() > 0) {
        $pdo->prepare('UPDATE discovered_ports p JOIN discovered_hosts h ON h.id = ? SET p.discovered_host_id = h.id,
                p.virtual_machine_id = IF(h.entity_type = "virtual_machines", h.entity_id, NULL), p.physical_server_id = IF(h.entity_type = "physical_servers", h.entity_id, NULL),
                p.hypervisor_id = IF(h.entity_type = "hypervisors", h.entity_id, NULL), p.network_device_id = IF(h.entity_type = "network_devices", h.entity_id, NULL)
            WHERE p.source = "scan" AND p.ip_address = ? AND p.seen_from = ?')->execute([$hostId, $ip, $label]);
    }
}

/* ====================== Elementy ewidencji ====================== */

/**
 * Sieci, z których znamy element ewidencji: z celów skanu i powiązanych wykrytych hostów. Pusta lista = nie wiadomo
 * (np. wpisany ręcznie). Maszyna wirtualna bez własnego skanu jest w sieci swojego wirtualizatora.
 */
function host_net_of_element(PDO $pdo, string $type, int $id): array
{
    $nets = [];
    $targets = $pdo->prepare('SELECT DISTINCT probe_id FROM scan_targets WHERE linked_type = ? AND linked_id = ?');
    $hosts = $pdo->prepare('SELECT DISTINCT net FROM discovered_hosts WHERE entity_type = ? AND entity_id = ?');
    $collect = function (string $type, int $id) use ($targets, $hosts, &$nets): void {
        $targets->execute([$type, $id]);
        foreach ($targets->fetchAll(PDO::FETCH_COLUMN) as $probeId) {
            $nets[host_net_for_probe((int) $probeId)] = true;
        }
        $hosts->execute([$type, $id]);
        foreach ($hosts->fetchAll(PDO::FETCH_COLUMN) as $net) {
            $nets[(string) $net] = true;
        }
    };
    $collect($type, $id);
    if ($type === 'physical_servers') {
        $stmt = $pdo->prepare('SELECT id FROM hypervisors WHERE physical_server_id = ?');
        $stmt->execute([$id]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $hypervisorId) {
            $collect('hypervisors', (int) $hypervisorId);
        }
    } elseif ($type === 'virtual_machines' && !$nets) {
        $stmt = $pdo->prepare('SELECT hypervisor_id FROM virtual_machines WHERE id = ?');
        $stmt->execute([$id]);
        $collect('hypervisors', (int) $stmt->fetchColumn());
    }
    return array_map('strval', array_keys($nets));
}

/**
 * Czy element znaleziony po adresie albo nazwie może być urządzeniem zeskanowanym w sieci $net.
 * $proof: 'name' - zgadza się też nazwa, 'macs' - adresy MAC ze skanu, 'serial' - numer seryjny ze skanu.
 * Wspólny MAC albo numer seryjny to pewność także między sieciami (urządzenie przejęte przez agenta).
 */
function host_net_same_element(PDO $pdo, string $type, int $id, string $net, array $proof = []): bool
{
    $nets = host_net_of_element($pdo, $type, $id);
    if ($nets ? in_array($net, $nets, true) : ($net === '' || !empty($proof['name']))) {
        return true;
    }
    $serial = trim((string) ($proof['serial'] ?? ''));
    if (strlen($serial) >= 5 && in_array($type, ['network_devices', 'physical_servers'], true)) {
        $stmt = $pdo->prepare("SELECT serial_number FROM {$type} WHERE id = ?");
        $stmt->execute([$id]);
        if (strcasecmp(trim((string) $stmt->fetchColumn()), $serial) === 0) {
            return true;
        }
    }
    $macs = array_values(array_unique(array_filter(array_map('netdev_mac', $proof['macs'] ?? []), 'discovery_mac_usable')));
    $tables = ['virtual_machines' => ['virtual_machine_networks', 'virtual_machine_id'], 'physical_servers' => ['physical_server_networks', 'physical_server_id'], 'network_devices' => ['network_device_interfaces', 'network_device_id']];
    if ($macs && isset($tables[$type])) {
        [$table, $column] = $tables[$type];
        $stmt = $pdo->prepare("SELECT 1 FROM {$table} WHERE {$column} = ? AND mac_address IN (" . implode(',', array_fill(0, count($macs), '?')) . ') LIMIT 1');
        $stmt->execute(array_merge([$id], $macs));
        return (bool) $stmt->fetchColumn();
    }
    return false;
}

/**
 * Zakłada element i od razu wiąże go z celem skanu, w jednej transakcji. Bez tego skan z innej sieci, zapisywany w tej samej
 * chwili, widziałby nowy element o takiej samej nazwie bez znanej sieci i uznałby go za swój.
 */
function host_net_create_element(PDO $pdo, ?int $targetId, string $type, callable $insert): int
{
    $own = !$pdo->inTransaction();
    if ($own) {
        $pdo->beginTransaction();
    }
    try {
        $id = (int) $insert();
        if ($targetId) {
            $pdo->prepare('UPDATE scan_targets SET linked_type = ?, linked_id = ? WHERE id = ?')->execute([$type, $id, $targetId]);
        }
        if ($own) {
            $pdo->commit();
        }
        return $id;
    } catch (Throwable $e) {
        if ($own && $pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

/** Pierwszy z kandydatów [id => czy zgadza się nazwa], który może być tym urządzeniem. */
function host_net_pick_element(PDO $pdo, string $type, array $candidates, string $net, array $proof = []): ?int
{
    foreach ($candidates as $id => $nameMatches) {
        if (host_net_same_element($pdo, $type, (int) $id, $net, ['name' => (bool) $nameMatches] + $proof)) {
            return (int) $id;
        }
    }
    return null;
}

/** [„typ:id” => [sieć => true]] dla wszystkich elementów; do hurtowego dopasowania. $reset po zapisaniu nowych danych. */
function host_net_element_map(bool $reset = false): array
{
    static $map = null;
    if ($map !== null && !$reset) {
        return $map;
    }
    $map = [];
    $pdo = db();
    foreach ($pdo->query('SELECT DISTINCT linked_type, linked_id, probe_id FROM scan_targets WHERE linked_type IS NOT NULL AND linked_id IS NOT NULL')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $map[$r['linked_type'] . ':' . (int) $r['linked_id']][host_net_for_probe((int) $r['probe_id'])] = true;
    }
    foreach ($pdo->query('SELECT DISTINCT entity_type, entity_id, net FROM discovered_hosts WHERE entity_type IS NOT NULL AND entity_id IS NOT NULL') as $r) {
        $map[$r['entity_type'] . ':' . (int) $r['entity_id']][(string) $r['net']] = true;
    }
    foreach ($pdo->query('SELECT id, physical_server_id FROM hypervisors') as $r) {
        if ($r['physical_server_id'] && isset($map['hypervisors:' . $r['id']])) {
            $key = 'physical_servers:' . (int) $r['physical_server_id'];
            $map[$key] = ($map[$key] ?? []) + $map['hypervisors:' . $r['id']];
        }
    }
    foreach ($pdo->query('SELECT id, hypervisor_id FROM virtual_machines') as $r) {
        if (!isset($map['virtual_machines:' . $r['id']]) && isset($map['hypervisors:' . $r['hypervisor_id']])) {
            $map['virtual_machines:' . $r['id']] = $map['hypervisors:' . $r['hypervisor_id']];
        }
    }
    return $map;
}

/** Element o tym adresie w danej sieci. Element bez znanej sieci pasuje tylko do sieci portalu. */
function host_net_element_for_ip(string $ip, string $net): ?array
{
    $map = host_net_element_map();
    foreach (netdev_known_endpoints()['ips'][$ip] ?? [] as $element) {
        $nets = $map[$element['type'] . ':' . $element['id']] ?? [];
        if ($nets ? isset($nets[$net]) : $net === '') {
            return $element;
        }
    }
    return null;
}

/** Sieci, w których stoi urządzenie (do opisywania jego sąsiadów): najpierw segmenty za nim, na końcu sieć celu skanu. */
function host_net_of_device(int $deviceId): array
{
    static $cache = [];
    if (!isset($cache[$deviceId])) {
        $stmt = db()->prepare('SELECT id, probe_id FROM scan_targets WHERE linked_type = "network_devices" AND linked_id = ? ORDER BY id');
        $stmt->execute([$deviceId]);
        $own = $base = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $own[] = 'target:' . (int) $row['id'];
            $base[] = host_net_for_probe((int) $row['probe_id']);
        }
        $cache[$deviceId] = array_values(array_unique(array_merge($own, $base ?: [''])));
    }
    return $cache[$deviceId];
}

/* ====================== Trasy (konsola, skrypty) ====================== */

/**
 * Czy droga (null = wprost z portalu, inaczej ID agenta) prowadzi do tego urządzenia, a nie do innego o takim samym adresie.
 * $element: „typ:id” albo „discovered_hosts:id”; bez niego nie wiadomo, o które urządzenie chodzi, więc nic nie odrzucamy.
 */
function host_net_allows(string $ip, ?string $element, ?string $agent): bool
{
    static $cache = [];
    $element = device_route_element($element);
    if ($element === null) {
        return true;
    }
    $key = $element . '|' . $ip;
    if (!isset($cache[$key])) {
        [$type, $id] = explode(':', $element);
        $pdo = db();
        $stmt = $pdo->prepare('SELECT id, net, entity_type, entity_id FROM discovered_hosts WHERE ip = ?');
        $stmt->execute([$ip]);
        $nets = $mine = $others = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if ($type === 'discovered_hosts' ? (int) $row['id'] === (int) $id : $row['entity_type'] === $type && (int) $row['entity_id'] === (int) $id) {
                $mine[(int) $row['id']] = true;
                $nets[(string) $row['net']] = true;
            } else {
                $others[(int) $row['id']] = (string) $row['net'];
            }
        }
        if ($type !== 'discovered_hosts') {
            foreach (host_net_of_element($pdo, $type, (int) $id) as $net) {
                $nets[$net] = true;
            }
        }
        $seenMine = $seenOther = [];
        $ids = array_merge(array_keys($mine), array_keys($others));
        if ($ids) {
            foreach ($pdo->query('SELECT discovered_host_id AS id, source_label FROM discovered_host_observations WHERE source_label LIKE "agent %" AND discovered_host_id IN (' . implode(',', $ids) . ')') as $row) {
                $name = substr((string) $row['source_label'], 6);
                if (isset($mine[(int) $row['id']])) {
                    $seenMine[$name] = true;
                } else {
                    $seenOther[$name] = true;
                }
            }
        }
        $cache[$key] = [$nets, $seenMine, $seenOther, $others];
    }
    [$nets, $seenMine, $seenOther, $others] = $cache[$key];
    if ($agent === null) {
        return !$nets || isset($nets['']);
    }
    $agentNet = host_net_for_agent($agent);
    if (isset($seenMine[$agent]) || isset($nets[$agentNet])) {
        return true;
    }
    // Agent, który pod tym adresem widzi inne urządzenie, do tego nie prowadzi.
    return (!$nets || isset($nets[''])) && !isset($seenOther[$agent]) && !in_array($agentNet, $others, true);
}

/* ====================== Ustawienie agenta: sieć osobna albo wspólna ====================== */

/** Do wyboru: 'own' (osobna), 'portal' albo 'agent:ID' (inny agent, który sam ma osobną sieć). */
function host_net_shared_options(string $agentId): array
{
    $options = ['own' => t('osobna'), 'portal' => t('ta sama co portalu')];
    $stmt = db()->prepare('SELECT agent_id FROM relay_agents WHERE agent_id <> ? AND net_shared IS NULL ORDER BY agent_id');
    $stmt->execute([$agentId]);
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $other) {
        $options['agent:' . $other] = t('ta sama co agenta') . ' ' . relay_agent_label($other);
    }
    return $options;
}

/**
 * Zmienia sieć agenta i przenosi jego hosty. Przy łączeniu hosty o tym samym adresie są scalane (chyba że należą do różnych
 * elementów ewidencji - te zostają osobno). Przy rozdzielaniu wpisy rozdzieli najbliższy skan.
 * Zwraca [przeniesione, scalone, pominięte].
 */
function host_net_set_shared(PDO $pdo, string $agentId, string $choice): array
{
    if (!isset(host_net_shared_options($agentId)[$choice])) {
        throw new RuntimeException(t('Nie ma takiej sieci do wyboru.'));
    }
    $own = 'agent:' . $agentId;
    $wasOwn = host_net_for_agent($agentId) === $own;
    $new = match ($choice) {
        'own' => $own,
        'portal' => '',
        default => $choice,
    };
    $stats = [0, 0, 0];
    $pdo->prepare('UPDATE relay_agents SET net_shared = ? WHERE agent_id = ?')->execute([$choice === 'own' ? null : $new, $agentId]);
    if ($choice === 'own') {
        $pdo->prepare('DELETE a FROM discovered_host_aliases a JOIN discovered_hosts h ON h.id = a.discovered_host_id WHERE a.net = ? AND a.ip = h.ip')->execute([$own]);
        return $stats;
    }
    if (!$wasOwn) {
        return $stats;   // był już we wspólnej sieci - nowe miejsce ustali najbliższy skan
    }
    // Agenci, którzy dzielili sieć z tym agentem, idą za nim.
    $pdo->prepare('UPDATE relay_agents SET net_shared = ? WHERE net_shared = ?')->execute([$new, $own]);
    $stmt = $pdo->prepare('SELECT h.id, t.id AS twin FROM discovered_hosts h LEFT JOIN discovered_hosts t ON t.ip = h.ip AND t.net = ? WHERE h.net = ?');
    $stmt->execute([$new, $own]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if (!$row['twin']) {
            $pdo->prepare('UPDATE discovered_hosts SET net = ? WHERE id = ?')->execute([$new, (int) $row['id']]);
            $stats[0]++;
            continue;
        }
        try {
            hostmerge_merge($pdo, (int) $row['twin'], [(int) $row['id']]);
            $stats[1]++;
        } catch (RuntimeException $e) {
            $stats[2]++;
        }
    }
    return $stats;
}
