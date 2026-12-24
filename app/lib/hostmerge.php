<?php

/**
 * Scalanie wykrytych hostów: kilka wpisów tego samego urządzenia (różne adresy IP) → jeden wpis.
 *
 *  - grupy do scalenia: ten sam adres MAC, ten sam element ewidencji albo ta sama nazwa hosta,
 *  - zostaje wpis główny; pozostałe adresy IP stają się jego "adresami dodatkowymi" (discovered_host_aliases),
 *    dzięki czemu kolejne skany nie odtwarzają usuniętych dubli,
 *  - dane są łączone: puste pola uzupełniane z pozostałych wpisów, a tam, gdzie wpisy się różnią,
 *    wygrywa informacja ze skanu (pewna > skan głęboki > potwierdzona ręcznie > przypuszczenie) i ta pełniejsza,
 *  - porty, obserwacje, przypisania i połączenia przechodzą na wpis główny.
 */

function migrate_hostmerge(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS discovered_host_aliases (
        id INT AUTO_INCREMENT PRIMARY KEY,
        discovered_host_id INT NOT NULL,
        ip VARCHAR(45) NOT NULL,
        mac VARCHAR(20) NULL,
        hostname VARCHAR(190) NULL,
        merged_at DATETIME NULL,
        merged_by INT NULL,
        UNIQUE KEY uq_host_alias_ip (ip),
        INDEX idx_host_alias_host (discovered_host_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** [sieć => [adres dodatkowy => id wpisu głównego]] (sieć: host_nets.php). $reset = true po zmianie (scalenie / rozdzielenie). */
function hostmerge_alias_map(bool $reset = false): array
{
    static $map = null;
    if ($reset) {
        $map = null;
    }
    if ($map === null) {
        $map = [];
        try {
            foreach (db()->query('SELECT ip, net, discovered_host_id FROM discovered_host_aliases') as $row) {
                $map[(string) $row['net']][(string) $row['ip']] = (int) $row['discovered_host_id'];
            }
        } catch (Throwable $e) {
            // tabeli jeszcze nie ma
        }
    }
    return $map;
}

/** Wpis główny dla adresu dodatkowego albo null. */
function hostmerge_main_for_ip(string $ip, string $net = ''): ?array
{
    $id = hostmerge_alias_map()[$net][$ip] ?? null;
    if (!$id) {
        return null;
    }
    $stmt = db()->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}

/** Adresy dodatkowe wpisu: wiersze discovered_host_aliases. */
function hostmerge_aliases(PDO $pdo, int $hostId): array
{
    $stmt = $pdo->prepare('SELECT * FROM discovered_host_aliases WHERE discovered_host_id = ? ORDER BY INET_ATON(ip)');
    $stmt->execute([$hostId]);
    return $stmt->fetchAll();
}

/** Nazwy, które nic nie mówią o tożsamości hosta. */
function hostmerge_generic_name(string $name): bool
{
    $name = strtolower(trim($name));
    return $name === '' || filter_var($name, FILTER_VALIDATE_IP) !== false
        || preg_match('/^(localhost(\.localdomain)?|unknown|android(-[0-9a-f]+)?|iphone|ipad|espressif|esp[-_]?[0-9a-f]*|host|debian|ubuntu|raspberrypi|mikrotik|router|switch|none|n\/a|\*|-)$/', $name) === 1;
}

/** Jak bardzo "skanowe" i pełne są dane o systemie we wpisie: wyższa liczba wygrywa przy scalaniu. */
function hostmerge_os_rank(array $row): int
{
    $reason = (string) ($row['guess_reason'] ?? '');
    $has = trim((string) ($row['os_guess'] ?? '')) !== '' || trim((string) ($row['device_kind'] ?? '')) !== '';
    if (!$has) {
        return 0;
    }
    $base = match (true) {
        ($row['os_confidence'] ?? '') === 'confirmed' && str_starts_with($reason, 'pewne:') => 400,   // skan elementu
        str_starts_with($reason, 'skan głęboki') => 300,
        ($row['os_confidence'] ?? '') === 'confirmed' => 200,                                           // potwierdzone ręcznie
        default => 100,
    };
    return $base + min(99, mb_strlen(trim((string) ($row['os_guess'] ?? ''))));
}

/** Ocena wpisu jako kandydata na główny: powiązany z elementem, odpowiadający, z portami, najświeższy. */
function hostmerge_row_score(array $row, int $openPorts): float
{
    $filled = 0;
    foreach (['mac', 'hostname', 'description', 'vendor', 'device_vendor', 'device_model', 'os_guess', 'device_kind', 'notes', 'deep_scanned_at'] as $field) {
        $filled += trim((string) ($row[$field] ?? '')) !== '' ? 1 : 0;
    }
    return (!empty($row['entity_type']) ? 1000 : 0) + ((int) ($row['last_ping_ok'] ?? 0) === 1 ? 200 : 0) + hostmerge_os_rank($row) / 2 + min(50, $openPorts) * 4 + $filled * 10
        + (strtotime((string) ($row['last_seen_at'] ?? '')) ?: 0) / 1e9;
}

/**
 * Grupy wpisów, które wyglądają na ten sam host. Każda grupa:
 * ['rows' => [...], 'reasons' => [...], 'certain' => bool, 'conflict' => ?string, 'primary' => id, 'ports' => [id => liczba otwartych portów]].
 */
function hostmerge_groups(PDO $pdo): array
{
    $rows = [];
    foreach ($pdo->query('SELECT * FROM discovered_hosts ORDER BY INET_ATON(ip)') as $row) {
        $rows[(int) $row['id']] = $row;
    }
    $parent = array_combine(array_keys($rows), array_keys($rows)) ?: [];
    $find = function (int $x) use (&$parent, &$find): int {
        return $parent[$x] === $x ? $x : ($parent[$x] = $find($parent[$x]));
    };
    $why = [];        // "a-b" => powód
    $strong = [];     // korzeń → czy połączenie jest pewne
    $link = function (array $ids, string $reason, bool $certain) use (&$parent, $find, &$why, &$strong): void {
        $first = array_shift($ids);
        foreach ($ids as $id) {
            $a = $find($first);
            $b = $find($id);
            $why[] = [min($first, $id), max($first, $id), $reason, $certain];
            if ($a !== $b) {
                $parent[$b] = $a;
            }
        }
    };

    // Adres rozdzielony po MAC (host_nets.php): zwykle dwa hosty, ale most WiFi też podmienia MAC - decyduje użytkownik.
    $baseIp = [];
    foreach ($rows as $id => $row) {
        if ((string) $row['net'] === '') {
            $baseIp[$row['ip']] = $id;
        }
    }
    foreach ($rows as $id => $row) {
        if (str_starts_with((string) $row['net'], 'target:') && isset($baseIp[$row['ip']])) {
            $link([$baseIp[$row['ip']], $id], t('ten sam adres IP, ale inny MAC') . ' (' . host_net_label((string) $row['net']) . ')', false);
        }
    }

    $byMac = [];
    $byEntity = [];
    $byName = [];
    foreach ($rows as $id => $row) {
        $mac = strtolower(trim((string) $row['mac']));
        if ($mac !== '' && discovery_mac_usable($mac)) {
            $byMac[$mac][] = $id;
        }
        if ($row['entity_type'] && $row['entity_id']) {
            $byEntity[$row['entity_type'] . ':' . (int) $row['entity_id']][] = $id;
        }
        $name = strtolower(trim((string) $row['hostname']));
        if (!hostmerge_generic_name($name)) {
            $byName[$name . '|' . $row['net']][] = $id;   // ta sama nazwa w innej sieci to inny host
        }
    }
    foreach ($byMac as $mac => $ids) {
        if (count($ids) >= 2 && count($ids) <= DISCOVERY_MAC_MAX_SIBLINGS) {
            $link($ids, t('ten sam adres MAC') . ' (' . $mac . ')', true);
        }
    }
    foreach ($byEntity as $ids) {
        if (count($ids) >= 2 && count($ids) <= 64) {
            $link($ids, t('ten sam element ewidencji'), true);
        }
    }
    foreach ($byName as $name => $ids) {
        $name = explode('|', (string) $name)[0];
        if (count($ids) >= 2 && count($ids) <= 8) {
            $link($ids, t('ta sama nazwa hosta („{name}”)', ['name' => $name]), false);
        }
    }

    $members = [];
    foreach (array_keys($rows) as $id) {
        $members[$find($id)][] = $id;
    }
    $portCount = [];
    foreach ($pdo->query("SELECT discovered_host_id AS id, COUNT(DISTINCT port) AS c FROM discovered_ports WHERE source = 'scan' AND state = 'open' AND discovered_host_id IS NOT NULL GROUP BY discovered_host_id") as $r) {
        $portCount[(int) $r['id']] = (int) $r['c'];
    }

    $groups = [];
    foreach ($members as $ids) {
        if (count($ids) < 2) {
            continue;
        }
        $reasons = [];
        $certain = true;
        foreach ($why as [$a, $b, $reason, $isCertain]) {
            if (in_array($a, $ids, true) && in_array($b, $ids, true)) {
                $reasons[$reason] = true;
                // grupa jest pewna, gdy każdy wpis da się dołączyć pewnym połączeniem - sprawdzamy niżej
            }
        }
        // Pewność: wpisy muszą być spójne także po odrzuceniu połączeń "po nazwie".
        $sub = array_combine($ids, $ids);
        $subFind = function (int $x) use (&$sub, &$subFind): int {
            return $sub[$x] === $x ? $x : ($sub[$x] = $subFind($sub[$x]));
        };
        foreach ($why as [$a, $b, $reason, $isCertain]) {
            if ($isCertain && isset($sub[$a], $sub[$b])) {
                $sub[$subFind($b)] = $subFind($a);
            }
        }
        $certain = count(array_unique(array_map($subFind, $ids))) === 1;

        $entities = [];
        $macs = [];
        $groupRows = [];
        $ports = [];
        foreach ($ids as $id) {
            $row = $rows[$id];
            $groupRows[] = $row;
            $ports[$id] = $portCount[$id] ?? 0;
            if ($row['entity_type']) {
                $entities[$row['entity_type'] . ':' . (int) $row['entity_id']] = true;
            }
            if (trim((string) $row['mac']) !== '') {
                $macs[strtolower((string) $row['mac'])] = true;
            }
        }
        $conflict = count($entities) > 1 ? t('wpisy należą do różnych elementów ewidencji - najpierw popraw powiązania') : null;
        usort($groupRows, fn ($a, $b) => hostmerge_row_score($b, $ports[(int) $b['id']]) <=> hostmerge_row_score($a, $ports[(int) $a['id']]));
        $groups[] = [
            'rows' => $groupRows, 'reasons' => array_keys($reasons), 'certain' => $certain && !$conflict, 'conflict' => $conflict,
            'primary' => (int) $groupRows[0]['id'], 'ports' => $ports, 'macs' => count($macs),
        ];
    }
    usort($groups, fn ($a, $b) => [$b['certain'], count($b['rows'])] <=> [$a['certain'], count($a['rows'])]);
    return $groups;
}

/**
 * Wylicza pola wpisu po scaleniu (bez zapisu). $primary - wpis główny, $others - wpisy dołączane.
 * Zwraca [pole => wartość] tylko dla pól, które się zmienią, oraz listę opisów "co skąd".
 */
function hostmerge_plan(array $primary, array $others): array
{
    $all = array_merge([$primary], $others);
    $set = [];
    $notes = [];
    $from = fn (array $row) => (string) $row['ip'];

    // Pola proste: zostaje wartość wpisu głównego, puste uzupełniamy najdłuższą z pozostałych.
    foreach (['mac' => 'MAC', 'description' => t('opis'), 'vendor' => t('producent karty'), 'device_vendor' => t('producent'), 'device_model' => 'model', 'company_id' => t('firma'), 'ttl' => 'TTL'] as $field => $label) {
        if (trim((string) ($primary[$field] ?? '')) !== '') {
            continue;
        }
        $best = null;
        foreach ($others as $row) {
            $value = trim((string) ($row[$field] ?? ''));
            if ($value !== '' && ($best === null || mb_strlen($value) > mb_strlen((string) $best[$field]))) {
                $best = $row;
            }
        }
        if ($best) {
            $set[$field] = $best[$field];
            $notes[] = t('{what} z', ['what' => $label]) . ' ' . $from($best);
        }
    }

    // Nazwa hosta: nic niemówiące nazwy (localhost, adres IP) ustępują prawdziwym.
    $primaryName = trim((string) $primary['hostname']);
    if (hostmerge_generic_name($primaryName)) {
        foreach ($others as $row) {
            if (!hostmerge_generic_name((string) $row['hostname'])) {
                $set['hostname'] = $row['hostname'];
                $set['hostname_source'] = $row['hostname_source'];
                $notes[] = t('nazwa z') . ' ' . $from($row);
                break;
            }
        }
    }

    // System i rodzaj: komplet (system, rodzaj, pewność, uzasadnienie) bierzemy z wpisu, który wie najwięcej ze skanu.
    $bestOs = $primary;
    foreach ($others as $row) {
        if (hostmerge_os_rank($row) > hostmerge_os_rank($bestOs)) {
            $bestOs = $row;
        }
    }
    if ((int) $bestOs['id'] !== (int) $primary['id']) {
        foreach (['os_guess', 'device_kind', 'os_confidence', 'guess_reason', 'confirmed_by', 'confirmed_at'] as $field) {
            $set[$field] = $bestOs[$field];
        }
        $notes[] = t('system i rodzaj z') . ' ' . $from($bestOs) . ' (' . ((string) $bestOs['guess_reason'] !== '' ? mb_strimwidth((string) $bestOs['guess_reason'], 0, 60, '…') : t('pełniejsze dane')) . ')';
    }
    // Rodzaj bez systemu albo odwrotnie: brakującą połowę dobieramy z pozostałych.
    foreach (['os_guess' => 'system', 'device_kind' => t('rodzaj')] as $field => $label) {
        if (trim((string) ($set[$field] ?? $bestOs[$field] ?? '')) === '') {
            foreach ($all as $row) {
                if (trim((string) ($row[$field] ?? '')) !== '') {
                    $set[$field] = $row[$field];
                    $notes[] = t('{what} z', ['what' => $label]) . ' ' . $from($row);
                    break;
                }
            }
        }
    }

    // Skan głęboki: komplet z najświeższego.
    $bestDeep = $primary;
    foreach ($others as $row) {
        if ((string) ($row['deep_scanned_at'] ?? '') > (string) ($bestDeep['deep_scanned_at'] ?? '')) {
            $bestDeep = $row;
        }
    }
    if ((int) $bestDeep['id'] !== (int) $primary['id']) {
        foreach (['deep_scanned_at', 'deep_status', 'deep_summary', 'deep_os', 'deep_kind', 'deep_reason', 'deep_json'] as $field) {
            $set[$field] = $bestDeep[$field] ?? null;
        }
        $notes[] = t('wynik skanu głębokiego z') . ' ' . $from($bestDeep);
    }

    // Element ewidencji: jeśli wpis główny go nie ma, a któryś z pozostałych tak.
    if (empty($primary['entity_type'])) {
        foreach ($others as $row) {
            if (!empty($row['entity_type'])) {
                $set['entity_type'] = $row['entity_type'];
                $set['entity_id'] = $row['entity_id'];
                $notes[] = t('powiązanie z elementem z') . ' ' . $from($row);
                break;
            }
        }
    }

    // Znaczniki i daty.
    $deepScan = max(array_map(fn ($r) => (int) ($r['deep_scan'] ?? 0), $all));
    if ($deepScan !== (int) ($primary['deep_scan'] ?? 0)) {
        $set['deep_scan'] = $deepScan;
    }
    $firstSeen = min(array_filter(array_map(fn ($r) => (string) ($r['first_seen_at'] ?? ''), $all)) ?: ['']);
    if ($firstSeen !== '' && $firstSeen !== (string) $primary['first_seen_at']) {
        $set['first_seen_at'] = $firstSeen;
    }
    $lastSeen = max(array_map(fn ($r) => (string) ($r['last_seen_at'] ?? ''), $all));
    if ($lastSeen !== '' && $lastSeen !== (string) $primary['last_seen_at']) {
        $set['last_seen_at'] = $lastSeen;
    }
    $statuses = array_map(fn ($r) => (string) $r['status'], $all);
    $entity = $set['entity_type'] ?? $primary['entity_type'];
    $status = $entity ? 'known' : (in_array('known', $statuses, true) ? 'known' : (count(array_unique($statuses)) === 1 ? $statuses[0] : 'new'));
    if ($status !== (string) $primary['status']) {
        $set['status'] = $status;
    }
    // Notatki: wszystkie różne, jedna pod drugą.
    $texts = [];
    foreach ($all as $row) {
        $text = trim((string) ($row['notes'] ?? ''));
        if ($text !== '' && !in_array($text, $texts, true)) {
            $texts[] = $text;
        }
    }
    if (implode("\n", $texts) !== trim((string) ($primary['notes'] ?? ''))) {
        $set['notes'] = implode("\n", $texts);
        $notes[] = t('połączone notatki');
    }
    return [$set, $notes];
}

/**
 * Scala wpisy $otherIds do wpisu $primaryId. Zwraca ['merged' => liczba usuniętych dubli, 'notes' => [...], 'ip' => adres główny].
 * Rzuca wyjątek, gdy wpisy należą do różnych elementów ewidencji.
 */
function hostmerge_merge(PDO $pdo, int $primaryId, array $otherIds): array
{
    $otherIds = array_values(array_unique(array_filter(array_map('intval', $otherIds), fn ($id) => $id > 0 && $id !== $primaryId)));
    if (!$otherIds) {
        throw new RuntimeException(t('Nie ma czego scalać.'));
    }
    $load = $pdo->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $load->execute([$primaryId]);
    $primary = $load->fetch();
    $others = [];
    foreach ($otherIds as $id) {
        $load->execute([$id]);
        if ($row = $load->fetch()) {
            $others[] = $row;
        }
    }
    if (!$primary || !$others) {
        throw new RuntimeException(t('Wpisy do scalenia już nie istnieją - odśwież stronę.'));
    }
    $entities = [];
    foreach (array_merge([$primary], $others) as $row) {
        if ($row['entity_type']) {
            $entities[$row['entity_type'] . ':' . (int) $row['entity_id']] = true;
        }
    }
    if (count($entities) > 1) {
        throw new RuntimeException(t('Wpisy należą do różnych elementów ewidencji - nie można ich scalić.'));
    }
    [$set, $notes] = hostmerge_plan($primary, $others);
    $now = date('Y-m-d H:i:s');
    $userId = function_exists('current_user') ? (int) (current_user()['id'] ?? 0) : 0;

    $pdo->beginTransaction();
    try {
        if ($set) {
            $pdo->prepare('UPDATE discovered_hosts SET ' . implode(', ', array_map(fn ($f) => "{$f} = ?", array_keys($set))) . ' WHERE id = ?')
                ->execute(array_merge(array_values($set), [$primaryId]));
        }
        $merged = array_merge($primary, $set);
        $cols = discovery_element_columns(!empty($merged['entity_type']) ? ['type' => $merged['entity_type'], 'id' => (int) $merged['entity_id']] : null);
        $alias = $pdo->prepare('INSERT INTO discovered_host_aliases (discovered_host_id, ip, net, mac, hostname, merged_at, merged_by) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE discovered_host_id = VALUES(discovered_host_id), mac = VALUES(mac), hostname = VALUES(hostname), merged_at = VALUES(merged_at), merged_by = VALUES(merged_by)');
        foreach ($others as $row) {
            $id = (int) $row['id'];
            // porty: zostają przy swoim adresie IP, ale należą do wpisu głównego (i jego elementu)
            $pdo->prepare('UPDATE discovered_ports SET discovered_host_id = ?, virtual_machine_id = COALESCE(?, virtual_machine_id), physical_server_id = COALESCE(?, physical_server_id), hypervisor_id = COALESCE(?, hypervisor_id), network_device_id = COALESCE(?, network_device_id) WHERE discovered_host_id = ? OR (source = "scan" AND discovered_host_id IS NULL AND ip_address = ?)')
                ->execute([$primaryId, $cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], $id, $row['ip']]);
            // obserwacje z urządzeń: te same punkty widzenia zostają przy wpisie głównym, pozostałe przechodzą
            $pdo->prepare('UPDATE IGNORE discovered_host_observations SET discovered_host_id = ? WHERE discovered_host_id = ?')->execute([$primaryId, $id]);
            $pdo->prepare('DELETE FROM discovered_host_observations WHERE discovered_host_id = ?')->execute([$id]);
            // przypisania trzymane "na zapas" (projekt, system, tagi)
            $pdo->prepare('INSERT IGNORE INTO discovered_host_assignments (discovered_host_id, kind, target_id) SELECT ?, kind, target_id FROM discovered_host_assignments WHERE discovered_host_id = ?')->execute([$primaryId, $id]);
            $pdo->prepare('DELETE FROM discovered_host_assignments WHERE discovered_host_id = ?')->execute([$id]);
            try {
                $pdo->prepare('UPDATE l2_links SET discovered_host_id = ? WHERE discovered_host_id = ?')->execute([$primaryId, $id]);
            } catch (Throwable $e) {
                // tabela połączeń może nie istnieć w starszej bazie
            }
            try {
                $pdo->prepare("DELETE FROM availability_spans WHERE entity_type = 'discovered_hosts' AND entity_id = ?")->execute([$id]);
            } catch (Throwable $e) {
                // historia dostępności dubla znika razem z nim (nazwa tabeli zależy od wersji) - porządki dobowe usuną resztę
            }
            // adresy dodatkowe dubla (z wcześniejszych scaleń) i jego własny adres
            $pdo->prepare('UPDATE discovered_host_aliases SET discovered_host_id = ? WHERE discovered_host_id = ?')->execute([$primaryId, $id]);
            $alias->execute([$primaryId, $row['ip'], $row['net'], $row['mac'] ?: null, $row['hostname'] ?: null, $now, $userId ?: null]);
            $pdo->prepare('DELETE FROM discovered_hosts WHERE id = ?')->execute([$id]);
        }
        if (!empty($merged['entity_type']) && function_exists('discovery_assign_transfer')) {
            discovery_assign_transfer($pdo, $primaryId, (string) $merged['entity_type'], (int) $merged['entity_id']);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
    hostmerge_alias_map(true);
    return ['merged' => count($others), 'notes' => $notes, 'ip' => (string) $primary['ip'], 'aliases' => array_map(fn ($r) => (string) $r['ip'], $others)];
}

/** Odłącza adres dodatkowy: przy następnym skanie pojawi się znowu jako osobny wpis. */
function hostmerge_split(PDO $pdo, int $aliasId): ?string
{
    $stmt = $pdo->prepare('SELECT * FROM discovered_host_aliases WHERE id = ?');
    $stmt->execute([$aliasId]);
    $alias = $stmt->fetch();
    if (!$alias) {
        return null;
    }
    $ip = (string) $alias['ip'];
    $pdo->prepare('DELETE FROM discovered_host_aliases WHERE id = ?')->execute([$aliasId]);
    hostmerge_alias_map(true);
    // Odłączony adres wraca od razu jako osobny wykryty host (z MAC i nazwą z czasu scalenia) - nie czeka na skan.
    // Gdy w ewidencji jest element z tym adresem, host od razu się z nim wiąże.
    $element = null;
    foreach (hostmerge_element_types() as $type => [, , $ipCol]) {
        $find = $pdo->prepare('SELECT id FROM `' . $type . '` WHERE `' . $ipCol . '` = ? ORDER BY id LIMIT 1');
        $find->execute([$ip]);
        if ($found = $find->fetchColumn()) {
            $element = [$type, (int) $found];
            break;
        }
    }
    $pdo->prepare("INSERT IGNORE INTO discovered_hosts (net, ip, mac, hostname, status, first_seen_at, last_seen_at, entity_type, entity_id)
        VALUES (?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, COALESCE(?, NOW()), COALESCE(?, NOW()), ?, ?)")
        ->execute([(string) ($alias['net'] ?? ''), $ip, (string) ($alias['mac'] ?? ''), (string) ($alias['hostname'] ?? ''), $element ? 'known' : 'new',
            $alias['merged_at'] ?? null, $alias['merged_at'] ?? null, $element[0] ?? null, $element[1] ?? null]);
    return $ip;
}

/** Elementy ewidencji, z którymi można scalić wykryte hosty (urządzenia, VM, serwery, wirtualizatory). */
function hostmerge_element_types(): array
{
    return [
        'network_devices' => ['name', "CONCAT_WS(' ', name, hostname, management_ip)", 'management_ip'],
        'virtual_machines' => ['name', "CONCAT_WS(' ', name, ip_address)", 'ip_address'],
        'physical_servers' => ['hostname', "CONCAT_WS(' ', hostname, management_ip)", 'management_ip'],
        'hypervisors' => ['name', "CONCAT_WS(' ', name, hostname, management_ip)", 'management_ip'],
    ];
}

/** Wyszukiwanie do ręcznego scalania: wykryte hosty (IP, nazwa, MAC, adresy dodatkowe) i elementy ewidencji. */
function hostmerge_search(PDO $pdo, string $q): array
{
    $like = '%' . addcslashes($q, '%_\\') . '%';
    $stmt = $pdo->prepare('SELECT * FROM discovered_hosts h WHERE h.ip LIKE ? OR h.hostname LIKE ? OR h.mac LIKE ? OR h.description LIKE ?
        OR EXISTS (SELECT 1 FROM discovered_host_aliases a WHERE a.discovered_host_id = h.id AND (a.ip LIKE ? OR a.hostname LIKE ?)) ORDER BY INET_ATON(h.ip) LIMIT 60');
    $stmt->execute([$like, $like, $like, $like, $like, $like]);
    $hosts = $stmt->fetchAll();
    $elements = [];
    foreach (hostmerge_element_types() as $type => [$label, $haystack, $ipCol]) {
        $stmt = $pdo->prepare('SELECT id, ' . $label . ' AS label, ' . $ipCol . ' AS ip FROM ' . $type . ' WHERE ' . $haystack . ' LIKE ? ORDER BY ' . $label . ' LIMIT 20');
        $stmt->execute([$like]);
        foreach ($stmt->fetchAll() as $row) {
            if (user_can('view', $type, (int) $row['id'])) {
                $elements[$type . ':' . $row['id']] = ['type' => $type, 'id' => (int) $row['id'], 'label' => (string) $row['label'], 'ip' => (string) $row['ip']];
            }
        }
    }
    // elementy powiązane ze znalezionymi hostami - żeby dubel i element, który zostaje, były na jednej liście
    $types = hostmerge_element_types();
    foreach ($hosts as $host) {
        $type = (string) $host['entity_type'];
        if ($type !== '' && isset($types[$type]) && !isset($elements[$type . ':' . $host['entity_id']]) && user_can('view', $type, (int) $host['entity_id'])) {
            $stmt = $pdo->prepare('SELECT ' . $types[$type][0] . ' AS label, ' . $types[$type][2] . ' AS ip FROM ' . $type . ' WHERE id = ?');
            $stmt->execute([(int) $host['entity_id']]);
            if ($row = $stmt->fetch()) {
                $elements[$type . ':' . $host['entity_id']] = ['type' => $type, 'id' => (int) $host['entity_id'], 'label' => (string) $row['label'], 'ip' => (string) $row['ip']];
            }
        }
    }
    return [$hosts, array_values($elements)];
}

/**
 * Hosty zaznaczone na liście wykrytych hostów (zmiana hurtowa „Scal”) i elementy ewidencji, które do nich pasują:
 * już powiązane z którymś z nich oraz znalezione po ich adresach i nazwach.
 */
function hostmerge_selected(PDO $pdo, array $ids): array
{
    $ids = array_slice(array_values(array_unique(array_filter(array_map('intval', $ids), fn ($id) => $id > 0))), 0, 60);
    if (!$ids) {
        return [[], []];
    }
    $hosts = $pdo->query('SELECT * FROM discovered_hosts WHERE id IN (' . implode(',', $ids) . ') ORDER BY entity_type IS NULL, INET_ATON(ip)')->fetchAll();
    $elements = [];
    $add = function (string $type, int $id, string $label, string $ip) use (&$elements): void {
        if (isset(hostmerge_element_types()[$type]) && user_can('view', $type, $id)) {
            $elements[$type . ':' . $id] ??= ['type' => $type, 'id' => $id, 'label' => $label, 'ip' => $ip];
        }
    };
    foreach ($hosts as $host) {
        if ($host['entity_type'] && isset(hostmerge_element_types()[$host['entity_type']])) {
            $add((string) $host['entity_type'], (int) $host['entity_id'], strip_tags(entity_link((string) $host['entity_type'], (int) $host['entity_id'])), '');
        }
    }
    foreach (array_slice($hosts, 0, 20) as $host) {
        foreach (array_filter([(string) $host['ip'], (string) $host['hostname']], fn ($q) => mb_strlen($q) >= 3) as $q) {
            foreach (hostmerge_search($pdo, $q)[1] as $el) {
                $add($el['type'], $el['id'], $el['label'], $el['ip']);
            }
        }
    }
    return [$hosts, array_values($elements)];
}

/**
 * Ręczne scalenie: wybrane wykryte hosty łączą się w jeden (wpis główny), a gdy wskazano element ewidencji,
 * wpis główny zostaje z nim powiązany. Hosty powiązane wcześniej z innym elementem są od niego odpinane - wybór
 * użytkownika wygrywa; sam element ewidencji zostaje nietknięty.
 */
function hostmerge_manual(PDO $pdo, int $primaryId, array $ids, string $elementType, int $elementId, array $dupElements = []): array
{
    // Elementy ewidencji zaznaczone jako duble wybranego: ten sam rodzaj, inny numer.
    $dups = [];
    foreach ($dupElements as $key) {
        [$dupType, $dupId] = array_pad(explode(':', (string) $key, 2), 2, '0');
        if ($dupType === $elementType && (int) $dupId > 0 && (int) $dupId !== $elementId) {
            $dups[(int) $dupId] = true;
        } elseif ($dupType !== '' && (int) $dupId > 0 && (int) $dupId !== $elementId) {
            throw new RuntimeException(t('Scalić można tylko elementy tego samego rodzaju co wybrany element główny.'));
        }
    }
    $ids = array_values(array_unique(array_filter(array_map('intval', $ids), fn ($id) => $id > 0)));
    if ($primaryId <= 0 || !in_array($primaryId, $ids, true)) {
        $primaryId = $ids[0] ?? 0;
    }
    $element = $elementType !== '' && isset(hostmerge_element_types()[$elementType]) && $elementId > 0;
    if ($dups && !$element) {
        throw new RuntimeException(t('Wskaż element ewidencji, który ma zostać - duble zostaną w niego scalone.'));
    }
    if ((!$ids && !$dups) || ($ids && count($ids) < 2 && !$element)) {
        throw new RuntimeException(t('Wybierz przynajmniej dwa wykryte hosty albo host i element ewidencji.'));
    }
    if ($element) {
        if (!user_can('edit', $elementType, $elementId)) {
            throw new RuntimeException(t('Nie masz prawa edycji wybranego elementu ewidencji.'));
        }
        $stmt = $pdo->prepare('SELECT id FROM ' . $elementType . ' WHERE id = ?');
        $stmt->execute([$elementId]);
        if (!$stmt->fetchColumn()) {
            throw new RuntimeException(t('Wybranego elementu ewidencji już nie ma.'));
        }
    }
    $mergedElements = [];
    foreach (array_keys($dups) as $dupId) {
        $mergedElements[] = entitymerge_run($pdo, $elementType, $elementId, $dupId)['label'];
    }
    if (!$ids) {
        return ['merged' => 0, 'notes' => [], 'aliases' => [], 'ip' => '', 'released' => [], 'elements' => $mergedElements];
    }
    $released = [];
    if ($element) {
        // inne powiązania wybranych hostów ustępują wybranemu elementowi
        $in = implode(',', $ids);
        foreach ($pdo->query('SELECT id, ip, entity_type, entity_id FROM discovered_hosts WHERE id IN (' . $in . ') AND entity_type IS NOT NULL')->fetchAll() as $row) {
            if ($row['entity_type'] !== $elementType || (int) $row['entity_id'] !== $elementId) {
                $released[] = $row['ip'];
                $pdo->prepare('UPDATE discovered_hosts SET entity_type = NULL, entity_id = NULL WHERE id = ?')->execute([(int) $row['id']]);
                $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = NULL, physical_server_id = NULL, hypervisor_id = NULL, network_device_id = NULL WHERE source = "scan" AND discovered_host_id = ?')->execute([(int) $row['id']]);
            }
        }
    }
    $result = count($ids) > 1 ? hostmerge_merge($pdo, $primaryId, $ids) : ['merged' => 0, 'notes' => [], 'aliases' => []];
    $stmt = $pdo->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $stmt->execute([$primaryId]);
    $primary = $stmt->fetch();
    if (!$primary) {
        throw new RuntimeException(t('Wpisy do scalenia już nie istnieją - odśwież stronę.'));
    }
    if ($element) {
        discovery_attach_element($pdo, $primary, $elementType, $elementId);
    }
    $result['ip'] = (string) $primary['ip'];
    $result['released'] = $released;
    $result['elements'] = $mergedElements;
    return $result;
}

