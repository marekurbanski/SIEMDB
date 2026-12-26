<?php

/**
 * Jedno urządzenie, wiele ról.
 *
 * Tabela `devices` to wspólny rekord urządzenia (nazwa, IP, MAC, producent, model, system, rodzaj, osoba
 * odpowiedzialna, lokalizacja, parent_id = „na czym działa”). Tabele serwerów, wirtualizatorów, maszyn VM,
 * urządzeń sieciowych, kontenerów i wykrytych hostów to role / cechy szczegółowe, przypięte w `device_members`.
 *
 * Spójność pilnuje devices_sync(): uruchamia się po każdym zapisie (żądanie POST i programy w tle), więc nie
 * trzeba poprawiać każdego miejsca, które pisze do tabel ról. Zasady:
 *  - zmiana w roli (formularz, skan) trafia do urządzenia i wszystkich pozostałych ról,
 *  - pole poprawione ręcznie jest zablokowane: skan go nie nadpisze,
 *  - wykryty host (zgadywanie ze skanu sieci) tylko uzupełnia puste pola,
 *  - przy pierwszym połączeniu nic nie jest nadpisywane - uzupełniane są wyłącznie braki.
 */

const DEVICE_FIELDS = ['name', 'ip', 'mac', 'vendor', 'model', 'os', 'kind', 'maintainer_contact_id', 'geo_lat', 'geo_lon', 'geo_address'];

/** Tabela roli => [pole urządzenia => kolumna tabeli]. Kolejność = ważność przy zakładaniu urządzenia. */
function device_role_map(): array
{
    $place = ['maintainer_contact_id' => 'maintainer_contact_id', 'geo_lat' => 'geo_lat', 'geo_lon' => 'geo_lon', 'geo_address' => 'geo_address'];
    return [
        'network_devices' => ['name' => 'name', 'ip' => 'management_ip', 'vendor' => 'vendor', 'model' => 'model', 'os' => 'os_name'] + $place,
        'physical_servers' => ['name' => 'hostname', 'ip' => 'management_ip', 'vendor' => 'vendor', 'model' => 'model', 'os' => 'os_name'] + $place,
        'hypervisors' => ['name' => 'name', 'ip' => 'management_ip'] + $place,
        'virtual_machines' => ['name' => 'name', 'ip' => 'ip_address', 'os' => 'guest_os'] + $place,
        'host_containers' => ['name' => 'name'],
        'discovered_hosts' => ['name' => 'hostname', 'ip' => 'ip', 'mac' => 'mac', 'vendor' => 'device_vendor', 'model' => 'device_model', 'os' => 'os_guess', 'kind' => 'device_kind'],
    ];
}

/** Pola, które są własne dla roli i nie są przepisywane między rolami (inny adres zarządzania, nazwa DNS itp.). */
const DEVICE_NO_PUSH = ['ip', 'mac'];

function migrate_devices(PDO $pdo): void
{
    $pdo->exec('CREATE TABLE IF NOT EXISTS devices (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        parent_id INT UNSIGNED NULL,
        parent_manual TINYINT(1) NOT NULL DEFAULT 0,
        name VARCHAR(255) NULL, ip VARCHAR(255) NULL, mac VARCHAR(64) NULL, vendor VARCHAR(190) NULL, model VARCHAR(190) NULL,
        os VARCHAR(255) NULL, kind VARCHAR(40) NULL, maintainer_contact_id INT NULL,
        geo_lat VARCHAR(32) NULL, geo_lon VARCHAR(32) NULL, geo_address VARCHAR(255) NULL,
        manual_fields VARCHAR(255) NOT NULL DEFAULT \'\',
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_devices_parent (parent_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci');
    $pdo->exec('CREATE TABLE IF NOT EXISTS device_members (
        member_type VARCHAR(32) NOT NULL,
        member_id BIGINT UNSIGNED NOT NULL,
        device_id INT UNSIGNED NOT NULL,
        snapshot TEXT NULL,
        PRIMARY KEY (member_type, member_id),
        KEY idx_device_members_device (device_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci');
    // to samo porównywanie tekstów co w pozostałych tabelach (inaczej złączenia i widoki zgłaszają błąd)
    foreach (['devices', 'device_members'] as $table) {
        if ($pdo->query("SELECT table_type = 'BASE TABLE' AND table_collation <> 'utf8mb4_unicode_ci' FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = '{$table}'")->fetchColumn()) {
            $pdo->exec("ALTER TABLE {$table} CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
        }
    }
    $col = $pdo->query("SHOW COLUMNS FROM virtual_machines LIKE 'os_type'")->fetch();
    if ($col && !str_contains((string) $col['Type'], 'routeros')) {
        $pdo->exec("ALTER TABLE virtual_machines MODIFY os_type ENUM('linux','windows','bsd','other','routeros') NOT NULL DEFAULT 'linux'");
    }
    if (!$pdo->query("SHOW COLUMNS FROM virtual_machines LIKE 'os_type_manual'")->fetch()) {
        $pdo->exec('ALTER TABLE virtual_machines ADD os_type_manual TINYINT(1) NOT NULL DEFAULT 0');
    }
    // nazwa u źródła (wirtualizator / Docker): po niej skan rozpoznaje wpis także po ręcznej zmianie nazwy
    foreach (['virtual_machines', 'hypervisors', 'host_containers'] as $table) {
        if (!$pdo->query("SHOW COLUMNS FROM `{$table}` LIKE 'source_name'")->fetch()) {
            $pdo->exec("ALTER TABLE `{$table}` ADD source_name VARCHAR(255) NULL");
        }
    }
    devices_sync($pdo);
}

function device_value($v): string
{
    return trim((string) ($v ?? ''));
}

/** Wszystkie wiersze ról: [typ][id] => wartości wspólne + kolumny potrzebne do łączenia. */
function device_load_roles(PDO $pdo): array
{
    $extra = [
        'network_devices' => ['notes', 'type'], 'hypervisors' => ['physical_server_id'], 'virtual_machines' => ['hypervisor_id', 'os_type', 'os_type_manual'],
        'host_containers' => ['host_type', 'host_id', 'gone_at'], 'discovered_hosts' => ['entity_type', 'entity_id', 'status'],
    ];
    host_net_element_map(true);
    $rows = [];
    foreach (device_role_map() as $type => $map) {
        $cols = ['id'];
        foreach ($map as $field => $col) {
            $cols[] = "`{$col}` AS `f_{$field}`";
        }
        $cols = array_merge($cols, $extra[$type] ?? []);
        $rows[$type] = [];
        foreach ($pdo->query('SELECT ' . implode(', ', $cols) . " FROM `{$type}`") as $r) {
            if ($type === 'host_containers' && $r['gone_at'] !== null) {
                continue;
            }
            $rows[$type][(int) $r['id']] = $r;
        }
    }
    return $rows;
}

/** Segmenty sieci elementu („typ:id”). Element o nieznanym segmencie należy do sieci portalu (''). */
function device_nets(string $key): array
{
    return array_keys(host_net_element_map()[$key] ?? ['' => true]);
}

/** Czy oba elementy mogą stać w tym samym segmencie - ten sam adres w różnych segmentach to różne urządzenia. */
function device_nets_overlap(string $a, string $b): bool
{
    return (bool) array_intersect(device_nets($a), device_nets($b));
}

/** Adresy MAC elementu z jego interfejsów: VM albo urządzenie sieciowe. */
function device_macs(string $type, int $id): array
{
    static $cache = [];
    $sql = [
        'virtual_machines' => 'SELECT mac_address FROM virtual_machine_networks WHERE virtual_machine_id = ?',
        'network_devices' => 'SELECT mac_address FROM network_device_interfaces WHERE network_device_id = ?',
    ][$type];
    if (!isset($cache[$type][$id])) {
        $q = db()->prepare($sql);
        $q->execute([$id]);
        $cache[$type][$id] = array_values(array_filter(array_map('netdev_mac', $q->fetchAll(PDO::FETCH_COLUMN))));
    }
    return $cache[$type][$id];
}

/**
 * Wykryte hosty bez przypisanego elementu, które na pewno są czymś, co już jest w ewidencji.
 * Przy jakiejkolwiek wątpliwości nie łączymy - dwa wpisy są lepsze niż błędne scalenie.
 *  - kontener: host widziany wyłącznie przez serwer, na którym ten kontener działa (adresy 172.x powtarzają się),
 *  - urządzenie sieciowe: adres jego interfejsu, ten sam segment, MAC (gdy znany) zgodny.
 * $device: „rola:id” => id urządzenia. Zwraca „discovered_hosts:id” => „rola:id”.
 */
function device_same_by_ip(PDO $pdo, array $rows, array $device): array
{
    $containers = [];
    foreach ($pdo->query('SELECT id, networks FROM host_containers WHERE gone_at IS NULL AND networks IS NOT NULL') as $r) {
        foreach (json_decode((string) $r['networks'], true) ?: [] as $n) {
            if (!empty($n['ip'])) {
                $containers[$n['ip']][(int) $r['id']] = netdev_mac((string) ($n['mac'] ?? ''));
            }
        }
    }
    $routers = [];
    foreach ($pdo->query('SELECT network_device_id, ip_address, mac_address FROM network_device_interfaces WHERE ip_address IS NOT NULL') as $r) {
        $routers[trim(explode('/', (string) $r['ip_address'])[0])][(int) $r['network_device_id']] = netdev_mac((string) $r['mac_address']);
    }
    $seenBy = [];
    foreach ($pdo->query('SELECT o.discovered_host_id AS id, t.linked_type, t.linked_id FROM discovered_host_observations o
        LEFT JOIN scan_targets t ON t.id = o.scan_target_id') as $r) {
        $seenBy[(int) $r['id']][] = $r['linked_type'] . ':' . (int) $r['linked_id'];
    }
    $nets = array_column($pdo->query('SELECT id, net FROM discovered_hosts')->fetchAll(PDO::FETCH_ASSOC), 'net', 'id');
    $same = [];
    foreach ($rows['discovered_hosts'] as $id => $row) {
        $ip = device_value($row['f_ip']);
        if ($ip === '' || device_value($row['entity_type']) !== '' || $row['status'] === 'ignored') {
            continue;
        }
        $mac = netdev_mac((string) $row['f_mac']);
        $macFits = fn (string $other): bool => $mac === '' || $other === '' || $mac === $other;
        $found = [];
        foreach ($containers[$ip] ?? [] as $cid => $cmac) {
            $c = $rows['host_containers'][$cid] ?? null;
            $host = $c ? ($device[$c['host_type'] . ':' . (int) $c['host_id']] ?? 0) : 0;
            $viewers = array_unique(array_map(fn ($key) => $device[$key] ?? 0, $seenBy[$id] ?? []));
            if ($host && $viewers === [$host] && $macFits($cmac)) {
                $found[] = 'host_containers:' . $cid;
            }
        }
        foreach ($routers[$ip] ?? [] as $nid => $rmac) {
            if (isset($rows['network_devices'][$nid]) && in_array((string) ($nets[$id] ?? ''), device_nets('network_devices:' . $nid), true) && $macFits($rmac)) {
                $found[] = 'network_devices:' . $nid;
            }
        }
        if (count($found) === 1) {
            $same['discovered_hosts:' . $id] = $found[0];
        }
    }
    return $same;
}

/** Klucze wierszy ról, które opisują to samo urządzenie co dany wiersz. */
function device_same_as(string $type, int $id, array $row, array $rows): ?string
{
    if ($type === 'discovered_hosts') {
        $et = (string) ($row['entity_type'] ?? '');
        $eid = (int) ($row['entity_id'] ?? 0);
        return isset($rows[$et][$eid]) && $et !== 'discovered_hosts' ? $et . ':' . $eid : null;
    }
    if ($type === 'virtual_machines') {
        // Router / firewall działający jako VM: to samo urządzenie co wpis w urządzeniach sieciowych.
        $ip = device_value($row['f_ip']);
        $name = mb_strtolower(device_value($row['f_name']));
        $sameName = $name === '' ? [] : array_keys(array_filter($rows['network_devices'], fn ($nd) => mb_strtolower(device_value($nd['f_name'])) === $name
            && in_array($nd['type'], ['router', 'switch', 'firewall'], true)));
        $found = [];
        foreach ($rows['network_devices'] as $nid => $nd) {
            // Wpisane przy urządzeniu wprost - obowiązuje.
            if (preg_match('/Działa jako maszyna wirtualna:[^\n]*\(ID ' . $id . '\)/u', (string) $nd['notes']) === 1) {
                return 'network_devices:' . $nid;
            }
            if ((!($ip !== '' && device_value($nd['f_ip']) === $ip) && $sameName !== [$nid])
                || !device_nets_overlap('virtual_machines:' . $id, 'network_devices:' . $nid)) {
                continue;
            }
            $vmMacs = device_macs('virtual_machines', $id);
            $ndMacs = device_macs('network_devices', $nid);
            if (!$vmMacs || !$ndMacs || array_intersect($vmMacs, $ndMacs)) {
                $found[] = 'network_devices:' . $nid;
            }
        }
        if (count($found) === 1) {
            return $found[0];
        }
    }
    return null;
}

/** Ogólny opis systemu z wirtualizatora („Linux”, „l26”, „Other 4.x or later Linux”) - nie zastępuje dokładniejszego. */
function device_generic_os(string $os): bool
{
    return preg_match('/^(l2[46]|other|(other\s)?([\d.x]+\s(or later\s)?)?linux(\s\(\d+-bit\))?)$/i', $os) === 1;
}

function devices_sync(?PDO $pdo = null): void
{
    static $running = false;
    if ($running) {
        return;
    }
    $pdo = $pdo ?? db();
    if (!(int) $pdo->query("SELECT GET_LOCK('sysmon_devices', 3)")->fetchColumn()) {
        return;
    }
    $running = true;
    try {
        if (device_store_auto_install($pdo)) {
            device_store_link($pdo);
        } else {
            device_sync_members($pdo);
        }
    } finally {
        $running = false;
        $pdo->query("SELECT RELEASE_LOCK('sysmon_devices')");
    }
}

function device_sync_members(PDO $pdo): void
{
    $map = device_role_map();
    $rows = device_load_roles($pdo);
    $devices = [];
    foreach ($pdo->query('SELECT * FROM devices') as $d) {
        $devices[(int) $d['id']] = $d;
    }
    $members = [];
    foreach ($pdo->query('SELECT * FROM device_members') as $m) {
        if (isset($rows[$m['member_type']][(int) $m['member_id']]) && isset($devices[(int) $m['device_id']])) {
            $members[$m['member_type'] . ':' . $m['member_id']] = ['device' => (int) $m['device_id'], 'snap' => json_decode((string) $m['snapshot'], true)];
        } else {
            $pdo->prepare('DELETE FROM device_members WHERE member_type = ? AND member_id = ?')->execute([$m['member_type'], $m['member_id']]);
        }
    }

    // 1. Każdy wiersz roli dostaje urządzenie; wiersze opisujące to samo trafiają do jednego.
    foreach ($rows as $type => $list) {
        foreach ($list as $id => $row) {
            $key = $type . ':' . $id;
            $same = device_same_as($type, $id, $row, $rows);
            $target = $same !== null && isset($members[$same]) ? $members[$same]['device'] : 0;
            if (!isset($members[$key])) {
                if (!$target) {
                    $pdo->exec('INSERT INTO devices () VALUES ()');
                    $target = (int) $pdo->lastInsertId();
                    $devices[$target] = ['id' => $target, 'parent_id' => null, 'parent_manual' => 0, 'manual_fields' => ''] + array_fill_keys(DEVICE_FIELDS, null);
                }
                $members[$key] = ['device' => $target, 'snap' => null];
                $pdo->prepare('INSERT INTO device_members (member_type, member_id, device_id) VALUES (?, ?, ?)')->execute([$type, $id, $target]);
            } elseif ($target && $target !== $members[$key]['device']) {
                // Powiązanie powstało później (np. host przypisany do maszyny): przenosimy rolę, traktując ją jak nową.
                $members[$key] = ['device' => $target, 'snap' => null];
                $pdo->prepare('UPDATE device_members SET device_id = ?, snapshot = NULL WHERE member_type = ? AND member_id = ?')->execute([$target, $type, $id]);
            }
        }
    }
    $byDevice = [];
    foreach ($members as $key => $m) {
        [$type, $id] = explode(':', $key);
        $byDevice[$m['device']][] = [$type, (int) $id];
    }

    // 2. Wspólne pola: zmiany z ról -> urządzenie -> pozostałe role.
    foreach ($byDevice as $deviceId => $list) {
        $d = $devices[$deviceId];
        $old = $d;
        $manual = array_filter(explode(',', (string) $d['manual_fields']));
        $changed = [];
        usort($list, fn ($a, $b) => array_search($a[0], array_keys($map)) <=> array_search($b[0], array_keys($map)));
        foreach ($list as [$type, $id]) {
            $snap = $members[$type . ':' . $id]['snap'];
            foreach ($map[$type] as $field => $col) {
                $v = device_value($rows[$type][$id]["f_{$field}"]);
                if ($v === '') {
                    continue;
                }
                if (device_value($d[$field]) === '') {
                    $d[$field] = $v;
                } elseif ($type !== 'discovered_hosts' && is_array($snap) && $v !== device_value($snap[$field] ?? '')
                    && !in_array($field, $manual, true) && !in_array($field, DEVICE_NO_PUSH, true)
                    && !($field === 'os' && device_generic_os($v) && !device_generic_os(device_value($d[$field])))) {
                    $d[$field] = $v;
                    $changed[$field] = true;
                }
            }
        }
        // Wartości znane z ewidencji (nie ze zgadywania przy skanie sieci) - tylko takie wolno wpisać do ewidencji.
        $inventory = [];
        foreach ($list as [$type, $id]) {
            foreach ($type === 'discovered_hosts' ? [] : $map[$type] as $field => $col) {
                $inventory[$field][device_value($rows[$type][$id]["f_{$field}"])] = true;
            }
        }
        foreach ($list as [$type, $id]) {
            $sets = [];
            $snap = [];
            $prev = $members[$type . ':' . $id]['snap'];
            foreach ($map[$type] as $field => $col) {
                $v = device_value($rows[$type][$id]["f_{$field}"]);
                $want = device_value($d[$field]);
                $push = !in_array($field, DEVICE_NO_PUSH, true) && $want !== '' && $want !== $v
                    // nazwa maszyny VM to jej nazwa w wirtualizatorze - po niej skan ją rozpoznaje
                    && !($type === 'virtual_machines' && $field === 'name' && $v !== '')
                    && ($v === '' || isset($changed[$field]) || in_array($field, $manual, true))
                    && ($type === 'discovered_hosts' || isset($inventory[$field][$want]) || in_array($field, $manual, true))
                    // nazwa hosta wykrytego pochodzi z DNS: zmieniamy ją tylko po ręcznej poprawce albo gdy jest pusta
                    && !($type === 'discovered_hosts' && $field === 'name' && $v !== '' && !in_array($field, $manual, true));
                if ($push) {
                    $sets[$col] = $want;
                    $v = $want;
                }
                $snap[$field] = $v;
            }
            if ($sets) {
                try {
                    $pdo->prepare("UPDATE `{$type}` SET " . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($sets))) . ' WHERE id = ?')
                        ->execute([...array_values($sets), $id]);
                } catch (PDOException $e) {
                    // np. nazwa zajęta albo za długa dla tej tabeli - rola zostaje ze swoją wartością
                    foreach ($map[$type] as $field => $col) {
                        if (isset($sets[$col])) {
                            $snap[$field] = device_value($rows[$type][$id]["f_{$field}"]);
                        }
                    }
                }
            }
            if ($snap !== $prev) {
                $pdo->prepare('UPDATE device_members SET snapshot = ? WHERE member_type = ? AND member_id = ?')
                    ->execute([json_encode($snap, JSON_UNESCAPED_UNICODE), $type, $id]);
            }
        }
        $upd = [];
        foreach (DEVICE_FIELDS as $field) {
            if (device_value($d[$field]) !== device_value($old[$field])) {
                $upd[$field] = mb_substr(device_value($d[$field]), 0, 190);
            }
        }
        if ($upd) {
            $pdo->prepare('UPDATE devices SET ' . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($upd))) . ' WHERE id = ?')
                ->execute([...array_values($upd), $deviceId]);
            $devices[$deviceId] = array_merge($devices[$deviceId], $upd);
        }
        // Router / switch / firewall na VM to nie „linux” z opisu gościa w wirtualizatorze.
        foreach ($list as [$type, $id]) {
            if ($type !== 'virtual_machines') {
                continue;
            }
            $vm = $rows[$type][$id];
            $text = device_value($d['vendor']) . ' ' . device_value($d['os']) . ' ' . device_value($d['model']);
            if (preg_match('/mikrotik|routeros|\bCHR\b/i', $text) !== 1) {
                continue;
            }
            if (!(int) $vm['os_type_manual'] && $vm['os_type'] !== 'routeros') {
                $pdo->prepare("UPDATE virtual_machines SET os_type = 'routeros' WHERE id = ?")->execute([$id]);
            }
            $guest = device_value($vm['f_os']);
            if (stripos(device_value($d['os']), 'routeros') !== false && ($guest === '' || device_generic_os($guest))) {
                $pdo->prepare('UPDATE virtual_machines SET guest_os = ? WHERE id = ?')->execute([mb_substr(device_value($d['os']), 0, 120), $id]);
            }
        }
    }

    // 3. Drzewo „na czym działa”: maszyna -> wirtualizator -> serwer fizyczny, kontener -> host.
    $deviceOf = fn (string $type, int $id): int => $members[$type . ':' . $id]['device'] ?? 0;
    $parents = [];
    foreach ($rows['hypervisors'] as $id => $r) {
        $parents[$deviceOf('hypervisors', $id)] = $deviceOf('physical_servers', (int) $r['physical_server_id']);
    }
    foreach ($rows['virtual_machines'] as $id => $r) {
        $parents[$deviceOf('virtual_machines', $id)] = $deviceOf('hypervisors', (int) $r['hypervisor_id']);
    }
    foreach ($rows['host_containers'] as $id => $r) {
        $parents[$deviceOf('host_containers', $id)] = $deviceOf((string) $r['host_type'], (int) $r['host_id']);
    }
    $set = $pdo->prepare('UPDATE devices SET parent_id = ? WHERE id = ?');
    foreach ($devices as $deviceId => $d) {
        if (!isset($byDevice[$deviceId])) {
            $pdo->prepare('DELETE FROM devices WHERE id = ?')->execute([$deviceId]);
            $pdo->prepare('UPDATE devices SET parent_id = NULL, parent_manual = 0 WHERE parent_id = ?')->execute([$deviceId]);
            continue;
        }
        if ((int) $d['parent_manual']) {
            continue;
        }
        $parent = $parents[$deviceId] ?? 0;
        $parent = $parent === $deviceId ? 0 : $parent;
        if ((int) $d['parent_id'] !== $parent) {
            $set->execute([$parent ?: null, $deviceId]);
        }
    }
}

/** Po ręcznym zapisie formularza: zmienione pola stają się obowiązujące dla urządzenia i nie nadpisze ich skan. */
function device_manual_save(PDO $pdo, string $type, int $id, array $before, array $data): void
{
    $map = device_role_map()[$type] ?? null;
    if (!$map) {
        return;
    }
    if (device_layout_active($pdo)) {
        if ($type === 'virtual_machines' && isset($data['os_type']) && $data['os_type'] !== ($before['os_type'] ?? null)) {
            $pdo->prepare('UPDATE virtual_machines SET os_type_manual = 1 WHERE id = ?')->execute([$id]);
        }
        // nazwa wpisana w wykrytym hoście to nazwa urządzenia (sam host trzyma nazwę z DNS)
        if ($type === 'discovered_hosts' && array_key_exists('hostname', $data) && device_value($data['hostname']) !== device_value($before['hostname'] ?? '')) {
            device_store_common($pdo, device_of($pdo, $type, $id), ['name' => $data['hostname']], 'manual');
        }
        devices_sync($pdo);     // pozostałe pola wspólne zapisał już sam formularz (device_write_source)
        return;
    }
    if ($type === 'virtual_machines' && isset($data['os_type']) && $data['os_type'] !== ($before['os_type'] ?? null)) {
        $pdo->prepare('UPDATE virtual_machines SET os_type_manual = 1 WHERE id = ?')->execute([$id]);
    }
    $changed = [];
    foreach ($map as $field => $col) {
        if (array_key_exists($col, $data) && device_value($data[$col]) !== device_value($before[$col] ?? '')) {
            $changed[$field] = device_value($data[$col]);
        }
    }
    devices_sync($pdo);
    if (!$changed) {
        return;
    }
    $stmt = $pdo->prepare('SELECT d.* FROM device_members m JOIN devices d ON d.id = m.device_id WHERE m.member_type = ? AND m.member_id = ?');
    $stmt->execute([$type, $id]);
    $d = $stmt->fetch();
    if (!$d) {
        return;
    }
    $manual = array_filter(explode(',', (string) $d['manual_fields']));
    $upd = [];
    foreach ($changed as $field => $value) {
        if (in_array($field, DEVICE_NO_PUSH, true)) {
            continue;
        }
        $upd[$field] = $value === '' ? null : $value;
        $manual = $value === '' ? array_diff($manual, [$field]) : array_merge($manual, [$field]);
    }
    if (!$upd) {
        return;
    }
    $upd['manual_fields'] = implode(',', array_unique($manual));
    $pdo->prepare('UPDATE devices SET ' . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($upd))) . ' WHERE id = ?')
        ->execute([...array_values($upd), $d['id']]);
    devices_sync($pdo);
}

/** Po zapisach (POST i programy w tle) wyrównaj urządzenia; błąd nie może psuć właściwej operacji. */
function devices_sync_on_shutdown(): void
{
    if (PHP_SAPI !== 'cli' && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        return;
    }
    register_shutdown_function(function () {
        try {
            if (db()->query("SHOW TABLES LIKE 'device_members'")->fetch()) {
                devices_sync();
            }
        } catch (Throwable $e) {
            error_log('devices_sync: ' . $e->getMessage());
        }
    });
}

function device_type_labels(): array
{
    return [
        'network_devices' => t('Urządzenie sieciowe'), 'physical_servers' => t('Serwer fizyczny'), 'hypervisors' => t('Wirtualizator'),
        'virtual_machines' => t('Maszyna wirtualna'), 'host_containers' => t('Kontener'), 'discovered_hosts' => t('Wykryty host'),
    ];
}

/** Role urządzenia, które bieżąca osoba może zobaczyć: [['type','id','label','url']]. */
function device_links(PDO $pdo, int $deviceId): array
{
    $map = device_role_map();
    $stmt = $pdo->prepare('SELECT member_type, member_id FROM device_members WHERE device_id = ?');
    $stmt->execute([$deviceId]);
    $out = [];
    $members = $stmt->fetchAll();
    // najpierw wpisy z ewidencji, wykryty host na końcu
    usort($members, fn ($a, $b) => array_search($a['member_type'], array_keys($map)) <=> array_search($b['member_type'], array_keys($map)));
    foreach ($members as $m) {
        $type = $m['member_type'];
        $id = (int) $m['member_id'];
        if ($type === 'discovered_hosts') {
            if (!menu_allowed('discovery')) {
                continue;
            }
            $url = 'index.php?page=discovery&view=host&id=' . $id;
        } elseif ($type === 'host_containers') {
            if (!menu_allowed('containers')) {
                continue;
            }
            $url = 'index.php?page=containers';
        } else {
            if (!user_can('view', $type, $id)) {
                continue;
            }
            $url = 'index.php?page=entity&type=' . $type . '&action=edit&id=' . $id;
        }
        $q = $pdo->prepare("SELECT `{$map[$type]['name']}` AS n, " . ($type === 'discovered_hosts' ? 'ip' : 'NULL') . " AS ip FROM `{$type}` WHERE id = ?");
        $q->execute([$id]);
        $r = $q->fetch() ?: ['n' => null, 'ip' => null];
        $out[] = ['type' => $type, 'id' => $id, 'label' => (string) ($r['n'] ?: $r['ip'] ?: '#' . $id), 'url' => $url];
    }
    return $out;
}

function device_links_html(array $links): string
{
    $labels = device_type_labels();
    return implode(' ', array_map(fn ($l) => '<a class="badge badge-light border mr-1" href="' . e($l['url']) . '"><span class="text-muted">' . e($labels[$l['type']]) . ':</span> ' . e($l['label']) . '</a>', $links));
}

/** Karta „Jedno urządzenie” na przeglądzie elementu: wszystkie role, na czym działa i co działa na nim. */
function render_device_card(string $type, int $id): string
{
    if (!isset(device_role_map()[$type])) {
        return '';
    }
    $pdo = db();
    $stmt = $pdo->prepare('SELECT d.* FROM device_members m JOIN devices d ON d.id = m.device_id WHERE m.member_type = ? AND m.member_id = ?');
    $stmt->execute([$type, $id]);
    $d = $stmt->fetch();
    if (!$d) {
        return '';
    }
    $chain = [];
    $seen = [(int) $d['id'] => true];
    for ($p = (int) $d['parent_id']; $p && !isset($seen[$p]); ) {
        $seen[$p] = true;
        $links = device_links($pdo, $p);
        if ($links) {
            array_unshift($chain, device_links_html(array_slice($links, 0, 1)));
        }
        $q = $pdo->prepare('SELECT parent_id FROM devices WHERE id = ?');
        $q->execute([$p]);
        $p = (int) $q->fetchColumn();
    }
    $children = [];
    $q = $pdo->prepare('SELECT id FROM devices WHERE parent_id = ? ORDER BY name');
    $q->execute([$d['id']]);
    foreach ($q->fetchAll(PDO::FETCH_COLUMN) as $child) {
        $links = device_links($pdo, (int) $child);
        if ($links) {
            $children[] = device_links_html(array_slice($links, 0, 1));
        }
    }
    $row = fn (string $label, string $html) => $html === '' ? '' : '<tr><th class="w-25 text-muted font-weight-normal">' . e($label) . '</th><td>' . $html . '</td></tr>';
    return '<div class="card card-outline card-secondary mb-3"><div class="card-header py-2"><h3 class="card-title"><i class="fas fa-cube mr-2"></i>' . te('Jedno urządzenie') . '</h3></div>'
        . '<div class="card-body p-0"><table class="table table-sm mb-0">'
        . $row(t('Wpisy o tym urządzeniu'), device_links_html(device_links($pdo, (int) $d['id'])))
        . $row(t('Działa na'), implode(' <i class="fas fa-angle-right text-muted mx-1"></i> ', $chain))
        . $row(t('Na nim działa'), implode(' ', array_slice($children, 0, 60)) . (count($children) > 60 ? ' …' : ''))
        . '</table></div></div>';
}
