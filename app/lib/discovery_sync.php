<?php

/**
 * Wykryte hosty a ewidencja: gdy host należy do elementu, który został zeskanowany (SSH / API / SNMP / agent),
 * wiemy o nim na pewno - system, rodzaj, producenta i model bierzemy z elementu i oznaczamy jako "pewne".
 *
 * Adres MAC łączy wpisy tego samego hosta: urządzenie z kilkoma adresami IP (router, serwer w kilku sieciach)
 * albo host, który zmienił adres z DHCP, ma kilka wierszy z jednym MAC. Takie wiersze dziedziczą powiązanie z elementem.
 * Wyjątki, przy których MAC niczego nie dowodzi: adresy wirtualne (VRRP / HSRP), puste i rozgłoszeniowe
 * oraz MAC, pod którym widać bardzo wiele adresów (router odpowiadający za cudze adresy - proxy ARP).
 */

const DISCOVERY_MAC_MAX_SIBLINGS = 8;

function migrate_discovery_sync(PDO $pdo): void
{
    static $checked = false;
    if ($checked) {
        return;
    }
    $checked = true;
    $have = $pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'discovered_hosts' AND COLUMN_NAME IN ('device_vendor', 'device_model')")->fetchAll(PDO::FETCH_COLUMN);
    foreach (['device_vendor' => 'VARCHAR(120) NULL AFTER vendor', 'device_model' => 'VARCHAR(160) NULL AFTER device_vendor'] as $column => $definition) {
        if (!in_array($column, $have, true)) {
            try {
                $pdo->exec("ALTER TABLE discovered_hosts ADD COLUMN {$column} {$definition}");
            } catch (Throwable $e) {
                // tabeli jeszcze nie ma albo równoległe żądanie dodało kolumnę
            }
        }
    }
}

/** Czy adres MAC nadaje się do rozpoznawania "to ten sam host". */
function discovery_mac_usable(string $mac): bool
{
    $mac = strtolower(trim($mac));
    if (!preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $mac) || $mac === '00:00:00:00:00:00' || $mac === 'ff:ff:ff:ff:ff:ff') {
        return false;
    }
    if (hexdec(substr($mac, 0, 2)) & 1) {
        return false;   // adres grupowy (multicast)
    }
    // Adresy wirtualne bramy: VRRP (00:00:5e:00:01:xx, 00:00:5e:00:02:xx), HSRP (00:00:0c:07:ac:xx, 00:00:0c:9f:fx:xx), GLBP (00:07:b4:00:xx:xx)
    // oraz 02:42:… - Docker wylicza go z adresu IP, więc powtarza się na różnych komputerach.
    foreach (['02:42:', '00:00:5e:00:01:', '00:00:5e:00:02:', '00:00:0c:07:ac:', '00:00:0c:9f:f', '00:07:b4:00:'] as $prefix) {
        if (str_starts_with($mac, $prefix)) {
            return false;
        }
    }
    return true;
}

/**
 * Pewna wiedza o elemencie ewidencji ze skanu: ['os', 'kind', 'source', 'vendor', 'model', 'name'] albo null,
 * gdy element nie był skanowany (wtedy zostaje przypuszczenie).
 */
function discovery_entity_facts(string $type, int $id): ?array
{
    static $cache = [];
    $key = $type . ':' . $id;
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }
    $pdo = db();
    $kinds = discovery_kinds();
    $facts = null;
    $osKind = function (string $os): string {
        return match (true) {
            (bool) preg_match('/esxi|proxmox|hyper-v|xenserver/i', $os) => 'hypervisor',
            (bool) preg_match('/windows/i', $os) => 'windows',
            $os !== '' => 'linux',
            default => '',
        };
    };
    if ($type === 'network_devices') {
        $stmt = $pdo->prepare('SELECT name, type, vendor, model, firmware, last_scan_at FROM network_devices WHERE id = ?');
        $stmt->execute([$id]);
        $dev = $stmt->fetch();
        if ($dev && $dev['last_scan_at']) {
            $firmware = trim((string) $dev['firmware']);
            $vendor = trim((string) $dev['vendor']);
            $os = $firmware !== '' && $vendor !== '' && stripos($firmware, $vendor) === false ? $vendor . ' ' . $firmware : ($firmware !== '' ? $firmware : $vendor);
            $facts = ['os' => $os, 'kind' => isset($kinds[(string) $dev['type']]) ? (string) $dev['type'] : 'other', 'source' => 'skan urządzenia', 'vendor' => $vendor, 'model' => trim((string) $dev['model']), 'name' => (string) $dev['name']];
        }
    } elseif ($type === 'hypervisors') {
        $stmt = $pdo->prepare('SELECT h.name, h.type, h.version, h.last_agent_scan_at, s.vendor, s.model FROM hypervisors h LEFT JOIN physical_servers s ON s.id = h.physical_server_id WHERE h.id = ?');
        $stmt->execute([$id]);
        $h = $stmt->fetch();
        if ($h && $h['last_agent_scan_at']) {
            $product = ['esxi' => 'VMware ESXi', 'proxmox' => 'Proxmox VE', 'hyperv' => 'Microsoft Hyper-V', 'hyper-v' => 'Microsoft Hyper-V', 'kvm' => 'KVM', 'xen' => 'Xen'][strtolower((string) $h['type'])] ?? strtoupper((string) $h['type']);
            $facts = ['os' => trim($product . ' ' . $h['version']), 'kind' => 'hypervisor', 'source' => 'skan wirtualizatora', 'vendor' => trim((string) $h['vendor']), 'model' => trim((string) $h['model']), 'name' => (string) $h['name']];
        }
    } elseif ($type === 'physical_servers') {
        $stmt = $pdo->prepare('SELECT hostname, vendor, model, os_name, os_version, last_agent_scan_at FROM physical_servers WHERE id = ?');
        $stmt->execute([$id]);
        $s = $stmt->fetch();
        if ($s && $s['last_agent_scan_at'] && trim((string) $s['os_name']) !== '') {
            $os = trim($s['os_name'] . ' ' . $s['os_version']);
            $facts = ['os' => $os, 'kind' => $osKind($os), 'source' => 'skan serwera', 'vendor' => trim((string) $s['vendor']), 'model' => trim((string) $s['model']), 'name' => (string) $s['hostname']];
        }
    } elseif ($type === 'virtual_machines') {
        $stmt = $pdo->prepare('SELECT name, os_type, os_name, os_version, guest_os, last_agent_scan_at, last_hypervisor_scan_at FROM virtual_machines WHERE id = ?');
        $stmt->execute([$id]);
        $vm = $stmt->fetch();
        if ($vm && ($vm['last_agent_scan_at'] || $vm['last_hypervisor_scan_at'])) {
            $agentOs = trim($vm['os_name'] . ' ' . $vm['os_version']);
            $os = $vm['last_agent_scan_at'] && $agentOs !== '' ? $agentOs : (string) ($vm['guest_os'] ?: ucfirst((string) $vm['os_type']));
            if ($os !== '') {
                $kind = $osKind($os) === 'hypervisor' ? 'hypervisor' : (['linux' => 'linux', 'windows' => 'windows'][(string) $vm['os_type']] ?? ($osKind($os) === 'windows' ? 'windows' : 'vm'));
                $facts = ['os' => $os, 'kind' => $kind, 'source' => $vm['last_agent_scan_at'] ? 'skan agentem' : 'dane z wirtualizatora', 'weak' => empty($vm['last_agent_scan_at']), 'vendor' => '', 'model' => 'maszyna wirtualna', 'name' => (string) $vm['name']];
            }
        }
    }
    if ($facts) {
        $facts['os'] = mb_substr($facts['os'], 0, 120);
        $facts['vendor'] = mb_substr($facts['vendor'], 0, 120);
        $facts['model'] = mb_substr($facts['model'], 0, 160);
    }
    return $cache[$key] = $facts;
}

/**
 * Wiersze z tym samym adresem MAC to ten sam host: nieprzypisane dziedziczą element po rodzeństwie
 * (gdy wszystkie przypisane wskazują jeden element), a bez elementu - potwierdzenie rodzaju i systemu.
 * Zwraca liczbę zmienionych wierszy.
 */
function discovery_sync_mac_siblings(PDO $pdo): int
{
    $groups = [];
    foreach ($pdo->query("SELECT id, ip, mac, entity_type, entity_id, status, os_guess, device_kind, os_confidence, confirmed_by FROM discovered_hosts WHERE mac IS NOT NULL AND mac <> ''") as $row) {
        $groups[strtolower((string) $row['mac'])][] = $row;
    }
    $changed = 0;
    foreach ($groups as $mac => $rows) {
        if (count($rows) < 2 || count($rows) > DISCOVERY_MAC_MAX_SIBLINGS || !discovery_mac_usable($mac)) {
            continue;
        }
        $elements = [];
        $confirmed = null;
        foreach ($rows as $row) {
            if ($row['entity_type']) {
                $elements[$row['entity_type'] . ':' . (int) $row['entity_id']] = [$row['entity_type'], (int) $row['entity_id']];
            }
            if ($row['os_confidence'] === 'confirmed' && $row['confirmed_by'] && !$confirmed) {
                $confirmed = $row;
            }
        }
        foreach ($rows as $row) {
            if ($row['entity_type']) {
                continue;
            }
            if (count($elements) === 1) {
                [$type, $id] = reset($elements);
                $pdo->prepare("UPDATE discovered_hosts SET entity_type = ?, entity_id = ?, status = IF(status = 'ignored', 'ignored', 'known') WHERE id = ? AND entity_type IS NULL")->execute([$type, $id, (int) $row['id']]);
                $cols = discovery_element_columns(['type' => $type, 'id' => $id]);
                $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = ?, physical_server_id = ?, hypervisor_id = ?, network_device_id = ? WHERE source = "scan" AND (discovered_host_id = ? OR (discovered_host_id IS NULL AND ip_address = ?))')
                    ->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], (int) $row['id'], $row['ip']]);
                if (function_exists('discovery_assign_transfer')) {
                    discovery_assign_transfer($pdo, (int) $row['id'], $type, $id);
                }
                $changed++;
            } elseif (!$elements && $confirmed && $row['os_confidence'] !== 'confirmed') {
                $pdo->prepare("UPDATE discovered_hosts SET os_guess = ?, device_kind = ?, os_confidence = 'confirmed', guess_reason = ? WHERE id = ? AND os_confidence <> 'confirmed'")
                    ->execute([$confirmed['os_guess'], $confirmed['device_kind'], mb_substr('pewne: ten sam adres MAC co ' . $confirmed['ip'] . ' (potwierdzony ręcznie)', 0, 255), (int) $row['id']]);
                $changed++;
            }
        }
    }
    return $changed;
}

/**
 * Uzupełnia wykryte hosty należące do zeskanowanych elementów: system, rodzaj, producent, model, nazwa - jako pewne.
 * Dane ze skanu elementu mają pierwszeństwo także przed ręcznym potwierdzeniem (to odpowiedź samego urządzenia),
 * z wyjątkiem słabych danych z wirtualizatora (maszyna bez skanu agentem) - tu wygrywa ręczne potwierdzenie.
 * Zwraca liczbę zmienionych wierszy.
 */
function discovery_sync_known(PDO $pdo): int
{
    migrate_discovery_sync($pdo);
    $changed = discovery_sync_mac_siblings($pdo);
    $update = $pdo->prepare("UPDATE discovered_hosts SET os_guess = ?, device_kind = ?, os_confidence = 'confirmed', guess_reason = ?, confirmed_by = NULL, confirmed_at = NULL,
        device_vendor = ?, device_model = ?, hostname = ?, hostname_source = ? WHERE id = ?");
    foreach ($pdo->query('SELECT * FROM discovered_hosts WHERE entity_type IS NOT NULL AND entity_id IS NOT NULL') as $row) {
        $facts = discovery_entity_facts((string) $row['entity_type'], (int) $row['entity_id']);
        if (!$facts) {
            continue;
        }
        // Skan głęboki wygrywa z ewidencją, gdy użytkownik tak zdecydował (deep_override) albo gdy dane z wirtualizatora są słabe.
        $deepKnown = trim((string) ($row['deep_os'] ?? '')) !== '' || trim((string) ($row['deep_kind'] ?? '')) !== '';
        $override = (int) ($row['deep_override'] ?? 0);
        if ($deepKnown && ($override === 1 || ($override === 0 && !empty($facts['weak']) && empty($row['confirmed_by'])))) {
            continue;
        }
        // Ręczne potwierdzenie wygrywa ze słabymi danymi z wirtualizatora (np. MikroTik CHR, który ESXi podaje jako "Other Linux").
        if (!empty($facts['weak']) && $row['os_confidence'] === 'confirmed' && !empty($row['confirmed_by'])) {
            continue;
        }
        $os = $facts['os'] !== '' ? $facts['os'] : (string) $row['os_guess'];
        $kind = $facts['kind'] !== '' ? $facts['kind'] : (string) $row['device_kind'];
        $reason = 'pewne: ' . $facts['source'];
        $hostname = (string) $row['hostname'];
        $hostnameSource = (string) $row['hostname_source'];
        if ($hostname === '' && $facts['name'] !== '' && $facts['name'] !== (string) $row['ip']) {
            $hostname = mb_substr($facts['name'], 0, 190);
            $hostnameSource = 'ewidencja';
        }
        // Pusty producent / model w ewidencji nie kasuje tego, co już ustalił skan.
        $vendorNow = $facts['vendor'] !== '' ? $facts['vendor'] : (string) ($row['device_vendor'] ?? '');
        $modelNow = $facts['model'] !== '' ? $facts['model'] : (string) ($row['device_model'] ?? '');
        $new = [$os, $kind, 'confirmed', $reason, $vendorNow, $modelNow, $hostname];
        $old = [(string) $row['os_guess'], (string) $row['device_kind'], (string) $row['os_confidence'], (string) $row['guess_reason'], (string) ($row['device_vendor'] ?? ''), (string) ($row['device_model'] ?? ''), (string) $row['hostname']];
        if ($new === $old) {
            continue;
        }
        $update->execute([$os !== '' ? $os : null, $kind !== '' ? $kind : null, $reason, $vendorNow !== '' ? $vendorNow : null, $modelNow !== '' ? $modelNow : null,
            $hostname !== '' ? $hostname : null, $hostnameSource !== '' ? $hostnameSource : null, (int) $row['id']]);
        $changed++;
    }
    return $changed;
}

/** Inne wiersze z tym samym adresem MAC (ten sam host pod innymi adresami IP). */
function discovery_mac_siblings(PDO $pdo, array $host): array
{
    $mac = (string) ($host['mac'] ?? '');
    if (!discovery_mac_usable($mac)) {
        return [];
    }
    $stmt = $pdo->prepare('SELECT id, ip, hostname, last_ping_ok, last_seen_at FROM discovered_hosts WHERE mac = ? AND id <> ? ORDER BY INET_ATON(ip) LIMIT 20');
    $stmt->execute([$mac, (int) $host['id']]);
    return $stmt->fetchAll();
}
