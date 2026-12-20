<?php

/**
 * Wspólna ewidencja przynależności do VLANów.
 * Jeden VLAN może mieć wiele urządzeń (switch, router, firewall, serwer, wirtualizator, VM),
 * a jedno urządzenie może należeć do wielu VLANów (per interfejs).
 */

const VLAN_MEMBER_TYPES = ['network_device', 'physical_server', 'hypervisor', 'virtual_machine'];
const VLAN_MEMBER_MODES = ['access', 'tagged', 'untagged', 'native', 'svi', 'subinterface', 'portgroup', 'bridge', 'defined', 'other'];

function vlan_valid_tag(mixed $tag): ?int
{
    $tag = trim((string) $tag);
    if ($tag === '' || !ctype_digit($tag)) {
        return null;
    }
    $tag = (int) $tag;
    return ($tag >= 1 && $tag <= 4094) ? $tag : null;
}

/** Zwraca id VLANu o danym tagu, tworząc go przy pierwszym wykryciu. */
function vlan_ensure(PDO $pdo, int $tag, ?string $name = null, ?string $subnet = null): int
{
    static $cache = [];
    if (isset($cache[$tag])) {
        $id = $cache[$tag];
    } else {
        $stmt = $pdo->prepare('SELECT id FROM vlans WHERE vlan_tag = ? LIMIT 1');
        $stmt->execute([$tag]);
        $id = (int) ($stmt->fetchColumn() ?: 0);
    }

    $name = trim((string) $name);
    if ($id) {
        // Nazwa z urządzenia nadpisuje tylko automatyczną nazwę "VLAN 20".
        if ($name !== '' && !preg_match('/^VLAN0*' . $tag . '$/i', $name)) {
            $update = $pdo->prepare('UPDATE vlans SET name = ? WHERE id = ? AND name = ?');
            $update->execute([mb_substr($name, 0, 190), $id, 'VLAN ' . $tag]);
        }
        if ($subnet) {
            $update = $pdo->prepare('UPDATE vlans SET subnet = COALESCE(subnet, ?) WHERE id = ?');
            $update->execute([$subnet, $id]);
        }
        return $cache[$tag] = $id;
    }

    $insert = $pdo->prepare('INSERT INTO vlans (vlan_tag, name, subnet, gateway, notes) VALUES (?, ?, ?, NULL, ?)');
    $insert->execute([$tag, $name !== '' ? mb_substr($name, 0, 190) : 'VLAN ' . $tag, $subnet, 'VLAN wykryty automatycznie podczas skanu.']);
    return $cache[$tag] = (int) $pdo->lastInsertId();
}

function vlan_member_upsert(PDO $pdo, int $vlanId, string $memberType, int $memberId, string $interface, string $mode, ?string $ip = null, string $source = 'scan', ?int $scanTargetId = null, ?string $notes = null, string $origin = 'host'): void
{
    if (!in_array($memberType, VLAN_MEMBER_TYPES, true) || $memberId <= 0) {
        return;
    }
    if (!in_array($mode, VLAN_MEMBER_MODES, true)) {
        $mode = 'other';
    }
    $stmt = $pdo->prepare('
        INSERT INTO vlan_members (vlan_id, member_type, member_id, interface_name, mode, ip_address, source, origin, scan_target_id, last_seen_at, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?)
        ON DUPLICATE KEY UPDATE
            mode = IF(VALUES(mode) = "other", mode, VALUES(mode)),
            origin = VALUES(origin),
            ip_address = COALESCE(VALUES(ip_address), ip_address),
            source = IF(source = "manual", source, VALUES(source)),
            scan_target_id = COALESCE(VALUES(scan_target_id), scan_target_id),
            last_seen_at = NOW(),
            notes = COALESCE(VALUES(notes), notes)
    ');
    $stmt->execute([$vlanId, $memberType, $memberId, mb_substr($interface, 0, 120), $mode, $ip ?: null, $source, mb_substr($origin, 0, 60), $scanTargetId, $notes]);
}

/**
 * Usuwa automatyczne przypisania, których nie potwierdził bieżący skan (ręczne zostają).
 * $origin rozdziela źródła: VLANy VM widziane z wnętrza VM ("host") i z wirtualizatora ("hypervisor:ID")
 * nie kasują się nawzajem.
 */
function vlan_members_prune(PDO $pdo, string $memberType, int $memberId, string $seenSince, string $origin = 'host'): int
{
    $stmt = $pdo->prepare('DELETE FROM vlan_members WHERE member_type = ? AND member_id = ? AND origin = ? AND source <> "manual" AND (last_seen_at IS NULL OR last_seen_at < ?)');
    $stmt->execute([$memberType, $memberId, $origin, $seenSince]);
    return $stmt->rowCount();
}

function vlan_db_now(PDO $pdo): string
{
    return (string) $pdo->query('SELECT NOW()')->fetchColumn();
}

/**
 * Zamienia listę "1,10,20-25,100" na tablicę tagów.
 * Zakresy są przycinane do $known (VLANy zdefiniowane na urządzeniu), żeby "1-4094" nie tworzyło 4094 wpisów.
 */
function vlan_expand_list(string $list, array $known = [], int $maxRange = 64): array
{
    $list = strtolower(trim($list));
    if ($list === '' || $list === 'none') {
        return [];
    }
    if ($list === 'all') {
        return array_values(array_unique(array_map('intval', $known)));
    }
    $knownSet = array_flip(array_map('intval', $known));
    $out = [];
    foreach (preg_split('/[,\s]+/', $list) as $part) {
        if ($part === '') {
            continue;
        }
        if (preg_match('/^(\d+)-(\d+)$/', $part, $m)) {
            $from = (int) $m[1];
            $to = (int) $m[2];
            if ($to < $from) {
                [$from, $to] = [$to, $from];
            }
            if ($knownSet) {
                foreach (array_keys($knownSet) as $tag) {
                    if ($tag >= $from && $tag <= $to) {
                        $out[] = $tag;
                    }
                }
            } elseif ($to - $from <= $maxRange) {
                for ($tag = $from; $tag <= $to; $tag++) {
                    $out[] = $tag;
                }
            }
        } elseif (ctype_digit($part)) {
            $out[] = (int) $part;
        }
    }
    $out = array_filter($out, fn ($tag) => $tag >= 1 && $tag <= 4094);
    return array_values(array_unique($out));
}

function vlan_member_label(string $memberType, int $memberId): array
{
    $map = [
        'network_device' => ['network_devices', 'name', t('Urządzenie sieciowe')],
        'physical_server' => ['physical_servers', 'hostname', t('Serwer fizyczny')],
        'hypervisor' => ['hypervisors', 'name', t('Wirtualizator')],
        'virtual_machine' => ['virtual_machines', 'name', 'VM'],
    ];
    [$table, $field, $kind] = $map[$memberType] ?? [null, null, $memberType];
    $label = $table ? row_label($memberId, $table, $field) : '';
    return [
        'kind' => $kind,
        'label' => $label !== '' ? $label : ('#' . $memberId),
        'url' => $table ? "index.php?page=entity&type={$table}&action=edit&id={$memberId}" : '#',
    ];
}

/**
 * Synchronizuje VLANy hosta z payloadu agenta (Linux, ESXi, Proxmox, Windows).
 * Źródła: <vlan> z agenta, nazwy interfejsów eth0.20, VLAN z interfejsu, portgrupy ESXi.
 */
function agent_sync_host_vlans(PDO $pdo, string $memberType, int $memberId, array $payload, ?int $scanTargetId = null): int
{
    if ($memberId <= 0) {
        return 0;
    }
    $seenSince = vlan_db_now($pdo);
    $source = $scanTargetId ? 'scan' : 'agent';
    $seenVlans = [];
    $ipByIface = [];

    foreach ($payload['interfaces'] ?? [] as $iface) {
        $name = trim((string) ($iface['name'] ?? ''));
        $address = trim((string) ($iface['address'] ?? ''));
        if ($name !== '' && strtolower((string) ($iface['family'] ?? '')) === 'inet' && $address !== '') {
            $ipByIface[$name] = $ipByIface[$name] ?? explode('/', $address)[0];
        }
    }

    foreach ($payload['interfaces'] ?? [] as $iface) {
        $tag = vlan_valid_tag($iface['vlan'] ?? '');
        $name = trim((string) ($iface['name'] ?? ''));
        if (!$tag || $name === '') {
            continue;
        }
        $subnet = ($net = agent_ipv4_network_from_address((string) ($iface['address'] ?? ''))) ? $net['cidr'] : null;
        $vlanId = vlan_ensure($pdo, $tag, null, $subnet);
        vlan_member_upsert($pdo, $vlanId, $memberType, $memberId, $name, 'subinterface', $ipByIface[$name] ?? null, $source, $scanTargetId);
        $seenVlans[$vlanId] = true;
    }

    foreach ($payload['vlans'] ?? [] as $vlan) {
        $interface = trim((string) ($vlan['interface'] ?? ''));
        $modeRaw = strtolower(trim((string) ($vlan['mode'] ?? '')));
        $tags = str_contains((string) ($vlan['id'] ?? ''), '-')
            ? vlan_expand_list((string) $vlan['id'])
            : array_filter([vlan_valid_tag($vlan['id'] ?? '')]);
        foreach ($tags as $tag) {
            // VLAN 1 na mostku to domyślny PVID na każdym porcie - pomijamy szum.
            if ($tag === 1 && str_starts_with($modeRaw, 'bridge')) {
                continue;
            }
            $mode = match (true) {
                $modeRaw === 'portgroup' => 'portgroup',
                $modeRaw === 'subinterface' => 'subinterface',
                $modeRaw === 'bridge-untagged' => 'untagged',
                $modeRaw === 'bridge-tagged' => 'tagged',
                in_array($modeRaw, VLAN_MEMBER_MODES, true) => $modeRaw,
                $modeRaw === '' && str_contains($interface, '.') => 'subinterface',
                default => 'other',
            };
            $vlanId = vlan_ensure($pdo, $tag, $vlan['name'] ?? null);
            vlan_member_upsert($pdo, $vlanId, $memberType, $memberId, $interface, $mode, $ipByIface[$interface] ?? null, $source, $scanTargetId);
            $seenVlans[$vlanId] = true;
        }
    }

    foreach ($payload['hypervisor_inventory']['portgroups'] ?? [] as $pg) {
        $tag = vlan_valid_tag($pg['vlan'] ?? '');
        $name = trim((string) ($pg['name'] ?? ''));
        if (!$tag || $name === '') {
            continue;
        }
        $vlanId = vlan_ensure($pdo, $tag);
        vlan_member_upsert($pdo, $vlanId, $memberType, $memberId, $name, 'portgroup', null, $source, $scanTargetId, 'vSwitch: ' . ($pg['vswitch'] ?? ''));
        $seenVlans[$vlanId] = true;
    }

    vlan_members_prune($pdo, $memberType, $memberId, $seenSince);
    return count($seenVlans);
}

/** Mapuje sieci VM z inventory wirtualizatora (portgrupy ESXi / tagi Proxmox) na VLANy VM. */
function agent_sync_vm_vlans_from_inventory(PDO $pdo, int $vmId, array $vm, array $portgroupVlans, ?int $scanTargetId = null, int $hypervisorId = 0): int
{
    $origin = 'hypervisor:' . $hypervisorId;
    $seenSince = vlan_db_now($pdo);
    $count = 0;
    $firstVlanId = null;
    $source = $scanTargetId ? 'scan' : 'agent';

    $networks = array_filter(array_map('trim', explode(',', (string) ($vm['networks'] ?? ($vm['network_name'] ?? '')))));
    foreach (array_values(array_unique($networks)) as $index => $network) {
        $tag = $portgroupVlans[$network] ?? null;
        if (!$tag) {
            continue;
        }
        $vlanId = vlan_ensure($pdo, $tag);
        $firstVlanId ??= $vlanId;
        vlan_member_upsert($pdo, $vlanId, 'virtual_machine', $vmId, 'nic' . $index . ' (' . $network . ')', 'portgroup', null, $source, $scanTargetId, null, $origin);
        $count++;
    }

    foreach ($vm['nics'] ?? [] as $nic) {
        $tag = vlan_valid_tag($nic['vlan'] ?? '');
        if (!$tag) {
            continue;
        }
        $vlanId = vlan_ensure($pdo, $tag);
        $firstVlanId ??= $vlanId;
        $iface = trim((string) ($nic['name'] ?? 'nic')) . (!empty($nic['bridge']) ? ' (' . $nic['bridge'] . ')' : '');
        vlan_member_upsert($pdo, $vlanId, 'virtual_machine', $vmId, $iface, 'access', $nic['ip'] ?? null, $source, $scanTargetId, !empty($nic['mac']) ? 'MAC ' . $nic['mac'] : null, $origin);
        $count++;
    }

    if ($count > 0) {
        vlan_members_prune($pdo, 'virtual_machine', $vmId, $seenSince, $origin);
        if ($firstVlanId) {
            $stmt = $pdo->prepare('UPDATE virtual_machines SET vlan_id = COALESCE(vlan_id, ?) WHERE id = ?');
            $stmt->execute([$firstVlanId, $vmId]);
        }
    }
    return $count;
}


/* ====================== Lista VLAN-ów: na których urządzeniach VLAN występuje ====================== */

/**
 * Elementy każdego VLAN-u do kolumny "Urządzenia" na liście: [vlan_id => [['type', 'id', 'name', 'ports', 'modes'], ...]].
 * Kolejność: urządzenia sieciowe, wirtualizatory, serwery, maszyny VM; tylko elementy, które użytkownik może oglądać.
 */
function vlan_list_members(): array
{
    $tables = ['network_device' => ['network_devices', 'name'], 'hypervisor' => ['hypervisors', 'name'], 'physical_server' => ['physical_servers', 'hostname'], 'virtual_machine' => ['virtual_machines', 'name']];
    $names = [];
    foreach ($tables as $short => [$table, $field]) {
        $names[$short] = array_column(option_rows($table, $field), 'label', 'id');
    }
    $out = [];
    $sql = "SELECT vlan_id, member_type, member_id, COUNT(DISTINCT NULLIF(interface_name, '')) AS ports, GROUP_CONCAT(DISTINCT mode ORDER BY mode SEPARATOR ', ') AS modes
            FROM vlan_members GROUP BY vlan_id, member_type, member_id
            ORDER BY vlan_id, FIELD(member_type, 'network_device', 'hypervisor', 'physical_server', 'virtual_machine'), member_id";
    foreach (db()->query($sql) as $row) {
        $short = (string) $row['member_type'];
        $id = (int) $row['member_id'];
        if (!isset($tables[$short], $names[$short][$id]) || !user_can('view', $tables[$short][0], $id)) {
            continue;
        }
        $out[(int) $row['vlan_id']][] = ['type' => $tables[$short][0], 'id' => $id, 'name' => (string) $names[$short][$id], 'ports' => (int) $row['ports'], 'modes' => (string) $row['modes']];
    }
    return $out;
}

/** Komórka "Urządzenia" na liście VLAN-ów: nazwy z linkami; maszyn VM najwyżej kilka, reszta pod linkiem do zakładki VLAN-u. */
function render_vlan_list_members(int $vlanId, array $members, int $vmLimit = 6): string
{
    if (!$members) {
        return '<span class="text-muted">' . te('brak') . '</span>';
    }
    $icons = sysmon_entity_types();
    $parts = [];
    $vms = 0;
    $hidden = 0;
    foreach ($members as $member) {
        if ($member['type'] === 'virtual_machines' && ++$vms > $vmLimit) {
            $hidden++;
            continue;
        }
        $title = ($icons[$member['type']][1] ?? '') . ($member['ports'] > 0 ? ' · ' . t('interfejsów w tym VLAN-ie') . ': ' . $member['ports'] : '') . ($member['modes'] !== '' ? ' · ' . t('tryb') . ': ' . $member['modes'] : '');
        $parts[] = '<span class="text-nowrap mr-2" title="' . e($title) . '"><i class="' . e($icons[$member['type']][2] ?? 'fas fa-cube') . ' text-muted mr-1"></i>'
            . '<a href="' . e(entity_url($member['type'], $member['id'])) . '">' . e($member['name']) . '</a>'
            . ($member['ports'] > 1 ? ' <span class="text-muted small">(' . $member['ports'] . ' interf.)</span>' : '') . '</span>';
    }
    if ($hidden > 0) {
        $parts[] = '<a class="small text-nowrap" href="' . e(entity_url('vlans', $vlanId, 'vlan-members')) . '">+ ' . $hidden . ' ' . te('VM więcej') . '</a>';
    }
    return implode(' ', $parts);
}

/** Ta sama komórka jako zwykły tekst (eksport do CSV / XLSX / PDF) - wszystkie elementy, bez skracania. */
function vlan_list_members_text(array $members): string
{
    return implode(', ', array_map(fn ($member) => $member['name'], $members));
}
