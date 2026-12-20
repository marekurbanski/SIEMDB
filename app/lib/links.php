<?php

/**
 * Powiązania między elementami bazy: adres IP → sieć, sieć → wszystkie adresy/urządzenia,
 * dowolny element → systemy biznesowe.
 */

function sysmon_entity_types(): array
{
    // typ (nazwa tabeli) => [pole etykiety, nazwa rodzaju, ikona]
    return [
        'physical_servers' => ['hostname', t('Serwer fizyczny'), 'fas fa-microchip'],
        'hypervisors' => ['name', t('Wirtualizator'), 'fas fa-layer-group'],
        'virtual_machines' => ['name', t('Maszyna VM'), 'fas fa-desktop'],
        'network_devices' => ['name', t('Urządzenie sieciowe'), 'fas fa-network-wired'],
        'networks' => ['name', t('Sieć'), 'fas fa-globe-europe'],
        'vlans' => ['name', 'VLAN', 'fas fa-route'],
        'applications' => ['name', t('Aplikacja'), 'fas fa-cubes'],
        'racks' => ['name', t('Szafa rack'), 'fas fa-server'],
        'data_centers' => ['name', t('Serwerownia'), 'fas fa-map-marker-alt'],
    ];
}

function entity_url(string $type, int $id, string $anchor = ''): string
{
    return "index.php?page=entity&type={$type}&action=edit&id={$id}" . ($anchor !== '' ? '#' . $anchor : '');
}

function entity_link(string $type, int $id, ?string $label = null, string $anchor = ''): string
{
    $types = function_exists('sysmon_all_types') ? sysmon_all_types() : sysmon_entity_types();
    if (!isset($types[$type]) || $id <= 0) {
        return e((string) $label);
    }
    $label = $label ?? row_label($id, $type, $types[$type][0], false);
    if ($type === 'vlans' && $label !== '') {
        $tag = row_label($id, 'vlans', 'vlan_tag');
        $label = 'VLAN ' . $tag . ($label !== 'VLAN ' . $tag ? ' · ' . $label : '');
    }
    // Własna nazwa użytkownika na pierwszym miejscu, nazwa ze skanu jako dopisek.
    $alias = function_exists('entity_alias') ? entity_alias($type, $id) : null;
    $text = e($label !== '' ? $label : '#' . $id);
    if ($alias !== null && $alias !== $label) {
        $text = e($alias) . ' <span class="text-muted font-weight-normal">(' . $text . ')</span>';
    }
    return '<a href="' . e(entity_url($type, $id, $anchor)) . '"><i class="' . e($types[$type][2]) . ' mr-1 text-muted"></i>' . $text . '</a>'
        . (function_exists('peek_button') ? peek_button($type, $id, $alias ?? $label) : '');
}

/* ---------- Adresacja: IP ↔ sieć ---------- */

function ipv4_in_cidr(string $ip, string $cidr): bool
{
    if (!str_contains($cidr, '/')) {
        return false;
    }
    [$net, $prefix] = explode('/', $cidr, 2);
    $ipLong = ip2long(trim($ip));
    $netLong = ip2long(trim($net));
    $prefix = (int) $prefix;
    if ($ipLong === false || $netLong === false || $prefix < 0 || $prefix > 32) {
        return false;
    }
    $mask = $prefix === 0 ? 0 : (~((1 << (32 - $prefix)) - 1)) & 0xFFFFFFFF;
    return (($ipLong & 0xFFFFFFFF) & $mask) === (($netLong & 0xFFFFFFFF) & $mask);
}

function sysmon_networks(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = db()->query('SELECT n.*, v.vlan_tag, v.name AS vlan_name FROM networks n LEFT JOIN vlans v ON v.id = n.vlan_id')->fetchAll();
        foreach ($cache as &$row) {
            $row['prefix'] = str_contains((string) $row['cidr'], '/') ? (int) explode('/', $row['cidr'])[1] : -1;
        }
        unset($row);
        usort($cache, fn ($a, $b) => $b['prefix'] <=> $a['prefix']);   // najpierw najwęższe sieci
    }
    return $cache;
}

/** Najwęższa sieć z ewidencji, do której należy adres. */
function network_for_ip(?string $ip, bool $refresh = false): ?array
{
    $ip = trim(explode('/', (string) $ip)[0]);
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return null;
    }
    foreach (sysmon_networks($refresh) as $network) {
        if ($network['prefix'] >= 0 && ipv4_in_cidr($ip, (string) $network['cidr'])) {
            return $network;
        }
    }
    return null;
}

/** Adres IP z linkiem do jego sieci (klasy adresowej) - żeby od razu zobaczyć, co jeszcze w niej jest. */
function ip_link(?string $ip, bool $showNetwork = true): string
{
    $ip = trim((string) $ip);
    if ($ip === '') {
        return '';
    }
    $network = network_for_ip($ip);
    if (!$network) {
        return '<span class="text-nowrap">' . e($ip) . '</span>';
    }
    $title = $network['name'] . ' · ' . $network['cidr'] . ($network['vlan_tag'] ? ' · VLAN ' . $network['vlan_tag'] : '');
    $url = entity_url('networks', (int) $network['id'], 'network-members');
    return '<span class="text-nowrap"><a href="' . e($url) . '" data-toggle="tooltip" title="' . e($title) . '">' . e($ip) . '</a>'
        . ($showNetwork ? ' <a class="badge badge-light border font-weight-normal" href="' . e($url) . '">' . e((string) $network['cidr']) . '</a>' : '')
        . '</span>';
}

/**
 * Wszystkie znane adresy w sieci: interfejsy VM, serwerów, urządzeń, wirtualizatorów oraz hosty widziane tylko w ARP.
 * Zwraca listę: [ip, kind, label, url, interface, mac, source]
 */
function network_members(array $network): array
{
    $cidr = (string) $network['cidr'];
    $pdo = db();
    $rows = [];
    $add = function (?string $ip, string $type, int $id, ?string $label, string $iface = '', string $mac = '', string $source = '') use (&$rows, $cidr) {
        $ip = trim(explode('/', (string) $ip)[0]);
        if ($ip === '' || !ipv4_in_cidr($ip, $cidr)) {
            return;
        }
        $key = $ip . '|' . $type . '|' . $id;
        if (isset($rows[$key])) {
            $rows[$key]['interface'] = $rows[$key]['interface'] ?: $iface;
            $rows[$key]['mac'] = $rows[$key]['mac'] ?: $mac;
            return;
        }
        $rows[$key] = ['ip' => $ip, 'type' => $type, 'id' => $id, 'label' => (string) $label, 'interface' => $iface, 'mac' => $mac, 'source' => $source];
    };

    foreach ($pdo->query('SELECT vmn.ip_address, vmn.interface_name, vmn.mac_address, vm.id, vm.name FROM virtual_machine_networks vmn JOIN virtual_machines vm ON vm.id = vmn.virtual_machine_id WHERE vmn.ip_address IS NOT NULL') as $r) {
        $add($r['ip_address'], 'virtual_machines', (int) $r['id'], $r['name'], (string) $r['interface_name'], (string) $r['mac_address'], t('interfejs VM'));
    }
    foreach ($pdo->query('SELECT id, name, ip_address FROM virtual_machines WHERE ip_address IS NOT NULL') as $r) {
        $add($r['ip_address'], 'virtual_machines', (int) $r['id'], $r['name'], '', '', t('adres główny VM'));
    }
    foreach ($pdo->query('SELECT psn.ip_address, psn.interface_name, psn.mac_address, ps.id, ps.hostname FROM physical_server_networks psn JOIN physical_servers ps ON ps.id = psn.physical_server_id WHERE psn.ip_address IS NOT NULL') as $r) {
        $add($r['ip_address'], 'physical_servers', (int) $r['id'], $r['hostname'], (string) $r['interface_name'], (string) $r['mac_address'], t('interfejs serwera'));
    }
    foreach ($pdo->query('SELECT id, hostname, management_ip FROM physical_servers WHERE management_ip IS NOT NULL') as $r) {
        $add($r['management_ip'], 'physical_servers', (int) $r['id'], $r['hostname'], '', '', t('IP zarządzania'));
    }
    foreach ($pdo->query('SELECT id, name, management_ip FROM hypervisors WHERE management_ip IS NOT NULL') as $r) {
        $add($r['management_ip'], 'hypervisors', (int) $r['id'], $r['name'], '', '', t('IP zarządzania'));
    }
    foreach ($pdo->query('SELECT ndi.ip_address, ndi.name AS iface, ndi.mac_address, nd.id, nd.name FROM network_device_interfaces ndi JOIN network_devices nd ON nd.id = ndi.network_device_id WHERE ndi.ip_address IS NOT NULL') as $r) {
        $add($r['ip_address'], 'network_devices', (int) $r['id'], $r['name'], (string) $r['iface'], (string) $r['mac_address'], t('interfejs urządzenia'));
    }
    foreach ($pdo->query('SELECT id, name, management_ip FROM network_devices WHERE management_ip IS NOT NULL') as $r) {
        $add($r['management_ip'], 'network_devices', (int) $r['id'], $r['name'], '', '', t('IP zarządzania'));
    }

    $known = [];
    foreach ($rows as $row) {
        $known[$row['ip']] = true;
    }

    // Hosty widziane tylko w tablicach ARP/sąsiadów (urządzenia sieciowe i ostatnie skany agentów)
    $seen = function (?string $ip, string $mac, string $via) use (&$rows, &$known, $cidr) {
        $ip = trim((string) $ip);
        if ($ip === '' || isset($known[$ip]) || !ipv4_in_cidr($ip, $cidr)) {
            return;
        }
        $known[$ip] = true;
        $rows[$ip . '|arp'] = ['ip' => $ip, 'type' => '', 'id' => 0, 'label' => '', 'interface' => '', 'mac' => $mac, 'source' => 'ARP: ' . $via];
    };
    foreach ($pdo->query('SELECT name, inventory_json FROM network_devices WHERE inventory_json IS NOT NULL') as $r) {
        $deviceInventory = json_decode((string) $r['inventory_json'], true) ?: [];
        foreach ($deviceInventory['neighbors'] ?? [] as $n) {
            $seen($n['ip'] ?? '', (string) ($n['mac'] ?? ''), $r['name']);
        }
        foreach ($deviceInventory['dhcp_leases'] ?? [] as $lease) {
            $leaseIp = (string) ($lease['ip'] ?? ($lease['address'] ?? ''));
            $leaseHost = trim((string) ($lease['hostname'] ?? ($lease['host-name'] ?? '')));
            $seen($leaseIp, (string) ($lease['mac'] ?? ($lease['mac-address'] ?? '')), $r['name'] . ' (DHCP' . ($leaseHost !== '' ? ': ' . $leaseHost : '') . ')');
        }
    }
    foreach ($pdo->query('SELECT ah.hostname, r.payload FROM agent_scan_results r JOIN agent_hosts ah ON ah.id = r.agent_host_id WHERE r.id IN (SELECT MAX(id) FROM agent_scan_results GROUP BY agent_host_id)') as $r) {
        foreach ((json_decode((string) $r['payload'], true)['neighbors'] ?? []) as $n) {
            $seen($n['ip'] ?? '', (string) ($n['mac'] ?? ''), $r['hostname']);
        }
    }

    $list = array_values($rows);
    usort($list, fn ($a, $b) => ip2long($a['ip']) <=> ip2long($b['ip']));
    return $list;
}

function format_duration(?int $seconds): string
{
    if (!$seconds || $seconds <= 0) {
        return '';
    }
    $days = intdiv($seconds, 86400);
    $hours = intdiv($seconds % 86400, 3600);
    if ($days > 0) {
        return $days . ' d ' . $hours . ' h';
    }
    return $hours . ' h ' . intdiv($seconds % 3600, 60) . ' min';
}

function format_bytes_short(mixed $bytes): string
{
    $bytes = (float) $bytes;
    if ($bytes <= 0) {
        return '';
    }
    foreach (['TB' => 1099511627776, 'GB' => 1073741824, 'MB' => 1048576] as $unit => $size) {
        if ($bytes >= $size) {
            return rtrim(rtrim(number_format($bytes / $size, 1, i18n_dec(), ' '), '0'), i18n_dec()) . ' ' . $unit;
        }
    }
    return round($bytes / 1024) . ' KB';
}
