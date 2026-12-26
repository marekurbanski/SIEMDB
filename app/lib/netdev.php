<?php

/**
 * Urządzenia sieciowe - dane rozszerzone ze skanów (routing, VPN, bonding, VRF, liczniki interfejsów, tablice MAC,
 * zrzut konfiguracji) i ich panele w widoku szczegółów.
 *
 * Kontrakt z resztą aplikacji:
 *  - migrate_netdev_extras(PDO $pdo): void           - własne tabele/kolumny (wołane z run_migrations)
 *  - netdev_detail_tabs(int $deviceId): array        - zakładki [key, label, icon, html, count] dla widoku urządzenia
 *  - netdev_interface_detail(int $interfaceId): string - panel szczegółów jednego interfejsu (wykres rx/tx, MAC-i na porcie)
 *
 * Dodatkowe klucze struktury $dev (uzupełniane przez netdev_*_extras, zapisywane przez netdev_store_extras):
 *   routes[], bonds[], vrfs[], tunnels[], services[], dhcp_leases[], mac_table[],
 *   resources{cpu_percent, mem_percent, mem_total_bytes, mem_free_bytes}, config_dump (string),
 *   interfaces[i]{rx_bytes, tx_bytes, rx_bps, tx_bps, iface_type}
 */

const NETDEV_MAX_ROUTES = 3000;
const NETDEV_MAX_MAC = 5000;
const NETDEV_MAX_LEASES = 3000;
const NETDEV_MAX_DUMP_BYTES = 2097152;
const NETDEV_MAX_IFACE_METRICS = 128;

/* ====================== Schemat ====================== */

function migrate_netdev_extras(PDO $pdo): void
{
    $wanted = [
        'network_devices' => [
            'config_dump' => 'MEDIUMTEXT NULL',
            'config_dump_at' => 'TIMESTAMP NULL DEFAULT NULL',
            'cpu_usage_percent' => 'INT NULL',
            'memory_usage_percent' => 'INT NULL',
        ],
        'network_device_interfaces' => [
            'iface_type' => 'VARCHAR(60) NULL',
            'rx_bps' => 'BIGINT NULL',
            'tx_bps' => 'BIGINT NULL',
            'rx_bytes' => 'BIGINT UNSIGNED NULL',
            'tx_bytes' => 'BIGINT UNSIGNED NULL',
            'counters_at' => 'DATETIME NULL',
        ],
    ];
    $stmt = $pdo->query("SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('network_devices', 'network_device_interfaces')");
    $existing = [];
    foreach ($stmt as $row) {
        $existing[$row['TABLE_NAME']][$row['COLUMN_NAME']] = true;
    }
    foreach ($wanted as $table => $columns) {
        if (empty($existing[$table])) {
            continue;   // tabela powstanie w migracji bazowej; kolumny dodamy przy następnym żądaniu
        }
        foreach ($columns as $column => $definition) {
            if (!isset($existing[$table][$column])) {
                try {
                    $pdo->exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
                } catch (Throwable $e) {
                    // równoległe żądanie dodało kolumnę
                }
            }
        }
    }
}

/* ====================== Pomocnicze ====================== */

/** "1024.0MiB", "512KiB", "2.5GiB", "123456" → bajty */
function netdev_size_to_bytes(mixed $value): ?int
{
    $value = trim((string) $value);
    if ($value === '') {
        return null;
    }
    if (preg_match('/^([\d.]+)\s*(B|KiB|MiB|GiB|TiB|kB|MB|GB|k|M|G)?$/i', $value, $m)) {
        $mult = ['' => 1, 'b' => 1, 'kib' => 1024, 'kb' => 1024, 'k' => 1024, 'mib' => 1048576, 'mb' => 1048576, 'm' => 1048576, 'gib' => 1073741824, 'gb' => 1073741824, 'g' => 1073741824, 'tib' => 1099511627776][strtolower($m[2] ?? '')] ?? 1;
        return (int) round(((float) $m[1]) * $mult);
    }
    return null;
}

/** Liczniki RouterOS bywają z odstępami ("12 345 678"). */
function netdev_int(mixed $value): ?int
{
    $value = preg_replace('/[\s,]/', '', (string) $value);
    return ($value !== '' && ctype_digit($value)) ? (int) $value : null;
}

/** Usuwa z wiersza wszystko, co wygląda na sekret (klucze prywatne, hasła, PSK). Klucze publiczne zostają. */
function netdev_strip_secrets(array $row): array
{
    foreach (array_keys($row) as $key) {
        $k = strtolower((string) $key);
        if ($k === 'public-key') {
            continue;
        }
        if (preg_match('/private-key|preshared-key|presharedkey|secret|password|passphrase|auth-key|psk|^key$|-key$/', $k)) {
            unset($row[$key]);
        }
    }
    return $row;
}

function netdev_mac(mixed $mac): string
{
    $hex = strtolower(preg_replace('/[^0-9a-f]/i', '', (string) $mac));
    return strlen($hex) === 12 ? implode(':', str_split($hex, 2)) : '';
}

function netdev_rate_label(mixed $bps): string
{
    if ($bps === null || $bps === '') {
        return '';
    }
    $bps = (float) $bps;
    foreach (['Gb/s' => 1e9, 'Mb/s' => 1e6, 'kb/s' => 1e3] as $unit => $size) {
        if ($bps >= $size) {
            return rtrim(rtrim(number_format($bps / $size, $bps / $size >= 100 ? 0 : 1, i18n_dec(), ' '), '0'), i18n_dec()) . ' ' . $unit;
        }
    }
    return (int) $bps . ' b/s';
}

/** Nazwa metryki interfejsu: wartości w Mb/s (jedna jednostka na wykresie rx/tx). */
function netdev_iface_metric(string $direction, string $ifaceName): string
{
    return 'if_' . $direction . '_mbps:' . mb_substr($ifaceName, 0, 100);
}

/* ====================== MikroTik ====================== */

/** Dodatkowe komendy: klucz => [SSH, ścieżka REST|null]. */
function netdev_mikrotik_extra_commands(): array
{
    return [
        'iface_stats' => ['/interface print stats-detail without-paging', null],   // REST: liczniki są już w /interface
        'route' => ['/ip route print terse without-paging', '/ip/route'],
        'bonding' => ['/interface bonding print terse without-paging', '/interface/bonding'],
        'vrf' => ['/ip vrf print terse without-paging', '/ip/vrf'],
        'vrf6' => ['/ip route vrf print terse without-paging', null],
        'wireguard' => ['/interface wireguard print terse without-paging', '/interface/wireguard'],
        'wg_peers' => ['/interface wireguard peers print terse without-paging', '/interface/wireguard/peers'],
        'ipsec_peer' => ['/ip ipsec peer print terse without-paging', '/ip/ipsec/peer'],
        'ipsec_policy' => ['/ip ipsec policy print terse without-paging', '/ip/ipsec/policy'],
        'ipsec_active' => ['/ip ipsec active-peers print terse without-paging', '/ip/ipsec/active-peers'],
        'ppp_active' => ['/ppp active print terse without-paging', '/ppp/active'],
        'service' => ['/ip service print terse without-paging', '/ip/service'],
        'user' => ['/user print terse without-paging', '/user'],
        'dhcp_lease' => ['/ip dhcp-server lease print terse without-paging', '/ip/dhcp-server/lease'],
        'bridge_host' => ['/interface bridge host print terse without-paging', '/interface/bridge/host'],
        // Nazwy hostów: wpisy statyczne DNS (pamięci podręcznej DNS nie czytamy - to historia odwiedzanych domen)
        'dns_static' => ['/ip dns static print terse without-paging', '/ip/dns/static'],
        // WiFi: podłączeni klienci i punkty dostępowe kontrolera (konfiguracja sieci pochodzi ze zrzutu /export albo z REST)
        'capsman_reg' => ['/caps-man registration-table print terse without-paging', '/caps-man/registration-table'],
        'wireless_reg' => ['/interface wireless registration-table print terse without-paging', '/interface/wireless/registration-table'],
        'wifi_reg' => ['/interface wifi registration-table print terse without-paging', '/interface/wifi/registration-table'],
        'capsman_remote' => ['/caps-man remote-cap print terse without-paging', '/caps-man/remote-cap'],
        'wifi_remote' => ['/interface wifi capsman remote-cap print terse without-paging', '/interface/wifi/capsman/remote-cap'],
    ];
}

/** Format "detail": rekord zaczyna się numerem, kolejne linie są wcięte; wartości w cudzysłowach. */
function mikrotik_parse_detail(string $out): array
{
    $records = [];
    $current = null;
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^\s*\d+\s/', $line)) {
            if ($current !== null) {
                $records[] = $current;
            }
            $current = rtrim($line);
        } elseif ($current !== null && preg_match('/^\s+\S/', $line)) {
            $current .= ' ' . trim($line);
        }
    }
    if ($current !== null) {
        $records[] = $current;
    }
    return mikrotik_parse_terse(implode("\n", $records));
}

function netdev_mikrotik_export_command(array $resource): string
{
    $version = (string) ($resource['version'] ?? '');
    // RouterOS 7 domyślnie ukrywa wartości wrażliwe; w 6.x trzeba o to poprosić.
    return preg_match('/^6\./', $version) ? '/export hide-sensitive' : '/export';
}

function netdev_mikrotik_extras(array &$dev, array $d): void
{
    $res = $d['resource'] ?? [];
    $total = netdev_size_to_bytes($res['total-memory'] ?? '');
    $free = netdev_size_to_bytes($res['free-memory'] ?? '');
    $cpu = netdev_int(rtrim((string) ($res['cpu-load'] ?? ''), '%'));
    $dev['resources'] = array_filter([
        'cpu_percent' => $cpu,
        'mem_total_bytes' => $total,
        'mem_free_bytes' => $free,
        'mem_percent' => ($total && $free !== null) ? (int) round(($total - $free) * 100 / $total) : null,
        'disk_total_bytes' => netdev_size_to_bytes($res['total-hdd-space'] ?? ''),
        'disk_free_bytes' => netdev_size_to_bytes($res['free-hdd-space'] ?? ''),
    ], fn ($v) => $v !== null);

    // Liczniki interfejsów: SSH → stats-detail, REST → pola rx-byte/tx-byte w /interface
    $stats = [];
    foreach (($d['iface_stats'] ?? []) ?: ($d['interface'] ?? []) as $row) {
        $name = (string) ($row['name'] ?? '');
        if ($name !== '' && (isset($row['rx-byte']) || isset($row['tx-byte']))) {
            $stats[$name] = [netdev_int($row['rx-byte'] ?? ''), netdev_int($row['tx-byte'] ?? '')];
        }
    }
    foreach ($dev['interfaces'] as &$iface) {
        $iface['iface_type'] = (string) ($iface['type'] ?? '');
        if (isset($stats[$iface['name']])) {
            [$iface['rx_bytes'], $iface['tx_bytes']] = $stats[$iface['name']];
        }
    }
    unset($iface);

    // Routing
    $dev['routes'] = [];
    foreach (array_slice($d['route'] ?? [], 0, NETDEV_MAX_ROUTES) as $row) {
        $flags = (string) ($row['.flags'] ?? '');
        $active = isset($row['active']) ? mikrotik_bool($row['active']) : str_contains($flags, 'A');
        $proto = match (true) {
            mikrotik_bool($row['connect'] ?? false), str_contains($flags, 'C') || str_contains($flags, 'c') => 'connected',
            mikrotik_bool($row['bgp'] ?? false), str_contains($flags, 'b') => 'bgp',
            mikrotik_bool($row['ospf'] ?? false), str_contains($flags, 'o') => 'ospf',
            mikrotik_bool($row['static'] ?? false), str_contains($flags, 'S') || str_contains($flags, 's') => 'static',
            mikrotik_bool($row['dynamic'] ?? false), str_contains($flags, 'D') => 'dynamic',
            default => 'static',
        };
        if (empty($row['dst-address'])) {
            continue;
        }
        $dev['routes'][] = [
            'dst' => (string) $row['dst-address'],
            'gateway' => (string) ($row['gateway'] ?? ''),
            'interface' => (string) ($row['immediate-gw'] ?? ($row['vrf-interface'] ?? '')),
            'distance' => (string) ($row['distance'] ?? ''),
            'protocol' => $proto,
            'table' => (string) ($row['routing-table'] ?? ($row['routing-mark'] ?? 'main')),
            'active' => $active,
            'disabled' => mikrotik_bool($row['disabled'] ?? false),
            'comment' => (string) ($row['comment'] ?? ''),
        ];
    }

    // Bonding
    $dev['bonds'] = [];
    foreach ($d['bonding'] ?? [] as $row) {
        if (empty($row['name'])) {
            continue;
        }
        $dev['bonds'][] = ['name' => (string) $row['name'], 'mode' => (string) ($row['mode'] ?? ''), 'members' => array_values(array_filter(array_map('trim', explode(',', (string) ($row['slaves'] ?? ''))))), 'status' => mikrotik_bool($row['running'] ?? false) ? 'up' : (mikrotik_bool($row['disabled'] ?? false) ? 'disabled' : ''), 'details' => trim(((string) ($row['lacp-rate'] ?? '')) . ' ' . ((string) ($row['transmit-hash-policy'] ?? '')))];
    }

    // VRF (v7: /ip vrf, v6: /ip route vrf)
    $dev['vrfs'] = [];
    foreach (array_merge($d['vrf'] ?? [], $d['vrf6'] ?? []) as $row) {
        $name = (string) ($row['name'] ?? ($row['routing-mark'] ?? ''));
        if ($name === '') {
            continue;
        }
        $dev['vrfs'][] = ['name' => $name, 'interfaces' => array_values(array_filter(array_map('trim', explode(',', (string) ($row['interfaces'] ?? ''))))), 'rd' => (string) ($row['route-distinguisher'] ?? '')];
    }

    // VPN i tunele: interfejsy tunelowe + WireGuard + IPsec + aktywne sesje PPP
    $tunnels = [];
    $tunnelTypes = ['l2tp-out', 'l2tp-in', 'pptp-out', 'pptp-in', 'sstp-out', 'sstp-in', 'ovpn-out', 'ovpn-in', 'pppoe-out', 'pppoe-in', 'gre-tunnel', 'eoip', 'ipip', 'ipipv6-tunnel', 'gre6-tunnel', 'eoipv6-', 'vxlan', '6to4', 'zerotier', 'ppp-out', 'ppp-in'];
    foreach ($dev['interfaces'] as $iface) {
        $type = (string) ($iface['type'] ?? '');
        if (in_array($type, $tunnelTypes, true)) {
            $tunnels[] = ['kind' => $type, 'name' => $iface['name'], 'remote' => '', 'local' => implode(', ', $iface['ips']), 'status' => $iface['status'], 'details' => (string) $iface['description']];
        }
    }
    $wgPeers = [];
    foreach ($d['wg_peers'] ?? [] as $row) {
        $row = netdev_strip_secrets($row);
        $wgPeers[(string) ($row['interface'] ?? '')][] = $row;
    }
    foreach ($d['wireguard'] ?? [] as $row) {
        $row = netdev_strip_secrets($row);
        $name = (string) ($row['name'] ?? '');
        if ($name === '') {
            continue;
        }
        $tunnels[] = ['kind' => 'wireguard', 'name' => $name, 'remote' => '', 'local' => 'port ' . ($row['listen-port'] ?? ''), 'status' => mikrotik_bool($row['disabled'] ?? false) ? 'disabled' : (mikrotik_bool($row['running'] ?? true) ? 'up' : 'down'), 'details' => 'peerów: ' . count($wgPeers[$name] ?? [])];
        foreach ($wgPeers[$name] ?? [] as $peer) {
            $endpoint = trim(((string) ($peer['current-endpoint-address'] ?? ($peer['endpoint-address'] ?? ''))) . (!empty($peer['current-endpoint-port'] ?? ($peer['endpoint-port'] ?? '')) ? ':' . ($peer['current-endpoint-port'] ?? $peer['endpoint-port']) : ''), ':');
            $tunnels[] = ['kind' => 'wireguard peer', 'name' => $name . ' → ' . ((string) ($peer['comment'] ?? ($peer['name'] ?? substr((string) ($peer['public-key'] ?? ''), 0, 12)))), 'remote' => $endpoint, 'local' => (string) ($peer['allowed-address'] ?? ''), 'status' => !empty($peer['last-handshake']) ? 'handshake ' . $peer['last-handshake'] : '', 'details' => ''];
        }
    }
    $activeIpsec = [];
    foreach ($d['ipsec_active'] ?? [] as $row) {
        $activeIpsec[(string) ($row['remote-address'] ?? '')] = (string) ($row['state'] ?? 'established');
    }
    foreach ($d['ipsec_peer'] ?? [] as $row) {
        $row = netdev_strip_secrets($row);
        $address = (string) ($row['address'] ?? '');
        $bare = explode('/', $address)[0];
        $tunnels[] = ['kind' => 'ipsec peer', 'name' => (string) ($row['name'] ?? $address), 'remote' => $address, 'local' => (string) ($row['local-address'] ?? ''), 'status' => mikrotik_bool($row['disabled'] ?? false) ? 'disabled' : ($activeIpsec[$bare] ?? ''), 'details' => trim('profile ' . ($row['profile'] ?? '') . ' ' . ($row['exchange-mode'] ?? ''))];
    }
    foreach ($d['ipsec_policy'] ?? [] as $row) {
        if (mikrotik_bool($row['template'] ?? false) || str_contains((string) ($row['.flags'] ?? ''), 'T')) {
            continue;
        }
        $tunnels[] = ['kind' => 'ipsec policy', 'name' => (string) ($row['peer'] ?? ($row['comment'] ?? '')), 'remote' => (string) ($row['dst-address'] ?? ''), 'local' => (string) ($row['src-address'] ?? ''), 'status' => (string) ($row['ph2-state'] ?? ''), 'details' => mikrotik_bool($row['tunnel'] ?? false) ? 'tunnel' : 'transport'];
    }
    foreach ($d['ppp_active'] ?? [] as $row) {
        $tunnels[] = ['kind' => 'ppp sesja (' . ($row['service'] ?? '') . ')', 'name' => (string) ($row['name'] ?? ''), 'remote' => (string) ($row['caller-id'] ?? ''), 'local' => (string) ($row['address'] ?? ''), 'status' => !empty($row['uptime']) ? 'up ' . $row['uptime'] : 'up', 'details' => ''];
    }
    $dev['tunnels'] = $tunnels;

    // Usługi zarządzania
    $dev['services'] = [];
    $seenServices = [];
    foreach ($d['service'] ?? [] as $row) {
        // RouterOS 7.2x wypisuje też bieżące połączenia do usług (flaga "c", pola local/remote) - to nie są usługi.
        if (empty($row['name']) || isset($row['remote']) || isset($row['local']) || preg_match('/\bc\b/', (string) ($row['.flags'] ?? ''))) {
            continue;
        }
        $proto = strtolower((string) ($row['proto'] ?? 'tcp')) === 'udp' ? 'udp' : 'tcp';
        $key = $row['name'] . '/' . ($row['port'] ?? '') . '/' . $proto;
        if (isset($seenServices[$key])) {
            continue;
        }
        $seenServices[$key] = true;
        $dev['services'][] = ['name' => (string) $row['name'], 'port' => (string) ($row['port'] ?? ''), 'protocol' => $proto, 'allowed_from' => (string) ($row['address'] ?? ($row['available-from'] ?? '')), 'enabled' => !(mikrotik_bool($row['disabled'] ?? false) || mikrotik_bool($row['invalid'] ?? false))];
    }

    // Dzierżawy DHCP i tablica MAC mostków
    $dev['dhcp_leases'] = [];
    foreach (array_slice($d['dhcp_lease'] ?? [], 0, NETDEV_MAX_LEASES) as $row) {
        $mac = netdev_mac($row['active-mac-address'] ?? ($row['mac-address'] ?? ''));
        $ip = (string) ($row['active-address'] ?? ($row['address'] ?? ''));
        if ($mac === '' && $ip === '') {
            continue;
        }
        $dev['dhcp_leases'][] = ['mac' => $mac, 'ip' => $ip, 'hostname' => (string) ($row['host-name'] ?? ''), 'server' => (string) ($row['server'] ?? ''), 'status' => (string) ($row['status'] ?? ''), 'last_seen' => (string) ($row['last-seen'] ?? ''), 'comment' => (string) ($row['comment'] ?? ''), 'static' => !(mikrotik_bool($row['dynamic'] ?? false))];
    }
    $dev['mac_table'] = [];
    foreach (array_slice($d['bridge_host'] ?? [], 0, NETDEV_MAX_MAC) as $row) {
        $mac = netdev_mac($row['mac-address'] ?? '');
        if ($mac === '' || mikrotik_bool($row['local'] ?? false) || str_contains((string) ($row['.flags'] ?? ''), 'L')) {
            continue;   // MAC-i własne urządzenia pomijamy
        }
        $dev['mac_table'][] = ['mac' => $mac, 'port' => (string) ($row['on-interface'] ?? ($row['interface'] ?? '')), 'vlan' => (string) ($row['vid'] ?? ''), 'bridge' => (string) ($row['bridge'] ?? '')];
    }

    // Nazwy hostów ze wszystkich źródeł, jakie zna router: [ip, mac, name, source]
    $names = [];
    foreach ($d['dhcp_lease'] ?? [] as $row) {
        $ip = (string) ($row['active-address'] ?? ($row['address'] ?? ''));
        $mac = netdev_mac($row['active-mac-address'] ?? ($row['mac-address'] ?? ''));
        if (!empty($row['host-name'])) {
            $names[] = ['ip' => $ip, 'mac' => $mac, 'name' => (string) $row['host-name'], 'source' => 'DHCP'];
        }
        if (!empty($row['comment'])) {
            $names[] = ['ip' => $ip, 'mac' => $mac, 'name' => (string) $row['comment'], 'source' => 'opis DHCP'];
        }
    }
    foreach ($d['dns_static'] ?? [] as $row) {
        $type = strtoupper((string) ($row['type'] ?? 'A'));
        $ip = (string) ($row['address'] ?? '');
        if ($type !== 'A' || empty($row['name']) || mikrotik_bool($row['disabled'] ?? false) || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            continue;
        }
        $names[] = ['ip' => $ip, 'mac' => '', 'name' => (string) $row['name'], 'source' => 'DNS statyczny'];
    }
    foreach ($d['arp'] ?? [] as $row) {
        if (!empty($row['comment']) && !empty($row['address'])) {
            $names[] = ['ip' => (string) $row['address'], 'mac' => netdev_mac($row['mac-address'] ?? ''), 'name' => (string) $row['comment'], 'source' => 'opis ARP'];
        }
    }
    foreach ($d['neighbor'] ?? [] as $row) {
        if (!empty($row['identity'])) {
            $names[] = ['ip' => (string) ($row['address'] ?? ($row['address4'] ?? '')), 'mac' => netdev_mac($row['mac-address'] ?? ''), 'name' => (string) $row['identity'], 'source' => 'MNDP/LLDP'];
        }
    }
    $dev['host_names'] = array_slice($names, 0, 3000);

    foreach ($d['user'] ?? [] as $row) {
        if (!empty($row['name'])) {
            $dev['admin_users'][] = ['name' => (string) $row['name'], 'disabled' => mikrotik_bool($row['disabled'] ?? false), 'group' => (string) ($row['group'] ?? ''),
                'address' => (string) ($row['address'] ?? ''), 'last_login' => (string) ($row['last-logged-in'] ?? ''), 'comment' => (string) ($row['comment'] ?? '')];
        }
    }
    if (!empty($d['export']) && is_string($d['export'])) {
        $dev['config_dump'] = $d['export'];
        $dev['config_complete'] = !empty($d['export_complete']);
    }
}

/* ====================== Cisco IOS ====================== */

function netdev_cisco_extra_commands(): array
{
    return [
        'route' => 'show ip route',
        'etherchannel' => 'show etherchannel summary',
        'vrf' => 'show vrf',
        'mac' => 'show mac address-table',
        'ifdetail' => 'show interfaces',
        'cpu' => 'show processes cpu | include CPU utilization',
        'mem' => 'show processes memory | include Processor',
        'crypto' => 'show crypto session',
        'dhcp_binding' => 'show ip dhcp binding',
    ];
}

/**
 * Tablica routingu w formacie Cisco / FortiGate:
 *   S*    0.0.0.0/0 [1/0] via 10.0.0.1
 *   C        10.10.20.0/24 is directly connected, Vlan20
 *   O        10.1.0.0/16 [110/2] via 10.0.0.2, 00:10:11, GigabitEthernet0/1
 */
function netdev_parse_cisco_like_routes(string $out): array
{
    $codes = ['C' => 'connected', 'L' => 'local', 'S' => 'static', 'O' => 'ospf', 'B' => 'bgp', 'D' => 'eigrp', 'R' => 'rip', 'i' => 'isis', 'K' => 'kernel', 'H' => 'nhrp', 'M' => 'mobile', 'E' => 'egp', 'N' => 'nat', 'V' => 'vpn', 'Z' => 'frr'];
    $routes = [];
    $classMask = null;
    $last = null;
    foreach (explode("\n", $out) as $line) {
        if (count($routes) >= NETDEV_MAX_ROUTES) {
            break;
        }
        if (preg_match('/^\s+\d+\.\d+\.\d+\.\d+\/(\d+) is subnetted/', $line, $m)) {
            $classMask = (int) $m[1];
            continue;
        }
        if (preg_match('/is variably subnetted/', $line)) {
            $classMask = null;
            continue;
        }
        if (preg_match('/^([A-Za-z][A-Za-z0-9*+% ]{0,7}?)\s+(\d+\.\d+\.\d+\.\d+)(\/\d+)?\s+(.*)$/', $line, $m) && isset($codes[$m[1][0]]) && !str_contains($line, ' - ')) {
            $dst = $m[2] . ($m[3] !== '' ? $m[3] : ($classMask !== null ? '/' . $classMask : ''));
            $rest = $m[4];
            $route = ['dst' => $dst, 'gateway' => '', 'interface' => '', 'distance' => '', 'protocol' => $codes[$m[1][0]], 'table' => 'main', 'active' => true, 'disabled' => false, 'comment' => str_contains($m[1], '*') ? 'domyślna' : ''];
            if (preg_match('/\[(\d+)\/(\d+)\]\s+via\s+(\d+\.\d+\.\d+\.\d+)(.*)$/', $rest, $v)) {
                $route['distance'] = $v[1] . '/' . $v[2];
                $route['gateway'] = $v[3];
                $parts = array_values(array_filter(array_map('trim', explode(',', $v[4]))));
                $route['interface'] = $parts ? (string) end($parts) : '';
                if (preg_match('/^\d+:\d+:\d+$|^\d+[wdh]\d+[dhm]$/', $route['interface'])) {
                    $route['interface'] = '';
                }
            } elseif (preg_match('/is directly connected,\s*(\S+)/', $rest, $v)) {
                $route['interface'] = rtrim($v[1], ',');
            } elseif (preg_match('/\[(\d+)\/(\d+)\]\s+is directly connected,\s*(\S+)/', $rest, $v)) {
                $route['interface'] = rtrim($v[3], ',');
            }
            $routes[] = $route;
            $last = count($routes) - 1;
        } elseif ($last !== null && preg_match('/^\s+\[(\d+)\/(\d+)\]\s+via\s+(\d+\.\d+\.\d+\.\d+)/', $line, $v)) {
            // druga ścieżka ECMP albo zawinięta linia
            if ($routes[$last]['gateway'] === '') {
                $routes[$last]['gateway'] = $v[3];
                $routes[$last]['distance'] = $v[1] . '/' . $v[2];
            } else {
                $routes[$last]['gateway'] .= ', ' . $v[3];
            }
        }
    }
    return $routes;
}

/** "10.0.0.5  0100.5056.aabb.cc  Mar 01 2026 12:00 AM  Automatic" → dzierżawy (Cisco nie podaje nazw hostów). */
function netdev_parse_cisco_dhcp_bindings(string $out): array
{
    $leases = [];
    foreach (explode("\n", $out) as $line) {
        if (!preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f.:]{12,22})\s+(.*)$/i', trim($line), $m)) {
            continue;
        }
        $hex = strtolower(preg_replace('/[^0-9a-f]/i', '', $m[2]));
        if (strlen($hex) === 14 && str_starts_with($hex, '01')) {
            $hex = substr($hex, 2);   // client-id = 01 + MAC
        }
        if (strlen($hex) !== 12) {
            continue;
        }
        $leases[] = ['mac' => implode(':', str_split($hex, 2)), 'ip' => $m[1], 'hostname' => '', 'server' => '', 'status' => stripos($m[3], 'Manual') !== false ? 'static' : 'bound', 'last_seen' => '', 'comment' => '', 'static' => stripos($m[3], 'Manual') !== false];
    }
    return $leases;
}

/** FortiGate "execute dhcp lease-list": linie "  IP  MAC  [Hostname]  [VCI] ... Expiry" pod nagłówkiem interfejsu. */
function netdev_parse_fortigate_dhcp(string $out): array
{
    $leases = [];
    $iface = '';
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^(\S+)\s*$/', $line, $m) && !str_contains($m[1], '.')) {
            $iface = $m[1];
            continue;
        }
        if (!preg_match('/^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s*(\S*)/i', $line, $m)) {
            continue;
        }
        $name = preg_match('/^(MSFT|udhcp|dhcpcd|android-dhcp|Mon|Tue|Wed|Thu|Fri|Sat|Sun)/i', $m[3]) ? '' : $m[3];
        $leases[] = ['mac' => strtolower($m[2]), 'ip' => $m[1], 'hostname' => $name, 'server' => $iface, 'status' => 'bound', 'last_seen' => '', 'comment' => '', 'static' => false];
    }
    return $leases;
}

function netdev_cisco_extras(array &$dev, array $o): void
{
    $dev['routes'] = netdev_parse_cisco_like_routes((string) ($o['route'] ?? ''));
    $dev['dhcp_leases'] = netdev_parse_cisco_dhcp_bindings((string) ($o['dhcp_binding'] ?? ''));

    // Nazwy portów: Gi1/0/3 ↔ GigabitEthernet1/0/3
    $nameByKey = [];
    foreach ($dev['interfaces'] as $iface) {
        $nameByKey[cisco_iface_key($iface['name'])] = $iface['name'];
    }
    $canonical = fn (string $port) => $nameByKey[cisco_iface_key($port)] ?? $port;

    // EtherChannel
    $dev['bonds'] = [];
    foreach (explode("\n", (string) ($o['etherchannel'] ?? '')) as $line) {
        if (!preg_match('/^(\d+)\s+(Po\d+)\((\w+)\)\s+(\S+)\s*(.*)$/', trim($line), $m)) {
            continue;
        }
        preg_match_all('/(\S+?)\((\w)\)/', $m[5], $ports, PREG_SET_ORDER);
        $dev['bonds'][] = [
            'name' => $canonical('Port-channel' . substr($m[2], 2)),
            'mode' => $m[4] === '-' ? 'static (on)' : $m[4],
            'members' => array_map(fn ($p) => $canonical($p[1]) . ($p[2] !== 'P' ? ' (' . $p[2] . ')' : ''), $ports),
            'status' => str_contains($m[3], 'U') ? 'up' : 'down',
            'details' => 'flagi ' . $m[3],
        ];
    }

    // VRF
    $dev['vrfs'] = [];
    $lastVrf = null;
    foreach (explode("\n", (string) ($o['vrf'] ?? '')) as $line) {
        if (preg_match('/^\s{0,2}Name\s+Default RD/', $line) || trim($line) === '') {
            continue;
        }
        if (preg_match('/^\s{0,2}(\S+)\s+(<not set>|\S+)\s+([\w,]+)\s*(.*)$/', $line, $m)) {
            $dev['vrfs'][] = ['name' => $m[1], 'rd' => $m[2] === '<not set>' ? '' : $m[2], 'interfaces' => array_values(array_filter(preg_split('/\s+/', trim($m[4]))))];
            $lastVrf = count($dev['vrfs']) - 1;
        } elseif ($lastVrf !== null && preg_match('/^\s{10,}(\S.*)$/', $line, $m)) {
            $dev['vrfs'][$lastVrf]['interfaces'] = array_merge($dev['vrfs'][$lastVrf]['interfaces'], preg_split('/\s+/', trim($m[1])));
        }
    }

    // Tablica MAC
    $dev['mac_table'] = [];
    foreach (explode("\n", (string) ($o['mac'] ?? '')) as $line) {
        if (count($dev['mac_table']) >= NETDEV_MAX_MAC) {
            break;
        }
        if (preg_match('/^\s*\*?\s*(\d+|All)\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+(\S+)\s+(?:\S+\s+)*?(\S+)\s*$/i', $line, $m)) {
            if (strtoupper($m[4]) === 'CPU' || $m[1] === 'All') {
                continue;
            }
            $dev['mac_table'][] = ['mac' => netdev_mac($m[2]), 'port' => $canonical($m[4]), 'vlan' => $m[1], 'bridge' => '', 'type' => strtolower($m[3])];
        }
    }

    // show interfaces: liczniki bajtów i średnie 5-minutowe
    $stats = [];
    $current = null;
    foreach (explode("\n", (string) ($o['ifdetail'] ?? '')) as $line) {
        if (preg_match('/^(\S+) is (.+?), line protocol is (\S+)/', $line, $m)) {
            $current = cisco_iface_key($m[1]);
            $stats[$current] = [];
            continue;
        }
        if ($current === null) {
            continue;
        }
        if (preg_match('/address is ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})/i', $line, $m)) {
            $stats[$current]['mac'] = netdev_mac($m[1]);
        }
        if (preg_match('/input rate (\d+) bits\/sec/', $line, $m)) {
            $stats[$current]['rx_bps'] = (int) $m[1];
        }
        if (preg_match('/output rate (\d+) bits\/sec/', $line, $m)) {
            $stats[$current]['tx_bps'] = (int) $m[1];
        }
        if (preg_match('/packets input, (\d+) bytes/', $line, $m)) {
            $stats[$current]['rx_bytes'] = (int) $m[1];
        }
        if (preg_match('/packets output, (\d+) bytes/', $line, $m)) {
            $stats[$current]['tx_bytes'] = (int) $m[1];
        }
        if (preg_match('/^\s+Hardware is ([^,]+)/', $line, $m)) {
            $stats[$current]['iface_type'] = trim($m[1]);
        }
    }
    foreach ($dev['interfaces'] as &$iface) {
        $s = $stats[cisco_iface_key($iface['name'])] ?? null;
        if (!$s) {
            continue;
        }
        foreach (['rx_bps', 'tx_bps', 'rx_bytes', 'tx_bytes', 'iface_type'] as $field) {
            if (isset($s[$field])) {
                $iface[$field] = $s[$field];
            }
        }
        if ($iface['mac'] === '' && !empty($s['mac'])) {
            $iface['mac'] = $s['mac'];
        }
    }
    unset($iface);

    // CPU / RAM
    $resources = [];
    if (preg_match('/one minute:\s*(\d+)%/', (string) ($o['cpu'] ?? ''), $m)) {
        $resources['cpu_percent'] = (int) $m[1];
    }
    if (preg_match('/Processor Pool Total:\s*(\d+)\s+Used:\s*(\d+)\s+Free:\s*(\d+)/', (string) ($o['mem'] ?? ''), $m) && (int) $m[1] > 0) {
        $resources['mem_total_bytes'] = (int) $m[1];
        $resources['mem_free_bytes'] = (int) $m[3];
        $resources['mem_percent'] = (int) round(((int) $m[2]) * 100 / (int) $m[1]);
    }
    $dev['resources'] = $resources;

    // Tunele: interfejsy Tunnel* + sesje crypto
    $dev['tunnels'] = [];
    foreach ($dev['interfaces'] as $iface) {
        if (preg_match('/^(Tunnel|Virtual-Access|Dialer)\d+/i', $iface['name'])) {
            $dev['tunnels'][] = ['kind' => 'tunnel', 'name' => $iface['name'], 'remote' => '', 'local' => implode(', ', $iface['ips']), 'status' => $iface['status'], 'details' => (string) $iface['description']];
        }
    }
    foreach (preg_split('/^\s*$/m', (string) ($o['crypto'] ?? '')) as $block) {
        if (preg_match('/Interface:\s*(\S+)/', $block, $ifm) && preg_match('/Peer:\s*(\S+)/', $block, $pm)) {
            preg_match('/Session status:\s*(\S+)/', $block, $st);
            $dev['tunnels'][] = ['kind' => 'ipsec', 'name' => $ifm[1], 'remote' => $pm[1], 'local' => '', 'status' => $st[1] ?? '', 'details' => ''];
        }
    }

    // Usługi zarządzania z running-config
    $run = (string) ($o['run'] ?? '');
    $dev['services'] = [];
    if ($run !== '') {
        $services = [
            ['ssh', '22', (bool) preg_match('/^ip ssh version|^line vty[\s\S]*?transport input (?:\S+ )*ssh/m', $run)],
            ['telnet', '23', (bool) preg_match('/transport input (?:\S+ )*(telnet|all)/', $run)],
            ['http', '80', (bool) preg_match('/^ip http server/m', $run)],
            ['https', '443', (bool) preg_match('/^ip http secure-server/m', $run)],
            ['snmp', '161', (bool) preg_match('/^snmp-server (community|group|host)/m', $run)],
        ];
        foreach ($services as [$name, $port, $enabled]) {
            $dev['services'][] = ['name' => $name, 'port' => $port, 'protocol' => $name === 'snmp' ? 'udp' : 'tcp', 'allowed_from' => '', 'enabled' => $enabled];
        }
        $dev['config_dump'] = $run;
    }
}

/* ====================== FortiGate ====================== */

/** Dodatkowe dane przez SSH; każda komenda jest opcjonalna (błąd/timeout pomija sekcję). */
function netdev_fortigate_ssh_extras(array &$ctx, array &$dev): void
{
    $run = function (string $command, int $timeout = 60) use (&$ctx): string {
        try {
            $out = scan_ssh_run($ctx, $command, true, $timeout);
        } catch (Throwable $e) {
            scan_log($ctx, "  ({$command}: " . $e->getMessage() . ')');
            return '';
        }
        return preg_match('/Command fail|Unknown action|command parse error/i', $out) ? '' : $out;
    };

    $dev['routes'] = netdev_parse_cisco_like_routes($run('get router info routing-table all'));

    $dev['tunnels'] = [];
    foreach (explode("\n", $run('get vpn ipsec tunnel summary')) as $line) {
        if (preg_match("/^'([^']+)'\s+(\S+)\s+selectors\(total,up\):\s*(\d+)\/(\d+)\s+rx\(pkt,err\):\s*(\d+)\/\d+\s+tx\(pkt,err\):\s*(\d+)/", trim($line), $m)) {
            $dev['tunnels'][] = ['kind' => 'ipsec', 'name' => $m[1], 'remote' => preg_replace('/:0$/', '', $m[2]), 'local' => '', 'status' => ((int) $m[4] > 0 ? 'up' : 'down') . " ({$m[4]}/{$m[3]} selektorów)", 'details' => "rx {$m[5]} pkt, tx {$m[6]} pkt"];
        }
    }

    $perf = $run('get system performance status');
    $resources = [];
    if (preg_match('/CPU states:.*?(\d+)% idle/', $perf, $m)) {
        $resources['cpu_percent'] = 100 - (int) $m[1];
    }
    if (preg_match('/Memory:\s*(\d+)k total,\s*(\d+)k used\s*\(([\d.]+)%\)/', $perf, $m)) {
        $resources['mem_total_bytes'] = ((int) $m[1]) * 1024;
        $resources['mem_free_bytes'] = (((int) $m[1]) - (int) $m[2]) * 1024;
        $resources['mem_percent'] = (int) round((float) $m[3]);
    } elseif (preg_match('/Memory states:\s*(\d+)% used/', $perf, $m)) {
        $resources['mem_percent'] = (int) $m[1];
    }
    if (preg_match('/Uptime:\s*(.+)$/m', $perf, $m) && $dev['uptime'] === '') {
        $dev['uptime'] = trim($m[1]);
    }
    $dev['resources'] = $resources;

    $dev['dhcp_leases'] = netdev_parse_fortigate_dhcp($run('execute dhcp lease-list'));

    $dump = $run('show', 180);
    if (trim($dump) !== '' && str_contains($dump, 'config ')) {
        $dev['config_dump'] = $dump;   // zawiera hasła wyłącznie w postaci ENC (hash urządzenia)
        $dev['services'] = netdev_fortigate_services_from_config($dump);
    }
}

/** allowaccess na interfejsach → które usługi zarządzania są wystawione i gdzie. */
function netdev_fortigate_services_from_config(string $config): array
{
    $byService = [];
    $ports = ['https' => '443', 'http' => '80', 'ssh' => '22', 'telnet' => '23', 'snmp' => '161', 'ping' => '', 'fgfm' => '541', 'fabric' => '8013'];
    if (preg_match('/^config system interface\s*$([\s\S]*?)^end\s*$/m', $config, $block)) {
        foreach (fortigate_parse_config($block[1]) as $row) {
            foreach (preg_split('/\s+/', trim((string) ($row['allowaccess'] ?? ''))) as $service) {
                if ($service !== '') {
                    $byService[$service][] = (string) $row['name'];
                }
            }
        }
    }
    $services = [];
    foreach ($byService as $service => $ifaces) {
        if ($service === 'ping') {
            continue;
        }
        $services[] = ['name' => $service, 'port' => $ports[$service] ?? '', 'protocol' => $service === 'snmp' ? 'udp' : 'tcp', 'allowed_from' => 'interfejsy: ' . implode(', ', array_unique($ifaces)), 'enabled' => true];
    }
    return $services;
}

function netdev_fortigate_api_extras(array &$ctx, array &$dev, array $headers, array $interfaceRows = []): void
{
    $get = function (string $path) use (&$ctx, $headers): array {
        try {
            $res = scan_http($ctx, 'GET', $path, $headers, null, ['allow_fail' => true]);
        } catch (Throwable $e) {
            return [];
        }
        return ($res['status'] < 400 && is_array($res['json'] ?? null)) ? $res['json'] : [];
    };

    $dev['dhcp_leases'] = [];
    foreach (array_slice(scan_list($get('/api/v2/monitor/system/dhcp')['results'] ?? []), 0, NETDEV_MAX_LEASES) as $row) {
        if (empty($row['ip'])) {
            continue;
        }
        $dev['dhcp_leases'][] = ['mac' => netdev_mac($row['mac'] ?? ''), 'ip' => (string) $row['ip'], 'hostname' => (string) ($row['hostname'] ?? ''), 'server' => (string) ($row['interface'] ?? ''), 'status' => (string) ($row['status'] ?? 'bound'), 'last_seen' => '', 'comment' => '', 'static' => !empty($row['reserved'])];
    }

    $dev['routes'] = [];
    foreach (array_slice(scan_list($get('/api/v2/monitor/router/ipv4')['results'] ?? []), 0, NETDEV_MAX_ROUTES) as $row) {
        if (empty($row['ip_mask'])) {
            continue;
        }
        $dev['routes'][] = ['dst' => (string) $row['ip_mask'], 'gateway' => ((string) ($row['gateway'] ?? '')) === '0.0.0.0' ? '' : (string) ($row['gateway'] ?? ''), 'interface' => (string) ($row['interface'] ?? ''), 'distance' => trim(($row['distance'] ?? '') . '/' . ($row['metric'] ?? ''), '/'), 'protocol' => (string) ($row['type'] ?? ''), 'table' => 'main', 'active' => true, 'disabled' => false, 'comment' => ''];
    }

    $dev['tunnels'] = [];
    foreach (scan_list($get('/api/v2/monitor/vpn/ipsec')['results'] ?? []) as $row) {
        $selectors = scan_list($row['proxyid'] ?? []);
        $up = count(array_filter($selectors, fn ($p) => ($p['status'] ?? '') === 'up'));
        $dev['tunnels'][] = ['kind' => 'ipsec', 'name' => (string) ($row['name'] ?? ''), 'remote' => (string) ($row['rgwy'] ?? ''), 'local' => '', 'status' => ($up > 0 ? 'up' : 'down') . ' (' . $up . '/' . count($selectors) . ' selektorów)', 'details' => 'rx ' . format_bytes_short($row['incoming_bytes'] ?? 0) . ', tx ' . format_bytes_short($row['outgoing_bytes'] ?? 0)];
    }

    $usage = $get('/api/v2/monitor/system/resource/usage?interval=1-min')['results'] ?? [];
    $resources = [];
    if (isset($usage['cpu'][0]['current'])) {
        $resources['cpu_percent'] = (int) round((float) $usage['cpu'][0]['current']);
    }
    if (isset($usage['mem'][0]['current'])) {
        $resources['mem_percent'] = (int) round((float) $usage['mem'][0]['current']);
    }
    $dev['resources'] = $resources;

    // Liczniki interfejsów
    $counters = $get('/api/v2/monitor/system/interface')['results'] ?? [];
    foreach ($dev['interfaces'] as &$iface) {
        $c = $counters[$iface['name']] ?? null;
        if (is_array($c)) {
            $iface['rx_bytes'] = isset($c['rx_bytes']) ? (int) $c['rx_bytes'] : null;
            $iface['tx_bytes'] = isset($c['tx_bytes']) ? (int) $c['tx_bytes'] : null;
            if ($iface['mac'] === '' && !empty($c['mac'])) {
                $iface['mac'] = netdev_mac($c['mac']);
            }
            if (isset($c['link'])) {
                $iface['status'] = $c['link'] ? 'up' : 'down';
            }
        }
    }
    unset($iface);

    // Usługi z allowaccess (API zwraca to samo pole w cmdb/system/interface)
    $byService = [];
    foreach ($interfaceRows as $row) {
        foreach (preg_split('/\s+/', trim((string) ($row['allowaccess'] ?? ''))) as $service) {
            if ($service !== '' && $service !== 'ping') {
                $byService[$service][] = (string) ($row['name'] ?? '');
            }
        }
    }
    $ports = ['https' => '443', 'http' => '80', 'ssh' => '22', 'telnet' => '23', 'snmp' => '161', 'fgfm' => '541', 'fabric' => '8013'];
    $dev['services'] = [];
    foreach ($byService as $service => $ifaces) {
        $dev['services'][] = ['name' => $service, 'port' => $ports[$service] ?? '', 'protocol' => $service === 'snmp' ? 'udp' : 'tcp', 'allowed_from' => 'interfejsy: ' . implode(', ', array_unique($ifaces)), 'enabled' => true];
    }
}

/* ====================== Zapis ====================== */

/** Sekcje dopisywane do network_devices.inventory_json. */
function netdev_inventory_sections(array $dev): array
{
    return [
        'resources' => $dev['resources'] ?? [],
        'routes' => array_slice($dev['routes'] ?? [], 0, NETDEV_MAX_ROUTES),
        'bonds' => $dev['bonds'] ?? [],
        'vrfs' => $dev['vrfs'] ?? [],
        'tunnels' => $dev['tunnels'] ?? [],
        'p2p' => $dev['p2p'] ?? [],
        'services' => $dev['services'] ?? [],
        'dhcp_leases' => array_slice($dev['dhcp_leases'] ?? [], 0, NETDEV_MAX_LEASES),
        'mac_table' => array_slice($dev['mac_table'] ?? [], 0, NETDEV_MAX_MAC),
        'host_names' => array_slice($dev['host_names'] ?? [], 0, 3000),
    ];
}

/**
 * Po zapisie interfejsów: liczniki → prędkości (delta między skanami), CPU/RAM, zrzut konfiguracji, metryki.
 * Wołane z import_network_device_scan(); nie rzuca wyjątków (dane rozszerzone nie mogą zepsuć skanu).
 */
function netdev_store_extras(PDO $pdo, int $deviceId, array $dev): array
{
    $result = ['routes' => count($dev['routes'] ?? []), 'tunnels' => count($dev['tunnels'] ?? []), 'mac_table' => count($dev['mac_table'] ?? [])];
    try {
        $now = vlan_db_now($pdo);
        $nowTs = strtotime($now);
        $metrics = [];

        $res = $dev['resources'] ?? [];
        $cpu = isset($res['cpu_percent']) ? (int) $res['cpu_percent'] : null;
        $mem = isset($res['mem_percent']) ? (int) $res['mem_percent'] : null;
        $pdo->prepare('UPDATE network_devices SET cpu_usage_percent = ?, memory_usage_percent = ? WHERE id = ?')->execute([$cpu, $mem, $deviceId]);
        $metrics['cpu_percent'] = $cpu;
        $metrics['mem_percent'] = $mem;

        $dump = (string) ($dev['config_dump'] ?? '');
        if (trim($dump) !== '') {
            if (strlen($dump) > NETDEV_MAX_DUMP_BYTES) {
                $dump = substr($dump, 0, NETDEV_MAX_DUMP_BYTES) . "\n# ... obcięto (limit " . (NETDEV_MAX_DUMP_BYTES / 1048576) . " MB)";
            }
            $dump = netsec_redact(mb_convert_encoding($dump, 'UTF-8', 'UTF-8'), netsec_vendor($dump));   // bez nieprawidłowych bajtów i bez haseł
            $pdo->prepare('UPDATE network_devices SET config_dump = ?, config_dump_at = NOW() WHERE id = ?')->execute([$dump, $deviceId]);
        }

        // Liczniki interfejsów
        $rows = $pdo->prepare('SELECT id, name, rx_bytes, tx_bytes, UNIX_TIMESTAMP(counters_at) AS counters_ts FROM network_device_interfaces WHERE network_device_id = ?');
        $rows->execute([$deviceId]);
        $byName = [];
        foreach ($rows as $row) {
            $byName[$row['name']] = $row;
        }
        $update = $pdo->prepare('UPDATE network_device_interfaces SET iface_type = COALESCE(NULLIF(?, ""), iface_type), rx_bps = ?, tx_bps = ?, rx_bytes = ?, tx_bytes = ?, counters_at = ? WHERE id = ?');
        $ifaceMetrics = 0;
        foreach ($dev['interfaces'] as $iface) {
            $name = mb_substr(trim((string) $iface['name']), 0, 120);
            $row = $byName[$name] ?? null;
            if (!$row) {
                continue;
            }
            $rxBytes = isset($iface['rx_bytes']) ? (int) $iface['rx_bytes'] : null;
            $txBytes = isset($iface['tx_bytes']) ? (int) $iface['tx_bytes'] : null;
            $rates = ['rx' => null, 'tx' => null];
            // 1. delta liczników między skanami (pomijamy reset licznika i zbyt krótkie/długie odstępy)
            $dt = $row['counters_ts'] ? $nowTs - (int) $row['counters_ts'] : 0;
            if ($dt >= 5 && $dt <= 6 * 3600) {
                foreach (['rx' => [$rxBytes, $row['rx_bytes']], 'tx' => [$txBytes, $row['tx_bytes']]] as $dir => [$cur, $prev]) {
                    if ($cur !== null && $prev !== null && $cur >= (int) $prev) {
                        $rates[$dir] = (int) round(($cur - (int) $prev) * 8 / $dt);
                    }
                }
            }
            // 2. średnia podana przez urządzenie (np. Cisco "5 minute input rate")
            if ($rates['rx'] === null && isset($iface['rx_bps'])) {
                $rates['rx'] = (int) $iface['rx_bps'];
            }
            if ($rates['tx'] === null && isset($iface['tx_bps'])) {
                $rates['tx'] = (int) $iface['tx_bps'];
            }
            $hasCounters = $rxBytes !== null || $txBytes !== null;
            $update->execute([(string) ($iface['iface_type'] ?? ''), $rates['rx'], $rates['tx'], $rxBytes, $txBytes, $hasCounters ? $now : null, (int) $row['id']]);

            if ($ifaceMetrics < NETDEV_MAX_IFACE_METRICS && ($rates['rx'] !== null || $rates['tx'] !== null)) {
                $metrics[netdev_iface_metric('rx', $name)] = $rates['rx'] !== null ? round($rates['rx'] / 1e6, 3) : null;
                $metrics[netdev_iface_metric('tx', $name)] = $rates['tx'] !== null ? round($rates['tx'] / 1e6, 3) : null;
                $ifaceMetrics++;
            }
        }

        $result['metrics'] = metric_record($pdo, 'network_device', $deviceId, $metrics, $now);

        // Konta administratorów (bez haseł) → zakładka Dostępy.
        $accounts = netdev_scan_accounts($dev);
        if ($accounts) {
            $result['accounts'] = scan_accounts_sync($pdo, 'network_devices', $deviceId, $accounts, 'Odczytane ze skanu urządzenia');
        }
    } catch (Throwable $e) {
        $result['error'] = $e->getMessage();
    }
    return $result;
}

/* ====================== Widok: kontekst ====================== */

function netdev_context(int $deviceId): ?array
{
    static $cache = [];
    if (array_key_exists($deviceId, $cache)) {
        return $cache[$deviceId];
    }
    $stmt = db()->prepare('SELECT nd.*, r.name AS rack_name FROM network_devices nd LEFT JOIN racks r ON r.id = nd.rack_id WHERE nd.id = ?');
    $stmt->execute([$deviceId]);
    $device = $stmt->fetch();
    if (!$device) {
        return $cache[$deviceId] = null;
    }
    $device['inventory'] = json_decode((string) ($device['inventory_json'] ?? ''), true) ?: [];
    $ifaces = db()->prepare('SELECT ndi.*, n.name AS network_name, n.cidr FROM network_device_interfaces ndi LEFT JOIN networks n ON n.id = ndi.network_id WHERE ndi.network_device_id = ? ORDER BY ndi.name');
    $ifaces->execute([$deviceId]);
    $device['interfaces'] = $ifaces->fetchAll();
    usort($device['interfaces'], fn ($a, $b) => strnatcasecmp($a['name'], $b['name']));
    return $cache[$deviceId] = $device;
}

/** VLANy interfejsu z vlan_members: [tag => [tryby]] */
function netdev_interface_vlans(int $deviceId): array
{
    static $cache = [];
    if (isset($cache[$deviceId])) {
        return $cache[$deviceId];
    }
    $stmt = db()->prepare('SELECT m.interface_name, m.mode, v.vlan_tag FROM vlan_members m JOIN vlans v ON v.id = m.vlan_id WHERE m.member_type = "network_device" AND m.member_id = ? ORDER BY v.vlan_tag');
    $stmt->execute([$deviceId]);
    $map = [];
    foreach ($stmt as $row) {
        $map[$row['interface_name']][$row['mode']][] = (int) $row['vlan_tag'];
    }
    return $cache[$deviceId] = $map;
}

function netdev_status_badge(?string $status): string
{
    $status = (string) $status;
    if ($status === '') {
        return '';
    }
    $up = in_array(strtolower($status), ['up', 'connected', 'running'], true);
    $off = in_array(strtolower($status), ['disabled', 'admin down', 'administratively down'], true);
    return '<span class="badge badge-' . ($up ? 'success' : ($off ? 'light border' : 'secondary')) . '">' . e($status) . '</span>';
}

function netdev_mode_label(string $mode): string
{
    return ['access' => 'access', 'trunk' => 'trunk', 'routed' => 'L3 (routed)', 'loopback' => 'loopback', 'vlan' => t('interfejs VLAN'), 'bridge' => 'bridge', 'other' => t('inny')][$mode] ?? $mode;
}

/** VLANy interfejsu jako linki z trybem: access 30, natywny 1, tagowane 20, 30, 99. */
function netdev_render_iface_vlans(array $iface, array $vlansByIface): string
{
    $modes = $vlansByIface[$iface['name']] ?? [];
    $parts = [];
    $labels = ['access' => 'access', 'untagged' => 'untagged', 'native' => t('natywny'), 'svi' => 'SVI', 'subinterface' => t('subinterfejs'), 'tagged' => t('tagowane')];
    foreach ($labels as $mode => $label) {
        if (empty($modes[$mode])) {
            continue;
        }
        $tags = array_unique($modes[$mode]);
        $shown = array_slice($tags, 0, 12);
        $links = implode(' ', array_map(fn ($tag) => vlan_link_by_tag($tag), $shown));
        $parts[] = '<div><span class="text-muted small">' . e($label) . ':</span> ' . $links . (count($tags) > count($shown) ? ' <span class="text-muted small">+' . (count($tags) - count($shown)) . '</span>' : '') . '</div>';
    }
    if (!$parts && !empty($iface['access_vlan'])) {
        $parts[] = '<div><span class="text-muted small">access:</span> ' . vlan_link_by_tag($iface['access_vlan'], 'VLAN ' . $iface['access_vlan']) . '</div>';
    }
    if (!$parts && !empty($iface['allowed_vlans'])) {
        $parts[] = '<span class="text-muted small">' . te('dozwolone') . ': ' . e($iface['allowed_vlans']) . '</span>';
    }
    return implode('', $parts);
}

/* ====================== Widok: zakładki urządzenia ====================== */

function netdev_detail_tabs(int $deviceId): array
{
    $device = netdev_context($deviceId);
    if (!$device) {
        return [];
    }
    $inv = $device['inventory'];
    $tabs = [];
    $add = function (string $key, string $label, string $icon, string $html, ?int $count = null) use (&$tabs) {
        if (trim($html) !== '') {
            $tabs[] = ['key' => $key, 'label' => $label, 'icon' => $icon, 'html' => $html, 'count' => $count];
        }
    };

    $neighbors = netdev_neighbor_rows($device);

    $add('overview', t('Przegląd'), 'fas fa-tachometer-alt', netdev_render_overview($device));
    $add('nd-interfaces', t('Interfejsy'), 'fas fa-ethernet', netdev_render_interfaces($device), count($device['interfaces']) ?: null);
    $add('nd-wifi', 'WiFi', 'fas fa-wifi', render_wifi_device_tab($deviceId), count(wifi_networks_for_device($deviceId)) ?: null);
    $add('nd-routing', t('Routing'), 'fas fa-directions', netdev_render_routing($device), count($inv['routes'] ?? []) ?: null);
    $add('nd-vpn', t('VPN i tunele'), 'fas fa-shield-alt', netdev_render_tunnels($device), count($inv['tunnels'] ?? []) ?: null);
    $add('nd-l2', t('Bonding / agregacje'), 'fas fa-grip-lines', netdev_render_bonds($device), count($inv['bonds'] ?? []) ?: null);
    $add('nd-neighbors', t('Urządzenia w sieci'), 'fas fa-search-location', netdev_render_neighbors($device, $neighbors), count($neighbors) ?: null);
    $add('nd-services', t('Usługi zarządzania'), 'fas fa-door-open', netdev_render_services($device), count(array_filter($inv['services'] ?? [], fn ($s) => !empty($s['enabled']))) ?: null);
    $add('nd-security', t('Bezpieczeństwo'), 'fas fa-user-shield', netsec_render_tab($deviceId));
    $add('nd-components', t('Komponenty'), 'fas fa-microchip', device_components_render('network_device_id', $deviceId), device_components_count('network_device_id', $deviceId) ?: null);
    $add('nd-config', t('Konfiguracja'), 'fas fa-file-code', netdev_render_config($device));
    return $tabs;
}

function netdev_render_overview(array $device): string
{
    $id = (int) $device['id'];
    $inv = $device['inventory'];
    $res = $inv['resources'] ?? [];
    $extra = $inv['extra'] ?? [];
    $ifaces = $device['interfaces'];
    $up = count(array_filter($ifaces, fn ($i) => in_array(strtolower((string) $i['status']), ['up', 'connected'], true)));
    $typeLabels = ['switch' => t('Switch'), 'router' => t('Router'), 'firewall' => t('Firewall')];

    $memDetail = '';
    if (!empty($res['mem_total_bytes'])) {
        $memDetail = format_bytes_short(((int) $res['mem_total_bytes']) - (int) ($res['mem_free_bytes'] ?? 0)) . ' / ' . format_bytes_short($res['mem_total_bytes']);
    }
    $vlanCount = (int) db()->query('SELECT COUNT(DISTINCT vlan_id) FROM vlan_members WHERE member_type = "network_device" AND member_id = ' . $id)->fetchColumn();

    // Najbardziej obciążone interfejsy
    $busy = array_filter($ifaces, fn ($i) => $i['rx_bps'] !== null || $i['tx_bps'] !== null);
    usort($busy, fn ($a, $b) => ((int) $b['rx_bps'] + (int) $b['tx_bps']) <=> ((int) $a['rx_bps'] + (int) $a['tx_bps']));
    $busy = array_slice($busy, 0, 6);

    ob_start();
    ?>
    <div class="text-muted small mb-2">
        <?php if ($device['last_scan_at']): ?><i class="far fa-clock mr-1"></i><?= te('Dane z ostatniego skanu:') ?> <strong><?= e($device['last_scan_at']) ?></strong><?php else: ?><?= te('Brak skanu - dodaj urządzenie w') ?> <a href="<?= user_has('manage_inventory') ? '#entity-scan' : 'index.php?page=agents' ?>"><?= te('Agentach skanujących') ?></a>, <?= te('żeby zebrać interfejsy, routing, VPN i konfigurację.') ?><?php endif; ?>
    </div>
    <div class="row">
        <?= render_usage_tile('CPU', $device['cpu_usage_percent'] ?? null, !empty($extra['cpu']) ? (string) $extra['cpu'] : '', bell: monitor_bell('network_devices', (int) $device['id'], 'm:cpu_percent')) ?>
        <?= render_usage_tile('RAM', $device['memory_usage_percent'] ?? null, $memDetail, bell: monitor_bell('network_devices', (int) $device['id'], 'm:mem_percent')) ?>
        <?= render_stat_tile(t('Interfejsy'), $up . ' <small class="text-muted">/ ' . count($ifaces) . '</small>', t('aktywne / wszystkie')) ?>
        <?= render_stat_tile(t('Sieć'), $vlanCount . ' <small class="text-muted">VLAN</small>', count($inv['routes'] ?? []) . ' tras · ' . count($inv['tunnels'] ?? []) . ' ' . t('tuneli')) ?>
    </div>
    <?= netdev_render_faceplate($device) ?>
    <div class="row">
        <div class="col-lg-5 mb-3">
            <?= render_facts([
                t('Nazwa') => e($device['name']) . (!empty($device['hostname']) && $device['hostname'] !== $device['name'] ? ' <span class="text-muted">(hostname: ' . e($device['hostname']) . ')</span>' : ''),
                t('Rodzaj') => e($typeLabels[$device['type']] ?? (string) $device['type']),
                t('Producent / model') => e(trim(($device['vendor'] ?? '') . ' ' . ($device['model'] ?? ''))),
                t('Numer seryjny') => e((string) $device['serial_number']),
                'Firmware / OS' => e((string) ($device['firmware'] ?? '')),
                'Firmware (bootloader)' => e((string) ($device['firmware_version'] ?? '')),
                t('Wersja sprzętu') => e((string) ($device['hardware_version'] ?? '')),
                t('Uptime') => e((string) ($device['uptime'] ?? '')),
                t('IP zarządzania') => ip_link($device['management_ip']),
                t('Szafa') => $device['rack_id'] ? entity_link('racks', (int) $device['rack_id'], $device['rack_name']) . ($device['rack_unit'] ? ' <span class="text-muted">' . e($device['rack_unit']) . '</span>' : '') : '',
                t('Architektura') => e((string) ($extra['architecture'] ?? '')),
                t('Dysk') => !empty($res['disk_total_bytes']) ? e(format_bytes_short(((int) $res['disk_total_bytes']) - (int) ($res['disk_free_bytes'] ?? 0)) . ' / ' . format_bytes_short($res['disk_total_bytes'])) : '',
                t('Platforma') => e((string) ($extra['platform'] ?? '')),
                t('Tryb HA') => e((string) ($extra['ha'] ?? '')),
                t('Licencja') => e((string) ($extra['license'] ?? '')),
                t('Konfiguracja') => !empty($device['config_dump_at']) ? '<a href="#tab-nd-config">' . te('zrzut z') . ' ' . e($device['config_dump_at']) . '</a>' : '',
            ]) ?>
            <?php if ($busy): ?>
                <h6 class="mt-3"><?= te('Najbardziej obciążone interfejsy') ?></h6>
                <table class="table table-sm mb-0">
                    <thead><tr><th><?= te('Interfejs') ?></th><th><?= te('Odbiór (rx)') ?></th><th><?= te('Wysyłanie (tx)') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($busy as $iface): ?>
                        <tr><td><a href="<?= e(entity_url('network_device_interfaces', (int) $iface['id'])) ?>"><code><?= e($iface['name']) ?></code></a></td><td><?= e(netdev_rate_label($iface['rx_bps'])) ?></td><td><?= e(netdev_rate_label($iface['tx_bps'])) ?></td></tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </div>
        <div class="col-lg-7">
            <?= render_range_filter('tab-overview') ?>
            <?= render_metric_chart(t('Zużycie zasobów (%)'), 'network_device', $id, ['cpu_percent' => 'CPU', 'mem_percent' => 'RAM']) ?>
            <?php if ($busy): ?>
                <?= render_metric_chart(t('Ruch: {name} (Mb/s)', ['name' => $busy[0]['name']]), 'network_device', $id, [netdev_iface_metric('rx', $busy[0]['name']) => t('odbiór (rx)'), netdev_iface_metric('tx', $busy[0]['name']) => t('wysyłanie (tx)')], 'Mb/s', null) ?>
            <?php endif; ?>
        </div>
    </div>
    <?= netdev_render_managed((array) ($extra['managed'] ?? [])) ?>
    <?php
    return (string) ob_get_clean();
}

/** Urządzenia zarządzane przez FortiManagera (z "diagnose dvm device list"); znane z ewidencji są linkami. */
function netdev_render_managed(array $managed): string
{
    if (!$managed) {
        return '';
    }
    $known = [];
    $serials = array_values(array_filter(array_map(fn ($d) => (string) ($d['serial'] ?? ''), $managed)));
    if ($serials) {
        $stmt = db()->prepare('SELECT id, serial_number FROM network_devices WHERE serial_number IN (' . implode(',', array_fill(0, count($serials), '?')) . ')');
        $stmt->execute($serials);
        foreach ($stmt as $row) {
            $known[(string) $row['serial_number']] = (int) $row['id'];
        }
    }
    $up = count(array_filter($managed, fn ($d) => ($d['connection'] ?? '') === 'up'));
    ob_start();
    ?>
    <h6 class="mt-3"><?= te('Urządzenia zarządzane') ?> <span class="text-muted small"><?= e($up . ' / ' . count($managed)) ?> <?= te('połączonych') ?></span></h6>
    <div class="table-responsive">
        <table class="table table-sm mb-0">
            <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Numer seryjny') ?></th><th>IP</th><th>Firmware</th><th><?= te('Połączenie') ?></th><th><?= te('Konfiguracja') ?></th><th>ADOM</th></tr></thead>
            <tbody>
            <?php foreach ($managed as $d): $serial = (string) ($d['serial'] ?? ''); $conn = (string) ($d['connection'] ?? ''); $conf = (string) ($d['config'] ?? ''); ?>
                <tr>
                    <td><?= isset($known[$serial]) ? entity_link('network_devices', $known[$serial], (string) ($d['name'] ?? '')) : e((string) ($d['name'] ?? '')) ?></td>
                    <td><code><?= e($serial) ?></code></td>
                    <td><?= e((string) ($d['ip'] ?? '')) ?></td>
                    <td><?= e((string) ($d['firmware'] ?? '')) ?></td>
                    <td><span class="badge badge-<?= $conn === 'up' ? 'success' : ($conn === '' ? 'secondary' : 'danger') ?>"><?= e($conn === 'up' ? t('połączone') : ($conn === '' ? '?' : t('rozłączone'))) ?></span></td>
                    <td><span class="badge badge-<?= $conf === 'in sync' ? 'success' : ($conf === '' ? 'secondary' : 'warning') ?>"><?= e($conf === 'in sync' ? t('zgodna') : ($conf === '' ? '?' : t('niezgodna'))) ?></span><?php if (($d['condition'] ?? '') !== '' && $d['condition'] !== 'OK'): ?> <span class="text-muted small"><?= e((string) $d['condition']) ?></span><?php endif; ?></td>
                    <td><?= e((string) ($d['adom'] ?? '')) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Podgląd urządzenia: płyta przednia z portami ====================== */

/** Rodzaj portu na płycie: eth, sfp, usb, mgmt albo virtual (VLAN, bond, tunel - bez fizycznego gniazda). */
function netdev_faceplate_kind(array $iface): string
{
    $name = strtolower((string) ($iface['name'] ?? ''));
    $type = strtolower((string) ($iface['iface_type'] ?? ''));
    $all = $name . ' ' . $type;
    // Typy logiczne (MikroTik: cap, eoip, l2tp-out, ovpn-out, sstp-out...) nie mają gniazda.
    if (preg_match('/^(vlan|bond|bridge|lo\d*$|loopback|tunnel|gre|ipip|ipsec|vti|ppp|wg|tun|tap|vxlan|agg|port-channel|po\d|cap\d|eoip|l2tp|ovpn|sstp|pptp|pppoe)/', $name)
        || preg_match('/vlan|bond|bridge|loopback|tunnel|virtual|aggregat|^cap$|eoip|l2tp|ovpn|sstp|pptp|pppoe|ipsec|-out$|wireguard|^gre|^ipip|^vxlan|^wg$/', $type)) {
        return 'virtual';
    }
    // WiFi (MikroTik: wlan1, wifi1; typy wlan/wifi/wireless) - nie jest portem kablowym ani SFP.
    if (preg_match('/wlan|wifi|wireless|dot11|radio/', $all)) {
        return 'wifi';
    }
    if (str_contains($all, 'usb')) {
        return 'usb';
    }
    if (preg_match('/console|mgmt|management|^tty|^aux/', $all)) {
        return 'mgmt';
    }
    if (preg_match('/sfp|qsfp|xfp|xe-|^te\d|tengig|hundredgig|fortygig|twentyfive|^hu/', $all)) {
        return 'sfp';
    }
    return 'eth';
}

/** Stan portu do kolorów: up, off (wyłączony), down, unk (nieznany). */
function netdev_faceplate_state(array $iface): string
{
    $status = strtolower(trim((string) ($iface['status'] ?? '')));
    if (in_array($status, ['up', 'connected', 'running'], true)) {
        return 'up';
    }
    if (in_array($status, ['disabled', 'admin down', 'administratively down'], true)) {
        return 'off';
    }
    return $status === '' ? 'unk' : 'down';
}

/** Prefiks nazwy portu z literami i numerem: Fa0/1 → fa, Gi0/1 → gi, ether1 → ether. Nazwy-etykiety (np. "1.Biuro") → '' (jedna grupa). */
function netdev_faceplate_prefix(string $name): string
{
    return preg_match('/^([A-Za-z]+)[\d\/.:-]+$/', $name, $m) ? mb_strtolower($m[1]) : '';
}

/** Kolor marki do znacznika producenta (sama nazwa, bez logo). */
function netdev_faceplate_brand_color(string $vendor): string
{
    $v = mb_strtolower($vendor);
    $colors = ['cisco' => '#049fd9', 'mikrotik' => '#c8102e', 'fortinet' => '#ee3124', 'ubiquiti' => '#0559c9', 'hewlett' => '#0096d6', 'hp' => '#0096d6', 'aruba' => '#ff8300', 'juniper' => '#84bd00', 'huawei' => '#cf0a2c', 'synology' => '#1f7cc4', 'zyxel' => '#00a0e6', 'tp-link' => '#4ac9b0'];
    foreach ($colors as $needle => $color) {
        if (str_contains($v, $needle)) {
            return $color;
        }
    }
    return '#6c7a89';
}

/** Link do listy VLAN-ów przefiltrowanej tym tagiem (tabela ma kolumnę "Tag VLAN"). */
function netdev_faceplate_vlan_chip(int $tag): string
{
    $url = 'index.php?page=entity&type=vlans&action=list&fcol=' . rawurlencode('vlan_tag') . '&fval=' . rawurlencode('=' . $tag);
    return '<a class="fp-vlan" href="' . e($url) . '">VLAN ' . $tag . '</a>';
}

/** Treść podpowiedzi portu: interfejs, adresy, VLANy (klikalne), ruch. */
function netdev_faceplate_tip(array $iface, array $vlans): string
{
    $modes = $vlans[$iface['name']] ?? [];
    $labels = ['access' => 'access', 'untagged' => 'untagged', 'native' => t('natywny'), 'svi' => 'SVI', 'subinterface' => t('subinterfejs'), 'tagged' => t('tagowane')];
    $vlanRows = '';
    foreach ($labels as $mode => $label) {
        if (empty($modes[$mode])) {
            continue;
        }
        $chips = implode('', array_map(fn ($tag) => netdev_faceplate_vlan_chip((int) $tag), array_slice(array_values(array_unique($modes[$mode])), 0, 16)));
        $vlanRows .= '<div class="fp-tip-row"><span class="fp-tip-k">' . e($label) . '</span><span class="fp-chips">' . $chips . '</span></div>';
    }
    if ($vlanRows === '' && !empty($iface['access_vlan'])) {
        $vlanRows = '<div class="fp-tip-row"><span class="fp-tip-k">access</span><span class="fp-chips">' . netdev_faceplate_vlan_chip((int) $iface['access_vlan']) . '</span></div>';
    }
    if ($vlanRows === '') {
        $vlanRows = '<div class="fp-tip-row"><span class="fp-tip-k">VLANy</span><span class="text-muted">' . te('brak danych') . '</span></div>';
    }
    $ip = trim((string) ($iface['ip_address'] ?? ''));
    $net = trim((string) ($iface['network_name'] ?? '') . (!empty($iface['cidr']) ? ' (' . $iface['cidr'] . ')' : ''));
    $rx = netdev_rate_label($iface['rx_bps'] ?? null);
    $tx = netdev_rate_label($iface['tx_bps'] ?? null);
    $status = netdev_faceplate_state($iface);
    $statusText = ['up' => t('aktywny'), 'off' => t('wyłączony'), 'down' => t('nieaktywny'), 'unk' => t('brak danych')][$status];
    ob_start();
    ?>
    <div class="fp-tip-title"><code><?= e((string) $iface['name']) ?></code> <span class="fp-tip-state is-<?= e($status) ?>"><?= e($statusText) ?></span></div>
    <div class="fp-tip-row"><span class="fp-tip-k"><?= te('Tryb') ?></span><span><?= e(netdev_mode_label((string) $iface['mode'])) ?><?= !empty($iface['iface_type']) ? ' · ' . e((string) $iface['iface_type']) : '' ?></span></div>
    <div class="fp-tip-row"><span class="fp-tip-k"><?= te('Adres IP') ?></span><span><?= $ip !== '' ? e($ip) : '<span class="text-muted">' . te('brak') . '</span>' ?><?= $net !== '' ? ' <span class="text-muted small">· ' . e($net) . '</span>' : '' ?></span></div>
    <div class="fp-tip-row"><span class="fp-tip-k">MAC</span><span><?= !empty($iface['mac_address']) ? e((string) $iface['mac_address']) : '<span class="text-muted">' . te('brak') . '</span>' ?></span></div>
    <?= $vlanRows ?>
    <div class="fp-tip-row"><span class="fp-tip-k"><?= te('Ruch') ?></span><span><?= te('rx') ?> <?= e($rx) ?> · <?= te('tx') ?> <?= e($tx) ?></span></div>
    <?php if (trim((string) ($iface['description'] ?? '')) !== ''): ?>
        <div class="fp-tip-row"><span class="fp-tip-k"><?= te('Opis') ?></span><span><?= e((string) $iface['description']) ?></span></div>
    <?php endif; ?>
    <div class="fp-tip-foot"><a href="<?= e(entity_url('network_device_interfaces', (int) $iface['id'])) ?>"><?= te('Otwórz interfejs') ?> <i class="fas fa-arrow-right"></i></a></div>
    <?php
    return (string) ob_get_clean();
}

/** Przycisk-pigułka dla portów USB, konsoli i interfejsów logicznych. */
function netdev_faceplate_chip(array $iface, string $tipId): string
{
    return '<button type="button" class="fp-chip is-' . e(netdev_faceplate_state($iface)) . '" data-tip="' . e($tipId) . '">' . e((string) $iface['name']) . '</button>';
}

/**
 * Numer portu na płycie: ostatnia liczba w nazwie fabrycznej (ether3 -> 3, Gi1/0/12 -> 12), inaczej nazwa, inaczej kolejność.
 */
function netdev_faceplate_port_number(array $iface, int $fallback): string
{
    $fabric = trim((string) ($iface['default_name'] ?? ''));
    $src = $fabric !== '' ? $fabric : (string) ($iface['name'] ?? '');
    if (preg_match('/(\d+)(?!.*\d)/', $src, $m)) {
        return $m[1];
    }
    return (string) $fallback;
}

/**
 * Gniazdo portu jako wektor SVG: dioda LED, gniazdo RJ45 albo klatka SFP, numer portu nad górnym rzędem albo pod dolnym.
 * Nazwy i komentarz nie są na płycie - widać je w podpowiedzi po najechaniu.
 */
function netdev_faceplate_svg_port(array $iface, string $kind, string $tipId, int $x, int $y, string $num, bool $numAbove): string
{
    $state = netdev_faceplate_state($iface);
    $active = ((int) ($iface['rx_bps'] ?? 0) + (int) ($iface['tx_bps'] ?? 0)) > 0;
    $classes = 'fp-port fp-' . $kind . ' is-' . $state . ($active ? ' is-act' : '');
    $name = (string) $iface['name'];
    // Dioda LED nad gniazdem; gniazdo czarne z metalową ramką (RJ45) albo klatka SFP.
    $led = '<rect class="fp-led" x="13" y="2" width="4" height="3" rx="0.8"/>';
    if ($kind === 'sfp') {
        $jack = '<rect class="fp-io" x="3" y="10" width="24" height="17" rx="1.5"/>'
            . '<rect class="fp-io-in" x="7" y="14" width="16" height="7" rx="1"/>'
            . implode('', array_map(fn ($tx) => '<rect class="fp-pins" x="' . $tx . '" y="27" width="2.5" height="3"/>', [6, 11, 16, 21]));
    } else {
        // Gniazdo RJ45: metalowa ramka, czarny otwór z 8 stykami i zaczep na dole.
        $pins = [];
        foreach ([9, 10.6, 12.2, 13.8, 15.4, 17, 18.6, 20.2] as $px) {
            $pins[] = '<line class="fp-pins" x1="' . $px . '" y1="15" x2="' . $px . '" y2="20"/>';
        }
        $jack = '<rect class="fp-io" x="3" y="10" width="24" height="18" rx="2"/>'
            . '<rect class="fp-io-in" x="7" y="13" width="16" height="11" rx="1"/>'
            . implode('', $pins)
            . '<rect class="fp-io" x="10" y="28" width="10" height="3" rx="1"/>';
    }
    $numY = $numAbove ? -1 : 28;
    $label = '<text class="fp-num" x="15" y="' . $numY . '" text-anchor="middle">' . e($num) . '</text>';
    return '<g transform="translate(' . $x . ' ' . $y . ')"><g class="' . $classes . '" data-tip="' . e($tipId) . '" tabindex="0" role="button" aria-label="' . e($name) . '">'
        . '<g transform="translate(15 0) scale(0.49) translate(-15 0)">' . $led . $jack . '</g>' . $label
        . '</g></g>';
}

/**
 * WiFi jako paski zasięgu (jak w telefonie): cztery słupki rosnące w prawo, zielone gdy działa, czerwone gdy nie.
 * $base to linia dolnej krawędzi słupków; podpis numeru pod nimi.
 */
function netdev_faceplate_svg_antenna(array $iface, string $tipId, int $cx, int $base): string
{
    $state = netdev_faceplate_state($iface);
    $active = ((int) ($iface['rx_bps'] ?? 0) + (int) ($iface['tx_bps'] ?? 0)) > 0;
    $classes = 'fp-port fp-wifi is-' . $state . ($active ? ' is-act' : '');
    $bars = '';
    foreach ([6, 10, 14, 18] as $i => $height) {
        $x = $cx - 9 + $i * 5;
        $bars .= '<rect class="fp-bar" x="' . $x . '" y="' . ($base - $height) . '" width="4" height="' . $height . '" rx="1"/>';
    }
    // Słupki skalowane do 70% wokół podstawy; podpis poziomo pod nimi.
    return '<g class="' . $classes . '" data-tip="' . e($tipId) . '" tabindex="0" role="button" aria-label="' . e((string) $iface['name']) . '">'
        . '<g transform="translate(' . $cx . ' ' . $base . ') scale(0.7) translate(-' . $cx . ' -' . $base . ')">' . $bars . '</g>'
        . '<text class="fp-num" x="' . $cx . '" y="' . ($base + 12) . '" text-anchor="middle">' . e((string) $iface['name']) . '</text>'
        . '</g>';
}

/**
 * Cała płyta z portami jako jeden wektor: porty w jednym lub dwóch rzędach (1 3 5 / 2 4 6),
 * grupy po 12 portów w żółtych ramkach, uplinki SFP za przerywaną linią, WiFi jako paski zasięgu po prawej.
 */
function netdev_faceplate_svg(array $eth, array $uplinks, array $wifi, callable $port, callable $antenna): string
{
    $pad = 6;
    $gap = 26;
    $top = 12;                // miejsce na nagłówki bloków i numery nad górnym rzędem
    $pitchX = 36;             // kolumna portu (ikona 30 jednostek x 0,49 = ok. 12; ikona stoi na środku kolumny)
    $pitchY = 28;             // odstęp rzędów portów
    $groupCols = 6;           // 6 kolumn x 2 rzędy = 12 portów w jednej ramce
    $groupGap = 12;
    $charW = 4.6;             // szerokość znaku podpisu WiFi przy 7,7 px
    $antMin = 30;
    $iconHalf = 6;            // połowa szerokości ikony po skalowaniu (24 x 0,49 / 2)
    $ring = 2.5;              // odstęp ramki od ikon: 5 px = 2,5 jednostki (1 jednostka = 2 px)

    $rows = count($eth) > 8 ? 2 : 1;
    $cols = $eth ? (int) ceil(count($eth) / $rows) : 0;
    $colX = fn (int $col): int => $pad + $col * $pitchX + intdiv($col, $groupCols) * $groupGap;
    $ethW = $cols ? $colX($cols - 1) + $pitchX - $pad : 0;
    $upW = count($uplinks) * $pitchX;
    $wifiLongest = 0;
    foreach ($wifi as $iface) {
        $wifiLongest = max($wifiLongest, mb_strlen((string) $iface['name']));
    }
    $antPitch = max($antMin, (int) ceil($wifiLongest * $charW) + 6);
    $wifiW = count($wifi) * $antPitch;
    if ($ethW + $upW + $wifiW === 0) {
        return '';
    }

    // Bloki od lewej: porty, uplinki (SFP), WiFi - z odstępem tylko między niepustymi.
    $cursor = $pad;
    $upX = null;
    $wifiX = null;
    $divs = [];
    $cursor += $ethW;
    if ($uplinks) {
        if ($cursor > $pad) {
            $divs[] = $cursor + intdiv($gap, 2);
        }
        $cursor += ($cursor > $pad ? $gap : 0);
        $upX = $cursor;
        $cursor += $upW;
    }
    if ($wifi) {
        if ($cursor > $pad) {
            $divs[] = $cursor + intdiv($gap, 2);
        }
        $cursor += ($cursor > $pad ? $gap : 0);
        $wifiX = $cursor;
        $cursor += $wifiW;
    }
    $width = $cursor + $pad;
    $baseY = $top + 28 + ($rows - 1) * $pitchY;       // dolna krawędź słupków WiFi
    $bottom = max($top + ($rows - 1) * $pitchY + 34 + $ring, $baseY + 16);
    $height = $bottom + 4;

    $svg = '';
    // Żółte ramki grup portów (pod portami).
    $groupCount = $cols ? intdiv($cols - 1, $groupCols) + 1 : 0;
    for ($g = 0; $g < $groupCount; $g++) {
        $c0 = $g * $groupCols;
        $c1 = min($c0 + $groupCols, $cols) - 1;
        // Ramka: 5 px (2,5 jednostki) od skrajnych ikon z każdej strony.
        $x0 = $colX($c0) + intdiv($pitchX, 2) - $iconHalf - $ring;
        $x1 = $colX($c1) + intdiv($pitchX, 2) + $iconHalf + $ring;
        $y0 = $top - 8 - $ring;
        $y1 = $top + ($rows - 1) * $pitchY + 32 + $ring;
        $svg .= '<rect class="fp-group" x="' . $x0 . '" y="' . $y0 . '" width="' . ($x1 - $x0) . '" height="' . ($y1 - $y0) . '" rx="4"/>';
    }
    foreach ($eth as $index => $iface) {
        $row = $rows === 2 ? $index % 2 : 0;
        $col = $rows === 2 ? intdiv($index, 2) : $index;
        $num = netdev_faceplate_port_number($iface, $index + 1);
        $svg .= $port($iface, 'eth', $colX($col) + intdiv($pitchX, 2) - 15, $top + $row * $pitchY, $num, $row === 0);
    }
    if ($uplinks) {
        $upY = $top + intdiv(($rows - 1) * $pitchY, 2);
        $svg .= '<text class="fp-block-svg" x="' . $upX . '" y="' . ($top - 6) . '">SFP / UPLINK</text>';
        foreach ($uplinks as $index => $iface) {
            $svg .= $port($iface, 'sfp', $upX + $index * $pitchX + intdiv($pitchX, 2) - 15, $upY, netdev_faceplate_port_number($iface, $index + 1), false);
        }
    }
    if ($wifi) {
        $svg .= '<text class="fp-block-svg" x="' . $wifiX . '" y="' . ($top - 6) . '">WIFI</text>';
        foreach ($wifi as $index => $iface) {
            $cx = $wifiX + intdiv($antPitch, 2) + $index * $antPitch;
            $svg .= $antenna($iface, $cx, $baseY);
        }
    }
    foreach ($divs as $divX) {
        $svg .= '<line class="fp-divider" x1="' . $divX . '" y1="' . ($top - 12) . '" x2="' . $divX . '" y2="' . ($height - 2) . '"/>';
    }
    // Stała skala na ekranie (1 jednostka = 1,3 px), żeby porty i czcionki miały zawsze ten sam rozmiar.
    return '<svg class="fp-svg" viewBox="0 0 ' . $width . ' ' . $height . '" style="width: ' . round($width * 1.3, 1) . 'px" role="img" aria-label="' . te('Porty urządzenia') . '">' . $svg . '</svg>';
}

/**
 * Podgląd urządzenia: uproszczona płyta przednia z portami, diodami stanu i ruchem.
 * Najazd na port pokazuje interfejs, adresy i VLANy; kliknięcie VLAN-u otwiera listę VLAN-ów przefiltrowaną tym tagiem.
 */
function netdev_render_faceplate(array $device): string
{
    $ifaces = $device['interfaces'] ?? [];
    if (!$ifaces) {
        return '';
    }
    $vlans = netdev_interface_vlans((int) $device['id']);
    $groups = ['eth' => [], 'sfp' => [], 'wifi' => [], 'usb' => [], 'mgmt' => [], 'virtual' => []];
    foreach ($ifaces as $iface) {
        $groups[netdev_faceplate_kind($iface)][] = $iface;
    }

    // Uplinki: gdy eth ma kilka grup nazw (np. Fa0/1-48 i Gi0/1-4), mniejsze grupy (do 8 portów) idą na prawą stronę.
    $byPrefix = [];
    foreach ($groups['eth'] as $iface) {
        $byPrefix[netdev_faceplate_prefix((string) $iface['name'])][] = $iface;
    }
    if (count($byPrefix) > 1) {
        uasort($byPrefix, fn ($a, $b) => count($b) <=> count($a));
        $mainPrefix = array_key_first($byPrefix);
        $uplinks = [];
        foreach ($byPrefix as $prefix => $list) {
            if ($prefix !== $mainPrefix) {
                array_push($uplinks, ...$list);
            }
        }
        // Tylko mała garstka portów z innym prefiksem to uplinki; duża różnorodność nazw (np. MikroTik) zostaje w jednym układzie.
        if ($uplinks && count($uplinks) <= 8) {
            $groups['eth'] = $byPrefix[$mainPrefix];
            $groups['sfp'] = array_merge($uplinks, $groups['sfp']);
        }
    }

    $tips = '';
    $tip = function (array $iface) use (&$tips, $vlans): string {
        $tipId = 'fp-tip-' . (int) $iface['id'];
        $tips .= '<template id="' . $tipId . '">' . netdev_faceplate_tip($iface, $vlans) . '</template>';
        return $tipId;
    };
    $port = function (array $iface, string $kind, int $x, int $y, string $num, bool $numAbove) use ($tip): string {
        return netdev_faceplate_svg_port($iface, $kind, $tip($iface), $x, $y, $num, $numAbove);
    };
    $antenna = function (array $iface, int $cx, int $base) use ($tip): string {
        return netdev_faceplate_svg_antenna($iface, $tip($iface), $cx, $base);
    };
    $svg = netdev_faceplate_svg($groups['eth'], $groups['sfp'], $groups['wifi'], $port, $antenna);
    $chip = function (array $iface) use ($tip): string {
        return netdev_faceplate_chip($iface, $tip($iface));
    };

    $sideItems = array_merge($groups['mgmt'], $groups['usb']);
    $sideHtml = $sideItems ? '<div class="fp-side"><div class="fp-block-label">' . te('Konsola / USB') . '</div><div class="fp-chips">' . implode('', array_map(fn ($i) => $chip($i), $sideItems)) . '</div></div>' : '';
    $virtualHtml = $groups['virtual'] ? '<div class="fp-virtual"><div class="fp-block-label">' . te('Interfejsy logiczne (VLAN, bond, tunel)') . '</div><div class="fp-chips">' . implode('', array_map(fn ($i) => $chip($i), $groups['virtual'])) . '</div></div>' : '';

    $physical = array_merge($groups['eth'], $groups['sfp']);
    $upCount = count(array_filter($physical, fn ($i) => netdev_faceplate_state($i) === 'up'));
    $vendor = trim((string) ($device['vendor'] ?? '')) ?: t('Urządzenie');
    $model = trim((string) ($device['model'] ?? ''));
    $typeLabels = ['switch' => 'switch', 'router' => 'router', 'firewall' => 'firewall'];
    $brand = netdev_faceplate_brand_color((string) ($device['vendor'] ?? ''));

    ob_start();
    ?>
    <div class="fp-stage">
        <div class="fp-chassis" style="--fp-brand: <?= e($brand) ?>">
            <span class="fp-screw fp-screw-l"></span><span class="fp-screw fp-screw-r"></span>
            <div class="fp-head">
                <span class="fp-brand"><?= e(mb_strtoupper(mb_strimwidth($vendor, 0, 18, '…'))) ?></span>
                <span class="fp-model"><?= e($model !== '' ? $model : t('bez modelu')) ?><span><?= e($typeLabels[$device['type']] ?? (string) $device['type']) ?></span></span>
                <span class="fp-stat"><b><?= $upCount ?></b> / <?= count($physical) ?> <?= te('portów aktywnych') ?></span>
            </div>
            <?php if ($svg !== ''): ?>
                <div class="fp-face"><?= $svg ?></div>
            <?php endif; ?>
            <?= $sideHtml ?>
        </div>
        <div class="fp-foot"><i class="fas fa-info-circle mr-1"></i><?= te('Podgląd poglądowy: układ i wygląd portów są uproszczone i mogą różnić się od prawdziwego urządzenia. Stan z ostatniego skanu. Najedź na port, żeby zobaczyć interfejs, adresy i VLANy.') ?></div>
        <?= $virtualHtml ?>
    </div>
    <?= $tips ?>
    <div id="fp-pop" class="fp-pop" role="tooltip" hidden></div>
    <script>
    (function () {
        var stage = document.querySelector('.fp-stage');
        var pop = document.getElementById('fp-pop');
        if (!stage || !pop) { return; }
        // Skrócona nazwa portu: klik rozwija pełną (i zwija z powrotem).
        stage.addEventListener('click', function (e) {
            var clip = e.target.closest ? e.target.closest('.fp-clip') : null;
            if (clip) { clip.closest('.fp-port').classList.toggle('is-open'); }
        });
        var hideTimer = null;
        function place(el) {
            var r = el.getBoundingClientRect();
            var w = pop.offsetWidth, h = pop.offsetHeight;
            var left = Math.min(Math.max(12, r.left + r.width / 2 - w / 2), window.innerWidth - w - 12);
            var top = r.bottom + 12;
            if (top + h > window.innerHeight - 12) { top = Math.max(12, r.top - h - 12); }
            pop.style.left = left + 'px';
            pop.style.top = top + 'px';
        }
        function show(el) {
            var tpl = document.getElementById(el.getAttribute('data-tip'));
            if (!tpl) { return; }
            clearTimeout(hideTimer);
            pop.innerHTML = '';
            pop.appendChild(tpl.content.cloneNode(true));
            pop.hidden = false;
            pop.classList.remove('is-in');
            place(el);
            requestAnimationFrame(function () { pop.classList.add('is-in'); });
        }
        function hide() {
            clearTimeout(hideTimer);
            hideTimer = setTimeout(function () { pop.classList.remove('is-in'); pop.hidden = true; }, 160);
        }
        stage.querySelectorAll('[data-tip]').forEach(function (el) {
            el.addEventListener('mouseenter', function () { show(el); });
            el.addEventListener('mouseleave', hide);
            el.addEventListener('focus', function () { show(el); });
            el.addEventListener('blur', hide);
            el.addEventListener('click', function () { show(el); });
        });
        pop.addEventListener('mouseenter', function () { clearTimeout(hideTimer); });
        pop.addEventListener('mouseleave', hide);
        window.addEventListener('scroll', function () { if (!pop.hidden) { pop.classList.remove('is-in'); pop.hidden = true; } }, { passive: true });
    })();
    </script>
    <?php
    return (string) ob_get_clean();
}

/** Dane interfejsu na karcie edycji: oryginalna nazwa, urządzenie, IP, rodzaj i sprzęt (producent i model urządzenia). */
function netdev_interface_facts(array $row): string
{
    $device = !empty($row['network_device_id']) ? netdev_context((int) $row['network_device_id']) : null;
    $hardware = $device ? trim((string) ($device['vendor'] ?? '') . ' ' . (string) ($device['model'] ?? '')) : '';
    return '<div class="mb-3">' . render_facts([
        t('Nazwa na urządzeniu') => '<code>' . e((string) $row['name']) . '</code>',
        t('Urządzenie') => $device ? entity_link('network_devices', (int) $device['id'], $device['name']) : '',
        t('Sprzęt') => $hardware !== '' ? e($hardware) : '',
        t('Adres IP') => !empty($row['ip_address']) ? ip_link($row['ip_address']) : '',
        t('Rodzaj') => !empty($row['iface_type']) ? e((string) $row['iface_type']) : '',
    ]) . '</div>';
}

function netdev_render_interfaces(array $device): string
{
    if (!$device['interfaces']) {
        return '';
    }
    $vlans = netdev_interface_vlans((int) $device['id']);
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50">
            <thead><tr><th><?= te('Port fizyczny') ?></th><th><?= te('Interfejs') ?></th><th><?= te('Status') ?></th><th><?= te('Tryb') ?></th><th><?= te('VLANy') ?></th><th><?= te('Adres IP') ?></th><th><?= te('Odbiór (rx)') ?></th><th><?= te('Wysyłanie (tx)') ?></th><th>MAC</th><th><?= te('Opis') ?></th></tr></thead>
            <tbody>
            <?php foreach ($device['interfaces'] as $iface): ?>
                <tr>
                    <td><code><?= e(trim((string) ($iface['default_name'] ?? '')) !== '' ? (string) $iface['default_name'] : (string) $iface['name']) ?></code></td>
                    <td><a href="<?= e(entity_url('network_device_interfaces', (int) $iface['id'])) ?>"><code><?= e($iface['name']) ?></code></a><?= !empty($iface['iface_type']) ? '<br><span class="text-muted small">' . e($iface['iface_type']) . '</span>' : '' ?></td>
                    <td><?= netdev_status_badge($iface['status'] ?? '') ?> <?= monitor_bell('network_devices', (int) $device['id'], 'i:' . $iface['id'] . ':status') ?></td>
                    <td><?= e(netdev_mode_label((string) $iface['mode'])) ?></td>
                    <td class="text-wrap" style="max-width: 320px"><?= netdev_render_iface_vlans($iface, $vlans) ?></td>
                    <td><?= ip_link($iface['ip_address']) ?></td>
                    <td class="text-nowrap"><?= e(netdev_rate_label($iface['rx_bps'])) ?></td>
                    <td class="text-nowrap"><?= e(netdev_rate_label($iface['tx_bps'])) ?></td>
                    <td><?= e((string) $iface['mac_address']) ?></td>
                    <td class="text-wrap" style="max-width: 240px"><?= e((string) ($iface['description'] ?? '')) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <p class="text-muted small mt-2 mb-0"><?= te('Prędkości rx/tx to średnia z okresu między dwoma ostatnimi skanami (albo średnia podana przez urządzenie). Kliknij interfejs, żeby zobaczyć wykres ruchu i urządzenia widziane na porcie.') ?></p>
    <?php
    return (string) ob_get_clean();
}

/** Link do sieci, gdy trasa prowadzi do sieci znanej w ewidencji. */
function netdev_route_destination(string $dst): string
{
    static $byCidr = null;
    if ($byCidr === null) {
        $byCidr = [];
        foreach (sysmon_networks() as $network) {
            $byCidr[(string) $network['cidr']] = $network;
        }
    }
    if ($dst === '0.0.0.0/0') {
        return '<code>0.0.0.0/0</code> <span class="badge badge-info">' . te('domyślna') . '</span>';
    }
    if (isset($byCidr[$dst])) {
        return '<a href="' . e(entity_url('networks', (int) $byCidr[$dst]['id'], 'network-members')) . '"><code>' . e($dst) . '</code></a> <span class="text-muted small">' . e($byCidr[$dst]['name']) . '</span>';
    }
    return '<code>' . e($dst) . '</code>';
}

function netdev_render_routing(array $device): string
{
    $routes = $device['inventory']['routes'] ?? [];
    $vrfs = $device['inventory']['vrfs'] ?? [];
    // Wpisy ręczne "dostęp między sieciami" są w tej zakładce także wtedy, gdy skan nie przyniósł tablicy routingu.
    $rules = function_exists('render_reach_rules_summary') ? render_reach_rules_summary('network_devices', (int) $device['id']) : '';
    if (!$routes && !$vrfs) {
        return $rules;
    }
    $protoClass = ['connected' => 'success', 'local' => 'light border', 'static' => 'primary', 'ospf' => 'info', 'bgp' => 'warning', 'dynamic' => 'secondary'];
    ob_start();
    ?>
    <?php if ($vrfs): ?>
        <h6><?= te('VRF / tablice routingu') ?></h6>
        <div class="table-responsive mb-3"><table class="table table-sm mb-0">
            <thead><tr><th>VRF</th><th>RD</th><th><?= te('Interfejsy') ?></th></tr></thead>
            <tbody>
            <?php foreach ($vrfs as $vrf): ?>
                <tr><td><strong><?= e($vrf['name']) ?></strong></td><td><?= e($vrf['rd'] ?? '') ?></td><td class="text-wrap"><?= e(implode(', ', $vrf['interfaces'] ?? [])) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
    <?php endif; ?>
    <?php if ($routes): ?>
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50">
                <thead><tr><th><?= te('Cel') ?></th><th><?= te('Brama') ?></th><th><?= te('Interfejs') ?></th><th><?= te('Typ') ?></th><th><?= te('Dystans') ?></th><th><?= te('Tablica / VRF') ?></th><th><?= te('Stan') ?></th><th><?= te('Opis') ?></th></tr></thead>
                <tbody>
                <?php foreach ($routes as $route): ?>
                    <tr class="<?= empty($route['active']) ? 'text-muted' : '' ?>">
                        <td><?= netdev_route_destination((string) $route['dst']) ?></td>
                        <td><?php foreach (array_filter(array_map('trim', explode(',', (string) $route['gateway']))) as $gw): ?><div><?= filter_var($gw, FILTER_VALIDATE_IP) ? ip_link($gw) : e($gw) ?></div><?php endforeach; ?></td>
                        <td><?= e((string) $route['interface']) ?></td>
                        <td><?= badge((string) $route['protocol'], $protoClass[$route['protocol']] ?? 'secondary') ?></td>
                        <td><?= e((string) $route['distance']) ?></td>
                        <td><?= e((string) $route['table']) ?></td>
                        <td><?= !empty($route['disabled']) ? badge(t('wyłączona'), 'light border') : (!empty($route['active']) ? badge(t('aktywna'), 'success') : badge(t('nieaktywna'), 'secondary')) ?></td>
                        <td class="text-wrap"><?= e((string) ($route['comment'] ?? '')) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php if (count($routes) >= NETDEV_MAX_ROUTES): ?><p class="text-muted small mt-2 mb-0"><?= te('Pokazano pierwsze') ?> <?= NETDEV_MAX_ROUTES ?> <?= te('tras.') ?></p><?php endif; ?>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean() . $rules;
}

function netdev_render_tunnels(array $device): string
{
    $tunnels = $device['inventory']['tunnels'] ?? [];
    if (!$tunnels) {
        return '';
    }
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th><?= te('Rodzaj') ?></th><th><?= te('Nazwa') ?></th><th><?= te('Zdalny koniec') ?></th><th><?= te('Lokalnie / sieci') ?></th><th><?= te('Stan') ?></th><th><?= te('Szczegóły') ?></th></tr></thead>
            <tbody>
            <?php foreach ($tunnels as $tunnel): ?>
                <?php $remoteIp = explode(':', explode('/', (string) $tunnel['remote'])[0])[0]; ?>
                <tr>
                    <td><?= badge((string) $tunnel['kind'], 'dark') ?></td>
                    <td><strong><?= e((string) $tunnel['name']) ?></strong></td>
                    <td><?= filter_var($remoteIp, FILTER_VALIDATE_IP) && $remoteIp === $tunnel['remote'] ? ip_link($remoteIp) : e((string) $tunnel['remote']) ?></td>
                    <td class="text-wrap"><?= e((string) $tunnel['local']) ?></td>
                    <td><?= e((string) $tunnel['status']) ?></td>
                    <td class="text-wrap"><?= e((string) $tunnel['details']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <p class="text-muted small mt-2 mb-0"><?= te('Klucze prywatne, PSK i hasła nie są zbierane.') ?></p>
    <?php
    return (string) ob_get_clean();
}

function netdev_render_bonds(array $device): string
{
    $bonds = $device['inventory']['bonds'] ?? [];
    if (!$bonds) {
        return '';
    }
    $ifaceIds = array_column($device['interfaces'], 'id', 'name');
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm mb-0">
            <thead><tr><th><?= te('Agregacja') ?></th><th><?= te('Tryb') ?></th><th><?= te('Porty składowe') ?></th><th><?= te('Stan') ?></th><th><?= te('Szczegóły') ?></th></tr></thead>
            <tbody>
            <?php foreach ($bonds as $bond): ?>
                <tr>
                    <td><?= isset($ifaceIds[$bond['name']]) ? '<a href="' . e(entity_url('network_device_interfaces', (int) $ifaceIds[$bond['name']])) . '"><code>' . e($bond['name']) . '</code></a>' : '<code>' . e($bond['name']) . '</code>' ?></td>
                    <td><?= e((string) $bond['mode']) ?></td>
                    <td><?php foreach ($bond['members'] ?? [] as $member): ?><span class="badge badge-light border font-weight-normal mr-1"><?= e($member) ?></span><?php endforeach; ?></td>
                    <td><?= netdev_status_badge($bond['status'] ?? '') ?></td>
                    <td><?= e((string) ($bond['details'] ?? '')) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

function netdev_render_services(array $device): string
{
    $services = $device['inventory']['services'] ?? [];
    if (!$services) {
        return '';
    }
    $mgmt = (string) ($device['management_ip'] ?? '');
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm mb-0">
            <thead><tr><th><?= te('Usługa') ?></th><th><?= te('Port') ?></th><th><?= te('Stan') ?></th><th><?= te('Dostęp z') ?></th><th><?= te('Link') ?></th></tr></thead>
            <tbody>
            <?php foreach ($services as $service): ?>
                <?php
                $name = strtolower((string) $service['name']);
                $port = (string) $service['port'];
                $link = '';
                if (!empty($service['enabled']) && filter_var($mgmt, FILTER_VALIDATE_IP)) {
                    if (in_array($name, ['www', 'http'], true)) {
                        $link = 'http://' . $mgmt . ($port !== '' && $port !== '80' ? ':' . $port : '');
                    } elseif (in_array($name, ['www-ssl', 'https'], true)) {
                        $link = 'https://' . $mgmt . ($port !== '' && $port !== '443' ? ':' . $port : '');
                    } elseif ($name === 'ssh') {
                        $link = 'ssh://' . $mgmt . ($port !== '' && $port !== '22' ? ':' . $port : '');
                    }
                }
                ?>
                <tr class="<?= empty($service['enabled']) ? 'text-muted' : '' ?>">
                    <td><strong><?= e((string) $service['name']) ?></strong></td>
                    <td><?= e($port) ?><?= $port !== '' ? '/' . e((string) ($service['protocol'] ?? 'tcp')) : '' ?></td>
                    <td><?= !empty($service['enabled']) ? badge(t('włączona'), 'success') : badge(t('wyłączona'), 'light border') ?></td>
                    <td class="text-wrap"><?= e((string) ($service['allowed_from'] ?? '')) ?: '<span class="text-muted small">' . te('bez ograniczeń') . '</span>' ?></td>
                    <td><?= $link !== '' ? '<a href="' . e($link) . '" target="_blank" rel="noopener noreferrer">' . e($link) . '</a>' : '' ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

function netdev_render_config(array $device): string
{
    $dump = (string) ($device['config_dump'] ?? '');
    $deviceId = (int) ($device['id'] ?? 0);
    $versions = [];
    try {
        $stmt = db()->prepare('SELECT id, created_at, seen_at, added, removed, level, changed_by, diff IS NOT NULL AS changed FROM netsec_configs WHERE network_device_id = ? ORDER BY id DESC');
        $stmt->execute([$deviceId]);
        $versions = $stmt->fetchAll();
    } catch (Throwable $e) {
        // historia jeszcze niedostępna (migracja)
    }
    if (trim($dump) === '' && !$versions) {
        return '';
    }
    layout_add_script('assets/config-diff.js?v=4');
    $i18n = [
        'version' => t('Wersja'), 'from' => t('od'), 'to' => t('do'), 'now' => t('obecna'), 'close' => t('Zamknij'),
        'loading' => t('Wczytywanie…'), 'error' => t('Nie udało się wczytać wersji.'), 'flat' => t('Wersja zapisana przed wersją 2.5.10 - tylko postać do porównań (ścieżka › ustawienie), bez oryginalnego układu.'),
        'same' => t('Konfiguracje są identyczne.'), 'added' => t('dodane'), 'removed' => t('usunięte'), 'changed' => t('zmienione'),
        'unchanged' => t('{n} niezmienionych linii'), 'showAll' => t('pokaż niezmienione linie'), 'lines' => t('linii'), 'tooBig' => t('Za dużo różnic do dokładnego dopasowania - pokazano przybliżenie.'),
    ];
    ob_start();
    ?>
    <div class="nd-config" data-i18n="<?= e(json_encode($i18n, JSON_UNESCAPED_UNICODE)) ?>">
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-2">
        <div class="text-muted small">
            <?php if (trim($dump) !== ''): ?><i class="far fa-clock mr-1"></i><?= te('Zrzut konfiguracji z:') ?> <strong><?= e((string) $device['config_dump_at']) ?></strong> · <?= e(format_bytes_short(strlen($dump)) ?: strlen($dump) . ' B') ?> · <?= substr_count($dump, "\n") + 1 ?> <?= te('linii') ?><?php endif; ?>
            <div><?= te('Hasła i klucze są zasłonięte, zanim portal zapisze konfigurację.') ?></div>
        </div>
        <?php if (count($versions) > 1): ?>
        <div class="text-right">
            <button type="button" class="btn btn-sm btn-secondary js-cfg-compare" disabled title="<?= te('Zaznacz w historii dokładnie dwie wersje') ?>"><i class="fas fa-columns mr-1"></i><?= te('Porównaj') ?></button>
            <div class="small text-muted mt-1 js-cfg-hint"><?= te('Zaznacz w historii dokładnie dwie wersje') ?></div>
        </div>
        <?php endif; ?>
    </div>
    <div class="js-cfg-view mb-3" hidden></div>
    <?php if (trim($dump) !== ''): ?>
    <pre class="code-box mb-0" style="max-height: 640px; overflow: auto; white-space: pre; font-size: .8rem"><?= e($dump) ?></pre>
    <?php endif; ?>
    <?php if ($versions): ?>
    <h6 class="mt-4"><i class="fas fa-history mr-1"></i><?= te('Historia konfiguracji') ?> <small class="text-muted">(<?= te('ostatnie {n} wersji, nowa wersja powstaje tylko przy zmianie', ['n' => NETSEC_KEEP_CONFIGS]) ?>)</small></h6>
    <div class="table-responsive">
    <table class="table table-sm table-hover mb-0 nd-cfg-history">
        <thead><tr><th style="width: 32px"></th><th><?= te('Wersja') ?></th><th><?= te('Od') ?></th><th><?= te('Do') ?></th><th><?= te('Zmiana') ?></th><th></th></tr></thead>
        <tbody>
        <?php $newer = null; foreach ($versions as $v): ?>
            <tr>
                <td><input type="checkbox" class="js-cfg-pick" value="<?= (int) $v['id'] ?>" aria-label="<?= te('Wersja') ?> #<?= (int) $v['id'] ?>"></td>
                <td><code>#<?= (int) $v['id'] ?></code></td>
                <td class="text-nowrap"><?= e(substr((string) $v['created_at'], 0, 16)) ?></td>
                <td class="text-nowrap"><?= $newer === null ? badge(t('obecna'), 'success') . ' <small class="text-muted">' . te('sprawdzona') . ' ' . e(substr((string) $v['seen_at'], 0, 16)) . '</small>' : e(substr((string) $newer, 0, 16)) ?></td>
                <td class="small"><?php if ($v['changed']): ?><?= siem_level_badge((string) $v['level']) ?> <span class="text-success">+<?= (int) $v['added'] ?></span> <span class="text-danger">−<?= (int) $v['removed'] ?></span><?= $v['changed_by'] ? ' · ' . e((string) $v['changed_by']) : '' ?><?php else: ?><span class="text-muted"><?= te('pierwsza zapisana') ?></span><?php endif; ?></td>
                <td class="text-right"><button type="button" class="btn btn-xs btn-default js-cfg-show" data-id="<?= (int) $v['id'] ?>"><i class="fas fa-eye mr-1"></i><?= te('Pokaż') ?></button></td>
            </tr>
        <?php $newer = $v['created_at']; endforeach; ?>
        </tbody>
    </table>
    </div>
    <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Wykrywanie urządzeń po MAC / IP ====================== */

/** Znane elementy ewidencji: [mac => element], [ip => element]. Element = [type, id, label, via]. */
function netdev_known_endpoints(): array
{
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $pdo = db();
    $byMac = [];
    $byIp = [];
    $allByIp = [];
    $put = function (?string $mac, ?string $ip, string $type, int $id, ?string $label, string $via) use (&$byMac, &$byIp, &$allByIp) {
        $element = ['type' => $type, 'id' => $id, 'label' => (string) $label, 'via' => $via];
        $mac = netdev_mac($mac);
        if ($mac !== '' && !isset($byMac[$mac])) {
            $byMac[$mac] = $element;
        }
        $ip = trim(explode('/', (string) $ip)[0]);
        if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) {
            $allByIp[$ip][$type . ':' . $id] ??= $element;   // ten sam adres może być w kilku sieciach
            $byIp[$ip] ??= $element;
        }
    };

    foreach ($pdo->query('SELECT vmn.mac_address, vmn.ip_address, vmn.interface_name, vm.id, vm.name FROM virtual_machine_networks vmn JOIN virtual_machines vm ON vm.id = vmn.virtual_machine_id') as $r) {
        $put($r['mac_address'], $r['ip_address'], 'virtual_machines', (int) $r['id'], $r['name'], (string) $r['interface_name']);
    }
    foreach ($pdo->query('SELECT id, name, ip_address, stats_json FROM virtual_machines') as $r) {
        $put(null, $r['ip_address'], 'virtual_machines', (int) $r['id'], $r['name'], '');
        if (!empty($r['stats_json'])) {
            foreach ((json_decode((string) $r['stats_json'], true)['nics'] ?? []) as $nic) {
                $put($nic['mac'] ?? '', $nic['ip'] ?? '', 'virtual_machines', (int) $r['id'], $r['name'], (string) ($nic['network'] ?? ($nic['name'] ?? '')));
            }
        }
    }
    foreach ($pdo->query('SELECT psn.mac_address, psn.ip_address, psn.interface_name, ps.id, ps.hostname FROM physical_server_networks psn JOIN physical_servers ps ON ps.id = psn.physical_server_id') as $r) {
        $put($r['mac_address'], $r['ip_address'], 'physical_servers', (int) $r['id'], $r['hostname'], (string) $r['interface_name']);
    }
    foreach ($pdo->query('SELECT id, hostname, management_ip FROM physical_servers') as $r) {
        $put(null, $r['management_ip'], 'physical_servers', (int) $r['id'], $r['hostname'], t('IP zarządzania'));
    }
    foreach ($pdo->query('SELECT id, name, management_ip, inventory_json FROM hypervisors') as $r) {
        $put(null, $r['management_ip'], 'hypervisors', (int) $r['id'], $r['name'], t('IP zarządzania'));
        $inv = !empty($r['inventory_json']) ? (json_decode((string) $r['inventory_json'], true) ?: []) : [];
        foreach (array_merge($inv['pnics'] ?? [], $inv['vmkernel'] ?? []) as $nic) {
            $put($nic['mac'] ?? '', $nic['ip'] ?? '', 'hypervisors', (int) $r['id'], $r['name'], (string) ($nic['name'] ?? ''));
        }
    }
    foreach ($pdo->query('SELECT ndi.mac_address, ndi.ip_address, ndi.name AS iface, nd.id, nd.name FROM network_device_interfaces ndi JOIN network_devices nd ON nd.id = ndi.network_device_id') as $r) {
        $put($r['mac_address'], $r['ip_address'], 'network_devices', (int) $r['id'], $r['name'], (string) $r['iface']);
    }
    foreach ($pdo->query('SELECT id, name, management_ip FROM network_devices') as $r) {
        $put(null, $r['management_ip'], 'network_devices', (int) $r['id'], $r['name'], t('IP zarządzania'));
    }
    return $cache = ['mac' => $byMac, 'ip' => $byIp, 'ips' => $allByIp];
}

/**
 * Łączy ARP + DHCP + tablicę MAC w jedną listę hostów widzianych przez urządzenie.
 * Zwraca: [mac, ips[], hostname, ports[], vlans[], sources[], element|null]
 */
function netdev_neighbor_rows(array $device): array
{
    $inv = $device['inventory'];
    $ownMacs = [];
    foreach ($device['interfaces'] as $iface) {
        $mac = netdev_mac($iface['mac_address']);
        if ($mac !== '') {
            $ownMacs[$mac] = true;
        }
    }
    $rows = [];
    $merge = function (string $mac, string $ip, string $source, array $data = []) use (&$rows, $ownMacs) {
        $mac = netdev_mac($mac);
        if ($mac !== '' && (isset($ownMacs[$mac]) || $mac === 'ff:ff:ff:ff:ff:ff' || str_starts_with($mac, '01:00:5e') || str_starts_with($mac, '33:33'))) {
            return;
        }
        $key = $mac !== '' ? $mac : 'ip:' . $ip;
        if ($key === 'ip:') {
            return;
        }
        $rows[$key] ??= ['mac' => $mac, 'ips' => [], 'hostname' => '', 'hostname_source' => '', 'names' => [], 'ports' => [], 'vlans' => [], 'sources' => [], 'extra' => []];
        if ($ip !== '' && !in_array($ip, $rows[$key]['ips'], true)) {
            $rows[$key]['ips'][] = $ip;
        }
        if (!in_array($source, $rows[$key]['sources'], true)) {
            $rows[$key]['sources'][] = $source;
        }
        if (!empty($data['hostname']) && $rows[$key]['hostname'] === '') {
            $rows[$key]['hostname'] = (string) $data['hostname'];
            $rows[$key]['hostname_source'] = $source;
        }
        if (!empty($data['port']) && !in_array($data['port'], $rows[$key]['ports'], true)) {
            $rows[$key]['ports'][] = (string) $data['port'];
        }
        if (!empty($data['vlan']) && !in_array((string) $data['vlan'], $rows[$key]['vlans'], true)) {
            $rows[$key]['vlans'][] = (string) $data['vlan'];
        }
        if (!empty($data['extra'])) {
            $rows[$key]['extra'][] = (string) $data['extra'];
        }
    };

    foreach ($inv['neighbors'] ?? [] as $n) {
        $source = strtoupper((string) ($n['source'] ?? 'arp'));
        $merge((string) ($n['mac'] ?? ''), (string) ($n['ip'] ?? ''), $source === 'NEIGHBOR' ? 'LLDP/MNDP' : $source, [
            'port' => $n['interface'] ?? '',
            'hostname' => $n['device'] ?? '',
            'extra' => trim(((string) ($n['platform'] ?? '')) . (!empty($n['remote_port']) ? ' port ' . $n['remote_port'] : '')),
        ]);
    }
    foreach ($inv['dhcp_leases'] ?? [] as $lease) {
        $merge((string) ($lease['mac'] ?? ''), (string) ($lease['ip'] ?? ''), 'DHCP', ['hostname' => $lease['hostname'] ?? '', 'extra' => trim(((string) ($lease['status'] ?? '')) . (!empty($lease['comment']) ? ' · ' . $lease['comment'] : ''))]);
    }
    foreach ($inv['mac_table'] ?? [] as $entry) {
        $merge((string) ($entry['mac'] ?? ''), '', 'MAC', ['port' => $entry['port'] ?? '', 'vlan' => $entry['vlan'] ?? '']);
    }

    // Nazwy z pozostałych źródeł routera (DNS statyczny, opisy wpisów DHCP/ARP, MNDP/LLDP): po MAC albo po IP
    $ipToKey = [];
    foreach ($rows as $key => $row) {
        foreach ($row['ips'] as $ip) {
            $ipToKey[$ip] ??= $key;
        }
    }
    foreach ($inv['host_names'] ?? [] as $n) {
        $name = trim((string) ($n['name'] ?? ''));
        $mac = netdev_mac($n['mac'] ?? '');
        $ip = (string) ($n['ip'] ?? '');
        $key = ($mac !== '' && isset($rows[$mac])) ? $mac : ($ipToKey[$ip] ?? null);
        if ($name === '' || $key === null) {
            continue;
        }
        $source = (string) ($n['source'] ?? '');
        $rows[$key]['names'][$source . '|' . $name] = ['name' => $name, 'source' => $source];
        if ($rows[$key]['hostname'] === '' && !str_starts_with($source, 'opis')) {
            $rows[$key]['hostname'] = $name;
            $rows[$key]['hostname_source'] = $source;
        }
    }

    $known = netdev_known_endpoints();
    $nets = host_net_of_device((int) $device['id']);
    foreach ($rows as &$row) {
        $row['element'] = $row['mac'] !== '' ? ($known['mac'][$row['mac']] ?? null) : null;
        if (!$row['element']) {
            foreach ($row['ips'] as $ip) {
                if ($row['element'] = host_net_element_for_ip((string) $ip, (string) end($nets))) {
                    break;
                }
            }
        }
        // Wynik skanu otoczenia (ping, zgadnięty system) dla pierwszego adresu, który go ma
        $row['discovered'] = null;
        if (function_exists('discovery_host_for_ip')) {
            foreach ($row['ips'] as $ip) {
                if ($host = discovery_host_for_ip((string) $ip, $nets, (string) $row['mac'])) {
                    $row['discovered'] = $host;
                    break;
                }
            }
        }
        // To samo urządzenie widziane po własnym adresie zarządzania nie jest "sąsiadem".
        if ($row['element'] && $row['element']['type'] === 'network_devices' && (int) $row['element']['id'] === (int) $device['id']) {
            $row['self'] = true;
        }
    }
    unset($row);
    $rows = array_values(array_filter($rows, fn ($r) => empty($r['self'])));
    usort($rows, function ($a, $b) {
        $ka = isset($a['ips'][0]) ? sprintf('%010u', ip2long($a['ips'][0]) ?: 0) : 'z' . $a['mac'];
        $kb = isset($b['ips'][0]) ? sprintf('%010u', ip2long($b['ips'][0]) ?: 0) : 'z' . $b['mac'];
        return strcmp($ka, $kb);
    });
    return $rows;
}

function netdev_render_neighbor_table(array $rows, array $ifaceIds, ?string $onlyPort = null): string
{
    $types = sysmon_entity_types();
    $kinds = function_exists('discovery_kinds') ? discovery_kinds() : [];
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50">
            <thead><tr><th><?= te('Adres IP') ?></th><th><?= te('Nazwa hosta') ?></th><th><?= te('Odpowiada') ?></th><th><?= te('System / rodzaj') ?></th><th>MAC</th><th><?= te('Port') ?></th><th>VLAN</th><th><?= te('Element w ewidencji') ?></th><th><?= te('Źródło') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <?php
                $host = $row['discovered'] ?? null;
                $otherNames = [];
                foreach ($row['names'] ?? [] as $n) {
                    if ($n['name'] !== $row['hostname']) {
                        $otherNames[] = $n['name'] . ' (' . td((string) $n['source']) . ')';
                    }
                }
                ?>
                <tr>
                    <td><?php foreach ($row['ips'] as $ip): ?><div><?= ip_link($ip, false) ?></div><?php endforeach; ?></td>
                    <td class="text-wrap">
                        <?php if ($row['hostname'] !== ''): ?><strong><?= e($row['hostname']) ?></strong> <span class="badge badge-light border font-weight-normal"><?= e(td($row['hostname_source'] ?: 'DHCP')) ?></span><?php else: ?><span class="text-muted"><?= te('brak nazwy') ?></span><?php endif; ?>
                        <?php if ($otherNames): ?><br><span class="small"><?= e(implode(' · ', $otherNames)) ?></span><?php endif; ?>
                        <?php if ($row['extra']): ?><br><span class="text-muted small"><?= e(implode(' · ', array_unique(array_filter($row['extra'])))) ?></span><?php endif; ?>
                    </td>
                    <td class="text-nowrap"><?= function_exists('discovery_ping_badge') ? discovery_ping_badge($host) : '' ?></td>
                    <td class="text-wrap">
                        <?php if ($host && ($host['os_guess'] || $host['device_kind'])): ?>
                            <?= e(trim(($kinds[$host['device_kind']] ?? (string) $host['device_kind']) . ($host['os_guess'] && $host['os_guess'] !== ($kinds[$host['device_kind']] ?? '') ? ' · ' . td($host['os_guess']) : ''), ' ·')) ?>
                            <?= discovery_confidence_badge($host) ?>
                        <?php endif; ?>
                        <?php if ($host): ?><a class="small ml-1" href="index.php?page=discovery&host=<?= (int) $host['id'] ?>#host-form" title="<?= te('Szczegóły, porty, potwierdzenie') ?>"><i class="fas fa-search-plus"></i></a><?php endif; ?>
                    </td>
                    <td><code><?= e($row['mac']) ?></code><?= $host && $host['vendor'] ? '<br><span class="text-muted small">' . e(td($host['vendor'])) . '</span>' : '' ?></td>
                    <td>
                        <?php foreach ($row['ports'] as $port): ?>
                            <?php if ($onlyPort !== null && $port !== $onlyPort) { continue; } ?>
                            <?= isset($ifaceIds[$port]) ? '<a href="' . e(entity_url('network_device_interfaces', (int) $ifaceIds[$port])) . '"><code>' . e($port) . '</code></a>' : '<code>' . e($port) . '</code>' ?>
                        <?php endforeach; ?>
                    </td>
                    <td><?php foreach ($row['vlans'] as $vlan): ?><?= vlan_link_by_tag($vlan, 'VLAN ' . $vlan) ?> <?php endforeach; ?></td>
                    <td>
                        <?php if ($row['element']): ?>
                            <?= entity_link($row['element']['type'], (int) $row['element']['id'], $row['element']['label']) ?>
                            <span class="text-muted small"><?= e($types[$row['element']['type']][1] ?? '') ?><?= $row['element']['via'] !== '' ? ' · ' . e($row['element']['via']) : '' ?></span>
                        <?php elseif ($host && $host['entity_type'] && $host['entity_id']): ?>
                            <?= entity_link($host['entity_type'], (int) $host['entity_id']) ?>
                        <?php elseif ($host && $host['status'] === 'ignored'): ?>
                            <span class="badge badge-light border"><?= te('zignorowany') ?></span>
                        <?php else: ?>
                            <span class="badge badge-light border"><?= te('nieznane') ?></span>
                            <?php if ($host): ?><a class="small" href="index.php?page=discovery&host=<?= (int) $host['id'] ?>#host-form"><?= te('opisz') ?></a><?php endif; ?>
                        <?php endif; ?>
                    </td>
                    <td class="text-muted small"><?= e(implode(', ', $row['sources'])) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

function netdev_render_neighbors(array $device, array $rows): string
{
    if (!$rows) {
        return '';
    }
    $knownCount = count(array_filter($rows, fn ($r) => $r['element']));
    $ifaceIds = array_column($device['interfaces'], 'id', 'name');
    ob_start();
    ?>
    <div class="row">
        <?= render_stat_tile(t('Wykryte hosty'), (string) count($rows), t('ARP + DHCP + tablica MAC + sąsiedzi'), 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Rozpoznane'), $knownCount . ' <small class="text-muted">/ ' . count($rows) . '</small>', t('dopasowane po MAC albo IP do ewidencji'), 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Nieznane'), (string) (count($rows) - $knownCount), t('brak w ewidencji - do opisania'), 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Odpowiada na ping'), (string) count(array_filter($rows, fn ($r) => !empty($r['discovered']) && (int) $r['discovered']['last_ping_ok'] === 1)), t('sprawdzane z tego urządzenia przy każdym skanie'), 'col-lg-3 col-sm-6') ?>
    </div>
    <p class="small text-muted"><i class="fas fa-info-circle mr-1"></i><?= te('Nazwy pochodzą z dzierżaw DHCP, statycznych wpisów DNS, opisów w routerze i protokołów sąsiedztwa. System i rodzaj to wynik skanu otoczenia') ?> - <a href="index.php?page=discovery"><?= te('lista wykrytych hostów') ?></a> <?= te('pozwala go potwierdzić albo utworzyć element w ewidencji.') ?></p>
    <?= netdev_render_neighbor_table($rows, $ifaceIds) ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Widok: szczegóły interfejsu ====================== */

function netdev_interface_detail(int $interfaceId): string
{
    $stmt = db()->prepare('SELECT * FROM network_device_interfaces WHERE id = ?');
    $stmt->execute([$interfaceId]);
    $iface = $stmt->fetch();
    if (!$iface) {
        return '';
    }
    $device = netdev_context((int) $iface['network_device_id']);
    if (!$device) {
        return '';
    }
    $deviceId = (int) $device['id'];
    $name = (string) $iface['name'];
    $vlans = netdev_interface_vlans($deviceId);
    $ifaceIds = array_column($device['interfaces'], 'id', 'name');

    $onPort = array_values(array_filter(netdev_neighbor_rows($device), fn ($row) => in_array($name, $row['ports'], true)));
    $bondOf = null;
    $bondMembers = [];
    foreach ($device['inventory']['bonds'] ?? [] as $bond) {
        $members = array_map(fn ($m) => preg_replace('/\s+\(\w\)$/', '', (string) $m), $bond['members'] ?? []);
        if ($bond['name'] === $name) {
            $bondMembers = $members;
        } elseif (in_array($name, $members, true)) {
            $bondOf = $bond['name'];
        }
    }
    $chart = render_metric_chart(t('Ruch na interfejsie (Mb/s)'), 'network_device', $deviceId, [netdev_iface_metric('rx', $name) => t('odbiór (rx)'), netdev_iface_metric('tx', $name) => t('wysyłanie (tx)')], 'Mb/s', null);

    ob_start();
    ?>
    <div id="interface-detail">
    <div class="row">
        <?= render_stat_tile(t('Odbiór (rx)'), e(netdev_rate_label($iface['rx_bps'])) ?: '<span class="text-muted">' . te('brak danych') . '</span>', $iface['rx_bytes'] !== null ? t('licznik') . ': ' . format_bytes_short($iface['rx_bytes']) : '', 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Wysyłanie (tx)'), e(netdev_rate_label($iface['tx_bps'])) ?: '<span class="text-muted">' . te('brak danych') . '</span>', $iface['tx_bytes'] !== null ? t('licznik') . ': ' . format_bytes_short($iface['tx_bytes']) : '', 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Status'), netdev_status_badge($iface['status'] ?? '') ?: '<span class="text-muted">-</span>', netdev_mode_label((string) $iface['mode']), 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Hosty na porcie'), (string) count($onPort), t('z tablicy MAC / ARP urządzenia'), 'col-lg-3 col-sm-6') ?>
    </div>
    <div class="row">
        <div class="col-lg-5 mb-3">
            <?= render_facts([
                t('Urządzenie') => entity_link('network_devices', $deviceId, $device['name'], 'tab-nd-interfaces'),
                t('Interfejs') => '<code>' . e($name) . '</code>' . (!empty($iface['iface_type']) ? ' <span class="text-muted">' . e($iface['iface_type']) . '</span>' : ''),
                t('Opis') => e((string) ($iface['description'] ?? '')),
                t('Tryb') => e(netdev_mode_label((string) $iface['mode'])),
                'VLANy' => netdev_render_iface_vlans($iface, $vlans),
                t('Dozwolone na trunku') => $iface['mode'] === 'trunk' ? e((string) $iface['allowed_vlans']) : '',
                t('Adres IP') => ip_link($iface['ip_address']),
                'MAC' => e((string) $iface['mac_address']),
                t('Agregacja') => $bondOf ? te('port składowy') . ' <a href="' . e(entity_url('network_device_interfaces', (int) ($ifaceIds[$bondOf] ?? 0))) . '"><code>' . e($bondOf) . '</code></a>' : ($bondMembers ? t('składa się z') . ': ' . e(implode(', ', $bondMembers)) : ''),
                t('Ostatnio widziany') => e((string) ($iface['last_seen_at'] ?? '')),
            ]) ?>
        </div>
        <div class="col-lg-7">
            <?php if ($chart !== ''): ?>
                <?= render_range_filter('interface-detail') ?>
                <?= $chart ?>
            <?php else: ?>
                <div class="text-muted small border rounded p-3"><?= te('Brak historii ruchu. Wykres rx/tx pojawi się po dwóch kolejnych skanach urządzenia, które udostępnia liczniki interfejsów.') ?></div>
            <?php endif; ?>
        </div>
    </div>
    <?php if ($onPort): ?>
        <h6 class="mt-2"><?= te('Urządzenia widziane na tym porcie') ?></h6>
        <?= netdev_render_neighbor_table($onPort, $ifaceIds, $name) ?>
    <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}
