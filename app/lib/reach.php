<?php

/**
 * Droga między urządzeniami: jak dojść z A do B po adresacji, VLAN-ach i routingu.
 *
 * Model powstaje z tego, co już jest w bazie: adresy interfejsów i hostów, sieci (CIDR), VLAN-y,
 * tablice routingu zebrane ze skanów urządzeń sieciowych, tunele punkt-punkt oraz ręczne reguły
 * "dostęp między sieciami" (network_access_rules). Niczego nie skanuje i z niczym się nie łączy.
 */

const REACH_MAX_TRANSIT = 5;      // najwyżej tyle urządzeń pośrednich na drodze
const REACH_MAX_PATHS = 400;      // bezpiecznik przy przeszukiwaniu
const REACH_SHOW_PATHS = 8;       // tyle dróg pokazujemy

function migrate_reach(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS network_access_rules (
        id INT AUTO_INCREMENT PRIMARY KEY,
        device_type VARCHAR(40) NOT NULL,
        device_id INT NOT NULL,
        from_network_id INT NULL,
        to_network_id INT NULL,
        direction ENUM('one_way','both') NOT NULL DEFAULT 'one_way',
        action ENUM('allow','deny') NOT NULL DEFAULT 'allow',
        protocol VARCHAR(40) NULL,
        port VARCHAR(60) NULL,
        notes VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        KEY idx_rule_device (device_type, device_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/* ====================== Adresy ====================== */

/** Adres IPv4 jako liczba (bez maski i dopisku "%interfejs"); null, gdy to nie jest adres IPv4. */
function reach_ip(string $value): ?int
{
    $value = trim($value);
    foreach (['%', '/'] as $cut) {
        if (($pos = strpos($value, $cut)) !== false) {
            $value = substr($value, 0, $pos);
        }
    }
    if (!filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return null;
    }
    $long = ip2long($value);
    return $long === false ? null : $long;
}

function reach_mask(int $len): int
{
    return $len <= 0 ? 0 : ((0xFFFFFFFF << (32 - $len)) & 0xFFFFFFFF);
}

/** "a.b.c.d/len" → ['net' => int, 'len' => int, 'key' => 'adres-sieci/len']; null, gdy zapis jest nieprawidłowy. */
function reach_cidr(string $value): ?array
{
    if (!preg_match('~^\s*(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\s*$~', $value, $m) || (int) $m[2] > 32) {
        return null;
    }
    $ip = reach_ip($m[1]);
    if ($ip === null) {
        return null;
    }
    $len = (int) $m[2];
    $net = $ip & reach_mask($len);
    return ['net' => $net, 'len' => $len, 'key' => long2ip($net) . '/' . $len];
}

function reach_contains(int $net, int $len, int $ip): bool
{
    return ($ip & reach_mask($len)) === $net;
}

/** Sieci, które niczego nie łączą: trasa domyślna, pętla zwrotna, adresy samoprzydzielone. */
function reach_ignored_subnet(array $cidr): bool
{
    return $cidr['len'] === 0 || reach_contains(ip2long('127.0.0.0'), 8, $cidr['net']) || reach_contains(ip2long('169.254.0.0'), 16, $cidr['net']);
}

/* ====================== Model sieci ====================== */

function reach_node_types(): array
{
    return [
        'network_devices' => [t('Urządzenie sieciowe'), 'fas fa-network-wired', 'netdev'],
        'virtual_machines' => [t('Maszyna wirtualna'), 'fas fa-desktop', 'vm'],
        'physical_servers' => [t('Serwer fizyczny'), 'fas fa-server', 'server'],
        'hypervisors' => [t('Wirtualizator'), 'fas fa-layer-group', 'hv'],
        'discovered_hosts' => [t('Wykryty host'), 'fas fa-satellite-dish', 'free'],
        'ip' => [t('Adres IP'), 'fas fa-map-marker-alt', 'free'],
    ];
}

function reach_node_url(array $node): ?string
{
    return match ($node['type']) {
        'ip' => null,
        'discovered_hosts' => 'index.php?page=discovery&status=all&host=' . (int) $node['id'] . '#host-form',
        default => entity_url($node['type'], (int) $node['id']),
    };
}

/**
 * Buduje model: węzły (urządzenia z adresami), łącza (podsieci i tunele punkt-punkt), właścicieli adresów.
 *
 *   nodes[klucz]  = ['key','type','id','name','router' => bool, 'addrs' => [['ip','ipn','link','iface']], 'routes' => array|null, 'p2p' => [iface => ip], 'vlans' => [tag => [opis...]]]
 *   links[klucz]  = ['key','kind' => 'subnet'|'p2p','cidr','net','len','network_id','name','vlan_tag','vlan_name','gateway','members' => [klucz węzła => [adresy]]]
 *   owners[ipn]   = klucz węzła
 */
function reach_model(bool $refresh = false): array
{
    static $model = null;
    if ($model !== null && !$refresh) {
        return $model;
    }
    $pdo = db();
    $nodes = [];
    $links = [];
    $raw = [];      // [klucz węzła, zapis adresu, interfejs, id sieci z bazy]

    $vlans = [];
    foreach ($pdo->query('SELECT id, vlan_tag, name FROM vlans') as $row) {
        $vlans[(int) $row['id']] = ['tag' => (int) $row['vlan_tag'], 'name' => (string) $row['name']];
    }
    $networkCidr = [];
    foreach ($pdo->query('SELECT id, name, cidr, gateway, vlan_id FROM networks ORDER BY (vlan_id IS NULL), id') as $row) {
        $cidr = reach_cidr((string) $row['cidr']);
        if (!$cidr || reach_ignored_subnet($cidr)) {
            continue;
        }
        $networkCidr[(int) $row['id']] = $cidr['key'];
        $vlan = $vlans[(int) $row['vlan_id']] ?? null;
        $links[$cidr['key']] ??= [
            'key' => $cidr['key'], 'kind' => 'subnet', 'cidr' => $cidr['key'], 'net' => $cidr['net'], 'len' => $cidr['len'],
            'network_id' => (int) $row['id'], 'name' => (string) $row['name'], 'vlan_tag' => $vlan['tag'] ?? null, 'vlan_name' => $vlan['name'] ?? '',
            'gateway' => trim((string) $row['gateway']), 'members' => [],
        ];
    }

    $add = function (string $type, int $id, string $name, bool $router = false) use (&$nodes): string {
        $key = $type . ':' . $id;
        $nodes[$key] ??= ['key' => $key, 'type' => $type, 'id' => $id, 'name' => $name !== '' ? $name : '#' . $id, 'router' => $router, 'addrs' => [], 'routes' => null, 'p2p' => [], 'vlans' => []];
        return $key;
    };
    $split = fn (?string $value): array => array_filter(array_map('trim', preg_split('/[\s,;]+/', (string) $value) ?: []));

    // Urządzenia sieciowe: interfejsy, adres zarządzania, tablica routingu, tunele punkt-punkt.
    foreach ($pdo->query('SELECT id, name, type, management_ip, inventory_json FROM network_devices') as $row) {
        $key = $add('network_devices', (int) $row['id'], (string) $row['name'], in_array($row['type'], ['router', 'firewall'], true));
        foreach ($split($row['management_ip']) as $ip) {
            $raw[] = [$key, $ip, t('zarządzanie'), null];
        }
        $inv = json_decode((string) $row['inventory_json'], true);
        if (is_array($inv) && array_key_exists('routes', $inv)) {
            $routes = [];
            foreach ((array) $inv['routes'] as $route) {
                $dst = reach_cidr((string) ($route['dst'] ?? ''));
                if (!$dst || empty($route['active']) || !empty($route['disabled'])) {
                    continue;
                }
                $routes[] = ['net' => $dst['net'], 'len' => $dst['len'], 'dst' => $dst['key'], 'gateway' => (string) ($route['gateway'] ?? ''), 'interface' => (string) ($route['interface'] ?? ''),
                    'distance' => (int) ($route['distance'] ?? 0), 'table' => (string) ($route['table'] ?? 'main'), 'comment' => (string) ($route['comment'] ?? ''), 'protocol' => (string) ($route['protocol'] ?? '')];
                // "192.0.2.1%l2tp-out1": druga strona tunelu punkt-punkt wynika z samej trasy.
                if (preg_match('/^(\d+\.\d+\.\d+\.\d+)%(.+)$/', (string) ($route['interface'] ?? ''), $m)) {
                    $nodes[$key]['p2p_hint'][$m[2]] = $m[1];
                }
            }
            $nodes[$key]['routes'] = $routes;
        }
        foreach ((array) ($inv['p2p'] ?? []) as $iface => $peer) {
            $nodes[$key]['p2p'][(string) $iface] = (string) $peer;
        }
    }
    foreach ($pdo->query("SELECT network_device_id, network_id, name, ip_address FROM network_device_interfaces WHERE ip_address IS NOT NULL AND ip_address <> ''") as $row) {
        foreach ($split($row['ip_address']) as $ip) {
            $raw[] = ['network_devices:' . (int) $row['network_device_id'], $ip, (string) $row['name'], (int) $row['network_id'] ?: null];
        }
    }
    // Maszyny wirtualne, serwery, wirtualizatory.
    foreach ($pdo->query('SELECT id, name, ip_address FROM virtual_machines') as $row) {
        $key = $add('virtual_machines', (int) $row['id'], (string) $row['name']);
        foreach ($split($row['ip_address']) as $ip) {
            $raw[] = [$key, $ip, '', null];
        }
    }
    foreach ($pdo->query("SELECT virtual_machine_id, network_id, interface_name, ip_address FROM virtual_machine_networks WHERE ip_address IS NOT NULL AND ip_address <> ''") as $row) {
        foreach ($split($row['ip_address']) as $ip) {
            $raw[] = ['virtual_machines:' . (int) $row['virtual_machine_id'], $ip, (string) $row['interface_name'], (int) $row['network_id'] ?: null];
        }
    }
    foreach ($pdo->query('SELECT id, hostname, management_ip FROM physical_servers') as $row) {
        $key = $add('physical_servers', (int) $row['id'], (string) $row['hostname']);
        foreach ($split($row['management_ip']) as $ip) {
            $raw[] = [$key, $ip, t('zarządzanie'), null];
        }
    }
    foreach ($pdo->query("SELECT physical_server_id, network_id, interface_name, ip_address FROM physical_server_networks WHERE ip_address IS NOT NULL AND ip_address <> ''") as $row) {
        foreach ($split($row['ip_address']) as $ip) {
            $raw[] = ['physical_servers:' . (int) $row['physical_server_id'], $ip, (string) $row['interface_name'], (int) $row['network_id'] ?: null];
        }
    }
    foreach ($pdo->query('SELECT id, name, management_ip FROM hypervisors') as $row) {
        $key = $add('hypervisors', (int) $row['id'], (string) $row['name']);
        foreach ($split($row['management_ip']) as $ip) {
            $raw[] = [$key, $ip, t('zarządzanie'), null];
        }
    }
    // Wykryte hosty, które nie są jeszcze elementem ewidencji (dołączone mają swój element powyżej).
    foreach ($pdo->query("SELECT id, ip, hostname, description FROM discovered_hosts h WHERE status <> 'ignored' AND entity_type IS NULL
        AND (net = '' OR NOT EXISTS (SELECT 1 FROM discovered_hosts o WHERE o.ip = h.ip AND o.id <> h.id))") as $row) {
        $name = trim((string) $row['hostname']) !== '' ? (string) $row['hostname'] : (trim((string) $row['description']) !== '' ? (string) $row['description'] : (string) $row['ip']);
        $raw[] = [$add('discovered_hosts', (int) $row['id'], $name), (string) $row['ip'], '', null];
    }
    // Członkostwo w VLAN-ach (porty, tryby) i adresy zapisane przy VLAN-ie.
    $memberTables = ['network_device' => 'network_devices', 'physical_server' => 'physical_servers', 'hypervisor' => 'hypervisors', 'virtual_machine' => 'virtual_machines'];
    foreach ($pdo->query('SELECT vlan_id, member_type, member_id, interface_name, mode, ip_address FROM vlan_members') as $row) {
        $key = ($memberTables[$row['member_type']] ?? '') . ':' . (int) $row['member_id'];
        $vlan = $vlans[(int) $row['vlan_id']] ?? null;
        if (!isset($nodes[$key]) || !$vlan) {
            continue;
        }
        $nodes[$key]['vlans'][$vlan['tag']][] = trim((string) $row['interface_name'] . ' (' . (string) $row['mode'] . ')');
        foreach ($split($row['ip_address']) as $ip) {
            $raw[] = [$key, $ip, (string) $row['interface_name'], null];
        }
    }
    foreach ($pdo->query('SELECT id, vlan_id FROM virtual_machines WHERE vlan_id IS NOT NULL') as $row) {
        $vlan = $vlans[(int) $row['vlan_id']] ?? null;
        if ($vlan) {
            $nodes['virtual_machines:' . (int) $row['id']]['vlans'][$vlan['tag']][] = t('sieć maszyny');
        }
    }

    // Podsieci wynikające z adresów zapisanych z maską (interfejsy urządzeń), których nie ma w tabeli sieci.
    foreach ($raw as [, $ip]) {
        $cidr = reach_cidr($ip);
        if ($cidr && $cidr['len'] < 32 && !reach_ignored_subnet($cidr) && !isset($links[$cidr['key']])) {
            $links[$cidr['key']] = ['key' => $cidr['key'], 'kind' => 'subnet', 'cidr' => $cidr['key'], 'net' => $cidr['net'], 'len' => $cidr['len'],
                'network_id' => null, 'name' => $cidr['key'], 'vlan_tag' => null, 'vlan_name' => '', 'gateway' => '', 'members' => []];
        }
    }
    $longest = function (int $ipn) use (&$links): ?string {
        $best = null;
        foreach ($links as $link) {
            if ($link['kind'] === 'subnet' && $link['len'] < 32 && reach_contains($link['net'], $link['len'], $ipn) && ($best === null || $link['len'] > $links[$best]['len'])) {
                $best = $link['key'];
            }
        }
        return $best;
    };

    // Przypisanie adresów do łączy.
    $owners = [];
    $seen = [];
    foreach ($raw as [$key, $ipText, $iface, $networkId]) {
        $ipn = reach_ip($ipText);
        if ($ipn === null || !isset($nodes[$key]) || isset($seen[$key . '|' . $ipn])) {
            continue;
        }
        $seen[$key . '|' . $ipn] = true;
        $cidr = reach_cidr($ipText);
        $linkKey = null;
        if ($cidr && $cidr['len'] < 32) {
            $linkKey = isset($links[$cidr['key']]) ? $cidr['key'] : null;
        } elseif (!$cidr) {
            $linkKey = ($networkId && isset($networkCidr[$networkId]) && isset($links[$networkCidr[$networkId]]) && $links[$networkCidr[$networkId]]['len'] < 32
                && reach_contains($links[$networkCidr[$networkId]]['net'], $links[$networkCidr[$networkId]]['len'], $ipn)) ? $networkCidr[$networkId] : $longest($ipn);
        }
        $ip = long2ip($ipn);
        $nodes[$key]['addrs'][] = ['ip' => $ip, 'ipn' => $ipn, 'link' => $linkKey, 'iface' => $iface, 'host32' => (bool) ($cidr && $cidr['len'] === 32)];
        if ($linkKey !== null) {
            $links[$linkKey]['members'][$key][] = $ip;
            if ($links[$linkKey]['vlan_tag'] !== null) {
                $nodes[$key]['vlans'][$links[$linkKey]['vlan_tag']] ??= [];
            }
        }
        // Adres równy adresowi sieci (zapis bez numeru hosta) nie wskazuje urządzenia.
        if ($linkKey === null || $ipn !== $links[$linkKey]['net']) {
            $owners[$ipn] ??= $key;
        }
    }

    // Tunele punkt-punkt: adres /32 na interfejsie + znana druga strona → łącze między dwoma urządzeniami.
    foreach ($nodes as $key => $node) {
        $peers = $node['p2p'] + ($node['p2p_hint'] ?? []);
        foreach ($node['addrs'] as $addr) {
            if (!$addr['host32'] || $addr['iface'] === '' || !isset($peers[$addr['iface']])) {
                continue;
            }
            $peerIpn = reach_ip($peers[$addr['iface']]);
            if ($peerIpn === null || $peerIpn === $addr['ipn']) {
                continue;
            }
            $pair = [$addr['ipn'], $peerIpn];
            sort($pair);
            $linkKey = 'p2p:' . long2ip($pair[0]) . '-' . long2ip($pair[1]);
            $links[$linkKey] ??= ['key' => $linkKey, 'kind' => 'p2p', 'cidr' => long2ip($pair[0]) . ' ↔ ' . long2ip($pair[1]), 'net' => 0, 'len' => 32,
                'network_id' => null, 'name' => t('tunel') . ' ' . $addr['iface'], 'vlan_tag' => null, 'vlan_name' => '', 'gateway' => '', 'members' => []];
            $links[$linkKey]['members'][$key] = [$addr['ip']];
            $nodes[$key]['p2p'][$addr['iface']] = long2ip($peerIpn);
            $peerKey = $owners[$peerIpn] ?? null;
            if ($peerKey !== null && $peerKey !== $key) {
                $links[$linkKey]['members'][$peerKey] ??= [long2ip($peerIpn)];
            }
        }
    }

    // Łącza każdego węzła; urządzenie z adresami w kilku sieciach może pośredniczyć.
    $nodeLinks = [];
    foreach ($links as $linkKey => $link) {
        foreach ($link['members'] as $memberKey => $ips) {
            $nodeLinks[$memberKey][$linkKey] = true;
        }
    }
    foreach ($nodes as $key => $node) {
        $nodes[$key]['links'] = array_keys($nodeLinks[$key] ?? []);
        if ($node['type'] === 'network_devices' && count($nodes[$key]['links']) >= 2) {
            $nodes[$key]['router'] = true;        // przełącznik L3 też przekazuje ruch między swoimi sieciami
        }
    }

    return $model = ['nodes' => $nodes, 'links' => $links, 'owners' => $owners];
}

/** Czy urządzenie może stać po drodze: router albo host z adresami w co najmniej dwóch sieciach. */
function reach_can_transit(array $node): bool
{
    return count($node['links']) >= 2;
}

/* ====================== Punkty końcowe ====================== */

/** Etykiety do pola wyboru: [etykieta => klucz węzła]. Tylko elementy z adresem; filtr globalny zawęża listę. */
function reach_endpoint_labels(): array
{
    static $labels = null;
    if ($labels !== null) {
        return $labels;
    }
    $model = reach_model();
    $types = reach_node_types();
    $hostAllowed = null;
    if (function_exists('scope_filter_active') && scope_filter_active()) {
        $hosts = db()->query("SELECT * FROM discovered_hosts WHERE status <> 'ignored' AND entity_type IS NULL")->fetchAll();
        $assigned = discovery_assign_map(db(), $hosts);
        $hostAllowed = [];
        foreach ($hosts as $host) {
            if (scope_filter_host($host, $assigned[(int) $host['id']] ?? [])) {
                $hostAllowed[(int) $host['id']] = true;
            }
        }
    }
    $labels = [];
    foreach ($model['nodes'] as $key => $node) {
        if (!$node['addrs']) {
            continue;
        }
        if ($node['type'] === 'discovered_hosts' ? ($hostAllowed !== null && !isset($hostAllowed[$node['id']])) : (function_exists('scope_filter_allows') && !scope_filter_allows($node['type'], $node['id']))) {
            continue;
        }
        $ips = array_column($node['addrs'], 'ip');
        $ipText = implode(', ', array_slice($ips, 0, 2)) . (count($ips) > 2 ? ' +' . (count($ips) - 2) : '');
        $label = ($node['name'] === $ips[0] ? '' : $node['name'] . ' · ') . $ipText . ' · ' . mb_strtolower($types[$node['type']][0]);
        if (isset($labels[$label])) {
            $label .= ' #' . $node['id'];
        }
        $labels[$label] = $key;
    }
    ksort($labels, SORT_NATURAL | SORT_FLAG_CASE);
    return $labels;
}

/**
 * Zamienia wpis użytkownika na węzeł: etykieta z listy, klucz "typ:id", adres IP (także spoza ewidencji) albo fragment nazwy.
 * Zwraca węzeł (dla obcego adresu IP - węzeł tymczasowy dopisany do modelu) albo tekst błędu.
 */
function reach_resolve(string $input, array &$model): array|string
{
    $input = trim($input);
    if ($input === '') {
        return t('Wskaż urządzenie albo wpisz adres IP.');
    }
    $labels = reach_endpoint_labels();
    $key = $labels[$input] ?? (isset($model['nodes'][$input]) ? $input : null);
    if ($key === null && ($ipn = reach_ip($input)) !== null && !str_contains($input, '/')) {
        $key = $model['owners'][$ipn] ?? null;
        if ($key !== null && count($model['nodes'][$key]['addrs']) > 1) {
            reach_pin($model, $key, long2ip($ipn));
        }
        if ($key === null) {
            // Adres spoza ewidencji: węzeł tymczasowy w sieci, do której adres należy.
            $ip = long2ip($ipn);
            $key = 'ip:' . $ip;
            $linkKey = null;
            foreach ($model['links'] as $link) {
                if ($link['kind'] === 'subnet' && $link['len'] < 32 && reach_contains($link['net'], $link['len'], $ipn) && ($linkKey === null || $link['len'] > $model['links'][$linkKey]['len'])) {
                    $linkKey = $link['key'];
                }
            }
            $model['nodes'][$key] = ['key' => $key, 'type' => 'ip', 'id' => 0, 'name' => $ip, 'router' => false, 'routes' => null, 'p2p' => [], 'vlans' => [],
                'addrs' => [['ip' => $ip, 'ipn' => $ipn, 'link' => $linkKey, 'iface' => '', 'host32' => false]], 'links' => $linkKey ? [$linkKey] : []];
            if ($linkKey) {
                $model['links'][$linkKey]['members'][$key] = [$ip];
                if ($model['links'][$linkKey]['vlan_tag'] !== null) {
                    $model['nodes'][$key]['vlans'][$model['links'][$linkKey]['vlan_tag']] = [];
                }
            }
        }
    }
    if ($key === null) {
        $needle = mb_strtolower($input);
        $hits = [];
        foreach ($labels as $label => $candidate) {
            if (str_contains(mb_strtolower($label), $needle)) {
                $hits[$candidate] = $label;
            }
        }
        if (count($hits) === 1) {
            $key = array_key_first($hits);
        } elseif (!$hits) {
            return t('Nie znalazłem urządzenia „{input}”. Wybierz pozycję z podpowiedzi albo wpisz adres IP.', ['input' => $input]);
        } else {
            return t('„{input}” pasuje do {n} urządzeń (np. {hits}). Wybierz jedno z podpowiedzi.', ['input' => $input, 'n' => count($hits), 'hits' => implode('; ', array_slice(array_values($hits), 0, 3))]);
        }
    }
    return $model['nodes'][$key];
}

/** Zawęża węzeł do jednego adresu (użytkownik wpisał konkretny adres urządzenia, które ma ich kilka). */
function reach_pin(array &$model, string $key, string $ip): void
{
    $keep = null;
    foreach ($model['nodes'][$key]['addrs'] as $addr) {
        if ($addr['ip'] === $ip) {
            $keep = $addr;
        }
    }
    if ($keep === null) {
        return;
    }
    foreach ($model['nodes'][$key]['links'] as $linkKey) {
        if ($linkKey !== $keep['link']) {
            unset($model['links'][$linkKey]['members'][$key]);
        }
    }
    if ($keep['link'] !== null) {
        $model['links'][$keep['link']]['members'][$key] = [$ip];
    }
    $model['nodes'][$key]['addrs'] = [$keep];
    $model['nodes'][$key]['links'] = $keep['link'] !== null ? [$keep['link']] : [];
    $model['nodes'][$key]['pinned'] = $ip;
}

function reach_label_for(array $node): string
{
    if (!empty($node['pinned'])) {
        return $node['pinned'];
    }
    $label = array_search($node['key'], reach_endpoint_labels(), true);
    return $label !== false ? (string) $label : $node['name'];
}

/* ====================== Ręczne reguły: dostęp między sieciami ====================== */

/** Wszystkie reguły pogrupowane po urządzeniu: [klucz węzła => [reguła, ...]]. */
function reach_rules(bool $refresh = false): array
{
    static $rules = null;
    if ($rules !== null && !$refresh) {
        return $rules;
    }
    $rules = [];
    $sql = 'SELECT r.*, nf.name AS from_name, nf.cidr AS from_cidr, nt.name AS to_name, nt.cidr AS to_cidr
            FROM network_access_rules r LEFT JOIN networks nf ON nf.id = r.from_network_id LEFT JOIN networks nt ON nt.id = r.to_network_id ORDER BY r.device_type, r.device_id, r.id';
    foreach (db()->query($sql) as $row) {
        $rules[$row['device_type'] . ':' . (int) $row['device_id']][] = $row;
    }
    return $rules;
}

/** Czy reguła dotyczy przejścia z sieci $in (albo sieci źródła) do sieci $out (albo sieci celu). */
function reach_rule_applies(array $rule, ?int $in, ?int $out, ?int $src, ?int $dst): bool
{
    $hit = function (?int $from, ?int $to) use ($in, $out, $src, $dst): bool {
        return ($from === null || $from === $in || $from === $src) && ($to === null || $to === $out || $to === $dst);
    };
    $from = $rule['from_network_id'] !== null ? (int) $rule['from_network_id'] : null;
    $to = $rule['to_network_id'] !== null ? (int) $rule['to_network_id'] : null;
    return $hit($from, $to) || ($rule['direction'] === 'both' && $hit($to, $from));
}

function reach_rule_what(array $rule): string
{
    $proto = trim((string) $rule['protocol']);
    $port = trim((string) $rule['port']);
    return ($proto !== '' ? $proto : t('dowolny protokół')) . ($port !== '' ? ' ' . $port : '');
}

function reach_rule_save(PDO $pdo, array $post): int
{
    $model = reach_model();
    $device = (string) ($post['device'] ?? '');
    if (!isset($model['nodes'][$device]) || in_array($model['nodes'][$device]['type'], ['discovered_hosts', 'ip'], true)) {
        throw new RuntimeException(t('Wybierz urządzenie, na którym sieci się stykają.'));
    }
    $network = function (mixed $value) use ($pdo): ?int {
        $id = (int) $value;
        if ($id <= 0) {
            return null;
        }
        $stmt = $pdo->prepare('SELECT id FROM networks WHERE id = ?');
        $stmt->execute([$id]);
        if (!$stmt->fetchColumn()) {
            throw new RuntimeException(t('Wybrana sieć już nie istnieje.'));
        }
        return $id;
    };
    $from = $network($post['from_network_id'] ?? 0);
    $to = $network($post['to_network_id'] ?? 0);
    if ($from !== null && $from === $to) {
        throw new RuntimeException(t('Sieć źródłowa i docelowa muszą być różne.'));
    }
    $port = trim((string) ($post['port'] ?? ''));
    if ($port !== '' && !preg_match('/^[0-9,\- ]{1,60}$/', $port)) {
        throw new RuntimeException(t('Port podaj jako numer, zakres albo listę, np. 443, 8000-8100.'));
    }
    $node = $model['nodes'][$device];
    $pdo->prepare('INSERT INTO network_access_rules (device_type, device_id, from_network_id, to_network_id, direction, action, protocol, port, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        ->execute([$node['type'], $node['id'], $from, $to, ($post['direction'] ?? '') === 'both' ? 'both' : 'one_way', ($post['action_kind'] ?? '') === 'deny' ? 'deny' : 'allow',
            mb_substr(trim((string) ($post['protocol'] ?? '')), 0, 40) ?: null, $port ?: null, mb_substr(trim((string) ($post['notes'] ?? '')), 0, 255) ?: null]);
    reach_rules(true);
    return (int) $pdo->lastInsertId();
}

/* ====================== Routing na urządzeniu ====================== */

/**
 * Co urządzenie zrobi z pakietem do $dst.
 *   ['kind' => 'connected', 'link' => klucz łącza]                      - cel leży w sieci podłączonej
 *   ['kind' => 'route', 'route' => trasa, 'gateway_ip', 'next' => klucz węzła|null, 'link' => łącze do bramy|null]
 *   ['kind' => 'none']                                                    - jest tablica routingu, ale bez pasującej trasy
 *   ['kind' => 'unknown']                                                 - brak danych o routingu tego urządzenia
 */
function reach_lookup(array $model, array $node, int $dst): array
{
    $connected = null;
    foreach ($node['links'] as $linkKey) {
        $link = $model['links'][$linkKey];
        if ($link['kind'] === 'subnet' ? reach_contains($link['net'], $link['len'], $dst) : in_array(long2ip($dst), array_merge(...array_values($link['members'])), true)) {
            if ($connected === null || $link['len'] > $model['links'][$connected]['len']) {
                $connected = $linkKey;
            }
        }
    }
    $best = null;
    foreach ($node['routes'] ?? [] as $route) {
        if ($route['table'] !== 'main' || !reach_contains($route['net'], $route['len'], $dst)) {
            continue;
        }
        if ($best === null || $route['len'] > $best['len'] || ($route['len'] === $best['len'] && $route['distance'] < $best['distance'])) {
            $best = $route;
        }
    }
    if ($connected !== null && ($best === null || $model['links'][$connected]['len'] >= $best['len'])) {
        return ['kind' => 'connected', 'link' => $connected];
    }
    if ($best === null) {
        $other = null;
        foreach ($node['routes'] ?? [] as $route) {
            if ($route['table'] !== 'main' && reach_contains($route['net'], $route['len'], $dst) && ($other === null || $route['len'] > $other['len'])) {
                $other = $route;
            }
        }
        return ['kind' => $node['routes'] === null ? 'unknown' : 'none', 'other' => $other];
    }
    // Brama: adres IP albo nazwa interfejsu (tunel punkt-punkt → adres drugiej strony).
    $gatewayIpn = reach_ip($best['gateway']) ?? reach_ip($best['interface']);
    $iface = preg_match('/%(.+)$/', $best['interface'], $m) ? $m[1] : (reach_ip($best['gateway']) === null ? $best['gateway'] : $best['interface']);
    if ($gatewayIpn === null && $iface !== '' && isset($node['p2p'][$iface])) {
        $gatewayIpn = reach_ip($node['p2p'][$iface]);
    }
    $next = $gatewayIpn !== null ? ($model['owners'][$gatewayIpn] ?? null) : null;
    $via = null;
    if ($gatewayIpn !== null) {
        foreach ($node['links'] as $linkKey) {
            $link = $model['links'][$linkKey];
            if ($link['kind'] === 'subnet' ? reach_contains($link['net'], $link['len'], $gatewayIpn) : str_contains($link['cidr'], long2ip($gatewayIpn))) {
                $via = $linkKey;
            }
        }
    }
    return ['kind' => 'route', 'route' => $best, 'gateway_ip' => $gatewayIpn !== null ? long2ip($gatewayIpn) : null, 'iface' => $iface, 'next' => $next === $node['key'] ? null : $next, 'link' => $via];
}

/** Dopisek, gdy pasująca trasa jest tylko w dodatkowej tablicy (routing warunkowy - zależy od reguł na routerze). */
function reach_other_table_text(array $lookup): string
{
    $other = $lookup['other'] ?? null;
    return $other ? ' (' . t('pasuje {dst} w tablicy „{table}” przez {gateway} – routing warunkowy', ['dst' => ($other['dst'] === '0.0.0.0/0' ? t('trasa domyślna') : t('trasa') . ' ' . $other['dst']), 'table' => $other['table'], 'gateway' => $other['gateway']]) . ')' : '';
}

function reach_route_text(array $lookup, array $model): string
{
    $route = $lookup['route'];
    $via = $lookup['gateway_ip'] ?? ($lookup['iface'] !== '' ? t('interfejs') . ' ' . $lookup['iface'] : $route['gateway']);
    if ($lookup['gateway_ip'] !== null && $lookup['iface'] !== '' && $lookup['iface'] !== $lookup['gateway_ip']) {
        $via .= ' (' . $lookup['iface'] . ')';
    }
    $who = $lookup['next'] !== null ? ' – ' . $model['nodes'][$lookup['next']]['name'] : '';
    return ($route['dst'] === '0.0.0.0/0' ? t('trasa domyślna') : t('trasa') . ' ' . $route['dst']) . ' ' . t('przez') . ' ' . $via . $who . ($route['comment'] !== '' ? ' (' . t('„') . $route['comment'] . t('”') . ')' : '');
}

/* ====================== Przeszukiwanie i ocena dróg ====================== */

/** Wszystkie proste drogi od $from do $to: lista kroków [węzeł, łącze, węzeł, ..., węzeł]. */
function reach_enumerate(array $model, string $from, string $to): array
{
    $paths = [];
    $walk = function (string $at, array $steps, array $seenNodes, array $seenLinks, int $transit) use (&$walk, &$paths, $model, $to): void {
        if (count($paths) >= REACH_MAX_PATHS) {
            return;
        }
        foreach ($model['nodes'][$at]['links'] as $linkKey) {
            if (isset($seenLinks[$linkKey])) {
                continue;
            }
            foreach (array_keys($model['links'][$linkKey]['members']) as $member) {
                if ($member === $at || isset($seenNodes[$member])) {
                    continue;
                }
                if ($member === $to) {
                    $paths[] = array_merge($steps, [$linkKey, $member]);
                } elseif ($transit < REACH_MAX_TRANSIT && reach_can_transit($model['nodes'][$member])) {
                    $walk($member, array_merge($steps, [$linkKey, $member]), $seenNodes + [$member => true], $seenLinks + [$linkKey => true], $transit + 1);
                }
            }
        }
    };
    $walk($from, [$from], [$from => true], [], 0);
    return $paths;
}

/** Adres węzła na danym łączu (pierwszy z zapisanych). */
function reach_ip_on(array $model, string $nodeKey, string $linkKey): string
{
    return (string) ($model['links'][$linkKey]['members'][$nodeKey][0] ?? '');
}

/**
 * Ocena drogi w jednym kierunku: dla każdego urządzenia pośredniego werdykt z routingu i reguł ręcznych.
 * Statusy kroku: ok, manual, unknown, mismatch, noroute, blocked.
 */
function reach_check(array $model, array $steps, array $rules): array
{
    $count = count($steps);
    $dstKey = $steps[$count - 1];
    $dstIpn = reach_ip(reach_ip_on($model, $dstKey, $steps[$count - 2]));
    $srcNet = $model['links'][$steps[1]]['network_id'];
    $dstNet = $model['links'][$steps[$count - 2]]['network_id'];
    $hops = [];
    $sentHere = false;      // czy poprzednie urządzenie ma trasę, której bramą jest ten węzeł
    for ($i = 2; $i < $count - 1; $i += 2) {
        $node = $model['nodes'][$steps[$i]];
        $in = $model['links'][$steps[$i - 1]];
        $out = $model['links'][$steps[$i + 1]];
        $next = $steps[$i + 2];
        $lookup = $dstIpn !== null ? reach_lookup($model, $node, $dstIpn) : ['kind' => 'unknown'];
        $hop = ['node' => $node['key'], 'in' => $in['key'], 'out' => $out['key'], 'in_ip' => reach_ip_on($model, $node['key'], $in['key']), 'out_ip' => reach_ip_on($model, $node['key'], $out['key']), 'rules' => []];

        if ($lookup['kind'] === 'connected') {
            $hop += $lookup['link'] === $out['key']
                ? ['status' => 'ok', 'text' => t('sieć celu jest podłączona bezpośrednio do tego urządzenia')]
                : ['status' => 'mismatch', 'text' => t('urządzenie ma cel w innej podłączonej sieci ({cidr}) – nie wyśle ruchu tędy', ['cidr' => $model['links'][$lookup['link']]['cidr']])];
        } elseif ($lookup['kind'] === 'route') {
            $text = reach_route_text($lookup, $model);
            if ($lookup['next'] === $next && ($lookup['link'] === null || $lookup['link'] === $out['key'])) {
                $hop += ['status' => 'ok', 'text' => $text];
            } else {
                $hop += ['status' => 'mismatch', 'text' => t('tablica routingu kieruje inaczej') . ': ' . $text . ($lookup['next'] === null && $lookup['gateway_ip'] !== null ? ' (' . t('urządzenia o tym adresie nie ma w ewidencji') . ')' : '')];
            }
        } elseif ($lookup['kind'] === 'none') {
            $hop += ['status' => 'noroute', 'text' => t('brak trasy do {dst_ipn} w głównej tablicy routingu', ['dst_ipn' => long2ip((int) $dstIpn)]) . reach_other_table_text($lookup)];
        } else {
            $hop += $node['type'] === 'network_devices'
                ? ['status' => 'unknown', 'text' => t('brak danych o routingu (urządzenie nie było skanowane)')]
                : ['status' => 'unknown', 'text' => t('host ma adresy w obu sieciach, ale nie wiadomo, czy przekazuje ruch między nimi')];
        }

        // Host (serwer, maszyna) z adresami w obu sieciach: sam adres nie dowodzi, że przekazuje ruch.
        // Dowodem jest trasa poprzedniego urządzenia wskazująca ten host jako bramę albo wpis ręczny.
        if (!$node['router'] && in_array($hop['status'], ['ok'], true)) {
            if ($sentHere) {
                $hop['text'] .= ' (' . t('poprzednie urządzenie kieruje ruch przez ten host') . ')';
            } else {
                $hop['routing'] = $hop['text'];
                $hop['status'] = 'unknown';
                $hop['text'] = t('host ma adresy w obu sieciach, ale nie wiadomo, czy przekazuje ruch między nimi');
            }
        }
        $sentHere = $lookup['kind'] === 'route' && ($lookup['next'] ?? null) === $next && $hop['status'] === 'ok';

        // Reguły ręczne: zakaz zamyka drogę, wpis "dostęp jest" potwierdza ją niezależnie od routingu.
        foreach ($rules[$node['key']] ?? [] as $rule) {
            if (reach_rule_applies($rule, $in['network_id'], $out['network_id'], $srcNet, $dstNet)) {
                $hop['rules'][] = $rule;
            }
        }
        $deny = array_filter($hop['rules'], fn ($r) => $r['action'] === 'deny');
        $allow = array_filter($hop['rules'], fn ($r) => $r['action'] === 'allow');
        if ($deny) {
            $hop['routing'] ??= $hop['text'];
            $hop['status'] = 'blocked';
            $hop['text'] = t('ręcznie oznaczono brak dostępu') . (($note = trim((string) reset($deny)['notes'])) !== '' ? ': ' . $note : '');
        } elseif ($allow) {
            $hop['routing'] ??= $hop['text'];
            $hop['status'] = 'manual';
            $hop['text'] = t('dostęp oznaczony ręcznie') . ': ' . implode('; ', array_map('reach_rule_what', $allow));
        }
        $hops[] = $hop;
    }

    return ['status' => reach_status_of($hops), 'hops' => $hops];
}

/** Status całej drogi z werdyktów jej kroków. */
function reach_status_of(array $hops): string
{
    $statuses = array_column($hops, 'status');
    return !$hops ? 'direct' : (in_array('blocked', $statuses, true) ? 'blocked' : (array_intersect($statuses, ['mismatch', 'noroute']) ? 'unlikely' : (in_array('unknown', $statuses, true) ? 'possible' : 'verified')));
}

/**
 * Wyszukuje drogi z $src do $dst. Zwraca ['paths' => [...], 'total' => int, 'shared_vlans' => [...], 'explain' => [...]].
 * Każda droga: ['sig','steps','status','hops','back' => ocena drogi powrotnej,'notes' => [...]].
 */
function reach_find(array $model, array $src, array $dst): array
{
    $rules = reach_rules();
    $paths = [];
    foreach (reach_enumerate($model, $src['key'], $dst['key']) as $steps) {
        $forward = reach_check($model, $steps, $rules);
        $back = reach_check($model, array_reverse($steps), $rules);
        $notes = [];
        $status = $forward['status'];
        // Pierwszy krok: host zwykle zna tylko bramę swojej sieci.
        if ($forward['hops'] && !$src['router']) {
            $first = $model['links'][$steps[1]];
            $firstHopIp = $forward['hops'][0]['in_ip'];
            if ($first['gateway'] !== '' && reach_ip($first['gateway']) !== null && $firstHopIp !== '' && reach_ip($first['gateway']) !== reach_ip($firstHopIp)) {
                // Brama może sama odesłać ten ruch do pierwszego urządzenia drogi (trasa przez sąsiada z tej samej sieci).
                $gatewayKey = $model['owners'][reach_ip($first['gateway'])] ?? null;
                $dstIpn = reach_ip(reach_ip_on($model, $dst['key'], $steps[count($steps) - 2]));
                $viaGateway = $gatewayKey !== null && $dstIpn !== null ? reach_lookup($model, $model['nodes'][$gatewayKey], $dstIpn) : null;
                if ($viaGateway && $viaGateway['kind'] === 'route' && $viaGateway['next'] === $forward['hops'][0]['node'] && $viaGateway['link'] === $steps[1]) {
                    $notes[] = t('Brama sieci {cidr} ({name}, {gateway}) ma do celu {model} – ruch zawraca na bramie do', ['cidr' => $first['cidr'], 'name' => $model['nodes'][$gatewayKey]['name'], 'gateway' => $first['gateway'], 'model' => reach_route_text($viaGateway, $model)]) . ' ' . $firstHopIp . '.';
                    if ($forward['hops'][0]['status'] === 'unknown') {
                        $forward['hops'][0]['status'] = 'ok';
                        $forward['hops'][0]['text'] = ($forward['hops'][0]['routing'] ?? $forward['hops'][0]['text']) . ' (' . t('brama sieci kieruje ruch przez ten host') . ')';
                        unset($forward['hops'][0]['routing']);
                        $status = reach_status_of($forward['hops']);
                    }
                } else {
                    $notes[] = t('Bramą sieci {cidr} jest {gateway}, a ta droga zaczyna się od {first_hop_ip} – źródło musi mieć osobną trasę przez ten adres.', ['cidr' => $first['cidr'], 'gateway' => $first['gateway'], 'first_hop_ip' => $firstHopIp])
                         . (reach_ip($firstHopIp) === $first['net'] ? ' ' . t('Uwaga: {first_hop_ip} to adres samej sieci (tak jest ustawiony na urządzeniu) – zwykle nie da się go użyć jako bramy.', ['first_hop_ip' => $firstHopIp]) : '');
                    if ($status === 'verified') {
                        $status = 'possible';
                    }
                }
            }
        }
        $paths[] = ['sig' => substr(md5(implode('|', $steps)), 0, 12), 'steps' => $steps, 'status' => $status, 'hops' => $forward['hops'], 'back' => $back, 'notes' => $notes];
    }
    $rank = ['direct' => 0, 'verified' => 1, 'possible' => 2, 'unlikely' => 3, 'blocked' => 4];
    usort($paths, fn ($a, $b) => [$rank[$a['status']], count($a['steps'])] <=> [$rank[$b['status']], count($b['steps'])]);

    // Wspólne VLAN-y (warstwa 2) - także wtedy, gdy adresacja jest różna.
    $shared = [];
    foreach (array_intersect_key($src['vlans'], $dst['vlans']) as $tag => $srcPorts) {
        $shared[$tag] = ['src' => array_unique($srcPorts), 'dst' => array_unique($dst['vlans'][$tag])];
    }
    ksort($shared);

    // Gdy nie ma żadnej drogi: co wiadomo o obu końcach i co mówią routery przy źródle.
    $explain = [];
    if (!$paths) {
        foreach ([[t('Źródło'), $src], [t('Cel'), $dst]] as [$label, $node]) {
            $nets = array_map(fn ($k) => $model['links'][$k]['cidr'], $node['links']);
            $explain[] = $label . ' ' . $node['name'] . ': ' . ($node['addrs'] ? t('adresy') . ' ' . implode(', ', array_column($node['addrs'], 'ip')) . ($nets ? ' ' . t('w sieciach') . ' ' . implode(', ', $nets) : ' – ' . t('żaden nie należy do sieci znanej w ewidencji')) : t('brak adresu IP w ewidencji')) . '.';
        }
        $dstIpn = $dst['addrs'][0]['ipn'] ?? null;
        foreach ($src['links'] as $linkKey) {
            foreach (array_keys($model['links'][$linkKey]['members']) as $member) {
                $node = $model['nodes'][$member];
                if ($member === $src['key'] || !$node['router'] || $dstIpn === null) {
                    continue;
                }
                $lookup = reach_lookup($model, $node, $dstIpn);
                $explain[] = $node['name'] . ' (' . t('w sieci źródła') . ' ' . $model['links'][$linkKey]['cidr'] . '): ' . match ($lookup['kind']) {
                    'connected' => t('ma sieć celu podłączoną ({cidr}), ale celu nie ma w niej w ewidencji', ['cidr' => $model['links'][$lookup['link']]['cidr']]),
                    'route' => reach_route_text($lookup, $model) . ($lookup['next'] === null ? ' – ' . t('dalej ślad się urywa, bo tego urządzenia nie ma w ewidencji') : ''),
                    'none' => t('nie ma trasy do {dst_ipn} w głównej tablicy routingu', ['dst_ipn' => long2ip($dstIpn)]) . reach_other_table_text($lookup),
                    default => t('brak danych o routingu'),
                } . '.';
            }
        }
    }
    return ['paths' => array_slice($paths, 0, REACH_SHOW_PATHS), 'total' => count($paths), 'shared_vlans' => $shared, 'explain' => $explain];
}

/** Gdzie przełączniki widzą dany adres (porty, VLAN) - podpowiedź do warstwy 2. */
function reach_seen_on(array $node): array
{
    $ips = array_column($node['addrs'], 'ip');
    if (!$ips) {
        return [];
    }
    $stmt = db()->prepare('SELECT d.id, d.name, l.interface_name, l.vlan_tag, l.direct FROM l2_links l JOIN network_devices d ON d.id = l.network_device_id
        WHERE l.peer_ip IN (' . implode(',', array_fill(0, count($ips), '?')) . ") AND l.kind IN ('port', 'arp') AND l.interface_name <> '' ORDER BY l.direct DESC, (l.port_hosts IS NULL), l.port_hosts, l.last_seen_at DESC LIMIT 3");
    $stmt->execute($ips);
    $out = [];
    foreach ($stmt as $row) {
        if (!($node['type'] === 'network_devices' && (int) $row['id'] === $node['id'])) {
            $out[$row['id'] . '|' . $row['interface_name']] = ['id' => (int) $row['id'], 'name' => (string) $row['name'], 'port' => (string) $row['interface_name'], 'vlan' => $row['vlan_tag'] !== null ? (int) $row['vlan_tag'] : null, 'direct' => (bool) $row['direct']];
        }
    }
    return array_values($out);
}

/* ====================== Widok ====================== */

function reach_status_labels(): array
{
    return [
        'direct' => [t('bezpośrednio'), 'success', t('Oba urządzenia mają adresy w tej samej sieci.')],
        'verified' => [t('zgodna z routingiem'), 'success', t('Każde urządzenie po drodze ma trasę albo sieć podłączoną, która prowadzi dokładnie tędy.')],
        'possible' => [t('możliwa – do potwierdzenia'), 'info', t('Sieci stykają się na urządzeniach po drodze, ale dla części z nich nie ma danych o routingu.')],
        'unlikely' => [t('niezgodna z routingiem'), 'warning', t('Sieci się stykają, ale tablica routingu któregoś urządzenia kieruje ruch inaczej albo nie ma trasy.')],
        'blocked' => [t('zablokowana ręcznie'), 'danger', t('Na urządzeniu po drodze ręcznie oznaczono brak dostępu między tymi sieciami.')],
    ];
}

function reach_hop_icons(): array
{
    return [
        'ok' => ['fas fa-check-circle text-success', t('routing prowadzi tędy')],
        'manual' => ['fas fa-user-check text-primary', t('oznaczone ręcznie')],
        'unknown' => ['fas fa-question-circle text-info', t('brak danych')],
        'mismatch' => ['fas fa-random text-warning', t('routing kieruje inaczej')],
        'noroute' => ['fas fa-ban text-warning', t('brak trasy')],
        'blocked' => ['fas fa-ban text-danger', t('brak dostępu')],
    ];
}

function reach_link_text(array $link): string
{
    return $link['cidr'] . ($link['vlan_tag'] !== null ? ' · VLAN ' . $link['vlan_tag'] : '') . ($link['kind'] === 'p2p' ? ' · ' . $link['name'] : '');
}

function render_reach_tabs(string $active): string
{
    $tabs = ['' => [t('Opisane ścieżki'), 'fas fa-route'], 'route' => [t('Droga między urządzeniami'), 'fas fa-directions'], 'rules' => [t('Dostęp między sieciami'), 'fas fa-exchange-alt']];
    $html = '<ul class="nav nav-pills mb-3 reach-tabs">';
    foreach ($tabs as $view => [$label, $icon]) {
        $html .= '<li class="nav-item"><a class="nav-link' . ($active === $view ? ' active' : '') . '" href="index.php?page=paths' . ($view !== '' ? '&amp;view=' . $view : '') . '"><i class="' . $icon . ' mr-1"></i>' . e($label) . '</a></li>';
    }
    return $html . '</ul>';
}

function render_reach_node(array $model, string $key, int $seq, string $sub, string $extra = ''): string
{
    $node = $model['nodes'][$key];
    [$kind, $icon, $color] = reach_node_types()[$node['type']];
    $url = reach_node_url($node);
    return '<div class="ap-node ap-node-' . $color . '"><div class="ap-node-seq">' . $seq . '</div><div class="ap-node-icon"><i class="' . $icon . '"></i></div><div class="ap-node-body">'
        . '<div class="ap-node-kind">' . e($kind) . '</div>'
        . '<div class="ap-node-title">' . ($url ? '<a href="' . e($url) . '">' . e($node['name']) . '</a>' : e($node['name'])) . '</div>'
        . ($sub !== '' ? '<div class="ap-node-sub">' . e($sub) . '</div>' : '') . $extra . '</div></div>';
}

function render_reach_link(array $link): string
{
    return '<div class="ap-link"><div class="ap-link-method"><span class="badge badge-dark">' . e($link['kind'] === 'p2p' ? $link['name'] : $link['cidr']) . '</span></div>'
        . '<div class="ap-link-line"><i class="fas fa-chevron-right"></i></div>'
        . '<div class="ap-link-proto">' . ($link['vlan_tag'] !== null ? '<code>VLAN ' . (int) $link['vlan_tag'] . '</code>' : ($link['kind'] === 'p2p' ? '<code>' . te('punkt–punkt') . '</code>' : '&nbsp;')) . '</div></div>';
}

/** Jedna znaleziona droga: łańcuch węzłów, opis kroków, droga powrotna. */
function render_reach_path(array $model, array $path, int $number, bool $isAdmin, string $csrf, string $a, string $b): string
{
    $steps = $path['steps'];
    $count = count($steps);
    [$statusLabel, $statusClass, $statusHelp] = reach_status_labels()[$path['status']];
    $hopByNode = array_column($path['hops'], null, 'node');
    $icons = reach_hop_icons();
    $via = array_map(fn ($hop) => $model['nodes'][$hop['node']]['name'], $path['hops']);
    $title = $via ? t('Przez') . ': ' . implode(' → ', $via) : t('W tej samej sieci') . ' ' . reach_link_text($model['links'][$steps[1]]);

    ob_start();
    ?>
    <div class="card ap-path-card reach-path reach-path-<?= e($path['status']) ?>">
        <div class="card-header">
            <h3 class="card-title"><span class="text-muted mr-2"><?= te('Droga') ?> <?= $number ?></span><?= e($title) ?></h3>
            <span class="badge badge-<?= e($statusClass) ?> ml-2" title="<?= e($statusHelp) ?>"><?= e($statusLabel) ?></span>
            <div class="card-tools">
                <span class="text-muted small mr-2"><?= $via ? count($via) . ' ' . (count($via) === 1 ? te('urządzenie pośrednie') : te('urządzenia pośrednie')) : te('bez pośredników') ?></span>
                <?php if ($isAdmin): ?>
                    <form method="post" action="index.php?page=paths&amp;view=route" class="d-inline">
                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="save_route">
                        <input type="hidden" name="a" value="<?= e($a) ?>"><input type="hidden" name="b" value="<?= e($b) ?>"><input type="hidden" name="sig" value="<?= e($path['sig']) ?>">
                        <button class="btn btn-xs btn-default" title="<?= te('Tworzy opisaną ścieżkę dostępu z tych hopów – można ją potem uzupełnić o protokoły i uwagi') ?>"><i class="fas fa-save mr-1"></i><?= te('Zapisz jako ścieżkę') ?></button>
                    </form>
                <?php endif; ?>
            </div>
        </div>
        <div class="card-body">
            <div class="ap-chain">
                <?php for ($i = 0; $i < $count; $i += 2): ?>
                    <?php
                    $key = $steps[$i];
                    $hop = $hopByNode[$key] ?? null;
                    if ($hop) {
                        $sub = trim($hop['in_ip'] . ' → ' . $hop['out_ip'], ' →');
                        $extra = '<div class="reach-verdict"><i class="' . $icons[$hop['status']][0] . ' mr-1"></i>' . e($icons[$hop['status']][1]) . '</div>';
                    } else {
                        $sub = reach_ip_on($model, $key, $i === 0 ? $steps[1] : $steps[$count - 2]);
                        $extra = '';
                    }
                    ?>
                    <div class="ap-step">
                        <?= $i > 0 ? render_reach_link($model['links'][$steps[$i - 1]]) : '' ?>
                        <?= render_reach_node($model, $key, intdiv($i, 2) + 1, $sub, $extra) ?>
                    </div>
                <?php endfor; ?>
            </div>

            <?php if ($path['hops']): ?>
                <ul class="reach-hops">
                    <?php foreach ($path['hops'] as $hop): ?>
                        <?php $in = $model['links'][$hop['in']]; $out = $model['links'][$hop['out']]; ?>
                        <li>
                            <i class="<?= e($icons[$hop['status']][0]) ?> mr-1"></i><strong><?= e($model['nodes'][$hop['node']]['name']) ?></strong>
                            <span class="text-muted">(<?= e(reach_link_text($in)) ?> → <?= e(reach_link_text($out)) ?>)</span>: <?= e($hop['text']) ?>
                            <?php if (!empty($hop['routing'])): ?><span class="text-muted"> · <?= te('routing:') ?> <?= e($hop['routing']) ?></span><?php endif; ?>
                            <?php if ($isAdmin && !in_array($model['nodes'][$hop['node']]['type'], ['discovered_hosts', 'ip'], true)): ?>
                                <a class="small ml-1" href="index.php?page=paths&amp;view=rules&amp;device=<?= e(urlencode($hop['node'])) ?><?= $in['network_id'] ? '&amp;from=' . (int) $in['network_id'] : '' ?><?= $out['network_id'] ? '&amp;to=' . (int) $out['network_id'] : '' ?>#rule-form"><?= te('oznacz dostęp ręcznie') ?></a>
                            <?php endif; ?>
                        </li>
                    <?php endforeach; ?>
                </ul>
                <?php
                $back = $path['back'];
                $backBad = array_values(array_filter($back['hops'], fn ($hop) => !in_array($hop['status'], ['ok', 'manual'], true)));
                ?>
                <div class="reach-back small <?= $backBad ? 'text-warning-dark' : 'text-muted' ?>">
                    <i class="fas fa-undo-alt mr-1"></i><?= te('Droga powrotna tą samą trasą:') ?>

                    <?php if (!$backBad): ?><?= te('zgodna z routingiem.') ?>

                    <?php else: ?><?= e(reach_status_labels()[$back['status']][0]) ?> – <?= e(implode('; ', array_map(fn ($hop) => $model['nodes'][$hop['node']]['name'] . ': ' . $hop['text'], $backBad))) ?>.
                    <?php endif; ?>
                </div>
            <?php endif; ?>
            <?php foreach ($path['notes'] as $note): ?>
                <div class="small text-muted mt-1"><i class="fas fa-info-circle mr-1 text-info"></i><?= e($note) ?></div>
            <?php endforeach; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Zakładka "Droga między urządzeniami": formularz A → B i wyniki. */
function render_reach_page(string $csrf, bool $isAdmin): string
{
    $a = trim((string) ($_GET['a'] ?? ''));
    $b = trim((string) ($_GET['b'] ?? ''));
    $model = reach_model();
    $labels = reach_endpoint_labels();
    $src = $a !== '' ? reach_resolve($a, $model) : null;
    $dst = $b !== '' ? reach_resolve($b, $model) : null;
    $error = is_string($src) ? t('Od') . ': ' . $src : (is_string($dst) ? t('Do') . ': ' . $dst : '');
    if (is_array($src) && is_array($dst) && $src['key'] === $dst['key']) {
        $error = t('Początek i koniec to to samo urządzenie.');
    }
    // Po rozpoznaniu pola pokazują pełną etykietę (ten sam wpis działa też w linku i po zamianie kierunku).
    $aShown = is_array($src) ? reach_label_for($src) : $a;
    $bShown = is_array($dst) ? reach_label_for($dst) : $b;

    ob_start();
    ?>
    <div class="card card-primary card-outline">
        <div class="card-body">
            <form method="get" action="index.php" class="ap-search" autocomplete="off">
                <input type="hidden" name="page" value="paths"><input type="hidden" name="view" value="route">
                <div class="form-row align-items-end">
                    <div class="col-lg-4 col-md-6 mb-2">
                        <label class="small mb-1" for="reach-a"><?= te('Od urządzenia') ?></label>
                        <input class="form-control" name="a" id="reach-a" list="reach-endpoints" value="<?= e($aShown) ?>" placeholder="<?= te('nazwa albo adres IP') ?>">
                    </div>
                    <div class="col-auto mb-2">
                        <?php if ($a !== '' || $b !== ''): ?>
                            <a class="btn btn-default" href="index.php?page=paths&amp;view=route&amp;a=<?= e(urlencode($bShown)) ?>&amp;b=<?= e(urlencode($aShown)) ?>" title="<?= te('Zamień kierunek') ?>"><i class="fas fa-exchange-alt"></i></a>
                        <?php else: ?>
                            <i class="fas fa-long-arrow-alt-right fa-lg text-muted mb-2 d-none d-lg-inline"></i>
                        <?php endif; ?>
                    </div>
                    <div class="col-lg-4 col-md-6 mb-2">
                        <label class="small mb-1" for="reach-b"><?= te('Do urządzenia') ?></label>
                        <input class="form-control" name="b" id="reach-b" list="reach-endpoints" value="<?= e($bShown) ?>" placeholder="<?= te('nazwa albo adres IP') ?>">
                    </div>
                    <div class="col-auto mb-2">
                        <button class="btn btn-primary"><i class="fas fa-directions mr-1"></i><?= te('Znajdź drogę') ?></button>
                        <?php if ($a !== '' || $b !== ''): ?><a class="btn btn-default" href="index.php?page=paths&amp;view=route"><?= te('Wyczyść') ?></a><?php endif; ?>
                    </div>
                </div>
                <datalist id="reach-endpoints">
                    <?php foreach ($labels as $label => $key): ?><option value="<?= e($label) ?>"></option><?php endforeach; ?>
                </datalist>
                <small class="form-help d-block"><?= te('Wpisz kawałek nazwy albo adres IP i wybierz z podpowiedzi') ?> (<?= count($labels) ?> <?= te('urządzeń z adresem). Można też wpisać adres spoza ewidencji. Droga wynika z adresacji, VLAN-ów i tablic routingu zebranych przy skanach – nic nie jest sprawdzane na żywo.') ?></small>
            </form>
        </div>
    </div>
    <?php if ($error !== ''): ?>
        <div class="alert alert-warning"><?= e($error) ?></div>
    <?php elseif (is_array($src) && is_array($dst)): ?>
        <?php
        $src = $model['nodes'][$src['key']];
        $dst = $model['nodes'][$dst['key']];
        $result = reach_find($model, $src, $dst);
        $best = $result['paths'][0]['status'] ?? null;
        $statuses = reach_status_labels();
        ?>
        <div class="reach-summary mb-3">
            <?php foreach ([[t('Od'), $src], [t('Do'), $dst]] as [$label, $node]): ?>
                <div class="reach-endpoint">
                    <span class="text-muted small"><?= $label ?></span>
                    <strong><?php $url = reach_node_url($node); ?><?= $url ? '<a href="' . e($url) . '">' . e($node['name']) . '</a>' : e($node['name']) ?></strong>
                    <span class="text-muted small"><?= e(implode(', ', array_map(fn ($addr) => $addr['ip'] . ($addr['link'] ? ' (' . reach_link_text($model['links'][$addr['link']]) . ')' : ''), array_slice($node['addrs'], 0, 4)))) ?><?= count($node['addrs']) > 4 ? ' +' . (count($node['addrs']) - 4) : '' ?></span>
                    <?php foreach (reach_seen_on($node) as $seen): ?>
                        <span class="badge badge-light border" title="<?= te('Gdzie przełącznik widzi ten adres') ?>"><i class="fas fa-ethernet mr-1"></i><?= e($seen['name']) ?> · <?= e($seen['port']) ?><?= $seen['vlan'] !== null ? ' · VLAN ' . $seen['vlan'] : '' ?></span>
                    <?php endforeach; ?>
                </div>
            <?php endforeach; ?>
        </div>

        <?php if ($result['shared_vlans']): ?>
            <div class="alert alert-light border py-2">
                <i class="fas fa-project-diagram mr-1 text-info"></i><strong><?= te('Wspólny VLAN (warstwa 2):') ?></strong>
                <?php foreach ($result['shared_vlans'] as $tag => $ports): ?>
                    <span class="badge badge-info ml-1">VLAN <?= (int) $tag ?></span>
                    <?php $detail = array_filter([implode(', ', $ports['src']), implode(', ', $ports['dst'])]); ?>
                    <?php if ($detail): ?><span class="small text-muted"><?= e(implode(' ↔ ', $detail)) ?></span><?php endif; ?>
                <?php endforeach; ?>
                <?php if ($best !== 'direct'): ?><span class="small text-muted ml-1">– <?= te('oba urządzenia są w tym samym VLAN-ie, ale mają adresy z różnych sieci.') ?></span><?php endif; ?>
            </div>
        <?php endif; ?>

        <?php if (!$result['paths']): ?>
            <div class="alert alert-light border">
                <i class="fas fa-info-circle mr-1 text-info"></i><strong><?= te('Nie znalazłem drogi po sieciach znanych w ewidencji.') ?></strong>
                <ul class="mb-0 mt-2 small"><?php foreach ($result['explain'] as $line): ?><li><?= e($line) ?></li><?php endforeach; ?></ul>
            </div>
        <?php else: ?>
            <p class="text-muted small mb-2">
                <?= te('Znalezione drogi:') ?> <?= (int) $result['total'] ?><?= $result['total'] > count($result['paths']) ? ' (' . tf('pokazuję {n} najlepszych', ['n' => count($result['paths'])]) . ')' : '' ?>.
                <?= te('Najlepsza:') ?> <span class="badge badge-<?= e($statuses[$best][1]) ?>"><?= e($statuses[$best][0]) ?></span> <?= e($statuses[$best][2]) ?>
            </p>
            <?php foreach ($result['paths'] as $index => $path): ?>
                <?= render_reach_path($model, $path, $index + 1, $isAdmin, $csrf, $aShown, $bShown) ?>
            <?php endforeach; ?>
        <?php endif; ?>
    <?php else: ?>
        <div class="alert alert-light border"><i class="fas fa-info-circle mr-1 text-info"></i><?= te('Wskaż dwa urządzenia. Jeśli mają adresy w tej samej sieci albo VLAN-ie, zobaczysz połączenie bezpośrednie; jeśli nie – drogi przez routery i inne urządzenia, na których sieci się stykają, razem z tym, co mówi ich tablica routingu.') ?></div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/** Zapisuje znalezioną drogę jako opisaną ścieżkę dostępu (hopy = urządzenia po drodze). Zwraca id ścieżki. */
function reach_save_as_path(PDO $pdo, string $a, string $b, string $sig): int
{
    $model = reach_model();
    $src = reach_resolve($a, $model);
    $dst = reach_resolve($b, $model);
    if (!is_array($src) || !is_array($dst)) {
        throw new RuntimeException(t('Nie rozpoznano urządzeń tej drogi – wyszukaj ją ponownie.'));
    }
    $result = reach_find($model, $model['nodes'][$src['key']], $model['nodes'][$dst['key']]);
    $path = null;
    foreach ($result['paths'] as $candidate) {
        if ($candidate['sig'] === $sig) {
            $path = $candidate;
        }
    }
    if (!$path) {
        throw new RuntimeException(t('Ta droga już nie wynika z danych – wyszukaj ją ponownie.'));
    }
    $steps = $path['steps'];
    $hopByNode = array_column($path['hops'], null, 'node');
    $pdo->prepare('INSERT INTO access_paths (name, description) VALUES (?, ?)')
        ->execute([mb_substr($src['name'] . ' → ' . $dst['name'], 0, 190), 'Droga sieciowa wyznaczona z adresacji i routingu (' . reach_status_labels()[$path['status']][0] . ').']);
    $pathId = (int) $pdo->lastInsertId();
    $hopTypes = access_path_hop_types();
    for ($i = 0, $count = count($steps); $i < $count; $i += 2) {
        $node = $model['nodes'][$steps[$i]];
        $link = $i > 0 ? $model['links'][$steps[$i - 1]] : null;
        $known = isset($hopTypes[$node['type']]);
        $ip = reach_ip_on($model, $node['key'], $i === 0 ? $steps[1] : $steps[$i - 1]);
        access_path_add_hop($pdo, $pathId, [
            'entity_type' => $known ? $node['type'] : null, 'entity_id' => $known ? $node['id'] : null,
            'label' => $known ? null : mb_substr($node['name'] . ($ip !== '' && $ip !== $node['name'] ? ' (' . $ip . ')' : ''), 0, 190),
            'method' => $link ? (count($path['hops']) ? 'routing' : 'bezpośrednio') : null, 'protocol' => null, 'port' => null,
            'notes' => $link ? mb_substr('przez ' . reach_link_text($link) . (isset($hopByNode[$node['key']]) ? '; ' . $hopByNode[$node['key']]['text'] : ''), 0, 500) : null,
        ]);
    }
    return $pathId;
}

/* ---------- Zakładka "Dostęp między sieciami" ---------- */

function render_reach_rules_page(string $csrf, bool $isAdmin): string
{
    $model = reach_model();
    $rules = reach_rules();
    $types = reach_node_types();
    $device = (string) ($_GET['device'] ?? '');
    if (!isset($model['nodes'][$device])) {
        $device = '';
    }
    $devices = [];
    foreach ($model['nodes'] as $key => $node) {
        if (!in_array($node['type'], ['discovered_hosts', 'ip'], true) && (reach_can_transit($node) || isset($rules[$key]))) {
            $devices[$key] = $node['name'] . ' · ' . mb_strtolower($types[$node['type']][0]) . ' · ' . count($node['links']) . ' ' . (count($node['links']) === 1 ? t('sieć') : t('sieci'));
        }
    }
    asort($devices, SORT_NATURAL | SORT_FLAG_CASE);
    // Sieci do wyboru: przy wskazanym urządzeniu tylko jego własne, inaczej wszystkie.
    $networks = [];
    foreach ($model['links'] as $link) {
        if ($link['network_id'] && ($device === '' || isset($link['members'][$device]))) {
            $networks[$link['network_id']] = reach_link_text($link) . ($link['name'] !== '' && !str_contains($link['name'], $link['cidr']) ? ' · ' . $link['name'] : '');
        }
    }
    asort($networks, SORT_NATURAL);
    $from = (int) ($_GET['from'] ?? 0);
    $to = (int) ($_GET['to'] ?? 0);
    $netOptions = function (int $selected) use ($networks): string {
        $html = '<option value="0">' . te('dowolna sieć') . '</option>';
        foreach ($networks as $id => $label) {
            $html .= '<option value="' . (int) $id . '"' . ($id === $selected ? ' selected' : '') . '>' . e($label) . '</option>';
        }
        return $html;
    };
    $netLabel = fn (array $rule, string $side): string => $rule[$side . '_network_id'] === null ? '<span class="text-muted">' . te('dowolna sieć') . '</span>'
        : ($rule[$side . '_cidr'] !== null ? '<a href="' . e(entity_url('networks', (int) $rule[$side . '_network_id'])) . '">' . e((string) $rule[$side . '_cidr']) . '</a>' : '<span class="text-muted">' . te('usunięta sieć') . '</span>');

    ob_start();
    ?>
    <div class="callout callout-info py-2">
        <p class="mb-0 small"><?= te('Tu zapisujesz to, czego nie widać w skanach: czy na urządzeniu jest przejście między dwiema sieciami, w którą stronę i jakim protokołem (np. reguła zapory, NAT, serwer z dwiema kartami przekazujący ruch). Wyszukiwarka dróg bierze te wpisy pod uwagę: „dostęp jest” potwierdza przejście, „brak dostępu” zamyka drogę przez to urządzenie.') ?></p>
    </div>
    <div class="row">
        <div class="col-xl-7">
            <div class="card">
                <div class="card-header">
                    <h3 class="card-title"><i class="fas fa-exchange-alt mr-1"></i><?= te('Zapisane przejścia') ?><?= $device !== '' ? ': ' . e($model['nodes'][$device]['name']) : '' ?></h3>
                    <?php if ($device !== ''): ?><div class="card-tools"><a class="btn btn-xs btn-default" href="index.php?page=paths&amp;view=rules"><?= te('pokaż wszystkie urządzenia') ?></a></div><?php endif; ?>
                </div>
                <div class="card-body p-0">
                    <table class="table table-sm table-hover mb-0 reach-rules">
                        <thead><tr><th><?= te('Urządzenie') ?></th><th><?= te('Z sieci') ?></th><th></th><th><?= te('Do sieci') ?></th><th><?= te('Dostęp') ?></th><th><?= te('Protokół / port') ?></th><th><?= te('Uwagi') ?></th><th></th></tr></thead>
                        <tbody>
                        <?php $shown = 0; ?>
                        <?php foreach ($rules as $key => $list): ?>
                            <?php if ($device !== '' && $key !== $device) { continue; } ?>
                            <?php foreach ($list as $rule): ?>
                                <?php $shown++; $node = $model['nodes'][$key] ?? null; ?>
                                <tr data-rule-id="<?= (int) $rule['id'] ?>">
                                    <td><?= $node ? '<a href="' . e((string) reach_node_url($node)) . '">' . e($node['name']) . '</a>' : '<span class="text-muted">' . te('usunięte urządzenie') . '</span>' ?></td>
                                    <td><?= $netLabel($rule, 'from') ?></td>
                                    <td class="text-center"><i class="fas fa-<?= $rule['direction'] === 'both' ? 'arrows-alt-h' : 'long-arrow-alt-right' ?>" title="<?= $rule['direction'] === 'both' ? 'w obie strony' : te('w jedną stronę') ?>"></i></td>
                                    <td><?= $netLabel($rule, 'to') ?></td>
                                    <td><?= $rule['action'] === 'deny' ? badge(t('brak dostępu'), 'danger') : badge(t('dostęp jest'), 'success') ?></td>
                                    <td><?= e(reach_rule_what($rule)) ?></td>
                                    <td class="small text-muted"><?= e((string) $rule['notes']) ?></td>
                                    <td class="text-right">
                                        <?php if ($isAdmin): ?>
                                            <form method="post" action="index.php?page=paths&amp;view=rules<?= $device !== '' ? '&amp;device=' . e(urlencode($device)) : '' ?>" onsubmit="return confirm(<?= tj('Usunąć ten wpis?') ?>)">
                                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="rule_delete"><input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                                                <button class="btn btn-xs btn-outline-danger" title="<?= te('Usuń wpis') ?>"><i class="fas fa-trash"></i></button>
                                            </form>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endforeach; ?>
                        <?php if (!$shown): ?><tr><td colspan="8" class="text-muted"><?= te('Nie ma jeszcze żadnego wpisu') ?><?= $device !== '' ? ' ' . te('dla tego urządzenia') : '' ?>.</td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
        <div class="col-xl-5">
            <?php if ($isAdmin): ?>
            <div class="card card-primary card-outline" id="rule-form">
                <div class="card-header"><h3 class="card-title"><?= te('Nowy wpis') ?></h3></div>
                <div class="card-body pb-0">
                    <form method="get" action="index.php">
                        <input type="hidden" name="page" value="paths"><input type="hidden" name="view" value="rules">
                        <div class="form-group">
                            <label for="rule-device"><?= te('Urządzenie, na którym sieci się stykają') ?></label>
                            <select class="form-control" name="device" id="rule-device" onchange="this.form.submit()">
                                <option value="">— <?= te('wybierz') ?> —</option>
                                <?php foreach ($devices as $key => $label): ?><option value="<?= e($key) ?>" <?= $key === $device ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                            </select>
                            <small class="form-help"><?= te('Na liście są urządzenia z adresami w co najmniej dwóch sieciach. Po wyborze lista sieci zawęża się do sieci tego urządzenia.') ?></small>
                            <noscript><button class="btn btn-sm btn-default mt-1"><?= te('Wybierz') ?></button></noscript>
                        </div>
                    </form>
                </div>
                <form method="post" action="index.php?page=paths&amp;view=rules<?= $device !== '' ? '&amp;device=' . e(urlencode($device)) : '' ?>" autocomplete="off">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="rule_save"><input type="hidden" name="device" value="<?= e($device) ?>">
                    <div class="card-body pt-0">
                        <div class="form-row">
                            <div class="form-group col-md-6"><label for="rule-from"><?= te('Z sieci') ?></label><select class="form-control" name="from_network_id" id="rule-from" <?= $device === '' ? 'disabled' : '' ?>><?= $netOptions($from) ?></select></div>
                            <div class="form-group col-md-6"><label for="rule-to"><?= te('Do sieci') ?></label><select class="form-control" name="to_network_id" id="rule-to" <?= $device === '' ? 'disabled' : '' ?>><?= $netOptions($to) ?></select></div>
                        </div>
                        <div class="form-row">
                            <div class="form-group col-md-6">
                                <label for="rule-direction"><?= te('Kierunek') ?></label>
                                <select class="form-control" name="direction" id="rule-direction"><option value="one_way"><?= te('tylko z → do') ?></option><option value="both"><?= te('w obie strony') ?></option></select>
                            </div>
                            <div class="form-group col-md-6">
                                <label for="rule-action"><?= te('Dostęp') ?></label>
                                <select class="form-control" name="action_kind" id="rule-action"><option value="allow"><?= te('dostęp jest') ?></option><option value="deny"><?= te('brak dostępu (zablokowane)') ?></option></select>
                            </div>
                        </div>
                        <div class="form-row">
                            <div class="form-group col-md-6">
                                <label for="rule-protocol"><?= te('Protokół') ?></label>
                                <input class="form-control" name="protocol" id="rule-protocol" list="rule-protocols" maxlength="40" placeholder="<?= te('puste = dowolny') ?>">
                                <datalist id="rule-protocols"><?php foreach (['TCP', 'UDP', 'ICMP', 'SSH', 'HTTPS', 'HTTP', 'RDP', 'DNS', 'SMB', 'MSSQL', 'MySQL', 'PostgreSQL', 'SNMP', 'IPsec'] as $proto): ?><option value="<?= $proto ?>"></option><?php endforeach; ?></datalist>
                            </div>
                            <div class="form-group col-md-6"><label for="rule-port"><?= te('Port') ?></label><input class="form-control" name="port" id="rule-port" maxlength="60" placeholder="<?= te('np. 443 albo 8000-8100') ?>"></div>
                        </div>
                        <div class="form-group mb-0"><label for="rule-notes"><?= te('Uwagi') ?></label><input class="form-control" name="notes" id="rule-notes" maxlength="255" placeholder="<?= te('np. reguła zapory nr 12, NAT, tylko z VPN') ?>"></div>
                    </div>
                    <div class="card-footer"><button class="btn btn-primary" <?= $device === '' ? 'disabled' : '' ?>><i class="fas fa-plus mr-1"></i><?= te('Dodaj wpis') ?></button></div>
                </form>
            </div>
            <?php else: ?>
                <div class="alert alert-light border"><?= te('Wpisy może dodawać administrator.') ?></div>
            <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Krótkie podsumowanie wpisów urządzenia - do karty urządzenia (zakładka Routing). */
function render_reach_rules_summary(string $type, int $id): string
{
    $key = $type . ':' . $id;
    $list = reach_rules()[$key] ?? [];
    $html = '<div class="reach-device-rules mt-3"><h6 class="mb-2"><i class="fas fa-exchange-alt mr-1 text-muted"></i>' . te('Dostęp między sieciami (wpisy ręczne)') . '</h6>';
    if ($list) {
        $html .= '<ul class="small mb-2">';
        foreach ($list as $rule) {
            $html .= '<li>' . e((string) ($rule['from_cidr'] ?? t('dowolna sieć'))) . ' <i class="fas fa-' . ($rule['direction'] === 'both' ? 'arrows-alt-h' : 'long-arrow-alt-right') . ' mx-1"></i> ' . e((string) ($rule['to_cidr'] ?? t('dowolna sieć')))
                . ': ' . ($rule['action'] === 'deny' ? badge(t('brak dostępu'), 'danger') : badge(t('dostęp jest'), 'success')) . ' ' . e(reach_rule_what($rule))
                . (trim((string) $rule['notes']) !== '' ? ' <span class="text-muted">– ' . e((string) $rule['notes']) . '</span>' : '') . '</li>';
        }
        $html .= '</ul>';
    } else {
        $html .= '<p class="small text-muted mb-2">' . te('Brak wpisów. Tu można zaznaczyć, między którymi sieciami to urządzenie przepuszcza ruch, jakim protokołem i w którą stronę.') . '</p>';
    }
    return $html . '<a class="btn btn-xs btn-default" href="index.php?page=paths&amp;view=rules&amp;device=' . e(urlencode($key)) . '#rule-form"><i class="fas fa-pen mr-1"></i>' . te('Zarządzaj wpisami') . '</a>'
         . ' <a class="btn btn-xs btn-default" href="index.php?page=paths&amp;view=route&amp;a=' . e(urlencode($key)) . '"><i class="fas fa-directions mr-1"></i>' . te('Znajdź drogę z tego urządzenia') . '</a></div>';
}
