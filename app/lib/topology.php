<?php

/**
 * Mapa warstwowa: buduje graf infrastruktury (węzły + krawędzie) z bazy, tylko do odczytu.
 * Węzeł: id "tabela:ID", warstwa (layer), kolumna = lokalizacja (serwerownia), wiersz = rodzaj elementu.
 */

function topology_layers(): array
{
    // Stała kolejność i kolory warstw (kolor idzie za warstwą; kształt/ikona za rodzajem elementu).
    return [
        'locations' => ['label' => t('Lokalizacje'), 'color' => '#6c757d'],
        'servers' => ['label' => t('Serwery'), 'color' => '#2a78d6'],
        'netdev' => ['label' => t('Urządzenia sieciowe'), 'color' => '#eb6834'],
        'networks' => ['label' => t('Sieci'), 'color' => '#1baf7a'],
        'vlans' => ['label' => t('VLANy'), 'color' => '#eda100'],
        'systems' => ['label' => t('Projekty i aplikacje'), 'color' => '#e87ba4'],
        'vms' => ['label' => t('Maszyny VM'), 'color' => '#008300'],
        'cables' => ['label' => t('Kable / połączenia'), 'color' => '#343a40'],
        'discovered' => ['label' => t('Wykryte hosty'), 'color' => '#898781'],
        'paths' => ['label' => t('Ścieżki'), 'color' => '#0b0b0b'],
    ];
}

function topology_kinds(): array
{
    // rodzaj => [warstwa, etykieta, wiersz w układzie, kod ikony Font Awesome 5]
    return [
        'company' => ['locations', t('Firma'), 0, 'f1ad'],
        'data_center' => ['locations', t('Serwerownia'), 1, 'f3c5'],
        'rack' => ['locations', t('Szafa rack'), 2, 'f0c8'],
        'firewall' => ['netdev', t('Firewall'), 3, 'f3ed'],
        'router' => ['netdev', t('Router'), 4, 'f4d7'],
        'switch' => ['netdev', t('Switch'), 5, 'f6ff'],
        'network' => ['networks', t('Sieć'), 6, 'f7a2'],
        'vlan' => ['vlans', 'VLAN', 7, 'f02c'],
        'physical_server' => ['servers', t('Serwer fizyczny'), 8, 'f233'],
        'hypervisor' => ['servers', t('Wirtualizator'), 9, 'f5fd'],
        'vm' => ['vms', t('Maszyna VM'), 10, 'f108'],
        'discovered' => ['discovered', t('Wykryty host'), 10.5, 'f109'],
        'application' => ['systems', t('Aplikacja'), 11, 'f1b3'],
        'project' => ['systems', t('Projekt'), 12, 'f542'],
        'hop' => ['paths', t('Hop opisowy'), 2.5, 'f054'],   // nad urządzeniami sieciowymi: zwykle "użytkownik / VPN" na wejściu
    ];
}

function topology_table_exists(PDO $pdo, string $table): bool
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?');
    $stmt->execute([$table]);
    return (int) $stmt->fetchColumn() > 0;
}

function topology_name(string $type, int $id, ?string $fallback): string
{
    if (function_exists('entity_display_name')) {
        $name = (string) entity_display_name($type, $id, $fallback);
        if ($name !== '') {
            return $name;
        }
    }
    return (string) $fallback !== '' ? (string) $fallback : '#' . $id;
}

function topology_facts(array $pairs): array
{
    $out = [];
    foreach ($pairs as $label => $value) {
        $value = trim((string) $value);
        if ($value !== '') {
            $out[] = [$label, mb_strimwidth($value, 0, 160, '…')];
        }
    }
    return $out;
}

function topology_build(): array
{
    $pdo = db();
    $kinds = topology_kinds();
    $nodes = [];
    $edges = [];
    $edgeIndex = [];

    $addNode = function (string $table, int $id, string $kind, ?string $name, array $facts, ?int $dcId, ?int $companyId, ?string $url = null) use (&$nodes, $kinds) {
        $key = $table . ':' . $id;
        $nodes[$key] = [
            'id' => $key,
            'table' => $table,
            'kind' => $kind,
            'layer' => $kinds[$kind][0],
            'row' => $kinds[$kind][2],
            'label' => topology_name($table, $id, $name),
            'facts' => topology_facts($facts),
            'dc' => $dcId ?: null,
            'company' => $companyId ?: null,
            'url' => $url ?? entity_url($table, $id),
            'projects' => [],
        ];
        return $key;
    };
    // Krawędzie między tą samą parą w tej samej warstwie łączymy w jedną (etykiety/opisy się sumują).
    $addEdge = function (string $from, string $to, string $layer, string $kind, string $title = '', string $label = '', bool $merge = true, array $extra = []) use (&$edges, &$edgeIndex, &$nodes) {
        if (!isset($nodes[$from], $nodes[$to]) || $from === $to) {
            return;
        }
        $pair = $from < $to ? $from . '|' . $to : $to . '|' . $from;
        $key = $kind . '|' . $pair;
        if ($merge && isset($edgeIndex[$key])) {
            $i = $edgeIndex[$key];
            if ($title !== '' && !in_array($title, $edges[$i]['titles'], true) && count($edges[$i]['titles']) < 12) {
                $edges[$i]['titles'][] = $title;
            }
            return;
        }
        $edges[] = ['id' => 'e' . count($edges), 'from' => $from, 'to' => $to, 'layer' => $layer, 'kind' => $kind, 'label' => $label, 'titles' => $title !== '' ? [$title] : []] + $extra;
        if ($merge) {
            $edgeIndex[$key] = count($edges) - 1;
        }
    };

    /* ---------- Lokalizacje ---------- */
    $companies = [];
    foreach ($pdo->query('SELECT * FROM companies ORDER BY name') as $r) {
        $companies[(int) $r['id']] = $r['name'];
        $addNode('companies', (int) $r['id'], 'company', $r['name'], ['NIP / ID' => $r['tax_id'] ?? '', 'E-mail' => $r['contact_email'] ?? '', t('Telefon') => $r['phone'] ?? ''], null, (int) $r['id']);
    }
    $dcs = [];
    foreach ($pdo->query('SELECT * FROM data_centers ORDER BY name') as $r) {
        $dcs[(int) $r['id']] = ['name' => $r['name'], 'company' => (int) $r['company_id'], 'city' => (string) ($r['city'] ?? '')];
        $key = $addNode('data_centers', (int) $r['id'], 'data_center', $r['name'], [t('Miasto') => $r['city'] ?? '', t('Adres') => $r['address'] ?? '', t('Firma') => $companies[(int) $r['company_id']] ?? ''], (int) $r['id'], (int) $r['company_id']);
        $addEdge('companies:' . (int) $r['company_id'], $key, 'locations', 'contains');
    }
    $rackDc = [];
    foreach ($pdo->query('SELECT * FROM racks ORDER BY name') as $r) {
        $dcId = (int) $r['data_center_id'];
        $rackDc[(int) $r['id']] = $dcId;
        $key = $addNode('racks', (int) $r['id'], 'rack', $r['name'], [t('Serwerownia') => $dcs[$dcId]['name'] ?? '', t('Rząd / strefa') => $r['row_label'] ?? '', t('Wysokość') => $r['height_u'] ? $r['height_u'] . ' U' : ''], $dcId, $dcs[$dcId]['company'] ?? null);
        $addEdge('data_centers:' . $dcId, $key, 'locations', 'contains');
    }
    $companyOfDc = fn (?int $dcId) => $dcId ? ($dcs[$dcId]['company'] ?? null) : null;

    /* ---------- Urządzenia sieciowe ---------- */
    $deviceDc = [];
    foreach ($pdo->query('SELECT * FROM network_devices ORDER BY name') as $r) {
        $dcId = $r['rack_id'] ? ($rackDc[(int) $r['rack_id']] ?? null) : null;
        $deviceDc[(int) $r['id']] = $dcId;
        $kind = in_array($r['type'], ['switch', 'router', 'firewall'], true) ? $r['type'] : 'switch';
        $key = $addNode('network_devices', (int) $r['id'], $kind, $r['name'], [
            t('Typ') => $kinds[$kind][1],
            t('Model') => trim(($r['vendor'] ?? '') . ' ' . ($r['model'] ?? '')),
            t('Firmware') => $r['firmware'] ?? '',
            t('IP zarządzania') => $r['management_ip'] ?? '',
            t('Pozycja w szafie') => $r['rack_unit'] ?? '',
            t('Ostatni skan') => $r['last_scan_at'] ?? '',
        ], $dcId, $companyOfDc($dcId));
        if ($r['rack_id']) {
            $addEdge('racks:' . (int) $r['rack_id'], $key, 'locations', 'contains', t('w szafie') . ($r['rack_unit'] ? ' ' . $r['rack_unit'] : ''));
        }
    }

    /* ---------- Serwery, wirtualizatory, VM ---------- */
    $serverDc = [];
    foreach ($pdo->query('SELECT * FROM physical_servers ORDER BY hostname') as $r) {
        if ($r['hostname'] === 'agent-discovered-host') {
            continue;   // techniczny host-zaślepka dla VM bez znanego wirtualizatora
        }
        $dcId = $r['rack_id'] ? ($rackDc[(int) $r['rack_id']] ?? null) : null;
        $serverDc[(int) $r['id']] = $dcId;
        $key = $addNode('physical_servers', (int) $r['id'], 'physical_server', $r['hostname'], [
            t('Sprzęt') => trim(($r['vendor'] ?? '') . ' ' . ($r['model'] ?? '')),
            'S/N' => $r['serial_number'] ?? '',
            'CPU' => $r['cpu'] ?? '',
            'RAM' => $r['ram_gb'] ? $r['ram_gb'] . ' GB' : '',
            t('IP zarządzania') => $r['management_ip'] ?? '',
            t('Pozycja w szafie') => $r['rack_unit'] ?? '',
        ], $dcId, $companyOfDc($dcId));
        if ($r['rack_id']) {
            $addEdge('racks:' . (int) $r['rack_id'], $key, 'locations', 'contains', t('w szafie') . ($r['rack_unit'] ? ' ' . $r['rack_unit'] : ''));
        }
    }
    $hvDc = [];
    foreach ($pdo->query('SELECT * FROM hypervisors ORDER BY name') as $r) {
        if ($r['name'] === 'agent-discovered') {
            continue;
        }
        $dcId = $serverDc[(int) $r['physical_server_id']] ?? null;
        $hvDc[(int) $r['id']] = $dcId;
        $key = $addNode('hypervisors', (int) $r['id'], 'hypervisor', $r['name'], [
            t('Typ') => strtoupper((string) $r['type']) . ' ' . ($r['version'] ?? ''),
            t('IP zarządzania') => $r['management_ip'] ?? '',
            'CPU' => $r['cpu_usage_percent'] !== null ? $r['cpu_usage_percent'] . '%' : '',
            'RAM' => $r['memory_usage_percent'] !== null ? $r['memory_usage_percent'] . '%' : '',
            t('Datastore') => $r['storage_usage_percent'] !== null ? $r['storage_usage_percent'] . '%' : '',
            'VM' => $r['vm_total'] !== null ? (int) $r['vm_running'] . ' ' . t('włączonych') . ' / ' . (int) $r['vm_total'] : '',
            t('Ostatni skan') => $r['last_agent_scan_at'] ?? '',
        ], $dcId, $companyOfDc($dcId));
        $addEdge('physical_servers:' . (int) $r['physical_server_id'], $key, 'servers', 'virt', t('wirtualizator na serwerze'));
    }
    $vmDc = [];
    foreach ($pdo->query('SELECT * FROM virtual_machines ORDER BY name') as $r) {
        $dcId = $hvDc[(int) $r['hypervisor_id']] ?? null;
        $vmDc[(int) $r['id']] = $dcId;
        $key = $addNode('virtual_machines', (int) $r['id'], 'vm', $r['name'], [
            t('Stan') => $r['power_state'] ?? '',
            t('System') => ($r['guest_os'] ?? '') ?: ($r['os_type'] ?? ''),
            t('Adres IP') => $r['ip_address'] ?? '',
            t('Zasoby') => trim(($r['cpu_count'] ? $r['cpu_count'] . ' vCPU ' : '') . ($r['ram_gb'] ? $r['ram_gb'] . ' GB RAM ' : '') . ($r['storage_gb'] ? $r['storage_gb'] . ' ' . t('GB dysk') : '')),
            'CPU' => ($r['cpu_usage_percent'] ?? null) !== null ? $r['cpu_usage_percent'] . '%' : '',
            'RAM' => ($r['memory_usage_percent'] ?? null) !== null ? $r['memory_usage_percent'] . '%' : '',
        ], $dcId, $companyOfDc($dcId));
        $addEdge('hypervisors:' . (int) $r['hypervisor_id'], $key, 'vms', 'virt', t('VM na wirtualizatorze'));
    }

    /* ---------- Sieci i VLANy ---------- */
    $networkDcVotes = [];
    $vlanDcVotes = [];
    $vote = function (array &$votes, int $id, ?int $dcId) {
        if ($dcId) {
            $votes[$id][$dcId] = ($votes[$id][$dcId] ?? 0) + 1;
        }
    };
    $memberRows = [
        'vm' => $pdo->query('SELECT virtual_machine_id AS owner, network_id, interface_name, ip_address FROM virtual_machine_networks')->fetchAll(),
        'ps' => $pdo->query('SELECT physical_server_id AS owner, network_id, interface_name, ip_address, switch_device_id, switch_port FROM physical_server_networks')->fetchAll(),
        'nd' => $pdo->query('SELECT network_device_id AS owner, network_id, name AS interface_name, ip_address FROM network_device_interfaces WHERE network_id IS NOT NULL')->fetchAll(),
    ];
    foreach ($memberRows['vm'] as $r) {
        $vote($networkDcVotes, (int) $r['network_id'], $vmDc[(int) $r['owner']] ?? null);
    }
    foreach ($memberRows['ps'] as $r) {
        $vote($networkDcVotes, (int) $r['network_id'], $serverDc[(int) $r['owner']] ?? null);
    }
    foreach ($memberRows['nd'] as $r) {
        $vote($networkDcVotes, (int) $r['network_id'], $deviceDc[(int) $r['owner']] ?? null);
    }
    $single = function (array $votes): ?int {
        return count($votes) === 1 ? (int) array_key_first($votes) : null;   // w kilku serwerowniach → kolumna "wspólne"
    };

    $networkDc = [];
    $networkVlan = [];
    $networkZone = [];
    foreach ($pdo->query('SELECT * FROM networks ORDER BY cidr') as $r) {
        $id = (int) $r['id'];
        $dcId = $r['data_center_id'] ? (int) $r['data_center_id'] : $single($networkDcVotes[$id] ?? []);
        $networkDc[$id] = $dcId;
        $networkZone[$id] = (int) $r['zone_id'];
        $networkVlan[$id] = $r['vlan_id'] ? (int) $r['vlan_id'] : null;
        $addNode('networks', $id, 'network', $r['cidr'], [
            t('Nazwa') => $r['name'],
            'CIDR' => $r['cidr'],
            t('Brama') => $r['gateway'] ?? '',
            t('Przeznaczenie') => $r['purpose'] ?? '',
            t('Strefa sieciowa') => zones_all()[(int) $r['zone_id']]['name'] ?? '',
        ], $dcId, $r['company_id'] ? (int) $r['company_id'] : $companyOfDc($dcId), entity_url('networks', $id, 'network-members'));
        if ($r['vlan_id']) {
            $vote($vlanDcVotes, (int) $r['vlan_id'], $dcId);
        }
    }

    $vlanMembers = $pdo->query('SELECT * FROM vlan_members')->fetchAll();
    $memberTable = ['network_device' => 'network_devices', 'physical_server' => 'physical_servers', 'hypervisor' => 'hypervisors', 'virtual_machine' => 'virtual_machines'];
    $memberDc = ['network_device' => $deviceDc, 'physical_server' => $serverDc, 'hypervisor' => $hvDc, 'virtual_machine' => $vmDc];
    foreach ($vlanMembers as $r) {
        $vote($vlanDcVotes, (int) $r['vlan_id'], $memberDc[$r['member_type']][(int) $r['member_id']] ?? null);
    }
    foreach ($pdo->query('SELECT * FROM vlans ORDER BY vlan_tag') as $r) {
        $id = (int) $r['id'];
        $dcId = $single($vlanDcVotes[$id] ?? []);
        $name = 'VLAN ' . $r['vlan_tag'] . ($r['name'] !== 'VLAN ' . $r['vlan_tag'] ? ' ' . $r['name'] : '');
        $addNode('vlans', $id, 'vlan', $name, ['Tag' => $r['vlan_tag'], t('Nazwa') => $r['name'], t('Podsieć') => $r['subnet'] ?? '', t('Brama') => $r['gateway'] ?? ''], $dcId, $companyOfDc($dcId), entity_url('vlans', $id, 'vlan-members'));
    }
    foreach ($networkVlan as $networkId => $vlanId) {
        if ($vlanId) {
            $addEdge('networks:' . $networkId, 'vlans:' . $vlanId, 'vlans', 'vlan-net', t('sieć w VLANie'));
        }
    }

    // Adresacja: interfejs elementu → sieć
    $serverCables = [];
    foreach ($memberRows['vm'] as $r) {
        $addEdge('virtual_machines:' . (int) $r['owner'], 'networks:' . (int) $r['network_id'], 'networks', 'addr', trim(($r['interface_name'] ?? '') . ' ' . ($r['ip_address'] ?? '')));
    }
    foreach ($memberRows['ps'] as $r) {
        $addEdge('physical_servers:' . (int) $r['owner'], 'networks:' . (int) $r['network_id'], 'networks', 'addr', trim(($r['interface_name'] ?? '') . ' ' . ($r['ip_address'] ?? '')));
        if ($r['switch_device_id']) {
            // Jeden kabel = jeden port switcha; kilka sieci (bond0.20, bond0.30) na tym samym porcie to nadal jeden kabel.
            $from = 'physical_servers:' . (int) $r['owner'];
            $to = 'network_devices:' . (int) $r['switch_device_id'];
            $port = trim((string) ($r['switch_port'] ?? ''));
            $iface = trim((string) ($r['interface_name'] ?? ''));
            $cableKey = $from . '|' . $to . '|' . $port;
            if (isset($serverCables[$cableKey])) {
                $i = $serverCables[$cableKey];
                if ($iface !== '' && !in_array($iface, $edges[$i]['ifaces'], true)) {
                    $edges[$i]['ifaces'][] = $iface;
                    $edges[$i]['titles'] = [implode(', ', $edges[$i]['ifaces']) . ' ↔ ' . $port];
                }
            } elseif (isset($nodes[$from], $nodes[$to])) {
                $addEdge($from, $to, 'cables', 'cable', trim($iface . ' ↔ ' . $port, ' ↔') ?: t('kabel do switcha'), $port, false, ['ifaces' => $iface !== '' ? [$iface] : []]);
                $serverCables[$cableKey] = count($edges) - 1;
            }
        }
    }
    foreach ($memberRows['nd'] as $r) {
        $addEdge('network_devices:' . (int) $r['owner'], 'networks:' . (int) $r['network_id'], 'networks', 'addr', trim(($r['interface_name'] ?? '') . ' ' . ($r['ip_address'] ?? '')));
    }
    foreach ($vlanMembers as $r) {
        $table = $memberTable[$r['member_type']] ?? null;
        if ($table) {
            $addEdge($table . ':' . (int) $r['member_id'], 'vlans:' . (int) $r['vlan_id'], 'vlans', 'vlan', trim(($r['interface_name'] ?? '') . ' (' . $r['mode'] . ')'));
        }
    }

    /* ---------- Kable / połączenia między urządzeniami ---------- */
    $vlanTags = $pdo->query('SELECT id, vlan_tag FROM vlans')->fetchAll(PDO::FETCH_KEY_PAIR);
    foreach ($pdo->query('SELECT * FROM network_links ORDER BY id') as $r) {
        $tags = [];
        if (!empty($r['vlan_tags'])) {
            $tags[] = 'VLAN ' . $r['vlan_tags'];
        } elseif ($r['vlan_id'] && isset($vlanTags[$r['vlan_id']])) {
            $tags[] = 'VLAN ' . $vlanTags[$r['vlan_id']];
        }
        if (!empty($r['native_vlan'])) {
            $tags[] = 'native ' . $r['native_vlan'];
        }
        $mode = (string) ($r['link_mode'] ?? '');
        $ports = trim(($r['from_port'] ?? '') . ' ↔ ' . ($r['to_port'] ?? ''), ' ↔');
        $label = trim($ports . ($tags ? "\n" . ($mode === 'trunk' ? 'trunk ' : '') . implode(', ', $tags) : ''));
        $title = trim($r['name'] . ': ' . $ports . ($mode !== '' ? ' · ' . $mode : '') . ($tags ? ' · ' . implode(', ', $tags) : '') . (!empty($r['cable_type']) ? ' · ' . $r['cable_type'] : ''));
        // Każdy kabel to osobna krawędź (dwa urządzenia mogą mieć kilka połączeń).
        $addEdge('network_devices:' . (int) $r['from_device_id'], 'network_devices:' . (int) $r['to_device_id'], 'cables', 'cable', $title, $label, false);
    }

    /* ---------- Połączenia wykryte: urządzenie widzi MAC hosta (ten sam VLAN albo segment bez tagu) ---------- */
    if (topology_table_exists($pdo, 'l2_links')) {
        $hostRows = [];
        if (topology_table_exists($pdo, 'discovered_hosts')) {
            foreach ($pdo->query('SELECT * FROM discovered_hosts WHERE status <> "ignored" AND entity_id IS NULL') as $h) {
                $hostRows[(int) $h['id']] = $h;
            }
        }
        foreach ($pdo->query('SELECT * FROM l2_links ORDER BY network_device_id, direct DESC, id') as $l) {
            $from = 'network_devices:' . (int) $l['network_device_id'];
            $medium = $l['vlan_tag'] ? 'VLAN ' . (int) $l['vlan_tag'] : t('bez VLAN');
            $title = trim(($l['interface_name'] !== '' ? $l['interface_name'] . ' · ' : '') . $medium . ' · ' . ($l['direct'] ? t('bezpośrednio') : t('ten sam segment')) . ' · MAC ' . $l['peer_mac']);
            $label = trim(($l['interface_name'] !== '' ? $l['interface_name'] . "\n" : '') . $medium);
            if ($l['peer_type'] && $l['peer_id']) {
                $addEdge($from, $l['peer_type'] . ':' . (int) $l['peer_id'], 'cables', 'l2', $title, $label);
                continue;
            }
            $hostId = (int) ($l['discovered_host_id'] ?? 0);
            if (!$hostId || !isset($hostRows[$hostId])) {
                continue;
            }
            $h = $hostRows[$hostId];
            $key = 'discovered_hosts:' . $hostId;
            if (!isset($nodes[$key])) {
                $dcId = $deviceDc[(int) $l['network_device_id']] ?? null;
                $nodes[$key] = [
                    'id' => $key, 'table' => 'discovered_hosts', 'kind' => 'discovered', 'layer' => 'discovered', 'row' => $kinds['discovered'][2],
                    'label' => (string) ($h['hostname'] ?: $h['ip']),
                    'facts' => topology_facts(['IP' => $h['ip'], t('Sieć') => host_net_label((string) $h['net']), 'MAC' => $h['mac'] ?? '', 'System (' . ($h['os_confidence'] === 'confirmed' ? t('potwierdzony') : t('przypuszczenie')) . ')' => $h['os_guess'] ?? '', 'Ping' => $h['last_ping_ok'] === null ? '' : ((int) $h['last_ping_ok'] ? t('odpowiada') : t('brak odpowiedzi')), t('Ostatnio widziany') => $h['last_seen_at'] ?? '']),
                    'dc' => $dcId ?: null, 'company' => !empty($h['company_id']) ? (int) $h['company_id'] : $companyOfDc($dcId), 'url' => 'index.php?page=discovery&host=' . $hostId . '#host-form', 'projects' => [],
                ];
            }
            $addEdge($from, $key, 'discovered', 'l2', $title, $label);
        }
    }

    /* ---------- Projekty i aplikacje ---------- */
    $appVm = [];
    foreach ($pdo->query('SELECT * FROM applications ORDER BY name') as $r) {
        $dcId = $vmDc[(int) $r['virtual_machine_id']] ?? null;
        $appVm[(int) $r['id']] = (int) $r['virtual_machine_id'];
        $key = $addNode('applications', (int) $r['id'], 'application', $r['name'], [t('Typ') => $r['type'] ?? '', t('Wersja') => $r['version'] ?? '', t('Port') => $r['port'] ?? '', t('Konfiguracja') => $r['config_path'] ?? ''], $dcId, $companyOfDc($dcId));
        $addEdge($key, 'virtual_machines:' . (int) $r['virtual_machine_id'], 'systems', 'app-vm', t('aplikacja na VM'));
    }
    $projectDcVotes = [];
    $projectLinks = $pdo->query('SELECT * FROM project_links')->fetchAll();
    foreach ($projectLinks as $r) {
        $vmId = match ($r['entity_type']) {
            'applications' => $appVm[(int) $r['entity_id']] ?? 0,
            'virtual_machines' => (int) $r['entity_id'],
            default => 0,
        };
        $vote($projectDcVotes, (int) $r['project_id'], $vmDc[$vmId] ?? null);
    }
    foreach ($pdo->query('SELECT * FROM projects ORDER BY name') as $r) {
        $id = (int) $r['id'];
        $dcId = $single($projectDcVotes[$id] ?? []);
        $addNode('projects', $id, 'project', $r['name'], [t('Krytyczność') => $r['criticality'] ?? '', t('Właściciel') => $r['owner'] ?? '', t('Firma') => $companies[(int) $r['company_id']] ?? '', t('Opis') => $r['description'] ?? ''], $dcId, (int) $r['company_id'], 'index.php?page=project&id=' . $id);
        $nodes['projects:' . $id]['projects'][] = $id;
    }
    foreach ($projectLinks as $r) {
        $addEdge('projects:' . (int) $r['project_id'], $r['entity_type'] . ':' . (int) $r['entity_id'], 'systems', 'sys', (string) ($r['notes'] ?? ''));
    }

    /* ---------- Ścieżki dostępu ---------- */
    $paths = [];
    $addPath = function (string $pathId, string $name, string $description, array $hops) use (&$paths, &$nodes, &$edges, $kinds) {
        // $hops: [[nodeKey|null, label, edgeLabel, edgeTitle], ...] w kolejności
        $chain = [];
        foreach ($hops as $index => $hop) {
            [$key, $label] = $hop;
            if ($key === null || !isset($nodes[$key])) {
                $key = 'hop:' . $pathId . ':' . $index;
                $nodes[$key] = ['id' => $key, 'table' => '', 'kind' => 'hop', 'layer' => 'paths', 'row' => $kinds['hop'][2], 'label' => $label !== '' ? $label : 'hop ' . ($index + 1), 'facts' => topology_facts([t('Ścieżka') => $name, t('Opis') => $hop[3] ?? '']), 'dc' => null, 'company' => null, 'url' => 'index.php?page=paths', 'projects' => []];
            }
            $chain[] = $key;
        }
        // Hop opisowy (bez elementu w bazie) stawiamy w kolumnie najbliższego sąsiada ze znaną lokalizacją.
        foreach ($chain as $index => $key) {
            if ($nodes[$key]['kind'] !== 'hop' || $nodes[$key]['dc']) {
                continue;
            }
            for ($distance = 1; $distance < count($chain); $distance++) {
                foreach ([$index + $distance, $index - $distance] as $other) {
                    if (isset($chain[$other]) && !empty($nodes[$chain[$other]]['dc'])) {
                        $nodes[$key]['dc'] = $nodes[$chain[$other]]['dc'];
                        $nodes[$key]['company'] = $nodes[$chain[$other]]['company'];
                        break 2;
                    }
                }
            }
        }
        $pathEdges = [];
        for ($i = 1; $i < count($chain); $i++) {
            if ($chain[$i] === $chain[$i - 1]) {
                continue;
            }
            $edgeId = 'p' . count($edges);
            $edges[] = ['id' => $edgeId, 'from' => $chain[$i - 1], 'to' => $chain[$i], 'layer' => 'paths', 'kind' => 'path', 'label' => (string) ($hops[$i][2] ?? ''), 'titles' => array_values(array_filter([$name . ' · ' . t('krok') . ' ' . $i, (string) ($hops[$i][3] ?? '')])), 'path' => $pathId];
            $pathEdges[] = $edgeId;
        }
        if ($chain) {
            $paths[] = ['id' => $pathId, 'name' => $name, 'description' => $description, 'nodes' => array_values(array_unique($chain)), 'edges' => $pathEdges];
        }
    };

    $hasNewPaths = false;
    if (topology_table_exists($pdo, 'access_paths') && topology_table_exists($pdo, 'access_path_hops')) {
        try {
            $hopRows = [];
            foreach ($pdo->query('SELECT * FROM access_path_hops ORDER BY access_path_id, seq, id') as $r) {
                $hopRows[(int) $r['access_path_id']][] = $r;
            }
            foreach ($pdo->query('SELECT * FROM access_paths ORDER BY name') as $p) {
                $hops = [];
                foreach ($hopRows[(int) $p['id']] ?? [] as $r) {
                    $key = ($r['entity_type'] && $r['entity_id']) ? $r['entity_type'] . ':' . (int) $r['entity_id'] : null;
                    $how = trim(($r['method'] ?? '') . ' ' . trim(($r['protocol'] ?? '') . ($r['port'] ? '/' . $r['port'] : '')));
                    $hops[] = [$key, (string) ($r['label'] ?? ''), $how, trim((string) ($r['notes'] ?? ''))];
                }
                if ($hops) {
                    $hasNewPaths = true;
                    $addPath('ap' . (int) $p['id'], (string) $p['name'], (string) ($p['description'] ?? ''), $hops);
                }
            }
        } catch (Throwable $e) {
            // Tabele w trakcie tworzenia / inny schemat - traktujemy jak brak ścieżek.
        }
    }
    if (!$hasNewPaths && topology_table_exists($pdo, 'system_paths')) {
        // Starsze ścieżki (system_paths): hopy opisane tekstem - dopasowujemy nazwy do znanych elementów.
        $byName = [];
        foreach ($nodes as $key => $node) {
            if (in_array($node['kind'], ['firewall', 'router', 'switch', 'vm', 'physical_server', 'hypervisor'], true)) {
                $byName[mb_strtolower($node['label'])] = $key;
            }
        }
        $resolve = fn (?string $label) => $byName[mb_strtolower(trim((string) $label))] ?? null;
        $rows = [];
        foreach ($pdo->query('SELECT sp.*, m.project_id, p.name AS project_name FROM system_paths sp JOIN system_project_map m ON m.business_system_id = sp.business_system_id JOIN projects p ON p.id = m.project_id ORDER BY m.project_id, sp.sequence_no, sp.id') as $r) {
            $rows[(int) $r['project_id']][] = $r;
        }
        foreach ($rows as $projectId => $list) {
            $hops = [[$resolve($list[0]['from_label']), (string) $list[0]['from_label'], '', '']];
            foreach ($list as $r) {
                $how = trim(($r['protocol'] ?? '') . ($r['port'] ? '/' . $r['port'] : ''));
                $hops[] = [$resolve($r['to_label']), (string) $r['to_label'], $how, trim((string) ($r['notes'] ?? ''))];
            }
            $addPath('sp' . $projectId, t('Dostęp do') . ': ' . $list[0]['project_name'], t('Ścieżka z dotychczasowych hopów projektu.'), $hops);
        }
    }

    /* ---------- Projekty (jeśli są) ---------- */
    $projects = [];
    if (topology_table_exists($pdo, 'projects') && topology_table_exists($pdo, 'project_links')) {
        try {
            foreach ($pdo->query('SELECT pl.project_id, pl.entity_type, pl.entity_id, p.name FROM project_links pl JOIN projects p ON p.id = pl.project_id ORDER BY p.name') as $r) {
                $key = $r['entity_type'] . ':' . (int) $r['entity_id'];
                if (isset($nodes[$key])) {
                    $nodes[$key]['projects'][] = (int) $r['project_id'];
                    $projects[(int) $r['project_id']] = $r['name'];
                }
            }
        } catch (Throwable $e) {
        }
    }

    /* ---------- Kolumny układu: serwerownie (pogrupowane firmami) + kolumna wspólna ---------- */
    $columns = [];
    $sortedDcs = $dcs;
    uasort($sortedDcs, fn ($a, $b) => [$companies[$a['company']] ?? '', $a['name']] <=> [$companies[$b['company']] ?? '', $b['name']]);
    foreach ($sortedDcs as $dcId => $dc) {
        $columns[] = ['id' => (int) $dcId, 'label' => $dc['name'], 'sub' => trim(($companies[$dc['company']] ?? '') . ($dc['city'] !== '' ? ' · ' . $dc['city'] : '')), 'company' => $dc['company']];
    }
    $columns[] = ['id' => 0, 'label' => t('Wspólne / bez lokalizacji'), 'sub' => t('elementy w kilku serwerowniach albo nieprzypisane'), 'company' => null];

    // Firma: kolumna pierwszej jej serwerowni (żeby stała nad swoimi lokalizacjami)
    foreach ($nodes as $key => &$node) {
        if ($node['kind'] === 'company') {
            foreach ($columns as $column) {
                if ($column['company'] === $node['company']) {
                    $node['dc'] = $column['id'];
                    break;
                }
            }
        }
    }
    unset($node);

    /* ---------- Układ według stref sieciowych: 0 = bez strefy, -1 = w kilku strefach ---------- */
    $zones = zones_all();
    foreach ($nodes as $key => &$node) {
        $id = (int) substr((string) strrchr($key, ':'), 1);
        $node['zones'] = array_values(array_filter(array_map('intval', match ($node['table']) {
            'networks' => [$networkZone[$id] ?? 0],
            'vlans' => array_unique(array_intersect_key($networkZone, array_filter($networkVlan, fn ($vlan) => $vlan === $id))),
            'applications' => array_keys(zones_of('virtual_machines', $appVm[$id] ?? 0)),
            default => array_keys(zones_of((string) $node['table'], $id)),
        }), fn ($zone) => isset($zones[$zone])));
        $node['zone'] = count($node['zones']) > 1 ? -1 : ($node['zones'][0] ?? 0);
        if ($node['zones'] && $node['table'] !== 'networks') {
            $node['facts'][] = [t('Strefy sieciowe'), implode(', ', array_map(fn ($zone) => $zones[$zone]['name'], $node['zones']))];
        }
    }
    unset($node);
    $zoneColumns = [];
    foreach ($zones as $id => $zone) {
        $zoneColumns[] = ['id' => $id, 'label' => $zone['name'], 'sub' => (string) $zone['description'], 'color' => (string) $zone['color']];
    }
    $zoneColumns[] = ['id' => -1, 'label' => t('Kilka stref'), 'sub' => t('urządzenia łączące strefy'), 'color' => ''];
    $zoneColumns[] = ['id' => 0, 'label' => t('Bez strefy'), 'sub' => t('sieci i elementy bez przypisanej strefy'), 'color' => ''];

    $kindMeta = [];
    foreach ($kinds as $kind => [$layer, $label, $row, $icon]) {
        $kindMeta[$kind] = ['layer' => $layer, 'label' => $label, 'row' => $row, 'icon' => $icon];
    }
    $companyList = [];
    foreach ($companies as $id => $name) {
        $companyList[] = ['id' => $id, 'name' => $name];
    }
    $projectList = [];
    foreach ($projects as $id => $name) {
        $projectList[] = ['id' => $id, 'name' => $name];
    }

    // Filtr globalny z górnego paska: zostają węzły pasujące do filtra i połączenia między nimi.
    if (function_exists('scope_filter_active') && scope_filter_active()) {
        $hostRowsById = [];
        if (topology_table_exists($pdo, 'discovered_hosts')) {
            foreach ($pdo->query('SELECT * FROM discovered_hosts') as $h) {
                $hostRowsById[(int) $h['id']] = $h;
            }
        }
        $hostMap = $hostRowsById ? discovery_assign_map($pdo, array_values($hostRowsById)) : [];
        foreach ($nodes as $key => $node) {
            $nodeId = (int) substr((string) strrchr($key, ':'), 1);
            if (($node['table'] ?? '') === 'discovered_hosts') {
                $keep = isset($hostRowsById[$nodeId]) && scope_filter_host($hostRowsById[$nodeId], $hostMap[$nodeId] ?? []);
            } else {
                $keep = ($node['table'] ?? '') === '' || scope_filter_allows((string) $node['table'], $nodeId);
            }
            if (!$keep) {
                unset($nodes[$key]);
            }
        }
        $edges = array_values(array_filter($edges, fn ($edge) => isset($nodes[$edge['from']], $nodes[$edge['to']])));
    }

    return [
        'layers' => topology_layers(),
        'kinds' => $kindMeta,
        'columns' => $columns,
        'zoneColumns' => $zoneColumns,
        'companies' => $companyList,
        'projects' => $projectList,
        'nodes' => array_values($nodes),
        'edges' => $edges,
        'paths' => $paths,
        'generated_at' => date('Y-m-d H:i:s'),
    ];
}
