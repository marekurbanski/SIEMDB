<?php

function normalize_agent_payload(string $raw): array
{
    $raw = trim($raw);
    if ($raw === '') {
        throw new RuntimeException('Pusty plik lub tekst.');
    }

    $json = json_decode($raw, true);
    if (is_array($json)) {
        return agent_normalize_json_lists($json);
    }

    libxml_use_internal_errors(true);
    $xml = simplexml_load_string($raw, 'SimpleXMLElement', LIBXML_NOCDATA);
    if (!$xml) {
        throw new RuntimeException('Nieprawidłowy JSON/XML agenta.');
    }

    $payload = [
        'token' => (string) ($xml['token'] ?? $xml->token ?? 'manual-import'),
        'agent_uid' => (string) ($xml['agent_uid'] ?? ''),
        'hostname' => (string) ($xml->host->hostname ?? $xml->hostname ?? ''),
        'primary_ip' => (string) ($xml->host->primary_ip ?? $xml->primary_ip ?? ''),
        'host_role' => (string) ($xml->host['role'] ?? $xml->host->role ?? 'linux'),
        'hypervisor_type' => (string) ($xml->host['hypervisor_type'] ?? $xml->host->hypervisor_type ?? ''),
        'role_source' => (string) ($xml->host['role_source'] ?? ''),
        'os' => [
            'name' => (string) ($xml->os->name ?? ''),
            'version' => (string) ($xml->os->version ?? ''),
            'codename' => (string) ($xml->os->codename ?? ''),
        ],
        'kernel' => (string) ($xml->host->kernel ?? $xml->kernel ?? ''),
        'cpu' => (string) ($xml->hardware->cpu ?? $xml->cpu ?? ''),
        'ram_mb' => (int) ($xml->hardware->memory_mb ?? $xml->ram_mb ?? 0),
        'disks' => [],
        'firewall' => ['summary' => (string) ($xml->firewall->summary ?? '')],
        'ports' => [],
        'interfaces' => [],
        'neighbors' => [],
        'routes' => [],
        'packages' => [],
        'services' => [],
        'local_users' => [],
        'vlans' => [],
        'hypervisor_inventory' => ['summary' => [], 'datastores' => [], 'vms' => [], 'portgroups' => [], 'vmkernel' => []],
        'raw_xml' => $raw,
    ];

    foreach ($xml->storage->disk ?? [] as $disk) {
        $payload['disks'][] = ['fs' => (string) $disk['fs'], 'size' => (string) $disk['size'], 'used' => (string) $disk['used'], 'used_percent' => (string) $disk['used_percent'], 'mount' => (string) $disk['mount']];
    }
    foreach ($xml->network->interfaces->interface ?? [] as $iface) {
        $payload['interfaces'][] = ['name' => (string) $iface['name'], 'address' => (string) $iface['address'], 'family' => (string) $iface['family'], 'vlan' => (string) $iface['vlan'], 'mac' => (string) $iface['mac']];
    }
    foreach ($xml->network->interfaces->vlan ?? [] as $vlan) {
        $payload['vlans'][] = ['interface' => (string) $vlan['interface'], 'id' => (string) $vlan['id'], 'mode' => (string) $vlan['mode'], 'flags' => (string) $vlan['flags']];
    }
    foreach ($xml->network->neighbors->neighbor ?? [] as $neighbor) {
        $payload['neighbors'][] = ['ip' => (string) $neighbor['ip'], 'mac' => (string) $neighbor['mac'], 'dev' => (string) $neighbor['dev'], 'state' => (string) $neighbor['state']];
    }
    foreach ($xml->network->routes->route ?? [] as $route) {
        $payload['routes'][] = ['value' => (string) $route];
    }
    foreach ($xml->ports->port ?? [] as $port) {
        $payload['ports'][] = ['protocol' => (string) ($port['protocol'] ?: 'tcp'), 'port' => (int) $port['number'], 'service' => (string) $port['service'], 'address' => (string) $port['address'],
            'process' => (string) $port['process'], 'user' => (string) $port['user'], 'unit' => (string) $port['unit'], 'exe' => (string) $port['exe'], 'cmd' => (string) $port['cmd']];
    }
    if (isset($xml->packages)) {
        // Suma kontrolna listy; "unchanged" = agent pominął listę, bo jest taka sama jak ostatnio wysłana.
        $payload['packages_hash'] = strtolower(trim((string) $xml->packages['hash']));
        $payload['packages_unchanged'] = (string) $xml->packages['unchanged'] === '1';
    }
    foreach ($xml->packages->package ?? [] as $pkg) {
        $payload['packages'][] = (string) $pkg;
    }
    foreach ($xml->services->service ?? [] as $svc) {
        $payload['services'][] = (string) $svc;
    }
    // Wersje podane przez same programy ("apache2 -v", "php -v") - sekcja jest tylko w nowszych agentach.
    if (isset($xml->software)) {
        $payload['software'] = [];
        foreach ($xml->software->program ?? [] as $program) {
            $payload['software'][] = ['name' => (string) $program['name'], 'output' => (string) $program];
        }
    }
    // Sprzęt z DMI: BIOS / UEFI, płyta główna, wersja produktu.
    foreach (['sys_vendor', 'product_name', 'product_version', 'bios_vendor', 'bios_version', 'bios_date', 'board_vendor', 'board_name', 'board_version'] as $dmiKey) {
        if (isset($xml->hardware->{$dmiKey})) {
            $payload['hardware'][$dmiKey] = (string) $xml->hardware->{$dmiKey};
        }
    }
    foreach ($xml->local_users->local_user ?? [] as $user) {
        $login = trim((string) $user['login']);
        if ($login === '') {
            continue;
        }
        $payload['local_users'][] = [
            'login' => $login,
            'uid' => (string) $user['uid'],
            'gid' => (string) $user['gid'],
            'gecos' => (string) $user['gecos'],
            'home' => (string) $user['home'],
            'shell' => (string) $user['shell'],
            'active' => ((string) $user['active']) !== '0',
            'is_root' => ((string) $user['is_root']) === '1',
            'is_technical' => ((string) $user['is_technical']) === '1',
            'access_level' => ((string) $user['access_level']) === 'admin' ? 'admin' : 'user',
        ];
    }
    if (isset($xml->hypervisor_inventory)) {
        $summary = $xml->hypervisor_inventory->summary ?? null;
        if ($summary) {
            foreach ($summary->attributes() as $name => $value) {
                $payload['hypervisor_inventory']['summary'][(string) $name] = (string) $value;
            }
        }
        foreach ($xml->hypervisor_inventory->datastores->datastore ?? [] as $datastore) {
            $row = [];
            foreach ($datastore->attributes() as $name => $value) {
                $row[(string) $name] = (string) $value;
            }
            $payload['hypervisor_inventory']['datastores'][] = $row;
        }
        foreach ($xml->hypervisor_inventory->vms->vm ?? [] as $vm) {
            $row = [];
            foreach ($vm->attributes() as $name => $value) {
                $row[(string) $name] = (string) $value;
            }
            if (trim((string) ($row['name'] ?? '')) !== '') {
                $payload['hypervisor_inventory']['vms'][] = $row;
            }
        }
        foreach ($xml->hypervisor_inventory->portgroups->portgroup ?? [] as $pg) {
            $payload['hypervisor_inventory']['portgroups'][] = ['name' => (string) $pg['name'], 'vswitch' => (string) $pg['vswitch'], 'vlan' => (string) $pg['vlan'], 'active_clients' => (string) $pg['active_clients']];
        }
        foreach ($xml->hypervisor_inventory->portgroups->vmkernel ?? [] as $vmk) {
            $payload['hypervisor_inventory']['vmkernel'][] = ['name' => (string) $vmk['name'], 'portgroup' => (string) $vmk['portgroup'], 'mac' => (string) $vmk['mac']];
        }
    }

    if ($payload['primary_ip'] !== '' && !filter_var($payload['primary_ip'], FILTER_VALIDATE_IP)) {
        $payload['primary_ip'] = '';
    }
    if (isset($xml->usage)) {
        foreach ($xml->usage->attributes() as $name => $value) {
            $payload['usage'][(string) $name] = (string) $value;
        }
    }

    // ESXi: surowe wyjścia komend parsujemy tutaj (pełne inventory, sieć wirtualna, zużycie VM).
    $rawCmds = [];
    foreach ($xml->hypervisor_inventory->esxi_raw->cmd ?? [] as $cmd) {
        $rawCmds[(string) $cmd['name']] = (string) $cmd;
    }
    if (!empty($rawCmds['hostsummary']) || !empty($rawCmds['portgroups'])) {
        $payload = agent_apply_esxi_raw($payload, $rawCmds);
    }
    // Komponenty sprzętu (lspci, dmidecode, ipmitool, esxcli) - parsowane w device_components.php.
    $hwCmds = [];
    foreach ($xml->hw_raw->cmd ?? [] as $cmd) {
        $hwCmds[(string) $cmd['name']] = (string) $cmd;
    }
    if ($hwCmds) {
        $payload['hw_components'] = hw_components_from_raw($hwCmds);
    }
    // Surowy XML bywa duży (setki kB) - nie trzymamy go w payloadzie zapisywanym do bazy.
    unset($payload['raw_xml']);

    if ($payload['hostname'] === '') {
        throw new RuntimeException('Brak hostname w danych agenta.');
    }

    return $payload;
}

/**
 * Raport w JSON (agent Windows, skan Windows przez SSH, API): pola-listy zawsze jako listy.
 * PowerShell zapisuje listę jednoelementową jako pojedynczy obiekt, a pustą bywa że jako null.
 */
function agent_normalize_json_lists(array $json): array
{
    $list = fn (mixed $value): array => !is_array($value) ? ($value === null || $value === '' ? [] : [$value]) : (array_is_list($value) ? $value : [$value]);
    foreach (['disks', 'interfaces', 'vlans', 'routes', 'neighbors', 'ports', 'services', 'packages', 'local_users'] as $key) {
        $json[$key] = $list($json[$key] ?? []);
    }
    if (isset($json['hypervisor_inventory']) && is_array($json['hypervisor_inventory'])) {
        foreach (['datastores', 'vms', 'portgroups'] as $key) {
            $json['hypervisor_inventory'][$key] = $list($json['hypervisor_inventory'][$key] ?? []);
        }
        foreach ($json['hypervisor_inventory']['vms'] as &$vm) {
            if (is_array($vm)) {
                $vm['nics'] = $list($vm['nics'] ?? []);
            }
        }
        unset($vm);
    }
    return $json;
}

function agent_apply_esxi_raw(array $payload, array $rawCmds): array
{
    $inventory = esxi_build_inventory($rawCmds, $payload['hypervisor_inventory'] ?? []);
    $summary = $inventory['summary'];
    $payload['hypervisor_inventory'] = $inventory;
    $payload['host_role'] = 'hypervisor';
    $payload['hypervisor_type'] = 'esxi';
    $payload['os'] = ['name' => 'VMware ESXi', 'version' => $summary['version'] ?: ($payload['os']['version'] ?? '')];
    if ($summary['cpu_threads']) {
        $payload['cpu'] = $summary['cpu_threads'] . ' / ' . $summary['cpu_model'] . ' / sockets ' . $summary['cpu_packages'] . ' / cores ' . $summary['cpu_cores'];
    }
    if ($summary['memory_total_mb']) {
        $payload['ram_mb'] = (int) $summary['memory_total_mb'];
    }
    $payload['hardware'] = ['vendor' => $summary['vendor'], 'model' => $summary['model'], 'serial' => $summary['serial']]
        + versions_parse_smbios((string) ($rawCmds['smbios'] ?? ''));     // BIOS i płyta główna hosta

    if ($inventory['vmkernel']) {
        $payload['interfaces'] = [];
        foreach ($inventory['vmkernel'] as $vmk) {
            if ($vmk['ip'] === '') {
                continue;
            }
            $payload['interfaces'][] = [
                'name' => $vmk['name'],
                'address' => $vmk['ip'] . ($vmk['prefix'] !== null ? '/' . $vmk['prefix'] : ''),
                'family' => 'inet',
                'vlan' => vlan_valid_tag($vmk['vlan']) ? (string) $vmk['vlan'] : '',
                'mac' => $vmk['mac'],
            ];
            if (trim((string) $payload['primary_ip']) === '') {
                $payload['primary_ip'] = $vmk['ip'];
            }
        }
    }
    if (!filter_var(trim((string) $payload['primary_ip']), FILTER_VALIDATE_IP) && !empty($payload['interfaces'][0]['address'])) {
        $payload['primary_ip'] = explode('/', $payload['interfaces'][0]['address'])[0];
    }
    $payload['vlans'] = [];   // VLANy bierzemy z portgrup inventory (bez szumu VLAN 0 / 4095)

    if ($inventory['datastores']) {
        $payload['disks'] = [];
        foreach ($inventory['datastores'] as $ds) {
            $payload['disks'][] = [
                'fs' => $ds['name'] . ' (' . $ds['type'] . ')',
                'size' => scan_bytes_human((int) $ds['size_bytes']),
                'used' => scan_bytes_human((int) $ds['used_bytes']),
                'used_percent' => ($ds['used_percent'] ?? 0) . '%',
                'mount' => '/vmfs/volumes/' . $ds['name'],
            ];
        }
    }
    return $payload;
}



function agent_limit_string(mixed $value, int $limit): ?string
{
    // Agent (zwłaszcza Windows) potrafi przysłać pole jako tablicę - zamieniamy na tekst, nie wywalamy skanu.
    if (is_array($value)) {
        $value = implode(' ', array_filter(array_map(static fn ($v) => is_scalar($v) ? (string) $v : '', $value), static fn ($v) => $v !== ''));
    }
    $value = trim((string) $value);
    if ($value === '') {
        return null;
    }
    if (function_exists('mb_substr')) {
        return mb_substr($value, 0, $limit, 'UTF-8');
    }
    return substr($value, 0, $limit);
}

function agent_inventory_summary(array $items, int $limit = 6000): string
{
    $clean = [];
    foreach ($items as $item) {
        $value = is_scalar($item) ? trim((string) $item) : '';
        if ($value !== '') {
            $clean[] = $value;
        }
        if (count($clean) >= $limit) {
            break;
        }
    }
    return implode("\n", array_values(array_unique($clean)));
}


function agent_size_to_gb(mixed $value): ?float
{
    if (is_array($value)) {
        return null;
    }
    $value = trim((string) $value);
    if ($value === '') {
        return null;
    }
    $value = str_replace(',', '.', $value);
    if (!preg_match('/^([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]?)(?:i?B?)?$/i', $value, $m)) {
        return null;
    }

    $number = (float) $m[1];
    $unit = strtoupper($m[2] ?: 'G');
    $factor = match ($unit) {
        'K' => 1 / (1024 * 1024),
        'M' => 1 / 1024,
        'G' => 1,
        'T' => 1024,
        'P' => 1024 * 1024,
        'E' => 1024 * 1024 * 1024,
        default => 1,
    };
    return $number * $factor;
}

function agent_total_storage_gb(array $payload): ?int
{
    $total = 0.0;
    $hasAny = false;
    foreach ($payload['disks'] ?? [] as $disk) {
        $gb = agent_size_to_gb($disk['size'] ?? null);
        if ($gb === null) {
            continue;
        }
        $total += $gb;
        $hasAny = true;
    }

    if (!$hasAny) {
        return null;
    }
    return max(1, (int) ceil($total));
}

function update_machine_inventory(PDO $pdo, ?int $vmId, ?int $physicalId, array $payload): void
{
    $services = agent_inventory_summary($payload['services'] ?? []);
    $packages = agent_inventory_summary($payload['packages'] ?? []);

    $storageGb = agent_total_storage_gb($payload);

    if ($vmId) {
        // Pusta lista pakietów oznacza, że skan jej nie odczytał - zostaje ostatnia znana (po niej szuka się wersji przy podatnościach).
        $stmt = $pdo->prepare('UPDATE virtual_machines SET detected_services = ?, installed_packages = COALESCE(NULLIF(?, ""), installed_packages), storage_gb = COALESCE(?, storage_gb), last_agent_scan_at = NOW() WHERE id = ?');
        $stmt->execute([$services, $packages, $storageGb, $vmId]);
    }

    if ($physicalId) {
        $stmt = $pdo->prepare('UPDATE physical_servers SET detected_services = ?, installed_packages = COALESCE(NULLIF(?, ""), installed_packages), storage = COALESCE(?, storage), last_agent_scan_at = NOW() WHERE id = ?');
        $stmt->execute([$services, $packages, $storageGb ? $storageGb . ' GB z agenta' : null, $physicalId]);
    }
}


function agent_ipv4_network_from_address(string $address): ?array
{
    $address = trim($address);
    if ($address === '' || !str_contains($address, '/')) {
        return null;
    }

    [$ip, $prefix] = explode('/', $address, 2);
    $ip = trim($ip);
    $prefix = (int) trim($prefix);
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $prefix < 0 || $prefix > 32) {
        return null;
    }

    $ipLong = sprintf('%u', ip2long($ip));
    $mask = $prefix === 0 ? 0 : ((0xffffffff << (32 - $prefix)) & 0xffffffff);
    $networkLong = ((int) $ipLong) & $mask;
    $networkIp = long2ip($networkLong);
    if (!$networkIp) {
        return null;
    }

    return ['ip' => $ip, 'prefix' => $prefix, 'cidr' => $networkIp . '/' . $prefix];
}

function agent_vm_network_context(PDO $pdo, int $vmId): array
{
    $stmt = $pdo->prepare('SELECT vm.vlan_id, dc.id AS data_center_id, dc.company_id FROM virtual_machines vm JOIN hypervisors h ON h.id = vm.hypervisor_id LEFT JOIN physical_servers ps ON ps.id = h.physical_server_id LEFT JOIN racks r ON r.id = ps.rack_id LEFT JOIN data_centers dc ON dc.id = r.data_center_id WHERE vm.id = ? LIMIT 1');
    $stmt->execute([$vmId]);
    return $stmt->fetch() ?: ['vlan_id' => null, 'data_center_id' => null, 'company_id' => null];
}

function agent_find_vlan_id(PDO $pdo, ?string $vlanTag, ?int $fallbackVlanId): ?int
{
    $vlanTag = trim((string) $vlanTag);
    if ($vlanTag !== '' && ctype_digit($vlanTag)) {
        $stmt = $pdo->prepare('SELECT id FROM vlans WHERE vlan_tag = ? LIMIT 1');
        $stmt->execute([(int) $vlanTag]);
        $id = $stmt->fetchColumn();
        if ($id) {
            return (int) $id;
        }
    }
    return $fallbackVlanId ?: null;
}

function agent_ensure_network(PDO $pdo, string $cidr, ?int $companyId, ?int $dataCenterId, ?int $vlanId): int
{
    $stmt = $pdo->prepare('SELECT id FROM networks WHERE cidr = ? LIMIT 1');
    $stmt->execute([$cidr]);
    $id = $stmt->fetchColumn();
    if ($id) {
        if ($vlanId) {
            $pdo->prepare('UPDATE networks SET vlan_id = COALESCE(vlan_id, ?) WHERE id = ?')->execute([$vlanId, (int) $id]);
        }
        return (int) $id;
    }

    $name = 'Agent ' . $cidr;
    $insert = $pdo->prepare('INSERT INTO networks (company_id, data_center_id, vlan_id, name, cidr, gateway, purpose, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    $insert->execute([$companyId, $dataCenterId, $vlanId, $name, $cidr, null, 'agent-discovered', 'Sieć utworzona automatycznie z importu agenta.']);
    return (int) $pdo->lastInsertId();
}

function agent_open_ports_for_ip(array $payload, string $ip): string
{
    $ports = [];
    foreach ($payload['ports'] ?? [] as $port) {
        $portIp = trim((string) ($port['address'] ?? ''));
        if ($portIp !== '' && !in_array($portIp, ['*', '0.0.0.0', '::'], true) && $portIp !== $ip) {
            continue;
        }
        $number = (int) ($port['port'] ?? $port['number'] ?? 0);
        if ($number > 0) {
            $ports[] = (string) $number;
        }
    }
    return implode(',', array_slice(array_values(array_unique($ports)), 0, 40));
}

function agent_physical_network_context(PDO $pdo, int $physicalId): array
{
    $stmt = $pdo->prepare('SELECT dc.id AS data_center_id, dc.company_id FROM physical_servers ps LEFT JOIN racks r ON r.id = ps.rack_id LEFT JOIN data_centers dc ON dc.id = r.data_center_id WHERE ps.id = ? LIMIT 1');
    $stmt->execute([$physicalId]);
    return $stmt->fetch() ?: ['data_center_id' => null, 'company_id' => null];
}

function import_agent_network_links(PDO $pdo, ?int $vmId, ?int $physicalId, array $payload, string $hostname): int
{
    if ((!$vmId && !$physicalId) || empty($payload['interfaces']) || !is_array($payload['interfaces'])) {
        return 0;
    }

    if ($vmId) {
        $context = agent_vm_network_context($pdo, (int) $vmId);
        $fallbackVlanId = isset($context['vlan_id']) ? (int) $context['vlan_id'] : null;
        $companyId = isset($context['company_id']) ? (int) $context['company_id'] : null;
        $dataCenterId = isset($context['data_center_id']) ? (int) $context['data_center_id'] : null;
        $selectLink = $pdo->prepare('SELECT id FROM virtual_machine_networks WHERE virtual_machine_id = ? AND network_id = ? AND (interface_name = ? OR ip_address = ?) LIMIT 1');
        $insertLink = $pdo->prepare('INSERT INTO virtual_machine_networks (virtual_machine_id, network_id, interface_name, ip_address, mac_address, open_ports, firewall_profile, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
        $updateLink = $pdo->prepare('UPDATE virtual_machine_networks SET interface_name = ?, ip_address = ?, mac_address = ?, open_ports = ?, firewall_profile = ?, notes = ? WHERE id = ?');
    } else {
        $context = agent_physical_network_context($pdo, (int) $physicalId);
        $fallbackVlanId = null;
        $companyId = isset($context['company_id']) ? (int) $context['company_id'] : null;
        $dataCenterId = isset($context['data_center_id']) ? (int) $context['data_center_id'] : null;
        $selectLink = $pdo->prepare('SELECT id FROM physical_server_networks WHERE physical_server_id = ? AND network_id = ? AND (interface_name = ? OR ip_address = ?) LIMIT 1');
        $insertLink = $pdo->prepare('INSERT INTO physical_server_networks (physical_server_id, network_id, interface_name, ip_address, mac_address, switch_device_id, switch_port, notes) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)');
        $updateLink = $pdo->prepare('UPDATE physical_server_networks SET interface_name = ?, ip_address = ?, mac_address = ?, notes = ? WHERE id = ?');
    }

    $count = 0;
    foreach ($payload['interfaces'] as $iface) {
        $family = strtolower(trim((string) ($iface['family'] ?? '')));
        $name = trim((string) ($iface['name'] ?? ''));
        $address = trim((string) ($iface['address'] ?? ''));
        if ($family !== 'inet' || $name === 'lo') {
            continue;
        }

        $network = agent_ipv4_network_from_address($address);
        if (!$network) {
            continue;
        }

        $vlanId = agent_find_vlan_id($pdo, $iface['vlan'] ?? null, $fallbackVlanId);
        $networkId = agent_ensure_network($pdo, $network['cidr'], $companyId ?: null, $dataCenterId ?: null, $vlanId);
        $notes = 'Import agenta: ' . $hostname . ' / ' . $address;
        $mac = agent_limit_string($iface['mac'] ?? '', 80);

        if ($vmId) {
            $openPorts = agent_open_ports_for_ip($payload, $network['ip']);
            $firewall = agent_limit_string(json_encode($payload['firewall'] ?? [], JSON_UNESCAPED_UNICODE), 190);
            $selectLink->execute([(int) $vmId, $networkId, $name, $network['ip']]);
            $linkId = $selectLink->fetchColumn();
            if ($linkId) {
                $updateLink->execute([$name, $network['ip'], $mac, $openPorts, $firewall, $notes, (int) $linkId]);
            } else {
                $insertLink->execute([(int) $vmId, $networkId, $name, $network['ip'], $mac, $openPorts, $firewall, $notes]);
            }
        } else {
            $selectLink->execute([(int) $physicalId, $networkId, $name, $network['ip']]);
            $linkId = $selectLink->fetchColumn();
            if ($linkId) {
                $updateLink->execute([$name, $network['ip'], $mac, $notes, (int) $linkId]);
            } else {
                $insertLink->execute([(int) $physicalId, $networkId, $name, $network['ip'], $mac, $notes]);
            }
        }
        $count++;
    }

    return $count;
}


function agent_normalize_hypervisor_type(?string $type): string
{
    $type = strtolower(trim((string) $type));
    return match ($type) {
        'proxmox', 'pve' => 'proxmox',
        'esxi', 'vmware', 'vmware-esxi' => 'esxi',
        'hyper-v', 'hyperv' => 'hyper-v',
        'kvm', 'libvirt', 'qemu' => 'kvm',
        default => 'other',
    };
}

function agent_host_role(array $payload): string
{
    $role = strtolower(trim((string) ($payload['host_role'] ?? 'linux')));
    return in_array($role, ['hypervisor', 'virtualizer', 'virtualizator'], true) ? 'hypervisor' : 'linux';
}

/** "localhost", "localhost.local" itp. - domyślna nazwa, która nie identyfikuje hosta. */
function agent_generic_hostname(string $hostname): bool
{
    return (bool) preg_match('/^localhost(\.|$)/i', trim($hostname));
}

function agent_apply_hardware(PDO $pdo, int $physicalId, array $payload): void
{
    $hw = $payload['hardware'] ?? [];
    if (!is_array($hw) || !array_filter($hw)) {
        return;
    }
    $pdo->prepare('UPDATE physical_servers SET vendor = COALESCE(NULLIF(?, ""), vendor), model = COALESCE(NULLIF(?, ""), model), serial_number = COALESCE(NULLIF(?, ""), serial_number) WHERE id = ?')
        ->execute([(string) ($hw['vendor'] ?? $hw['manufacturer'] ?? ''), (string) ($hw['model'] ?? ''), (string) ($hw['serial'] ?? ''), $physicalId]);
}

function agent_ensure_physical_server(PDO $pdo, array $payload, ?int $forcedId = null, ?string $displayName = null, string $net = '', ?int $targetId = null): int
{
    $hostname = trim((string) ($payload['hostname'] ?? ''));
    $primaryIp = trim((string) ($payload['primary_ip'] ?? ''));
    if ($hostname === '') {
        throw new RuntimeException('Brak hostname do utworzenia serwera fizycznego z agenta.');
    }
    $generic = agent_generic_hostname($hostname);
    $serverName = ($generic && $displayName) ? $displayName : $hostname;

    $id = null;
    if ($forcedId) {
        $stmt = $pdo->prepare('SELECT id FROM physical_servers WHERE id = ?');
        $stmt->execute([$forcedId]);
        $id = $stmt->fetchColumn();
    }
    if (!$id) {
        // Domyślna nazwa hosta (localhost.local) nie może łączyć różnych maszyn - wtedy tylko IP / nazwa wpisu.
        $stmt = $generic
            ? $pdo->prepare('SELECT id, hostname = ? FROM physical_servers WHERE (management_ip = ? AND ? <> "") OR hostname = ? ORDER BY id LIMIT 50')
            : $pdo->prepare('SELECT id, hostname = ? FROM physical_servers WHERE (management_ip = ? AND ? <> "") OR hostname = ? ORDER BY (hostname = ?) DESC, id LIMIT 50');
        $stmt->execute($generic ? [$serverName, $primaryIp, $primaryIp, $serverName] : [$hostname, $primaryIp, $primaryIp, $hostname, $hostname]);
        $id = host_net_pick_element($pdo, 'physical_servers', $stmt->fetchAll(PDO::FETCH_KEY_PAIR), $net,
            ['macs' => array_column((array) ($payload['interfaces'] ?? []), 'mac'), 'serial' => (string) ($payload['hardware']['serial'] ?? '')]);
    }
    if ($id) {
        if ($generic && $displayName) {
            $pdo->prepare('UPDATE physical_servers SET hostname = ? WHERE id = ? AND hostname LIKE "localhost%"')->execute([$displayName, (int) $id]);
        }
        agent_apply_hardware($pdo, (int) $id, $payload);
        $update = $pdo->prepare('UPDATE physical_servers SET cpu = COALESCE(NULLIF(?, ""), cpu), ram_gb = COALESCE(?, ram_gb), storage = COALESCE(?, storage), management_ip = COALESCE(NULLIF(?, ""), management_ip), notes = COALESCE(notes, ?) WHERE id = ?');
        $storageGb = agent_total_storage_gb($payload);
        $pdo->prepare('UPDATE physical_servers SET management_ip = NULL WHERE id = ? AND management_ip LIKE "--%"')->execute([(int) $id]);
        $update->execute([$payload['cpu'] ?? '', agent_ram_gb($payload), $storageGb ? $storageGb . ' GB z agenta' : null, $primaryIp, 'Serwer zaimportowany/aktualizowany przez agenta.', (int) $id]);
        return (int) $id;
    }

    $storageGb = agent_total_storage_gb($payload);
    $insert = $pdo->prepare('INSERT INTO physical_servers (rack_id, hostname, vendor, model, cpu, ram_gb, storage, lan, management_ip, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $newId = host_net_create_element($pdo, $targetId, 'physical_servers', function () use ($pdo, $insert, $serverName, $payload, $storageGb, $primaryIp): int {
        $insert->execute([
            null,
            $serverName,
            null,
            null,
            $payload['cpu'] ?? null,
            agent_ram_gb($payload),
            $storageGb ? $storageGb . ' GB z agenta' : null,
            agent_inventory_summary(array_map(fn ($iface) => trim(($iface['name'] ?? '') . ' ' . ($iface['address'] ?? '')), $payload['interfaces'] ?? [])),
            $primaryIp ?: null,
            'Serwer fizyczny utworzony automatycznie z importu agenta.',
        ]);
        return (int) $pdo->lastInsertId();
    });
    agent_apply_hardware($pdo, $newId, $payload);
    return $newId;
}

function agent_ensure_hypervisor(PDO $pdo, int $physicalId, array $payload, ?string $displayName = null, string $net = '', ?int $targetId = null): int
{
    $hostname = trim((string) ($payload['hostname'] ?? ''));
    $name = $displayName ?: $hostname;
    $type = agent_normalize_hypervisor_type($payload['hypervisor_type'] ?? 'other');
    $osText = strtolower(trim(($payload['os']['name'] ?? '') . ' ' . ($payload['os']['version'] ?? '') . ' ' . ($payload['cpu'] ?? '') . ' ' . ($payload['kernel'] ?? '')));
    if ($type === 'other' && (str_contains($osText, 'vmkernel') || str_contains($osText, 'esxi'))) {
        $type = 'esxi';
    }
    $primaryIp = trim((string) ($payload['primary_ip'] ?? ''));

    $stmt = $pdo->prepare('SELECT id, name FROM hypervisors WHERE physical_server_id = ? ORDER BY id LIMIT 1');
    $stmt->execute([$physicalId]);
    $row = $stmt->fetch();
    if (!$row && !agent_generic_hostname($hostname)) {
        $stmt = $pdo->prepare('SELECT id, 1 FROM hypervisors WHERE name = ? OR hostname = ? ORDER BY id LIMIT 50');
        $stmt->execute([$hostname, $hostname]);
        $sameId = host_net_pick_element($pdo, 'hypervisors', $stmt->fetchAll(PDO::FETCH_KEY_PAIR), $net);
        $stmt = $pdo->prepare('SELECT id, name FROM hypervisors WHERE id = ?');
        $stmt->execute([$sameId]);
        $row = $stmt->fetch();
    }
    if ($row) {
        // Nazwa: ta z wpisu w Agentach skanujących; bez niej zostaje ręcznie nadana, a domyślną (hostname) odświeżamy.
        $keepName = !$displayName && $row['name'] !== '' && !agent_generic_hostname((string) $row['name']);
        $update = $pdo->prepare('UPDATE hypervisors SET name = ?, hostname = ?, type = ?, management_ip = COALESCE(NULLIF(?, ""), management_ip), notes = COALESCE(notes, ?) WHERE id = ?');
        $update->execute([$keepName ? $row['name'] : $name, $hostname, $type, $primaryIp, 'Wirtualizator aktualizowany przez agenta.', (int) $row['id']]);
        return (int) $row['id'];
    }

    $insert = $pdo->prepare('INSERT INTO hypervisors (physical_server_id, name, hostname, type, version, management_ip, vlan_summary, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    return host_net_create_element($pdo, $targetId, 'hypervisors', function () use ($pdo, $insert, $physicalId, $name, $hostname, $type, $primaryIp): int {
        $insert->execute([$physicalId, $name, $hostname, $type, null, $primaryIp ?: null, null, 'Wirtualizator utworzony automatycznie z importu agenta.']);
        return (int) $pdo->lastInsertId();
    });
}

function agent_detect_os_type(array $payload): string
{
    $os = strtolower(trim(($payload['os']['name'] ?? '') . ' ' . ($payload['os']['version'] ?? '')));
    if (str_contains($os, 'windows')) {
        return 'windows';
    }
    if (str_contains($os, 'bsd')) {
        return 'bsd';
    }
    if (str_contains($os, 'linux') || str_contains($os, 'centos') || str_contains($os, 'ubuntu') || str_contains($os, 'debian') || str_contains($os, 'red hat') || str_contains($os, 'rocky') || str_contains($os, 'alma')) {
        return 'linux';
    }
    return 'other';
}

function agent_cpu_count(array $payload): ?int
{
    $cpu = (string) ($payload['cpu'] ?? '');
    if (preg_match('/^\s*(\d{1,4})\b/', $cpu, $m)) {
        return max(1, (int) $m[1]);
    }
    return null;
}

function agent_ram_gb(array $payload): ?int
{
    $ramMb = (int) ($payload['ram_mb'] ?? 0);
    return $ramMb > 0 ? max(1, (int) ceil($ramMb / 1024)) : null;
}

function agent_int_or_null(mixed $value): ?int
{
    $value = trim((string) $value);
    if ($value === '' || !preg_match('/^-?\d+$/', $value)) {
        return null;
    }
    return (int) $value;
}

function agent_bytes_to_gb(mixed $value): ?int
{
    $bytes = agent_int_or_null($value);
    if (!$bytes || $bytes <= 0) {
        return null;
    }
    return max(1, (int) ceil($bytes / 1024 / 1024 / 1024));
}

function agent_detect_os_type_from_text(string $value): string
{
    $os = strtolower($value);
    if (str_contains($os, 'windows')) {
        return 'windows';
    }
    if (str_contains($os, 'bsd')) {
        return 'bsd';
    }
    if (str_contains($os, 'linux') || str_contains($os, 'centos') || str_contains($os, 'ubuntu') || str_contains($os, 'debian') || str_contains($os, 'red hat') || str_contains($os, 'rocky') || str_contains($os, 'alma')) {
        return 'linux';
    }
    return 'other';
}

function import_hypervisor_inventory(PDO $pdo, int $hypervisorId, array $payload, ?int $scanTargetId = null): int
{
    $inventory = $payload['hypervisor_inventory'] ?? [];
    $summary = is_array($inventory['summary'] ?? null) ? $inventory['summary'] : [];
    $datastores = is_array($inventory['datastores'] ?? null) ? $inventory['datastores'] : [];
    $vms = is_array($inventory['vms'] ?? null) ? $inventory['vms'] : [];

    if (!$summary && !$datastores && !$vms) {
        return 0;
    }
    $now = vlan_db_now($pdo);

    $totalBytes = 0;
    $usedBytes = 0;
    $dsMetrics = [];
    foreach ($datastores as $datastore) {
        $size = agent_int_or_null($datastore['size_bytes'] ?? null) ?: 0;
        $used = agent_int_or_null($datastore['used_bytes'] ?? null);
        $free = agent_int_or_null($datastore['free_bytes'] ?? null);
        if ($used === null && $free !== null && $size > 0) {
            $used = max(0, $size - $free);
        }
        if ($size > 0) {
            $totalBytes += $size;
            $usedBytes += max(0, (int) $used);
            $dsMetrics['ds_used_percent:' . trim((string) ($datastore['name'] ?? ''))] = round(max(0, (int) $used) * 100 / $size, 1);
        }
    }
    $storageUsage = $totalBytes > 0 ? (int) round($usedBytes * 100 / $totalBytes) : agent_int_or_null($summary['storage_usage_percent'] ?? null);
    $runningCount = 0;
    foreach ($vms as $vm) {
        if (in_array(strtolower((string) ($vm['power_state'] ?? '')), ['poweredon', 'running'], true)) {
            $runningCount++;
        }
    }

    // Opis VLANów wirtualizatora: z portgrup (ESXi) albo z tagów kart VM (Proxmox/Hyper-V).
    $portgroupVlans = [];
    $vlanLines = [];
    foreach ($inventory['portgroups'] ?? [] as $pg) {
        $pgName = trim((string) ($pg['name'] ?? ''));
        if ($pgName === '') {
            continue;
        }
        $tag = vlan_valid_tag($pg['vlan'] ?? '');
        if ($tag) {
            $portgroupVlans[$pgName] = $tag;
        }
        $vlanLines[] = ($tag ? 'VLAN ' . $tag : ($pg['vlan_label'] ?? 'brak tagu')) . ': ' . $pgName . (!empty($pg['vswitch']) ? ' (' . $pg['vswitch'] . ')' : '');
    }
    if (!$vlanLines) {
        $tags = [];
        foreach ($vms as $vm) {
            foreach ($vm['nics'] ?? [] as $nic) {
                if ($tag = vlan_valid_tag($nic['vlan'] ?? '')) {
                    $tags[$tag][] = (string) ($vm['name'] ?? '');
                }
            }
        }
        ksort($tags);
        foreach ($tags as $tag => $names) {
            $vlanLines[] = 'VLAN ' . $tag . ': ' . implode(', ', array_unique($names));
        }
    }

    // Starsze wersje wpisywały tu listę datastore'ów - czyścimy taki wpis.
    $current = $pdo->prepare('SELECT vlan_summary FROM hypervisors WHERE id = ?');
    $current->execute([$hypervisorId]);
    $currentVlanSummary = (string) $current->fetchColumn();
    $looksLikeDatastores = $currentVlanSummary !== '' && (bool) preg_match('/^(datastore|[0-9a-f]{8}-[0-9a-f]{8}-)/mi', $currentVlanSummary);
    $vlanSummary = $vlanLines ? implode("\n", $vlanLines) : ($looksLikeDatastores ? '' : $currentVlanSummary);

    $update = $pdo->prepare('UPDATE hypervisors SET version = COALESCE(NULLIF(?, ""), version), vlan_summary = NULLIF(?, ""), cpu_usage_percent = ?, memory_usage_percent = ?, storage_usage_percent = ?, vm_total = ?, vm_running = ?, inventory_json = ?, last_agent_scan_at = NOW() WHERE id = ?');
    $update->execute([
        trim((string) ($payload['os']['version'] ?? '')),
        $vlanSummary,
        agent_int_or_null($summary['cpu_usage_percent'] ?? null),
        agent_int_or_null($summary['memory_usage_percent'] ?? null),
        $storageUsage,
        count($vms),
        $runningCount,
        json_encode($inventory, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
        $hypervisorId,
    ]);

    metric_record($pdo, 'hypervisor', $hypervisorId, [
        'cpu_percent' => $summary['cpu_usage_percent'] ?? null,
        'cpu_mhz' => $summary['cpu_usage_mhz'] ?? null,
        'mem_percent' => $summary['memory_usage_percent'] ?? null,
        'mem_used_mb' => $summary['memory_used_mb'] ?? null,
        'storage_percent' => $storageUsage,
        'storage_used_gb' => $usedBytes > 0 ? round($usedBytes / 1073741824, 1) : null,
        'vm_running' => $runningCount,
        'vm_total' => count($vms),
        'power_watts' => $summary['power_watts'] ?? null,
        'inlet_temp_c' => $summary['inlet_temp_c'] ?? null,
    ] + $dsMetrics, $now);

    $select = $pdo->prepare('SELECT id FROM virtual_machines WHERE hypervisor_id = ? AND name = ? LIMIT 1');
    $selectByIp = $pdo->prepare('SELECT id, name FROM virtual_machines WHERE hypervisor_id = ? AND ip_address = ? ORDER BY id');
    $inventoryNames = array_flip(array_map(static fn ($vm) => mb_strtolower(trim((string) ($vm['name'] ?? ''))), $vms));
    $insert = $pdo->prepare('INSERT INTO virtual_machines (hypervisor_id, vlan_id, name, os_type, cpu_count, ram_gb, storage_gb, ip_address, power_state, guest_os, hypervisor_path, notes, last_hypervisor_scan_at) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())');
    $updateVm = $pdo->prepare('UPDATE virtual_machines SET os_type = ?, cpu_count = COALESCE(?, cpu_count), ram_gb = COALESCE(?, ram_gb), storage_gb = COALESCE(?, storage_gb), ip_address = COALESCE(NULLIF(?, ""), ip_address), power_state = COALESCE(NULLIF(?, ""), power_state), guest_os = COALESCE(NULLIF(?, ""), guest_os), hypervisor_path = COALESCE(NULLIF(?, ""), hypervisor_path), notes = COALESCE(notes, ?), last_hypervisor_scan_at = NOW() WHERE id = ?');
    $updateStats = $pdo->prepare('UPDATE virtual_machines SET tools_status = ?, guest_hostname = NULLIF(?, ""), cpu_usage_percent = ?, memory_usage_percent = ?, disk_usage_percent = COALESCE(?, disk_usage_percent), uptime_seconds = ?, stats_json = ?, stats_at = NOW() WHERE id = ?');

    $count = 0;
    $seenVmIds = [];
    $vmPowerStates = [];
    foreach ($vms as $vm) {
        $name = trim((string) ($vm['name'] ?? ''));
        if ($name === '') {
            continue;
        }
        $ip = trim((string) ($vm['ip_address'] ?? ''));
        $guestOs = agent_limit_string($vm['guest_os'] ?? '', 190);
        $osType = agent_detect_os_type_from_text((string) $guestOs . ' ' . (string) ($vm['annotation'] ?? ''));
        $cpuCount = agent_int_or_null($vm['cpu_count'] ?? null);
        $ramGb = ($memoryMb = agent_int_or_null($vm['memory_mb'] ?? null)) ? max(1, (int) ceil($memoryMb / 1024)) : null;
        $committed = agent_int_or_null($vm['committed_bytes'] ?? null) ?: 0;
        $uncommitted = agent_int_or_null($vm['uncommitted_bytes'] ?? null) ?: 0;
        $storageGb = agent_bytes_to_gb($committed + $uncommitted);
        $powerState = agent_limit_string($vm['power_state'] ?? '', 80);
        $vmPath = agent_limit_string($vm['vmx_path'] ?? '', 255);
        $notes = trim((string) ($vm['annotation'] ?? '')) ?: 'VM zaimportowana/aktualizowana z inventory wirtualizatora.';

        $select->execute([$hypervisorId, $name]);
        $vmId = $select->fetchColumn();
        if (!$vmId && $ip !== '') {
            $selectByIp->execute([$hypervisorId, $ip]);
            // Ten sam adres to za mało, gdy wpis jest inną maszyną z tej listy (np. kilka VM z adresem 5.5.5.5).
            foreach ($selectByIp->fetchAll(PDO::FETCH_KEY_PAIR) as $candidateId => $candidateName) {
                if (!isset($seenVmIds[$candidateId]) && !isset($inventoryNames[mb_strtolower(trim((string) $candidateName))])) {
                    $vmId = $candidateId;
                    break;
                }
            }
        }

        if (!$vmId) {
            $vmId = import_renamed_vm($pdo, $hypervisorId, (string) ($vm['uuid'] ?? ''), $inventoryNames, $seenVmIds)
                ?? import_adopt_discovered_vm($pdo, $hypervisorId, $name, $vm['nics'] ?? []);
        }

        if ($vmId) {
            $updateVm->execute([$osType, $cpuCount, $ramGb, $storageGb, $ip, $powerState, $guestOs, $vmPath, $notes, (int) $vmId]);
        } else {
            $insert->execute([$hypervisorId, $name, $osType, $cpuCount, $ramGb, $storageGb, $ip ?: null, $powerState, $guestOs, $vmPath, $notes]);
            $vmId = (int) $pdo->lastInsertId();
        }
        $vmId = (int) $vmId;
        versions_sync_guest($pdo, $vmId, $vm);     // wersja sprzętu wirtualnego, narzędzia gościa
        if (isset($seenVmIds[$vmId])) {
            continue;   // ta sama VM z drugiego źródła (np. plik .vmx) - dane już zapisane
        }
        $seenVmIds[$vmId] = true;
        $vmPowerStates[$vmId] = (string) $powerState;

        // Bieżące zużycie raportowane przez wirtualizator (działa także bez agenta/Tools w gościu)
        $usage = is_array($vm['usage'] ?? null) ? $vm['usage'] : [];
        if ($usage || isset($vm['nics']) || isset($vm['disks'])) {
            $stats = [
                'source' => 'hypervisor',
                'hypervisor_vm_id' => (string) ($vm['id'] ?? ''),
                'usage' => $usage,
                'nics' => $vm['nics'] ?? [],
                'guest_interfaces' => $vm['guest_interfaces'] ?? [],
                'disks' => $vm['disks'] ?? [],
                'committed_bytes' => $committed,
                'uncommitted_bytes' => $uncommitted,
                'boot_time' => $vm['boot_time'] ?? '',
                'heartbeat' => $vm['heartbeat'] ?? '',
                'overall_status' => $vm['overall_status'] ?? '',
                'datastore' => $vm['datastore'] ?? '',
                'uuid' => $vm['uuid'] ?? '',
                'memory_mb' => $memoryMb,
            ];
            $updateStats->execute([
                agent_limit_string($vm['tools_status'] ?? '', 60),
                (string) ($vm['guest_hostname'] ?? ''),
                agent_int_or_null($usage['cpu_percent'] ?? null),
                agent_int_or_null($usage['memory_percent'] ?? null),
                agent_int_or_null($usage['disk_percent'] ?? null),
                agent_int_or_null($vm['uptime_seconds'] ?? null),
                json_encode($stats, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                $vmId,
            ]);

            $diskMetrics = [];
            foreach ($vm['disks'] ?? [] as $disk) {
                $diskMetrics['disk_used_percent:' . ($disk['path'] ?? '')] = $disk['used_percent'] ?? null;
            }
            metric_record($pdo, 'virtual_machine', $vmId, [
                'cpu_percent' => $usage['cpu_percent'] ?? null,
                'cpu_mhz' => $usage['cpu_mhz'] ?? null,
                'mem_percent' => $usage['memory_percent'] ?? null,
                'mem_host_percent' => $usage['memory_host_percent'] ?? null,
                'mem_guest_mb' => $usage['memory_guest_mb'] ?? null,
                'mem_host_mb' => $usage['memory_host_mb'] ?? null,
                'disk_percent' => $usage['disk_percent'] ?? null,
                'storage_gb' => $committed > 0 ? round($committed / 1073741824, 1) : null,
            ] + $diskMetrics, $now);

            import_vm_guest_disks($pdo, $vmId, $vm['disks'] ?? []);
            import_vm_inventory_nics($pdo, $vmId, $hypervisorId, $vm['nics'] ?? [], $name);
        }

        agent_sync_vm_vlans_from_inventory($pdo, $vmId, $vm, $portgroupVlans, $scanTargetId, $hypervisorId);
        $count++;
    }

    // Historia dostępności VM: włączona / wyłączona / wstrzymana w chwili tego skanu wirtualizatora.
    if ($vmPowerStates && function_exists('availability_record_vm_states')) {
        try {
            availability_record_vm_states($pdo, $vmPowerStates, $now ?? null);
        } catch (Throwable $e) {
            // historia dostępności nie przerywa importu
        }
    }

    return $count;
}

/** Dyski gościa raportowane przez wirtualizator (VMware Tools / LXC) → partycje VM. */
function import_vm_guest_disks(PDO $pdo, int $vmId, array $disks): void
{
    if (!$disks) {
        return;
    }
    $select = $pdo->prepare('SELECT id FROM virtual_machine_partitions WHERE virtual_machine_id = ? AND mount_point = ? LIMIT 1');
    $insert = $pdo->prepare('INSERT INTO virtual_machine_partitions (virtual_machine_id, filesystem, size_text, used_text, used_percent, mount_point, source, last_seen_at, notes) VALUES (?, ?, ?, ?, ?, ?, "agent", NOW(), ?)');
    $update = $pdo->prepare('UPDATE virtual_machine_partitions SET size_text = ?, used_text = ?, used_percent = ?, last_seen_at = NOW() WHERE id = ?');
    foreach ($disks as $disk) {
        $path = agent_limit_string($disk['path'] ?? '', 255);
        $cap = (int) ($disk['capacity_bytes'] ?? 0);
        if ($path === null || $path === '' || $cap <= 0) {
            continue;
        }
        $used = max(0, $cap - (int) ($disk['free_bytes'] ?? 0));
        $percent = (int) round($used * 100 / $cap);
        $select->execute([$vmId, $path]);
        $id = $select->fetchColumn();
        if ($id) {
            $update->execute([scan_bytes_human($cap), scan_bytes_human($used), $percent, (int) $id]);
        } else {
            $insert->execute([$vmId, null, scan_bytes_human($cap), scan_bytes_human($used), $percent, $path, 'Z wirtualizatora (narzędzia gościa).']);
        }
    }
}

/** Karty VM z inventory wirtualizatora → interfejsy VM powiązane z sieciami (po adresie IP). */
function import_vm_inventory_nics(PDO $pdo, int $vmId, int $hypervisorId, array $nics, string $vmName): void
{
    if (!$nics) {
        return;
    }
    $context = agent_vm_network_context($pdo, $vmId);
    $select = $pdo->prepare('SELECT id FROM virtual_machine_networks WHERE virtual_machine_id = ? AND (ip_address = ? OR (mac_address = ? AND ? <> "" AND ip_address IS NULL)) LIMIT 1');
    $insert = $pdo->prepare('INSERT INTO virtual_machine_networks (virtual_machine_id, network_id, interface_name, ip_address, mac_address, notes) VALUES (?, ?, ?, ?, ?, ?)');
    $update = $pdo->prepare('UPDATE virtual_machine_networks SET network_id = ?, interface_name = COALESCE(NULLIF(interface_name, ""), ?), mac_address = COALESCE(NULLIF(?, ""), mac_address) WHERE id = ?');

    foreach ($nics as $nic) {
        $label = trim((string) ($nic['name'] ?? 'nic')) . (!empty($nic['network']) ? ' (' . $nic['network'] . ')' : (!empty($nic['bridge']) ? ' (' . $nic['bridge'] . ')' : ''));
        $mac = strtolower(trim((string) ($nic['mac'] ?? '')));
        $ips = $nic['ips'] ?? [];
        if (!$ips && !empty($nic['ip'])) {
            $ips = [['ip' => $nic['ip'], 'prefix' => 0]];
        }
        $vlanId = ($tag = vlan_valid_tag($nic['vlan'] ?? '')) ? vlan_ensure($pdo, $tag) : null;
        foreach ($ips as $addr) {
            $ip = trim((string) ($addr['ip'] ?? ''));
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                continue;
            }
            $prefix = (int) ($addr['prefix'] ?? 0);
            $networkId = null;
            if ($prefix > 0 && $prefix <= 32) {
                $net = agent_ipv4_network_from_address($ip . '/' . $prefix);
                if ($net && $prefix < 32) {
                    $networkId = agent_ensure_network($pdo, $net['cidr'], $context['company_id'] ? (int) $context['company_id'] : null, $context['data_center_id'] ? (int) $context['data_center_id'] : null, $vlanId);
                }
            }
            if (!$networkId) {
                $found = function_exists('network_for_ip') ? network_for_ip($ip, true) : null;
                $networkId = $found['id'] ?? null;
            }
            if (!$networkId) {
                continue;
            }
            $select->execute([$vmId, $ip, $mac, $mac]);
            $id = $select->fetchColumn();
            if ($id) {
                $update->execute([$networkId, $label, $mac, (int) $id]);
            } else {
                $insert->execute([$vmId, $networkId, $label, $ip, $mac ?: null, 'Z inventory wirtualizatora: ' . $vmName]);
            }
        }
    }
}

/** Maszyna, która w portalu nazywa się inaczej niż na wirtualizatorze (np. po łączeniu wpisów): rozpoznajemy ją po UUID. */
function import_renamed_vm(PDO $pdo, int $hypervisorId, string $uuid, array $inventoryNames, array $seen): ?int
{
    if ($uuid === '') {
        return null;
    }
    $stmt = $pdo->prepare('SELECT id, name FROM virtual_machines WHERE hypervisor_id = ? AND JSON_VALID(stats_json) AND JSON_UNQUOTE(JSON_EXTRACT(stats_json, "$.uuid")) = ? ORDER BY id LIMIT 5');
    $stmt->execute([$hypervisorId, $uuid]);
    foreach ($stmt->fetchAll() as $row) {
        if (!isset($seen[(int) $row['id']]) && !isset($inventoryNames[mb_strtolower(trim((string) $row['name']))])) {
            return (int) $row['id'];
        }
    }
    return null;
}

/** Maszyna dodana wcześniej przez agenta (pod "agent-discovered"): po adresie MAC przechodzi pod swój wirtualizator, zamiast powstać drugi raz. */
function import_adopt_discovered_vm(PDO $pdo, int $hypervisorId, string $name, array $nics): ?int
{
    $macs = array_values(array_unique(array_filter(array_map(static fn ($nic) => strtolower(trim((string) ($nic['mac'] ?? ''))), $nics))));
    if (!$macs) {
        return null;
    }
    $stmt = $pdo->prepare('SELECT DISTINCT v.id FROM virtual_machines v JOIN hypervisors h ON h.id = v.hypervisor_id AND h.name = "agent-discovered" JOIN virtual_machine_networks n ON n.virtual_machine_id = v.id WHERE v.hypervisor_id <> ? AND LOWER(n.mac_address) IN (' . implode(',', array_fill(0, count($macs), '?')) . ') LIMIT 2');
    $stmt->execute([$hypervisorId, ...$macs]);
    $ids = $stmt->fetchAll(PDO::FETCH_COLUMN);
    if (count($ids) !== 1) {
        return null;
    }
    $pdo->prepare('UPDATE virtual_machines SET hypervisor_id = ?, name = ? WHERE id = ?')->execute([$hypervisorId, $name, (int) $ids[0]]);
    return (int) $ids[0];
}

function agent_default_hypervisor_id(PDO $pdo): int
{
    $stmt = $pdo->prepare('SELECT id FROM hypervisors WHERE name = ? LIMIT 1');
    $stmt->execute(['agent-discovered']);
    $id = $stmt->fetchColumn();
    if ($id) {
        return (int) $id;
    }

    $psStmt = $pdo->prepare('SELECT id FROM physical_servers WHERE hostname = ? LIMIT 1');
    $psStmt->execute(['agent-discovered-host']);
    $physicalId = $psStmt->fetchColumn();
    if (!$physicalId) {
        $insertPs = $pdo->prepare('INSERT INTO physical_servers (rack_id, hostname, vendor, model, management_ip, notes) VALUES (?, ?, ?, ?, ?, ?)');
        $insertPs->execute([null, 'agent-discovered-host', 'SIEMDB', 'Agent inventory placeholder', null, 'Techniczny host dla maszyn automatycznie utworzonych z importu agenta.']);
        $physicalId = (int) $pdo->lastInsertId();
    }

    $insertHyp = $pdo->prepare('INSERT INTO hypervisors (physical_server_id, name, type, version, management_ip, vlan_summary, notes) VALUES (?, ?, ?, ?, ?, ?, ?)');
    $insertHyp->execute([(int) $physicalId, 'agent-discovered', 'other', null, null, null, 'Techniczny wirtualizator dla VM utworzonych automatycznie z importu agenta.']);
    return (int) $pdo->lastInsertId();
}

/** Nowa maszyna z danych agenta; szukanie istniejącej (w tej samej sieci) jest w import_agent_payload. */
function agent_ensure_virtual_machine(PDO $pdo, array $payload): int
{
    $hostname = trim((string) ($payload['hostname'] ?? ''));
    $primaryIp = trim((string) ($payload['primary_ip'] ?? ''));
    if ($hostname === '') {
        throw new RuntimeException('Brak hostname do utworzenia VM z agenta.');
    }

    $hypervisorId = agent_default_hypervisor_id($pdo);
    $insert = $pdo->prepare('INSERT INTO virtual_machines (hypervisor_id, vlan_id, name, os_type, cpu_count, ram_gb, storage_gb, ip_address, notes, detected_services, installed_packages, last_agent_scan_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())');
    $insert->execute([
        $hypervisorId,
        null,
        $hostname,
        agent_detect_os_type($payload),
        agent_cpu_count($payload),
        agent_ram_gb($payload),
        agent_total_storage_gb($payload),
        $primaryIp ?: null,
        'VM utworzona automatycznie z importu agenta. Zweryfikuj wirtualizator i lokalizację.',
        agent_inventory_summary($payload['services'] ?? []),
        agent_inventory_summary($payload['packages'] ?? []),
    ]);

    return (int) $pdo->lastInsertId();
}

function agent_update_virtual_machine_from_payload(PDO $pdo, ?int $vmId, array $payload): void
{
    if (!$vmId) {
        return;
    }
    $stmt = $pdo->prepare('UPDATE virtual_machines SET ip_address = COALESCE(NULLIF(?, ""), ip_address), os_type = ?, cpu_count = COALESCE(?, cpu_count), ram_gb = COALESCE(?, ram_gb), storage_gb = COALESCE(?, storage_gb) WHERE id = ?');
    $stmt->execute([
        $payload['primary_ip'] ?? '',
        agent_detect_os_type($payload),
        agent_cpu_count($payload),
        agent_ram_gb($payload),
        agent_total_storage_gb($payload),
        (int) $vmId,
    ]);
}


function agent_used_percent(mixed $value): ?int
{
    if (is_array($value)) {
        return null;
    }
    $value = trim((string) $value);
    if ($value === '') {
        return null;
    }
    $value = rtrim($value, "% \t\n\r\0\x0B");
    if (!is_numeric($value)) {
        return null;
    }
    return max(0, min(100, (int) round((float) $value)));
}

function import_agent_partitions(PDO $pdo, ?int $vmId, ?int $physicalId, array $payload, string $hostname): int
{
    if (empty($payload['disks']) || !is_array($payload['disks'])) {
        return 0;
    }

    $count = 0;
    $targets = [];
    if ($vmId) {
        $targets[] = ['table' => 'virtual_machine_partitions', 'field' => 'virtual_machine_id', 'id' => (int) $vmId];
    }
    if ($physicalId) {
        $targets[] = ['table' => 'physical_server_partitions', 'field' => 'physical_server_id', 'id' => (int) $physicalId];
    }
    if (!$targets) {
        return 0;
    }

    foreach ($targets as $target) {
        $select = $pdo->prepare("SELECT id FROM {$target['table']} WHERE {$target['field']} = ? AND COALESCE(mount_point, '') = ? AND COALESCE(filesystem, '') = ? LIMIT 1");
        $insert = $pdo->prepare("INSERT INTO {$target['table']} ({$target['field']}, filesystem, size_text, used_text, used_percent, mount_point, source, last_seen_at, notes) VALUES (?, ?, ?, ?, ?, ?, 'agent', NOW(), ?)");
        $update = $pdo->prepare("UPDATE {$target['table']} SET size_text = ?, used_text = ?, used_percent = ?, source = 'agent', last_seen_at = NOW(), notes = ? WHERE id = ?");

        foreach ($payload['disks'] as $disk) {
            $fs = agent_limit_string($disk['fs'] ?? '', 190);
            $mount = agent_limit_string($disk['mount'] ?? '', 255);
            if (!$fs && !$mount) {
                continue;
            }
            $size = agent_limit_string($disk['size'] ?? '', 80);
            $used = agent_limit_string($disk['used'] ?? '', 80);
            $percent = agent_used_percent($disk['used_percent'] ?? null);
            $notes = 'Import agenta: ' . $hostname;

            $select->execute([$target['id'], (string) $mount, (string) $fs]);
            $existing = $select->fetchColumn();
            if ($existing) {
                $update->execute([$size, $used, $percent, $notes, (int) $existing]);
            } else {
                $insert->execute([$target['id'], $fs, $size, $used, $percent, $mount, $notes]);
            }
            $count++;
        }
    }

    return $count;
}

function import_vm_local_users(PDO $pdo, ?int $vmId, array $localUsers, string $hostname): int
{
    if (!$vmId || !$localUsers) {
        return 0;
    }

    $select = $pdo->prepare('SELECT id, password_secret FROM virtual_machine_users WHERE virtual_machine_id = ? AND login = ? LIMIT 1');
    $insert = $pdo->prepare('INSERT INTO virtual_machine_users (virtual_machine_id, login, password_secret, first_name, last_name, email, protocol, port, role, access_level, is_root, is_technical, active, creation_date, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURDATE(), ?)');
    $update = $pdo->prepare('UPDATE virtual_machine_users SET role = ?, access_level = ?, is_root = ?, is_technical = ?, active = ?, protocol = COALESCE(NULLIF(protocol, ""), "SSH"), port = COALESCE(port, 22), notes = ? WHERE id = ?');

    $count = 0;
    foreach ($localUsers as $user) {
        $login = trim((string) ($user['login'] ?? ''));
        if ($login === '') {
            continue;
        }

        $isRoot = !empty($user['is_root']) || $login === 'root' || (string) ($user['uid'] ?? '') === '0';
        $isTechnical = !empty($user['is_technical']) || $isRoot;
        $accessLevel = ($isRoot || ($user['access_level'] ?? '') === 'admin') ? 'admin' : 'user';
        $active = !array_key_exists('active', $user) || !empty($user['active']);
        $role = $isRoot ? 'root' : ($isTechnical ? 'konto techniczne' : 'konto lokalne');
        $gecos = trim((string) ($user['gecos'] ?? ''));
        $notes = trim(sprintf(
            'Import z /etc/passwd przez agenta %s. UID=%s GID=%s HOME=%s SHELL=%s',
            $hostname,
            (string) ($user['uid'] ?? ''),
            (string) ($user['gid'] ?? ''),
            (string) ($user['home'] ?? ''),
            (string) ($user['shell'] ?? '')
        ));

        $select->execute([$vmId, $login]);
        $existing = $select->fetch();
        if ($existing) {
            $update->execute([$role, $accessLevel, $isRoot ? 1 : 0, $isTechnical ? 1 : 0, $active ? 1 : 0, $notes, (int) $existing['id']]);
            $count++;
            continue;
        }

        $insert->execute([
            $vmId,
            $login,
            '',
            $gecos,
            '',
            '',
            'SSH',
            22,
            $role,
            $accessLevel,
            $isRoot ? 1 : 0,
            $isTechnical ? 1 : 0,
            $active ? 1 : 0,
            $notes,
        ]);
        $count++;
    }

    return $count;
}

function import_agent_payload(array $payload, ?int $scanTargetId = null): array
{
    $token = trim((string) ($payload['token'] ?? 'manual-import')) ?: 'manual-import';
    $hostname = trim((string) ($payload['hostname'] ?? ''));
    if ($hostname === '') {
        throw new RuntimeException('Brak hostname w danych agenta.');
    }
    $pdo = db();
    // Stały identyfikator agenta: po nim rozpoznajemy tego samego hosta (ponowne dodanie nadpisuje stary wpis),
    // a wspólny token na wielu hostach nie skleja ich już w jeden wiersz.
    $agentUid = agent_clean_uid($payload['agent_uid'] ?? '');
    $storedToken = $agentUid !== ''
        ? 'uid-' . $agentUid
        : (in_array($token, ['demo-agent-token', 'manual-import'], true) ? 'auto-' . preg_replace('/[^a-zA-Z0-9_.-]+/', '-', $hostname) : $token);

    $primaryIp = trim((string) ($payload['primary_ip'] ?? ''));

    // Kontekst wpisu z "Agenty skanujące": nazwa nadana przez użytkownika i wcześniej powiązany obiekt.
    $target = null;
    if ($scanTargetId) {
        $targetStmt = $pdo->prepare('SELECT id, name, linked_type, linked_id, created_at FROM scan_targets WHERE id = ?');
        $targetStmt->execute([$scanTargetId]);
        $target = $targetStmt->fetch() ?: null;
    }
    // Dopasowanie po adresie i nazwie tylko w tej samej sieci: za innym agentem to inna maszyna (chyba że zgadza się MAC).
    $net = host_net_for_target_id($scanTargetId);
    $proof = ['macs' => array_column((array) ($payload['interfaces'] ?? []), 'mac'), 'serial' => (string) ($payload['hardware']['serial'] ?? '')];
    $findElement = function (string $type, string $sql, array $params) use ($pdo, $net, $proof): ?int {
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        return host_net_pick_element($pdo, $type, $stmt->fetchAll(PDO::FETCH_KEY_PAIR), $net, $proof);
    };
    // Agent usunięty w panelu jest zablokowany: dane odrzucamy, chyba że to świadome ponowne dodanie (wtedy blokada znika).
    agent_import_gate($pdo, $payload, $target);
    $displayName = $target ? trim((string) $target['name']) : null;

    $agent = null;
    if ($agentUid !== '') {
        $stmt = $pdo->prepare('SELECT id, virtual_machine_id, physical_server_id FROM agent_hosts WHERE agent_uid = ? ORDER BY id LIMIT 1');
        $stmt->execute([$agentUid]);
        $agent = $stmt->fetch();
    }
    if (!$agent && $target) {
        $stmt = $pdo->prepare('SELECT id, virtual_machine_id, physical_server_id FROM agent_hosts WHERE token = ? LIMIT 1');
        $stmt->execute([$storedToken]);
        $agent = $stmt->fetch();
    }
    if (!$agent) {
        // Domyślny hostname (localhost.local) nie identyfikuje hosta - wtedy dopasowanie tylko po IP.
        $generic = agent_generic_hostname($hostname);
        // Wiersz, który ma już identyfikator innego agenta, nie jest "tym samym hostem" tylko dlatego, że nazywa się tak samo.
        $stmt = $pdo->prepare('SELECT id, virtual_machine_id, physical_server_id, scan_target_id, (hostname = ? AND ? = 0) AS same_name FROM agent_hosts WHERE ((hostname = ? AND ? = 0) OR (ip_address = ? AND ? <> "")) AND (agent_uid IS NULL OR ? = "" OR agent_uid = ?) ORDER BY (hostname = ?) DESC, id LIMIT 50');
        $stmt->execute([$hostname, $generic ? 1 : 0, $hostname, $generic ? 1 : 0, $primaryIp, $primaryIp, $agentUid, $agentUid, $hostname]);
        foreach ($stmt->fetchAll() as $row) {
            [$type, $elementId] = $row['virtual_machine_id'] ? ['virtual_machines', (int) $row['virtual_machine_id']] : ['physical_servers', (int) $row['physical_server_id']];
            $same = $elementId
                ? host_net_same_element($pdo, $type, $elementId, $net, ['name' => (bool) $row['same_name']] + $proof)
                : host_net_for_target_id((int) $row['scan_target_id']) === $net;
            if ($same) {
                $agent = $row;
                break;
            }
        }
    }
    if (!$agent && $agentUid === '' && !str_starts_with($storedToken, 'auto-')) {
        $stmt = $pdo->prepare('SELECT id, virtual_machine_id, physical_server_id FROM agent_hosts WHERE token = ? LIMIT 1');
        $stmt->execute([$storedToken]);
        $agent = $stmt->fetch();
    }

    $vmId = $agent['virtual_machine_id'] ?? null;
    $hwSince = vlan_db_now($pdo);
    $physicalId = $agent['physical_server_id'] ?? null;
    $isHypervisorScan = agent_host_role($payload) === 'hypervisor';
    $hypervisorId = null;
    $hypervisorVmCount = 0;

    if ($isHypervisorScan) {
        $forcedPhysicalId = null;
        if ($target && $target['linked_type'] === 'hypervisors' && $target['linked_id']) {
            $linked = $pdo->prepare('SELECT physical_server_id FROM hypervisors WHERE id = ?');
            $linked->execute([(int) $target['linked_id']]);
            $forcedPhysicalId = (int) $linked->fetchColumn() ?: null;
        }
        $physicalId = agent_ensure_physical_server($pdo, $payload, $forcedPhysicalId, $displayName, $net, $scanTargetId);
        $hypervisorId = agent_ensure_hypervisor($pdo, (int) $physicalId, $payload, $displayName, $net, $scanTargetId);
        $hypervisorVmCount = import_hypervisor_inventory($pdo, (int) $hypervisorId, $payload, $scanTargetId);
        $vmId = null;
    } else {
        if (!$vmId) {
            $vmId = $findElement('virtual_machines', 'SELECT id, name = ? FROM virtual_machines WHERE name = ? OR ip_address = ? ORDER BY id LIMIT 50', [$hostname, $hostname, $primaryIp]);
        }
        if (!$physicalId) {
            $physicalId = $findElement('physical_servers', 'SELECT id, hostname = ? FROM physical_servers WHERE hostname = ? OR management_ip = ? ORDER BY id LIMIT 50', [$hostname, $hostname, $primaryIp]);
        }
        if (!$vmId && !$physicalId) {
            $vmId = host_net_create_element($pdo, $scanTargetId, 'virtual_machines', fn () => agent_ensure_virtual_machine($pdo, $payload));
        }
        agent_update_virtual_machine_from_payload($pdo, $vmId ? (int) $vmId : null, $payload);
    }

    // Komponenty fizycznego serwera: ESXi (zawsze fizyczny) albo Linux niebędący maszyną wirtualną.
    if (!empty($payload['hw_components']) && $physicalId && ($isHypervisorScan || (!$vmId && !hw_is_virtual_host($payload['hardware'] ?? []) ))) {
        try {
            device_components_sync($pdo, 'physical_server_id', (int) $physicalId, $payload['hw_components'], $hwSince);
        } catch (Throwable $e) {
            error_log('sysmon: komponenty serwera nie zapisane: ' . $e->getMessage());
        }
    }
    $data = [
        'hostname' => $hostname,
        'ip_address' => $payload['primary_ip'] ?? null,
        'virtual_machine_id' => $vmId,
        'physical_server_id' => $physicalId,
        'os_name' => $payload['os']['name'] ?? null,
        'os_version' => $payload['os']['version'] ?? null,
        'cpu_summary' => $payload['cpu'] ?? null,
        'ram_mb' => isset($payload['ram_mb']) ? (int) $payload['ram_mb'] : null,
        'disk_summary' => json_encode($payload['disks'] ?? [], JSON_UNESCAPED_UNICODE),
        'firewall_summary' => json_encode($payload['firewall'] ?? [], JSON_UNESCAPED_UNICODE),
        'services_summary' => agent_inventory_summary($payload['services'] ?? []),
        'packages_summary' => agent_inventory_summary($payload['packages'] ?? []),
    ];

    if ($agent) {
        $data['token'] = $storedToken;
        $update = $pdo->prepare('UPDATE agent_hosts SET token = :token, hostname = :hostname, ip_address = :ip_address, virtual_machine_id = :virtual_machine_id, physical_server_id = :physical_server_id, os_name = :os_name, os_version = :os_version, cpu_summary = :cpu_summary, ram_mb = :ram_mb, disk_summary = :disk_summary, firewall_summary = :firewall_summary, services_summary = :services_summary, packages_summary = COALESCE(NULLIF(:packages_summary, ""), packages_summary), last_seen_at = NOW() WHERE id = :id');
        $data['id'] = (int) $agent['id'];
        $update->execute($data);
        $agentId = (int) $agent['id'];
    } else {
        $data['token'] = $storedToken;
        $insert = $pdo->prepare('INSERT INTO agent_hosts (token, hostname, ip_address, virtual_machine_id, physical_server_id, os_name, os_version, cpu_summary, ram_mb, disk_summary, firewall_summary, services_summary, packages_summary, last_seen_at) VALUES (:token, :hostname, :ip_address, :virtual_machine_id, :physical_server_id, :os_name, :os_version, :cpu_summary, :ram_mb, :disk_summary, :firewall_summary, :services_summary, :packages_summary, NOW())');
        $insert->execute($data);
        $agentId = (int) $pdo->lastInsertId();
    }

    $pdo->prepare('UPDATE agent_hosts SET agent_uid = COALESCE(?, agent_uid), scan_target_id = COALESCE(?, scan_target_id) WHERE id = ?')
        ->execute([$agentUid !== '' ? $agentUid : null, $scanTargetId ?: null, $agentId]);

    $scan = $pdo->prepare('INSERT INTO agent_scan_results (agent_host_id, payload) VALUES (?, ?)');
    $scan->execute([$agentId, json_encode(array_diff_key($payload, ['raw_xml' => 1]), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)]);
    // Pełne payloady bywają duże - zostają 3 ostatnie na hosta (historia zużycia jest w metric_samples).
    $pdo->prepare('DELETE FROM agent_scan_results WHERE agent_host_id = ? AND id NOT IN (SELECT id FROM (SELECT id FROM agent_scan_results WHERE agent_host_id = ? ORDER BY id DESC LIMIT 3) keep_rows)')
        ->execute([$agentId, $agentId]);

    $portCount = 0;
    if (!empty($payload['ports']) && is_array($payload['ports'])) {
        $portSelect = $pdo->prepare('SELECT id FROM discovered_ports WHERE virtual_machine_id <=> ? AND physical_server_id <=> ? AND COALESCE(ip_address, "") = ? AND protocol = ? AND port = ? AND source = "agent" LIMIT 1');
        $portUpdate = $pdo->prepare('UPDATE discovered_ports SET service_name = ?, process_name = ?, process_user = ?, process_unit = ?, process_path = ?, process_cmd = ?, last_seen_at = NOW(), notes = ? WHERE id = ?');
        $portInsert = $pdo->prepare('INSERT INTO discovered_ports (virtual_machine_id, physical_server_id, ip_address, protocol, port, service_name, process_name, process_user, process_unit, process_path, process_cmd, source, last_seen_at, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "agent", NOW(), ?)');
        // Starsze agenty (ss bez roota) podają tylko „uid:104” - nazwę konta bierzemy z listy kont z tego samego raportu.
        $loginsByUid = [];
        foreach ($payload['local_users'] ?? [] as $account) {
            if (is_array($account) && ($account['uid'] ?? '') !== '' && ($account['login'] ?? '') !== '') {
                $loginsByUid[(string) $account['uid']] = (string) $account['login'];
            }
        }
        foreach ($payload['ports'] as $port) {
            $portNumber = (int) ($port['port'] ?? $port['number'] ?? 0);
            if ($portNumber <= 0) {
                continue;
            }
            $ipAddress = trim((string) ($port['address'] ?? $payload['primary_ip'] ?? ''));
            $protocol = strtolower((string) ($port['protocol'] ?? 'tcp')) === 'udp' ? 'udp' : 'tcp';
            $serviceName = agent_limit_string($port['service'] ?? '', 255);
            $process = array_map(fn ($v) => (string) $v, [agent_limit_string($port['process'] ?? '', 120), agent_limit_string($port['user'] ?? '', 64), agent_limit_string($port['unit'] ?? '', 120), agent_limit_string($port['exe'] ?? '', 255), agent_limit_string($port['cmd'] ?? '', 255)]);
            if ($process[1] === '' && preg_match('/^uid:(\d+)$/', (string) $serviceName, $m)) {
                $process[1] = $loginsByUid[$m[1]] ?? ('uid ' . $m[1]);
            } elseif ($process[1] === '' && preg_match('/^ino:\d+$/', (string) $serviceName)) {
                $process[1] = 'root';
            } elseif (str_starts_with($process[1], 'uid ') && isset($loginsByUid[substr($process[1], 4)])) {
                $process[1] = $loginsByUid[substr($process[1], 4)];
            }
            $process = array_map(fn ($v) => $v !== '' ? $v : null, $process);
            $notes = 'Agent: ' . $hostname;
            $portSelect->execute([$vmId ?: null, $physicalId ?: null, $ipAddress, $protocol, $portNumber]);
            $existingPortId = $portSelect->fetchColumn();
            if ($existingPortId) {
                $portUpdate->execute(array_merge([$serviceName], $process, [$notes, (int) $existingPortId]));
            } else {
                $portInsert->execute(array_merge([$vmId, $physicalId, $ipAddress !== '' ? $ipAddress : null, $protocol, $portNumber, $serviceName], $process, [$notes]));
            }
            $portCount++;
        }
    }

    update_machine_inventory($pdo, $vmId ? (int) $vmId : null, $physicalId ? (int) $physicalId : null, $payload);
    // System, firmware i oprogramowanie z wersjami + historia zmian wersji.
    versions_sync_host($pdo, $vmId ? (int) $vmId : null, $physicalId ? (int) $physicalId : null, $hypervisorId ? (int) $hypervisorId : null, $payload);
    // Pełna lista pakietów: suma kontrolna, historia zmian, incydent przy zmianie.
    $packagesState = '';
    try {
        [$pkgType, $pkgId] = $vmId ? ['virtual_machines', (int) $vmId] : ($physicalId ? ['physical_servers', (int) $physicalId] : ($hypervisorId ? ['hypervisors', (int) $hypervisorId] : ['', 0]));
        $packagesState = $pkgType !== '' ? packages_sync($pdo, $pkgType, $pkgId, $payload, (string) $hostname, (string) ($payload['primary_ip'] ?? '')) : '';
    } catch (Throwable $e) {
        error_log('SIEMDB packages_sync: ' . $e->getMessage());
    }
    $networkLinkCount = import_agent_network_links($pdo, $vmId ? (int) $vmId : null, $physicalId ? (int) $physicalId : null, $payload, $hostname);
    $partitionCount = import_agent_partitions($pdo, $vmId ? (int) $vmId : null, $physicalId ? (int) $physicalId : null, $payload, $hostname);

    $localUserCount = import_vm_local_users($pdo, $vmId ? (int) $vmId : null, $payload['local_users'] ?? [], $hostname);

    agent_record_host_usage($pdo, $vmId ? (int) $vmId : null, $physicalId ? (int) $physicalId : null, $payload);

    // Historia dostępności: skoro host właśnie przysłał dane (agent / skan), to w tej chwili działa.
    if (function_exists('availability_record')) {
        try {
            foreach ([['virtual_machines', $vmId], ['physical_servers', $physicalId], ['hypervisors', $hypervisorId]] as [$availType, $availId]) {
                if ($availId) {
                    availability_record($pdo, $availType, (int) $availId, true, $scanTargetId ? 'skan' : 'agent');
                }
            }
        } catch (Throwable $e) {
            // historia dostępności nie przerywa importu
        }
    }

    if ($hypervisorId) {
        $vlanCount = agent_sync_host_vlans($pdo, 'hypervisor', (int) $hypervisorId, $payload, $scanTargetId);
    } elseif ($vmId) {
        $vlanCount = agent_sync_host_vlans($pdo, 'virtual_machine', (int) $vmId, $payload, $scanTargetId);
    } else {
        $vlanCount = agent_sync_host_vlans($pdo, 'physical_server', (int) $physicalId, $payload, $scanTargetId);
    }

    return ['agent_id' => $agentId, 'vlans' => $vlanCount, 'vm_id' => $vmId ? (int) $vmId : null, 'physical_server_id' => $physicalId ? (int) $physicalId : null, 'hypervisor_id' => $hypervisorId ? (int) $hypervisorId : null, 'ports' => $portCount, 'network_links' => $networkLinkCount, 'partitions' => $partitionCount, 'services' => count($payload['services'] ?? []), 'packages' => count($payload['packages'] ?? []), 'local_users' => $localUserCount, 'hypervisor_vms' => $hypervisorVmCount, 'hostname' => $hostname, 'packages_state' => $packagesState];
}


/** Zużycie zmierzone przez agenta wewnątrz hosta (Linux/Windows): CPU, RAM, load, partycje → metryki + stats_json. */
function agent_record_host_usage(PDO $pdo, ?int $vmId, ?int $physicalId, array $payload): void
{
    $usage = is_array($payload['usage'] ?? null) ? $payload['usage'] : [];
    $metrics = [
        'cpu_percent' => $usage['cpu_percent'] ?? null,
        'mem_percent' => $usage['memory_percent'] ?? null,
        'mem_guest_mb' => $usage['memory_used_mb'] ?? null,
        'load1' => $usage['load1'] ?? null,
    ];
    $maxDisk = null;
    $rootDisk = null;
    foreach ($payload['disks'] ?? [] as $disk) {
        $mount = trim((string) ($disk['mount'] ?? ''));
        $percent = agent_used_percent($disk['used_percent'] ?? null);
        if ($mount === '' || $percent === null) {
            continue;
        }
        $metrics['disk_used_percent:' . $mount] = $percent;
        $maxDisk = max($maxDisk ?? 0, $percent);
        if ($mount === '/' || strtoupper($mount) === 'C:') {
            $rootDisk = $percent;
        }
    }
    if (!array_filter($metrics, fn ($v) => $v !== null && $v !== '')) {
        return;
    }

    if ($vmId) {
        $metrics['disk_percent'] = $rootDisk ?? $maxDisk;
        metric_record($pdo, 'virtual_machine', $vmId, $metrics);
        if ($usage) {
            // Dane z wnętrza systemu są dokładniejsze niż szacunek wirtualizatora - uzupełniamy kolumny podglądu.
            $pdo->prepare('UPDATE virtual_machines SET cpu_usage_percent = COALESCE(?, cpu_usage_percent), memory_usage_percent = COALESCE(?, memory_usage_percent), disk_usage_percent = COALESCE(?, disk_usage_percent), uptime_seconds = COALESCE(?, uptime_seconds) WHERE id = ?')
                ->execute([agent_int_or_null($usage['cpu_percent'] ?? null), agent_int_or_null($usage['memory_percent'] ?? null), $rootDisk ?? $maxDisk, agent_int_or_null($usage['uptime_seconds'] ?? null), $vmId]);
            $row = $pdo->prepare('SELECT stats_json FROM virtual_machines WHERE id = ?');
            $row->execute([$vmId]);
            $stats = json_decode((string) $row->fetchColumn(), true) ?: [];
            $stats['agent_usage'] = $usage + ['at' => date('c')];
            $pdo->prepare('UPDATE virtual_machines SET stats_json = ?, stats_at = NOW() WHERE id = ?')->execute([json_encode($stats, JSON_UNESCAPED_UNICODE), $vmId]);
        }
    } elseif ($physicalId && agent_host_role($payload) !== 'hypervisor') {
        $metrics['disk_percent'] = $rootDisk ?? $maxDisk;
        metric_record($pdo, 'physical_server', $physicalId, $metrics);
        $pdo->prepare('UPDATE physical_servers SET stats_json = ?, stats_at = NOW() WHERE id = ?')->execute([json_encode(['agent_usage' => $usage + ['at' => date('c')]], JSON_UNESCAPED_UNICODE), $physicalId]);
    }
}
