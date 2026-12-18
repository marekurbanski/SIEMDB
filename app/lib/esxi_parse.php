<?php

/**
 * Parser surowych danych ESXi zebranych przez agenta (<esxi_raw>):
 * - zrzuty vim-cmd (hostsummary, vmsvc/get.summary, vmsvc/get.guest) → tablice PHP,
 * - CSV z esxcli --formatter=csv (vSwitche, portgrupy, pNIC, vmk, datastore'y, porty VM).
 * Wynik: hypervisor_inventory (podsumowanie hosta, datastore'y, sieć wirtualna, VM z bieżącym zużyciem).
 */

/** Zrzut vim-cmd "(typ) { klucz = wartość, ... }" → zagnieżdżona tablica. */
function vim_parse(string $text): array
{
    $lines = preg_split('/\r?\n/', $text);
    $count = count($lines);
    for ($i = 0; $i < $count; $i++) {
        if (preg_match('/^\s*\([^)]*\)\s*\{\s*$/', $lines[$i])) {
            $i++;
            return vim_parse_object($lines, $i);
        }
    }
    return [];
}

function vim_clean_line(string $line): string
{
    return rtrim(rtrim(trim($line)), ',');
}

function vim_parse_scalar(string $value, array $lines, int &$i): mixed
{
    if ($value === '<unset>' || preg_match('/^\([^)]*\)\s*null$/', $value)) {
        return null;
    }
    if (str_starts_with($value, '"')) {
        // Tekst może ciągnąć się przez kilka linii (np. annotation).
        while ((strlen($value) < 2 || !str_ends_with($value, '"')) && $i < count($lines)) {
            $value .= "\n" . vim_clean_line($lines[$i]);
            $i++;
        }
        return stripcslashes(substr($value, 1, -1));
    }
    if (str_starts_with($value, "'") && str_ends_with($value, "'")) {
        return substr($value, 1, -1);
    }
    if ($value === 'true') {
        return true;
    }
    if ($value === 'false') {
        return false;
    }
    if (preg_match('/^-?\d+$/', $value)) {
        return (int) $value;
    }
    if (is_numeric($value)) {
        return (float) $value;
    }
    return $value;
}

function vim_parse_value(string $value, array $lines, int &$i): mixed
{
    if (preg_match('/^\([^)]*\)\s*\{$/', $value)) {
        return vim_parse_object($lines, $i);
    }
    if (preg_match('/^\([^)]*\)\s*\[$/', $value)) {
        return vim_parse_array($lines, $i);
    }
    return vim_parse_scalar($value, $lines, $i);
}

function vim_parse_object(array $lines, int &$i): array
{
    $out = [];
    $count = count($lines);
    while ($i < $count) {
        $line = vim_clean_line($lines[$i]);
        $i++;
        if ($line === '') {
            continue;
        }
        if ($line === '}') {
            break;
        }
        if (preg_match('/^([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$/s', $line, $m)) {
            $out[$m[1]] = vim_parse_value($m[2], $lines, $i);
        }
    }
    return $out;
}

function vim_parse_array(array $lines, int &$i): array
{
    $out = [];
    $count = count($lines);
    while ($i < $count) {
        $line = vim_clean_line($lines[$i]);
        $i++;
        if ($line === '') {
            continue;
        }
        if ($line === ']') {
            break;
        }
        $out[] = vim_parse_value($line, $lines, $i);
    }
    return $out;
}

/** CSV z esxcli → lista wierszy asocjacyjnych (obsługuje pola w cudzysłowach z przecinkami). */
function esxi_csv(?string $text): array
{
    $rows = [];
    $header = null;
    foreach (preg_split('/\r?\n/', trim((string) $text)) as $line) {
        if (trim($line) === '') {
            continue;
        }
        $cols = str_getcsv($line, ',', '"', '\\');
        if ($header === null) {
            $header = $cols;
            continue;
        }
        $row = [];
        foreach ($header as $index => $name) {
            if ($name !== '') {
                $row[$name] = trim((string) ($cols[$index] ?? ''));
            }
        }
        $rows[] = $row;
    }
    return $rows;
}

function esxi_csv_list(string $value): array
{
    return array_values(array_filter(array_map('trim', explode(',', $value)), fn ($v) => $v !== ''));
}

function esxi_vlan_label(mixed $vlan): string
{
    $vlan = (int) $vlan;
    return match (true) {
        $vlan === 0 => 'brak tagu',
        $vlan === 4095 => 'trunk (wszystkie VLANy)',
        default => 'VLAN ' . $vlan,
    };
}

function esxi_percent(mixed $part, mixed $total): ?int
{
    $total = (float) $total;
    if ($total <= 0 || $part === null || $part === '') {
        return null;
    }
    return (int) max(0, min(100, round(((float) $part) * 100 / $total)));
}

/**
 * Buduje inventory wirtualizatora z surowych danych ESXi.
 * $raw = ['hostsummary' => '...', 'vm_summary:16' => '...', 'portgroups' => 'csv', ...]
 * $legacy = inventory zbudowane po stronie agenta (używane jako uzupełnienie, np. sieci wyłączonych VM z plików .vmx).
 */
function esxi_build_inventory(array $raw, array $legacy = []): array
{
    $host = vim_parse((string) ($raw['hostsummary'] ?? ''));
    $hw = $host['hardware'] ?? [];
    $quick = $host['quickStats'] ?? [];
    $product = $host['config']['product'] ?? [];

    $platform = [];
    foreach (explode("\n", (string) ($raw['platform'] ?? '')) as $line) {
        if (preg_match('/^\s*([^:]+):\s*(.*)$/', $line, $m)) {
            $platform[trim($m[1])] = trim($m[2]);
        }
    }

    // --- Czujniki: pobór mocy i temperatury
    $sensors = [];
    foreach ($host['runtime']['healthSystemRuntime']['systemHealthInfo']['numericSensorInfo'] ?? [] as $sensor) {
        $units = (string) ($sensor['baseUnits'] ?? '');
        if (!in_array($units, ['Watts', 'Degrees C', 'RPM'], true) || !isset($sensor['currentReading'])) {
            continue;
        }
        $sensors[] = [
            'name' => (string) ($sensor['name'] ?? ''),
            'value' => round(((float) $sensor['currentReading']) * (10 ** (int) ($sensor['unitModifier'] ?? 0)), 1),
            'unit' => ['Watts' => 'W', 'Degrees C' => '°C', 'RPM' => 'RPM'][$units],
            'state' => (string) ($sensor['healthState']['key'] ?? ''),
        ];
    }
    $powerWatts = null;
    $inletTemp = null;
    foreach ($sensors as $sensor) {
        if ($powerWatts === null && $sensor['unit'] === 'W' && stripos($sensor['name'], 'Pwr Consumption') !== false) {
            $powerWatts = $sensor['value'];
        }
        if ($inletTemp === null && $sensor['unit'] === '°C' && stripos($sensor['name'], 'Inlet') !== false) {
            $inletTemp = $sensor['value'];
        }
    }

    // --- Sieć wirtualna
    $portgroups = [];
    foreach (esxi_csv($raw['portgroups'] ?? '') as $row) {
        $name = (string) ($row['Name'] ?? '');
        if ($name === '') {
            continue;
        }
        $portgroups[$name] = [
            'name' => $name,
            'vswitch' => (string) ($row['VirtualSwitch'] ?? ''),
            'vlan' => (string) ($row['VLANID'] ?? ''),
            'vlan_label' => esxi_vlan_label($row['VLANID'] ?? 0),
            'active_clients' => (int) ($row['ActiveClients'] ?? 0),
            'vms' => [],
        ];
    }
    $vswitches = [];
    foreach (esxi_csv($raw['vswitches'] ?? '') as $row) {
        $name = (string) ($row['Name'] ?? '');
        if ($name === '') {
            continue;
        }
        $vswitches[$name] = [
            'name' => $name,
            'mtu' => (int) ($row['MTU'] ?? 0),
            'uplinks' => esxi_csv_list((string) ($row['Uplinks'] ?? '')),
            'portgroups' => esxi_csv_list((string) ($row['Portgroups'] ?? '')),
            'ports_used' => (int) ($row['UsedPorts'] ?? 0),
            'ports_configured' => (int) ($row['ConfiguredPorts'] ?? 0),
            'cdp' => (string) ($row['CDPStatus'] ?? ''),
        ];
    }
    $uplinkSwitch = [];
    foreach ($vswitches as $vs) {
        foreach ($vs['uplinks'] as $uplink) {
            $uplinkSwitch[$uplink] = $vs['name'];
        }
    }
    $pnics = [];
    foreach (esxi_csv($raw['nics'] ?? '') as $row) {
        $name = (string) ($row['Name'] ?? '');
        if ($name === '') {
            continue;
        }
        $pnics[] = [
            'name' => $name,
            'mac' => strtolower((string) ($row['MACAddress'] ?? '')),
            'link' => (string) ($row['Link'] ?? ''),
            'speed_mbps' => (int) ($row['Speed'] ?? 0),
            'duplex' => (string) ($row['Duplex'] ?? ''),
            'driver' => (string) ($row['Driver'] ?? ''),
            'description' => (string) ($row['Description'] ?? ''),
            'mtu' => (int) ($row['MTU'] ?? 0),
            'vswitch' => $uplinkSwitch[$name] ?? '',
        ];
    }
    $vmkIp = [];
    foreach (esxi_csv($raw['vmk_ipv4'] ?? '') as $row) {
        $vmkIp[(string) ($row['Name'] ?? '')] = $row;
    }
    $vmkernel = [];
    foreach (esxi_csv($raw['vmk'] ?? '') as $row) {
        $name = (string) ($row['Name'] ?? '');
        if ($name === '') {
            continue;
        }
        $ip = $vmkIp[$name] ?? [];
        $prefix = !empty($ip['IPv4Netmask']) ? scan_netmask_to_prefix((string) $ip['IPv4Netmask']) : null;
        $pg = (string) ($row['Portgroup'] ?? '');
        $vmkernel[] = [
            'name' => $name,
            'portgroup' => $pg,
            'vswitch' => (string) ($row['Portset'] ?? ($portgroups[$pg]['vswitch'] ?? '')),
            'vlan' => $portgroups[$pg]['vlan'] ?? '',
            'mac' => strtolower((string) ($row['MACAddress'] ?? '')),
            'mtu' => (int) ($row['MTU'] ?? 0),
            'ip' => (string) ($ip['IPv4Address'] ?? ''),
            'prefix' => $prefix,
            'gateway' => (string) ($ip['Gateway'] ?? ''),
            'address_type' => (string) ($ip['AddressType'] ?? ''),
        ];
    }

    // --- Datastore'y (VMFS/NFS/vSAN) i wolumeny systemowe
    $datastores = [];
    $systemVolumes = [];
    foreach (esxi_csv($raw['filesystems'] ?? '') as $row) {
        $size = (int) ($row['Size'] ?? 0);
        $free = (int) ($row['Free'] ?? 0);
        $type = (string) ($row['Type'] ?? '');
        $entry = [
            'name' => (string) ($row['VolumeName'] ?? '') ?: substr((string) ($row['UUID'] ?? ''), 0, 8),
            'uuid' => (string) ($row['UUID'] ?? ''),
            'type' => $type,
            'mount' => (string) ($row['MountPoint'] ?? ''),
            'size_bytes' => $size,
            'free_bytes' => $free,
            'used_bytes' => max(0, $size - $free),
            'used_percent' => esxi_percent($size - $free, $size),
        ];
        if (preg_match('/^(VMFS|NFS|vsan|vvol)/i', $type)) {
            $datastores[] = $entry;
        } else {
            $systemVolumes[] = $entry;
        }
    }

    // --- Porty VM na vSwitchach (działa też bez VMware Tools)
    $portsByVm = [];
    foreach (esxi_csv($raw['vm_networks'] ?? '') as $row) {
        $world = (string) ($row['WorldID'] ?? '');
        $vmName = (string) ($row['Name'] ?? '');
        foreach (esxi_csv($raw['vm_ports:' . $world] ?? '') as $port) {
            $portsByVm[$vmName][] = $port;
        }
    }
    $legacyByName = [];
    foreach ($legacy['vms'] ?? [] as $vm) {
        $name = (string) ($vm['name'] ?? '');
        if ($name !== '' && (!isset($legacyByName[$name]) || !empty($vm['networks']))) {
            $legacyByName[$name] = $vm;
        }
    }

    // Wersja sprzętu wirtualnego (vmx-NN) jest tylko w zbiorczej liście maszyn.
    $hwVersions = [];
    foreach (explode("\n", (string) ($raw['getallvms'] ?? '')) as $line) {
        if (preg_match('/^(\d+)\s.*\s(vmx-\d+)(\s|$)/', $line, $m)) {
            $hwVersions[$m[1]] = $m[2];
        }
    }

    // --- Maszyny wirtualne
    $vms = [];
    $running = 0;
    foreach ($raw as $key => $text) {
        if (!preg_match('/^vm_summary:(\d+)$/', (string) $key, $m)) {
            continue;
        }
        $vmid = $m[1];
        $s = vim_parse((string) $text);
        if (!$s) {
            continue;
        }
        $g = vim_parse((string) ($raw['vm_guest:' . $vmid] ?? ''));
        $cfg = $s['config'] ?? [];
        $rt = $s['runtime'] ?? [];
        $qs = $s['quickStats'] ?? [];
        $guest = $s['guest'] ?? [];
        $name = (string) ($cfg['name'] ?? ('vm-' . $vmid));
        $powerState = (string) ($rt['powerState'] ?? '');
        $isOn = strtolower($powerState) === 'poweredon';
        if ($isOn) {
            $running++;
        }

        // Karty sieciowe: guest (Tools) + porty vSwitcha + pliki .vmx
        $nics = [];
        $guestOnly = [];
        foreach ($g['net'] ?? [] as $net) {
            $ips = [];
            foreach ($net['ipConfig']['ipAddress'] ?? [] as $addr) {
                if (filter_var($addr['ipAddress'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $ips[] = ['ip' => $addr['ipAddress'], 'prefix' => (int) ($addr['prefixLength'] ?? 0)];
                }
            }
            if (!$ips) {
                foreach ($net['ipAddress'] ?? [] as $addr) {
                    if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        $ips[] = ['ip' => $addr, 'prefix' => 0];
                    }
                }
            }
            $entry = ['mac' => strtolower((string) ($net['macAddress'] ?? '')), 'network' => (string) ($net['network'] ?? ''), 'connected' => (bool) ($net['connected'] ?? false), 'ips' => $ips];
            if ($entry['network'] === '' && (int) ($net['deviceConfigId'] ?? -1) < 0) {
                $guestOnly[] = $entry;   // interfejsy wewnątrz gościa (docker, mostki, tunele)
            } else {
                $nics[$entry['mac'] ?: 'g' . count($nics)] = $entry;
            }
        }
        foreach ($portsByVm[$name] ?? [] as $port) {
            $mac = strtolower((string) ($port['MACAddress'] ?? ''));
            $key = ($mac !== '' && $mac !== '00:00:00:00:00:00') ? $mac : 'p' . ($port['PortID'] ?? count($nics));
            $nics[$key] ??= ['mac' => $mac === '00:00:00:00:00:00' ? '' : $mac, 'network' => '', 'connected' => true, 'ips' => []];
            $nics[$key]['network'] = $nics[$key]['network'] ?: (string) ($port['Portgroup'] ?? '');
            $nics[$key]['vswitch'] = (string) ($port['vSwitch'] ?? '');
            $nics[$key]['port_id'] = (string) ($port['PortID'] ?? '');
            $portIp = (string) ($port['IPAddress'] ?? '');
            if (!$nics[$key]['ips'] && $portIp !== '' && $portIp !== '0.0.0.0') {
                $nics[$key]['ips'][] = ['ip' => $portIp, 'prefix' => 0];
            }
        }
        if (!$nics && isset($legacyByName[$name])) {
            $networks = esxi_csv_list((string) ($legacyByName[$name]['networks'] ?? ''));
            $macs = esxi_csv_list((string) ($legacyByName[$name]['macs'] ?? ''));
            foreach ($networks as $index => $network) {
                $nics['v' . $index] = ['mac' => strtolower($macs[$index] ?? ''), 'network' => $network, 'connected' => $isOn, 'ips' => []];
            }
        }
        $nicList = [];
        foreach (array_values($nics) as $index => $nic) {
            $pg = $portgroups[$nic['network']] ?? null;
            $vswitch = $nic['vswitch'] ?? ($pg['vswitch'] ?? '');
            $vlanRaw = $pg['vlan'] ?? '';
            $nicList[] = [
                'name' => 'nic' . $index,
                'mac' => $nic['mac'],
                'network' => $nic['network'],
                'bridge' => $nic['network'],
                'vswitch' => $vswitch,
                'uplinks' => $vswitches[$vswitch]['uplinks'] ?? [],
                'vlan_raw' => $vlanRaw,
                'vlan_label' => $pg ? $pg['vlan_label'] : '',
                'vlan' => vlan_valid_tag($vlanRaw) ? (string) $vlanRaw : '',
                'connected' => $nic['connected'],
                'ips' => $nic['ips'],
                'ip' => $nic['ips'][0]['ip'] ?? '',
            ];
            if ($pg) {
                $portgroups[$nic['network']]['vms'][] = $name;
            }
        }

        // Dyski widziane w gościu (wymaga VMware Tools)
        $disks = [];
        $diskCap = 0;
        $diskFree = 0;
        foreach ($g['disk'] ?? [] as $disk) {
            $cap = (int) ($disk['capacity'] ?? 0);
            $free = (int) ($disk['freeSpace'] ?? 0);
            if ($cap <= 0) {
                continue;
            }
            $disks[] = ['path' => (string) ($disk['diskPath'] ?? ''), 'capacity_bytes' => $cap, 'free_bytes' => $free, 'used_percent' => esxi_percent($cap - $free, $cap)];
            $diskCap += $cap;
            $diskFree += $free;
        }

        $memoryMb = (int) ($cfg['memorySizeMB'] ?? 0);
        $cpuMax = (int) ($rt['maxCpuUsage'] ?? 0);
        $vmPath = (string) ($cfg['vmPathName'] ?? '');
        $guestIp = (string) ($guest['ipAddress'] ?? '');
        if (!filter_var($guestIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $guestIp = '';
            foreach ($nicList as $nic) {
                if ($nic['ip'] !== '') {
                    $guestIp = $nic['ip'];
                    break;
                }
            }
        }

        $vms[] = [
            'id' => $vmid,
            'name' => $name,
            'uuid' => (string) ($cfg['uuid'] ?? ''),
            'power_state' => $powerState,
            'guest_os' => (string) ($guest['guestFullName'] ?? ($cfg['guestFullName'] ?? '')),
            'guest_hostname' => (string) ($guest['hostName'] ?? ''),
            'tools_status' => (string) ($guest['toolsRunningStatus'] ?? ($guest['toolsStatus'] ?? '')),
            'tools_version' => versions_vmware_tools($g['toolsVersion'] ?? ''),
            'hw_version' => (string) ($hwVersions[$vmid] ?? ($cfg['hwVersion'] ?? '')),
            'annotation' => trim((string) ($cfg['annotation'] ?? '')),
            'ip_address' => $guestIp,
            'cpu_count' => (int) ($cfg['numCpu'] ?? 0) ?: '',
            'memory_mb' => $memoryMb ?: '',
            'datastore' => preg_match('/^\[([^\]]+)\]/', $vmPath, $dm) ? $dm[1] : '',
            'vmx_path' => $vmPath,
            'committed_bytes' => (int) ($s['storage']['committed'] ?? 0),
            'uncommitted_bytes' => (int) ($s['storage']['uncommitted'] ?? 0),
            'uptime_seconds' => $isOn ? (int) ($qs['uptimeSeconds'] ?? 0) : 0,
            'boot_time' => (string) ($rt['bootTime'] ?? ''),
            'heartbeat' => (string) ($qs['guestHeartbeatStatus'] ?? ''),
            'overall_status' => (string) ($s['overallStatus'] ?? ''),
            'num_disks' => (int) ($cfg['numVirtualDisks'] ?? 0),
            'nics' => $nicList,
            'guest_interfaces' => $guestOnly,
            'disks' => $disks,
            'usage' => [
                'cpu_mhz' => $isOn ? (int) ($qs['overallCpuUsage'] ?? 0) : 0,
                'cpu_max_mhz' => $cpuMax,
                'cpu_percent' => $isOn ? esxi_percent($qs['overallCpuUsage'] ?? 0, $cpuMax) : ($powerState !== '' ? 0 : null),
                'memory_guest_mb' => $isOn ? (int) ($qs['guestMemoryUsage'] ?? 0) : 0,
                'memory_host_mb' => $isOn ? (int) ($qs['hostMemoryUsage'] ?? 0) : 0,
                'memory_percent' => $isOn ? esxi_percent($qs['guestMemoryUsage'] ?? 0, $memoryMb) : ($powerState !== '' ? 0 : null),
                'memory_host_percent' => $isOn ? esxi_percent($qs['hostMemoryUsage'] ?? 0, $memoryMb) : ($powerState !== '' ? 0 : null),
                'disk_percent' => $diskCap > 0 ? esxi_percent($diskCap - $diskFree, $diskCap) : null,
                'disk_capacity_bytes' => $diskCap ?: null,
                'disk_used_bytes' => $diskCap > 0 ? $diskCap - $diskFree : null,
                'ballooned_mb' => (int) ($qs['balloonedMemory'] ?? 0),
                'swapped_mb' => (int) ($qs['swappedMemory'] ?? 0),
            ],
        ];
    }
    usort($vms, fn ($a, $b) => strcasecmp($a['name'], $b['name']));

    $cpuTotal = ((int) ($hw['cpuMhz'] ?? 0)) * ((int) ($hw['numCpuCores'] ?? 0));
    $memTotalMb = (int) round(((float) ($hw['memorySize'] ?? 0)) / 1048576);
    $dsTotal = array_sum(array_column($datastores, 'size_bytes'));
    $dsUsed = array_sum(array_column($datastores, 'used_bytes'));

    return [
        'source' => 'esxi_raw',
        'summary' => [
            'cpu_usage_mhz' => (int) ($quick['overallCpuUsage'] ?? 0),
            'cpu_total_mhz' => $cpuTotal,
            'cpu_usage_percent' => esxi_percent($quick['overallCpuUsage'] ?? null, $cpuTotal) ?? '',
            'memory_used_mb' => (int) ($quick['overallMemoryUsage'] ?? 0),
            'memory_total_mb' => $memTotalMb,
            'memory_usage_percent' => esxi_percent($quick['overallMemoryUsage'] ?? null, $memTotalMb) ?? '',
            'storage_total_bytes' => $dsTotal,
            'storage_used_bytes' => $dsUsed,
            'storage_usage_percent' => esxi_percent($dsUsed, $dsTotal) ?? '',
            'vm_total' => count($vms),
            'vm_running' => $running,
            'vendor' => (string) ($hw['vendor'] ?? ($platform['Vendor Name'] ?? '')),
            'model' => (string) ($hw['model'] ?? ($platform['Product Name'] ?? '')),
            'serial' => (string) ($platform['Serial Number'] ?? ''),
            'cpu_model' => preg_replace('/\s+/', ' ', (string) ($hw['cpuModel'] ?? '')),
            'cpu_packages' => (int) ($hw['numCpuPkgs'] ?? 0),
            'cpu_cores' => (int) ($hw['numCpuCores'] ?? 0),
            'cpu_threads' => (int) ($hw['numCpuThreads'] ?? 0),
            'uptime_seconds' => (int) ($quick['uptime'] ?? 0),
            'boot_time' => (string) ($host['runtime']['bootTime'] ?? ''),
            'product' => (string) ($product['fullName'] ?? ''),
            'version' => trim(((string) ($product['version'] ?? '')) . (isset($product['build']) ? ' build ' . $product['build'] : '')),
            'hostname' => (string) ($host['config']['name'] ?? ''),
            'power_watts' => $powerWatts,
            'inlet_temp_c' => $inletTemp,
        ],
        'datastores' => $datastores,
        'system_volumes' => $systemVolumes,
        'vswitches' => array_values($vswitches),
        'portgroups' => array_values($portgroups),
        'pnics' => $pnics,
        'vmkernel' => $vmkernel,
        'sensors' => $sensors,
        'vms' => $vms,
    ];
}
