<?php

/**
 * Skanery urządzeń sieciowych: Cisco IOS/IOS-XE, MikroTik RouterOS, FortiGate.
 * Każdy parser zwraca wspólną strukturę $dev, którą zapisuje import_network_device_scan().
 *
 * $dev = [
 *   'hostname', 'vendor', 'model', 'serial', 'firmware', 'uptime', 'type' (switch|router|firewall),
 *   'vlans' => [tag => nazwa],
 *   'interfaces' => [[name, description, mac, status, mode, ips[], access_vlan, native_vlan, tagged[], untagged[], vlan_id, parent]],
 *   'neighbors' => [[ip, mac, interface, ...]],
 * ]
 */

function net_dev_template(string $vendor, string $type): array
{
    return ['hostname' => '', 'vendor' => $vendor, 'model' => '', 'serial' => '', 'firmware' => '', 'boot' => '', 'hw' => '', 'uptime' => '', 'type' => $type, 'vlans' => [], 'interfaces' => [], 'neighbors' => [], 'extra' => []];
}

function net_iface(string $name, array $data = []): array
{
    return array_merge([
        'name' => $name, 'description' => '', 'mac' => '', 'status' => '', 'mode' => 'routed', 'ips' => [],
        'access_vlan' => null, 'native_vlan' => null, 'tagged' => [], 'untagged' => [], 'vlan_id' => null, 'parent' => '', 'default_name' => '',
    ], $data);
}

function net_mask_to_cidr(string $ip, string $mask): string
{
    $prefix = scan_netmask_to_prefix($mask);
    return $prefix !== null ? $ip . '/' . $prefix : $ip;
}

/* ====================== Cisco IOS / IOS-XE (SSH) ====================== */

function scan_net_cisco_ssh(array &$ctx): array
{
    $outputs = [];
    foreach ([
        'version' => 'show version',
        'run' => 'show running-config',
        'vlan' => 'show vlan brief',
        'trunk' => 'show interfaces trunk',
        'ipbrief' => 'show ip interface brief',
        'status' => 'show interfaces status',
        'arp' => 'show ip arp',
        'cdp' => 'show cdp neighbors detail',
        'lldp' => 'show lldp neighbors detail',
        'inventory' => 'show inventory',
    ] + netdev_cisco_extra_commands() as $key => $command) {
        $first = $key === 'version';
        $optional = isset(netdev_cisco_extra_commands()[$key]);
        try {
            $out = scan_ssh_run($ctx, $command, !$first, $optional ? 90 : 60);
        } catch (Throwable $e) {
            if (!$optional) {
                throw $e;
            }
            // Dane rozszerzone (routing, tablica MAC, liczniki) nie mogą przerwać skanu.
            scan_log($ctx, "  ({$command}: " . $e->getMessage() . ')');
            $out = '';
        }
        if (preg_match('/^\s*% (Invalid|Incomplete|Ambiguous|Authorization|Command authorization)/mi', $out)) {
            scan_log($ctx, "  ({$command}: niedostępne)");
            $out = '';
        }
        $outputs[$key] = $out;
    }
    if (trim($outputs['run']) === '') {
        $ctx['warnings'][] = 'Brak show running-config (konto bez privilege 15) - dane VLAN z show vlan/trunk.';
    }

    $dev = cisco_parse($outputs);
    netdev_cisco_extras($dev, $outputs);
    $dev["components"] = cisco_inventory_components((string) ($outputs["inventory"] ?? ""));
    return import_network_device_scan($ctx, $dev);
}

function cisco_parse(array $o): array
{
    $dev = net_dev_template('Cisco', 'switch');
    $version = $o['version'] ?? '';

    if (preg_match('/^(\S+) uptime is (.+)$/m', $version, $m)) {
        $dev['hostname'] = $m[1];
        $dev['uptime'] = trim($m[2]);
    }
    if (preg_match('/Cisco IOS[ -]XE Software[^\n]*?Version ([^,\s]+)/i', $version, $m) || (stripos($version, 'IOS-XE') !== false && preg_match('/Cisco IOS[^\n]*?Version ([^,\s]+)/i', $version, $m))) {
        $dev['firmware'] = 'IOS XE ' . $m[1];
    } elseif (preg_match('/Cisco IOS[^\n]*?Version ([^,\s]+)/i', $version, $m)) {
        $dev['firmware'] = 'IOS ' . $m[1];
    } elseif (stripos($version, 'NX-OS') !== false && preg_match('/^\s*(?:NXOS|system):\s+version\s+(\S+)/mi', $version, $m)) {
        $dev['firmware'] = 'NX-OS ' . $m[1];
    } elseif (preg_match('/Adaptive Security Appliance Software Version (\S+)/i', $version, $m)) {
        $dev['firmware'] = 'ASA ' . $m[1];
    } elseif (preg_match('/Version ([^,\s]+)/', $version, $m)) {
        $dev['firmware'] = $m[1];
    }
    // Bootloader i rewizja sprzętu - potrzebne przy sprawdzaniu podatności i doborze obrazu do aktualizacji.
    if (preg_match('/^BOOTLDR:[^\n]*?Version ([^,\s]+)/mi', $version, $m) || preg_match('/^ROM:[^\n]*?Version ([^,\s]+)/mi', $version, $m)) {
        $dev['boot'] = $m[1];
    }
    $hardware = [];
    if (preg_match('/^Version ID\s*:\s*(\S+)/mi', $version, $m) || preg_match('/PID:\s*\S+\s*,\s*VID:\s*(\S+)/', $o['inventory'] ?? '', $m)) {
        $hardware[] = $m[1];
    }
    if (preg_match('/^(?:Hardware Board Revision Number|Motherboard revision number|Model revision number)\s*:\s*(\S+)/mi', $version, $m)) {
        $hardware[] = 'płyta ' . $m[1];
    }
    $dev['hw'] = implode(' · ', $hardware);
    if (preg_match('/Model [Nn]umber\s*:\s*(\S+)/', $version, $m)) {
        $dev['model'] = $m[1];
    } elseif (preg_match('/^[Cc]isco (\S+) .*(?:processor|bytes of memory)/m', $version, $m)) {
        $dev['model'] = $m[1];
    }
    if (preg_match('/System [Ss]erial [Nn]umber\s*:\s*(\S+)/', $version, $m) || preg_match('/Processor board ID (\S+)/', $version, $m)) {
        $dev['serial'] = $m[1];
    }
    if (!$dev['serial'] && preg_match('/PID:\s*(\S+)\s*,.*SN:\s*(\S+)/', $o['inventory'] ?? '', $m)) {
        $dev['model'] = $dev['model'] ?: $m[1];
        $dev['serial'] = $m[2];
    }

    $ifaces = [];
    $get = function (string $name) use (&$ifaces) {
        $key = cisco_iface_key($name);
        $ifaces[$key] ??= net_iface($name);
        return $key;
    };

    // running-config: najpełniejsze źródło (adresy z maską, tryby, VLANy, opisy)
    $run = $o['run'] ?? '';
    if (preg_match('/^hostname (\S+)/m', $run, $m)) {
        $dev['hostname'] = $m[1];
    }
    foreach (preg_split('/^!/m', $run) as $block) {
        if (preg_match('/^vlan (\d+)\s*\n\s*name (.+)$/m', $block, $m)) {
            $dev['vlans'][(int) $m[1]] = trim($m[2]);
        }
        if (!preg_match('/^interface (\S+)/m', $block, $m)) {
            continue;
        }
        $k = $get($m[1]);
        $i = &$ifaces[$k];
        if (preg_match('/^\s+description (.+)$/m', $block, $mm)) {
            $i['description'] = trim($mm[1]);
        }
        if (preg_match_all('/^\s+ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)( secondary)?/m', $block, $all, PREG_SET_ORDER)) {
            foreach ($all as $a) {
                $i['ips'][] = net_mask_to_cidr($a[1], $a[2]);
            }
        }
        if (preg_match('/^\s+switchport mode (\S+)/m', $block, $mm)) {
            $i['mode'] = $mm[1] === 'trunk' ? 'trunk' : 'access';
        }
        if (preg_match('/^\s+switchport access vlan (\d+)/m', $block, $mm)) {
            $i['access_vlan'] = (int) $mm[1];
            if ($i['mode'] === 'routed') {
                $i['mode'] = 'access';
            }
        }
        if (preg_match('/^\s+switchport trunk native vlan (\d+)/m', $block, $mm)) {
            $i['native_vlan'] = (int) $mm[1];
        }
        if (preg_match_all('/^\s+switchport trunk allowed vlan (?:add )?(\S+)/m', $block, $all)) {
            $i['extra_allowed'] = implode(',', $all[1]);
        }
        if (preg_match('/^\s+encapsulation dot1Q (\d+)/mi', $block, $mm)) {
            $i['vlan_id'] = (int) $mm[1];
            $i['mode'] = 'vlan';
            $i['parent'] = explode('.', $m[1])[0];
        }
        if (preg_match('/^Vlan(\d+)$/i', $m[1], $mm)) {
            $i['vlan_id'] = (int) $mm[1];
            $i['mode'] = 'vlan';
        }
        if (preg_match('/^(Loopback|Lo)\d+/i', $m[1])) {
            $i['mode'] = 'loopback';
        }
        if (preg_match('/^\s+shutdown$/m', $block)) {
            $i['status'] = 'admin down';
        }
        unset($i);
    }

    // show vlan brief: VLANy i porty access
    $currentVlan = null;
    foreach (explode("\n", $o['vlan'] ?? '') as $line) {
        if (preg_match('/^(\d{1,4})\s+(\S+)\s+(active|act\/\S+|suspended|sus\/\S+)\s*(.*)$/', $line, $m)) {
            $tag = (int) $m[1];
            $currentVlan = ($tag >= 1002 && $tag <= 1005) ? null : $tag;
            if ($currentVlan !== null) {
                $dev['vlans'][$currentVlan] = $dev['vlans'][$currentVlan] ?? $m[2];
                cisco_vlan_ports($m[4], $currentVlan, $ifaces, $get);
            }
        } elseif ($currentVlan !== null && preg_match('/^\s{20,}(\S.*)$/', $line, $m)) {
            cisco_vlan_ports($m[1], $currentVlan, $ifaces, $get);
        } elseif (trim($line) === '' || str_starts_with($line, 'VLAN') || str_starts_with($line, '----')) {
            continue;
        } else {
            $currentVlan = null;
        }
    }

    // show interfaces trunk: native i VLANy aktywne na trunkach
    $section = '';
    $lastPort = null;
    foreach (explode("\n", $o['trunk'] ?? '') as $line) {
        if (preg_match('/^Port\s+(Mode|Vlans allowed on trunk|Vlans allowed and active|Vlans in spanning tree)/', $line, $m)) {
            $section = $m[1];
            $lastPort = null;
            continue;
        }
        if ($section === '' || trim($line) === '') {
            continue;
        }
        // Długa lista VLANów zawija się do kolejnej linii (zaczyna się od spacji)
        if ($lastPort !== null && preg_match('/^\s+([\d,\-]+)\s*$/', $line, $m)) {
            $field = $section === 'Vlans allowed on trunk' ? 'allowed_raw' : ($section === 'Vlans allowed and active' ? 'active_raw' : null);
            if ($field) {
                $ifaces[$lastPort][$field] = rtrim($ifaces[$lastPort][$field] ?? '', ',') . ',' . $m[1];
            }
            continue;
        }
        if (!preg_match('/^(\S+)\s+(.+)$/', trim($line), $m)) {
            continue;
        }
        $lastPort = cisco_iface_key($m[1]);
        $k = $get($m[1]);
        $ifaces[$k]['mode'] = 'trunk';
        if ($section === 'Mode' && preg_match('/\S+\s+\S+\s+\S+\s+(\d+)$/', trim($m[2]), $mm)) {
            $ifaces[$k]['native_vlan'] = (int) $mm[1];
        } elseif ($section === 'Vlans allowed on trunk') {
            $ifaces[$k]['allowed_raw'] = trim($m[2]);
        } elseif ($section === 'Vlans allowed and active') {
            $ifaces[$k]['active_raw'] = trim($m[2]);
        }
    }

    // show ip interface brief: status i adresy (bez maski, gdy brak show run)
    foreach (explode("\n", $o['ipbrief'] ?? '') as $line) {
        if (!preg_match('/^(\S+)\s+(\d+\.\d+\.\d+\.\d+|unassigned)\s+\S+\s+\S+\s+(up|down|administratively down|deleted)\s+(up|down)/', $line, $m)) {
            continue;
        }
        $k = $get($m[1]);
        $ifaces[$k]['status'] = $m[3] === 'up' && $m[4] === 'up' ? 'up' : $m[3];
        if ($m[2] !== 'unassigned' && !$ifaces[$k]['ips']) {
            $ifaces[$k]['ips'][] = $m[2];
        }
        if (preg_match('/^Vlan(\d+)$/i', $m[1], $mm)) {
            $ifaces[$k]['vlan_id'] = (int) $mm[1];
            $ifaces[$k]['mode'] = 'vlan';
        }
    }

    // show interfaces status: VLAN portu access / trunk
    foreach (explode("\n", $o['status'] ?? '') as $line) {
        if (!preg_match('/^(\S+)\s+(.*?)\s+(connected|notconnect|disabled|err-disabled|inactive|monitoring|suspended|sfpAbsent|xcvrAbsen)\s+(\d+|trunk|routed)\s+/', $line, $m)) {
            continue;
        }
        $k = $get($m[1]);
        if ($ifaces[$k]['description'] === '' && trim($m[2]) !== '') {
            $ifaces[$k]['description'] = trim($m[2]);
        }
        $ifaces[$k]['status'] = $ifaces[$k]['status'] ?: $m[3];
        if (ctype_digit($m[4]) && $ifaces[$k]['access_vlan'] === null && $ifaces[$k]['mode'] !== 'trunk') {
            $ifaces[$k]['access_vlan'] = (int) $m[4];
            $ifaces[$k]['mode'] = 'access';
        } elseif ($m[4] === 'trunk') {
            $ifaces[$k]['mode'] = 'trunk';
        }
    }

    // Trunki: lista tagowanych = aktywne (albo dozwolone przycięte do VLANów urządzenia)
    $known = array_keys($dev['vlans']);
    foreach ($ifaces as &$i) {
        if ($i['mode'] !== 'trunk') {
            continue;
        }
        $raw = $i['active_raw'] ?? ($i['allowed_raw'] ?? ($i['extra_allowed'] ?? 'all'));
        $tagged = vlan_expand_list($raw, $known);
        if ($i['native_vlan'] === null) {
            $i['native_vlan'] = 1;
        }
        $i['tagged'] = array_values(array_diff($tagged, [$i['native_vlan']]));
        $i['allowed_text'] = $i['allowed_raw'] ?? ($i['extra_allowed'] ?? 'all');
        unset($i['active_raw'], $i['allowed_raw'], $i['extra_allowed']);
    }
    unset($i);

    $dev['interfaces'] = array_values($ifaces);
    if (!array_filter($dev['interfaces'], fn ($i) => in_array($i['mode'], ['access', 'trunk'], true))) {
        $dev['type'] = 'router';
    }

    foreach (explode("\n", $o['arp'] ?? '') as $line) {
        if (preg_match('/^Internet\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+([0-9a-f.]{14}|Incomplete)\s+\S+\s+(\S+)/i', $line, $m) && strtolower($m[3]) !== 'incomplete') {
            $dev['neighbors'][] = ['ip' => $m[1], 'mac' => cisco_mac($m[3]), 'interface' => $m[4], 'source' => 'arp'];
        }
    }
    foreach (preg_split('/^-{10,}$/m', $o['cdp'] ?? '') as $block) {
        if (preg_match('/Device ID:\s*(\S+)/', $block, $m)) {
            preg_match('/IP(?:v4)? [Aa]ddress:\s*(\d+\.\d+\.\d+\.\d+)/', $block, $ip);
            preg_match('/Platform:\s*([^,\n]+)/', $block, $pl);
            preg_match('/Interface:\s*([^,\n]+),\s*Port ID \(outgoing port\):\s*(\S+)/', $block, $pp);
            $dev['neighbors'][] = ['source' => 'cdp', 'device' => $m[1], 'ip' => $ip[1] ?? '', 'platform' => trim($pl[1] ?? ''), 'interface' => trim($pp[1] ?? ''), 'remote_port' => $pp[2] ?? ''];
        }
    }

    return $dev;
}

function cisco_vlan_ports(string $ports, int $vlan, array &$ifaces, callable $get): void
{
    foreach (preg_split('/\s*,\s*/', trim($ports)) as $port) {
        if ($port === '') {
            continue;
        }
        $k = $get($port);
        if ($ifaces[$k]['mode'] !== 'trunk') {
            $ifaces[$k]['mode'] = 'access';
            $ifaces[$k]['access_vlan'] = $ifaces[$k]['access_vlan'] ?? $vlan;
        }
    }
}

/** Gi1/0/1 i GigabitEthernet1/0/1 to ten sam port. */
function cisco_iface_key(string $name): string
{
    $map = [
        'twentyfivegige' => 'twe', 'hundredgige' => 'hu', 'fortygigabitethernet' => 'fo', 'tengigabitethernet' => 'te',
        'twogigabitethernet' => 'tw', 'fivegigabitethernet' => 'fi', 'gigabitethernet' => 'gi', 'fastethernet' => 'fa',
        'ethernet' => 'eth', 'port-channel' => 'po', 'loopback' => 'lo', 'tunnel' => 'tu', 'vlan' => 'vlan', 'management' => 'mgmt',
    ];
    $lower = strtolower($name);
    foreach ($map as $long => $short) {
        if (str_starts_with($lower, $long)) {
            return $short . substr($lower, strlen($long));
        }
    }
    foreach (['twe', 'hu', 'fo', 'te', 'tw', 'fi', 'gi', 'fa', 'eth', 'et', 'po', 'lo', 'tu'] as $short) {
        if (preg_match('/^' . $short . '(\d.*)$/', $lower, $m)) {
            return ($short === 'et' ? 'eth' : $short) . $m[1];
        }
    }
    return $lower;
}

function cisco_mac(string $mac): string
{
    $hex = preg_replace('/[^0-9a-f]/i', '', $mac);
    return strlen($hex) === 12 ? strtolower(implode(':', str_split($hex, 2))) : $mac;
}

/* ====================== MikroTik RouterOS ====================== */

function mikrotik_commands(): array
{
    return [
        'identity' => ['/system identity print', '/system/identity'],
        'resource' => ['/system resource print', '/system/resource'],
        'routerboard' => ['/system routerboard print', '/system/routerboard'],
        'package' => ['/system package print terse without-paging', '/system/package'],
        'interface' => ['/interface print terse without-paging', '/interface'],
        'vlan' => ['/interface vlan print terse without-paging', '/interface/vlan'],
        'address' => ['/ip address print terse without-paging', '/ip/address'],
        'bridge_vlan' => ['/interface bridge vlan print terse without-paging', '/interface/bridge/vlan'],
        'bridge_port' => ['/interface bridge port print terse without-paging', '/interface/bridge/port'],
        'arp' => ['/ip arp print terse without-paging', '/ip/arp'],
        'neighbor' => ['/ip neighbor print terse without-paging', '/ip/neighbor'],
    ];
}

/**
 * Wiele komend "print" w JEDNEJ sesji SSH (RouterOS przyjmuje skrypt w jednej linii).
 * Routery często ograniczają liczbę nowych połączeń SSH na minutę - sesja na komendę kończyła się odmową logowania
 * po kilkunastu połączeniach. Każda komenda idzie przez [:parse], więc nieznana komenda (starszy RouterOS,
 * brak pakietu) daje pustą sekcję zamiast zepsuć cały skrypt.
 * Zwraca [klucz => wyjście] albo null, gdy urządzenie nie obsłużyło skryptu (wtedy tryb komenda-po-komendzie).
 */
function mikrotik_ssh_batch(array &$ctx, array $commands, int $timeout = 120): ?array
{
    if (!$commands) {
        return [];
    }
    $parts = [];
    foreach ($commands as $key => $command) {
        $parts[] = ':put "@@SYSMON ' . $key . '"; :do { :local f [:parse "' . addcslashes($command, "\"\\$") . '"]; $f } on-error={ :put "@@SYSMONERR" }';
    }
    $script = implode('; ', $parts) . '; :put "@@SYSMON _end"';
    $res = scan_ssh_exec($ctx, $script, null, $timeout);
    $out = scan_clean_output($res['stdout']);
    scan_log($ctx, '$ [' . implode(', ', array_keys($commands)) . '] w jednej sesji → kod ' . $res['code'] . ', ' . strlen($out) . ' B');
    if (in_array($res['code'], [5, 6, 255], true) && $out === '') {
        throw new RuntimeException(scan_ssh_error($res));
    }
    if (!str_contains($out, '@@SYSMON _end')) {
        return null;
    }
    $sections = [];
    foreach (preg_split('/^@@SYSMON /m', $out) as $chunk) {
        if ($chunk === '' || !str_contains($chunk, "\n")) {
            continue;
        }
        [$key, $body] = explode("\n", $chunk, 2);
        $key = trim($key);
        if ($key === '_end' || !isset($commands[$key])) {
            continue;
        }
        $failed = str_contains($body, '@@SYSMONERR') || preg_match('/^(bad command|syntax error|expected end of command|no such item|input does not match)/mi', $body);
        $sections[$key] = $failed ? '' : $body;
    }
    return $sections + array_fill_keys(array_keys($commands), '');
}

function scan_net_mikrotik_ssh(array &$ctx): array
{
    $core = array_map(fn ($c) => $c[0], mikrotik_commands());
    $extra = array_map(fn ($c) => $c[0], netdev_mikrotik_extra_commands());
    $extra += mikrotik_hw_commands();

    // Tryb zbiorczy: kilka sesji SSH zamiast ~26.
    $raw = [];
    $batched = true;
    foreach (array_chunk($core + $extra, 9, true) as $chunk) {
        $part = mikrotik_ssh_batch($ctx, $chunk);
        if ($part === null) {
            $batched = false;
            break;
        }
        $raw += $part;
    }

    if (!$batched) {
        // Starsze urządzenie bez obsługi skryptu w jednej linii: komenda na sesję (jak dawniej).
        scan_log($ctx, 'Tryb zbiorczy nieobsługiwany - komendy pojedynczo.');
        $raw = [];
        foreach ($core as $key => $command) {
            $out = scan_ssh_run($ctx, $command, $key !== 'identity', 60);
            $raw[$key] = preg_match('/^(bad command|syntax error|expected end of command|no such item)/mi', $out) ? '' : $out;
        }
        foreach ($extra as $key => $command) {
            try {
                $out = scan_ssh_run($ctx, $command, true, 60);
            } catch (Throwable $e) {
                scan_log($ctx, "  ({$command}: " . $e->getMessage() . ')');
                $out = '';
            }
            $raw[$key] = preg_match('/^(bad command|syntax error|expected end of command|no such item|input does not match)/mi', $out) ? '' : $out;
        }
    }
    if (trim((string) ($raw['identity'] ?? '')) === '' && trim((string) ($raw['resource'] ?? '')) === '') {
        throw new RuntimeException('Urządzenie nie zwróciło danych (identity/resource) - sprawdź uprawnienia konta.');
    }

    $data = [];
    foreach ($raw as $key => $out) {
        if (in_array($key, ['identity', 'resource', 'routerboard'], true)) {
            $data[$key] = mikrotik_parse_props((string) $out);
        } elseif ($key === 'iface_stats') {
            $data[$key] = mikrotik_parse_detail((string) $out);
        } else {
            $data[$key] = mikrotik_parse_terse((string) $out);
        }
    }

    // Zrzut konfiguracji osobno (duży; opcjonalny)
    try {
        // Znacznik na końcu mówi, że zrzut doszedł w całości (porównanie z poprzednim nie może pomylić urwanego z usuniętym).
        $export = scan_ssh_run($ctx, netdev_mikrotik_export_command($data['resource'] ?? []) . '; :put "@@SYSMON _end"', true, 120);
        if (trim($export) === '' || !str_contains($export, "\n")) {
            $export = scan_ssh_run($ctx, netdev_mikrotik_export_command($data['resource'] ?? []), true, 120);
        }
        $data['export_complete'] = str_contains($export, '@@SYSMON _end');
        $export = (string) preg_replace('/^@@SYSMON _end.*$/m', '', $export);
        $data['export'] = preg_match('/^(bad command|syntax error|expected end of command|no such item|input does not match)/mi', $export) ? '' : $export;
    } catch (Throwable $e) {
        scan_log($ctx, '  (/export: ' . $e->getMessage() . ')');
        $data['export'] = '';
    }

    $dev = mikrotik_build($data);
    netdev_mikrotik_extras($dev, $data);
    $dev["components"] = mikrotik_hw_components(["health" => (string) ($raw["health"] ?? ""), "ethmon" => (string) ($raw["ethmon"] ?? ""), "lte_info0" => (string) ($raw["lte_info0"] ?? ""), "lte" => (string) ($raw["lte"] ?? ""), "lte_mon" => (string) ($raw["lte_mon"] ?? "")]);
    if (trim((string) $data['export']) !== '') {
        // Sieci WiFi z konfiguracji; bez zrzutu nie zgadujemy (żeby nie skasować sieci znanych z poprzedniego skanu).
        $dev['wifi'] = wifi_from_mikrotik(mikrotik_export_sections((string) $data['export']), wifi_mikrotik_live($data));
    }
    return import_network_device_scan($ctx, $dev);
}

function scan_net_mikrotik_api(array &$ctx): array
{
    $data = [];
    $auth = ['userpwd' => $ctx['target']['username'] . ':' . $ctx['secret']];
    foreach (mikrotik_commands() as $key => [, $path]) {
        $res = scan_http($ctx, 'GET', '/rest' . $path, ['Accept: application/json'], null, $auth + ['allow_fail' => $key !== 'identity']);
        $json = $res['status'] < 400 ? ($res['json'] ?? []) : [];
        $data[$key] = in_array($key, ['identity', 'resource', 'routerboard'], true) ? (array) $json : scan_list($json);
    }
    foreach (netdev_mikrotik_extra_commands() as $key => [, $path]) {
        if ($path === null) {
            continue;
        }
        try {
            $res = scan_http($ctx, 'GET', '/rest' . $path, ['Accept: application/json'], null, $auth + ['allow_fail' => true]);
            $data[$key] = $res['status'] < 400 ? scan_list($res['json'] ?? []) : [];
        } catch (Throwable $e) {
            $data[$key] = [];
        }
    }

    $dev = mikrotik_build($data);
    netdev_mikrotik_extras($dev, $data);
    // Sieci WiFi: konfiguracja wprost z REST (te same menu co w zrzucie /export).
    $sections = [];
    $answered = false;
    foreach (wifi_mikrotik_rest_paths() as $section => $path) {
        try {
            $res = scan_http($ctx, 'GET', '/rest' . $path, ['Accept: application/json'], null, $auth + ['allow_fail' => true]);
        } catch (Throwable $e) {
            continue;
        }
        if ($res['status'] < 400) {
            $answered = true;
            $sections[$section] = array_map('netdev_strip_secrets', scan_list($res['json'] ?? []));
        }
    }
    if ($answered) {
        $dev['wifi'] = wifi_from_mikrotik($sections, wifi_mikrotik_live($data));
    }
    return import_network_device_scan($ctx, $dev);
}

/** "   name: router1" → ['name' => 'router1'] */
function mikrotik_parse_props(string $out): array
{
    $props = [];
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^\s*([a-z0-9\-]+):\s*(.*)$/i', $line, $m)) {
            $props[$m[1]] = trim($m[2]);
        }
    }
    return $props;
}

/** Format terse: " 0  R name=ether1 type=ether mac-address=AA:.. comment=..." */
function mikrotik_parse_terse(string $out): array
{
    $rows = [];
    foreach (explode("\n", $out) as $line) {
        if (!preg_match('/^\s*(\d+)\s+([A-Z ]*?)\s*([a-z][a-z0-9\-]*=.*)$/i', $line, $m)) {
            continue;
        }
        $row = ['.id' => '*' . $m[1], '.flags' => trim($m[2])];
        preg_match_all('/([a-z][a-z0-9\-\.]*)=("(?:[^"\\\\]|\\\\.)*"|.*?)(?=\s+[a-z][a-z0-9\-\.]*=|$)/i', $m[3], $pairs, PREG_SET_ORDER);
        foreach ($pairs as $p) {
            $row[$p[1]] = trim(trim($p[2]), '"');
        }
        $flags = $row['.flags'];
        if (str_contains($flags, 'X')) {
            $row['disabled'] = 'true';
        }
        if (str_contains($flags, 'R')) {
            $row['running'] = 'true';
        }
        if (str_contains($flags, 'D') && !isset($row['dynamic'])) {
            $row['dynamic'] = 'true';
        }
        $rows[] = $row;
    }
    return $rows;
}

function mikrotik_bool(mixed $v): bool
{
    return in_array(strtolower((string) $v), ['true', 'yes'], true);
}

function mikrotik_build(array $d): array
{
    $dev = net_dev_template('MikroTik', 'router');
    $dev['hostname'] = (string) ($d['identity']['name'] ?? '');
    $dev['model'] = (string) ($d['routerboard']['model'] ?? ($d['resource']['board-name'] ?? ''));
    $dev['serial'] = (string) ($d['routerboard']['serial-number'] ?? '');
    $dev['firmware'] = 'RouterOS ' . (string) ($d['resource']['version'] ?? '');
    // Firmware płyty (RouterBOOT), rewizja sprzętu i architektura (od niej zależy, który pakiet aktualizacji pasuje).
    $dev['boot'] = (string) ($d['routerboard']['current-firmware'] ?? '');
    $dev['hw'] = implode(' · ', array_filter([trim((string) ($d['routerboard']['revision'] ?? '')), trim((string) ($d['resource']['architecture-name'] ?? ''))]));
    $dev['software'] = versions_mikrotik_software((array) ($d['routerboard'] ?? []), (array) ($d['package'] ?? []), (string) ($d['resource']['version'] ?? ''));
    $dev['software_sources'] = array_values(array_filter([$dev['boot'] !== '' ? 'firmware' : null, !empty($d['package']) ? 'pakiet' : null]));
    $dev['uptime'] = (string) ($d['resource']['uptime'] ?? '');
    $dev['extra'] = array_filter([
        'cpu' => trim(($d['resource']['cpu-count'] ?? '') . ' x ' . ($d['resource']['cpu'] ?? ''), ' x'),
        'cpu_load' => $d['resource']['cpu-load'] ?? null,
        'memory_total' => $d['resource']['total-memory'] ?? null,
        'memory_free' => $d['resource']['free-memory'] ?? null,
        'architecture' => $d['resource']['architecture-name'] ?? null,
    ]);

    $ifaces = [];
    foreach ($d['interface'] ?? [] as $row) {
        $name = (string) ($row['name'] ?? '');
        if ($name === '') {
            continue;
        }
        $type = (string) ($row['type'] ?? '');
        $ifaces[$name] = net_iface($name, [
            'description' => (string) ($row['comment'] ?? ''),
            'default_name' => (string) ($row['default-name'] ?? ''),
            'mac' => strtolower((string) ($row['mac-address'] ?? '')),
            'status' => mikrotik_bool($row['disabled'] ?? false) ? 'disabled' : (mikrotik_bool($row['running'] ?? false) ? 'up' : 'down'),
            'mode' => match ($type) { 'bridge' => 'bridge', 'vlan' => 'vlan', 'loopback' => 'loopback', default => 'routed' },
            'type' => $type,
        ]);
    }
    foreach ($d['vlan'] ?? [] as $row) {
        $name = (string) ($row['name'] ?? '');
        $tag = vlan_valid_tag($row['vlan-id'] ?? '');
        if ($name === '' || !$tag) {
            continue;
        }
        $ifaces[$name] ??= net_iface($name);
        $ifaces[$name]['mode'] = 'vlan';
        $ifaces[$name]['vlan_id'] = $tag;
        $ifaces[$name]['parent'] = (string) ($row['interface'] ?? '');
        $dev['vlans'][$tag] = $dev['vlans'][$tag] ?? ($row['comment'] ?? $name);
        // VLAN na interfejsie nadrzędnym jest tagowany
        $parent = (string) ($row['interface'] ?? '');
        if ($parent !== '') {
            $ifaces[$parent] ??= net_iface($parent);
            $ifaces[$parent]['tagged'][] = $tag;
        }
    }
    foreach ($d['address'] ?? [] as $row) {
        $iface = (string) ($row['interface'] ?? '');
        $addr = (string) ($row['address'] ?? '');
        if ($iface === '' || $addr === '' || mikrotik_bool($row['disabled'] ?? false)) {
            continue;
        }
        $ifaces[$iface] ??= net_iface($iface);
        $ifaces[$iface]['ips'][] = $addr;
        // Adres punkt-punkt (tunel): pole "network" to adres drugiej strony - potrzebny do szukania dróg między urządzeniami.
        $peer = trim((string) ($row['network'] ?? ''));
        if (str_ends_with($addr, '/32') && $peer !== '' && $peer !== substr($addr, 0, -3) && filter_var($peer, FILTER_VALIDATE_IP)) {
            $dev['p2p'][$iface] = $peer;
        }
    }
    // Bridge VLAN filtering: tagged/untagged per port
    foreach ($d['bridge_vlan'] ?? [] as $row) {
        $tags = vlan_expand_list(str_replace(';', ',', (string) ($row['vlan-ids'] ?? '')));
        $tagged = array_filter(array_map('trim', explode(',', (string) ($row['current-tagged'] ?? ($row['tagged'] ?? '')))));
        $untagged = array_filter(array_map('trim', explode(',', (string) ($row['current-untagged'] ?? ($row['untagged'] ?? '')))));
        foreach ($tags as $tag) {
            $dev['vlans'][$tag] = $dev['vlans'][$tag] ?? ($row['comment'] ?? ('VLAN ' . $tag));
            foreach ($tagged as $port) {
                $ifaces[$port] ??= net_iface($port);
                $ifaces[$port]['tagged'][] = $tag;
                if ($ifaces[$port]['mode'] === 'routed') {
                    $ifaces[$port]['mode'] = 'trunk';
                }
            }
            foreach ($untagged as $port) {
                $ifaces[$port] ??= net_iface($port);
                $ifaces[$port]['untagged'][] = $tag;
                if ($ifaces[$port]['mode'] === 'routed') {
                    $ifaces[$port]['mode'] = 'access';
                }
            }
        }
    }
    foreach ($d['bridge_port'] ?? [] as $row) {
        $port = (string) ($row['interface'] ?? '');
        $pvid = vlan_valid_tag($row['pvid'] ?? '');
        if ($port === '') {
            continue;
        }
        $ifaces[$port] ??= net_iface($port);
        $ifaces[$port]['parent'] = (string) ($row['bridge'] ?? '');
        if ($pvid && $pvid !== 1) {
            $ifaces[$port]['access_vlan'] = $pvid;
            if ($ifaces[$port]['mode'] === 'routed') {
                $ifaces[$port]['mode'] = 'access';
            }
        }
    }
    foreach ($ifaces as &$i) {
        $i['tagged'] = array_values(array_unique($i['tagged']));
        $i['untagged'] = array_values(array_unique($i['untagged']));
        if ($i['tagged']) {
            $i['allowed_text'] = implode(',', $i['tagged']);
        }
    }
    unset($i);
    $dev['interfaces'] = array_values($ifaces);

    if (array_filter($ifaces, fn ($i) => ($i['type'] ?? '') === 'bridge') && !array_filter($ifaces, fn ($i) => $i['ips'] && !in_array($i['mode'], ['bridge', 'vlan', 'loopback'], true)) && count($d['bridge_port'] ?? []) > 4) {
        $dev['type'] = 'switch';
    }

    foreach ($d['arp'] ?? [] as $row) {
        if (!empty($row['address']) && !empty($row['mac-address'])) {
            $dev['neighbors'][] = ['source' => 'arp', 'ip' => $row['address'], 'mac' => strtolower($row['mac-address']), 'interface' => $row['interface'] ?? ''];
        }
    }
    foreach ($d['neighbor'] ?? [] as $row) {
        $dev['neighbors'][] = ['source' => 'neighbor', 'device' => $row['identity'] ?? '', 'ip' => $row['address'] ?? ($row['address4'] ?? ''), 'mac' => strtolower($row['mac-address'] ?? ''), 'interface' => $row['interface'] ?? '', 'platform' => trim(($row['platform'] ?? '') . ' ' . ($row['board'] ?? '') . ' ' . ($row['version'] ?? ''))];
    }

    return $dev;
}

/* ====================== FortiGate ====================== */

function scan_net_fortigate_api(array &$ctx): array
{
    $headers = ['Authorization: Bearer ' . $ctx['secret'], 'Accept: application/json'];
    $status = scan_http($ctx, 'GET', '/api/v2/monitor/system/status', $headers);
    $global = scan_http($ctx, 'GET', '/api/v2/cmdb/system/global', $headers, null, ['allow_fail' => true]);
    $ifaces = scan_http($ctx, 'GET', '/api/v2/cmdb/system/interface?vdom=*', $headers, null, ['allow_fail' => true]);
    if (($ifaces['status'] ?? 0) >= 400 || !isset($ifaces['json']['results'])) {
        $ifaces = scan_http($ctx, 'GET', '/api/v2/cmdb/system/interface', $headers);
    }
    $arp = scan_http($ctx, 'GET', '/api/v2/monitor/system/arp', $headers, null, ['allow_fail' => true]);

    $s = $status['json'] ?? [];
    $results = $s['results'] ?? [];
    $rows = [];
    foreach (scan_list($ifaces['json']['results'] ?? []) as $vdomOrRow) {
        // ?vdom=* zwraca listę per VDOM z kluczem results
        if (isset($vdomOrRow['results'])) {
            foreach (scan_list($vdomOrRow['results']) as $row) {
                $rows[] = $row;
            }
        } else {
            $rows[] = $vdomOrRow;
        }
    }

    $info = [
        'hostname' => (string) ($results['hostname'] ?? ($global['json']['results']['hostname'] ?? '')),
        'model' => trim((string) ($results['model_name'] ?? '') . ' ' . (string) ($results['model_number'] ?? ($results['model'] ?? ''))),
        'serial' => (string) ($s['serial'] ?? ''),
        'firmware' => trim('FortiOS ' . ($s['version'] ?? '') . (isset($s['build']) ? ' build' . $s['build'] : '')),
    ];
    $arpRows = [];
    foreach (scan_list($arp['json']['results'] ?? []) as $row) {
        $arpRows[] = ['ip' => $row['ip'] ?? '', 'mac' => strtolower((string) ($row['mac'] ?? '')), 'interface' => $row['interface'] ?? ''];
    }
    $dev = fortigate_build($info, $rows, $arpRows);
    netdev_fortigate_api_extras($ctx, $dev, $headers, $rows);
    $wifi = wifi_fortigate_api($ctx, $headers);
    if ($wifi !== null) {
        $dev['wifi'] = $wifi;
    }
    return import_network_device_scan($ctx, $dev);
}

function scan_net_fortigate_ssh(array &$ctx): array
{
    $status = scan_ssh_run($ctx, 'get system status', false, 60);
    $fields = fortinet_status_fields($status);
    if (($product = fortinet_mgmt_product($fields)) !== '') {
        // FortiManager / FortiAnalyzer: inne polecenia i inny format odpowiedzi niż FortiGate.
        return scan_net_fortimgmt_ssh($ctx, $fields, $product);
    }
    $config = scan_ssh_run($ctx, 'show system interface', true, 90);
    if (trim($config) === '' || preg_match('/Command fail|Unknown action/i', $config)) {
        // Tryb VDOM: konfiguracja interfejsów jest w config global
        $res = scan_ssh_exec($ctx, '', "config global\nshow system interface\nend\nexit\n", 90);
        $config = scan_clean_output($res['stdout']);
        scan_log($ctx, 'show system interface (config global) → ' . strlen($config) . ' B');
    }
    $arpOut = scan_ssh_run($ctx, 'get system arp', true, 60);

    $info = [
        'hostname' => $fields['hostname'] ?? '',
        'model' => '',
        'serial' => (string) strtok(($fields['serial-number'] ?? $fields['serial number'] ?? '') . ' ', ' '),
        'firmware' => '',
        'boot' => (string) strtok(($fields['bios version'] ?? '') . ' ', ' '),
        'hw' => (string) strtok(($fields['system part-number'] ?? '') . ' ', ' '),
    ];
    if (preg_match('/^(\S+)\s+(v[\d.]+),?(build\d+)?/i', $fields['version'] ?? '', $m)) {
        $info['model'] = $m[1];
        $info['firmware'] = trim('FortiOS ' . $m[2] . ' ' . ($m[3] ?? ''));
    }

    $arpRows = [];
    foreach (explode("\n", $arpOut) as $line) {
        if (preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-f:]{17})\s+(\S+)/i', trim($line), $m)) {
            $arpRows[] = ['ip' => $m[1], 'mac' => strtolower($m[2]), 'interface' => $m[3]];
        }
    }
    $dev = fortigate_build($info, fortigate_parse_config($config), $arpRows);
    netdev_fortigate_ssh_extras($ctx, $dev);
    return import_network_device_scan($ctx, $dev);
}

/**
 * "get system status" → [klucz małymi literami => wartość]. FortiGate pisze "Klucz: wartość", FortiManager i FortiAnalyzer
 * "Klucz      : wartość". Pierwsza linia może zaczynać się od znaku zachęty ("nazwa $ " albo "nazwa # ").
 */
function fortinet_status_fields(string $status): array
{
    $fields = [];
    foreach (explode("\n", $status) as $line) {
        $line = (string) preg_replace('/^\S+ [$#] /', '', trim($line));
        if (preg_match('/^([A-Za-z][\w .()\/-]*?)\s*:\s*(.*)$/', $line, $m)) {
            $fields[strtolower(trim($m[1]))] ??= trim($m[2]);
        }
    }
    return $fields;
}

/** "FortiManager" / "FortiAnalyzer" dla urządzeń zarządzających, pusty tekst dla FortiGate. */
function fortinet_mgmt_product(array $fields): string
{
    $platform = ($fields['platform full name'] ?? '') . ' ' . ($fields['platform type'] ?? '');
    if (preg_match('/FortiManager|^\s*FMG-|\sFMG-/i', $platform)) {
        return 'FortiManager';
    }
    if (preg_match('/FortiAnalyzer|^\s*FAZ-|\sFAZ-/i', $platform)) {
        return 'FortiAnalyzer';
    }
    return '';
}

/** FortiManager / FortiAnalyzer przez SSH: tożsamość, interfejsy, trasy, zasoby, zarządzane urządzenia, konfiguracja. */
function scan_net_fortimgmt_ssh(array &$ctx, array $fields, string $product): array
{
    $info = [
        'hostname' => $fields['hostname'] ?? '',
        'model' => $fields['platform type'] ?? '',
        'serial' => (string) strtok(($fields['serial number'] ?? '') . ' ', ' '),
        'firmware' => '',
        'boot' => (string) strtok(($fields['bios version'] ?? '') . ' ', ' '),
        'hw' => '',
    ];
    // "v7.4.13-build2842 261124 (GA.M)" → "FortiManager v7.4.13 build2842"
    if (preg_match('/^v?(\d+(?:\.\d+)+)(?:-build(\d+))?/i', $fields['version'] ?? '', $m)) {
        $info['firmware'] = $product . ' v' . $m[1] . (!empty($m[2]) ? ' build' . $m[2] : '');
    }
    $dev = fortigate_build($info, fortigate_parse_config(scan_ssh_run($ctx, 'show system interface', true, 90)), []);
    $dev['extra'] = array_filter([
        'product' => $product,
        'platform' => $fields['platform full name'] ?? '',
        'ha' => $fields['ha mode'] ?? '',
        'license' => $fields['license status'] ?? '',
    ]);

    $run = function (string $command, int $timeout = 60) use (&$ctx): string {
        try {
            $out = scan_ssh_run($ctx, $command, true, $timeout);
        } catch (Throwable $e) {
            scan_log($ctx, "  ({$command}: " . $e->getMessage() . ')');
            return '';
        }
        return preg_match('/Command fail|Unknown action|command parse error/i', $out) ? '' : $out;
    };
    $dev['routes'] = fortinet_parse_static_routes($run('show system route'));
    $dev['resources'] = fortinet_parse_mgmt_performance($run('get system performance'));
    $managed = fortinet_parse_dvm_devices($run('diagnose dvm device list', 90));
    if ($managed) {
        $dev['extra']['managed'] = $managed;
    }
    $dump = $run('show', 180);
    if (trim($dump) !== '' && str_contains($dump, 'config ')) {
        $dev['config_dump'] = $dump;   // hasła są w nim wyłącznie w postaci ENC (hash urządzenia)
        $dev['services'] = netdev_fortigate_services_from_config($dump);
    }
    scan_log($ctx, $product . ': trasy ' . count($dev['routes']) . ', zarządzane urządzenia ' . count($managed));
    return import_network_device_scan($ctx, $dev);
}

/** "config system route / edit 10 / set device / set dst / set gateway" → trasy (bez dst = trasa domyślna). */
function fortinet_parse_static_routes(string $config): array
{
    $routes = [];
    foreach (fortigate_parse_config($config) as $row) {
        $dst = trim((string) ($row['dst'] ?? ''));
        if (preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$/', $dst, $m)) {
            $dst = net_mask_to_cidr($m[1], $m[2]);
        }
        $dst = $dst === '' || $dst === '0.0.0.0/0' ? '0.0.0.0/0' : $dst;
        $routes[] = [
            'dst' => $dst, 'gateway' => (string) ($row['gateway'] ?? ''), 'interface' => (string) ($row['device'] ?? ''), 'distance' => (string) ($row['distance'] ?? ''),
            'protocol' => 'static', 'table' => 'main', 'active' => true, 'disabled' => ($row['status'] ?? '') === 'disable', 'comment' => $dst === '0.0.0.0/0' ? 'domyślna' : '',
        ];
    }
    return $routes;
}

/** "get system performance" z FortiManagera / FortiAnalyzera → CPU, RAM (bez swap) i dysk. */
function fortinet_parse_mgmt_performance(string $out): array
{
    $num = fn (string $v): int => (int) str_replace([',', ' '], '', $v);
    $sections = [];
    $current = '';
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^([A-Za-z][A-Za-z ]+):\s*$/', (string) preg_replace('/^\S+ [$#] /', '', trim($line)), $m)) {
            $current = strtolower($m[1]);
        } elseif ($current !== '' && preg_match('/^\s+([A-Za-z][\w ()-]*?):\s*(.+)$/', $line, $m)) {
            $sections[$current][strtolower(trim($m[1]))] = trim($m[2]);
        }
    }
    $res = [];
    if (preg_match('/([\d.]+)%/', $sections['cpu']['used'] ?? '', $m)) {
        $res['cpu_percent'] = (int) round((float) $m[1]);
    }
    $mem = $sections['memory'] ?? [];
    $total = $mem['total (excluding swap)'] ?? ($mem['total'] ?? '');
    $used = $mem['used (excluding swap)'] ?? ($mem['used'] ?? '');
    if (preg_match('/^([\d,]+)\s*KB/i', $total, $t) && preg_match('/^([\d,]+)\s*KB\s+([\d.]+)%/i', $used, $u)) {
        $res['mem_total_bytes'] = $num($t[1]) * 1024;
        $res['mem_free_bytes'] = max(0, $num($t[1]) - $num($u[1])) * 1024;
        $res['mem_percent'] = (int) round((float) $u[2]);
    }
    $disk = $sections['hard disk'] ?? [];
    if (preg_match('/^([\d,]+)\s*KB/i', $disk['total'] ?? '', $t) && preg_match('/^([\d,]+)\s*KB/i', $disk['used'] ?? '', $u)) {
        $res['disk_total_bytes'] = $num($t[1]) * 1024;
        $res['disk_free_bytes'] = max(0, $num($t[1]) - $num($u[1])) * 1024;
    }
    return $res;
}

/** "diagnose dvm device list" → urządzenia zarządzane przez FortiManager (nazwa, numer seryjny, IP, firmware, stan). */
function fortinet_parse_dvm_devices(string $out): array
{
    $devices = [];
    $last = null;
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^\S+\s+\d+\s+([A-Z0-9][A-Z0-9-]{5,})\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(.*)$/', trim($line), $m)) {
            $firmware = preg_match('/(\d+\.\d+)\s+MR(\d+)\s+\((\d+)\)/', $m[5], $f) ? $f[1] . '.' . $f[2] . ' build' . $f[3] : '';
            $devices[] = ['name' => $m[3], 'serial' => $m[1], 'ip' => $m[2], 'adom' => $m[4], 'firmware' => $firmware, 'connection' => '', 'config' => '', 'condition' => ''];
            $last = array_key_last($devices);
        } elseif ($last !== null && str_contains($line, 'STATUS:')) {
            foreach (['conn' => 'connection', 'conf' => 'config', 'cond' => 'condition'] as $key => $field) {
                if (preg_match('/\b' . $key . ':\s*([^;]+)/', $line, $s)) {
                    $devices[$last][$field] = trim($s[1]);
                }
            }
        }
    }
    return array_slice($devices, 0, 2000);
}

/** Parsuje "config system interface / edit "port1" / set ip ... / next / end" do listy wierszy jak z API. */
function fortigate_parse_config(string $config): array
{
    $rows = [];
    $current = null;
    $depth = 0;
    foreach (explode("\n", $config) as $line) {
        $line = trim($line);
        if (preg_match('/^edit "?([^"]+)"?$/', $line, $m)) {
            if ($depth === 0) {
                $current = ['name' => $m[1]];
            }
            $depth++;
        } elseif ($line === 'next') {
            $depth = max(0, $depth - 1);
            if ($depth === 0 && $current) {
                $rows[] = $current;
                $current = null;
            }
        } elseif ($current && $depth === 1 && preg_match('/^set (\S+)\s+(.*)$/', $line, $m)) {
            $current[$m[1]] = trim($m[2], '"');
        } elseif (str_starts_with($line, 'config ') && $current) {
            $depth++;
        } elseif ($line === 'end' && $depth > 1) {
            $depth--;
        }
    }
    return $rows;
}

function fortigate_build(array $info, array $rows, array $arpRows): array
{
    $dev = net_dev_template('Fortinet', 'firewall');
    $dev['hostname'] = $info['hostname'];
    $dev['model'] = $info['model'];
    $dev['serial'] = $info['serial'];
    $dev['firmware'] = $info['firmware'];
    $dev['boot'] = (string) ($info['boot'] ?? '');
    $dev['hw'] = (string) ($info['hw'] ?? '');

    $ifaces = [];
    foreach ($rows as $row) {
        $name = (string) ($row['name'] ?? '');
        if ($name === '') {
            continue;
        }
        $type = (string) ($row['type'] ?? 'physical');
        $ips = [];
        $ip = trim((string) ($row['ip'] ?? ''));
        if (preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$/', $ip, $m) && $m[1] !== '0.0.0.0') {
            $ips[] = net_mask_to_cidr($m[1], $m[2]);
        } elseif (preg_match('/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/', $ip, $m) && $m[1] !== '0.0.0.0') {
            $ips[] = $ip;
        }
        $vlanId = vlan_valid_tag($row['vlanid'] ?? '');
        $ifaces[$name] = net_iface($name, [
            'description' => trim((string) (($row['alias'] ?? '') . ' ' . ($row['description'] ?? ''))),
            'mac' => strtolower((string) ($row['macaddr'] ?? '')),
            'status' => (string) ($row['status'] ?? 'up'),
            'mode' => $vlanId ? 'vlan' : match ($type) { 'loopback' => 'loopback', 'switch', 'hard-switch' => 'bridge', default => 'routed' },
            'ips' => $ips,
            'vlan_id' => $vlanId,
            'parent' => (string) ($row['interface'] ?? ''),
            'type' => $type,
        ]);
        if ($vlanId) {
            $dev['vlans'][$vlanId] = $dev['vlans'][$vlanId] ?? ($row['alias'] ?? $name) ?: $name;
        }
    }
    foreach ($ifaces as $name => $iface) {
        if ($iface['vlan_id'] && $iface['parent'] !== '') {
            $ifaces[$iface['parent']] ??= net_iface($iface['parent']);
            $ifaces[$iface['parent']]['tagged'][] = $iface['vlan_id'];
            $ifaces[$iface['parent']]['allowed_text'] = implode(',', $ifaces[$iface['parent']]['tagged']);
        }
    }
    $dev['interfaces'] = array_values($ifaces);
    foreach ($arpRows as $row) {
        $dev['neighbors'][] = $row + ['source' => 'arp'];
    }
    return $dev;
}

/* ====================== Zapis do bazy ====================== */

function import_network_device_scan(array &$ctx, array $dev): array
{
    if (!empty($ctx['collect_only'])) {
        // Sonda: dane tylko zebrane - zapisze je portal po odesłaniu (ta sama funkcja, już z bazą).
        $ctx['collected'][] = ['kind' => 'network_device', 'dev' => $dev];
        return ['message' => '', 'summary' => []];
    }
    $pdo = db();
    $target = $ctx['target'];
    $targetId = (int) $target['id'];
    $hostname = trim($dev['hostname']) ?: $target['name'];
    $seenSince = vlan_db_now($pdo);

    // 1. Urządzenie: powiązane wcześniej → po IP zarządzania → po nazwie
    $deviceId = null;
    if (($target['linked_type'] ?? '') === 'network_devices' && $target['linked_id']) {
        $stmt = $pdo->prepare('SELECT id FROM network_devices WHERE id = ?');
        $stmt->execute([(int) $target['linked_id']]);
        $deviceId = $stmt->fetchColumn() ?: null;
    }
    if (!$deviceId) {
        // Ten sam adres albo nazwa w innej sieci to inne urządzenie - chyba że zgadza się numer seryjny lub MAC.
        $stmt = $pdo->prepare('SELECT id, COALESCE(name = ? OR hostname = ?, 0) AS same_name FROM network_devices WHERE management_ip = ? OR name = ? OR hostname = ? ORDER BY (management_ip <=> ?) DESC, id LIMIT 50');
        $stmt->execute([$hostname, $hostname, $target['host'], $hostname, $hostname, $target['host']]);
        $deviceId = host_net_pick_element($pdo, 'network_devices', $stmt->fetchAll(PDO::FETCH_KEY_PAIR), host_net_for_probe((int) ($target['probe_id'] ?? 0)),
            ['serial' => (string) ($dev['serial'] ?? ''), 'macs' => array_column($dev['interfaces'], 'mac')]);
    }

    $inventory = json_encode([
        'scanned_at' => date('c'),
        'scan_target_id' => $targetId,
        'uptime' => $dev['uptime'],
        'extra' => $dev['extra'] ?? [],
        'neighbors' => array_slice($dev['neighbors'], 0, 3000),
    ] + netdev_inventory_sections($dev), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);

    if ($deviceId) {
        $pdo->prepare('UPDATE network_devices SET hostname = ?, type = COALESCE(type, ?), vendor = COALESCE(NULLIF(?, ""), vendor), model = COALESCE(NULLIF(?, ""), model), serial_number = COALESCE(NULLIF(?, ""), serial_number), firmware = NULLIF(?, ""), uptime = NULLIF(?, ""), management_ip = COALESCE(management_ip, ?), inventory_json = ?, last_scan_at = NOW() WHERE id = ?')
            ->execute([$hostname, $dev['type'], $dev['vendor'], $dev['model'], $dev['serial'], $dev['firmware'], mb_substr($dev['uptime'], 0, 120), $target['host'], $inventory, (int) $deviceId]);
    } else {
        $deviceId = host_net_create_element($pdo, $targetId, 'network_devices', function () use ($pdo, $hostname, $dev, $target, $inventory): int {
            $pdo->prepare('INSERT INTO network_devices (rack_id, name, hostname, type, vendor, model, serial_number, firmware, uptime, management_ip, notes, inventory_json, last_scan_at) VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())')
                ->execute([$hostname, $hostname, $dev['type'], $dev['vendor'], $dev['model'] ?: null, $dev['serial'] ?: null, $dev['firmware'] ?: null, mb_substr($dev['uptime'], 0, 120) ?: null, $target['host'], 'Urządzenie dodane automatycznie ze skanu (' . $target['name'] . ').', $inventory]);
            return (int) $pdo->lastInsertId();
        });
    }
    $deviceId = (int) $deviceId;
    versions_sync_network_device($pdo, $deviceId, $dev);     // system, firmware, wersja sprzętu + historia zmian wersji
    if (isset($dev["components"])) {
        try {
            device_components_sync($pdo, "network_device_id", $deviceId, $dev["components"], $seenSince);
        } catch (Throwable $e) {
            $ctx["warnings"][] = "Komponenty urządzenia nie zapisane: " . $e->getMessage();
        }
    }

    // 2. VLANy zdefiniowane na urządzeniu
    $vlanIds = [];
    foreach ($dev['vlans'] as $tag => $name) {
        if (!vlan_valid_tag($tag)) {
            continue;
        }
        $vlanIds[(int) $tag] = vlan_ensure($pdo, (int) $tag, is_string($name) ? $name : null);
        vlan_member_upsert($pdo, $vlanIds[(int) $tag], 'network_device', $deviceId, '', 'defined', null, 'scan', $targetId);
    }
    $vlanFor = function (int $tag) use (&$vlanIds, $pdo): int {
        return $vlanIds[$tag] ??= vlan_ensure($pdo, $tag);
    };

    // 3. Interfejsy + członkostwo w VLANach
    $selectIface = $pdo->prepare('SELECT id FROM network_device_interfaces WHERE network_device_id = ? AND name = ? LIMIT 1');
    $insertIface = $pdo->prepare('INSERT INTO network_device_interfaces (network_device_id, network_id, name, ip_address, mac_address, mode, allowed_vlans, description, status, access_vlan, last_seen_at, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?)');
    $updateIface = $pdo->prepare('UPDATE network_device_interfaces SET network_id = COALESCE(?, network_id), ip_address = ?, mac_address = NULLIF(?, ""), mode = ?, allowed_vlans = ?, description = NULLIF(?, ""), status = NULLIF(?, ""), access_vlan = ?, last_seen_at = NOW() WHERE id = ?');

    $ifaceCount = 0;
    $networkCount = 0;
    $ifaceLinkStates = [];
    foreach ($dev['interfaces'] as $iface) {
        $name = mb_substr(trim((string) $iface['name']), 0, 120);
        if ($name === '') {
            continue;
        }
        $mode = in_array($iface['mode'], ['access', 'trunk', 'routed', 'loopback', 'vlan', 'bridge', 'other'], true) ? $iface['mode'] : 'other';
        $l3Vlan = $iface['vlan_id'] ? (int) $iface['vlan_id'] : ($iface['access_vlan'] ? (int) $iface['access_vlan'] : null);

        $networkId = null;
        $firstIp = $iface['ips'][0] ?? null;
        foreach ($iface['ips'] as $ip) {
            $net = agent_ipv4_network_from_address($ip);
            if (!$net) {
                continue;
            }
            $id = agent_ensure_network($pdo, $net['cidr'], null, null, $l3Vlan ? $vlanFor($l3Vlan) : null);
            if ($l3Vlan) {
                $pdo->prepare('UPDATE networks SET vlan_id = COALESCE(vlan_id, ?), gateway = COALESCE(gateway, ?) WHERE id = ?')->execute([$vlanFor($l3Vlan), $net['ip'], $id]);
                vlan_ensure($pdo, $l3Vlan, null, $net['cidr']);
            }
            $networkId ??= $id;
            $networkCount++;
        }

        $allowed = $iface['allowed_text'] ?? ($iface['tagged'] ? implode(',', $iface['tagged']) : null);
        $selectIface->execute([$deviceId, $name]);
        $ifaceId = $selectIface->fetchColumn();
        $params = [$networkId, $firstIp, mb_substr((string) $iface['mac'], 0, 80), $mode, $allowed ? mb_substr($allowed, 0, 190) : null, mb_substr((string) $iface['description'], 0, 255), mb_substr((string) $iface['status'], 0, 40), $iface['access_vlan']];
        if ($ifaceId) {
            $updateIface->execute(array_merge($params, [(int) $ifaceId]));
        } else {
            $insertIface->execute([$deviceId, $networkId, $name, $firstIp, $params[2] ?: null, $mode, $params[4], $params[5] ?: null, $params[6] ?: null, $iface['access_vlan'], 'Interfejs ze skanu.']);
            $ifaceId = (int) $pdo->lastInsertId();
        }
        // Nazwa fabryczna portu (MikroTik default-name, np. ether2); pusta dla innych producentów.
        $pdo->prepare('UPDATE network_device_interfaces SET default_name = NULLIF(?, "") WHERE id = ?')->execute([mb_substr((string) $iface['default_name'], 0, 120), (int) $ifaceId]);
        $ifaceLinkStates[(int) $ifaceId] = (string) $iface['status'];
        $ifaceCount++;

        $ipOnly = $firstIp ? explode('/', $firstIp)[0] : null;
        if ($iface['vlan_id']) {
            vlan_member_upsert($pdo, $vlanFor((int) $iface['vlan_id']), 'network_device', $deviceId, $name, $iface['ips'] ? 'svi' : 'subinterface', $ipOnly, 'scan', $targetId);
        }
        if ($iface['access_vlan'] && !$iface['vlan_id']) {
            vlan_member_upsert($pdo, $vlanFor((int) $iface['access_vlan']), 'network_device', $deviceId, $name, 'access', $ipOnly, 'scan', $targetId);
        }
        if ($iface['native_vlan'] && $mode === 'trunk') {
            vlan_member_upsert($pdo, $vlanFor((int) $iface['native_vlan']), 'network_device', $deviceId, $name, 'native', null, 'scan', $targetId);
        }
        foreach ($iface['tagged'] as $tag) {
            vlan_member_upsert($pdo, $vlanFor((int) $tag), 'network_device', $deviceId, $name, 'tagged', null, 'scan', $targetId);
        }
        foreach ($iface['untagged'] as $tag) {
            vlan_member_upsert($pdo, $vlanFor((int) $tag), 'network_device', $deviceId, $name, 'untagged', null, 'scan', $targetId);
        }
    }

    // 4. Sprzątanie: interfejsy i VLANy zniknęłe z urządzenia (ręczne wpisy bez last_seen_at zostają)
    $pdo->prepare('DELETE FROM network_device_interfaces WHERE network_device_id = ? AND last_seen_at IS NOT NULL AND last_seen_at < ?')->execute([$deviceId, $seenSince]);
    vlan_members_prune($pdo, 'network_device', $deviceId, $seenSince);

    // 5. Dane rozszerzone: liczniki → prędkości rx/tx, CPU/RAM, zrzut konfiguracji, historia metryk
    // Historia dostępności interfejsów: stan łącza (up / down) w chwili tego skanu.
    if (!empty($ifaceLinkStates) && function_exists('availability_record_interface_states')) {
        try {
            availability_record_interface_states($pdo, $ifaceLinkStates);
        } catch (Throwable $e) {
            // historia dostępności nie przerywa importu
        }
    }

    $extras = netdev_store_extras($pdo, $deviceId, $dev);
    if (!empty($extras['error'])) {
        $ctx['warnings'][] = 'Dane rozszerzone zapisane częściowo: ' . $extras['error'];
    }
    if (!empty($extras['accounts'])) {
        scan_log($ctx, 'Konta na urządzeniu: ' . (int) $extras['accounts']);
    }
    try {
        if (($security = netsec_scan($pdo, $deviceId, $dev)) !== '') {
            scan_log($ctx, $security);
        }
    } catch (Throwable $e) {
        $ctx['warnings'][] = 'Ocena bezpieczeństwa nie została zapisana: ' . $e->getMessage();
    }
    // 5b. Sieci WiFi: z danych skanera, a gdy skaner ich nie podał - ze zrzutu konfiguracji (FortiGate po SSH, Cisco).
    try {
        $wifi = $dev['wifi'] ?? null;
        if (!is_array($wifi) && !empty($dev['config_dump']) && is_string($dev['config_dump'])) {
            $wifi = wifi_from_config_dump((string) $dev['vendor'], $dev['config_dump']);
        }
        if (is_array($wifi)) {
            $leases = [];
            foreach ($dev['dhcp_leases'] ?? [] as $lease) {
                if (!empty($lease['mac'])) {
                    $leases[netdev_mac($lease['mac'])] = ['ip' => (string) ($lease['ip'] ?? ''), 'hostname' => (string) ($lease['hostname'] ?? '')];
                }
            }
            $wifiSummary = wifi_import_scan($pdo, $deviceId, $wifi, $leases);
            scan_log($ctx, 'WiFi: sieci ' . $wifiSummary['networks'] . ', nadajniki ' . $wifiSummary['radios'] . ', klienci ' . $wifiSummary['clients'] . ', punkty dostępowe ' . $wifiSummary['aps']);
        }
    } catch (Throwable $e) {
        $ctx['warnings'][] = 'Sieci WiFi nie zostały zapisane: ' . $e->getMessage();
    }
    // 6. Połączenia wykryte: kogo urządzenie widzi po MAC, na którym porcie i w jakim VLANie
    try {
        $l2 = l2_rebuild_for_device($deviceId, $targetId);
        scan_log($ctx, 'Połączenia L2: ' . $l2['links'] . ' (znane elementy: ' . $l2['known'] . ', przypisania do VLAN: ' . $l2['vlans'] . ', połączenia między urządzeniami: ' . $l2['device_links'] . ')');
    } catch (Throwable $e) {
        $ctx['warnings'][] = 'Połączenia L2 nie zostały przeliczone: ' . $e->getMessage();
    }
    scan_log($ctx, 'Dane rozszerzone: trasy ' . $extras['routes'] . ', tunele ' . $extras['tunnels'] . ', wpisy MAC ' . $extras['mac_table'] . ', metryki ' . ($extras['metrics'] ?? 0) . (!empty($dev['config_dump']) ? ', zrzut konfiguracji ' . strlen((string) $dev['config_dump']) . ' B' : ''));

    $vlanCount = (int) $pdo->query('SELECT COUNT(DISTINCT vlan_id) FROM vlan_members WHERE member_type = "network_device" AND member_id = ' . $deviceId)->fetchColumn();
    $summary = ['interfaces' => $ifaceCount, 'vlans' => $vlanCount, 'networks' => $networkCount, 'neighbors' => count($dev['neighbors']) + count($dev['dhcp_leases'] ?? []) + count($dev['mac_table'] ?? [])];
    scan_log($ctx, 'Zapisano urządzenie #' . $deviceId . ' ' . $hostname . ': ' . scan_summary_text($summary));

    return [
        'message' => 'Zaktualizowano ' . $hostname . ' (' . trim($dev['vendor'] . ' ' . $dev['model']) . ($dev['firmware'] ? ', ' . $dev['firmware'] : '') . '). ' . scan_summary_text($summary) . '.',
        'summary' => $summary,
        'linked_type' => 'network_devices',
        'linked_id' => $deviceId,
    ];
}
