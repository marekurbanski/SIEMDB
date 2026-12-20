<?php

/**
 * Sąsiedzi "na świeżo": przed sprawdzeniem otoczenia urządzenie pinguje adresy rozgłoszeniowe swoich podsieci
 * i oddaje aktualną tablicę ARP. Dzięki temu skan otoczenia widzi także hosty, z którymi urządzenie ostatnio nie rozmawiało.
 *
 * Każda platforma ma własne komendy (Linux: ping -b + ip neigh, ESXi: esxcli, Windows: arp -a, MikroTik: /ping + /ip arp,
 * Cisco: ping + show ip arp, FortiGate: execute ping + get system arp). Wyłącznie odczyt i ping - nic nie jest zmieniane.
 *
 * Ograniczenia z natury rzeczy: na ping rozgłoszeniowy odpowiada tylko część urządzeń (routery, drukarki, kamery, IoT,
 * starsze systemy); Linux i Windows domyślnie go ignorują. Dotyczy podsieci prywatnych od /16 do /30, najwyżej 8 na skan.
 */

const DISCOVERY_BROADCAST_MAX = 8;

function discovery_broadcast_enabled(): bool
{
    return setting_get('discovery_broadcast_ping', '1') === '1';
}

/** Adres rozgłoszeniowy podsieci zapisanej jako "192.0.2.86/24" (tylko prywatne IPv4, maska /16../30) albo null. */
function discovery_broadcast_of(string $cidr): ?string
{
    if (!preg_match('/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/', trim($cidr), $m) || !discovery_private_ipv4($m[1])) {
        return null;
    }
    $prefix = (int) $m[2];
    $ip = ip2long($m[1]);
    if ($ip === false || $prefix < 16 || $prefix > 30) {
        return null;
    }
    return long2ip($ip | ((1 << (32 - $prefix)) - 1));
}

/** Adresy rozgłoszeniowe podsieci, w których urządzenie ma własny adres (z ostatniego skanu). */
function discovery_broadcasts(array $target): array
{
    $pdo = db();
    $cidrs = [];
    if (($target['linked_type'] ?? '') === 'network_devices' && !empty($target['linked_id'])) {
        $stmt = $pdo->prepare("SELECT ip_address FROM network_device_interfaces WHERE network_device_id = ? AND ip_address IS NOT NULL AND ip_address <> ''");
        $stmt->execute([(int) $target['linked_id']]);
        $cidrs = $stmt->fetchAll(PDO::FETCH_COLUMN);
    } else {
        $stmt = $pdo->prepare('SELECT r.payload FROM agent_scan_results r JOIN agent_hosts ah ON ah.id = r.agent_host_id WHERE ah.scan_target_id = ? OR ah.token = ? ORDER BY r.id DESC LIMIT 1');
        $stmt->execute([(int) $target['id'], 'scan-target-' . (int) $target['id']]);
        $payload = json_decode((string) $stmt->fetchColumn(), true) ?: [];
        foreach ($payload['interfaces'] ?? [] as $iface) {
            $cidrs[] = (string) ($iface['address'] ?? '');
        }
    }
    $out = [];
    foreach ($cidrs as $cidr) {
        $broadcast = discovery_broadcast_of((string) $cidr);
        if ($broadcast !== null) {
            $out[$broadcast] = true;
        }
    }
    return array_slice(array_keys($out), 0, DISCOVERY_BROADCAST_MAX);
}

/** Tablica ARP w dowolnej ze spotykanych postaci → [ip => [mac, via]]. */
function discovery_parse_arp(string $out): array
{
    $found = [];
    foreach (preg_split('/\r?\n/', $out) ?: [] as $line) {
        $line = trim($line);
        $ip = '';
        $mac = '';
        $via = '';
        if (preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-f:]{17})\s*(\S*)/i', $line, $m)) {                 // ip neigh
            if (in_array(strtoupper($m[4]), ['FAILED', 'INCOMPLETE'], true)) {
                continue;
            }
            [$ip, $via, $mac] = [$m[1], $m[2], $m[3]];
        } elseif (preg_match('/\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]{11,17})\b.*?(?:\son\s+(\S+))?$/i', $line, $m)) {         // arp -an (Linux, BSD)
            // BSD / macOS skracają oktety ("aa:bb:cc:0:0:14")
            [$ip, $mac, $via] = [$m[1], implode(':', array_map(fn ($o) => str_pad($o, 2, '0', STR_PAD_LEFT), explode(':', $m[2]))), (string) ($m[3] ?? '')];
        } elseif (preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s+(\S+)/i', $line, $m)) {                    // arp -a (Windows)
            if (strtolower($m[3]) === 'static' && preg_match('/^(ff-ff|01-00-5e)/i', $m[2])) {
                continue;
            }
            [$ip, $mac] = [$m[1], str_replace('-', ':', $m[2])];
        } elseif (preg_match('/^Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+\S+\s*(\S*)/i', $line, $m)) {   // Cisco: show ip arp
            [$ip, $mac, $via] = [$m[1], cisco_mac($m[2]), $m[3]];
        } elseif (preg_match('/address=(\d+\.\d+\.\d+\.\d+)\b.*?mac-address=([0-9A-F:]{17})\b(?:.*?\binterface=(\S+))?/i', $line, $m)) {   // RouterOS: /ip arp print terse
            [$ip, $mac, $via] = [$m[1], $m[2], (string) ($m[3] ?? '')];
        } elseif (preg_match('/^(\d+\.\d+\.\d+\.\d+)\s+(?:\d+\s+)?([0-9a-f:]{17})\s+(\S+)/i', $line, $m)) {                             // FortiGate: get system arp; ESXi: esxcli ... neighbor list
            [$ip, $mac, $via] = [$m[1], $m[2], $m[3]];
        }
        $mac = netdev_mac($mac);
        if ($ip === '' || $mac === '' || $mac === '00:00:00:00:00:00' || $mac === 'ff:ff:ff:ff:ff:ff' || !discovery_scannable_ip($ip)) {
            continue;
        }
        $found[$ip] ??= ['mac' => $mac, 'via' => mb_substr($via, 0, 60)];
    }
    return $found;
}

/**
 * Ping rozgłoszeniowy z urządzenia + odczyt jego tablicy ARP. Zwraca [ip => [mac, via]]; pusta tablica, gdy typ urządzenia
 * tego nie umożliwia albo funkcja jest wyłączona. Błędy nie przerywają skanu - trafiają do logu.
 */
function discovery_refresh_neighbors(array &$ctx): array
{
    if (!discovery_broadcast_enabled()) {
        return [];
    }
    $target = $ctx['target'];
    $type = $target['device_type'] . '/' . (in_array($target['connection_type'], ['telnet', 'winrm'], true) ? 'ssh' : $target['connection_type']);
    $broadcasts = discovery_broadcasts($target);
    $started = microtime(true);
    $out = '';
    try {
        switch ($type) {
            case 'linux/ssh':
            case 'proxmox/ssh':
                $pings = implode(' ', array_map(fn ($b) => '( { ping -b -c 2 -W 1 ' . $b . ' || ping -c 2 -W 1 ' . $b . '; } >/dev/null 2>&1 & )', $broadcasts));
                $out = (string) scan_ssh_exec($ctx, 'sh -s', $pings . "\nsleep 3\n( ip -4 neigh show 2>/dev/null || arp -an 2>/dev/null )\n", 40)['stdout'];
                break;
            case 'esxi/ssh':
                $pings = implode("\n", array_map(fn ($b) => 'ping -c 2 -W 1 ' . $b . ' >/dev/null 2>&1', $broadcasts));
                $out = (string) scan_ssh_exec($ctx, 'sh -s', $pings . "\nesxcli network ip neighbor list 2>/dev/null\n", 60)['stdout'];
                break;
            case 'windows/ssh':
                // Jedna komenda zrozumiała i dla cmd, i dla PowerShell; Windows na ping rozgłoszeniowy i tak nie odpowiada.
                $out = (string) scan_ssh_exec($ctx, 'arp -a', null, 30)['stdout'];
                break;
            case 'mikrotik/ssh':
                $script = implode('; ', array_map(fn ($b) => ':do { /ping address=' . $b . ' count=2 interval=300ms } on-error={}', $broadcasts));
                if ($script !== '') {
                    scan_ssh_exec($ctx, $script, null, 60);
                }
                $out = (string) scan_ssh_exec($ctx, '/ip arp print terse without-paging', null, 60)['stdout'];
                break;
            case 'mikrotik/api':
                $auth = ['userpwd' => $target['username'] . ':' . $ctx['secret'], 'allow_fail' => true, 'timeout' => 8];
                foreach ($broadcasts as $b) {
                    scan_http($ctx, 'POST', '/rest/ping', ['Content-Type: application/json'], json_encode(['address' => $b, 'count' => '2', 'interval' => '300ms']), $auth);
                    array_pop($ctx['log']);
                }
                $res = scan_http($ctx, 'GET', '/rest/ip/arp', [], null, $auth);
                array_pop($ctx['log']);
                foreach (scan_list($res['json'] ?? []) as $row) {
                    $out .= 'address=' . ($row['address'] ?? '') . ' mac-address=' . ($row['mac-address'] ?? '') . ' interface=' . ($row['interface'] ?? '') . "\n";
                }
                break;
            case 'cisco/ssh':
                foreach ($broadcasts as $b) {
                    scan_ssh_exec($ctx, 'ping ' . $b . ' repeat 2 timeout 1', null, 30);
                }
                $out = (string) scan_ssh_exec($ctx, 'show ip arp', null, 60)['stdout'];
                break;
            case 'fortigate/ssh':
                $script = $broadcasts ? "execute ping-options repeat-count 2\nexecute ping-options timeout 1\n" . implode('', array_map(fn ($b) => "execute ping {$b}\n", $broadcasts)) : '';
                $out = (string) scan_ssh_exec($ctx, '', $script . "get system arp\nexit\n", 90)['stdout'];
                break;
            default:
                return [];      // API bez pinga, SNMP: sąsiadów daje sam skan urządzenia
        }
    } catch (Throwable $e) {
        scan_log($ctx, 'Skan otoczenia: odświeżenie sąsiadów nie powiodło się - ' . mb_substr($e->getMessage(), 0, 160));
        return [];
    }
    $found = discovery_parse_arp(scan_clean_output($out));
    unset($found[(string) $target['host']]);
    scan_log($ctx, 'Skan otoczenia: ping rozgłoszeniowy (' . ($broadcasts ? implode(', ', $broadcasts) : 'brak znanych podsieci – sam odczyt ARP') . '), w tablicy ARP urządzenia ' . count($found) . ' hostów (' . round(microtime(true) - $started, 1) . ' s).');
    return $found;
}
