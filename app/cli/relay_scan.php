<?php

/**
 * Agent relay: skanuje urządzenia z pliku konfiguracyjnego tym samym kodem co portal i sonda,
 * a wyniki wypisuje na stdout jako JSON. Wywołuje go agent w Pythonie (sysmon-relay/sysmon_relay.py).
 *
 *   php app/cli/relay_scan.php < cele.json        (albo plik jako argument)
 *
 * Cele: {"targets": [{"id": "sw-1", "name": "...", "device_type": "cisco", "host": "10.0.0.1",
 *                          "port": 22, "connection_type": "ssh", "username": "admin", "password": "...", "verify_tls": false}]}
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../probe_bootstrap.php';
require_once __DIR__ . '/../lib/relay_crypto.php';

/** Plan skanu otoczenia od portalu, sprawdzony: tylko adresy IP, porty na części z nich, limit hostów. */
function relay_scan_plan(mixed $plan): ?array
{
    if (!is_array($plan) || !is_array($plan['ips'] ?? null)) {
        return null;
    }
    $ips = array_values(array_slice(array_filter(array_map('strval', $plan['ips']), fn ($ip) => (bool) filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)), 0, DISCOVERY_MAX_HOSTS));
    if (!$ips) {
        return null;
    }
    $portIps = array_values(array_intersect(array_map('strval', is_array($plan['port_ips'] ?? null) ? $plan['port_ips'] : []), $ips));
    return ['ips' => $ips, 'port_ips' => $portIps, 'port_limit' => max(0, min(DISCOVERY_PORT_HOSTS_PER_RUN, (int) ($plan['port_limit'] ?? DISCOVERY_PORT_HOSTS_PER_RUN)))];
}

/** Skan jednego celu w trybie zbierania (bez bazy). Zwraca rekord wyniku w tym samym kształcie, co sonda. */
function relay_scan_target(array $cfg): array
{
    $target = [
        'id' => $cfg['id'] ?? null,
        'name' => (string) ($cfg['name'] ?? $cfg['host'] ?? ''),
        'device_type' => (string) ($cfg['device_type'] ?? ''),
        'host' => (string) ($cfg['host'] ?? ''),
        'port' => (int) ($cfg['port'] ?? 22),
        'connection_type' => (string) ($cfg['connection_type'] ?? 'ssh'),
        'username' => (string) ($cfg['username'] ?? ''),
        'verify_tls' => !empty($cfg['verify_tls']) ? 1 : 0,
        // Zlecenia narzędzi bezpieczeństwa z portalu (tylko nazwy i numery zmian, np. "auditd=on:3").
        'sec_want' => preg_match('/^[a-z0-9=: ]{0,400}$/', (string) ($cfg['sec_want'] ?? '')) ? (string) ($cfg['sec_want'] ?? '') : '',
        'sec_collect' => !empty($cfg['sec_collect']) ? 1 : 0,
        // Sieci dodatkowe do przeszukania z tego urządzenia (sprawdza discovery_sweep_networks).
        'extra_networks' => mb_substr((string) ($cfg['extra_networks'] ?? ''), 0, 4000),
        'sweep_workers_run' => max(1, min(16, (int) ($cfg['sweep_workers'] ?? 1))),     // procesy naraz przy przeszukaniu
        // Plan skanu otoczenia z portalu (kogo pingować z urządzenia, gdzie sprawdzić porty).
        'discovery_plan' => relay_scan_plan($cfg['discovery_plan'] ?? null),
        'snmp_version' => in_array((string) ($cfg['snmp_version'] ?? ''), ['1', '2c'], true) ? (string) $cfg['snmp_version'] : null,
    ];
    // Hasło przychodzi z portalu zaszyfrowane kluczem agenta (password_enc) - odszyfrowujemy kluczem z SYSMON_RELAY_SECRET.
    $secretPlain = (string) ($cfg['password'] ?? '');
    if ($secretPlain === '' && !empty($cfg['password_enc'])) {
        $secretPlain = (string) relay_unpack_secret((string) $cfg['password_enc'], (string) getenv('SYSMON_RELAY_SECRET'));
    }
    $ctx = ['target' => $target, 'secret' => $secretPlain, 'log' => [], 'warnings' => [], 'collect_only' => true, 'collected' => []];
    // Hop: urządzenie za innym urządzeniem (Linux / Proxmox), które ten agent też skanuje - hasło jak wyżej, kluczem agenta.
    $hopCfg = is_array($cfg['hop'] ?? null) ? $cfg['hop'] : null;
    $hopSecret = $hopCfg ? (string) ($hopCfg['password'] ?? '') : '';
    if ($hopCfg && $hopSecret === '' && !empty($hopCfg['password_enc'])) {
        $hopSecret = (string) relay_unpack_secret((string) $hopCfg['password_enc'], (string) getenv('SYSMON_RELAY_SECRET'));
    }
    $hop = scan_hop_from_config($hopCfg, $hopSecret);
    $started = microtime(true);
    $status = 'ok';
    $message = '';
    try {
        if ($target['device_type'] === '' || $target['host'] === '') {
            throw new RuntimeException('Brak typu urządzenia albo adresu.');
        }
        scan_log($ctx, 'Start (agent relay ' . gethostname() . '): ' . $target['device_type'] . ' / ' . $target['connection_type'] . ' → ' . $target['host'] . ':' . $target['port']);
        if ($hopCfg && !$hop) {
            throw new RuntimeException('Brak danych urządzenia pośredniczącego (hop) - sprawdź jego hasło w portalu.');
        }
        scan_hop_attach($ctx, $hop);
        $handler = scan_handler_for($target);
        if ($target['connection_type'] === 'ssh' && ($target['device_type'] === 'mikrotik' || $hop)) {
            scan_ssh_mux_open($ctx);
        }
        $handler($ctx);
        if (!$ctx['collected']) {
            throw new RuntimeException('Skan nie zwrócił danych.');
        }
        // Sieci dodatkowe: urządzenie samo przeszukuje sieci, do których ma trasę - wynik jedzie do portalu jako „netsweep”.
        if (function_exists('discovery_sweep_collect') && discovery_sweep_networks($target)) {
            try {
                $sweep = discovery_sweep_collect($ctx);
                if ($sweep) {
                    $ctx['collected'][] = $sweep;
                }
            } catch (Throwable $e) {
                scan_log($ctx, 'Sieci dodatkowe przerwane: ' . $e->getMessage());
                $ctx['warnings'][] = 'Sieci dodatkowe nie powiodły się: ' . mb_substr($e->getMessage(), 0, 200);
            }
        }

        // Skan otoczenia według planu portalu z poprzedniego skanu: ping z urządzenia, porty (z certyfikatem TLS) z agenta.
        $plan = $target['discovery_plan'];
        if ($plan) {
            $pings = null;
            try {
                $pings = discovery_ping_from_target($ctx, $plan['ips']);
            } catch (Throwable $e) {
                scan_log($ctx, 'Skan otoczenia: ping z urządzenia nie powiódł się - ' . $e->getMessage());
            }
            $portIps = $plan['port_ips'];
            usort($portIps, fn ($a, $b) => (int) empty($pings[$a]['ok']) <=> (int) empty($pings[$b]['ok']));
            $portIps = array_slice($portIps, 0, $plan['port_limit']);
            $ports = $portIps ? discovery_probe_ports($portIps) : [];
            scan_log($ctx, 'Skan otoczenia: ' . ($pings === null ? 'ping z tego typu urządzenia nie jest obsługiwany' : 'ping z urządzenia - sprawdzono ' . count($pings) . ', odpowiada ' . count(array_filter($pings, fn ($p) => $p['ok'])))
                . ', porty z agenta na ' . count($ports) . ' hostach.');
            $ctx['collected'][] = ['kind' => 'neighbors', 'pings' => $pings, 'ports' => (object) $ports];
        }
        $status = $ctx['warnings'] ? 'warning' : 'ok';
    } catch (Throwable $e) {
        $status = 'error';
        $message = $e->getMessage();
        scan_log($ctx, 'BŁĄD: ' . $message);
    }
    scan_ssh_mux_close($ctx);     // także przekierowania hopa
    return [
        'target' => $target,
        'status' => $status,
        'message' => $message,
        'warnings' => array_values($ctx['warnings']),
        'log' => $ctx['log'],
        'collected' => $status === 'error' ? [] : $ctx['collected'],
        'duration_ms' => (int) round((microtime(true) - $started) * 1000),
    ];
}

// Domyślnie ze standardowego wejścia: lista z hasłami nie trafia na dysk.
$config = json_decode((string) (isset($argv[1]) ? @file_get_contents($argv[1]) : stream_get_contents(STDIN)), true);
if (!is_array($config) || !is_array($config['targets'] ?? null)) {
    fwrite(STDERR, "Plik celów nie jest poprawnym JSON-em z listą „targets”.\n");
    exit(2);
}

$results = [];
foreach ($config['targets'] as $cfg) {
    $results[] = relay_scan_target(is_array($cfg) ? $cfg : []);
}
echo json_encode(['finished_at' => date('c'), 'results' => $results], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR), "\n";
