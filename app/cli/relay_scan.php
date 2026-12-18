<?php

/**
 * Agent relay: skanuje urządzenia z pliku konfiguracyjnego tym samym kodem co portal i sonda,
 * a wyniki wypisuje na stdout jako JSON. Wywołuje go agent w Pythonie (relay/sysmon_relay.py).
 *
 *   php app/cli/relay_scan.php /config/targets.json
 *
 * Plik celów: {"targets": [{"id": "sw-1", "name": "...", "device_type": "cisco", "host": "10.0.0.1",
 *                          "port": 22, "connection_type": "ssh", "username": "admin", "password": "...", "verify_tls": false}]}
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../probe_bootstrap.php';
require_once __DIR__ . '/../lib/relay_crypto.php';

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
    ];
    // Hasło przychodzi z portalu zaszyfrowane szyfrem łańcucha (password_enc) - odszyfrowujemy kluczem z SYSMON_RELAY_SECRET.
    $secretPlain = (string) ($cfg['password'] ?? '');
    if ($secretPlain === '' && !empty($cfg['password_enc'])) {
        $secretPlain = (string) relay_unpack_secret((string) $cfg['password_enc'], (string) getenv('SYSMON_RELAY_SECRET'));
    }
    $ctx = ['target' => $target, 'secret' => $secretPlain, 'log' => [], 'warnings' => [], 'collect_only' => true, 'collected' => []];
    $started = microtime(true);
    $status = 'ok';
    $message = '';
    try {
        if ($target['device_type'] === '' || $target['host'] === '') {
            throw new RuntimeException('Brak typu urządzenia albo adresu.');
        }
        scan_log($ctx, 'Start (agent relay ' . gethostname() . '): ' . $target['device_type'] . ' / ' . $target['connection_type'] . ' → ' . $target['host'] . ':' . $target['port']);
        $handler = scan_handler_for($target);
        if ($target['device_type'] === 'mikrotik' && $target['connection_type'] === 'ssh') {
            scan_ssh_mux_open($ctx);
        }
        $handler($ctx);
        if (!$ctx['collected']) {
            throw new RuntimeException('Skan nie zwrócił danych.');
        }
        $status = $ctx['warnings'] ? 'warning' : 'ok';
    } catch (Throwable $e) {
        $status = 'error';
        $message = $e->getMessage();
        scan_log($ctx, 'BŁĄD: ' . $message);
    }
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

$file = $argv[1] ?? '';
if ($file === '' || !is_readable($file)) {
    fwrite(STDERR, "Podaj plik z celami skanu: php app/cli/relay_scan.php /config/targets.json\n");
    exit(2);
}
$config = json_decode((string) file_get_contents($file), true);
if (!is_array($config) || !is_array($config['targets'] ?? null)) {
    fwrite(STDERR, "Plik celów nie jest poprawnym JSON-em z listą „targets”.\n");
    exit(2);
}

$results = [];
foreach ($config['targets'] as $cfg) {
    $results[] = relay_scan_target(is_array($cfg) ? $cfg : []);
}
echo json_encode(['finished_at' => date('c'), 'results' => $results], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR), "\n";
