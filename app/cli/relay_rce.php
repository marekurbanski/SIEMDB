<?php

/**
 * Agent relay: wykonuje jedno zlecenie RCE na urządzeniu za agentem, tym samym kodem co portal.
 * Wejście (stdin, JSON): {"target": {"device_type", "host", "port", "connection_type", "username", "password_enc"},
 *                         "script": {"connection", "device_kind", "body"}}
 * Hasło jest zaszyfrowane kluczem tego agenta (SYSMON_RELAY_SECRET w środowisku). Wynik: JSON na stdout.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../probe_bootstrap.php';
require_once __DIR__ . '/../lib/relay_crypto.php';
require_once __DIR__ . '/../lib/rce.php';

$input = json_decode((string) stream_get_contents(STDIN), true);
if (!is_array($input) || !is_array($input['target'] ?? null) || !is_array($input['script'] ?? null)) {
    echo json_encode(['status' => 'error', 'output' => '', 'message' => 'Nieprawidłowe zlecenie.']), "\n";
    exit(0);
}
$t = $input['target'];
$s = $input['script'];
$target = [
    'device_type' => (string) ($t['device_type'] ?? ''),
    'host' => (string) ($t['host'] ?? ''),
    'port' => (int) ($t['port'] ?? 22),
    'connection_type' => (string) ($t['connection_type'] ?? 'ssh'),
    'username' => (string) ($t['username'] ?? ''),
    'verify_tls' => !empty($t['verify_tls']) ? 1 : 0,
];
$secret = (string) relay_unpack_secret((string) ($t['password_enc'] ?? ''), (string) getenv('SYSMON_RELAY_SECRET'));
$ctx = ['target' => $target, 'secret' => $secret, 'log' => [], 'warnings' => []];
try {
    $res = rce_execute($ctx, (string) ($s['connection'] ?? 'ssh'), (string) ($s['device_kind'] ?? ''), (string) ($s['body'] ?? ''));
} catch (Throwable $e) {
    $res = ['status' => 'error', 'output' => '', 'message' => 'Wyjątek: ' . $e->getMessage()];
}
echo json_encode(['status' => $res['status'], 'output' => rce_clip((string) $res['output']), 'message' => (string) $res['message']],
    JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR), "\n";
