<?php
// Portal jako urządzenie skanujące - uruchamia go harmonogram co SCAN_INTERVAL_SECONDS oraz przycisk „Skanuj teraz”.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
require __DIR__ . '/../bootstrap.php';

if (!portal_scan_enabled()) {
    exit;
}
$lock = fopen(scan_storage_dir() . '/portal-scan.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit;       // poprzedni skan jeszcze trwa
}
try {
    portal_scan_state_set(['status' => 'running']);
    $text = portal_scan_run();
    log_event('scan', 'portal_scan', 'Skan sieci z portalu: ' . $text);
    echo '[' . date('Y-m-d H:i:s') . '] skan sieci z portalu: ' . $text . "\n";
} catch (Throwable $e) {
    $message = $e instanceof PDOException ? 'Błąd bazy danych.' : $e->getMessage();
    portal_scan_state_set(['status' => 'error', 'message' => $message]);
    log_event('scan', 'portal_scan', 'Skan sieci z portalu nie powiódł się: ' . $e->getMessage(), 'error');
    echo '[' . date('Y-m-d H:i:s') . '] skan sieci z portalu: ' . $e->getMessage() . "\n";
}
