<?php

/**
 * Wykonuje w tle zlecenia RCE drogą bezpośrednią (portal łączy się sam z urządzeniem).
 * Uruchamia go harmonogram (cli/scheduler.php), co kilka sekund; blokada pliku nie pozwala na dwa naraz.
 * Zlecenia dla agentów nie są tu obsługiwane - czeka na nie agent (GET /v1/relay/jobs).
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

// Monitorowanie i wysyłka wiadomości jadą na tym samym, kilkusekundowym budziku (osobny proces z własną blokadą).
exec('php ' . escapeshellarg(__DIR__ . '/notify.php') . ' >> /proc/1/fd/1 2>&1 &');
// Próbki obciążenia portalu (wykres na Monitorze): długi proces, tu tylko budzony, gdy nie działa.
exec('php ' . escapeshellarg(__DIR__ . '/portal-metrics.php') . ' >> /proc/1/fd/1 2>&1 &');
// Szybkie sprawdzanie urządzeń (co kilka minut ping i port): też długi proces, tu tylko budzony.
exec('php ' . escapeshellarg(__DIR__ . '/health-check.php') . ' >> /proc/1/fd/1 2>&1 &');

require_once __DIR__ . '/../bootstrap.php';

$lockFile = dirname(__DIR__) . '/storage/rce-worker.lock';
$lock = fopen($lockFile, 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);   // już działa
}

$done = 0;
while (true) {
    $run = db()->query('SELECT * FROM rce_runs WHERE route = "direct" AND status = "queued" ORDER BY id LIMIT 1')->fetch(PDO::FETCH_ASSOC);
    if (!$run) {
        break;
    }
    printf("[%s] RCE #%d: %s na %s (%s)\n", date('Y-m-d H:i:s'), $run['id'], $run['script_name'], $run['element_name'], $run['ip']);
    rce_run_direct($run);
    $done++;
}
if ($done > 0) {
    printf("[%s] RCE: wykonano zleceń: %d\n", date('Y-m-d H:i:s'), $done);
}
