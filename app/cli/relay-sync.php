<?php
// Agenty relay: stan tuneli i wysyłka nowych skryptów - uruchamiane przez scheduler co minutę.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
// Wykrycia SIEM jadą na tym samym, minutowym budziku (osobny proces z własną blokadą; kończy się od razu, gdy SIEM nie jest ustawiony).
exec('php ' . escapeshellarg(__DIR__ . '/siem-sync.php') . ' >> /proc/1/fd/1 2>&1 &');

require __DIR__ . '/../bootstrap.php';

// Wysyłka do wielu agentów może potrwać dłużej niż minutę - wtedy następny przebieg odpuszcza.
$lock = fopen(dirname(__DIR__) . '/storage/relay-sync.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit;
}
try {
    tls_renew_if_due();
} catch (Throwable $e) {
    echo '[' . date('Y-m-d H:i:s') . '] certyfikat HTTPS: ' . $e->getMessage() . "\n";
}
try {
    foreach (relay_tunnel_cron() as $line) {
        echo '[' . date('Y-m-d H:i:s') . '] ' . $line . "\n";
    }
} catch (RuntimeException $e) {
    echo '[' . date('Y-m-d H:i:s') . '] agenty relay: ' . $e->getMessage() . "\n";
}
