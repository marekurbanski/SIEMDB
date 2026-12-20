<?php
// Agenty relay: stan tuneli i wysyłka nowych skryptów - uruchamiane przez scheduler co minutę.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
require __DIR__ . '/../bootstrap.php';

// Wysyłka do wielu agentów może potrwać dłużej niż minutę - wtedy następny przebieg odpuszcza.
$lock = fopen(dirname(__DIR__) . '/storage/relay-sync.lock', 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit;
}
try {
    foreach (relay_tunnel_cron() as $line) {
        echo '[' . date('Y-m-d H:i:s') . '] ' . $line . "\n";
    }
} catch (RuntimeException $e) {
    echo '[' . date('Y-m-d H:i:s') . '] agenty relay: ' . $e->getMessage() . "\n";
}
