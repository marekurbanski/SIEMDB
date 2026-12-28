<?php

/**
 * Próbki obciążenia portalu co minutę (app/lib/portal_metrics.php). Długi proces z blokadą pliku - budzi go co kilka sekund
 * rce-worker.php oraz start każdego przebiegu scan-all.php (przed jego blokadą); raz uruchomiony działa także w czasie długiego pełnego skanu.
 * Po kilku godzinach kończy się sam, żeby następne uruchomienie wczytało świeży kod.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require_once __DIR__ . '/../bootstrap.php';

$lock = fopen(dirname(__DIR__) . '/storage/portal-metrics.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);   // już działa
}

$stop = time() + 6 * 3600;
$cpu = portal_metrics_cpu_counters();
$net = portal_metrics_net_counters();
$at = microtime(true);
while (time() < $stop) {
    sleep(max(1, 60 - (int) date('s')));        // próbka na początku każdej minuty
    $cpu2 = portal_metrics_cpu_counters();
    $net2 = portal_metrics_net_counters();
    $now = microtime(true);
    $pct = null;
    if ($cpu && $cpu2 && $cpu2[1] > $cpu[1]) {
        $pct = max(0.0, min(100.0, 100 * (1 - ($cpu2[0] - $cpu[0]) / ($cpu2[1] - $cpu[1]))));
    }
    $rate = null;
    if ($net && $net2 && $now > $at) {
        $rate = [max(0.0, ($net2[0] - $net[0]) / 1024 / ($now - $at)), max(0.0, ($net2[1] - $net[1]) / 1024 / ($now - $at))];
    }
    try {
        portal_metrics_store($pct, $rate);
    } catch (Throwable $e) {
        fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] portal-metrics: ' . $e->getMessage() . "\n");
        exit(1);   // np. zerwane połączenie z bazą - rce-worker uruchomi proces od nowa za kilka sekund
    }
    [$cpu, $net, $at] = [$cpu2, $net2, $now];
}
