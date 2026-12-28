<?php

/**
 * Szybkie sprawdzanie urządzeń portalu (app/lib/health.php) co kilka minut, niezależnie od pełnego skanu.
 * Długi proces z blokadą pliku, jak portal-metrics.php: budzi go rce-worker.php (co kilka sekund) i start scan-all.php
 * (przed jego blokadą), więc działa także w czasie długiego pełnego skanu. Po kilku godzinach kończy się sam,
 * żeby następne uruchomienie wczytało świeży kod. --once: jeden przebieg od razu (test, ręczne wywołanie).
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require_once __DIR__ . '/../bootstrap.php';

$lock = fopen(dirname(__DIR__) . '/storage/health-check.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);   // już działa
}

$log = function (string $msg): void {
    echo '[' . date('Y-m-d H:i:s') . '] ' . $msg . "\n";
};

if (in_array('--once', $argv, true)) {
    health_run_portal($log);
    exit(0);
}

$stop = time() + 6 * 3600;
while (time() < $stop) {
    try {
        $minutes = health_portal_interval();
    } catch (Throwable $e) {
        fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] health-check: ' . $e->getMessage() . "\n");
        exit(1);   // np. zerwane połączenie z bazą - rce-worker uruchomi proces od nowa
    }
    if ($minutes <= 0) {
        sleep(60);     // wyłączone w Ustawieniach - sprawdzamy co minutę, czy ktoś nie włączył
        continue;
    }
    $period = $minutes * 60;
    // Równa siatka czasu (:00, :05, ...) z przesunięciem 20 s - nie w tej samej sekundzie co pełny skan.
    $wait = $period - (time() - 20) % $period;
    sleep(max(1, min($wait, 60)));
    if ($wait > 60) {
        continue;      // co minutę od nowa: zmiana odstępu w Ustawieniach działa bez restartu
    }
    try {
        health_run_portal($log);
    } catch (Throwable $e) {
        fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] health-check: ' . $e->getMessage() . "\n");
        exit(1);
    }
}
