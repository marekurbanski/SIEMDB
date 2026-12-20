<?php

/**
 * Skan wszystkich urządzeń z "Agenty skanujące" - do uruchamiania cyklicznie (cron), żeby wykresy miały historię.
 *
 *   docker exec sysmon_app php /var/www/app/cli/scan-all.php          # wszystkie włączone
 *   docker exec sysmon_app php /var/www/app/cli/scan-all.php --id=6   # jedno urządzenie
 *
 * Przykład crona na hoście (co 15 minut):
 *   0,15,30,45 * * * * docker exec sysmon_app php /var/www/app/cli/scan-all.php >> /tmp/sysmon-scan.log 2>&1
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../bootstrap.php';

$onlyId = null;
$queued = in_array('--queued', $argv, true);    // tylko skany zlecone z panelu ("Zapisz i skanuj", "Aktualizuj")
foreach ($argv as $arg) {
    if (preg_match('/^--id=(\d+)$/', $arg, $m)) {
        $onlyId = (int) $m[1];
    }
}

// Skan z harmonogramu nie jest "świadomym ponownym dodaniem" - nie zdejmuje blokady z usuniętych agentów.
// Skan zlecony z panelu to świadome działanie użytkownika - liczy się jak ręczne "Aktualizuj".
$GLOBALS['sysmon_scheduled_scan'] = !$queued;

// Jeden przebieg naraz: jeśli poprzedni jeszcze trwa (wolne urządzenie), ten pomijamy.
$storageDir = dirname(__DIR__) . '/storage';
if (!is_dir($storageDir)) {
    @mkdir($storageDir, 0770, true);
}
$lock = @fopen($storageDir . '/scan-all.lock', 'c');
if ($lock && !flock($lock, LOCK_EX | LOCK_NB)) {
    if (!$queued) {
        printf("[%s] poprzedni skan jeszcze trwa - pomijam ten przebieg\n", date('Y-m-d H:i:s'));
    }
    exit(0);    // zlecenia z kolejki zostają - harmonogram spróbuje za kilka sekund
}
$runStarted = time();
// Blokada trzyma tylko ten proces, więc przebiegi "running" starsze niż kilka minut to martwe wpisy po przerwanym skanie.
try {
    scan_close_stale_runs(5);
} catch (Throwable $e) {
    printf("[%s] sprzątanie przerwanych skanów nie powiodło się: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
}

if ($queued) {
    $targets = db()->query('SELECT * FROM scan_targets WHERE scan_requested_at IS NOT NULL AND probe_id IS NULL ORDER BY scan_requested_at, id')->fetchAll();
    if (!$targets) {
        @unlink($storageDir . '/scan-queue.flag');
        exit(0);
    }
} else {
    $targets = $onlyId
        ? [scan_target_load($onlyId)]
        : db()->query('SELECT * FROM scan_targets WHERE enabled = 1 AND probe_id IS NULL ORDER BY id')->fetchAll();
}

$failed = 0;
foreach (array_filter($targets) as $target) {
    $started = microtime(true);
    // Zlecenie zdejmujemy przed skanem: ponowne kliknięcie w trakcie ustawi je od nowa i skan powtórzy się raz.
    db()->prepare('UPDATE scan_targets SET scan_requested_at = NULL WHERE id = ?')->execute([(int) $target['id']]);
    try {
        $result = scan_run_target((int) $target['id']);
    } catch (Throwable $e) {
        $result = ['status' => 'error', 'message' => $e->getMessage()];
    }
    if ($result['status'] === 'error') {
        $failed++;
    }
    printf("[%s] %-24s %-7s %5.1fs  %s\n", date('Y-m-d H:i:s'), $target['name'], $result['status'], microtime(true) - $started, $result['message']);
    // Pełny przebieg trwa nieraz kilkanaście minut i harmonogram na niego czeka, więc alarmy i wiadomości idą po każdym urządzeniu.
    // Zamknięte deskryptory: proces w tle nie może trzymać blokady tego skanu.
    exec('php ' . escapeshellarg(__DIR__ . '/notify.php') . ' 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- >> /proc/1/fd/1 2>&1 &');
}

// Komentarze z urządzeń przepisywane do adresów IPAM (tylko gdy adres nie ma ręcznego komentarza).
try {
    ipam_sync_all_comments();
} catch (Throwable $e) {
    printf("[%s] synchronizacja komentarzy IPAM nie powiodła się: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
}

if ($queued) {
    // Kolejka pusta → znacznik znika; jeśli w trakcie doszły nowe zlecenia, zostaje i harmonogram wróci za chwilę.
    if (!db()->query('SELECT 1 FROM scan_targets WHERE scan_requested_at IS NOT NULL AND probe_id IS NULL LIMIT 1')->fetchColumn()) {
        @unlink($storageDir . '/scan-queue.flag');
    }
    exit($failed > 0 ? 1 : 0);
}

// Porządkowanie historii według modułu "Ustawienia" (okresy per projekt / tag) - najwyżej raz na dobę.
if (!$onlyId) {
    try {
        $retention = retention_run_if_due();
        if ($retention !== null) {
            printf("[%s] porządkowanie historii: %s\n", date('Y-m-d H:i:s'), retention_result_text($retention));
        }
    } catch (Throwable $e) {
        printf("[%s] porządkowanie historii nie powiodło się: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
    }
}

// Znacznik dla strony "Agenty skanujące": kiedy ostatnio działał skan automatyczny.
if (!$onlyId) {
    @file_put_contents($storageDir . '/scheduler.json', json_encode([
        'last_run' => date('Y-m-d H:i:s', $runStarted),
        'duration_seconds' => time() - $runStarted,
        'targets' => count(array_filter($targets)),
        'failed' => $failed,
        'interval_seconds' => (int) (getenv('SCAN_INTERVAL_SECONDS') ?: 0),
    ]));
}
exit($failed > 0 ? 1 : 0);
