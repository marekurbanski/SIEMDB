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
// Proces potomny przebiegu równoległego: skanuje jedno urządzenie (--id) i kończy; blokadę trzyma proces nadrzędny.
$child = in_array('--child', $argv, true);
if (!$child) {
    // Próbki obciążenia portalu: pełny skan wstrzymuje pętlę harmonogramu, więc proces próbek budzimy także tu (sam pilnuje, żeby nie działały dwa).
    // Tylko tutaj, przed założeniem blokady skanu: proces w tle dziedziczy otwarte pliki i nie może jej trzymać.
    exec('php ' . escapeshellarg(__DIR__ . '/portal-metrics.php') . ' >> /proc/1/fd/1 2>&1 &');
    exec('php ' . escapeshellarg(__DIR__ . '/health-check.php') . ' >> /proc/1/fd/1 2>&1 &');     // szybkie sprawdzanie - tak samo
}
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
$lock = $child ? false : @fopen($storageDir . '/scan-all.lock', 'ce');
if ($lock && !flock($lock, LOCK_EX | LOCK_NB)) {
    if (!$queued) {
        printf("[%s] poprzedni skan jeszcze trwa - pomijam ten przebieg\n", date('Y-m-d H:i:s'));
    }
    exit(0);    // zlecenia z kolejki zostają - harmonogram spróbuje za kilka sekund
}
$runStarted = time();
// Blokada trzyma tylko ten proces, więc przebiegi "running" starsze niż kilka minut to martwe wpisy po przerwanym skanie.
try {
    if (!$child) {
        scan_close_stale_runs(5);
    }
} catch (Throwable $e) {
    printf("[%s] sprzątanie przerwanych skanów nie powiodło się: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
}

if ($child) {
    $targets = $onlyId ? [scan_target_load($onlyId)] : [];
} elseif ($queued) {
    $targets = db()->query('SELECT * FROM scan_targets WHERE scan_requested_at IS NOT NULL AND probe_id IS NULL ORDER BY scan_requested_at, id')->fetchAll();
    if (!$targets) {
        @unlink($storageDir . '/scan-queue.flag');
        exit(0);
    }
} else {
    $targets = $onlyId
        ? [scan_target_load($onlyId)]
        : db()->query('SELECT * FROM scan_targets WHERE enabled = 1 AND probe_id IS NULL ORDER BY id')->fetchAll();
    $minInterval = $onlyId ? 0 : scan_min_interval_minutes();
    if ($minInterval > 0) {
        // Urządzenie zeskanowane niedawno (np. ręcznie albo przez przedłużony poprzedni przebieg) czeka do kolejnego przebiegu.
        // 30 s zapasu: przebieg co 15 minut nie może pominąć urządzenia tylko dlatego, że poprzedni skan skończył się chwilę później.
        $limit = time() - $minInterval * 60 + 30;
        $before = count($targets);
        $targets = array_values(array_filter($targets, static fn (array $t): bool => empty($t['last_scan_at']) || strtotime((string) $t['last_scan_at']) <= $limit));
        if ($before > count($targets)) {
            printf("[%s] pominięto %d urządzeń zeskanowanych w ostatnich %d min\n", date('Y-m-d H:i:s'), $before - count($targets), $minInterval);
        }
    }
}

$failed = 0;
$targets = array_values(array_filter($targets));
$workers = scan_parallel_workers();
if ($workers > 1) {
    // Każdy proces to osobne połączenie z bazą: zostawiamy zapas na panel, harmonogram i skan głęboki.
    $workers = min($workers, scan_parallel_db_cap());
}
if (!$child && $workers > 1 && count($targets) > 1) {
    // Kilka urządzeń naraz: każde w osobnym procesie (własne połączenie z bazą), najwyżej $workers jednocześnie.
    $php = PHP_BINARY ?: 'php';
    $running = [];
    $queue = $targets;
    while ($queue || $running) {
        // Bezpiecznik pamięci: nowy proces skanu rusza tylko przy wolnej pamięci serwera (setki procesów to kilka GB).
        while ($queue && count($running) < $workers && (!$running || scan_memory_allows_worker())) {
            $target = array_shift($queue);
            db()->prepare('UPDATE scan_targets SET scan_requested_at = NULL WHERE id = ?')->execute([(int) $target['id']]);
            $args = [$php, __FILE__, '--child', '--id=' . (int) $target['id']];
            if ($queued) {
                $args[] = '--queued';
            }
            $proc = @proc_open($args, [0 => ['file', '/dev/null', 'r'], 1 => STDOUT, 2 => STDERR], $pipes);
            if (!is_resource($proc)) {
                $failed++;
                printf("[%s] %-24s error    nie udało się uruchomić procesu skanu\n", date('Y-m-d H:i:s'), $target['name']);
                continue;
            }
            $running[] = $proc;
        }
        usleep(200000);
        foreach ($running as $i => $proc) {
            $status = proc_get_status($proc);
            if (!$status['running']) {
                if ((int) $status['exitcode'] !== 0) {
                    $failed++;
                }
                proc_close($proc);
                unset($running[$i]);
            }
        }
    }
    $targets = array_fill(0, count($targets), true);    // liczba urządzeń do znacznika "scheduler.json"
    $parallelDone = true;
}
foreach (empty($parallelDone) ? $targets : [] as $target) {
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

if ($child) {
    exit($failed > 0 ? 1 : 0);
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
