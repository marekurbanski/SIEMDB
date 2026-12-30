<?php

/**
 * Harmonogram skanów - jeden długo działający proces w kontenerze sysmon_scheduler.
 *
 *  - co kilka sekund sprawdza, czy panel zlecił skan (plik-znacznik kolejki) i wykonuje zlecone skany w tle,
 *    dzięki czemu dodanie urządzenia ani przycisk "Aktualizuj" nie blokują przeglądarki,
 *  - co SCAN_INTERVAL_SECONDS (domyślnie 900 = równo o :00/:15/:30/:45) skanuje wszystkie włączone urządzenia,
 *  - co minutę budzi skan głęboki wykrytych hostów (osobne procesy w tle, liczba w Ustawieniach).
 *
 * Sam proces nie łączy się z bazą: każdy przebieg to osobne uruchomienie scan-all.php (świeże połączenie, brak wycieków pamięci).
 * Znacznik "żyję" (storage/scheduler-tick) pozwala panelowi wykryć, że harmonogram nie działa - wtedy skan idzie po staremu, od ręki.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

date_default_timezone_set(getenv('APP_TZ') ?: 'UTC');     // czasy w logu jak w panelu
$interval = max(60, (int) (getenv('SCAN_INTERVAL_SECONDS') ?: 900));
// Odstęp pełnego przebiegu z Ustawień (panel zapisuje go do pliku, bo harmonogram nie łączy się z bazą); zmienna środowiska to wartość zapasowa.
$intervalFile = dirname(__DIR__) . '/storage/scan-interval';
$readInterval = function () use (&$interval, $intervalFile): void {
    clearstatcache(true, $intervalFile);
    $v = is_file($intervalFile) ? (int) trim((string) @file_get_contents($intervalFile)) : 0;
    if ($v >= 300 && $v <= 86400 && $v !== $interval) {
        $interval = $v;
        printf("[%s] harmonogram: pełny skan co %d min (z Ustawień)\n", date('Y-m-d H:i:s'), intdiv($v, 60));
    }
};
$readInterval();
$tick = max(2, (int) (getenv('SCAN_QUEUE_TICK_SECONDS') ?: 5));
$storageDir = dirname(__DIR__) . '/storage';
if (!is_dir($storageDir)) {
    @mkdir($storageDir, 0770, true);
}
$queueFlag = $storageDir . '/scan-queue.flag';
$tickFile = $storageDir . '/scheduler-tick';
$scanAll = escapeshellarg(__DIR__ . '/scan-all.php');
// Baza podatności (CVE): co godzinę sprawdzenie, czy coś jest do pobrania, oraz od razu po "Pobierz teraz" w panelu.
$cveSync = escapeshellarg(__DIR__ . '/cve-sync.php');
$cveFlag = $storageDir . '/cve-sync.flag';
$nextCve = time() + 90;
$lastCveStart = 0;
$nextFull = time() - time() % $interval + $interval;
// Skan głęboki wykrytych hostów: osobne procesy (deep-scan.php sam pilnuje ich liczby), budzone co minutę i po "Skanuj głęboko teraz".
$deepScan = escapeshellarg(__DIR__ . '/deep-scan.php');
$deepFlag = $storageDir . '/deep-scan.flag';
$nextDeep = time() + 45;
// Zlecenia RCE (drogą bezpośrednią) w tle; worker sam pilnuje, żeby nie działały dwa naraz.
$rceWorker = escapeshellarg(__DIR__ . '/rce-worker.php');
$nextRce = time() + 10;
// Agenty relay: stan tuneli i wysyłka nowych skryptów.
$relaySync = escapeshellarg(__DIR__ . '/relay-sync.php');
$nextRelaySync = time() + 10;
$portalScan = escapeshellarg(__DIR__ . '/portal-scan.php');

printf("[%s] harmonogram uruchomiony: pełny skan co %d s, kolejka zleceń sprawdzana co %d s\n", date('Y-m-d H:i:s'), $interval, $tick);
while (true) {
    @touch($tickFile);
    clearstatcache(true, $queueFlag);
    if (is_file($queueFlag)) {
        passthru('php ' . $scanAll . ' --queued');
    }
    if (time() >= $nextFull) {
        // Portal jako urządzenie skanujące (gdy włączone): w tle, obok skanu urządzeń.
        exec('php ' . $portalScan . ' >> /proc/1/fd/1 2>&1 &');
        passthru('php ' . $scanAll);
        $readInterval();
        $nextFull = time() - time() % $interval + $interval;
    }
    clearstatcache(true, $cveFlag);
    if ((time() >= $nextCve || is_file($cveFlag)) && time() - $lastCveStart >= 30) {
        // W tle: pobieranie trwa (limit NVD wymusza kilkusekundowe przerwy) i nie może wstrzymywać kolejki skanów.
        // Sam program pilnuje, żeby nie działały dwa naraz, i pobiera tylko to, na co przyszła pora.
        exec('php ' . $cveSync . ' >> /proc/1/fd/1 2>&1 &');
        // Rejestr krajów adresów IP (mapa ataków w raporcie): program sam sprawdza, czy minął tydzień.
        exec('php ' . escapeshellarg(__DIR__ . '/geo-sync.php') . ' >> /proc/1/fd/1 2>&1 &');
        $lastCveStart = time();
        $nextCve = time() + 3600;
    }
    clearstatcache(true, $deepFlag);
    if (time() >= $nextDeep || is_file($deepFlag)) {
        @unlink($deepFlag);
        exec('php ' . $deepScan . ' >> /proc/1/fd/1 2>&1 &');
        $nextDeep = time() + 60;
    }
    if (time() >= $nextRce) {
        exec('php ' . $rceWorker . ' >> /proc/1/fd/1 2>&1 &');
        $nextRce = time() + 10;
    }
    if (time() >= $nextRelaySync) {
        exec('php ' . $relaySync . ' >> /proc/1/fd/1 2>&1 &');
        $nextRelaySync = time() + 60;
    }
    sleep($tick);
}
