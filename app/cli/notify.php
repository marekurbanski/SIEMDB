<?php

/**
 * Wysyła czekające wiadomości (kolejka outbox), a co minutę sprawdza monitorowane wartości.
 * Uruchamiany co kilka sekund z cli/rce-worker.php; blokada pliku nie pozwala na dwa naraz.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
define('SYSMON_I18N_CLI', true);       // powiadomienia idą w języku z panelu, razem z własnymi poprawkami tekstów
require_once __DIR__ . '/../bootstrap.php';

$storage = dirname(__DIR__) . '/storage';
$lock = fopen($storage . '/notify.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);
}
$stamp = $storage . '/monitor-check';
clearstatcache(true, $stamp);
if (!is_file($stamp) || time() - (int) filemtime($stamp) >= 60 || in_array('--now', $argv, true)) {
    touch($stamp);
    try {
        [$checked, $queued] = monitors_check();
        if ($queued > 0) {
            printf("[%s] monitorowanie: sprawdzono %d, powiadomień do wysłania %d\n", date('Y-m-d H:i:s'), $checked, $queued);
        }
    } catch (Throwable $e) {
        printf("[%s] monitorowanie: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
    }
    try {
        $queued = licenses_notify();
        if ($queued > 0) {
            printf("[%s] licencje: powiadomień o końcu ważności do wysłania %d\n", date('Y-m-d H:i:s'), $queued);
        }
    } catch (Throwable $e) {
        printf("[%s] licencje: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
    }
    try {
        $queued = compliance_notify() + risks_notify();
        if ($queued > 0) {
            printf("[%s] zgodność: przypomnień o terminach zgłoszeń incydentów %d\n", date('Y-m-d H:i:s'), $queued);
        }
    } catch (Throwable $e) {
        printf("[%s] zgodność: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
    }
}
// Automatyzacja: harmonogramy, start czekających uruchomień (pauza, zgoda, wynik RCE) i porządki.
try {
    $started = flow_tick($storage);
    if ($started > 0) {
        printf("[%s] automatyzacja: uruchomiono przebiegów: %d\n", date('Y-m-d H:i:s'), $started);
    }
} catch (Throwable $e) {
    printf("[%s] automatyzacja: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
}
$sent = outbox_run();
if ($sent > 0) {
    printf("[%s] wysyłka: obsłużono wiadomości: %d\n", date('Y-m-d H:i:s'), $sent);
}
