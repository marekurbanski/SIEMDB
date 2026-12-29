<?php

/** Co 20 sekund, w pętli przez godzinę (pełny skan urządzeń wstrzymuje harmonogram na kilka minut, a incydenty nie mogą czekać): nowe wykrycia z OpenSearch → incydenty, zadania i powiadomienia. Uruchamia go cli/relay-sync.php, budzony co minutę przez harmonogram. */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
define('SYSMON_I18N_CLI', true);
require_once __DIR__ . '/../bootstrap.php';

$lock = fopen(dirname(__DIR__) . '/storage/siem-sync.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB) || !siem_configured() || !setting_get('siem_detection_at')) {
    exit(0);
}
for ($round = 0; $round < 180; $round++) {
    if ($round > 0) {
        sleep(20);
        settings_all(true);
        if (!siem_configured()) {
            exit(0);
        }
    }
    try {
        // Powiadomienia także wtedy, gdy jeden z etapów pobierania zgłosił błąd - incydenty z pozostałych już są.
        try {
            $new = siem_sync();
        } finally {
            siem_notify();
        }
        if ($round % 30 === 0) {
            siem_purge();
        }
        if ($new > 0) {
            printf("[%s] SIEM: nowych wykryć: %d\n", date('Y-m-d H:i:s'), $new);
        }
    } catch (Throwable $e) {
        // Błąd widać w Ustawienia → SIEM; do dziennika trafia tylko zmiana stanu, nie wpis co minutę.
        if ((string) setting_get('siem_sync_error', '') === '') {
            log_event('system', 'siem_sync', 'SIEM: ' . $e->getMessage(), 'error');
        }
        setting_set('siem_sync_error', mb_substr($e->getMessage(), 0, 500));
        printf("[%s] SIEM: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
    }
}
