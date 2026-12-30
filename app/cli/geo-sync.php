<?php

/**
 * Pobranie rejestru krajów adresów IP do mapy ataków w raporcie incydentów (publiczny plik rejestrów regionalnych).
 * Harmonogram budzi ten skrypt co kilka godzin; pobiera tylko wtedy, gdy dane mają ponad tydzień albo ich nie ma.
 * Ręcznie:  docker exec sysmon_scheduler php /var/www/app/cli/geo-sync.php --force
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

$_SERVER['REQUEST_METHOD'] = 'GET';
require __DIR__ . '/../bootstrap.php';
@set_time_limit(0);

$lock = fopen(scan_storage_dir() . '/geo-sync.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);     // poprzednie pobieranie jeszcze trwa
}
$last = ipgeo_synced_at();
if (!in_array('--force', $argv, true) && $last !== '' && strtotime($last) > time() - IPGEO_DAYS * 86400) {
    exit(0);
}
// Po nieudanej próbie następna dopiero za 6 godzin, żeby nie pobierać w kółko dużego pliku.
$tried = (int) setting_get('ipgeo_tried_at', '0');
if (!in_array('--force', $argv, true) && $tried > time() - 6 * 3600) {
    exit(0);
}
setting_set('ipgeo_tried_at', (string) time());
try {
    printf("[%s] Rejestr krajów IP: wczytano zakresów: %d\n", date('Y-m-d H:i:s'), ipgeo_sync());
} catch (Throwable $e) {
    printf("[%s] Rejestr krajów IP: %s\n", date('Y-m-d H:i:s'), $e->getMessage());
    exit(1);
}
