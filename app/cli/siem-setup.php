<?php

/**
 * Podłącza portal do SIEM zainstalowanego przez ./install.sh: połączenie z OpenSearch, wysyłanie logów portalu do rsysloga,
 * adres odbioru logów dla urządzeń, czas trzymania logów i detekcja (reguły Sigma).
 * Dane czyta jako JSON ze standardowego wejścia, żeby hasło nie trafiło na listę procesów:
 *   {"url":"https://10.0.0.5:9200","user":"siemdb_portal","password":"…","ca":"-----BEGIN CERTIFICATE-----…",
 *    "syslog_host":"10.0.0.5","syslog_port":514,"device_host":"10.0.0.5","retention":30}
 * syslog_host - adres rsysloga widziany z kontenera portalu, device_host - z sieci urządzeń (zwykle ten sam).
 * Ustawień zmienionych już w portalu ręcznie nie nadpisuje, chyba że podano --force.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
ob_start();
require __DIR__ . '/../bootstrap.php';
ob_end_clean();

$force = in_array('--force', $argv, true);
$in = json_decode((string) stream_get_contents(STDIN), true);
if (!is_array($in)) {
    fwrite(STDERR, "Brak danych (JSON na standardowym wejściu).\n");
    exit(2);
}
$url = rtrim(trim((string) ($in['url'] ?? '')), '/');
$user = trim((string) ($in['user'] ?? 'siemdb_portal'));
$password = (string) ($in['password'] ?? '');
$ca = trim((string) ($in['ca'] ?? ''));
$syslogHost = trim((string) ($in['syslog_host'] ?? ''));
$syslogPort = (int) ($in['syslog_port'] ?? 514);
$deviceHost = trim((string) ($in['device_host'] ?? $syslogHost));
$retention = (int) ($in['retention'] ?? 30);
if (!preg_match('~^https://[A-Za-z0-9._\-]+(:\d{1,5})?$~', $url) || $password === '' || ($ca !== '' && !openssl_x509_read($ca))
    || ($syslogHost !== '' && !scan_valid_host($syslogHost)) || ($deviceHost !== '' && !scan_valid_host($deviceHost)) || $syslogPort < 1 || $syslogPort > 65535 || $retention < 1 || $retention > 3650) {
    fwrite(STDERR, "Niepoprawne dane połączenia z SIEM.\n");
    exit(2);
}

$done = [];
// Połączenie z OpenSearch: nadpisujemy tylko puste albo nasze własne (ten sam adres), żeby nie zepsuć ręcznej konfiguracji.
$current = (string) setting_get('siem_url', '');
if ($force || $current === '' || $current === $url) {
    setting_set('siem_url', $url);
    setting_set('siem_user', $user);
    setting_set('siem_password_enc', scan_encrypt($password));
    setting_set('siem_ca', $ca !== '' ? $ca : null);
    setting_set('siem_verify', '1');
    $done[] = 'połączenie z OpenSearch';
} else {
    echo "Portal ma już inne połączenie z OpenSearch ($current) - zostawiam je.\n";
}
if ($syslogHost !== '') {
    if ($force || trim((string) setting_get('syslog_host', '')) === '') {
        setting_set('syslog_host', $syslogHost);
        setting_set('syslog_port', (string) $syslogPort);
        setting_set('syslog_proto', 'tcp');
        $done[] = 'logi portalu do rsysloga';
    }
    if ($force || trim((string) setting_get('siem_device_syslog', '')) === '') {
        setting_set('siem_device_syslog', $deviceHost);
        setting_set('siem_device_syslog_port', $syslogPort === 514 ? null : (string) $syslogPort);
        $done[] = 'adres odbioru logów z urządzeń';
    }
}
if ($force || setting_get('siem_retention_days', '') === '' || setting_get('siem_retention_days', null) === null) {
    setting_set('siem_retention_days', (string) $retention);
}

// OpenSearch po starcie potrzebuje chwili, zanim Security Analytics przyjmie detektory.
$rules = null;
$error = '';
for ($i = 0; $i < 12 && $rules === null; $i++) {
    try {
        siem_request('GET', '');
        $rules = siem_setup_detection();
    } catch (Throwable $e) {
        $error = $e->getMessage();
        sleep(10);
    }
}
log_event('settings', 'siem_setup', 'Instalator podłączył portal do SIEM: ' . ($done ? implode(', ', $done) : 'bez zmian ustawień'));
echo 'Portal podłączony do SIEM' . ($done ? ': ' . implode(', ', $done) : '') . ".\n";
if ($rules === null) {
    fwrite(STDERR, "Detekcja jeszcze nie działa ($error). Uruchom ją później w portalu: Ustawienia → SIEM → Uruchom detekcję.\n");
    exit(1);
}
echo 'Detekcja działa, aktywnych reguł: ' . array_sum($rules) . ".\n";
