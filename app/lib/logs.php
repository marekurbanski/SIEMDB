<?php

/**
 * Dziennik zdarzeń systemu: logowania, kliknięcia (żądania stron), zmiany danych, skany, relay, RCE.
 *
 * Każde zdarzenie trafia do tabeli app_log (lokalnie, z retencją z Ustawień). Jeśli w Ustawieniach
 * podano serwer syslog, zdarzenie jest też wysyłane tam. Zapis logu NIGDY nie może przerwać działania aplikacji.
 */

const LOG_CATEGORIES = [
    'auth' => 'Logowanie',
    'ui' => 'Kliknięcia i strony',
    'data' => 'Zmiany danych',
    'scan' => 'Skany',
    'relay' => 'Agenty relay',
    'rce' => 'RCE',
    'settings' => 'Ustawienia',
    'system' => 'System',
    'waf' => 'WAF (mod_security)',
    'web' => 'Serwer WWW',
];

const LOG_LEVELS = ['info' => 'info', 'warning' => 'ostrzeżenie', 'error' => 'błąd'];

// Poziomy syslog (RFC 3164): 6 info, 4 warning, 3 error. Facility 16 = local0.
const LOG_SYSLOG_SEVERITY = ['info' => 6, 'warning' => 4, 'error' => 3];

function migrate_logs(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS app_log (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        category VARCHAR(20) NOT NULL,
        level VARCHAR(10) NOT NULL DEFAULT 'info',
        actor VARCHAR(120) NULL,
        ip VARCHAR(45) NULL,
        action VARCHAR(80) NOT NULL,
        message TEXT NOT NULL,
        context TEXT NULL,
        INDEX idx_app_log_time (created_at),
        INDEX idx_app_log_cat (category, created_at),
        INDEX idx_app_log_actor (actor)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Konfiguracja syslog z Ustawień. Null, gdy serwer nie jest podany. */
function logs_syslog_config(): ?array
{
    $host = trim((string) setting_get('syslog_host', ''));
    if ($host === '') {
        return null;
    }
    $proto = setting_get('syslog_proto', 'udp') === 'tcp' ? 'tcp' : 'udp';
    $port = setting_int('syslog_port', 514);
    return ['host' => $host, 'port' => $port > 0 && $port <= 65535 ? $port : 514, 'proto' => $proto];
}

/** Wysyła linię do syslog. Błędy są ciche: brak serwera nie może blokować aplikacji. */
function logs_syslog_send(array $cfg, string $category, string $level, string $line): void
{
    $facility = 16; // local0
    $severity = LOG_SYSLOG_SEVERITY[$level] ?? 6;
    $packet = '<' . ($facility * 8 + $severity) . '>' . date('M d H:i:s') . ' ' . gethostname() . ' sysmon[' . $category . ']: ' . $line;
    $target = ($cfg['proto'] === 'tcp' ? 'tcp' : 'udp') . '://' . $cfg['host'] . ':' . $cfg['port'];
    $socket = @stream_socket_client($target, $errno, $errstr, 1.0, STREAM_CLIENT_CONNECT);
    if ($socket === false) {
        return;
    }
    stream_set_timeout($socket, 1);
    @fwrite($socket, $cfg['proto'] === 'tcp' ? $packet . "\n" : $packet);
    fclose($socket);
}

/**
 * Zapisuje zdarzenie. Zawsze przechodzi bez wyjątku.
 *
 * @param array $context dodatkowe pola (tylko nazwy i wartości nieosobowe - nigdy hasła ani tokeny)
 */
function log_event(string $category, string $action, string $message, string $level = 'info', array $context = []): void
{
    try {
        $actor = null;
        if (function_exists('current_user') && PHP_SAPI !== 'cli') {
            $actor = current_user()['name'] ?? null;
        }
        $ip = PHP_SAPI !== 'cli' ? ($_SERVER['REMOTE_ADDR'] ?? null) : null;
        $ctx = $context ? json_encode($context, JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR) : null;
        $message = mb_substr($message, 0, 2000);
        $level = isset(LOG_LEVELS[$level]) ? $level : 'info';
        db()->prepare('INSERT INTO app_log (category, level, actor, ip, action, message, context) VALUES (?, ?, ?, ?, ?, ?, ?)')
            ->execute([$category, $level, $actor ?: (PHP_SAPI === 'cli' ? 'cli' : 'system'), $ip, mb_substr($action, 0, 80), $message, $ctx]);
        $cfg = logs_syslog_config();
        if ($cfg !== null) {
            $line = ($actor ?: 'system') . ' ' . $action . ': ' . $message . ($ip ? ' (ip ' . $ip . ')' : '');
            logs_syslog_send($cfg, $category, $level, $line);
        }
    } catch (Throwable $e) {
        // celowo cicho: dziennik nie może wywrócić strony ani skanu
    }
}

/** Usuwa zdarzenia starsze niż okres z Ustawień (0 = bez limitu). Wywoływane przez porządkowanie. */
function logs_purge(): int
{
    $days = setting_int('log_retention_days', 30);
    if ($days <= 0) {
        return 0;
    }
    $stmt = db()->prepare('DELETE FROM app_log WHERE created_at < NOW() - INTERVAL ? DAY');
    $stmt->execute([$days]);
    return $stmt->rowCount();
}

/** Opis miejsca wysyłki do pokazania w Menu Logi. */
function logs_destination_text(): string
{
    $cfg = logs_syslog_config();
    if ($cfg === null) {
        return t('Logi zapisywane lokalnie w bazie. Syslog nie jest podpięty (Ustawienia → Ogólne → Logi i syslog).');
    }
    return t('Logi zapisywane lokalnie oraz wysyłane do syslog') . ': ' . $cfg['proto'] . '://' . $cfg['host'] . ':' . $cfg['port'] . '.';
}
