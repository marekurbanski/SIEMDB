<?php

/**
 * Dziennik błędów Apache portalu (ErrorLog "|..." w docker/apache.conf).
 *
 * Każda linia wraca na stderr (docker logs sysmon_app). Trafienia mod_security (kategoria "waf") oraz ostrzeżenia
 * i błędy Apache/PHP (kategoria "web") trafiają też do Dziennika portalu i do sysloga z Ustawień – chyba że
 * w Ustawieniach wyłączono "Logi serwera WWW portalu". Wartości z formularzy (Value / data) są wycinane:
 * mogą zawierać hasła.
 *
 * Proces żyje tyle, co Apache. Nie ładuje bootstrap.php (migracje, sesje): łączy się z bazą sam i przy błędzie
 * ponawia połączenie, a do czasu, aż baza odpowie, tylko przepuszcza linie.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
require_once __DIR__ . '/../lib/logs.php';
date_default_timezone_set(getenv('APP_TZ') ?: 'Europe/Warsaw');

const WEBLOG_DB_PER_MINUTE = 300;       // więcej wpisów na minutę idzie tylko do sysloga
const WEBLOG_SYSLOG_PER_MINUTE = 3000;

$pdo = null;
$retryAt = 0;
$cfg = ['forward' => false, 'syslog' => null];
$cfgAt = 0;
$minute = 0;
$dbCount = 0;
$syslogCount = 0;
$skipped = 0;

function weblog_pdo(): PDO
{
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', getenv('DB_HOST') ?: '127.0.0.1', (int) (getenv('DB_PORT') ?: 3306), getenv('DB_NAME') ?: 'sysmon');
    $pdo = new PDO($dsn, getenv('DB_USER') ?: 'sysmon', getenv('DB_PASS') ?: '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 3,
    ]);
    $pdo->exec('SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci');
    $pdo->exec("SET time_zone = '" . (new DateTime('now', new DateTimeZone(getenv('APP_TZ') ?: 'Europe/Warsaw')))->format('P') . "'");
    return $pdo;
}

/** Ustawienia z bazy: czy przekazywać i dokąd (syslog). Odświeżane co minutę. */
function weblog_config(PDO $pdo): array
{
    $rows = $pdo->query("SELECT name, value FROM app_settings WHERE name IN ('weblog_forward', 'syslog_host', 'syslog_port', 'syslog_proto')")->fetchAll(PDO::FETCH_KEY_PAIR);
    $host = trim((string) ($rows['syslog_host'] ?? ''));
    $port = (int) ($rows['syslog_port'] ?? 514);
    return [
        'forward' => ($rows['weblog_forward'] ?? '1') !== '0',
        'syslog' => $host === '' ? null : [
            'host' => $host,
            'port' => $port > 0 && $port <= 65535 ? $port : 514,
            'proto' => ($rows['syslog_proto'] ?? 'udp') === 'tcp' ? 'tcp' : 'udp',
        ],
    ];
}

/** Usuwa z linii wartości pól formularza (mod_security pokazuje je w "Value:" i [data]). */
function weblog_redact(string $line): string
{
    $line = preg_replace('/\(Value: `.*?\' \)/s', '(Value: [hidden])', $line) ?? $line;
    $line = preg_replace('/\[data "(?:[^"\\\\]|\\\\.)*"\]/', '[data "[hidden]"]', $line) ?? $line;
    return mb_substr($line, 0, 4000);
}

/**
 * Rozpoznaje linię. Null = linia tylko do docker logs (np. komunikaty startowe).
 * @return array{category:string,level:string,action:string,message:string,ip:?string,context:array}|null
 */
function weblog_parse(string $line): ?array
{
    if (!preg_match('/^\[[^\]]*\] \[([a-z0-9_]+):([a-z0-9]+)\]/i', $line, $m)) {
        return null;
    }
    [$module, $apacheLevel] = [strtolower($m[1]), strtolower($m[2])];
    $ip = preg_match('/\[client ([0-9a-f.:]+?)(?::\d+)?\]/i', $line, $c) ? $c[1] : null;
    $field = static fn(string $name): ?string => preg_match('/\[' . $name . ' "((?:[^"\\\\]|\\\\.)*)"\]/', $line, $f) ? stripcslashes($f[1]) : null;

    if (str_contains($line, 'ModSecurity: ')) {
        if (!preg_match('/ModSecurity: (Warning|Access denied|Rule|Request body|Audit log)/', $line)) {
            return null;            // komunikaty startowe modułu
        }
        $id = $field('id');
        $msg = $field('msg') ?? 'ModSecurity';
        $uri = $field('uri');
        $blocked = str_contains($line, 'Access denied');
        $severity = strtoupper((string) $field('severity'));
        $level = $blocked || in_array($severity, ['CRITICAL', 'EMERGENCY', 'ALERT'], true) ? 'error' : 'warning';
        return [
            'category' => 'waf',
            'level' => $level,
            'action' => $blocked ? 'waf_block' : 'waf_detect',
            'message' => trim(($id ? '[' . $id . '] ' : '') . $msg . ($uri !== null ? ' – ' . $uri : '') . ($blocked ? ' (zablokowano)' : '')),
            'ip' => $ip,
            'context' => array_filter(['id' => $id, 'severity' => $severity ?: null, 'uri' => $uri, 'hostname' => $field('hostname'), 'unique_id' => $field('unique_id')]),
        ];
    }
    $levels = ['emerg' => 'error', 'alert' => 'error', 'crit' => 'error', 'error' => 'error', 'warn' => 'warning'];
    if (!isset($levels[$apacheLevel])) {
        return null;
    }
    if ($apacheLevel === 'warn' && $ip === null && $module !== 'php') {
        return null;            // ostrzeżenia startowe (np. certyfikat) - tylko docker logs
    }
    $text = preg_replace('/^(\[[^\]]*\] ?)+/', '', $line) ?? $line;
    return ['category' => 'web', 'level' => $levels[$apacheLevel], 'action' => 'apache_' . $module, 'message' => mb_substr(trim($text), 0, 2000), 'ip' => $ip, 'context' => []];
}

$in = fopen('php://stdin', 'r');
while (($raw = fgets($in)) !== false) {
    fwrite(STDERR, $raw);
    $line = rtrim($raw, "\r\n");
    if ($line === '') {
        continue;
    }
    $event = weblog_parse($line);
    if ($event === null) {
        continue;
    }
    $now = time();
    if ($pdo === null && $now >= $retryAt) {
        try {
            $pdo = weblog_pdo();
            $cfgAt = 0;
        } catch (Throwable $e) {
            $retryAt = $now + 30;
        }
    }
    if ($pdo !== null && $now - $cfgAt >= 60) {
        try {
            $cfg = weblog_config($pdo);
            $cfgAt = $now;
        } catch (Throwable $e) {
            $pdo = null;            // połączenie zerwane - spróbuj przy następnej linii
            $retryAt = $now + 30;
        }
    }
    if (!$cfg['forward']) {
        continue;
    }
    if (intdiv($now, 60) !== $minute) {
        if ($skipped > 0) {
            fwrite(STDERR, '[weblog] pominięto ' . $skipped . " wpisów w Dzienniku (limit na minutę)\n");
        }
        $minute = intdiv($now, 60);
        $dbCount = $syslogCount = $skipped = 0;
    }
    $safe = weblog_redact($line);
    if ($cfg['syslog'] !== null && $syslogCount < WEBLOG_SYSLOG_PER_MINUTE) {
        $syslogCount++;
        logs_syslog_send($cfg['syslog'], $event['category'], $event['level'], $safe);
    }
    if ($pdo === null) {
        continue;
    }
    if ($dbCount >= WEBLOG_DB_PER_MINUTE) {
        $skipped++;
        continue;
    }
    $dbCount++;
    $context = $event['context'] + ['line' => $safe];
    try {
        $pdo->prepare('INSERT INTO app_log (category, level, actor, ip, action, message, context) VALUES (?, ?, ?, ?, ?, ?, ?)')
            ->execute([$event['category'], $event['level'], 'apache', $event['ip'], mb_substr($event['action'], 0, 80), weblog_redact($event['message']), json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR)]);
    } catch (Throwable $e) {
        $pdo = null;
        $retryAt = $now + 30;
    }
}
