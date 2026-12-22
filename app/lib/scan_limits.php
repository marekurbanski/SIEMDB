<?php

/**
 * Limity i rytm skanowania w trzech grupach (Ustawienia → Skanowanie):
 *  - portal: ile skanów naraz, minimalny odstęp na urządzenie, co ile pełny przebieg (scan_core.php + tu),
 *  - agenty relay: ile urządzeń naraz i co ile pełny skan - domyślnie, z nadpisaniem dla agenta (strona Relay),
 *  - urządzenia Linux / Proxmox przeszukujące sieci dodatkowe: ile procesów naraz (każdy na innych adresach) i jak często,
 *  - agenty na hostach (cron): najmniejszy odstęp między raportami - domyślnie, z nadpisaniem dla hosta.
 * Agent relay pobiera swoje wartości przy każdym odświeżeniu listy urządzeń (GET /v1/relay/credentials), bez restartu.
 */

const SCAN_FULL_INTERVAL_DEFAULT = 15;      // minuty
const RELAY_WORKERS_DEFAULT = 10;
const RELAY_WORKERS_MAX = 100;
const RELAY_INTERVAL_DEFAULT = 15;          // minuty
const SWEEP_WORKERS_MAX = 16;
const INTERVAL_MAX_MINUTES = 10080;         // tydzień

function migrate_scan_limits(PDO $pdo): void
{
    foreach ([
        'scan_targets' => ['sweep_workers' => 'INT NULL', 'sweep_interval_minutes' => 'INT NULL', 'sweep_last_at' => 'DATETIME NULL'],
        'relay_agents' => ['scan_workers_set' => 'INT NULL', 'scan_interval_set' => 'INT NULL'],
        'agent_hosts' => ['report_interval_minutes' => 'INT NULL'],
    ] as $table => $columns) {
        $has = $pdo->query("SHOW COLUMNS FROM {$table}")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($columns as $col => $type) {
            if (in_array($col, $has, true)) {
                continue;
            }
            try {
                $pdo->exec("ALTER TABLE {$table} ADD COLUMN {$col} {$type}");
            } catch (PDOException $e) {
                if (($e->errorInfo[1] ?? 0) !== 1060) {
                    throw $e;
                }
            }
        }
    }
}

function scan_limit_int(string $key, int $default, int $min, int $max): int
{
    return max($min, min($max, setting_int($key, $default)));
}

/** Co ile minut portal robi pełny przebieg (harmonogram czyta to z pliku storage/scan-interval, bo sam nie łączy się z bazą). */
function scan_full_interval_minutes(): int
{
    return scan_limit_int('scan_full_interval_minutes', SCAN_FULL_INTERVAL_DEFAULT, 5, 1440);
}

function scan_full_interval_write(): void
{
    @file_put_contents(dirname(__DIR__) . '/storage/scan-interval', (string) (scan_full_interval_minutes() * 60));
}

function relay_default_workers(): int
{
    return scan_limit_int('relay_scan_workers', RELAY_WORKERS_DEFAULT, 1, RELAY_WORKERS_MAX);
}

function relay_default_interval(): int
{
    return scan_limit_int('relay_scan_interval_minutes', RELAY_INTERVAL_DEFAULT, 5, 1440);
}

function sweep_default_workers(): int
{
    return scan_limit_int('sweep_workers', 1, 1, SWEEP_WORKERS_MAX);
}

/** 0 = przy każdym skanie urządzenia. */
function sweep_default_interval(): int
{
    return scan_limit_int('sweep_interval_minutes', 0, 0, INTERVAL_MAX_MINUTES);
}

/** 0 = tak często, jak uruchamia go cron na hoście. */
function agent_default_report_interval(): int
{
    return scan_limit_int('agent_report_interval_minutes', 0, 0, INTERVAL_MAX_MINUTES);
}

/** Pole liczby z formularza: pusta wartość = domyślna (null). */
function scan_limit_post(array $post, string $key, int $min, int $max): ?int
{
    $raw = trim((string) ($post[$key] ?? ''));
    if ($raw === '') {
        return null;
    }
    if (!preg_match('/^\d+$/', $raw) || (int) $raw < $min || (int) $raw > $max) {
        throw new RuntimeException(t('Wartość poza zakresem {a}–{b}.', ['a' => $min, 'b' => $max]));
    }
    return (int) $raw;
}

/** Parametry agenta relay: nadpisane na stronie Relay albo domyślne. */
function relay_effective_settings(string $agentId): array
{
    $row = null;
    try {
        $stmt = db()->prepare('SELECT scan_workers_set, scan_interval_set, health_interval_set FROM relay_agents WHERE agent_id = ?');
        $stmt->execute([$agentId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (Throwable) {
    }
    $workers = $row && $row['scan_workers_set'] !== null ? (int) $row['scan_workers_set'] : relay_default_workers();
    $interval = $row && $row['scan_interval_set'] !== null ? (int) $row['scan_interval_set'] : relay_default_interval();
    $health = $row && isset($row['health_interval_set']) && $row['health_interval_set'] !== null ? (int) $row['health_interval_set'] : relay_default_health_interval();
    return ['scan_workers' => max(1, min(RELAY_WORKERS_MAX, $workers)), 'scan_interval' => max(5, min(1440, $interval)) * 60,
        'health_interval' => max(0, min(HEALTH_INTERVAL_MAX, $health)) * 60];     // 0 = szybkie sprawdzanie wyłączone
}

function relay_settings_save(string $agentId, array $post): void
{
    $workers = scan_limit_post($post, 'scan_workers_set', 1, RELAY_WORKERS_MAX);
    $interval = scan_limit_post($post, 'scan_interval_set', 5, 1440);
    $health = scan_limit_post($post, 'health_interval_set', 0, HEALTH_INTERVAL_MAX);
    db()->prepare('UPDATE relay_agents SET scan_workers_set = ?, scan_interval_set = ?, health_interval_set = ? WHERE agent_id = ?')->execute([$workers, $interval, $health, $agentId]);
    log_event('relay', 'settings', 'Agent „' . $agentId . '”: skanów naraz ' . ($workers ?? 'domyślnie') . ', pełny skan co ' . ($interval ?? 'domyślnie') . ' min, szybkie sprawdzanie co ' . ($health ?? 'domyślnie') . ' min');
}

/** Przeszukanie sieci dodatkowych z urządzenia: [procesy naraz, co ile minut (0 = przy każdym skanie)]. */
function sweep_effective(array $target): array
{
    $workers = isset($target['sweep_workers']) && $target['sweep_workers'] !== null ? (int) $target['sweep_workers'] : sweep_default_workers();
    $interval = isset($target['sweep_interval_minutes']) && $target['sweep_interval_minutes'] !== null ? (int) $target['sweep_interval_minutes'] : sweep_default_interval();
    return [max(1, min(SWEEP_WORKERS_MAX, $workers)), max(0, min(INTERVAL_MAX_MINUTES, $interval))];
}

/** Czy pora przeszukać sieci dodatkowe tego urządzenia (odstęp od ostatniego przeszukania). */
function sweep_due(array $target): bool
{
    [, $interval] = sweep_effective($target);
    if ($interval <= 0 || empty($target['sweep_last_at'])) {
        return true;
    }
    return strtotime((string) $target['sweep_last_at']) <= time() - $interval * 60 + 30;   // 30 s luzu na czas skanu
}

function sweep_mark_done(int $targetId): void
{
    if ($targetId > 0) {
        try {
            db()->prepare('UPDATE scan_targets SET sweep_last_at = NOW() WHERE id = ?')->execute([$targetId]);
        } catch (Throwable) {
        }
    }
}

/**
 * Czy agent na hoście ma teraz wysłać raport (GET agent.php?due=...). Agent pyta przed zbieraniem danych;
 * nieznany host albo brak odstępu = tak. Zwraca ['run' => bool, 'wait' => sekundy do następnego raportu].
 */
function agent_report_due(string $uid, string $hostname): array
{
    $uid = function_exists('agent_clean_uid') ? agent_clean_uid($uid) : $uid;
    $row = null;
    try {
        if ($uid !== '') {
            $stmt = db()->prepare('SELECT last_seen_at, report_interval_minutes FROM agent_hosts WHERE agent_uid = ? ORDER BY id LIMIT 1');
            $stmt->execute([$uid]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
        }
        if (!$row && $hostname !== '') {
            $stmt = db()->prepare('SELECT last_seen_at, report_interval_minutes FROM agent_hosts WHERE hostname = ? AND scan_target_id IS NULL ORDER BY id LIMIT 1');
            $stmt->execute([$hostname]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
        }
    } catch (Throwable) {
    }
    if (!$row || empty($row['last_seen_at'])) {
        return ['run' => true, 'wait' => 0];
    }
    $interval = $row['report_interval_minutes'] !== null ? (int) $row['report_interval_minutes'] : agent_default_report_interval();
    $left = strtotime((string) $row['last_seen_at']) + $interval * 60 - 60 - time();     // minuta luzu na czas zbierania danych
    return $interval <= 0 || $left <= 0 ? ['run' => true, 'wait' => 0] : ['run' => false, 'wait' => $left];
}
