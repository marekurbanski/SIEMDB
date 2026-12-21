<?php

/**
 * Obciążenie samego portalu (serwera, na którym działa): CPU, RAM, dysk, load, sieć, połączenia z bazą.
 * Próbka co minutę zbiera cli/portal-metrics.php (długi proces z blokadą, budzony przez rce-worker.php),
 * wykres jest na stronie Monitor. Kontener widzi liczniki jądra hosta (/proc/stat, /proc/meminfo), więc to stan serwera,
 * a dysk - system plików z katalogiem portalu. Próbki starsze niż PORTAL_METRICS_KEEP_DAYS są usuwane.
 */

const PORTAL_METRICS_KEEP_DAYS = 30;

function migrate_portal_metrics(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS portal_metrics (
        ts DATETIME NOT NULL PRIMARY KEY,
        cpu_pct DECIMAL(5,1) NULL,
        load1 DECIMAL(7,2) NULL,
        cpus SMALLINT NULL,
        mem_pct DECIMAL(5,1) NULL,
        mem_used_mb INT NULL,
        mem_total_mb INT NULL,
        disk_pct DECIMAL(5,1) NULL,
        disk_used_gb DECIMAL(10,1) NULL,
        disk_total_gb DECIMAL(10,1) NULL,
        net_rx_kbps DECIMAL(12,1) NULL,
        net_tx_kbps DECIMAL(12,1) NULL,
        db_conn INT NULL,
        agents_local INT NULL,
        agents_remote INT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $cols = $pdo->query('SHOW COLUMNS FROM portal_metrics')->fetchAll(PDO::FETCH_COLUMN);
    foreach (['agents_local', 'agents_remote'] as $col) {
        if (!in_array($col, $cols, true)) {
            try {
                $pdo->exec("ALTER TABLE portal_metrics ADD COLUMN {$col} INT NULL");
            } catch (PDOException $e) {
                if (($e->errorInfo[1] ?? 0) !== 1060) {
                    throw $e;
                }
            }
        }
    }
}

/**
 * Agenty, które teraz działają: lokalne = agenty na hostach, które zgłosiły się w ostatniej godzinie;
 * zdalne = agenty relay i sondy, które odezwały się w ostatnich 10 minutach.
 */
function portal_metrics_agents(): array
{
    $one = function (string $sql): ?int {
        try {
            return (int) db()->query($sql)->fetchColumn();
        } catch (Throwable) {
            return null;
        }
    };
    $local = $one('SELECT COUNT(*) FROM agent_hosts WHERE scan_target_id IS NULL AND last_seen_at >= NOW() - INTERVAL 1 HOUR');
    $relays = $one('SELECT COUNT(*) FROM relay_agents WHERE GREATEST(COALESCE(last_seen_at, 0), COALESCE(last_pull_at, 0)) >= NOW() - INTERVAL 10 MINUTE');
    $probes = $one('SELECT COUNT(*) FROM scan_probes WHERE relay_agent_id IS NULL AND last_seen_at >= NOW() - INTERVAL 10 MINUTE');
    return ['agents_local' => $local, 'agents_remote' => $relays === null && $probes === null ? null : (int) $relays + (int) $probes];
}

/** Liczniki CPU z /proc/stat: [czas bezczynny, czas razem] albo null. */
function portal_metrics_cpu_counters(): ?array
{
    $line = @file('/proc/stat', FILE_IGNORE_NEW_LINES)[0] ?? '';
    if (!str_starts_with($line, 'cpu ')) {
        return null;
    }
    $v = array_map('floatval', preg_split('/\s+/', trim(substr($line, 4))));
    $idle = ($v[3] ?? 0) + ($v[4] ?? 0);           // idle + iowait
    return [$idle, array_sum(array_slice($v, 0, 8))]; // bez guest (już wliczone w user)
}

/** Bajty odebrane / wysłane przez interfejsy portalu (bez lo, docker, veth, mostków). */
function portal_metrics_net_counters(): ?array
{
    $lines = @file('/proc/net/dev', FILE_IGNORE_NEW_LINES);
    if (!$lines) {
        return null;
    }
    $rx = $tx = 0.0;
    foreach (array_slice($lines, 2) as $line) {
        [$name, $rest] = array_pad(explode(':', $line, 2), 2, '');
        $name = trim($name);
        if ($name === '' || preg_match('/^(lo|docker|br-|veth|virbr|tunl|gre|ip6|sit|cni|flannel|cali)/', $name)) {
            continue;
        }
        $f = preg_split('/\s+/', trim($rest));
        $rx += (float) ($f[0] ?? 0);
        $tx += (float) ($f[8] ?? 0);
    }
    return [$rx, $tx];
}

/** Stan chwilowy: pamięć, dysk, load, połączenia z bazą. */
function portal_metrics_gauges(): array
{
    $out = [];
    $mem = [];
    foreach (@file('/proc/meminfo', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (preg_match('/^(MemTotal|MemAvailable):\s+(\d+)/', $line, $m)) {
            $mem[$m[1]] = (int) $m[2];
        }
    }
    if (!empty($mem['MemTotal']) && isset($mem['MemAvailable'])) {
        $used = $mem['MemTotal'] - $mem['MemAvailable'];
        $out['mem_total_mb'] = intdiv($mem['MemTotal'], 1024);
        $out['mem_used_mb'] = intdiv($used, 1024);
        $out['mem_pct'] = round($used * 100 / $mem['MemTotal'], 1);
    }
    $dir = dirname(__DIR__, 2);
    $total = @disk_total_space($dir);
    $free = @disk_free_space($dir);
    if ($total > 0 && $free !== false) {
        $out['disk_total_gb'] = round($total / 1073741824, 1);
        $out['disk_used_gb'] = round(($total - $free) / 1073741824, 1);
        $out['disk_pct'] = round(($total - $free) * 100 / $total, 1);
    }
    $load = @sys_getloadavg();
    if ($load) {
        $out['load1'] = round((float) $load[0], 2);
    }
    $cpus = 0;
    foreach (@file('/proc/cpuinfo', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $cpus += str_starts_with($line, 'processor') ? 1 : 0;
    }
    $out['cpus'] = $cpus ?: null;
    try {
        $row = db()->query("SHOW GLOBAL STATUS LIKE 'Threads_connected'")->fetch(PDO::FETCH_NUM);
        $out['db_conn'] = $row ? (int) $row[1] : null;
    } catch (Throwable) {
        $out['db_conn'] = null;
    }
    return $out + portal_metrics_agents();
}

/** Zapisuje jedną próbkę; $cpu i $net to procent CPU i kB/s policzone z różnicy liczników. */
function portal_metrics_store(?float $cpu, ?array $net): void
{
    $g = portal_metrics_gauges();
    $cols = ['ts' => date('Y-m-d H:i:00'), 'cpu_pct' => $cpu !== null ? round($cpu, 1) : null,
        'net_rx_kbps' => $net ? round($net[0], 1) : null, 'net_tx_kbps' => $net ? round($net[1], 1) : null] + $g;
    $names = array_keys($cols);
    db()->prepare('REPLACE INTO portal_metrics (' . implode(', ', $names) . ') VALUES (' . implode(', ', array_fill(0, count($names), '?')) . ')')
        ->execute(array_values($cols));
    if ((int) date('i') === 0) {
        db()->exec('DELETE FROM portal_metrics WHERE ts < NOW() - INTERVAL ' . PORTAL_METRICS_KEEP_DAYS . ' DAY');
    }
}

/**
 * Dane do wykresu na Monitorze: średnie w przedziałach (24 h → co 5 min) i ostatnia próbka.
 * Zwraca ['labels', 'cpu', 'mem', 'disk', 'rx', 'tx', 'load', 'agl' (agenty lokalne), 'agr' (zdalne) => [...], 'last' => wiersz|null].
 */
function portal_metrics_series(int $hours = 24, int $bucketMinutes = 5): array
{
    $out = ['labels' => [], 'cpu' => [], 'mem' => [], 'disk' => [], 'rx' => [], 'tx' => [], 'load' => [], 'agl' => [], 'agr' => [], 'last' => null];
    try {
        $sec = max(60, $bucketMinutes * 60);
        $stmt = db()->prepare("SELECT FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(ts) / {$sec}) * {$sec}) AS b, AVG(cpu_pct) cpu, AVG(mem_pct) mem, AVG(disk_pct) disk,
                AVG(net_rx_kbps) rx, AVG(net_tx_kbps) tx, AVG(load1) load1, MAX(agents_local) agl, MAX(agents_remote) agr
            FROM portal_metrics WHERE ts >= NOW() - INTERVAL ? HOUR GROUP BY b ORDER BY b");
        $stmt->execute([$hours]);
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $out['labels'][] = substr((string) $r['b'], 11, 5);
            foreach (['cpu', 'mem', 'disk', 'rx', 'tx'] as $k) {
                $out[$k][] = $r[$k] === null ? null : round((float) $r[$k], 1);
            }
            $out['load'][] = $r['load1'] === null ? null : round((float) $r['load1'], 2);
            $out['agl'][] = $r['agl'] === null ? null : (int) $r['agl'];
            $out['agr'][] = $r['agr'] === null ? null : (int) $r['agr'];
        }
        $out['last'] = db()->query('SELECT * FROM portal_metrics ORDER BY ts DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (Throwable) {
        // tabela jeszcze nie istnieje - pusty wykres
    }
    return $out;
}
