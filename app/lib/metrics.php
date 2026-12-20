<?php

/**
 * Historia metryk: każdy skan dopisuje próbki (CPU, RAM, dyski, datastore'y...),
 * z których rysowane są wykresy w widokach wirtualizatora, VM i serwera.
 */

/** Zapisuje próbki: ['cpu_percent' => 12, 'mem_percent' => 80, ...] (null i '' są pomijane). */
function metric_record(PDO $pdo, string $entityType, int $entityId, array $values, ?string $at = null): int
{
    if ($entityId <= 0) {
        return 0;
    }
    $at = $at ?: vlan_db_now($pdo);
    $rows = [];
    $params = [];
    foreach ($values as $metric => $value) {
        if ($value === null || $value === '' || !is_numeric($value)) {
            continue;
        }
        $rows[] = '(?, ?, ?, ?, ?)';
        array_push($params, $entityType, $entityId, mb_substr((string) $metric, 0, 120), (float) $value, $at);
    }
    if (!$rows) {
        return 0;
    }
    $pdo->prepare('INSERT INTO metric_samples (entity_type, entity_id, metric, value, sampled_at) VALUES ' . implode(', ', $rows))->execute($params);

    // Stare próbki usuwa porządkowanie z modułu Ustawienia (retention_run), z okresami per projekt / tag.
    return count($rows);
}

function metric_ranges(): array
{
    return ['24h' => [t('24 godz.'), 'INTERVAL 1 DAY'], '7d' => [t('7 dni'), 'INTERVAL 7 DAY'], '30d' => [t('30 dni'), 'INTERVAL 30 DAY'], '1y' => [t('rok'), 'INTERVAL 365 DAY']];
}

function metric_current_range(): string
{
    $range = (string) ($_GET['range'] ?? '7d');
    return isset(metric_ranges()[$range]) ? $range : '7d';
}

/** Zwraca serie: [metric => [[timestamp_ms, value], ...]] dla podanych metryk (albo prefiksu "nazwa:*"). */
function metric_series(string $entityType, int $entityId, array $metrics, ?string $range = null): array
{
    $range = $range ?: metric_current_range();
    $interval = metric_ranges()[$range][1];
    $exact = [];
    $prefixes = [];
    foreach ($metrics as $metric) {
        if (str_ends_with($metric, '*')) {
            $prefixes[] = substr($metric, 0, -1);
        } else {
            $exact[] = $metric;
        }
    }
    $where = [];
    $params = [$entityType, $entityId];
    if ($exact) {
        $where[] = 'metric IN (' . implode(',', array_fill(0, count($exact), '?')) . ')';
        array_push($params, ...$exact);
    }
    foreach ($prefixes as $prefix) {
        $where[] = 'metric LIKE ?';
        $params[] = addcslashes($prefix, '%_\\') . '%';
    }
    if (!$where) {
        return [];
    }
    $stmt = db()->prepare("SELECT metric, value, UNIX_TIMESTAMP(sampled_at) AS ts FROM metric_samples WHERE entity_type = ? AND entity_id = ? AND (" . implode(' OR ', $where) . ") AND sampled_at >= NOW() - {$interval} ORDER BY sampled_at");
    $stmt->execute($params);
    $series = [];
    foreach ($stmt as $row) {
        $series[$row['metric']][] = [((int) $row['ts']) * 1000, round((float) $row['value'], 2)];
    }
    return $series;
}

function metric_sample_count(string $entityType, int $entityId): int
{
    $stmt = db()->prepare('SELECT COUNT(DISTINCT sampled_at) FROM metric_samples WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$entityType, $entityId]);
    return (int) $stmt->fetchColumn();
}
