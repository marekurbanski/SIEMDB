<?php

/**
 * Ustawienia aplikacji i retencja historii.
 *
 * Historia (wykresy zużycia, dostępność) rośnie z każdym skanem. Tutaj ustawia się, jak długo ją trzymać:
 * wartości domyślne dla całej bazy oraz wyjątki dla projektów i tagów (np. produkcja 2 lata, tag "test" 14 dni).
 * Element objęty kilkoma wyjątkami dostaje najdłuższy z nich; wyjątek zawsze wygrywa z wartością domyślną.
 * 0 dni oznacza "bez limitu".
 */

function migrate_settings(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS app_settings (
        name VARCHAR(80) NOT NULL PRIMARY KEY,
        value TEXT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS retention_rules (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scope_type VARCHAR(20) NOT NULL,
        scope_id INT NOT NULL,
        metrics_days INT NULL,
        availability_days INT NULL,
        note VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_retention_scope (scope_type, scope_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/* ====================== Ustawienia klucz → wartość ====================== */

function settings_all(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        try {
            foreach (db()->query('SELECT name, value FROM app_settings') as $row) {
                $cache[$row['name']] = $row['value'];
            }
        } catch (Throwable $e) {
            // tabela jeszcze nie istnieje (pierwsza migracja) - wartości domyślne
        }
    }
    return $cache;
}

function setting_get(string $name, ?string $default = null): ?string
{
    return settings_all()[$name] ?? $default;
}

function setting_int(string $name, int $default): int
{
    $value = setting_get($name);
    return $value === null || !is_numeric($value) ? $default : (int) $value;
}

function setting_set(string $name, ?string $value): void
{
    db()->prepare('INSERT INTO app_settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $value]);
    settings_all(true);
}

/* ====================== Retencja: definicje ====================== */

/**
 * Rodzaje historii. 'rules' = da się ustawić wyjątek per projekt/tag (kolumna reguły),
 * 'types' = mapowanie typu elementu (nazwa tabeli) na typ zapisany w tabeli historii.
 */
function retention_kinds(): array
{
    return [
        'metrics' => [
            'label' => t('Wykresy zużycia'),
            'hint' => t('CPU, RAM, dyski, ruch na interfejsach – próbka przy każdym skanie (najwięcej danych).'),
            'setting' => 'retention_metrics_days', 'default' => 400,
            'table' => 'metric_samples', 'time' => 'sampled_at', 'rules' => 'metrics_days',
            'types' => ['virtual_machines' => 'virtual_machine', 'hypervisors' => 'hypervisor', 'network_devices' => 'network_device', 'physical_servers' => 'physical_server'],
        ],
        'availability' => [
            'label' => t('Historia dostępności'),
            'hint' => t('Wykres w polu „Stan” i zakładka „Dostępność” (okresy: działał / nie odpowiadał).'),
            'setting' => 'retention_availability_days', 'default' => 400,
            'table' => 'availability_spans', 'time' => 'last_at', 'rules' => 'availability_days',
            'types' => null,
        ],
        'action_log' => [
            'label' => t('Dziennik akcji'),
            'hint' => t('Kto i kiedy użył przycisków zasilania (restart, wyłączenie, włączenie).'),
            'setting' => 'retention_action_log_days', 'default' => 730,
            'table' => 'action_log', 'time' => 'created_at', 'rules' => null, 'types' => null,
        ],
    ];
}

function retention_days(string $kind): int
{
    $def = retention_kinds()[$kind];
    return max(0, setting_int($def['setting'], $def['default']));
}

function retention_rules(): array
{
    try {
        return db()->query('SELECT * FROM retention_rules ORDER BY scope_type, id')->fetchAll();
    } catch (Throwable $e) {
        return [];
    }
}

function retention_scope_label(string $scopeType, int $scopeId): ?string
{
    $name = row_label($scopeId, $scopeType === 'project' ? 'projects' : 'tags', 'name', false);
    return $name !== '' ? $name : null;
}

function retention_days_label(?int $days): string
{
    if ($days === null) {
        return t('domyślnie');
    }
    if ($days === 0) {
        return t('bez limitu');
    }
    if ($days % 365 === 0) {
        $years = intdiv($days, 365);
        return $years === 1 ? t('1 rok') : ($years < 5 ? $years . ' ' . t('lata') : $years . ' ' . t('lat'));
    }
    return $days . ' ' . t('dni');
}

/**
 * Wyjątki rozpisane na elementy dla jednego rodzaju historii: [typ elementu => [id => dni]].
 * Kilka reguł na jednym elemencie → najdłuższy okres (0 = bez limitu wygrywa ze wszystkim).
 */
function retention_overrides(string $kind): array
{
    $column = retention_kinds()[$kind]['rules'] ?? null;
    if ($column === null) {
        return [];
    }
    $out = [];
    foreach (retention_rules() as $rule) {
        if ($rule[$column] === null) {
            continue;
        }
        $days = max(0, (int) $rule[$column]);
        foreach (permission_scope_for($rule['scope_type'] === 'project' ? 'project' : 'tag', (int) $rule['scope_id']) as $type => $ids) {
            foreach ($ids as $id => $_true) {
                $current = $out[$type][$id] ?? null;
                if ($current === null) {
                    $out[$type][$id] = $days;
                } elseif ($current !== 0) {
                    $out[$type][$id] = $days === 0 ? 0 : max($current, $days);
                }
            }
        }
    }
    return $out;
}

/** Liczba elementów objętych regułą (do podglądu na liście wyjątków). */
function retention_rule_size(array $rule): int
{
    $count = 0;
    foreach (permission_scope_for($rule['scope_type'] === 'project' ? 'project' : 'tag', (int) $rule['scope_id']) as $type => $ids) {
        if (!in_array($type, ['projects', 'tags'], true)) {
            $count += count($ids);
        }
    }
    return $count;
}

/* ====================== Retencja: porządkowanie ====================== */

function retention_delete(PDO $pdo, string $sql, array $params): int
{
    // Porcjami, żeby jedno duże kasowanie nie blokowało zapisów ze skanów.
    $total = 0;
    $stmt = $pdo->prepare($sql . ' LIMIT 20000');
    for ($i = 0; $i < 100; $i++) {
        $stmt->execute($params);
        $total += $stmt->rowCount();
        if ($stmt->rowCount() < 20000) {
            break;
        }
    }
    return $total;
}

/** Usuwa przeterminowaną historię jednego rodzaju. Zwraca liczbę usuniętych wierszy. */
function retention_prune_kind(PDO $pdo, string $kind): int
{
    $def = retention_kinds()[$kind];
    $table = $def['table'];
    $time = $def['time'];
    $default = retention_days($kind);
    $deleted = 0;

    // Wyjątki: typ zapisany w tabeli historii => [dni => [id, ...]]
    $groups = [];
    $covered = [];
    foreach (retention_overrides($kind) as $type => $ids) {
        $stored = $def['types'] === null ? $type : ($def['types'][$type] ?? null);
        if ($stored === null) {
            continue;
        }
        foreach ($ids as $id => $days) {
            $groups[$stored][$days][] = (int) $id;
            $covered[$stored][] = (int) $id;
        }
    }
    foreach ($groups as $stored => $byDays) {
        foreach ($byDays as $days => $ids) {
            if ((int) $days === 0) {
                continue;   // bez limitu
            }
            foreach (array_chunk($ids, 500) as $chunk) {
                $deleted += retention_delete($pdo, "DELETE FROM {$table} WHERE entity_type = ? AND entity_id IN (" . implode(',', $chunk) . ") AND {$time} < NOW() - INTERVAL " . (int) $days . ' DAY', [$stored]);
            }
        }
    }
    if ($default > 0) {
        $cutoff = "{$time} < NOW() - INTERVAL {$default} DAY";
        foreach ($covered as $stored => $ids) {
            $deleted += retention_delete($pdo, "DELETE FROM {$table} WHERE entity_type = ? AND entity_id NOT IN (" . implode(',', array_unique($ids)) . ") AND {$cutoff}", [$stored]);
        }
        if ($covered) {
            $marks = implode(',', array_fill(0, count($covered), '?'));
            $deleted += retention_delete($pdo, "DELETE FROM {$table} WHERE entity_type NOT IN ({$marks}) AND {$cutoff}", array_keys($covered));
        } else {
            $deleted += retention_delete($pdo, "DELETE FROM {$table} WHERE {$cutoff}", []);
        }
    }
    return $deleted;
}

/**
 * Przerzedzanie wykresów zużycia: po zadanej liczbie dni zostaje jedna próbka na godzinę (pierwsza w danej godzinie).
 * Każde uruchomienie obrabia tylko nowy odcinek czasu (znacznik w ustawieniach), więc jest tanie.
 */
function retention_thin_metrics(PDO $pdo): int
{
    $after = max(0, setting_int('metrics_thin_after_days', 0));
    if ($after === 0) {
        return 0;
    }
    $until = (string) $pdo->query('SELECT DATE_FORMAT(NOW() - INTERVAL ' . $after . " DAY, '%Y-%m-%d %H:00:00')")->fetchColumn();
    $from = setting_get('metrics_thinned_until') ?: '2000-01-01 00:00:00';
    if ($from >= $until) {
        return 0;
    }
    $stmt = $pdo->prepare("DELETE m FROM metric_samples m
        JOIN (SELECT entity_type, entity_id, metric, DATE_FORMAT(sampled_at, '%Y%m%d%H') AS bucket, MIN(id) AS keep_id
              FROM metric_samples WHERE sampled_at >= ? AND sampled_at < ?
              GROUP BY entity_type, entity_id, metric, bucket HAVING COUNT(*) > 1) k
          ON k.entity_type = m.entity_type AND k.entity_id = m.entity_id AND k.metric = m.metric
        WHERE m.sampled_at >= ? AND m.sampled_at < ? AND DATE_FORMAT(m.sampled_at, '%Y%m%d%H') = k.bucket AND m.id <> k.keep_id");
    $stmt->execute([$from, $until, $from, $until]);
    setting_set('metrics_thinned_until', $until);
    return $stmt->rowCount();
}

/** Pełne porządkowanie. Zwraca opis wyniku; zapisuje czas i wynik ostatniego uruchomienia. */
function retention_run(string $trigger = 'ręcznie'): array
{
    $pdo = db();
    $result = ['at' => date('Y-m-d H:i:s'), 'trigger' => $trigger, 'deleted' => [], 'thinned' => 0, 'orphans' => 0, 'error' => null];
    try {
        foreach (array_keys(retention_kinds()) as $kind) {
            $result['deleted'][$kind] = retention_prune_kind($pdo, $kind);
        }
        $result['thinned'] = retention_thin_metrics($pdo);
        $result['logs'] = logs_purge() + alerts_purge();
        $result['orphans'] = function_exists('cleanup_orphans') ? array_sum(cleanup_orphans($pdo)) : 0;
    } catch (Throwable $e) {
        $result['error'] = $e->getMessage();
    }
    setting_set('retention_last_run', json_encode($result, JSON_UNESCAPED_UNICODE));
    return $result;
}

/** Wołane z harmonogramu skanów: porządkowanie najwyżej raz na dobę. */
function retention_run_if_due(): ?array
{
    $last = json_decode((string) setting_get('retention_last_run', ''), true);
    if (is_array($last) && !empty($last['at']) && strtotime((string) $last['at']) > time() - 23 * 3600) {
        return null;
    }
    return retention_run('automatycznie');
}

function retention_result_text(array $result): string
{
    if (!empty($result['error'])) {
        return t('błąd') . ': ' . $result['error'];
    }
    $parts = [];
    foreach (retention_kinds() as $kind => $def) {
        $parts[] = mb_strtolower($def['label']) . ': ' . (int) ($result['deleted'][$kind] ?? 0);
    }
    return t('usunięte wiersze – {parts}; przerzedzone próbki: {n}; osierocone wpisy po usuniętych elementach', ['parts' => implode(', ', $parts), 'n' => (int) ($result['thinned'] ?? 0)]) . ': ' . (int) ($result['orphans'] ?? 0);
}

/** Zajętość tabel z historią: wiersze, rozmiar, najstarszy wpis, przyrost z ostatniej doby. */
function retention_stats(): array
{
    $pdo = db();
    $sizes = [];
    foreach ($pdo->query('SELECT table_name AS t, data_length + index_length AS bytes FROM information_schema.tables WHERE table_schema = DATABASE()') as $row) {
        $sizes[$row['t']] = (int) $row['bytes'];
    }
    $out = ['tables' => [], 'total' => array_sum($sizes)];
    foreach (retention_kinds() as $kind => $def) {
        try {
            $row = $pdo->query("SELECT COUNT(*) AS n, MIN({$def['time']}) AS oldest, SUM({$def['time']} >= NOW() - INTERVAL 1 DAY) AS last_day FROM {$def['table']}")->fetch();
        } catch (Throwable $e) {
            continue;
        }
        $rows = (int) $row['n'];
        $bytes = $sizes[$def['table']] ?? 0;
        $perDay = (int) $row['last_day'];
        $days = retention_days($kind);
        $out['tables'][$kind] = [
            'label' => $def['label'], 'rows' => $rows, 'bytes' => $bytes, 'oldest' => $row['oldest'], 'per_day' => $perDay,
            // Szacunek docelowego rozmiaru przy obecnym tempie i domyślnym okresie (bez wyjątków i przerzedzania).
            'projected' => $rows > 0 && $perDay > 0 && $days > 0 ? (int) round($bytes / $rows * $perDay * $days) : null,
        ];
    }
    return $out;
}
