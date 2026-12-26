<?php

/**
 * Menu "Podatności": wszystkie podatności ze wszystkich urządzeń w jednym miejscu, w podziale na
 * nieobsłużone i obsłużone, z hurtową zmianą statusu i zadaniem naprawczym. Ocena: cve.php.
 */

const VULNS_VIEWS = ['open', 'handled'];

/** Wiersz = podatność w składniku (produkt i wersja) z listą urządzeń; osobno dla każdego z dwóch widoków. */
function vulns_rows(string $view, array $filters = []): array
{
    $reports = [];
    $rows = [];
    $add = function (string $cve, string $component, string $key, array $device, ?array $review, ?array $progress, array $data) use (&$rows, $view, $filters): void {
        if (($view === 'handled') !== ($review !== null)) {
            return;
        }
        if (($filters['device'] ?? '') !== '' && $filters['device'] !== $key) {
            return;
        }
        $hash = substr(md5($cve . '|' . $component), 0, 16);
        $rows[$hash] ??= ['hash' => $hash, 'cve_id' => $cve, 'component' => $component, 'devices' => [], 'uncertain' => false] + $data;
        $rows[$hash]['devices'][$key] = ['device' => $device, 'review' => $review, 'progress' => $progress];
        if ($data['level'] === 'alert') {
            $rows[$hash]['level'] = 'alert';
        }
        $rows[$hash]['uncertain'] = $rows[$hash]['uncertain'] || !empty($data['unsure']);
    };
    foreach (versions_devices() as $key => $device) {
        $type = $device['type'];
        if (($filters['type'] ?? '') !== '' && $filters['type'] !== $type) {
            continue;
        }
        $reports[$type] ??= cve_reports($type);
        $report = $reports[$type][$device['id']] ?? null;
        if ($report === null) {
            continue;
        }
        foreach ($report['components'] as $component) {
            foreach ($component['hits'] as $hit) {
                $add((string) $hit['cve_id'], (string) $component['label'], $key, $device, $hit['review'], $hit['progress'] ?? null, [
                    'level' => $hit['level'], 'severity' => $hit['severity'], 'score' => $hit['score'], 'kev' => $hit['kev'],
                    'fix' => (string) $hit['fix'], 'unsure' => $hit['certainty'] !== 'confirmed',
                ]);
            }
        }
        // System bez wsparcia producenta: osobna pozycja na liście.
        $eol = $report['eol'] ?? null;
        if ($eol && $eol['state'] === 'ended') {
            $add('EOL', (string) $eol['label'], $key, $device, $eol['review'], $eol['progress'] ?? null, [
                'level' => 'warning', 'severity' => null, 'score' => null, 'kev' => false, 'fix' => (string) $eol['advice'], 'unsure' => false,
            ]);
        }
    }
    $severity = (string) ($filters['severity'] ?? '');
    $search = mb_strtolower(trim((string) ($filters['q'] ?? '')));
    $rows = array_filter($rows, function (array $row) use ($severity, $search, $filters): bool {
        if ($severity !== '' && ($severity === 'alert' ? $row['level'] !== 'alert' : (string) $row['severity'] !== $severity)) {
            return false;
        }
        if (!empty($filters['kev']) && !$row['kev']) {
            return false;
        }
        $names = array_map(fn ($item) => ($item['device']['alias'] ?? '') . ' ' . $item['device']['name'], $row['devices']);
        return $search === '' || str_contains(mb_strtolower($row['cve_id'] . ' ' . $row['component'] . ' ' . implode(' ', $names)), $search);
    });
    uasort($rows, fn ($a, $b) => [$a['level'] === 'alert' ? 0 : 1, (int) !$a['kev'], -(float) $a['score'], $b['cve_id']] <=> [$b['level'] === 'alert' ? 0 : 1, (int) !$b['kev'], -(float) $b['score'], $a['cve_id']]);
    return $rows;
}

/** Liczba groźnych, nieobsłużonych pozycji do ikony w nagłówku; liczona najwyżej raz na 5 minut dla osoby. */
function vulns_badge(): int
{
    $key = 'vulns_badge_' . (int) (current_user()['id'] ?? 0);
    [$count, $at] = array_map('intval', explode(':', (string) setting_get($key, '0:0')) + [1 => 0]);
    if ($at < time() - 300) {
        $count = count(array_filter(vulns_rows('open'), fn ($row) => $row['level'] === 'alert'));
        setting_set($key, $count . ':' . time());
    }
    return $count;
}

function vulns_badge_reset(): void
{
    setting_set('vulns_badge_' . (int) (current_user()['id'] ?? 0), '0:0');
}

/**
 * Zmiana statusu zaznaczonych pozycji ('' = z powrotem do nieobsłużonych). Obejmuje urządzenia, które osoba może edytować.
 * @return array{changed:int,skipped:int}
 */
function vulns_set_state(array $rows, string $state, string $note, string $who): array
{
    $changed = 0;
    $skipped = 0;
    foreach ($rows as $row) {
        foreach ($row['devices'] as $item) {
            $device = $item['device'];
            $global = !empty($item['review']['global']) || !empty($item['progress']['global']);
            $allowed = user_can('edit', $device['type'], (int) $device['id'])
                && !($row['cve_id'] === 'EOL' && !in_array($state, ['', 'in_progress', 'mitigated', 'accepted'], true))
                && !($state === '' && $global && !user_has('manage_inventory'));
            if (!$allowed) {
                $skipped++;
                continue;
            }
            if ($state === '' && $global) {
                db()->prepare("DELETE FROM cve_reviews WHERE entity_type = '*' AND cve_id = ?")->execute([$row['cve_id']]);
            }
            cve_review_save($device['type'], (int) $device['id'], $row['cve_id'], $state, $note, $who);
            $changed++;
        }
    }
    vulns_badge_reset();
    return ['changed' => $changed, 'skipped' => $skipped];
}

/** Jedno zadanie naprawcze dla zaznaczonych pozycji, powiązane z ich urządzeniami. Zwraca numer zadania. */
function vulns_create_task(array $rows, array $post): int
{
    if (!user_is_admin_role() && !user_can('create', 'tasks', 0)) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    $projectId = (int) ($post['project_id'] ?? 0);
    $title = mb_substr(trim((string) ($post['title'] ?? '')), 0, 255);
    if (!$projectId || $title === '' || !user_can('view', 'projects', $projectId)) {
        throw new RuntimeException(t('Podaj projekt i tytuł zadania.'));
    }
    $lines = [];
    $links = [];
    foreach ($rows as $row) {
        $names = [];
        foreach ($row['devices'] as $item) {
            $device = $item['device'];
            $names[] = $device['alias'] ?? $device['name'];
            $links[$device['type'] . ':' . $device['id']] = [$device['type'], (int) $device['id']];
        }
        $lines[] = ($row['cve_id'] === 'EOL' ? t('System bez wsparcia producenta') : $row['cve_id']) . ' – ' . td($row['component']) . ': ' . implode(', ', $names)
            . ($row['fix'] !== '' ? ' (' . td($row['fix']) . ')' : '');
    }
    $due = (string) ($post['due_date'] ?? '');
    $start = date('Y-m-d');
    $body = array_filter(['project_id' => $projectId, 'title' => $title, 'description' => mb_substr(implode("\n", $lines), 0, 20000), 'status' => 'planned', 'priority' => 'high',
        'start_date' => $start, 'end_date' => preg_match('/^\d{4}-\d{2}-\d{2}$/', $due) ? max($due, $start) : null], fn ($v) => $v !== null);
    $def = api_types()['tasks'] ?? null;
    if (!$def) {
        throw new RuntimeException(t('Nie udało się zapisać.'));
    }
    [, $payload] = api_write('tasks', $def, null, $body, ['id' => 0, 'name' => (string) (current_user()['name'] ?? ''), 'source' => 'manual'], '');
    $taskId = (int) ($payload['id'] ?? $payload['item']['id'] ?? 0);
    if (!$taskId) {
        throw new RuntimeException(t('Nie udało się zapisać.'));
    }
    db()->prepare("INSERT IGNORE INTO task_assignees (task_id, person_type, person_id) SELECT ?, 'user', id FROM users WHERE id = ? AND active = 1")->execute([$taskId, (int) ($post['assignee'] ?? 0)]);
    $insert = db()->prepare('INSERT IGNORE INTO task_links (task_id, entity_type, entity_id) VALUES (?, ?, ?)');
    foreach ($links as [$type, $id]) {
        if (isset(task_device_types()[$type])) {
            $insert->execute([$taskId, $type, $id]);
        }
    }
    return $taskId;
}
