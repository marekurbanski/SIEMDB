<?php

/**
 * Zadania projektów: temat, opis, start / stop albo bezterminowo, status i dowolnie wiele osób - każda ze swoją funkcją w zadaniu.
 * Osoby pochodzą z listy kontaktów i z użytkowników portalu. Zadanie może dotyczyć wielu urządzeń (task_links).
 * Wykres Gantta (strona "gantt" i karta projektu): dane z task_gantt_data(), rysowanie w public/assets/gantt.js.
 */

function migrate_tasks(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS tasks (
        id INT AUTO_INCREMENT PRIMARY KEY,
        project_id INT NOT NULL,
        title VARCHAR(190) NOT NULL,
        description TEXT NULL,
        status ENUM('idea', 'planned', 'in_progress', 'done') NOT NULL DEFAULT 'planned',
        priority ENUM('low', 'normal', 'high') NOT NULL DEFAULT 'normal',
        start_date DATE NULL,
        end_date DATE NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_tasks_project (project_id),
        KEY idx_tasks_status (status, end_date)
    ) {$charset}");
    // Godziny (co pół godziny) są opcjonalne: bez nich zadanie trwa od początku pierwszego do końca ostatniego dnia.
    project_add_column($pdo, 'tasks', 'start_time', 'CHAR(5) NULL AFTER start_date');
    project_add_column($pdo, 'tasks', 'end_time', 'CHAR(5) NULL AFTER end_date');
    if (!project_column_exists($pdo, 'tasks', 'progress')) {
        project_add_column($pdo, 'tasks', 'progress', 'TINYINT UNSIGNED NULL DEFAULT 0 AFTER priority');
        $pdo->exec("UPDATE tasks SET progress = 100, updated_at = updated_at WHERE status = 'done'");
    }
    // Puste = 0% (hurtowe „wyczyść pole” i API wpisują NULL).
    $nullable = $pdo->query("SELECT IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tasks' AND COLUMN_NAME = 'progress'")->fetchColumn();
    if ($nullable === 'NO') {
        $pdo->exec('ALTER TABLE tasks MODIFY COLUMN progress TINYINT UNSIGNED NULL DEFAULT 0');
    }
    if (!project_column_exists($pdo, 'tasks', 'sort_order')) {
        project_add_column($pdo, 'tasks', 'sort_order', 'INT NOT NULL DEFAULT 0 AFTER progress');
        task_order_normalize($pdo);
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS task_assignees (
        id INT AUTO_INCREMENT PRIMARY KEY,
        task_id INT NOT NULL,
        person_type ENUM('contact', 'user') NOT NULL,
        person_id INT NOT NULL,
        function_id INT NULL,
        UNIQUE KEY uq_task_assignees (task_id, person_type, person_id),
        KEY idx_task_assignees_person (person_type, person_id),
        KEY idx_task_assignees_function (function_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS task_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        task_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        UNIQUE KEY uq_task_links (task_id, entity_type, entity_id),
        KEY idx_task_links_entity (entity_type, entity_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS task_dependencies (
        id INT AUTO_INCREMENT PRIMARY KEY,
        task_id INT NOT NULL,
        parent_id INT NOT NULL,
        UNIQUE KEY uq_task_dependencies (task_id, parent_id),
        KEY idx_task_dependencies_parent (parent_id)
    ) {$charset}");
}

/** Kolejność w projekcie: 1, 2, 3… Zadania bez numeru (0 = nowe albo przeniesione z innego projektu) trafiają na koniec. */
function task_order_normalize(PDO $pdo): void
{
    $update = null;
    $project = null;
    $position = 0;
    $rows = $pdo->query('SELECT id, project_id, sort_order FROM tasks ORDER BY project_id, sort_order = 0, sort_order, COALESCE(start_date, end_date) IS NULL, COALESCE(start_date, end_date), id')->fetchAll();
    foreach ($rows as $row) {
        $position = $project === (int) $row['project_id'] ? $position + 1 : 1;
        $project = (int) $row['project_id'];
        if ((int) $row['sort_order'] !== $position) {
            $update ??= $pdo->prepare('UPDATE tasks SET sort_order = ?, updated_at = updated_at WHERE id = ?');
            $update->execute([$position, (int) $row['id']]);
        }
    }
}

/** Godziny do wyboru: 00:00, 00:30 … 23:30. */
function task_times(): array
{
    $out = [];
    for ($i = 0; $i < 48; $i++) {
        $time = sprintf('%02d:%02d', intdiv($i, 2), $i % 2 * 30);
        $out[$time] = $time;
    }
    return $out;
}

/** Procent wykonania do wyboru: co 10. */
function task_progress_steps(): array
{
    $out = [];
    for ($i = 0; $i <= 100; $i += 10) {
        $out[$i] = $i . '%';
    }
    return $out;
}

/** Chwila startu i końca do porównań ("Y-m-d H:i"); koniec bez godziny = koniec dnia. */
function task_start_at(array $task): ?string
{
    return empty($task['start_date']) ? null : $task['start_date'] . ' ' . (($task['start_time'] ?? '') ?: '00:00');
}

function task_end_at(array $task): ?string
{
    return empty($task['end_date']) ? null : $task['end_date'] . ' ' . (($task['end_time'] ?? '') ?: '24:00');
}

/** Data z godziną, jeśli jest podana; $which = start | end. */
function task_when(array $task, string $which): string
{
    return trim(($task[$which . '_date'] ?? '') . ' ' . (empty($task[$which . '_date']) ? '' : ($task[$which . '_time'] ?? '')));
}

function task_progress_html(array $task): string
{
    $value = $task['status'] === 'done' ? 100 : (int) $task['progress'];
    return '<div class="d-flex align-items-center text-nowrap"><div class="progress progress-xs mr-2" style="width:60px"><div class="progress-bar" style="width:' . $value . '%"></div></div>' . $value . '%</div>';
}

function task_statuses(): array
{
    return ['idea' => 'Pomysł', 'planned' => 'Zaplanowane', 'in_progress' => 'W trakcie', 'done' => 'Zakończone'];
}

function task_status_badge(?string $status): string
{
    $colors = ['idea' => 'secondary', 'planned' => 'info', 'in_progress' => 'primary', 'done' => 'success'];
    return isset($colors[$status]) ? badge(task_statuses()[$status], $colors[$status]) : '';
}

/** Osoby zadań: [idZadania => [[person_type, person_id, name, email, function_id, function], ...]]; wczytane raz dla całej listy. */
function task_people_map(bool $refresh = false): array
{
    static $map = null;
    if ($map !== null && !$refresh) {
        return $map;
    }
    $map = [];
    $sql = "SELECT a.*, COALESCE(c.name, u.name) AS person_name, COALESCE(c.email, u.email) AS person_email
        FROM task_assignees a
        LEFT JOIN contacts c ON a.person_type = 'contact' AND c.id = a.person_id
        LEFT JOIN users u ON a.person_type = 'user' AND u.id = a.person_id
        WHERE c.id IS NOT NULL OR u.id IS NOT NULL
        ORDER BY person_name";
    foreach (db()->query($sql) as $row) {
        $map[(int) $row['task_id']][] = [
            'person_type' => $row['person_type'], 'person_id' => (int) $row['person_id'], 'name' => (string) $row['person_name'], 'email' => trim((string) $row['person_email']),
            'function_id' => (int) $row['function_id'] ?: null, 'function' => job_functions()[(int) $row['function_id']] ?? '',
        ];
    }
    return $map;
}

/** Osoby przypisane do zadań projektu (do listy uczestników). */
function task_people_for_project(int $projectId): array
{
    $out = [];
    foreach (permission_ids(db(), 'SELECT id FROM tasks WHERE project_id = ?', [$projectId]) as $taskId) {
        foreach (task_people_map()[$taskId] ?? [] as $person) {
            $out[] = ['name' => $person['name'], 'email' => $person['email'], 'function_id' => $person['function_id'], 'task_id' => $taskId];
        }
    }
    return $out;
}

function task_people_html(int $taskId): string
{
    $html = '';
    foreach (task_people_map()[$taskId] ?? [] as $person) {
        $name = $person['person_type'] === 'contact' ? entity_link('contacts', $person['person_id'], $person['name']) : e($person['name']);
        $html .= '<div>' . $name . ($person['function'] !== '' ? ' <span class="text-muted small">' . e($person['function']) . '</span>' : '') . '</div>';
    }
    return $html !== '' ? $html : '<span class="text-muted">–</span>';
}

/* ---------- Urządzenia zadania ---------- */

/** Typy elementów, których może dotyczyć zadanie. */
function task_device_types(): array
{
    return array_intersect_key(project_element_types(), array_flip(['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines', 'applications', 'sim_cards', 'racks']));
}

/** Urządzenia zadań: [idZadania => [["type", id], ...]]; wczytane raz dla całej listy. */
function task_devices_map(): array
{
    static $map = null;
    if ($map === null) {
        $map = [];
        foreach (db()->query('SELECT task_id, entity_type, entity_id FROM task_links ORDER BY entity_type, entity_id') as $row) {
            if (isset(task_device_types()[$row['entity_type']])) {
                $map[(int) $row['task_id']][] = [(string) $row['entity_type'], (int) $row['entity_id']];
            }
        }
    }
    return $map;
}

/** Urządzenia zadania, które widzi bieżący użytkownik. */
function task_devices(int $taskId): array
{
    return array_values(array_filter(task_devices_map()[$taskId] ?? [], fn ($device) => user_can('view', $device[0], $device[1])));
}

function task_device_name(string $type, int $id): string
{
    static $names = [];
    return $names[$type . ':' . $id] ??= row_label($id, $type, sysmon_all_types()[$type][0]);
}

function task_devices_html(int $taskId): string
{
    $html = implode('', array_map(fn ($device) => '<div>' . entity_link($device[0], $device[1]) . '</div>', task_devices($taskId)));
    return $html !== '' ? $html : '<span class="text-muted">–</span>';
}

/** Grupy wyboru: urządzenia sieciowe rozdzielone na routery, switche i firewalle. [etykieta => [wartość "typ:id" => nazwa]] */
function task_device_groups(): array
{
    $kinds = db()->query('SELECT id, type FROM network_devices')->fetchAll(PDO::FETCH_KEY_PAIR);
    $labels = ['router' => 'Routery', 'switch' => 'Switche', 'firewall' => 'Firewalle'];
    $groups = array_fill_keys(array_values($labels), []);
    foreach (task_device_types() as $type => $label) {
        foreach (option_rows($type, sysmon_all_types()[$type][0]) as $row) {
            if (user_can('view', $type, (int) $row['id'])) {
                $group = $type === 'network_devices' ? ($labels[$kinds[$row['id']] ?? ''] ?? 'Inne urządzenia sieciowe') : $label;
                $groups[$group][$type . ':' . (int) $row['id']] = (string) $row['label'];
            }
        }
    }
    return array_filter($groups);
}

function render_task_devices_field(int $id): string
{
    $selected = $_SERVER['REQUEST_METHOD'] === 'POST'
        ? array_map('strval', (array) ($_POST['devices'] ?? []))
        : ($id ? array_map(fn ($device) => $device[0] . ':' . $device[1], task_devices($id)) : array_filter([(string) ($_GET['element'] ?? '')]));
    $types = $options = '';
    foreach (task_device_groups() as $group => $rows) {
        $types .= '<option value="' . e($group) . '">' . e($group) . ' (' . count($rows) . ')</option>';
        $options .= '<optgroup label="' . e($group) . '">';
        foreach ($rows as $value => $name) {
            $options .= '<option value="' . e($value) . '"' . (in_array($value, $selected, true) ? ' selected' : '') . '>' . e($name) . '</option>';
        }
        $options .= '</optgroup>';
    }
    return '<div class="form-row"><div class="col-md-4 form-group"><label for="task-device-type">Typ urządzenia</label>'
        . '<select class="form-control" id="task-device-type"><option value="">- wszystkie typy -</option>' . $types . '</select></div>'
        . '<div class="col-md-8 form-group"><label for="task-devices">Urządzenia, których dotyczy zadanie</label>'
        . '<select class="form-control js-picker" id="task-devices" name="devices[]" multiple data-filter="#task-device-type" data-placeholder="Wybierz albo wpisz nazwę…">' . $options . '</select></div></div>';
}

/** Zadania dotyczące urządzenia (tylko z projektów, które widzi użytkownik). */
/** Serwer fizyczny i wirtualizator na nim to ta sama maszyna pod dwoma wpisami. Zwraca drugi wpis: [typ, [id, ...]]. */
function machine_other_entry(string $type, int $id): array
{
    $sql = [
        'hypervisors' => ['physical_servers', 'SELECT physical_server_id FROM hypervisors WHERE id = ?'],
        'physical_servers' => ['hypervisors', 'SELECT id FROM hypervisors WHERE physical_server_id = ?'],
    ][$type] ?? null;
    return $sql ? [$sql[0], permission_ids(db(), $sql[1], [$id])] : ['', []];
}

/** Zadania elementu; dla serwera i wirtualizatora na nim także te przypisane do drugiego z tych wpisów. */
function tasks_for_element(string $type, int $id): array
{
    [$otherType, $otherIds] = machine_other_entry($type, $id);
    $or = $otherIds ? ' OR (l.entity_type = ? AND l.entity_id IN (' . implode(',', array_fill(0, count($otherIds), '?')) . '))' : '';
    $stmt = db()->prepare("SELECT t.* FROM tasks t WHERE t.id IN (SELECT l.task_id FROM task_links l WHERE (l.entity_type = ? AND l.entity_id = ?){$or}) ORDER BY FIELD(t.status, 'in_progress', 'planned', 'idea', 'done'), t.end_date IS NULL, t.end_date, t.id DESC");
    $stmt->execute(array_merge([$type, $id], $otherIds ? [$otherType, ...$otherIds] : []));
    return array_values(array_filter($stmt->fetchAll(), fn ($task) => user_can_row('view', 'tasks', $task)));
}

/* ---------- Zależności: zadanie może mieć wiele nadrzędnych, także z innych projektów ---------- */

/** Wszystkie zależności: [idZadania => [idNadrzędnego, ...]]. */
function task_parents_map(): array
{
    static $map = null;
    if ($map === null) {
        $map = [];
        foreach (db()->query('SELECT d.task_id, d.parent_id FROM task_dependencies d JOIN tasks p ON p.id = d.parent_id ORDER BY p.start_date IS NULL, p.start_date, p.title') as $row) {
            $map[(int) $row['task_id']][] = (int) $row['parent_id'];
        }
    }
    return $map;
}

/** Zadania widoczne dla użytkownika: [id => wiersz]. */
function tasks_visible(): array
{
    static $tasks = null;
    if ($tasks === null) {
        $tasks = [];
        foreach (db()->query('SELECT t.id, t.title, t.project_id, t.status, p.name AS project_name FROM tasks t LEFT JOIN projects p ON p.id = t.project_id ORDER BY p.name, t.title, t.id') as $row) {
            if (user_can_row('view', 'tasks', $row)) {
                $tasks[(int) $row['id']] = $row;
            }
        }
    }
    return $tasks;
}

/** Nadrzędne, które widzi bieżący użytkownik. */
function task_parents(int $taskId): array
{
    return array_values(array_filter(task_parents_map()[$taskId] ?? [], fn ($id) => isset(tasks_visible()[$id])));
}

/** Zadania zależne wprost od podanego. */
function task_children(int $taskId): array
{
    return array_values(array_filter(array_keys(tasks_visible()), fn ($id) => in_array($taskId, task_parents_map()[$id] ?? [], true)));
}

/** Wszystkie zadania zależne, także pośrednio: [id => true]. Żadne z nich nie może być nadrzędnym (powstałaby pętla). */
function task_descendants(int $taskId): array
{
    $children = [];
    foreach (task_parents_map() as $id => $parents) {
        foreach ($parents as $parentId) {
            $children[$parentId][] = $id;
        }
    }
    $found = [];
    $queue = [$taskId];
    while ($queue) {
        foreach ($children[array_pop($queue)] ?? [] as $id) {
            if (!isset($found[$id])) {
                $found[$id] = true;
                $queue[] = $id;
            }
        }
    }
    return $found;
}

function task_links_html(array $ids): string
{
    return implode('', array_map(fn ($id) => '<div>' . entity_link('tasks', $id, tasks_visible()[$id]['title']) . '</div>', $ids));
}

/** Nadrzędne wybrane w formularzu: tylko istniejące i widoczne. */
function task_posted_parents(array $post): array
{
    return array_values(array_unique(array_filter(array_map('intval', (array) ($post['parents'] ?? [])), fn ($id) => isset(tasks_visible()[$id]))));
}

function task_parents_save(int $id, array $parents): void
{
    $pdo = db();
    foreach (task_parents($id) as $old) {        // nadrzędne spoza uprawnień użytkownika zostają nietknięte
        if (!in_array($old, $parents, true)) {
            $pdo->prepare('DELETE FROM task_dependencies WHERE task_id = ? AND parent_id = ?')->execute([$id, $old]);
        }
    }
    $insert = $pdo->prepare('INSERT IGNORE INTO task_dependencies (task_id, parent_id) VALUES (?, ?)');
    foreach ($parents as $parentId) {
        $insert->execute([$id, $parentId]);
    }
}

function render_task_parents_field(int $id): string
{
    $selected = $_SERVER['REQUEST_METHOD'] === 'POST' ? task_posted_parents($_POST) : ($id ? task_parents($id) : []);
    $blocked = $id ? task_descendants($id) + [$id => true] : [];
    $groups = [];
    foreach (tasks_visible() as $taskId => $task) {
        if (!isset($blocked[$taskId])) {
            $groups[(string) $task['project_name']][] = '<option value="' . $taskId . '"' . (in_array($taskId, $selected, true) ? ' selected' : '') . '>' . e($task['title']) . '</option>';
        }
    }
    $html = '<div class="form-group"><label for="task-parents">Zadania nadrzędne</label><select class="form-control js-picker" id="task-parents" name="parents[]" multiple data-placeholder="Szukaj zadania…">';
    foreach ($groups as $project => $options) {
        $html .= '<optgroup label="' . e($project) . '">' . implode('', $options) . '</optgroup>';
    }
    $html .= '</select><small class="form-text text-muted">Zadania, od których to zadanie zależy – na wykresie Gantta prowadzą od nich strzałki.</small></div>';
    $children = $id ? task_links_html(task_children($id)) : '';
    return $html . ($children !== '' ? '<div class="form-group"><label>Zadania zależne od tego</label>' . $children . '</div>' : '');
}

function task_is_late(array $task): bool
{
    return !empty($task['end_date']) && $task['status'] !== 'done' && task_end_at($task) < date('Y-m-d H:i');
}

function task_end_html(array $task): string
{
    if (empty($task['end_date'])) {
        return '<span class="text-muted">bezterminowe</span>';
    }
    return e(task_when($task, 'end')) . (task_is_late($task) ? ' ' . badge('po terminie', 'danger') : '');
}

function task_cell(string $column, mixed $value, array $row): ?string
{
    return match ($column) {
        'status' => task_status_badge((string) $value),
        'priority' => ['low' => badge('Niski', 'secondary'), 'normal' => 'Normalny', 'high' => badge('Wysoki', 'warning')][(string) $value] ?? '',
        'assignees' => task_people_html((int) $row['id']),
        'devices' => task_devices_html((int) $row['id']),
        'parents' => task_links_html(task_parents((int) $row['id'])) ?: '<span class="text-muted">–</span>',
        'progress' => task_progress_html($row),
        'start_date' => e(task_when($row, 'start')),
        'end_date' => task_end_html($row),
        default => null,
    };
}

function task_before_save(array $data, array $post, int $id): array
{
    $projectId = (int) ($data['project_id'] ?? 0);
    if ($data['title'] === null) {
        throw new RuntimeException('Wpisz temat zadania.');
    }
    $stmt = db()->prepare('SELECT 1 FROM projects WHERE id = ?');
    $stmt->execute([$projectId]);
    if (!$stmt->fetchColumn() || !user_can('edit', 'projects', $projectId)) {
        throw new RuntimeException('Wybierz projekt, który możesz edytować.');
    }
    foreach (['start_date' => 'Start', 'end_date' => 'Stop'] as $field => $label) {
        $date = $data[$field] !== null ? DateTime::createFromFormat('!Y-m-d', $data[$field]) : null;
        if ($date === false || ($date && $date->format('Y-m-d') !== $data[$field])) {
            throw new RuntimeException($label . ' zadania: nieprawidłowa data.');
        }
    }
    foreach (['start' => 'Start', 'end' => 'Stop'] as $which => $label) {
        if ($data[$which . '_time'] !== null && !isset(task_times()[$data[$which . '_time']])) {
            throw new RuntimeException($label . ' zadania: nieprawidłowa godzina.');
        }
        if ($data[$which . '_time'] !== null && $data[$which . '_date'] === null) {
            throw new RuntimeException($label . ' zadania: do godziny podaj też datę.');
        }
    }
    if ($data['start_date'] !== null && $data['end_date'] !== null && task_end_at($data) <= task_start_at($data)) {
        throw new RuntimeException('Stop zadania musi być późniejszy niż start.');
    }
    $data['progress'] = $data['status'] === 'done' ? 100 : (isset(task_progress_steps()[(int) $data['progress']]) ? (int) $data['progress'] : 0);
    if ($id) {
        $old = db()->prepare('SELECT project_id FROM tasks WHERE id = ?');
        $old->execute([$id]);
        if ((int) $old->fetchColumn() !== $projectId) {
            $data['sort_order'] = 0;        // w nowym projekcie staje na końcu
        }
        $blocked = task_descendants($id) + [$id => true];
        foreach (task_posted_parents($post) as $parentId) {
            if (isset($blocked[$parentId])) {
                throw new RuntimeException($parentId === $id ? 'Zadanie nie może być nadrzędne dla samego siebie.' : 'Zadanie „' . tasks_visible()[$parentId]['title'] . '” zależy od tego zadania, więc nie może być jego nadrzędnym.');
            }
        }
    }
    $data['title'] = mb_substr($data['title'], 0, 190);
    $data['status'] = isset(task_statuses()[$data['status'] ?? '']) ? $data['status'] : 'planned';
    $data['priority'] = in_array($data['priority'], ['low', 'normal', 'high'], true) ? $data['priority'] : 'normal';
    return $data;
}

/** Wiersze osób z formularza: [["contact:5", idFunkcji|null], ...]. */
function task_posted_people(array $post): array
{
    $out = [];
    foreach ((array) ($post['person'] ?? []) as $index => $value) {
        if (is_string($value) && preg_match('/^(contact|user):(\d+)$/', $value)) {
            $functionId = (int) ($post['person_function'][$index] ?? 0);
            $out[$value] = [$value, isset(job_functions()[$functionId]) ? $functionId : null];
        }
    }
    return array_values($out);
}

function task_after_save(int $id, array $post): void
{
    $pdo = db();
    $pdo->prepare('DELETE FROM task_assignees WHERE task_id = ?')->execute([$id]);
    $insert = $pdo->prepare('INSERT IGNORE INTO task_assignees (task_id, person_type, person_id, function_id) VALUES (?, ?, ?, ?)');
    foreach (task_posted_people($post) as [$person, $functionId]) {
        [$type, $personId] = explode(':', $person);
        $insert->execute([$id, $type, (int) $personId, $functionId]);
    }
    task_order_normalize($pdo);
    task_parents_save($id, task_posted_parents($post));
    element_links_sync('task_links', 'task_id', $id, (array) ($post['devices'] ?? []), task_device_types());
}

/** Lista osób do wyboru; data-function podpowiada funkcję ustawioną przy osobie. */
function task_person_options(string $selected): string
{
    static $groups = null;
    $groups ??= [
        'Osoby kontaktowe' => db()->query("SELECT CONCAT('contact:', id) AS value, name, function_id FROM contacts ORDER BY name")->fetchAll(),
        'Użytkownicy portalu' => db()->query("SELECT CONCAT('user:', id) AS value, name, function_id FROM users WHERE active = 1 OR id IN (SELECT person_id FROM task_assignees WHERE person_type = 'user') ORDER BY name")->fetchAll(),
    ];
    $html = '<option value="">- wybierz osobę -</option>';
    foreach ($groups as $label => $rows) {
        $html .= '<optgroup label="' . e($label) . '">';
        foreach ($rows as $row) {
            $html .= '<option value="' . e($row['value']) . '" data-function="' . (int) $row['function_id'] . '"' . ($row['value'] === $selected ? ' selected' : '') . '>' . e((string) $row['name']) . '</option>';
        }
        $html .= '</optgroup>';
    }
    return $html;
}

function task_person_row(string $person, ?int $functionId): string
{
    return '<div class="form-row align-items-center mb-2 js-row">'
        . '<div class="col-md-5"><select class="form-control js-task-person" name="person[]" aria-label="Osoba">' . task_person_options($person) . '</select></div>'
        . '<div class="col-md-5"><select class="form-control js-task-function" name="person_function[]" aria-label="Funkcja w zadaniu">' . job_function_options($functionId, '- funkcja w zadaniu -') . '</select></div>'
        . '<div class="col-md-2"><button type="button" class="btn btn-default js-row-remove" title="Usuń osobę z zadania" aria-label="Usuń osobę z zadania"><i class="fas fa-times"></i></button></div></div>';
}

function task_form_extra(int $id, array $row): string
{
    $people = $_SERVER['REQUEST_METHOD'] === 'POST' ? task_posted_people($_POST) : array_map(fn ($p) => [$p['person_type'] . ':' . $p['person_id'], $p['function_id']], $id ? (task_people_map()[$id] ?? []) : []);
    $html = '<hr>' . render_task_parents_field($id) . render_task_devices_field($id) . '<label>Osoby przypisane do zadania</label><div class="js-rows">';
    foreach ($people ?: [['', null]] as [$person, $functionId]) {
        $html .= task_person_row($person, $functionId);
    }
    return $html . '</div><template class="js-row-template">' . task_person_row('', null) . '</template>'
        . '<button type="button" class="btn btn-sm btn-default js-row-add"><i class="fas fa-user-plus mr-1"></i>Dodaj osobę</button>'
        . '<small class="form-text text-muted">Listę osób prowadzi się w <a href="index.php?page=entity&type=contacts">Osobach kontaktowych</a>, a funkcje w <a href="index.php?page=entity&type=job_functions">Słownikach</a>.</small>';
}

/** Zakładka "Zadania" na karcie projektu: wykres Gantta i lista. */
function render_tasks_for_project(int $projectId): string
{
    task_order_normalize(db());
    $stmt = db()->prepare('SELECT * FROM tasks WHERE project_id = ? ORDER BY sort_order, id');
    $stmt->execute([$projectId]);
    $tasks = $stmt->fetchAll();
    return render_task_list($tasks, 'project_id=' . $projectId, false, $tasks ? '<h6>Wykres Gantta</h6>' . render_gantt($tasks, false) . '<h6 class="mt-4">Lista zadań</h6>' : '');
}

/** Zakładka "Zadania" na karcie urządzenia. */
function render_tasks_for_element(string $type, int $id, array $tasks): string
{
    $projects = entity_projects($type, $id);
    return render_task_list($tasks, 'element=' . $type . ':' . $id . (count($projects) === 1 ? '&project_id=' . (int) $projects[0]['id'] : ''), true);
}

function render_task_list(array $tasks, string $prefill, bool $withProject, string $before = ''): string
{
    ob_start();
    ?>
    <?php if (user_can_create('tasks')): ?><div class="mb-3"><a class="btn btn-sm btn-primary" href="index.php?page=entity&type=tasks&action=new&<?= e($prefill) ?>"><i class="fas fa-plus mr-1"></i>Nowe zadanie</a></div><?php endif; ?>
    <?= $before ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="<?= $withProject ? 'element-tasks' : 'project-tasks' ?>" data-title="Zadania">
            <thead><tr><?php if (!$withProject): ?><th data-col="order">Lp.</th><?php endif; ?><th data-col="title">Temat</th><?php if ($withProject): ?><th data-col="project">Projekt</th><?php endif; ?><th data-col="status">Status</th><th data-col="progress">Wykonanie</th><th data-col="priority">Priorytet</th><th data-col="people">Osoby</th><th data-col="devices">Urządzenia</th><th data-col="parents">Nadrzędne</th><th data-col="start">Start</th><th data-col="end">Stop</th></tr></thead>
            <tbody>
            <?php foreach ($tasks as $task): ?>
                <tr>
                    <?php if (!$withProject): ?><td><?= (int) $task['sort_order'] ?></td><?php endif; ?>
                    <td class="text-wrap"><?= entity_link('tasks', (int) $task['id'], $task['title']) ?></td>
                    <?php if ($withProject): ?><td><?= entity_link('projects', (int) $task['project_id']) ?></td><?php endif; ?>
                    <td><?= task_status_badge($task['status']) ?></td>
                    <td><?= task_progress_html($task) ?></td>
                    <td><?= task_cell('priority', $task['priority'], $task) ?></td>
                    <td><?= task_people_html((int) $task['id']) ?></td>
                    <td><?= task_devices_html((int) $task['id']) ?></td>
                    <td class="text-wrap"><?= task_cell('parents', null, $task) ?></td>
                    <td><?= e(task_when($task, 'start')) ?></td>
                    <td><?= task_end_html($task) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$tasks): ?><tr class="sysmon-note-row"><td colspan="<?= 10 ?>" class="text-muted">Brak zadań.</td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ---------- Wykres Gantta ---------- */

/** Wiersze wykresu; people i devices to same nazwy - do podpowiedzi i wyszukiwania na wykresie. */
function task_gantt_data(array $tasks): array
{
    $out = [];
    foreach ($tasks as $task) {
        $id = (int) $task['id'];
        $out[] = [
            'id' => $id, 'parents' => task_parents($id), 'parentNames' => array_map(fn ($p) => tasks_visible()[$p]['title'], task_parents($id)),
            'title' => (string) $task['title'], 'url' => entity_url('tasks', $id), 'status' => (string) $task['status'], 'late' => task_is_late($task),
            'start' => task_when($task, 'start'), 'end' => task_when($task, 'end'), 'order' => (int) $task['sort_order'],
            'progress' => $task['status'] === 'done' ? 100 : (int) $task['progress'], 'canEdit' => user_can_row('edit', 'tasks', $task), 'projectId' => (int) $task['project_id'],
            'people' => array_map(fn ($p) => $p['name'] . ($p['function'] !== '' ? ' (' . $p['function'] . ')' : ''), task_people_map()[$id] ?? []),
            'devices' => array_map(fn ($d) => task_device_name($d[0], $d[1]), task_devices($id)),
        ];
    }
    usort($out, fn ($a, $b) => [$a['projectId'], $a['order'], $a['id']] <=> [$b['projectId'], $b['order'], $b['id']]);
    return $out;
}

/** Zmiany zrobione myszą na wykresie (page=gantt, AJAX): action = dates | order. Zwraca dane do odświeżenia wykresu. */
function task_gantt_post(array $post): array
{
    $pdo = db();
    $load = function (int $id) use ($pdo): array {
        $stmt = $pdo->prepare('SELECT * FROM tasks WHERE id = ?');
        $stmt->execute([$id]);
        return $stmt->fetch() ?: [];
    };
    $task = $load((int) ($post['id'] ?? 0));
    if (!$task || !user_can_row('edit', 'tasks', $task)) {
        throw new RuntimeException('Nie możesz zmienić tego zadania.');
    }
    $id = (int) $task['id'];

    if (($post['action'] ?? '') === 'dates') {
        foreach (['start', 'end'] as $which) {
            $value = (string) ($post[$which] ?? '');
            $ok = $value === '' || (preg_match('/^(\d{4})-(\d\d)-(\d\d)(?: ([0-2]\d:[03]0))?$/', $value, $m) && checkdate((int) $m[2], (int) $m[3], (int) $m[1]) && (!isset($m[4]) || isset(task_times()[$m[4]])));
            if (!$ok) {
                throw new RuntimeException('Nieprawidłowa data.');
            }
            $task[$which . '_date'] = $value === '' ? null : substr($value, 0, 10);
            $task[$which . '_time'] = strlen($value) > 10 ? substr($value, 11) : null;
        }
        if ($task['start_date'] !== null && $task['end_date'] !== null && task_end_at($task) <= task_start_at($task)) {
            throw new RuntimeException('Stop zadania musi być późniejszy niż start.');
        }
        $pdo->prepare('UPDATE tasks SET start_date = ?, start_time = ?, end_date = ?, end_time = ? WHERE id = ?')
            ->execute([$task['start_date'], $task['start_time'], $task['end_date'], $task['end_time'], $id]);
        return ['task' => task_gantt_data([$load($id)])[0]];
    }

    if (($post['action'] ?? '') === 'order') {
        // Nowe miejsce podaje sąsiad: zadanie staje za "after" albo przed "before" (na wykresie mogą być ukryte inne zadania).
        $projectId = (int) $task['project_id'];
        task_order_normalize($pdo);
        $ids = array_values(array_diff(permission_ids($pdo, 'SELECT id FROM tasks WHERE project_id = ? ORDER BY sort_order, id', [$projectId]), [$id]));
        $after = array_search((int) ($post['after'] ?? 0), $ids, true);
        $before = array_search((int) ($post['before'] ?? 0), $ids, true);
        if ($after === false && $before === false) {
            throw new RuntimeException('Zadania zmieniły się w międzyczasie – odśwież stronę.');
        }
        array_splice($ids, $after !== false ? $after + 1 : $before, 0, [$id]);
        $update = $pdo->prepare('UPDATE tasks SET sort_order = ?, updated_at = updated_at WHERE id = ? AND sort_order <> ?');
        $order = [];
        foreach ($ids as $index => $taskId) {
            $update->execute([$index + 1, $taskId, $index + 1]);
            $order[$taskId] = $index + 1;
        }
        return ['order' => (object) $order];
    }
    throw new RuntimeException('Nieznana operacja.');
}

/** Wykres; $grouped = podział na projekty i filtr projektu (strona zbiorcza). */
function render_gantt(array $tasks, bool $grouped): string
{
    layout_add_style('assets/gantt.css?v=5');
    layout_add_script('assets/gantt.js?v=6');
    $projects = [];
    if ($grouped) {
        foreach (array_unique(array_map(fn ($task) => (int) $task['project_id'], $tasks)) as $projectId) {
            $projects[] = ['id' => $projectId, 'name' => row_label($projectId, 'projects'), 'url' => entity_url('projects', $projectId, 'tab-tasks')];
        }
        usort($projects, fn ($a, $b) => strcasecmp($a['name'], $b['name']));
    }
    $data = ['now' => date('Y-m-d H:i'), 'statuses' => task_statuses(), 'projects' => $projects, 'tasks' => task_gantt_data($tasks)];
    ob_start();
    ?>
    <div class="js-gantt gantt">
        <div class="gantt-toolbar">
            <input type="search" class="form-control form-control-sm js-gantt-search" placeholder="Temat, osoba, urządzenie…" aria-label="Szukaj na wykresie">
            <?php if ($grouped): ?>
                <select class="form-control form-control-sm js-gantt-project" aria-label="Projekt"><option value="">Wszystkie projekty</option>
                    <?php foreach ($projects as $project): ?><option value="<?= $project['id'] ?>"><?= e($project['name']) ?></option><?php endforeach; ?></select>
            <?php endif; ?>
            <select class="form-control form-control-sm js-gantt-status" aria-label="Status"><option value="">Wszystkie statusy</option><option value="open">Niezakończone</option>
                <?php foreach (task_statuses() as $key => $label): ?><option value="<?= e($key) ?>"><?= e($label) ?></option><?php endforeach; ?></select>
            <div class="btn-group btn-group-sm" role="group" aria-label="Skala">
                <button type="button" class="btn btn-default" data-gantt-scale="hour">Godziny</button>
                <button type="button" class="btn btn-default" data-gantt-scale="day">Dni</button>
                <button type="button" class="btn btn-default" data-gantt-scale="week">Tygodnie</button>
                <button type="button" class="btn btn-default" data-gantt-scale="month">Miesiące</button>
            </div>
            <button type="button" class="btn btn-sm btn-default js-gantt-today">Dziś</button>
            <div class="js-gantt-nav gantt-nav d-none">
                <button type="button" class="btn btn-sm btn-default" data-gantt-step="-1" aria-label="Poprzedni dzień"><i class="fas fa-chevron-left"></i></button>
                <input type="date" class="form-control form-control-sm js-gantt-date" aria-label="Dzień">
                <button type="button" class="btn btn-sm btn-default" data-gantt-step="1" aria-label="Następny dzień"><i class="fas fa-chevron-right"></i></button>
            </div>
        </div>
        <div class="gantt-scroll" tabindex="0" role="region" aria-label="Wykres Gantta"></div>
        <div class="js-gantt-status-line gantt-status-line" aria-live="polite"></div>
        <div class="gantt-legend" aria-hidden="true">
            <?php foreach (task_statuses() as $key => $label): ?><span><i class="gantt-key gantt-<?= e($key) ?>"></i><?= e($label) ?></span><?php endforeach; ?>
            <span><i class="gantt-key gantt-in_progress"><b></b></i>Część wykonana</span><span><i class="gantt-key gantt-key-late"></i>Opóźnienie</span><span><i class="gantt-key gantt-in_progress gantt-open"></i>Bezterminowe</span>
            <span><i class="gantt-key-arrow">→</i>Zależność</span><span><i class="gantt-key-arrow gantt-key-conflict">→</i>Start przed końcem nadrzędnego</span>
        </div>
        <script type="application/json"><?= json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) ?></script>
    </div>
    <?php
    return (string) ob_get_clean();
}
