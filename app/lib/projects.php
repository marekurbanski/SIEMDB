<?php

/**
 * Projekty: jedno pojęcie zamiast dawnych "systemów" i "projektów".
 * Element (urządzenie, serwer, VM, aplikacja, karta SIM...) może należeć do wielu projektów - powiązania są w project_links.
 * Tu także słownik funkcji osób i lista uczestników projektu.
 */

function project_column_exists(PDO $pdo, string $table, string $column): bool
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?');
    $stmt->execute([$table, $column]);
    return (int) $stmt->fetchColumn() > 0;
}

function project_add_column(PDO $pdo, string $table, string $column, string $definition, bool $index = false): void
{
    if (!project_column_exists($pdo, $table, $column)) {
        $pdo->exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}" . ($index ? ", ADD INDEX idx_{$table}_{$column} ({$column})" : ''));
    }
}

/**
 * Przeniesienie dawnych systemów do projektów. Stare tabele zostają nietknięte; system_project_map pamięta, który system stał się którym projektem,
 * więc migracja może przejść dowolnie wiele razy i niczego nie powiela (także po usunięciu projektu).
 */
function migrate_projects_merge(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    project_add_column($pdo, 'projects', 'remedy_id', 'VARCHAR(120) NULL', true);
    project_add_column($pdo, 'projects', 'criticality', "ENUM('low', 'medium', 'high', 'critical') NULL");
    project_add_column($pdo, 'projects', 'url', 'VARCHAR(255) NULL');
    project_add_column($pdo, 'projects', 'support_email', 'VARCHAR(190) NULL');
    project_add_column($pdo, 'projects', 'support_phone', 'VARCHAR(80) NULL');
    project_add_column($pdo, 'access_credentials', 'project_id', 'INT NULL', true);
    project_add_column($pdo, 'access_paths', 'from_project_id', 'INT NULL', true);
    project_add_column($pdo, 'access_paths', 'to_project_id', 'INT NULL', true);

    $pdo->exec("CREATE TABLE IF NOT EXISTS system_project_map (
        business_system_id INT NOT NULL PRIMARY KEY,
        project_id INT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) {$charset}");
    if (!project_column_exists($pdo, 'project_users', 'id')) {
        $pdo->exec('CREATE TABLE project_users LIKE business_system_users');
        $pdo->exec('ALTER TABLE project_users CHANGE COLUMN business_system_id project_id INT NOT NULL');
    }

    // Konta na serwerach fizycznych (system zainstalowany wprost na sprzęcie) - ten sam układ co konta na maszynach VM.
    if (!project_column_exists($pdo, 'physical_server_users', 'id')) {
        $pdo->exec('CREATE TABLE physical_server_users LIKE virtual_machine_users');
        $pdo->exec('ALTER TABLE physical_server_users CHANGE COLUMN virtual_machine_id physical_server_id INT NOT NULL');
    }

    $pending = $pdo->query('SELECT b.* FROM business_systems b LEFT JOIN system_project_map m ON m.business_system_id = b.id WHERE m.project_id IS NULL ORDER BY b.id')->fetchAll();
    if (!$pending) {
        return;
    }
    $pdo->beginTransaction();
    try {
        foreach ($pending as $system) {
            project_from_system($pdo, $system);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
}

/** Jeden system → projekt (istniejący projekt tej samej firmy o tej samej nazwie jest uzupełniany) razem ze wszystkimi powiązaniami. */
function project_from_system(PDO $pdo, array $system): int
{
    $sid = (int) $system['id'];
    $run = function (string $sql, array $params = []) use ($pdo): int {
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->rowCount();
    };
    $stmt = $pdo->prepare('SELECT id FROM projects WHERE name = ? AND company_id <=> ? ORDER BY id LIMIT 1');
    $stmt->execute([$system['name'], $system['company_id']]);
    $pid = (int) $stmt->fetchColumn();
    $extra = [$system['remedy_id'] ?? null, $system['criticality'] ?? null, $system['url'] ?? null, $system['support_email'] ?? null, $system['support_phone'] ?? null, $system['owner'] ?? null, $system['description'] ?? null];
    if ($pid) {
        $run('UPDATE projects SET remedy_id = COALESCE(remedy_id, ?), criticality = COALESCE(criticality, ?), url = COALESCE(url, ?), support_email = COALESCE(support_email, ?),
            support_phone = COALESCE(support_phone, ?), owner = COALESCE(owner, ?), description = COALESCE(description, ?) WHERE id = ?', array_merge($extra, [$pid]));
    } else {
        $run("INSERT INTO projects (company_id, name, status, remedy_id, criticality, url, support_email, support_phone, owner, description) VALUES (?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)", array_merge([$system['company_id'], $system['name']], $extra));
        $pid = (int) $pdo->lastInsertId();
    }
    $run('INSERT INTO system_project_map (business_system_id, project_id) VALUES (?, ?)', [$sid, $pid]);

    // Elementy systemu (rola i notatki w jednym polu uwag).
    $note = "LEFT(NULLIF(CONCAT_WS(' - ', NULLIF(role, ''), NULLIF(notes, '')), ''), 255)";
    $run("INSERT IGNORE INTO project_links (project_id, entity_type, entity_id, notes) SELECT ?, entity_type, entity_id, {$note} FROM system_links WHERE business_system_id = ?", [$pid, $sid]);
    $run("INSERT IGNORE INTO project_links (project_id, entity_type, entity_id, notes) SELECT ?, 'virtual_machines', virtual_machine_id, {$note} FROM system_virtual_machines WHERE business_system_id = ?", [$pid, $sid]);
    $run("INSERT IGNORE INTO project_links (project_id, entity_type, entity_id, notes) SELECT ?, 'applications', application_id, {$note} FROM system_applications WHERE business_system_id = ?", [$pid, $sid]);
    // System należał do projektu: projekt nadrzędny obejmował jego elementy, więc dostaje je wprost.
    $parents = $pdo->prepare("SELECT project_id FROM project_links WHERE entity_type = 'business_systems' AND entity_id = ?");
    $parents->execute([$sid]);
    foreach ($parents->fetchAll(PDO::FETCH_COLUMN) as $parentId) {
        $run('INSERT IGNORE INTO project_links (project_id, entity_type, entity_id, notes) SELECT ?, entity_type, entity_id, notes FROM (SELECT entity_type, entity_id, notes FROM project_links WHERE project_id = ?) x', [(int) $parentId, $pid]);
    }
    $run("DELETE FROM project_links WHERE entity_type = 'business_systems' AND entity_id = ?", [$sid]);

    // Osoby, licencje, tagi, aliasy, zdjęcia i identyfikatory zewnętrzne przypięte do systemu.
    foreach (['contact_links', 'license_links', 'entity_tags', 'entity_aliases', 'attachments', 'external_refs'] as $table) {
        $run("UPDATE IGNORE {$table} SET entity_type = 'projects', entity_id = ? WHERE entity_type = 'business_systems' AND entity_id = ?", [$pid, $sid]);
    }
    // Konta, hasła, uprawnienia, przypisania ze skanów, ścieżki dostępu.
    $columns = 'application_id, login, password_secret, first_name, last_name, email, protocol, port, role, access_level, is_root, is_technical, active, creation_date, notes';
    $run("INSERT INTO project_users (project_id, {$columns}) SELECT ?, {$columns} FROM business_system_users WHERE business_system_id = ?", [$pid, $sid]);
    $run('UPDATE access_credentials SET project_id = ? WHERE business_system_id = ? AND project_id IS NULL', [$pid, $sid]);
    $run("UPDATE IGNORE user_grants SET scope_type = 'project', scope_id = ? WHERE scope_type = 'system' AND scope_id = ?", [$pid, $sid]);
    $run("UPDATE IGNORE discovered_host_assignments SET kind = 'project', target_id = ? WHERE kind = 'system' AND target_id = ?", [$pid, $sid]);
    $run('UPDATE scan_targets SET assign_project_id = ? WHERE assign_system_id = ? AND assign_project_id IS NULL', [$pid, $sid]);
    $run('UPDATE access_paths SET from_project_id = ? WHERE from_system_id = ?', [$pid, $sid]);
    $run('UPDATE access_paths SET to_project_id = ? WHERE to_system_id = ?', [$pid, $sid]);
    $run("UPDATE access_path_hops SET entity_type = 'projects', entity_id = ? WHERE entity_type = 'business_systems' AND entity_id = ?", [$pid, $sid]);
    return $pid;
}

/** Projekt, którym stał się dawny system (stare linki i zakładki w przeglądarce). */
function project_for_old_system(int $systemId): int
{
    $stmt = db()->prepare('SELECT project_id FROM system_project_map WHERE business_system_id = ?');
    $stmt->execute([$systemId]);
    return (int) $stmt->fetchColumn();
}

/* ====================== Projekty elementu ====================== */

/** Projekty, do których element należy wprost. */
function entity_projects(string $type, int $id): array
{
    $stmt = db()->prepare('SELECT p.id, p.name, p.status, p.criticality, pl.notes, pl.id AS link_id FROM project_links pl JOIN projects p ON p.id = pl.project_id WHERE pl.entity_type = ? AND pl.entity_id = ? ORDER BY p.name');
    $stmt->execute([$type, $id]);
    return $stmt->fetchAll();
}

/** Projekty korzystające z elementu pośrednio: przez maszyny VM i aplikacje, które na nim stoją. */
function entity_indirect_projects(string $type, int $id): array
{
    $sql = [
        'hypervisors' => 'SELECT id FROM virtual_machines WHERE hypervisor_id = ?',
        'physical_servers' => 'SELECT vm.id FROM virtual_machines vm JOIN hypervisors h ON h.id = vm.hypervisor_id WHERE h.physical_server_id = ?',
        'vlans' => 'SELECT member_id FROM vlan_members WHERE member_type = "virtual_machine" AND vlan_id = ? UNION SELECT id FROM virtual_machines WHERE vlan_id = ?',
        'networks' => 'SELECT DISTINCT virtual_machine_id FROM virtual_machine_networks WHERE network_id = ?',
    ][$type] ?? null;
    if (!$sql) {
        return [];
    }
    $stmt = db()->prepare($sql);
    $stmt->execute($type === 'vlans' ? [$id, $id] : [$id]);
    $vmIds = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    if (!$vmIds) {
        return [];
    }
    $in = implode(',', $vmIds);
    return db()->query("
        SELECT p.id, p.name, p.criticality, GROUP_CONCAT(DISTINCT vm.name ORDER BY vm.name SEPARATOR ', ') AS via
        FROM projects p
        JOIN (
            SELECT project_id, entity_id AS virtual_machine_id FROM project_links WHERE entity_type = 'virtual_machines' AND entity_id IN ({$in})
            UNION
            SELECT pl.project_id, a.virtual_machine_id FROM project_links pl JOIN applications a ON a.id = pl.entity_id WHERE pl.entity_type = 'applications' AND a.virtual_machine_id IN ({$in})
        ) x ON x.project_id = p.id
        JOIN virtual_machines vm ON vm.id = x.virtual_machine_id
        GROUP BY p.id, p.name, p.criticality
        ORDER BY p.name
    ")->fetchAll();
}

/** Zakładka "Projekty" elementu: przypisania (dowolnie wiele) i projekty korzystające pośrednio. */
function render_entity_projects(string $type, int $id): string
{
    $html = render_relation_section('project', $type, $id);
    $indirect = array_filter(entity_indirect_projects($type, $id), fn ($row) => user_can('view', 'projects', (int) $row['id']));
    if ($indirect) {
        $html .= '<h6 class="mt-4">' . te('Projekty korzystające pośrednio (przez maszyny VM)') . '</h6><div class="table-responsive"><table class="table table-sm mb-0"><thead><tr><th>' . te('Projekt') . '</th><th>' . te('Krytyczność') . '</th><th>' . te('Przez maszyny') . '</th></tr></thead><tbody>';
        foreach ($indirect as $row) {
            $html .= '<tr><td>' . entity_link('projects', (int) $row['id'], $row['name']) . '</td><td>' . criticality_badge($row['criticality']) . '</td><td class="text-wrap">' . e($row['via']) . '</td></tr>';
        }
        $html .= '</tbody></table></div>';
    }
    return $html;
}

/** Opcje listy projektów (tylko widoczne dla użytkownika). */
function project_options(array $selected = []): string
{
    $html = '';
    foreach (option_rows('projects') as $row) {
        if (user_can('view', 'projects', (int) $row['id'])) {
            $html .= '<option value="' . (int) $row['id'] . '"' . (in_array((int) $row['id'], $selected, true) ? ' selected' : '') . '>' . e((string) $row['label']) . '</option>';
        }
    }
    return $html;
}

/** Ustawia projekty elementu dokładnie na podaną listę; projektów niewidocznych dla użytkownika nie rusza. */
function project_links_sync(string $type, int $id, array $projectIds): void
{
    $wanted = array_filter(array_unique(array_map('intval', $projectIds)), fn ($projectId) => $projectId > 0 && user_can('view', 'projects', $projectId));
    $stmt = db()->prepare('SELECT project_id FROM project_links WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    $current = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    foreach (array_diff($current, $wanted) as $projectId) {
        if (user_can('view', 'projects', $projectId)) {
            db()->prepare('DELETE FROM project_links WHERE entity_type = ? AND entity_id = ? AND project_id = ?')->execute([$type, $id, $projectId]);
        }
    }
    $insert = db()->prepare('INSERT IGNORE INTO project_links (project_id, entity_type, entity_id) SELECT id, ?, ? FROM projects WHERE id = ?');
    foreach (array_diff($wanted, $current) as $projectId) {
        $insert->execute([$type, $id, $projectId]);
    }
}

function criticality_badge(?string $value): string
{
    $labels = ['low' => [t('Niska'), 'secondary'], 'medium' => [t('Średnia'), 'info'], 'high' => [t('Wysoka'), 'warning'], 'critical' => [t('Krytyczna'), 'danger']];
    return isset($labels[$value]) ? badge($labels[$value][0], $labels[$value][1]) : '';
}

/* ====================== Elementy projektu ====================== */

/** Typy, które można dopisać do projektu z jego karty: [typ => etykieta grupy]. */
function project_element_types(): array
{
    return [
        'network_devices' => t('Urządzenia sieciowe'), 'physical_servers' => t('Serwery fizyczne'), 'hypervisors' => t('Wirtualizatory'), 'virtual_machines' => t('Maszyny VM'),
        'applications' => t('Aplikacje'), 'sim_cards' => t('Karty SIM'), 'networks' => t('Sieci'), 'vlans' => t('VLANy'), 'racks' => t('Szafy rack'), 'data_centers' => t('Serwerownie'),
        'licenses' => t('Licencje'), 'services' => t('Usługi'),
    ];
}

/** Pole wyboru elementów z podziałem na rodzaje; wartość "typ:id". */
function element_options(array $types, array $selected = [], array $without = []): string
{
    $html = '';
    foreach ($types as $type => $label) {
        $options = '';
        foreach (option_rows($type, sysmon_all_types()[$type][0]) as $row) {
            if (!user_can('view', $type, (int) $row['id'])) {
                continue;
            }
            $value = $type . ':' . (int) $row['id'];
            if (isset($without[$value])) {
                continue;
            }
            $options .= '<option value="' . e($value) . '"' . (in_array($value, $selected, true) ? ' selected' : '') . '>' . e((string) $row['label']) . '</option>';
        }
        $html .= $options !== '' ? '<optgroup label="' . e($label) . '">' . $options . '</optgroup>' : '';
    }
    return $html;
}

/** "typ:id" → [typ, id] albo null, gdy typ nie jest dozwolony, element nie istnieje albo użytkownik go nie widzi. */
function element_parse(string $value, array $types): ?array
{
    [$type, $id] = array_pad(explode(':', $value, 2), 2, '0');
    $id = (int) $id;
    if (!isset($types[$type]) || $id <= 0 || !user_can('view', $type, $id)) {
        return null;
    }
    $stmt = db()->prepare("SELECT 1 FROM {$type} WHERE id = ?");
    $stmt->execute([$id]);
    return $stmt->fetchColumn() ? [$type, $id] : null;
}

/** Zapis listy "typ:id" do tabeli powiązań (dokumenty, zadania). Elementy, których użytkownik nie widzi, zostają nietknięte. */
function element_links_sync(string $table, string $column, int $id, array $values, array $types): void
{
    $pdo = db();
    $wanted = [];
    foreach ($values as $value) {
        if (is_string($value) && ($element = element_parse($value, $types))) {
            $wanted[$element[0] . ':' . $element[1]] = $element;
        }
    }
    $stmt = $pdo->prepare("SELECT id, entity_type, entity_id FROM {$table} WHERE {$column} = ?");
    $stmt->execute([$id]);
    foreach ($stmt->fetchAll() as $link) {
        if (!isset($wanted[$link['entity_type'] . ':' . $link['entity_id']]) && user_can('view', (string) $link['entity_type'], (int) $link['entity_id'])) {
            $pdo->prepare("DELETE FROM {$table} WHERE id = ?")->execute([(int) $link['id']]);
        }
    }
    $insert = $pdo->prepare("INSERT IGNORE INTO {$table} ({$column}, entity_type, entity_id) VALUES (?, ?, ?)");
    foreach ($wanted as [$type, $elementId]) {
        $insert->execute([$id, $type, $elementId]);
    }
}

function render_project_elements(int $projectId): string
{
    $stmt = db()->prepare("SELECT * FROM project_links WHERE project_id = ? AND entity_type <> 'documents' ORDER BY entity_type, entity_id");
    $stmt->execute([$projectId]);
    $rows = array_filter($stmt->fetchAll(), fn ($row) => user_can('view', (string) $row['entity_type'], (int) $row['entity_id']));
    $types = sysmon_all_types();
    $linked = array_fill_keys(array_map(fn ($row) => $row['entity_type'] . ':' . (int) $row['entity_id'], $rows), true);
    // Karty SIM w urządzeniach: nie mają własnego przypisania, więc na liście wyboru i w tabeli są osobno.
    $simDevices = db()->query('SELECT id, device_type, device_id FROM sim_cards WHERE device_id IS NOT NULL')->fetchAll();
    $inherited = array_fill_keys(array_map(fn ($sim) => 'sim_cards:' . (int) $sim['id'], $simDevices), true);
    foreach ($simDevices as $sim) {
        if (isset($linked[$sim['device_type'] . ':' . $sim['device_id']]) && user_can('view', 'sim_cards', (int) $sim['id'])) {
            $rows[] = ['id' => 0, 'entity_type' => 'sim_cards', 'entity_id' => (int) $sim['id'], 'notes' => t('w urządzeniu') . ' ' . entity_display_name((string) $sim['device_type'], (int) $sim['device_id'])];
        }
    }
    $canEdit = user_can('edit', 'projects', $projectId);
    $action = 'index.php?page=project&id=' . $projectId;
    ob_start();
    ?>
    <div class="mb-3">
        <a class="btn btn-sm btn-info" href="index.php?page=project&id=<?= $projectId ?>"><i class="fas fa-project-diagram mr-1"></i><?= te('Mapa zależności projektu') ?></a>
        <?php if (!user_is_restricted()): ?><a class="btn btn-sm btn-default" href="index.php?page=paths&from=<?= $projectId ?>"><i class="fas fa-shoe-prints mr-1"></i><?= te('Ścieżki dostępu') ?></a><?php endif; ?>
    </div>
    <?php if ($canEdit): ?>
        <form method="post" action="<?= e($action) ?>" class="mb-3">
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="element_add">
            <div class="form-row align-items-end">
                <div class="col-md-6"><label class="small mb-1" for="project-elements"><?= te('Dopisz elementy') ?> <span class="text-muted">(<?= te('element może należeć do wielu projektów)') ?></span></label>
                    <select class="form-control js-picker" id="project-elements" name="elements[]" multiple size="6" required data-placeholder="<?= te('Szukaj urządzenia, serwera, aplikacji…') ?>"><?= element_options(project_element_types(), [], $linked + $inherited) ?></select></div>
                <div class="col-md-4"><label class="small mb-1" for="project-element-notes"><?= te('Rola / uwagi') ?></label><input class="form-control form-control-sm" id="project-element-notes" name="notes" maxlength="255" placeholder="<?= te('np. baza danych, router brzegowy') ?>"></div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-link mr-1"></i><?= te('Dopisz') ?></button></div>
            </div>
        </form>
    <?php endif; ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="project-elements" data-title="<?= te('Elementy projektu') ?>">
            <thead><tr><th data-col="element"><?= te('Element') ?></th><th data-col="kind"><?= te('Rodzaj') ?></th><th data-col="notes"><?= te('Rola / uwagi') ?></th><?php if ($canEdit): ?><th data-col="actions" class="text-right"><?= te('Akcje') ?></th><?php endif; ?></tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr>
                    <td><?= entity_link($row['entity_type'], (int) $row['entity_id']) ?></td>
                    <td><?= e($types[$row['entity_type']][1] ?? $row['entity_type']) ?></td>
                    <td class="text-wrap"><?= e((string) $row['notes']) ?></td>
                    <?php if ($canEdit && !$row['id']): ?><td></td><?php elseif ($canEdit): ?><td class="text-right">
                        <form method="post" action="<?= e($action) ?>" class="d-inline" onsubmit="return confirm(<?= tj('Odłączyć element od projektu?') ?>)">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="element_remove"><input type="hidden" name="link_id" value="<?= (int) $row['id'] ?>">
                            <button class="btn btn-xs btn-danger" title="<?= te('Odłącz od projektu') ?>"><i class="fas fa-unlink"></i></button>
                        </form></td><?php endif; ?>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr class="sysmon-note-row"><td colspan="4" class="text-muted"><?= te('Brak elementów. Dopisz je powyżej albo w zakładce „Projekty” dowolnego elementu.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Zmiany z karty projektu (dopisanie / odłączenie elementów). */
function project_handle_post(int $projectId, array $post): void
{
    $back = 'index.php?page=entity&type=projects&action=edit&id=' . $projectId;
    if (!sysmon_csrf_ok($post['csrf'] ?? null) || !user_can('edit', 'projects', $projectId)) {
        $_SESSION['entity_error'] = t('Nie masz uprawnień do tej zmiany albo sesja wygasła.');
        redirect($back);
    }
    if (($post['action'] ?? '') === 'element_add') {
        $notes = mb_substr(trim((string) ($post['notes'] ?? '')), 0, 255) ?: null;
        $insert = db()->prepare('INSERT INTO project_links (project_id, entity_type, entity_id, notes) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE notes = COALESCE(VALUES(notes), notes)');
        foreach ((array) ($post['elements'] ?? []) as $value) {
            $element = element_parse((string) $value, project_element_types());
            if ($element && $element[0] === 'sim_cards') {
                $stmt = db()->prepare('SELECT 1 FROM sim_cards WHERE id = ? AND device_id IS NULL');     // karta w urządzeniu ma projekty urządzenia
                $stmt->execute([$element[1]]);
                $element = $stmt->fetchColumn() ? $element : null;
            }
            if ($element) {
                $insert->execute([$projectId, $element[0], $element[1], $notes]);
            }
        }
    } elseif (($post['action'] ?? '') === 'element_remove') {
        db()->prepare('DELETE FROM project_links WHERE id = ? AND project_id = ?')->execute([(int) ($post['link_id'] ?? 0), $projectId]);
    }
    redirect($back . '&saved=1#tab-linked');
}

/* ====================== Słownik funkcji osób ====================== */

/** Tabele, w których osoba / konto ma funkcję ze słownika. */
function job_function_tables(): array
{
    return ['physical_server_users', 'network_device_users', 'hypervisor_users', 'virtual_machine_users', 'application_users', 'project_users', 'contacts', 'users'];
}

function migrate_job_functions(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS job_functions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        description VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_job_functions_name (name)
    ) {$charset}");
    foreach (job_function_tables() as $table) {
        project_add_column($pdo, $table, 'function_id', 'INT NULL', true);
    }
    if (project_seed_claim($pdo, 'job_functions_v1')) {
        $insert = $pdo->prepare('INSERT IGNORE INTO job_functions (name) VALUES (?)');
        foreach (['Administrator', 'Administrator zastępczy', 'Kierownik projektu', 'Właściciel biznesowy', 'Programista', 'Tester', 'Analityk', 'Serwisant', 'Użytkownik końcowy', 'Audytor', 'Konto techniczne'] as $name) {
            $insert->execute([$name]);
        }
    }
}

/** Jednorazowe zasilenie słownika: true tylko przy pierwszym wywołaniu (usuniętych wpisów nie przywracamy). */
function project_seed_claim(PDO $pdo, string $seed): bool
{
    $stmt = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
    $stmt->execute([$seed]);
    return $stmt->rowCount() === 1;
}

/** [id => nazwa] ze słownika. */
function job_functions(): array
{
    static $cache = null;
    return $cache ??= array_map('strval', db()->query('SELECT id, name FROM job_functions ORDER BY name')->fetchAll(PDO::FETCH_KEY_PAIR));
}

function job_function_options(?int $selected, ?string $empty = null): string
{
    $empty ??= '- ' . t('funkcja') . ' -';
    $html = '<option value="">' . e($empty) . '</option>';
    foreach (job_functions() as $id => $name) {
        $html .= '<option value="' . (int) $id . '"' . ((int) $id === (int) $selected ? ' selected' : '') . '>' . e($name) . '</option>';
    }
    return $html;
}

/** Gdzie funkcja jest używana - żeby przed usunięciem było wiadomo, co straci wartość. */
function render_job_function_usage(int $functionId): string
{
    $labels = ['physical_server_users' => t('Konta na serwerach fizycznych'), 'network_device_users' => t('Konta na urządzeniach sieciowych'), 'hypervisor_users' => t('Konta na wirtualizatorach'), 'virtual_machine_users' => t('Konta na maszynach VM'), 'application_users' => t('Konta w aplikacjach'), 'project_users' => t('Konta projektów'), 'contacts' => t('Osoby kontaktowe'), 'users' => t('Użytkownicy portalu'), 'task_assignees' => t('Osoby przypisane do zadań')];
    $html = '<table class="table table-sm mb-0"><tbody>';
    foreach ($labels as $table => $label) {
        $stmt = db()->prepare("SELECT COUNT(*) FROM {$table} WHERE function_id = ?");
        $stmt->execute([$functionId]);
        $html .= '<tr><td>' . e($label) . '</td><td class="text-right">' . (int) $stmt->fetchColumn() . '</td></tr>';
    }
    return $html . '</tbody></table>';
}

/* ====================== Uczestnicy projektu ====================== */

/**
 * Osoby uczestniczące w projekcie: konta na serwerach, wirtualizatorach, VM, urządzeniach i w aplikacjach projektu,
 * konta samego projektu, osoby kontaktowe i przypisane do zadań. Ta sama osoba (e-mail, a bez niego imię i nazwisko) to jeden wiersz.
 * Konta bez danych osoby są grupowane po loginie.
 */
function project_members(int $projectId): array
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT entity_type, entity_id FROM project_links WHERE project_id = ?');
    $stmt->execute([$projectId]);
    $ids = [];
    foreach ($stmt as $row) {
        if (user_can('view', (string) $row['entity_type'], (int) $row['entity_id'])) {
            $ids[$row['entity_type']][] = (int) $row['entity_id'];
        }
    }
    // Maszyna, na której stoi aplikacja projektu, i wirtualizator postawiony na serwerze projektu też są "serwerami" projektu.
    if (!empty($ids['applications'])) {
        $vms = permission_ids($pdo, 'SELECT virtual_machine_id FROM applications WHERE id IN (' . implode(',', $ids['applications']) . ')');
        $ids['virtual_machines'] = array_merge($ids['virtual_machines'] ?? [], array_filter($vms, fn ($id) => user_can('view', 'virtual_machines', $id)));
    }
    if (!empty($ids['physical_servers'])) {
        $hvs = permission_ids($pdo, 'SELECT id FROM hypervisors WHERE physical_server_id IN (' . implode(',', $ids['physical_servers']) . ')');
        $ids['hypervisors'] = array_merge($ids['hypervisors'] ?? [], array_filter($hvs, fn ($id) => user_can('view', 'hypervisors', $id)));
    }

    $functions = job_functions();
    $entries = [];
    $put = function (string $name, string $login, string $email, ?int $functionId, array $source) use (&$entries, $functions): void {
        $entries[] = ['name' => trim((string) preg_replace('/\s+/u', ' ', $name)), 'login' => $login, 'email' => $email, 'source' => $source + ['login' => $login, 'function' => $functions[$functionId ?? 0] ?? '']];
    };

    $accounts = [
        ['physical_servers', 'physical_server_users', 'physical_server_id'],
        ['hypervisors', 'hypervisor_users', 'hypervisor_id'],
        ['virtual_machines', 'virtual_machine_users', 'virtual_machine_id'],
        ['network_devices', 'network_device_users', 'network_device_id'],
        ['applications', 'application_users', 'application_id'],
    ];
    $ids['projects'] = [$projectId];
    $accounts[] = ['projects', 'project_users', 'project_id'];
    foreach ($accounts as [$type, $table, $fk]) {
        if (empty($ids[$type])) {
            continue;
        }
        foreach ($pdo->query("SELECT * FROM {$table} WHERE {$fk} IN (" . implode(',', array_unique($ids[$type])) . ') ORDER BY last_name, first_name, login') as $row) {
            $put(trim($row['first_name'] . ' ' . $row['last_name']), (string) $row['login'], trim((string) $row['email']), (int) $row['function_id'] ?: null, [
                'type' => $type, 'id' => (int) $row[$fk], 'role' => (string) $row['role'], 'admin' => $row['access_level'] === 'admin' || !empty($row['is_root']), 'active' => (bool) $row['active'],
            ]);
        }
    }
    $stmt = $pdo->prepare("SELECT c.*, cl.role FROM contact_links cl JOIN contacts c ON c.id = cl.contact_id WHERE cl.entity_type = 'projects' AND cl.entity_id = ?");
    $stmt->execute([$projectId]);
    foreach ($stmt as $row) {
        $put(trim((string) $row['name']), '', trim((string) $row['email']), (int) $row['function_id'] ?: null, ['type' => 'contacts', 'id' => (int) $row['id'], 'role' => (string) $row['role'], 'admin' => false, 'active' => true]);
    }
    foreach (task_people_for_project($projectId) as $row) {
        $put($row['name'], '', $row['email'], $row['function_id'], ['type' => 'tasks', 'id' => $row['task_id'], 'role' => '', 'admin' => false, 'active' => true]);
    }
    // Wpis bez e-maila dołącza do osoby o tym samym imieniu i nazwisku, o ile to nazwisko ma dokładnie jeden e-mail.
    $mails = [];
    foreach ($entries as $entry) {
        if ($entry['name'] !== '' && $entry['email'] !== '') {
            $mails[mb_strtolower($entry['name'])][mb_strtolower($entry['email'])] = true;
        }
    }
    $people = [];
    foreach ($entries as $entry) {
        $nameKey = mb_strtolower($entry['name']);
        $email = mb_strtolower($entry['email']);
        if ($email === '' && count($mails[$nameKey] ?? []) === 1) {
            $email = (string) array_key_first($mails[$nameKey]);
        }
        $key = $email !== '' ? 'mail:' . $email : ($nameKey !== '' ? 'name:' . $nameKey : 'login:' . mb_strtolower($entry['login']));
        $person = $people[$key] ?? ['name' => '', 'email' => '', 'logins' => [], 'functions' => [], 'sources' => [], 'active' => false];
        $person['name'] = $person['name'] !== '' ? $person['name'] : $entry['name'];
        $person['email'] = $person['email'] !== '' ? $person['email'] : $entry['email'];
        if ($entry['login'] !== '') {
            $person['logins'][$entry['login']] = $entry['login'];
        }
        if ($entry['source']['function'] !== '') {
            $person['functions'][$entry['source']['function']] = $entry['source']['function'];
        }
        $person['sources'][] = $entry['source'];
        $person['active'] = $person['active'] || $entry['source']['active'];
        $people[$key] = $person;
    }
    uasort($people, fn ($a, $b) => strcasecmp(sysmon_ascii($a['name'] ?: (string) reset($a['logins'])), sysmon_ascii($b['name'] ?: (string) reset($b['logins']))));
    return array_values($people);
}

function render_project_members(int $projectId, ?array $members = null): string
{
    $members ??= project_members($projectId);
    $types = sysmon_all_types();
    ob_start();
    ?>
    <p class="text-muted small"><?= te('Konta z serwerów, wirtualizatorów, maszyn VM, urządzeń i aplikacji projektu oraz osoby przypisane do projektu i jego zadań. Funkcję ustawia się przy koncie lub osobie, a listę funkcji w') ?> <a href="index.php?page=entity&type=job_functions"><?= te('Ustawienia → Słowniki → Funkcje osób') ?></a>.</p>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="project-members" data-title="<?= te('Uczestnicy projektu') ?>">
            <thead><tr><th data-col="person"><?= te('Osoba') ?></th><th data-col="functions"><?= te('Funkcja') ?></th><th data-col="logins"><?= te('Loginy') ?></th><th data-col="email"><?= te('E-mail') ?></th><th data-col="where"><?= te('Gdzie') ?></th><th data-col="state"><?= te('Stan') ?></th></tr></thead>
            <tbody>
            <?php foreach ($members as $m): ?>
                <tr>
                    <td><?= $m['name'] !== '' ? e($m['name']) : '<span class="text-muted">' . te('konto bez danych osoby') . '</span>' ?></td>
                    <td class="text-wrap"><?php foreach ($m['functions'] as $f): ?><?= badge($f, 'info') ?> <?php endforeach; ?><?= $m['functions'] ? '' : '<span class="text-muted">' . te('nie ustawiono') . '</span>' ?></td>
                    <td class="text-wrap"><?php foreach ($m['logins'] as $login): ?><code class="mr-1"><?= e($login) ?></code><?php endforeach; ?></td>
                    <td><?= $m['email'] !== '' ? '<a href="mailto:' . e($m['email']) . '">' . e($m['email']) . '</a>' : '' ?></td>
                    <td class="text-wrap">
                        <?php foreach ($m['sources'] as $s): ?>
                            <div><span class="text-muted small"><?= e($types[$s['type']][1] ?? '') ?>:</span> <?= entity_link($s['type'], $s['id']) ?><?= $s['function'] !== '' && count($m['functions']) > 1 ? ' <span class="text-muted small">(' . e($s['function']) . ')</span>' : '' ?><?= $s['role'] !== '' ? ' <span class="text-muted small">' . e($s['role']) . '</span>' : '' ?><?= $s['admin'] ? ' ' . badge('admin', 'danger') : '' ?></div>
                        <?php endforeach; ?>
                    </td>
                    <td><?= $m['active'] ? badge(t('aktywny'), 'success') : badge(t('wyłączony'), 'secondary') ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$members): ?><tr class="sysmon-note-row"><td colspan="6" class="text-muted"><?= te('Brak osób. Dodaj konta na urządzeniach projektu albo przypisz osoby w zakładce „Osoby, licencje”.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}
