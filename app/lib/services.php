<?php

/**
 * Usługi (moduł Zgodność): to, co firma dostarcza użytkownikom albo klientom (np. „Poczta”, „System płatności”).
 * Usługa łączy urządzenia, aplikacje, licencje, projekty i firmy (dostawców, klientów), ma właściciela i krytyczność.
 * Krytyczność decyduje przy klasyfikacji incydentu: DORA – czy incydent dotknął funkcji krytycznej lub ważnej
 * (rozporządzenie 2024/1772, art. 1 i 8), NIS2 – czy zakłócił świadczenie usługi (art. 23 ust. 3 dyrektywy 2022/2555).
 *
 *   services       – usługa
 *   service_links  – firmy, urządzenia, aplikacje, licencje (entity_type, entity_id); projekty są w project_links ('services')
 */

function migrate_services(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS services (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        description TEXT NULL,
        criticality ENUM('critical', 'important', 'standard') NOT NULL DEFAULT 'standard',
        owner_user_id INT NULL,
        users_count INT NULL,
        rto_hours DECIMAL(8,2) NULL,
        rpo_hours DECIMAL(8,2) NULL,
        active TINYINT(1) NOT NULL DEFAULT 1,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_services_owner (owner_user_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS service_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        service_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        UNIQUE KEY uq_service_links (service_id, entity_type, entity_id),
        KEY idx_service_links_entity (entity_type, entity_id)
    ) {$charset}");
}

function service_criticality_labels(): array
{
    return ['critical' => t('Krytyczna'), 'important' => t('Ważna'), 'standard' => t('Standardowa')];
}

function service_criticality_badge(string $value): string
{
    $tone = ['critical' => 'danger', 'important' => 'warning', 'standard' => 'secondary'][$value] ?? 'secondary';
    return badge(service_criticality_labels()[$value] ?? $value, $tone);
}

/** Elementy, które można dopiąć do usługi (bez firm i projektów, które mają własne pola). */
function service_element_types(): array
{
    return license_device_types() + ['licenses' => t('Licencje')];
}

/** Wszystko, co trafia do service_links. */
function service_link_types(): array
{
    return ['companies' => t('Firmy')] + service_element_types();
}

function service_links_of(int $id): array
{
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM service_links WHERE service_id = ? ORDER BY entity_type, entity_id');
    $stmt->execute([$id]);
    $companies = $elements = [];
    foreach ($stmt as $row) {
        if ($row['entity_type'] === 'companies') {
            $companies[] = (int) $row['entity_id'];
        } else {
            $elements[] = $row['entity_type'] . ':' . (int) $row['entity_id'];
        }
    }
    $stmt = db()->prepare("SELECT project_id FROM project_links WHERE entity_type = 'services' AND entity_id = ?");
    $stmt->execute([$id]);
    return ['companies' => $companies, 'projects' => array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)), 'elements' => $elements];
}

/** Usługi, do których należy element (urządzenie, firma, licencja, projekt). */
function service_ids_for_element(string $type, int $id): array
{
    $stmt = $type === 'projects'
        ? db()->prepare("SELECT entity_id FROM project_links WHERE entity_type = 'services' AND project_id = ?")
        : db()->prepare('SELECT service_id FROM service_links WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute($type === 'projects' ? [$id] : [$type, $id]);
    return array_values(array_filter(array_unique(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN))), fn ($sid) => user_can('view', 'services', $sid)));
}

/** Usługi dotknięte awarią elementów: [service_id => wiersz usługi]. Wejście: lista "typ:id". */
function services_for_elements(array $elements): array
{
    $ids = [];
    foreach ($elements as $element) {
        [$type, $elementId] = array_pad(explode(':', (string) $element, 2), 2, 0);
        foreach (service_ids_for_element((string) $type, (int) $elementId) as $sid) {
            $ids[$sid] = true;
        }
    }
    if (!$ids) {
        return [];
    }
    $out = [];
    foreach (db()->query('SELECT * FROM services WHERE id IN (' . implode(',', array_keys($ids)) . ') ORDER BY FIELD(criticality, "critical", "important", "standard"), name') as $row) {
        $out[(int) $row['id']] = $row;
    }
    return $out;
}

/* ====================== Formularz i zapis (haki encji) ====================== */

function service_before_save(array $data, array $post, int $id): array
{
    if ($data['name'] === null) {
        throw new RuntimeException(t('Wpisz nazwę usługi.'));
    }
    $data['name'] = mb_substr($data['name'], 0, 190);
    $data['criticality'] = isset(service_criticality_labels()[(string) $data['criticality']]) ? $data['criticality'] : 'standard';
    $data['active'] = $data['active'] === '0' ? 0 : 1;
    foreach (['users_count'] as $field) {
        $data[$field] = $data[$field] !== null ? max(0, (int) $data[$field]) : null;
    }
    foreach (['rto_hours', 'rpo_hours'] as $field) {
        $data[$field] = $data[$field] !== null ? max(0, min(99999, (float) str_replace(',', '.', (string) $data[$field]))) : null;
    }
    return $data;
}

function service_after_save(int $id, array $post): void
{
    project_links_sync('services', $id, (array) ($post['projects'] ?? []));
    $values = array_merge(
        array_map(fn ($companyId) => 'companies:' . (int) $companyId, (array) ($post['companies'] ?? [])),
        array_map('strval', (array) ($post['elements'] ?? []))
    );
    element_links_sync('service_links', 'service_id', $id, $values, service_link_types());
}

function service_form_extra(int $id, array $row): string
{
    $posted = $_SERVER['REQUEST_METHOD'] === 'POST';
    $links = $id ? service_links_of($id) : ['companies' => array_filter([(int) ($_GET['company_id'] ?? 0)]), 'projects' => array_filter([(int) ($_GET['project_id'] ?? 0)]), 'elements' => array_filter([(string) ($_GET['element'] ?? '')])];
    $companies = $posted ? array_map('intval', (array) ($_POST['companies'] ?? [])) : $links['companies'];
    $projects = $posted ? array_map('intval', (array) ($_POST['projects'] ?? [])) : $links['projects'];
    $elements = $posted ? array_map('strval', (array) ($_POST['elements'] ?? [])) : $links['elements'];
    $suppliers = array_flip(company_supplier_ids());
    $companyOptions = '';
    foreach (option_rows('companies') as $company) {
        if (user_can('view', 'companies', (int) $company['id'])) {
            $companyOptions .= '<option value="' . (int) $company['id'] . '"' . (in_array((int) $company['id'], $companies, true) ? ' selected' : '') . '>' . e((string) $company['label']) . (isset($suppliers[(int) $company['id']]) ? ' (' . te('Dostawca') . ')' : '') . '</option>';
        }
    }
    ob_start();
    ?>
    <h6 class="mt-3 border-bottom pb-1"><i class="fas fa-link mr-1 text-muted"></i><?= te('Z czego składa się usługa') ?></h6>
    <div class="row">
        <div class="col-md-4"><div class="form-group"><label for="svc-companies"><?= te('Firmy (dostawcy, klienci)') ?></label>
            <select class="form-control js-picker" id="svc-companies" name="companies[]" multiple data-placeholder="<?= te('Szukaj firmy…') ?>"><?= $companyOptions ?></select></div></div>
        <div class="col-md-4"><div class="form-group"><label for="svc-projects"><?= te('Projekty') ?></label>
            <select class="form-control js-picker" id="svc-projects" name="projects[]" multiple data-placeholder="<?= te('Szukaj projektu…') ?>"><?= project_options($projects) ?></select></div></div>
        <div class="col-md-4"><div class="form-group"><label for="svc-elements"><?= te('Urządzenia, aplikacje, licencje') ?></label>
            <select class="form-control js-picker" id="svc-elements" name="elements[]" multiple data-placeholder="<?= te('Szukaj urządzenia, serwera, aplikacji…') ?>"><?= element_options(service_element_types(), $elements) ?></select></div></div>
        <div class="col-12"><small class="form-text text-muted mt-0 mb-2"><?= te('Awaria albo incydent na którymkolwiek z tych elementów oznacza, że usługa jest dotknięta. Krytyczność usługi decyduje przy klasyfikacji incydentu (NIS2, DORA).') ?></small></div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function service_cell(string $column, mixed $value, array $row): ?string
{
    return match ($column) {
        'criticality' => service_criticality_badge((string) $value),
        'active' => (int) $value ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary'),
        'owner_user_id' => $value ? e(service_user_name((int) $value)) : '<span class="text-muted">–</span>',
        'links' => service_links_html((int) $row['id']) ?: '<span class="text-muted">–</span>',
        default => null,
    };
}

function service_user_name(int $userId): string
{
    static $names = null;
    $names ??= array_column(db()->query('SELECT id, name FROM users')->fetchAll(), 'name', 'id');
    return (string) ($names[$userId] ?? '#' . $userId);
}

function service_links_html(int $id): string
{
    $links = service_links_of($id);
    $html = '';
    foreach ($links['companies'] as $companyId) {
        $html .= user_can('view', 'companies', $companyId) ? '<a class="badge badge-light border font-weight-normal mr-1" href="' . e(entity_url('companies', $companyId)) . '"><i class="fas fa-building mr-1"></i>' . e(row_label($companyId, 'companies')) . '</a>' : '';
    }
    foreach ($links['projects'] as $projectId) {
        $html .= user_can('view', 'projects', $projectId) ? '<a class="badge badge-light border font-weight-normal mr-1" href="' . e(entity_url('projects', $projectId)) . '"><i class="fas fa-folder-open mr-1"></i>' . e(row_label($projectId, 'projects')) . '</a>' : '';
    }
    $count = count($links['elements']);
    if ($count) {
        $html .= '<span class="badge badge-light border font-weight-normal">' . tf('{n} elementów', ['n' => $count]) . '</span>';
    }
    return $html;
}

/* ====================== Zakładki ====================== */

function render_service_overview(int $id, array $row): string
{
    $links = service_links_of($id);
    $facts = [
        t('Krytyczność') => service_criticality_badge((string) $row['criticality']),
        t('Właściciel usługi') => $row['owner_user_id'] ? e(service_user_name((int) $row['owner_user_id'])) : '',
        t('Liczba użytkowników / klientów') => $row['users_count'] !== null ? e((string) $row['users_count']) : '',
        t('RTO (maks. czas przywrócenia)') => $row['rto_hours'] !== null ? tf('{h} h', ['h' => rtrim(rtrim((string) $row['rto_hours'], '0'), '.')]) : '',
        t('RPO (maks. utrata danych)') => $row['rpo_hours'] !== null ? tf('{h} h', ['h' => rtrim(rtrim((string) $row['rpo_hours'], '0'), '.')]) : '',
        t('Aktywna') => (int) $row['active'] ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary'),
        t('Firmy') => implode(' ', array_map(fn ($cid) => entity_link('companies', $cid), array_filter($links['companies'], fn ($cid) => user_can('view', 'companies', $cid)))),
        t('Projekty') => implode(' ', array_map(fn ($pid) => entity_link('projects', $pid), array_filter($links['projects'], fn ($pid) => user_can('view', 'projects', $pid)))),
    ];
    $html = $row['description'] ? '<p class="mb-3">' . nl2br(e((string) $row['description'])) . '</p>' : '';
    $html .= '<dl class="row mb-3">';
    foreach ($facts as $label => $value) {
        if (trim(strip_tags($value)) !== '') {
            $html .= '<dt class="col-sm-3">' . e($label) . '</dt><dd class="col-sm-9">' . $value . '</dd>';
        }
    }
    $html .= '</dl>';
    $groups = [];
    foreach ($links['elements'] as $element) {
        [$type, $elementId] = explode(':', $element);
        if (user_can('view', $type, (int) $elementId)) {
            $groups[$type][] = '<span class="mr-2">' . entity_link($type, (int) $elementId) . '</span>';
        }
    }
    $labels = service_element_types();
    $html .= '<h6><i class="fas fa-cubes mr-1 text-muted"></i>' . te('Urządzenia, aplikacje, licencje') . ' <span class="badge badge-light border">' . array_sum(array_map('count', $groups)) . '</span></h6>';
    if (!$groups) {
        return $html . '<p class="text-muted mb-0">' . te('Brak elementów. Dopisz je w zakładce „Dane i edycja”.') . '</p>';
    }
    $html .= '<dl class="row mb-0">';
    foreach ($groups as $type => $items) {
        $html .= '<dt class="col-sm-3">' . e($labels[$type] ?? $type) . '</dt><dd class="col-sm-9">' . implode('', $items) . '</dd>';
    }
    return $html . '</dl>';
}

/** Zakładka „Usługi” na karcie urządzenia, firmy, licencji albo projektu. */
function render_element_services(string $type, int $id): string
{
    $ids = service_ids_for_element($type, $id);
    $rows = $ids ? db()->query('SELECT * FROM services WHERE id IN (' . implode(',', $ids) . ') ORDER BY FIELD(criticality, "critical", "important", "standard"), name')->fetchAll() : [];
    $canEdit = user_can('edit', $type, $id);
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th><?= te('Usługa') ?></th><th><?= te('Krytyczność') ?></th><th><?= te('Właściciel usługi') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr>
                    <td><?= entity_link('services', (int) $row['id'], (string) $row['name']) ?></td>
                    <td><?= service_criticality_badge((string) $row['criticality']) ?></td>
                    <td><?= $row['owner_user_id'] ? e(service_user_name((int) $row['owner_user_id'])) : '' ?></td>
                    <td class="text-right"><?php if ($canEdit && $type !== 'projects' && user_can('edit', 'services', (int) $row['id'])): ?><a class="btn btn-xs btn-danger" href="index.php?page=entity&type=<?= e($type) ?>&action=relation_remove&kind=service&id=<?= (int) $id ?>&service_id=<?= (int) $row['id'] ?>" onclick="return confirm(<?= tj('Usunąć powiązanie?') ?>)" title="<?= te('Odepnij') ?>"><i class="fas fa-unlink"></i></a><?php endif; ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr><td colspan="4" class="text-muted"><?= te('Ten element nie należy do żadnej usługi.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php if ($canEdit): ?>
        <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=relation_add&kind=service&id=<?= (int) $id ?>" class="mt-2">
            <div class="form-row align-items-end">
                <div class="col-md-5"><select class="form-control form-control-sm" name="target_id" required>
                    <option value="">-- <?= te('Dopisz do usługi') ?> --</option>
                    <?php foreach (db()->query('SELECT id, name FROM services ORDER BY name') as $opt): ?><?php if (!in_array((int) $opt['id'], $ids, true) && user_can('edit', 'services', (int) $opt['id'])): ?><option value="<?= (int) $opt['id'] ?>"><?= e((string) $opt['name']) ?></option><?php endif; ?><?php endforeach; ?>
                </select></div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-link mr-1"></i><?= te('Powiąż') ?></button></div>
                <?php $prefill = $type === 'projects' ? 'project_id=' . $id : ($type === 'companies' ? 'company_id=' . $id : 'element=' . $type . ':' . $id); ?>
                <?php if (user_can_create('services')): ?><div class="col-md-3 small"><a href="index.php?page=entity&type=services&action=new&<?= e($prefill) ?>"><?= te('+ nowa usługa') ?></a></div><?php endif; ?>
            </div>
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
        </form>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/** Dopięcie elementu do usługi z jego karty. */
function service_link_add(string $type, int $id, int $serviceId): void
{
    if (!user_can('edit', 'services', $serviceId) || !isset(service_link_types()[$type]) && $type !== 'projects') {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    if ($type === 'projects') {
        db()->prepare("INSERT IGNORE INTO project_links (project_id, entity_type, entity_id) VALUES (?, 'services', ?)")->execute([$id, $serviceId]);
    } else {
        db()->prepare('INSERT IGNORE INTO service_links (service_id, entity_type, entity_id) VALUES (?, ?, ?)')->execute([$serviceId, $type, $id]);
    }
}

function service_unlink(string $type, int $id, int $serviceId): void
{
    if (!user_can('edit', 'services', $serviceId)) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    if ($type === 'projects') {
        db()->prepare("DELETE FROM project_links WHERE project_id = ? AND entity_type = 'services' AND entity_id = ?")->execute([$id, $serviceId]);
    } else {
        db()->prepare('DELETE FROM service_links WHERE service_id = ? AND entity_type = ? AND entity_id = ?')->execute([$serviceId, $type, $id]);
    }
}
