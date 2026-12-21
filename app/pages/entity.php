<?php

$type = $_GET['type'] ?? '';
if ($type === 'business_systems') {
    // Dawne "systemy" zostały scalone z projektami - stare linki i zakładki prowadzą do projektu.
    $projectId = project_for_old_system((int) ($_GET['id'] ?? 0));
    redirect($projectId ? entity_url('projects', $projectId) : 'index.php?page=entity&type=projects');
}
$def = entity_definition($type);

if (!$def) {
    render_layout(t('Nieznana encja'), '<div class="alert alert-danger">' . te('Nieznany typ danych.') . '</div>');
    return;
}

$action = $_GET['action'] ?? 'list';
$id = isset($_GET['id']) ? (int) $_GET['id'] : null;
$message = '';

// --- Uprawnienia: podgląd elementu, a każda zmiana wymaga prawa edycji / usuwania (albo tworzenia).
if ($id && !user_can('view', $type, $id)) {
    render_forbidden($def['title'], t('tego elementu'), $type);
    return;
}
if (!$id && !user_type_visible($type)) {
    render_forbidden($def['title'], t('tych danych'), $type);
    return;
}
$changeActions = ['delete', 'relation_remove', 'photo_delete', 'delete_member', 'tag_remove', 'access_delete'];
if ($_SERVER['REQUEST_METHOD'] === 'POST' || in_array($action, $changeActions, true)) {
    $allowed = $id ? user_can($action === 'delete' ? 'delete' : 'edit', $type, $id) : user_can_create($type);
    if (!$allowed) {
        $_SESSION['entity_error'] = t('Nie masz uprawnień do tej zmiany.');
        redirect('index.php?page=entity&type=' . $type . ($id ? '&action=edit&id=' . $id : ''));
    }
}
if ($action === 'new' && !user_can_create($type)) {
    render_forbidden($def['title'], t('dodawania nowych wpisów'), $type);
    return;
}

if ($id && in_array($action, ['alias_save', 'relation_add', 'relation_remove', 'photo_upload', 'photo_delete', 'photo_focus', 'management_save', 'tag_add', 'tag_remove', 'access_save', 'access_delete'], true)) {
    $back = "index.php?page=entity&type={$type}&action=edit&id={$id}";
    $isPost = $_SERVER['REQUEST_METHOD'] === 'POST';
    try {
        if ($action === 'alias_save' && $isPost) {
            entity_alias_save($type, $id, (string) ($_POST['alias'] ?? ''));
            redirect($back . '&saved=1#tab-form');
        }
        if ($action === 'relation_add' && $isPost) {
            relation_add((string) ($_GET['kind'] ?? ''), $type, $id, (int) ($_POST['target_id'] ?? 0), $_POST['extra'] ?? null);
            redirect($back . '&saved=1#rel-' . preg_replace('/[^a-z]/', '', (string) ($_GET['kind'] ?? '')));
        }
        if ($action === 'relation_remove') {
            relation_remove((string) ($_GET['kind'] ?? ''), $type, $id, (int) ($_GET['link_id'] ?? 0));
            redirect($back . '&deleted=1#rel-' . preg_replace('/[^a-z]/', '', (string) ($_GET['kind'] ?? '')));
        }
        if ($action === 'photo_upload' && $isPost) {
            attachment_store($type, $id, $_FILES['photo'] ?? [], $_POST['caption'] ?? null);
            redirect($back . '&saved=1#tab-photos');
        }
        if ($action === 'photo_delete') {
            attachment_delete($type, $id, (int) ($_GET['photo_id'] ?? 0));
            redirect($back . '&deleted=1#tab-photos');
        }
        if ($action === 'photo_focus' && $isPost) {
            db()->prepare('UPDATE attachments SET focus_y = ? WHERE id = ? AND entity_type = ? AND entity_id = ?')->execute([max(0, min(100, (int) ($_POST['focus_y'] ?? 50))), (int) ($_GET['photo_id'] ?? 0), $type, $id]);
            redirect($back . '&saved=1#tab-photos');
        }
        if ($action === 'tag_add' && $isPost) {
            tag_assign($type, $id, (int) ($_POST['tag_id'] ?? 0));
            redirect($back . '&saved=1#tab-form');
        }
        if ($action === 'tag_remove') {
            tag_unassign($type, $id, (int) ($_GET['tag_id'] ?? 0));
            redirect($back . '&deleted=1#tab-form');
        }
        if ($action === 'access_save' && $isPost) {
            access_save($type, $id, $_POST);
            redirect($back . '&saved=1#management');
        }
        if ($action === 'access_delete') {
            access_delete($type, $id, (int) ($_GET['access_id'] ?? 0));
            redirect($back . '&deleted=1#management');
        }
    } catch (Throwable $e) {
        $_SESSION['entity_error'] = td($e->getMessage());
    }
    redirect($back);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $type === 'vlans' && $action === 'add_member' && $id) {
    [$memberType, $memberId] = array_pad(explode(':', (string) ($_POST['member'] ?? ''), 2), 2, '0');
    $mode = (string) ($_POST['mode'] ?? 'access');
    if (in_array($memberType, VLAN_MEMBER_TYPES, true) && (int) $memberId > 0) {
        vlan_member_upsert(db(), $id, $memberType, (int) $memberId, trim((string) ($_POST['interface_name'] ?? '')), $mode, trim((string) ($_POST['ip_address'] ?? '')) ?: null, 'manual', null, trim((string) ($_POST['notes'] ?? '')) ?: null, 'manual');
    }
    redirect("index.php?page=entity&type=vlans&action=edit&id={$id}&saved=1#vlan-members");
}

if ($type === 'vlans' && $action === 'delete_member' && $id) {
    db()->prepare('DELETE FROM vlan_members WHERE id = ? AND vlan_id = ?')->execute([(int) ($_GET['member_id'] ?? 0), $id]);
    redirect("index.php?page=entity&type=vlans&action=edit&id={$id}&deleted=1#vlan-members");
}

if ($action === 'delete' && $id) {
    // Firma, projekt: razem z nimi mogą zniknąć elementy należące tylko do nich - najpierw podgląd i wybór.
    $plan = cleanup_cascade_plan(db(), $type, $id);
    if ($plan !== null && ($plan['delete'] || $plan['keep'])) {
        $mode = (string) ($_POST['mode'] ?? '');
        $confirmed = $_SERVER['REQUEST_METHOD'] === 'POST' && sysmon_csrf_ok($_POST['csrf'] ?? null) && in_array($mode, ['cascade', 'only'], true) && !($mode === 'only' && $type === 'companies');
        if (!$confirmed) {
            render_layout($def['title'], render_delete_confirmation($type, $id, $def, $plan), $type);
            return;
        }
        if ($mode === 'cascade') {
            $_SESSION['entity_notice'] = delete_cascade($type, $id, $def, $plan);
            redirect("index.php?page=entity&type={$type}&deleted=1");
        }
    } elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
        redirect("index.php?page=entity&type={$type}");     // usuwanie zwykłych elementów idzie linkiem, nie formularzem
    }
    $deleteReport = trim(delete_entity_with_dependencies($type, $id, $def));
    if ($deleteReport !== '') {
        $_SESSION['entity_notice'] = t('Usunięto wpis.') . ' ' . $deleteReport;
    }
    redirect("index.php?page=entity&type={$type}&deleted=1");
}

// Typy z własną logiką zapisu (karty SIM, zadania, dokumenty): pole "handler" w definicji wskazuje rodzinę funkcji <handler>_before_save / _after_save / _form_extra.
$handler = (string) ($def['handler'] ?? '');
$formError = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $handler !== '' && !sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    $formError = empty($_POST) ? t('Wysłane pliki są za duże (razem do {x}) – nic nie zapisano.', ['x' => ini_get('post_max_size')]) : t('Sesja wygasła – zapisz jeszcze raz.');
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $formError === '') {
    $data = [];
    foreach ($def['fields'] as $field => $meta) {
        if (($meta['type'] ?? '') === 'secret') {
            // Hasło: szyfrowane w bazie; puste pole przy edycji zostawia dotychczasowe.
            $secretValue = (string) ($_POST[$field] ?? '');
            if ($secretValue !== '') {
                $data[$field] = scan_encrypt($secretValue);
            } elseif (!($action === 'edit' && $id)) {
                $data[$field] = null;
            }
            continue;
        }
        $value = trim((string) ($_POST[$field] ?? ''));
        $data[$field] = $value === '' ? null : $value;
    }
    if ($handler !== '') {
        try {
            $data = ($handler . '_before_save')($data, $_POST, $action === 'edit' && $id ? (int) $id : 0);
        } catch (RuntimeException $e) {
            $formError = td($e->getMessage());
        }
    }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $formError === '') {

    if ($action === 'edit' && $id) {
        $sets = array_map(fn ($field) => "{$field} = :{$field}", array_keys($data));
        $stmt = db()->prepare('UPDATE ' . $def['table'] . ' SET ' . implode(', ', $sets) . ' WHERE id = :id');
        $data['id'] = $id;
        $stmt->execute($data);
        if ($handler !== '') {
            ($handler . '_after_save')((int) $id, $_POST);
        }
        versions_log_os(db(), $type, (int) $id);     // ręczna zmiana systemu / wersji trafia do historii wersji
        redirect("index.php?page=entity&type={$type}&action=edit&id={$id}&saved=1");
    }

    $fields = array_keys($data);
    $placeholders = array_map(fn ($field) => ":{$field}", $fields);
    $stmt = db()->prepare('INSERT INTO ' . $def['table'] . ' (' . implode(', ', $fields) . ') VALUES (' . implode(', ', $placeholders) . ')');
    $stmt->execute($data);
    $newId = (int) db()->lastInsertId();
    if ($handler !== '') {
        ($handler . '_after_save')($newId, $_POST);
    }
    versions_log_os(db(), $type, $newId);
    redirect("index.php?page=entity&type={$type}" . ($newId ? "&action=edit&id={$newId}" : '') . '&saved=1');
}

if (isset($_GET['saved'])) {
    $message = '<div class="alert alert-success">' . te('Zapisano zmiany.') . '</div>';
}
if (isset($_GET['deleted'])) {
    $message = '<div class="alert alert-warning">' . te('Usunięto wpis.') . '</div>';
}
if (!empty($_SESSION['entity_error'])) {
    $message = '<div class="alert alert-danger">' . e((string) $_SESSION['entity_error']) . '</div>';
    unset($_SESSION['entity_error']);
}
if (!empty($_SESSION['entity_notice'])) {
    $message = '<div class="alert alert-success">' . e((string) $_SESSION['entity_notice']) . '</div>';
    unset($_SESSION['entity_notice']);
}
if ($type === 'virtual_machines' && $_SERVER['REQUEST_METHOD'] === 'GET' && in_array($action, ['list', 'edit'], true)) {
    $message .= vm_merge_notice(db(), $action === 'edit' ? $id : null);
}

if ($action === 'new' || ($action === 'edit' && $id)) {
    $row = [];
    if (!$id) {
        foreach ($def['fields'] as $field => $_meta) {
            if (isset($_GET[$field])) {
                $row[$field] = $_GET[$field];
            }
        }
    }
    if ($id) {
        $stmt = db()->prepare('SELECT * FROM ' . $def['table'] . ' WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch() ?: [];
    }
    if ($formError !== '') {
        // Błąd zapisu: formularz wraca z tym, co użytkownik wpisał (bez pól tajnych).
        $message = '<div class="alert alert-danger">' . e($formError) . '</div>';
        foreach ($def['fields'] as $field => $meta) {
            if (($meta['type'] ?? '') !== 'secret' && isset($_POST[$field])) {
                $row[$field] = (string) $_POST[$field];
            }
        }
    }

    ob_start();
    ?>
    <div class="card <?= $id ? 'card-outline card-secondary mb-0' : '' ?>">
        <div class="card-header">
            <h3 class="card-title"><?= $id ? te('Edycja') : te('Nowy wpis') ?>: <?= e($def['singular']) ?></h3>
        </div>
        <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=<?= $id ? 'edit&id=' . (int) $id : 'new' ?>"<?= $handler !== '' ? ' enctype="multipart/form-data"' : '' ?>>
            <?php if ($handler !== ''): ?><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><?php endif; ?>
            <div class="card-body">
                <div class="row">
                    <?php foreach ($def['fields'] as $field => $meta): ?>
                        <?php if (!empty($meta['hidden'])) { continue; } ?>
                        <div class="<?= in_array($meta['type'] ?? '', ['textarea', 'html'], true) ? 'col-md-12' : 'col-md-6' ?>">
                            <div class="form-group">
                                <label for="<?= e($field) ?>"><?= e($meta['label']) ?></label>
                                <?= render_field($field, $meta, $row[$field] ?? null) ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
                <?= $handler !== '' ? ($handler . '_form_extra')((int) $id, $row) : '' ?>
            </div>
            <div class="card-footer">
                <?php if (!$id || user_can('edit', $type, (int) $id)): ?>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
                    <a href="index.php?page=entity&type=<?= e($type) ?>" class="btn btn-default"><?= te('Anuluj') ?></a>
                <?php else: ?>
                    <span class="text-muted"><i class="fas fa-lock mr-1"></i><?= te('Tylko podgląd - nie masz prawa edycji tego elementu.') ?></span>
                <?php endif; ?>
            </div>
        </form>
    </div>
    <?php
    $formHtml = (string) ob_get_clean();

    if (!$id) {
        render_layout($def['title'], $message . $formHtml, $type);
        return;
    }

    $labelField = sysmon_all_types()[$type][0] ?? (isset($def['fields']['name']) ? 'name' : (isset($def['fields']['hostname']) ? 'hostname' : null));
    $entityName = $labelField ? (string) ($row[$labelField] ?? '') : '';
    if ($type === 'vlans' && $row) {
        $entityName = 'VLAN ' . $row['vlan_tag'] . ($row['name'] !== 'VLAN ' . $row['vlan_tag'] ? ' · ' . $row['name'] : '');
    }
    if ($type === 'networks' && $row) {
        $entityName = $row['name'] . ' · ' . $row['cidr'];
    }
    if ($type === 'wifi_networks' && $row) {
        $entityName = (string) $row['ssid'];
    }
    $entityAlias = entity_alias($type, $id);

    ob_start();
    ?>
    <?= $message ?>
    <div class="d-flex flex-wrap align-items-center mb-3">
        <a class="btn btn-sm btn-default mr-3" href="index.php?page=entity&type=<?= e($type) ?>"><i class="fas fa-chevron-left mr-1"></i><?= e($def['title']) ?></a>
        <h4 class="mb-0"><?= e($entityAlias ?? ($entityName !== '' ? $entityName : $def['singular'] . ' #' . $id)) ?></h4>
        <span class="text-muted ml-2"><?= e($def['singular']) ?><?= $entityAlias !== null && $entityName !== '' && $entityName !== $entityAlias ? ' · ' . te('nazwa w ewidencji') . ': ' . e($entityName) : '' ?></span>
        <?php if (in_array($type, access_entity_types(), true)): ?>
            <a class="ml-3 text-reset text-decoration-none" href="#tab-form" title="<?= te('Przejdź do listy dostępów (zakładka Dane)') ?>"><span class="text-muted small mr-1"><?= te('Zarządzanie:') ?></span><?= render_management_cell(management_summary($type)[$id] ?? null) ?></a>
        <?php endif; ?>
        <?php if (isset(versions_types()[$type])): ?><span class="ml-3"><span class="text-muted small mr-1">CVE:</span><?= render_cve_badge($type, $id, cve_reports($type, $id)[$id] ?? null) ?></span><?php endif; ?>
        <?= versions_maintainer_header($type, $row) ?>
        <?= zones_header($type, $row) ?>
        <?= found_by_header($type, $row) ?>
        <div class="ml-auto"><?= render_power_buttons($type, $id) ?></div>
    </div>
    <?php if ($type === 'network_device_interfaces'): ?><?= netdev_interface_facts($row) ?><?php endif; ?>
    <?= render_detail_tabs(entity_detail_tabs($type, $id, $formHtml, $row)) ?>
    <?php
    render_layout($def['title'], ob_get_clean(), $type);
    return;
}

$rows = $type === 'vlans'
    ? db()->query('SELECT v.*, (SELECT COUNT(DISTINCT m.member_type, m.member_id) FROM vlan_members m WHERE m.vlan_id = v.id) AS member_count FROM vlans v ORDER BY v.vlan_tag')->fetchAll()
    : ($type === 'network_device_interfaces'
        // Sprzęt urządzenia (producent i model) do kolumny "Sprzęt" - z tego samego zapytania, bez dodatkowych odwołań
        ? db()->query('SELECT i.*, COALESCE(NULLIF(i.default_name, ""), i.name) AS port_label, nd.vendor AS dev_vendor, nd.model AS dev_model FROM network_device_interfaces i LEFT JOIN network_devices nd ON nd.id = i.network_device_id ORDER BY i.id DESC')->fetchAll()
        : db()->query('SELECT * FROM ' . $def['table'] . ' ORDER BY id DESC')->fetchAll());

$rows = array_values(array_filter($rows, fn ($listRow) => user_can_row('view', $type, $listRow)));
$rows = scope_filter_rows($type, $rows);       // filtr globalny z górnego paska (firma / projekt / tagi)
$vlanMembers = $type === 'vlans' ? vlan_list_members() : null;     // na których urządzeniach VLAN występuje
$listTags = (isset(sysmon_all_types()[$type]) && $type !== 'tags') ? entity_tags_map($type) : null;
$allTags = $listTags !== null ? tags_all() : [];
$canCreate = user_can_create($type);
$listBadges = isset(sysmon_entity_types()[$type]) || $type === 'sim_cards' ? entity_list_badges($type) : null;
$listAliases = isset(sysmon_all_types()[$type]) ? entity_aliases($type) : [];
// Kluczowe oprogramowanie z wersjami (serwery WWW, bazy, środowiska) - kolumna do filtrowania przy podatnościach.
$listSoftware = in_array($type, ['virtual_machines', 'physical_servers'], true) ? versions_key_software($type) : null;
// Podatności (CVE): status urządzenia z bazy NVD - kliknięcie znaczka pokazuje szczegóły.
$listCve = isset(versions_types()[$type]) ? cve_reports($type) : null;

// Kolumna "Zarządzanie" (czy jest dostęp SSH / API / Telnet) i historia dostępności w polu "Stan".
$listManagement = in_array($type, access_entity_types(), true) ? management_summary($type) : null;
$listAvailability = availability_tracked($type);
if ($listAvailability) {
    availability_preload($type, array_map(fn ($listRow) => (int) $listRow['id'], $rows));
}
// VM: stan zasilania + historia w jednej komórce; interfejsy: pasek historii łącza obok istniejącego statusu.
$stateColumn = in_array('power_state', $def['columns'], true) ? 'power_state' : ($type === 'network_device_interfaces' ? 'status' : null);
// Zmiany hurtowe: dostępne, gdy użytkownik może edytować przynajmniej jeden z widocznych wierszy.
$canBulk = false;
foreach ($rows as $listRow) {
    if (user_can_row('edit', $type, $listRow)) {
        $canBulk = true;
        break;
    }
}
$bulkModal = $canBulk ? render_bulk_modal($type, $def) : '';
// "Zarządzanie" stoi zaraz za nazwą i stanem - na końcu szerokiej listy wypadało poza ekran.
$injectAt = ($type === 'physical_servers' && ($def['columns'][1] ?? '') === 'management_ip') ? 1 : 0;   // serwery: IP zaraz za nazwą, Stan/Zarządzanie/CVE dalej
$managementAfter = $stateColumn !== null && in_array($stateColumn, $def['columns'], true) ? $stateColumn : $def['columns'][$injectAt];

ob_start();
?>
<?= $message ?>
<div class="card">
    <div class="card-header">
        <h3 class="card-title"><?= e($def['title']) ?></h3>
        <div class="card-tools">
            <?php if ($type === 'tasks'): ?><a href="index.php?page=gantt" class="btn btn-sm btn-default mr-1"><i class="fas fa-stream mr-1"></i><?= te('Wykres Gantta') ?></a><?php endif; ?>
            <?php if ($canCreate): ?>
            <a href="index.php?page=entity&type=<?= e($type) ?>&action=new" class="btn btn-sm btn-primary">
                <i class="fas fa-plus mr-1"></i><?= te('Dodaj') ?>

            </a>
            <?php endif; ?>
        </div>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover text-nowrap sysmon-data-table" data-view="entity:<?= e($type) ?>" data-title="<?= e($def['title']) ?>"<?= $bulkModal !== '' ? ' data-bulk="#bulk-modal"' : '' ?> <?= in_array($type, ['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines'], true) && user_has('manage_inventory') ? ' data-rce="' . e($type) . '"' : '' ?>>
            <thead>
            <tr>
                <?php foreach ($def['columns'] as $index => $column): ?>
                    <th data-col="<?= e($column) ?>"><?= e(column_label($def, $column)) ?></th>
                    <?php if ($index === $injectAt && $listAvailability && $stateColumn === null): ?><th data-col="availability"><?= te('Stan') ?></th><?php endif; ?>
                    <?php if ($listManagement !== null && $column === $managementAfter): ?><th data-col="management" title="<?= te('Czy jest zapisany dostęp SSH / API / Telnet do zarządzania (szczegóły po najechaniu na znak)') ?>"><?= te('Zarządzanie') ?></th><?php endif; ?>
                    <?php if ($listCve !== null && $column === $managementAfter): ?><th data-col="cve" title="<?= te('Znane podatności dla wersji systemu i oprogramowania (baza NVD). Kliknij znaczek, żeby zobaczyć szczegóły.') ?>">CVE</th><?php endif; ?>
                <?php endforeach; ?>
                <?php if ($listSoftware !== null): ?><th data-col="software" title="<?= te('Kluczowe oprogramowanie wykryte przez skan – pełna lista w karcie elementu i w „Wersje i oprogramowanie”') ?>"><?= te('Oprogramowanie') ?></th><?php endif; ?>
                <?php if ($listBadges !== null): ?><th data-col="projects"><?= te('Projekty') ?></th><?php endif; ?>
                <?php if ($listTags !== null): ?><th data-col="tags"><?= te('Tagi') ?></th><?php endif; ?>
                <th class="text-right" data-col="actions"><?= te('Akcje') ?></th>
            </tr>
            </thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <?php $rowId = (int) $row['id']; ?>
                <tr data-id="<?= $rowId ?>">
                    <?php foreach ($def['columns'] as $index => $column): ?>
                        <?php if ($index === 0): ?>
                            <td><?php $rowAlias = $listAliases[$row['id']] ?? null; ?><a href="index.php?page=entity&type=<?= e($type) ?>&action=edit&id=<?= $rowId ?>"><?= $rowAlias ? e($rowAlias) . ' <span class="text-muted">(' : '' ?><?= render_cell($def, $column, $row[$column] ?? null, $row + ['_plain' => true]) ?><?= $rowAlias ? ')</span>' : '' ?></a><?= peek_button($type, $rowId) ?></td>
                        <?php elseif ($listAvailability && $column === 'status' && $column === $stateColumn): ?>
                            <td><?= render_cell($def, $column, $row[$column] ?? null, $row) ?> <?= render_availability_strip($type, $rowId, 72, 12) ?></td>
                        <?php elseif ($listAvailability && $column === $stateColumn): ?>
                            <?php $stateCell = render_availability_cell($type, $rowId); ?>
                            <td<?= $stateCell !== '' ? ' data-export="' . e(availability_state_text($type, $rowId)) . '"' : '' ?>><?= $stateCell !== '' ? $stateCell : render_cell($def, $column, $row[$column] ?? null, $row) ?></td>
                        <?php elseif ($column === 'hardware'): ?>
                            <td><?= e(trim((string) ($row['dev_vendor'] ?? '') . ' ' . (string) ($row['dev_model'] ?? ''))) ?: '<span class="text-muted">–</span>' ?></td>
                        <?php elseif ($vlanMembers !== null && $column === 'member_count'): ?>
                            <td class="text-wrap" data-export="<?= e(vlan_list_members_text($vlanMembers[$rowId] ?? [])) ?>"><?= render_vlan_list_members($rowId, $vlanMembers[$rowId] ?? []) ?></td>
                        <?php else: ?>
                            <td><?= render_cell($def, $column, $row[$column] ?? null, $row) ?></td>
                        <?php endif; ?>
                        <?php if ($index === $injectAt && $listAvailability && $stateColumn === null): ?>
                            <?php if ($listAvailability && $stateColumn === null): ?><td data-export="<?= e(availability_state_text($type, $rowId)) ?>"><?= render_availability_cell($type, $rowId) ?></td><?php endif; ?>
                        <?php endif; ?>

                        <?php if ($listManagement !== null && $column === $managementAfter): ?>
                            <td data-export="<?= e(management_cell_text($listManagement[$rowId] ?? null)) ?>"><?= render_management_cell($listManagement[$rowId] ?? null) ?></td>
                        <?php endif; ?>
                        <?php if ($listCve !== null && $column === $managementAfter): ?>
                            <td data-export="<?= isset($listCve[$rowId]) ? e(cve_badge_text($listCve[$rowId])) : '' ?>"><?= render_cve_badge($type, $rowId, $listCve[$rowId] ?? null) ?></td>
                        <?php endif; ?>
                    <?php endforeach; ?>
                    <?php if ($listSoftware !== null): ?>
                        <td class="text-wrap sysmon-software-cell"><?= e(implode(' · ', $listSoftware[$rowId] ?? [])) ?></td>
                    <?php endif; ?>
                    <?php if ($listBadges !== null): ?>
                        <td class="text-wrap"><?php foreach ($listBadges['projects'][$rowId] ?? [] as $pid => $pname): ?><a class="badge badge-light border font-weight-normal mr-1" href="index.php?page=entity&type=projects&action=edit&id=<?= (int) $pid ?>"><?= e($pname) ?></a><?php endforeach; ?></td>
                    <?php endif; ?>
                    <?php if ($listTags !== null): ?>
                        <td class="text-wrap"><?php foreach ($listTags[$rowId] ?? [] as $tagId): ?><?= isset($allTags[$tagId]) ? tag_badge($allTags[$tagId], 'mr-1') : '' ?><?php endforeach; ?></td>
                    <?php endif; ?>
                    <td class="text-right">
                        <?php if ($type === 'projects'): ?>
                            <a class="btn btn-xs btn-info" href="index.php?page=project&id=<?= (int) $row['id'] ?>" data-toggle="tooltip" title="<?= te('Mapa projektu') ?>">
                                <i class="fas fa-project-diagram"></i>
                            </a>
                        <?php endif; ?>
                        <?php if ($type === 'virtual_machines'): ?>
                            <a class="btn btn-xs btn-info" href="index.php?page=entity&type=<?= e($type) ?>&action=edit&id=<?= (int) $row['id'] ?>#vm-ports" data-toggle="tooltip" title="<?= te('Porty i usługi') ?>">
                                <i class="fas fa-door-open"></i>
                            </a>
                        <?php endif; ?>
                        <?php if (resource_access_meta($type)): ?>
                            <a class="btn btn-xs btn-warning" href="index.php?page=entity&type=<?= e($type) ?>&action=edit&id=<?= (int) $row['id'] ?>#resource-access" data-toggle="tooltip" title="<?= te('Dostępy') ?>">
                                <i class="fas fa-key"></i>
                            </a>
                        <?php endif; ?>
                        <a class="btn btn-xs btn-default" href="index.php?page=entity&type=<?= e($type) ?>&action=edit&id=<?= (int) $row['id'] ?>">
                            <i class="fas fa-edit"></i>
                        </a>
                        <a class="btn btn-xs btn-danger" href="index.php?page=entity&type=<?= e($type) ?>&action=delete&id=<?= (int) $row['id'] ?>" onclick="return confirm(<?= tj('Usunąć wpis?') ?>)">
                            <i class="fas fa-trash"></i>
                        </a>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?>
                <tr class="sysmon-note-row"><td colspan="<?= count($def['columns']) + ($listBadges !== null ? 2 : 1) + ($listTags !== null ? 1 : 0) + ($listManagement !== null ? 1 : 0) + ($listSoftware !== null ? 1 : 0) + ($listCve !== null ? 1 : 0) + ($listAvailability && $stateColumn === null ? 1 : 0) ?>" class="text-muted"><?= te('Brak wpisów') ?><?= user_is_restricted() ? ' ' . te('w Twoim zakresie uprawnień') : '' ?>.</td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?= $bulkModal ?>
<?php
render_layout($def['title'], ob_get_clean(), $type);

function render_field(string $field, array $meta, mixed $value): string
{
    $required = !empty($meta['required']) ? ' required' : '';
    $value = (string) $value;

    if ($meta['type'] === 'textarea') {
        return '<textarea class="form-control" rows="4" name="' . e($field) . '" id="' . e($field) . '"' . $required . '>' . e($value) . '</textarea>';
    }

    if ($meta['type'] === 'select') {
        $labelField = $meta['label_field'] ?? 'name';
        $html = '<select class="form-control" name="' . e($field) . '" id="' . e($field) . '"' . $required . '>';
        $html .= '<option value="">- ' . te('wybierz') . ' -</option>';
        foreach (option_rows($meta['ref'], $labelField) as $option) {
            $selected = ((string) $option['id'] === $value) ? ' selected' : '';
            $html .= '<option value="' . (int) $option['id'] . '"' . $selected . '>' . e($option['label']) . '</option>';
        }
        return $html . '</select>';
    }

    if ($meta['type'] === 'select_static') {
        $html = '<select class="form-control" name="' . e($field) . '" id="' . e($field) . '"' . $required . '>';
        $html .= '<option value="">- ' . te('wybierz') . ' -</option>';
        foreach ($meta['options'] as $optionValue => $label) {
            $selected = ((string) $optionValue === $value) ? ' selected' : '';
            $html .= '<option value="' . e($optionValue) . '"' . $selected . '>' . e($label) . '</option>';
        }
        return $html . '</select>';
    }

    $type = $meta['type'] ?? 'text';
    if ($type === 'html') {
        return render_html_editor($field, $value);
    }
    if ($type === 'secret') {
        // Hasła nigdy nie trafiają do HTML - pole jest puste, a wpisanie nowej wartości ją podmienia.
        return '<input class="form-control" type="password" name="' . e($field) . '" id="' . e($field) . '" value="" autocomplete="new-password" placeholder="' . ($value !== '' ? te('zapisane - wpisz, aby zmienić') : '') . '">';
    }
    return '<input class="form-control" type="' . e($type) . '" name="' . e($field) . '" id="' . e($field) . '" value="' . e($value) . '"' . $required . '>';
}

/**
 * Usuwa element razem ze wszystkim, co należy tylko do niego (także do elementów podrzędnych usuwanych kaskadowo).
 * Zwraca krótki opis tego, co zniknęło i co celowo zostało - do komunikatu po usunięciu.
 */
function delete_entity_with_dependencies(string $type, int $id, array $def): string
{
    $pdo = db();
    $pdo->beginTransaction();

    try {
        $report = delete_owned_dependencies($pdo, $type, $id);

        $stmt = $pdo->prepare('DELETE FROM ' . $def['table'] . ' WHERE id = ?');
        $stmt->execute([$id]);

        $pdo->commit();
        return $report;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

/**
 * Usuwa firmę / projekt razem z elementami z planu (cleanup_cascade_plan) - w jednej transakcji.
 * Elementy, do których użytkownik nie ma prawa usuwania, są pomijane. Zwraca komunikat dla użytkownika.
 */
function delete_cascade(string $type, int $id, array $def, array $plan): string
{
    $pdo = db();
    $GLOBALS['sysmon_delete_notes'] = [];
    $counts = [];
    $skipped = 0;
    $pdo->beginTransaction();
    try {
        foreach (cleanup_delete_order() as $itemType) {
            $itemDef = entity_definition($itemType);
            if (!$itemDef) {
                continue;
            }
            $exists = $pdo->prepare('SELECT 1 FROM ' . $itemDef['table'] . ' WHERE id = ?');
            $remove = $pdo->prepare('DELETE FROM ' . $itemDef['table'] . ' WHERE id = ?');
            foreach (array_keys($plan['delete'][$itemType] ?? []) as $itemId) {
                $exists->execute([$itemId]);
                if (!$exists->fetchColumn()) {
                    continue;   // zniknął już razem z elementem nadrzędnym
                }
                if (!user_can('delete', $itemType, (int) $itemId)) {
                    $skipped++;
                    continue;
                }
                delete_owned_dependencies($pdo, $itemType, (int) $itemId);
                $remove->execute([$itemId]);
                $counts[$itemType] = ($counts[$itemType] ?? 0) + 1;
            }
        }
        delete_owned_dependencies($pdo, $type, $id);
        $pdo->prepare('DELETE FROM ' . $def['table'] . ' WHERE id = ?')->execute([$id]);
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
    $parts = [];
    foreach ($counts as $itemType => $count) {
        $parts[] = mb_strtolower((string) entity_definition($itemType)['title']) . ': ' . $count;
    }
    return t('Usunięto') . ': ' . mb_strtolower((string) $def['singular']) . ($parts ? ' ' . t('oraz elementy należące wyłącznie do tego wpisu') . ' – ' . implode(', ', $parts) : '') . '.'
         . (count($plan['keep']) ? ' ' . t('Zostało elementów współdzielonych') . ': ' . count($plan['keep']) . '.' : '')
         . ($skipped ? ' ' . t('Pominięto (brak prawa usuwania)') . ': ' . $skipped . '.' : '')
         . ($GLOBALS['sysmon_delete_notes'] ? ' ' . implode(' ', array_unique($GLOBALS['sysmon_delete_notes'])) : '');
}

/** Ekran przed usunięciem firmy / projektu: co zniknie razem z nim, a co zostanie i dlaczego. */
function render_delete_confirmation(string $type, int $id, array $def, array $plan): string
{
    $pdo = db();
    $name = entity_display_name($type, $id) ?: '#' . $id;
    $what = mb_strtolower((string) $def['singular']);
    $total = array_sum(array_map('count', $plan['delete']));
    $back = 'index.php?page=entity&type=' . $type . '&action=edit&id=' . $id;
    $link = function (string $itemType, int $itemId, string $label): string {
        return isset(sysmon_all_types()[$itemType]) ? entity_link($itemType, $itemId, $label) : e($label);
    };
    ob_start();
    ?>
    <div class="card card-outline card-danger">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-trash mr-2"></i><?= te('Usuwanie:') ?> <?= e($what) ?> <?= te('„') ?><?= e($name) ?><?= te('”') ?></h3></div>
        <div class="card-body">
            <p><?= th('Razem z tym wpisem mogą zniknąć elementy, które należą <strong>wyłącznie do tego wpisu</strong>. Elementy przypisane także do innego projektu zostają – tracą tylko to przypisanie. Tej operacji nie da się cofnąć.') ?></p>
            <div class="row">
                <div class="col-lg-6">
                    <h6 class="text-danger"><i class="fas fa-minus-circle mr-1"></i><?= te('Zostanie usunięte') ?> (<?= (int) $total ?>)</h6>
                    <?php if (!$total): ?><p class="text-muted"><?= te('Nic poza samym wpisem.') ?></p><?php endif; ?>
                    <?php foreach (cleanup_delete_order() as $itemType): ?>
                        <?php if (empty($plan['delete'][$itemType])) { continue; } ?>
                        <div class="mb-2">
                            <div class="text-muted small text-uppercase"><?= e((string) entity_definition($itemType)['title']) ?> (<?= count($plan['delete'][$itemType]) ?>)</div>
                            <ul class="list-unstyled mb-0">
                                <?php foreach ($plan['delete'][$itemType] as $itemId => $label): ?>
                                    <?php $below = count(cleanup_tree($pdo, $itemType, (int) $itemId)); ?>
                                    <li><?= $link($itemType, (int) $itemId, (string) $label) ?><?= $below ? ' <span class="text-muted small">+ ' . te('elementy podrzędne') . ': ' . $below . '</span>' : '' ?></li>
                                <?php endforeach; ?>
                            </ul>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="col-lg-6">
                    <h6 class="text-success"><i class="fas fa-check-circle mr-1"></i><?= te('Zostaje') ?> (<?= count($plan['keep']) ?>)</h6>
                    <?php if (!$plan['keep']): ?><p class="text-muted"><?= te('Brak elementów współdzielonych.') ?></p><?php endif; ?>
                    <ul class="list-unstyled mb-0">
                        <?php foreach ($plan['keep'] as [$itemType, $itemId, $label, $reason]): ?>
                            <li class="mb-1"><?= $link((string) $itemType, (int) $itemId, (string) $label) ?> <span class="text-muted small">– <?= e((string) $reason) ?></span></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
            <?php if (!empty($plan['delete']['virtual_machines'])): ?>
                <p class="text-muted small mt-3 mb-0"><i class="fas fa-info-circle mr-1"></i><?= te('Maszyny VM odczytywane ze skanu wirtualizatora pojawią się ponownie przy następnym skanie, jeśli nadal istnieją na wirtualizatorze.') ?></p>
            <?php endif; ?>
        </div>
        <div class="card-footer">
            <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=delete&id=<?= (int) $id ?>" class="d-inline">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <button type="submit" name="mode" value="cascade" class="btn btn-danger" onclick="return confirm(<?= tj('Usunąć {what} razem z wymienionymi elementami ({n})? Tego nie da się cofnąć.', ['what' => $what, 'n' => (int) $total]) ?>)"><i class="fas fa-trash mr-1"></i><?= te('Usuń razem z tym, co należy tylko do tego wpisu') ?></button>
                <?php if ($type !== 'companies'): ?>
                    <button type="submit" name="mode" value="only" class="btn btn-default ml-2"><i class="fas fa-unlink mr-1"></i><?= te('Usuń tylko') ?> <?= e($what) ?><?= !empty($plan['delete']['tasks']) ? ' ' . te('i jego zadania') : '' ?>, <?= te('elementy zostaw') ?></button>
                <?php endif; ?>
            </form>
            <a class="btn btn-default ml-2" href="<?= e($back) ?>"><?= te('Anuluj') ?></a>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function delete_owned_dependencies(PDO $pdo, string $type, int $id): string
{
    // Najpierw powiązania, historia, zdjęcia i dostępy: dla samego elementu i dla każdego elementu podrzędnego,
    // który zniknie razem z nim (VM pod wirtualizatorem, aplikacje na VM, interfejsy i sieci WiFi urządzenia...).
    $tree = cleanup_tree($pdo, $type, $id);
    $notes = [];
    $counts = [];
    foreach (array_merge($tree, [[$type, $id]]) as [$itemType, $itemId]) {
        $notes = array_merge($notes, cleanup_entity_links($pdo, $itemType, $itemId));
    }
    foreach ($tree as [$itemType]) {
        $counts[$itemType] = ($counts[$itemType] ?? 0) + 1;
    }
    $parts = [];
    foreach ($counts as $itemType => $count) {
        $parts[] = mb_strtolower((string) (entity_definition($itemType)['title'] ?? $itemType)) . ': ' . $count;
    }
    $report = ($parts ? t('Razem z tym wpisem usunięto') . ' – ' . implode(', ', $parts) . '. ' : '') . implode(' ', $notes);
    $GLOBALS['sysmon_delete_notes'] = array_merge($GLOBALS['sysmon_delete_notes'] ?? [], $notes);

    if ($type === 'vlans' || $type === 'tags' || $type === 'projects' || $type === 'contacts' || $type === 'licenses' || in_array($type, ['tasks', 'documents', 'document_types', 'job_functions', 'network_zones', 'sim_cards'], true)) {
        return $report;     // słowniki: wszystko załatwiło sprzątanie powiązań
    }

    if ($type === 'physical_servers') {
        $hypervisorIds = ids_for($pdo, 'SELECT id FROM hypervisors WHERE physical_server_id = ?', [$id]);
        $vmIds = $hypervisorIds ? ids_for($pdo, 'SELECT id FROM virtual_machines WHERE hypervisor_id IN (' . placeholders($hypervisorIds) . ')', $hypervisorIds) : [];

        foreach ($vmIds as $vmId) {
            delete_virtual_machine_dependencies($pdo, $vmId);
        }
        foreach ($hypervisorIds as $hypervisorId) {
            delete_hypervisor_dependencies($pdo, $hypervisorId);
        }

        delete_rows($pdo, 'virtual_machines', 'hypervisor_id', $hypervisorIds);
        delete_rows($pdo, 'hypervisors', 'physical_server_id', [$id]);
        delete_rows($pdo, 'agent_scan_results', 'agent_host_id', ids_for($pdo, 'SELECT id FROM agent_hosts WHERE physical_server_id = ?', [$id]));
        delete_rows($pdo, 'agent_hosts', 'physical_server_id', [$id]);
        delete_rows($pdo, 'access_credentials', 'physical_server_id', [$id]);
        delete_rows($pdo, 'discovered_ports', 'physical_server_id', [$id]);
        delete_rows($pdo, 'physical_server_networks', 'physical_server_id', [$id]);
        delete_rows($pdo, 'physical_server_users', 'physical_server_id', [$id]);
        delete_rows($pdo, 'physical_server_partitions', 'physical_server_id', [$id]);
        delete_rows($pdo, 'server_components', 'physical_server_id', [$id]);
        return $report;
    }

    if ($type === 'hypervisors') {
        $vmIds = ids_for($pdo, 'SELECT id FROM virtual_machines WHERE hypervisor_id = ?', [$id]);
        foreach ($vmIds as $vmId) {
            delete_virtual_machine_dependencies($pdo, $vmId);
        }
        delete_hypervisor_dependencies($pdo, $id);
        delete_rows($pdo, 'virtual_machines', 'hypervisor_id', [$id]);
        return $report;
    }

    if ($type === 'virtual_machines') {
        delete_virtual_machine_dependencies($pdo, $id);
        return $report;
    }

    if ($type === 'applications') {
        delete_application_dependencies($pdo, $id);
        return $report;
    }

    if ($type === 'wifi_networks') {
        wifi_delete_network($pdo, $id);
        return $report;
    }

    if ($type === 'network_devices') {
        delete_rows($pdo, 'access_credentials', 'network_device_id', [$id]);
        delete_rows($pdo, 'discovered_ports', 'network_device_id', [$id]);
        delete_rows($pdo, 'network_device_interfaces', 'network_device_id', [$id]);
        delete_rows($pdo, 'network_device_users', 'network_device_id', [$id]);
        wifi_delete_for_device($pdo, $id);
        delete_by_sql($pdo, 'DELETE FROM network_links WHERE from_device_id = ? OR to_device_id = ?', [$id, $id]);
        delete_by_sql($pdo, 'UPDATE physical_server_networks SET switch_device_id = NULL, switch_port = NULL WHERE switch_device_id = ?', [$id]);
        return $report;
    }

    return $report;
}

function delete_virtual_machine_dependencies(PDO $pdo, int $vmId): void
{
    $applicationIds = ids_for($pdo, 'SELECT id FROM applications WHERE virtual_machine_id = ?', [$vmId]);
    foreach ($applicationIds as $applicationId) {
        delete_application_dependencies($pdo, $applicationId);
    }

    $agentIds = ids_for($pdo, 'SELECT id FROM agent_hosts WHERE virtual_machine_id = ?', [$vmId]);
    delete_rows($pdo, 'agent_scan_results', 'agent_host_id', $agentIds);
    delete_rows($pdo, 'agent_hosts', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'access_credentials', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'applications', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'discovered_ports', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'system_virtual_machines', 'virtual_machine_id', [$vmId]);     // dawne powiązania (tabela sprzed scalenia z projektami)
    delete_rows($pdo, 'virtual_machine_networks', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'virtual_machine_partitions', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'virtual_machine_users', 'virtual_machine_id', [$vmId]);
    delete_by_sql($pdo, 'DELETE FROM vlan_members WHERE member_type = "virtual_machine" AND member_id = ?', [$vmId]);
}

function delete_hypervisor_dependencies(PDO $pdo, int $hypervisorId): void
{
    delete_rows($pdo, 'access_credentials', 'hypervisor_id', [$hypervisorId]);
    delete_rows($pdo, 'discovered_ports', 'hypervisor_id', [$hypervisorId]);
    delete_rows($pdo, 'hypervisor_users', 'hypervisor_id', [$hypervisorId]);
    delete_by_sql($pdo, 'DELETE FROM vlan_members WHERE member_type = "hypervisor" AND member_id = ?', [$hypervisorId]);
}

function delete_application_dependencies(PDO $pdo, int $applicationId): void
{
    delete_rows($pdo, 'access_credentials', 'application_id', [$applicationId]);
    delete_rows($pdo, 'application_users', 'application_id', [$applicationId]);
    delete_rows($pdo, 'system_applications', 'application_id', [$applicationId]);
}

function ids_for(PDO $pdo, string $sql, array $params = []): array
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
}

function delete_rows(PDO $pdo, string $table, string $field, array $ids): void
{
    $ids = array_values(array_unique(array_map('intval', $ids)));
    if (!$ids) {
        return;
    }

    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $safeField = preg_replace('/[^a-z0-9_]/i', '', $field);
    if (!table_has_column($pdo, $safeTable, $safeField)) {
        return;
    }

    delete_by_sql($pdo, "DELETE FROM {$safeTable} WHERE {$safeField} IN (" . placeholders($ids) . ')', $ids);
}

function table_has_column(PDO $pdo, string $table, string $field): bool
{
    static $cache = [];
    $key = "{$table}.{$field}";
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }

    $stmt = $pdo->prepare('
        SELECT COUNT(*)
        FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = ?
          AND COLUMN_NAME = ?
    ');
    $stmt->execute([$table, $field]);
    $cache[$key] = (int) $stmt->fetchColumn() > 0;
    return $cache[$key];
}

function delete_by_sql(PDO $pdo, string $sql, array $params = []): void
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
}

function placeholders(array $values): string
{
    return implode(',', array_fill(0, count($values), '?'));
}

function column_label(array $def, string $column): string
{
    return $def['fields'][$column]['label'] ?? ($def['column_labels'][$column] ?? ucfirst(str_replace('_', ' ', $column)));
}

function render_cell(array $def, string $column, mixed $value, array $row = []): string
{
    if ($column === 'ipam_summary') {
        return ipam_summary_html($row);
    }
    if ($column === 'zones') {
        return zones_badges((string) $def['table'], (int) ($row['id'] ?? 0));
    }
    if ($column === 'found_by') {
        return found_by_badges((string) $def['table'], (int) ($row['id'] ?? 0));
    }
    $meta = $def['fields'][$column] ?? [];

    if ($column === 'os_name' && ($value === null || $value === '') && isset(versions_types()[$def['table'] ?? ''])) {
        [$guess] = versions_os_of((string) $def['table'], $row);
        return $guess !== '' ? '<span class="text-muted" title="' . te('Nazwa podana przez wirtualizator – dokładny system i wersję zapisze skan agentem') . '">' . e($guess) . '</span>' : '';
    }
    if (in_array($column, ['rx_bps', 'tx_bps'], true)) {
        return $value === null || $value === '' ? '' : e(netdev_rate_label($value));
    }
    if ($column === 'access_vlan') {
        return $value ? vlan_link_by_tag($value) : '';
    }
    if ($column === 'allowed_vlans' && $value) {
        $html = '';
        foreach (array_slice(vlan_expand_list((string) $value), 0, 24) as $tag) {
            $html .= '<span class="mr-1">' . vlan_link_by_tag($tag) . '</span>';
        }
        return $html !== '' ? $html : e((string) $value);
    }
    if ($column === 'vm_total') {
        return $value === null ? '' : (string) (int) $value;
    }
    if ($column === 'vlan_tags') {
        // Połączenia: numery VLANów jako linki; access pokazuje swój jeden VLAN.
        $tags = vlan_expand_list((string) $value);
        if (!$tags && !empty($row['vlan_id'])) {
            return entity_link('vlans', (int) $row['vlan_id']);
        }
        $html = '';
        foreach ($tags as $tag) {
            $html .= '<span class="mr-1">' . vlan_link_by_tag($tag) . '</span>';
        }
        if (!empty($row['native_vlan'])) {
            $html .= '<span class="text-muted small">' . te('natywny') . ' ' . (int) $row['native_vlan'] . '</span>';
        }
        return $html !== '' ? $html : '<span class="text-muted">' . e((string) $value) . '</span>';
    }
    if (in_array($column, ['valid_to', 'support_until'], true) && ($def['table'] ?? '') === 'licenses') {
        return $column === 'valid_to' ? license_status_badge($value ? (string) $value : null) : e((string) $value);
    }
    if (in_array($column, ['email', 'contact_email', 'support_email'], true) && $value) {
        return '<a href="mailto:' . e((string) $value) . '">' . e((string) $value) . '</a>';
    }

    if (($meta['type'] ?? '') === 'select' && $value) {
        // Wskazanie na inny element: link do jego szczegółów z ikoną szybkiego podglądu.
        if (empty($row['_plain']) && isset(sysmon_all_types()[$meta['ref']])) {
            return entity_link($meta['ref'], (int) $value);
        }
        return e(row_label((int) $value, $meta['ref'], $meta['label_field'] ?? 'name'));
    }

    if (isset($def['handler']) && ($special = ($def['handler'] . '_cell')($column, $value, $row)) !== null) {
        return $special;
    }

    if (($meta['type'] ?? '') === 'select_static' && $value) {
        return e($meta['options'][$value] ?? (string) $value);
    }

    if ($column === 'model' && in_array(($def['table'] ?? ''), ['physical_servers', 'network_devices'], true) && $value) {
        // Model jest klikalny jak IP: wyszukiwanie po modelu w całym portalu.
        return '<a href="index.php?page=search&q=' . rawurlencode((string) $value) . '" title="' . te('Szukaj tego modelu w portalu') . '">' . e((string) $value) . '</a>';
    }
    if (in_array($column, ['ip_address', 'management_ip'], true)) {
        return ip_link((string) $value, false);
    }
    if (str_ends_with($column, '_usage_percent')) {
        return usage_bar($value);
    }
    if ($column === 'power_state') {
        return $value ? power_state_badge((string) $value) : '';
    }
    if ($column === 'vlan_id' && $value) {
        return entity_link('vlans', (int) $value);
    }
    if ($column === 'cidr' && $value) {
        return '<code>' . e((string) $value) . '</code>';
    }
    if (($def['table'] ?? '') === 'wifi_networks') {
        if ($column === 'enabled') {
            return empty($row['_plain']) ? wifi_status_badge(['enabled' => $value]) : e($value ? t('włączona') : t('wyłączona'));
        }
        if ($column === 'source') {
            return '<span class="text-muted small">' . ($value === 'scan' ? te('skan') : te('ręcznie')) . '</span>';
        }
        if ($column === 'ssid' && empty($row['_plain'])) {
            return '<i class="fas fa-wifi text-muted mr-1"></i>' . e((string) $value);
        }
    }

    if ($column === 'criticality') {
        return criticality_badge($value === null ? null : (string) $value);
    }

    // Teksty, które zapisał sam portal (notatka ze skanu, opis roli konta), wyświetlamy w języku osoby.
    if (in_array($column, ['notes', 'hardware_version', 'description', 'role', 'security', 'category', 'detail', 'source_host', 'interface_name', 'origin', 'reason', 'vendor', 'seen_from', 'vlan'], true)) {
        return e(td((string) $value));
    }

    return e((string) $value);
}



function render_hypervisor_inventory_panel(string $type, int $resourceId): string
{
    if ($type !== 'hypervisors') {
        return '';
    }

    $stmt = db()->prepare('SELECT * FROM hypervisors WHERE id = ?');
    $stmt->execute([$resourceId]);
    $hypervisor = $stmt->fetch();
    if (!$hypervisor) {
        return '';
    }

    $inventory = [];
    if (!empty($hypervisor['inventory_json'])) {
        $decoded = json_decode((string) $hypervisor['inventory_json'], true);
        if (is_array($decoded)) {
            $inventory = $decoded;
        }
    }
    $datastores = is_array($inventory['datastores'] ?? null) ? $inventory['datastores'] : [];

    $vmStmt = db()->prepare('SELECT * FROM virtual_machines WHERE hypervisor_id = ? ORDER BY FIELD(power_state, "poweredOn") DESC, name');
    $vmStmt->execute([$resourceId]);
    $vms = $vmStmt->fetchAll();

    $vmTotal = $hypervisor['vm_total'] ?? count($vms);
    $vmRunning = $hypervisor['vm_running'] ?? count(array_filter($vms, fn ($vm) => strtolower((string) ($vm['power_state'] ?? '')) === 'poweredon'));

    ob_start();
    ?>
    <div class="card" id="hypervisor-inventory">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-layer-group mr-1"></i><?= te('Podsumowanie wirtualizatora') ?></h3>
            <?php if (!empty($hypervisor['last_agent_scan_at'])): ?>
                <div class="card-tools text-muted small"><?= te('Ostatni skan:') ?> <?= e($hypervisor['last_agent_scan_at']) ?></div>
            <?php endif; ?>
        </div>
        <div class="card-body">
            <div class="row">
                <?= render_metric_box('CPU', $hypervisor['cpu_usage_percent'] ?? null, '%') ?>
                <?= render_metric_box('RAM', $hypervisor['memory_usage_percent'] ?? null, '%') ?>
                <?= render_metric_box(t('Datastore'), $hypervisor['storage_usage_percent'] ?? null, '%') ?>
                <div class="col-md-3 col-sm-6 mb-3">
                    <div class="border rounded p-3 h-100">
                        <div class="text-muted small"><?= te('Maszyny VM') ?></div>
                        <div class="h4 mb-0"><?= (int) $vmRunning ?> / <?= (int) $vmTotal ?></div>
                        <div class="text-muted small"><?= te('uruchomione / wszystkie') ?></div>
                    </div>
                </div>
            </div>

            <?php if ($datastores): ?>
                <h5 class="mt-2"><?= te('Datastore\'y') ?></h5>
                <div class="table-responsive mb-3">
                    <table class="table table-sm table-striped mb-0">
                        <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Typ') ?></th><th><?= te('Mount') ?></th><th><?= te('Rozmiar') ?></th><th><?= te('Wolne') ?></th><th><?= te('Zajętość') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($datastores as $datastore): ?>
                            <tr>
                                <td><?= e($datastore['name'] ?? '') ?></td>
                                <td><?= e($datastore['type'] ?? '') ?></td>
                                <td><code><?= e($datastore['mount'] ?? '') ?></code></td>
                                <td><?= e(format_bytes_label($datastore['size_bytes'] ?? null)) ?></td>
                                <td><?= e(format_bytes_label($datastore['free_bytes'] ?? null)) ?></td>
                                <td><?= e((string) ($datastore['used_percent'] ?? '')) ?><?= isset($datastore['used_percent']) && $datastore['used_percent'] !== '' ? '%' : '' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>

            <h5><?= te('Maszyny VM na wirtualizatorze') ?></h5>
            <div class="table-responsive">
                <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="10">
                    <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Stan') ?></th><th><?= te('Guest OS') ?></th><th>IP</th><th><?= te('vCPU') ?></th><th>RAM</th><th><?= te('Dysk') ?></th><th><?= te('VMX / ścieżka') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($vms as $vm): ?>
                        <tr>
                            <td><a href="index.php?page=entity&type=virtual_machines&action=edit&id=<?= (int) $vm['id'] ?>"><?= e($vm['name']) ?></a></td>
                            <td><?= badge((string) ($vm['power_state'] ?: t('brak')), strtolower((string) $vm['power_state']) === 'poweredon' ? 'success' : 'secondary') ?></td>
                            <td><?= e($vm['guest_os'] ?: $vm['os_type']) ?></td>
                            <td><code><?= e($vm['ip_address']) ?></code></td>
                            <td><?= e((string) $vm['cpu_count']) ?></td>
                            <td><?= $vm['ram_gb'] ? (int) $vm['ram_gb'] . ' GB' : '' ?></td>
                            <td><?= $vm['storage_gb'] ? (int) $vm['storage_gb'] . ' GB' : '' ?></td>
                            <td><code><?= e($vm['hypervisor_path']) ?></code></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$vms): ?><tr><td colspan="8" class="text-muted"><?= te('Brak VM zaimportowanych z inventory wirtualizatora.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function render_metric_box(string $label, mixed $value, string $suffix): string
{
    $value = is_numeric($value) ? max(0, min(100, (int) $value)) : null;
    $stateClass = $value === null ? 'muted' : ($value >= 90 ? 'danger' : ($value >= 75 ? 'warning' : 'good'));
    ob_start();
    ?>
    <div class="col-md-3 col-sm-6 mb-3">
        <div class="hv-gauge-card">
            <div class="hv-gauge hv-gauge-<?= e($stateClass) ?>" style="--value: <?= $value === null ? 0 : $value ?>;">
                <div class="hv-gauge-inner">
                    <span><?= $value === null ? '-' : $value . e($suffix) ?></span>
                </div>
            </div>
            <div class="hv-gauge-label"><?= e($label) ?></div>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function format_bytes_label(mixed $bytes): string
{
    $bytes = is_numeric($bytes) ? (float) $bytes : 0.0;
    if ($bytes <= 0) {
        return '';
    }
    $units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    $idx = 0;
    while ($bytes >= 1024 && $idx < count($units) - 1) {
        $bytes /= 1024;
        $idx++;
    }
    return round($bytes, $idx >= 3 ? 1 : 0) . ' ' . $units[$idx];
}

function resource_access_meta(string $type): ?array
{
    return [
        'network_devices' => ['table' => 'network_device_users', 'field' => 'network_device_id', 'title' => t('Dostępy do routera/switcha')],
        'hypervisors' => ['table' => 'hypervisor_users', 'field' => 'hypervisor_id', 'title' => t('Dostępy do wirtualizatora')],
        'virtual_machines' => ['table' => 'virtual_machine_users', 'field' => 'virtual_machine_id', 'title' => t('Dostępy do maszyny VM')],
        'applications' => ['table' => 'application_users', 'field' => 'application_id', 'title' => t('Dostępy do aplikacji')],
        'physical_servers' => ['table' => 'physical_server_users', 'field' => 'physical_server_id', 'title' => t('Konta na serwerze')],
        'projects' => ['table' => 'project_users', 'field' => 'project_id', 'title' => t('Konta projektu')],
    ][$type] ?? null;
}

function render_resource_access_panel(string $type, int $resourceId): string
{
    $meta = resource_access_meta($type);
    if (!$meta) {
        return '';
    }

    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $meta['table']);
    $safeField = preg_replace('/[^a-z0-9_]/i', '', $meta['field']);
    $stmt = db()->prepare("SELECT * FROM {$safeTable} WHERE {$safeField} = ? ORDER BY active DESC, is_root DESC, access_level, login");
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="resource-access">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-key mr-1"></i><?= e($meta['title']) ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=<?= e($meta['table']) ?>&action=new&<?= e($meta['field']) ?>=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj dostęp') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped access-table mb-0 sysmon-data-table">
                <thead><tr><th><?= te('Login') ?></th><th><?= te('Hasło') ?></th><th><?= te('Osoba') ?></th><th><?= te('Funkcja') ?></th><th><?= te('Poziom') ?></th><th><?= te('Root') ?></th><th><?= te('Techniczny') ?></th><th><?= te('Protokół') ?></th><th><?= te('Status') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><code><?= e($row['login']) ?></code></td>
                        <td><?= account_secret_mask($meta['table'], $row) ?></td>
                        <td><?= e(trim(($row['first_name'] ?? '') . ' ' . ($row['last_name'] ?? ''))) ?><br><small><?= e($row['email']) ?></small></td>
                        <td><?= badge(job_functions()[(int) ($row['function_id'] ?? 0)] ?? '', 'info') ?></td>
                        <td><?= badge($row['access_level'] ?? 'user', ($row['access_level'] ?? 'user') === 'admin' ? 'danger' : 'secondary') ?></td>
                        <td><?= !empty($row['is_root']) ? badge('root', 'danger') : '' ?></td>
                        <td><?= !empty($row['is_technical']) ? badge(t('techniczny'), 'warning') : '' ?></td>
                        <td><?= e($row['protocol']) ?><?= $row['port'] ? ':' . (int) $row['port'] : '' ?></td>
                        <td><?= (int) $row['active'] === 1 ? badge(t('aktywny'), 'success') : badge(t('wyłączony'), 'secondary') ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=<?= e($meta['table']) ?>&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="10" class="text-muted"><?= te('Brak przypisanych dostępów.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function render_virtual_machine_interfaces_panel(string $type, int $resourceId): string
{
    if ($type !== 'virtual_machines') {
        return '';
    }

    $stmt = db()->prepare('SELECT vmn.*, n.name AS network_name, n.cidr, n.gateway, n.zone_id, v.vlan_tag, v.name AS vlan_name
        FROM virtual_machine_networks vmn
        JOIN networks n ON n.id = vmn.network_id
        LEFT JOIN vlans v ON v.id = n.vlan_id
        WHERE vmn.virtual_machine_id = ?
        ORDER BY vmn.interface_name, vmn.ip_address');
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="vm-interfaces">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-ethernet mr-1"></i><?= te('Interfejsy, adresy IP i VLANy VM') ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=virtual_machine_networks&action=new&virtual_machine_id=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj interfejs') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="10">
                <thead><tr><th><?= te('Interfejs') ?></th><th><?= te('Adres IP') ?></th><th><?= te('Sieć') ?></th><th>VLAN</th><th>MAC</th><th><?= te('Porty') ?></th><th><?= te('Firewall') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><code><?= e(td($row['interface_name'])) ?></code></td>
                        <td><?= ip_link($row['ip_address'], false) ?></td>
                        <td><?= entity_link('networks', (int) $row['network_id'], $row['network_name'], 'network-members') ?><br><small class="text-muted"><?= e($row['cidr']) ?><?= $row['gateway'] ? ' / GW ' . e($row['gateway']) : '' ?><?= $row['zone_id'] ? ' / ' . zone_badge((int) $row['zone_id']) : '' ?></small></td>
                        <td><?= $row['vlan_tag'] ? vlan_link_by_tag($row['vlan_tag']) : '<span class="text-muted">' . te('brak') . '</span>' ?></td>
                        <td><code><?= e($row['mac_address']) ?></code></td>
                        <td><?= e($row['open_ports']) ?></td>
                        <td><?= e($row['firewall_profile']) ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=virtual_machine_networks&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak interfejsów VM. Import agenta albo dodanie ręczne utworzy tu wiele adresów IP/VLANów.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}


function render_virtual_machine_ports_panel(string $type, int $resourceId): string
{
    if ($type !== 'virtual_machines') {
        return '';
    }

    $stmt = db()->prepare('SELECT dp.*, a.name AS application_name, a.type AS application_type, a.version AS application_version
        FROM discovered_ports dp
        LEFT JOIN applications a ON a.virtual_machine_id = dp.virtual_machine_id AND a.port = dp.port
        WHERE dp.virtual_machine_id = ?
        ORDER BY dp.protocol, dp.port, dp.ip_address');
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="vm-ports">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-door-open mr-1"></i><?= te('Otwarte porty, usługi i procesy VM') ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=discovered_ports&action=new&virtual_machine_id=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj port') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="10">
                <thead><tr><th>IP</th><th><?= te('Protokół') ?></th><th><?= te('Port') ?></th><th><?= te('Proces / usługa z netstat/ss') ?></th><th><?= te('Aplikacja') ?></th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><code><?= e($row['ip_address']) ?></code></td>
                        <td><?= badge($row['protocol'], $row['protocol'] === 'tcp' ? 'primary' : 'secondary') ?></td>
                        <td><strong><?= (int) $row['port'] ?></strong></td>
                        <td><code class="service-code"><?= e($row['service_name']) ?></code></td>
                        <td>
                            <?php if ($row['application_name']): ?>
                                <?= e($row['application_name']) ?><br><small class="text-muted"><?= e(trim(($row['application_type'] ?? '') . ' ' . ($row['application_version'] ?? ''))) ?></small>
                            <?php else: ?>
                                <span class="text-muted"><?= te('brak powiązanej aplikacji po porcie') ?></span>
                            <?php endif; ?>
                        </td>
                        <td><?= badge($row['source'] ?? 'manual', ($row['source'] ?? '') === 'agent' ? 'info' : 'secondary') ?></td>
                        <td><?= e($row['last_seen_at']) ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=discovered_ports&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak wykrytych portów. Import agenta wypełni listę z ss/netstat.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function render_machine_partitions_panel(string $type, int $resourceId): string
{
    $config = [
        'virtual_machines' => ['table' => 'virtual_machine_partitions', 'field' => 'virtual_machine_id', 'entity' => 'virtual_machine_partitions', 'title' => t('Partycje i zajętość dysków VM')],
        'physical_servers' => ['table' => 'physical_server_partitions', 'field' => 'physical_server_id', 'entity' => 'physical_server_partitions', 'title' => t('Partycje i zajętość dysków serwera')],
    ][$type] ?? null;
    if (!$config) {
        return '';
    }

    $stmt = db()->prepare("SELECT * FROM {$config['table']} WHERE {$config['field']} = ? ORDER BY mount_point, filesystem");
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="machine-partitions">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-hdd mr-1"></i><?= e($config['title']) ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=<?= e($config['entity']) ?>&action=new&<?= e($config['field']) ?>=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj partycję') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="10">
                <thead><tr><th><?= te('Mount') ?></th><th><?= te('System plików') ?></th><th><?= te('Rozmiar') ?></th><th><?= te('Zajęte') ?></th><th><?= te('Zajętość') ?></th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <?php $percent = max(0, min(100, (int) ($row['used_percent'] ?? 0))); ?>
                    <tr>
                        <td><code><?= e($row['mount_point']) ?></code></td>
                        <td><?= e($row['filesystem']) ?></td>
                        <td><?= e($row['size_text']) ?></td>
                        <td><?= e($row['used_text']) ?></td>
                        <td style="min-width: 150px;">
                            <div class="progress progress-xs"><div class="progress-bar bg-<?= e(partition_bar_class($percent)) ?>" style="width: <?= $percent ?>%"></div></div>
                            <small><?= $percent ?>%</small>
                        </td>
                        <td><?= badge($row['source'] ?? 'manual', ($row['source'] ?? '') === 'agent' ? 'info' : 'secondary') ?></td>
                        <td><?= e($row['last_seen_at']) ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=<?= e($config['entity']) ?>&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak partycji. Import agenta wypełni listę z df.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function partition_bar_class(int $percent): string
{
    if ($percent >= 90) {
        return 'danger';
    }
    if ($percent >= 75) {
        return 'warning';
    }
    return 'success';
}


function vlan_mode_badge(string $mode): string
{
    $classes = ['access' => 'primary', 'tagged' => 'info', 'untagged' => 'primary', 'native' => 'secondary', 'svi' => 'success', 'subinterface' => 'success', 'portgroup' => 'warning', 'bridge' => 'secondary', 'defined' => 'light', 'other' => 'secondary'];
    $labels = ['defined' => t('zdefiniowany'), 'portgroup' => 'portgroup', 'svi' => 'SVI (L3)', 'subinterface' => t('subinterfejs')];
    return badge($labels[$mode] ?? $mode, $classes[$mode] ?? 'secondary');
}

/** Widok VLANu: wszystkie urządzenia, które go mają (switche, routery, firewalle, serwery, wirtualizatory, VM). */
function render_vlan_members_panel(string $type, int $vlanId): string
{
    if ($type !== 'vlans') {
        return '';
    }
    $stmt = db()->prepare('SELECT * FROM vlan_members WHERE vlan_id = ? ORDER BY FIELD(member_type, "network_device", "physical_server", "hypervisor", "virtual_machine"), member_id, interface_name');
    $stmt->execute([$vlanId]);
    $grouped = [];
    foreach ($stmt->fetchAll() as $row) {
        $grouped[$row['member_type'] . ':' . $row['member_id']][] = $row;
    }

    $options = [
        'network_device' => [t('Urządzenia sieciowe'), 'SELECT id, name AS label FROM network_devices ORDER BY name'],
        'physical_server' => [t('Serwery fizyczne'), 'SELECT id, hostname AS label FROM physical_servers ORDER BY hostname'],
        'hypervisor' => [t('Wirtualizatory'), 'SELECT id, name AS label FROM hypervisors ORDER BY name'],
        'virtual_machine' => [t('Maszyny VM'), 'SELECT id, name AS label FROM virtual_machines ORDER BY name'],
    ];

    ob_start();
    ?>
    <div class="card" id="vlan-members">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-sitemap mr-1"></i><?= te('Urządzenia w tym VLANie') ?> (<?= count($grouped) ?>)</h3>
        </div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="vlan-members" data-title="<?= te('Urządzenia w VLANie') ?>">
                <thead><tr><th><?= te('Urządzenie') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Interfejsy / tryb') ?></th><th>IP</th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio widziany') ?></th></tr></thead>
                <tbody>
                <?php foreach ($grouped as $rows): ?>
                    <?php $first = $rows[0]; $label = vlan_member_label($first['member_type'], (int) $first['member_id']); ?>
                    <tr>
                        <td><a href="<?= e($label['url']) ?>"><?= e($label['label']) ?></a></td>
                        <td><?= e($label['kind']) ?></td>
                        <td class="text-wrap">
                            <?php foreach ($rows as $row): ?>
                                <div>
                                    <?= $row['interface_name'] !== '' ? '<code>' . e(td($row['interface_name'])) . '</code> ' : '' ?><?= vlan_mode_badge($row['mode']) ?>
                                    <?php if ($row['source'] === 'manual'): ?>
                                        <a class="text-danger ml-1" href="index.php?page=entity&type=vlans&action=delete_member&id=<?= (int) $vlanId ?>&member_id=<?= (int) $row['id'] ?>" onclick="return confirm(<?= tj('Usunąć ręczne przypisanie?') ?>)"><i class="fas fa-times"></i></a>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </td>
                        <td><?= e(implode(', ', array_unique(array_filter(array_column($rows, 'ip_address'))))) ?></td>
                        <td><?= e(implode(', ', array_unique(array_column($rows, 'source')))) ?></td>
                        <td><?= e(max(array_column($rows, 'last_seen_at')) ?? '') ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$grouped): ?>
                    <tr><td colspan="6" class="text-muted"><?= te('Brak urządzeń. VLANy przypisują się automatycznie po skanie (Agenty skanujące) albo dodaj ręcznie poniżej.') ?></td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <form method="post" action="index.php?page=entity&type=vlans&action=add_member&id=<?= (int) $vlanId ?>" class="card-footer">
            <div class="form-row align-items-end">
                <div class="col-md-4">
                    <label class="small mb-1"><?= te('Urządzenie') ?></label>
                    <select class="form-control form-control-sm" name="member" required>
                        <option value="">-- <?= te('wybierz') ?> --</option>
                        <?php foreach ($options as $memberType => [$groupLabel, $sql]): ?>
                            <optgroup label="<?= e($groupLabel) ?>">
                                <?php foreach (db()->query($sql)->fetchAll() as $opt): ?>
                                    <option value="<?= e($memberType . ':' . $opt['id']) ?>"><?= e($opt['label']) ?></option>
                                <?php endforeach; ?>
                            </optgroup>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2"><label class="small mb-1"><?= te('Interfejs') ?></label><input class="form-control form-control-sm" name="interface_name" placeholder="<?= te('np. Gi1/0/1') ?>"></div>
                <div class="col-md-2">
                    <label class="small mb-1"><?= te('Tryb') ?></label>
                    <select class="form-control form-control-sm" name="mode">
                        <?php foreach (['access', 'tagged', 'untagged', 'native', 'svi', 'subinterface', 'portgroup', 'other'] as $mode): ?>
                            <option value="<?= e($mode) ?>"><?= e($mode) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2"><label class="small mb-1">IP</label><input class="form-control form-control-sm" name="ip_address"></div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-plus mr-1"></i><?= te('Przypisz') ?></button></div>
            </div>
        </form>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Widok urządzenia: wszystkie jego VLANy z interfejsami. */
function render_device_vlans_panel(string $type, int $resourceId): string
{
    $memberType = ['network_devices' => 'network_device', 'physical_servers' => 'physical_server', 'hypervisors' => 'hypervisor', 'virtual_machines' => 'virtual_machine'][$type] ?? null;
    if (!$memberType) {
        return '';
    }
    $stmt = db()->prepare('SELECT m.*, v.vlan_tag, v.name AS vlan_name, v.subnet, (SELECT COUNT(DISTINCT m2.member_type, m2.member_id) FROM vlan_members m2 WHERE m2.vlan_id = m.vlan_id) AS devices FROM vlan_members m JOIN vlans v ON v.id = m.vlan_id WHERE m.member_type = ? AND m.member_id = ? ORDER BY v.vlan_tag, m.interface_name');
    $stmt->execute([$memberType, $resourceId]);
    $byVlan = [];
    foreach ($stmt->fetchAll() as $row) {
        $byVlan[(int) $row['vlan_id']][] = $row;
    }

    $ifaces = [];   // pełna tabela interfejsów urządzenia jest w zakładce „Interfejsy”

    ob_start();
    ?>
    <div class="card" id="device-vlans">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-route mr-1"></i><?= te('VLANy urządzenia') ?> (<?= count($byVlan) ?>)</h3></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="device-vlans" data-title="<?= te('VLANy urządzenia') ?>">
                <thead><tr><th>VLAN</th><th><?= te('Nazwa') ?></th><th><?= te('Podsieć') ?></th><th><?= te('Interfejsy / tryb') ?></th><th><?= te('Urządzeń w VLANie') ?></th></tr></thead>
                <tbody>
                <?php foreach ($byVlan as $vlanId => $rows): ?>
                    <tr>
                        <td><a href="index.php?page=entity&type=vlans&action=edit&id=<?= (int) $vlanId ?>#vlan-members"><strong><?= (int) $rows[0]['vlan_tag'] ?></strong></a></td>
                        <td><?= e($rows[0]['vlan_name']) ?></td>
                        <td><?= e($rows[0]['subnet']) ?></td>
                        <td class="text-wrap">
                            <?php foreach ($rows as $row): ?>
                                <span class="mr-2 d-inline-block"><?= $row['interface_name'] !== '' ? '<code>' . e(td($row['interface_name'])) . '</code> ' : '' ?><?= vlan_mode_badge($row['mode']) ?></span>
                            <?php endforeach; ?>
                        </td>
                        <td><?= (int) $rows[0]['devices'] ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$byVlan): ?><tr><td colspan="5" class="text-muted"><?= te('Brak VLANów - przeskanuj urządzenie w Agentach skanujących.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php if ($ifaces): ?>
    <div class="card" id="device-interfaces">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-ethernet mr-1"></i><?= te('Interfejsy') ?> (<?= count($ifaces) ?>)</h3></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-sm table-hover text-nowrap mb-0 sysmon-data-table" data-page-size="50">
                <thead><tr><th><?= te('Interfejs') ?></th><th><?= te('Status') ?></th><th><?= te('Tryb') ?></th><th><?= te('Access VLAN') ?></th><th><?= te('VLANy trunk') ?></th><th>IP</th><th>MAC</th><th><?= te('Opis') ?></th></tr></thead>
                <tbody>
                <?php foreach ($ifaces as $iface): ?>
                    <tr>
                        <td><code><?= e($iface['name']) ?></code></td>
                        <td><?= badge($iface['status'] ?? '', ($iface['status'] ?? '') === 'up' || ($iface['status'] ?? '') === 'connected' ? 'success' : 'secondary') ?></td>
                        <td><?= e($iface['mode']) ?></td>
                        <td><?= e((string) ($iface['access_vlan'] ?? '')) ?></td>
                        <td class="text-wrap" style="max-width: 260px"><?= e($iface['allowed_vlans']) ?></td>
                        <td><?= e($iface['ip_address']) ?></td>
                        <td><?= e($iface['mac_address']) ?></td>
                        <td><?= e($iface['description'] ?? '') ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}
