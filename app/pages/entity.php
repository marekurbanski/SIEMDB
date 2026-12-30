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
        if ($action === 'relation_add' && $isPost && ($_GET['kind'] ?? '') === 'service') {
            service_link_add($type, $id, (int) ($_POST['target_id'] ?? 0));
            redirect($back . '&saved=1#tab-services');
        }
        if ($action === 'relation_remove' && ($_GET['kind'] ?? '') === 'service' && isset($_GET['service_id'])) {
            service_unlink($type, $id, (int) $_GET['service_id']);
            redirect($back . '&deleted=1#tab-services');
        }
        if ($action === 'relation_add' && $isPost) {
            relation_add((string) ($_GET['kind'] ?? ''), $type, $id, (int) ($_POST['target_id'] ?? 0), $_POST['extra'] ?? null);
            redirect($back . '&saved=1#' . (($_GET['kind'] ?? '') === 'license' ? 'tab-licenses' : 'rel-' . preg_replace('/[^a-z]/', '', (string) ($_GET['kind'] ?? ''))));
        }
        if ($action === 'relation_remove' && ($_GET['kind'] ?? '') === 'license' && isset($_GET['license_id'])) {
            license_unlink($type, $id, (int) $_GET['license_id']);
            redirect($back . '&deleted=1#tab-licenses');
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

if ($action === 'delete' && $id && $type === 'company_types' && company_type_is_system($id)) {
    $_SESSION['entity_error'] = t('Typów Dostawca i Klient nie można usunąć – są stałe. Można zmienić ich opis.');
    redirect("index.php?page=entity&type=company_types");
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
    } elseif ($_SERVER['REQUEST_METHOD'] !== 'POST' || !sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        // Sam adres nie usuwa: potrzebny jest formularz z tokenem (przycisk kosza na liście).
        $_SESSION['entity_error'] = t('Usuwanie wymaga potwierdzenia przyciskiem kosza na liście – nic nie usunięto.');
        redirect("index.php?page=entity&type={$type}");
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
        if (($meta['choices'] ?? '') === 'vendor') {
            $value = mb_substr(vendor_posted($field, $value), 0, 120);
        }
        $data[$field] = $value === '' ? null : $value;
    }
    if ($type === 'company_types' && $action === 'edit' && $id && company_type_is_system((int) $id)) {
        unset($data['name']);      // Dostawca i Klient: nazwa stała (po niej działa wybór dostawcy licencji), opis można zmienić
    }
    if ($type === 'network_zones' && ($data['sort_order'] ?? null) === null) {
        // Pusta kolejność: nowa strefa trafia na koniec listy, a przy edycji zostaje dotychczasowa.
        if ($action === 'edit' && $id) {
            unset($data['sort_order']);
        } else {
            $data['sort_order'] = (int) db()->query('SELECT COALESCE(MAX(sort_order), 0) + 10 FROM network_zones')->fetchColumn();
        }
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
    device_write_source('manual');

    if ($action === 'edit' && $id) {
        $sets = array_map(fn ($field) => "{$field} = :{$field}", array_keys($data));
        $stmt = db()->prepare('UPDATE ' . $def['table'] . ' SET ' . implode(', ', $sets) . ' WHERE id = :id');
        $data['id'] = $id;
        $old = db()->prepare('SELECT * FROM ' . $def['table'] . ' WHERE id = ?');
        $old->execute([$id]);
        $before = $old->fetch() ?: [];
        $stmt->execute($data);
        if ($handler !== '') {
            ($handler . '_after_save')((int) $id, $_POST);
        }
        versions_log_os(db(), $type, (int) $id);     // ręczna zmiana systemu / wersji trafia do historii wersji
        device_manual_save(db(), $def['table'], (int) $id, $before, $data);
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

    $formHtml = entity_edit_form_html($type, (int) $id, $row);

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
if ($type === 'licenses' && !empty($_GET['expiring'])) {
    // Do odnowienia: aktywne po terminie albo w oknie powiadomienia (domyślnie 30 dni).
    $expiring = array_flip(array_map(fn ($r) => (int) $r['id'], licenses_expiring()));
    $rows = array_values(array_filter($rows, fn ($listRow) => isset($expiring[(int) $listRow['id']])));
    $message .= '<div class="alert alert-info py-2">' . te('Licencje do odnowienia: aktywne, po terminie albo w oknie powiadomienia (bez ustawionego powiadomienia – 30 dni).') . ' <a href="index.php?page=entity&type=licenses">' . te('Pokaż wszystkie') . '</a></div>';
}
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
            <?php if (in_array($type, entitymerge_types(), true) && user_has('manage_inventory') && ($dupCount = count(array_filter(entitymerge_suspects(db()), fn ($sp) => $sp['type'] === $type)))): ?><a href="index.php?page=hostmerge" class="btn btn-sm btn-warning mr-1" title="<?= te('Adres tych elementów należy już do wykrytego hosta powiązanego z innym elementem tego samego rodzaju – zwykle po scaleniu hostów, z których każdy miał swój element. Sprawdź i scal, żeby urządzenie było w ewidencji tylko raz.') ?>"><i class="fas fa-clone mr-1"></i><?= te('Duble w ewidencji') ?>: <?= (int) $dupCount ?></a><?php endif; ?>
            <?php if ($type === 'tasks'): ?><a href="index.php?page=gantt" class="btn btn-sm btn-default mr-1"><i class="fas fa-stream mr-1"></i><?= te('Wykres Gantta') ?></a><?php endif; ?>
            <?php if ($canCreate): ?>
            <a href="index.php?page=entity&type=<?= e($type) ?>&action=new" class="btn btn-sm btn-primary">
                <i class="fas fa-plus mr-1"></i><?= te('Dodaj') ?>

            </a>
            <?php endif; ?>
        </div>
    </div>
    <form id="entity-delete-form" method="post" class="d-none"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"></form>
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
                        <?php // Usuwanie tylko metodą POST z tokenem: samo otwarcie adresu (robot, wtyczka, skrypt) niczego nie kasuje. ?>
                        <button type="submit" form="entity-delete-form" formaction="index.php?page=entity&type=<?= e($type) ?>&action=delete&id=<?= (int) $row['id'] ?>" class="btn btn-xs btn-danger" title="<?= te('Usuń') ?>" aria-label="<?= te('Usuń') ?>" onclick="return confirm(<?= tj('Usunąć wpis?') ?>)">
                            <i class="fas fa-trash"></i>
                        </button>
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
