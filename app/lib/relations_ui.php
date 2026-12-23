<?php

/**
 * Funkcje i panele powiązań wspólnych: własna nazwa, projekty, kontakty, licencje, zdjęcia, dane zarządzania,
 * układ szafy (U), mapa serwerowni, przeglądy firmy / serwera fizycznego / systemu.
 */

/* ====================== Rejestr typów ====================== */

function sysmon_all_types(): array
{
    return sysmon_entity_types() + [
        'companies' => ['name', t('Firma'), 'fas fa-building'],
        'projects' => ['name', t('Projekt'), 'fas fa-folder-open'],
        'contacts' => ['name', t('Osoba kontaktowa'), 'fas fa-address-card'],
        'licenses' => ['name', t('Licencja'), 'fas fa-certificate'],
        'services' => ['name', t('Usługa'), 'fas fa-concierge-bell'],
        'risks' => ['title', t('Ryzyko'), 'fas fa-exclamation-triangle'],
        'tags' => ['name', 'Tag', 'fas fa-tag'],
        'sim_cards' => ['label', t('Karta SIM'), 'fas fa-sim-card'],
        'tasks' => ['title', t('Zadanie'), 'fas fa-tasks'],
        'documents' => ['title', t('Dokument'), 'fas fa-book'],
    ];
}

/* ====================== Własna nazwa (alias) ====================== */

function entity_aliases(string $type, bool $refresh = false): array
{
    static $cache = [];
    if (!isset($cache[$type]) || $refresh) {
        $stmt = db()->prepare('SELECT entity_id, alias FROM entity_aliases WHERE entity_type = ?');
        $stmt->execute([$type]);
        $cache[$type] = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
    }
    return $cache[$type];
}

function entity_alias(string $type, int $id): ?string
{
    $alias = entity_aliases($type)[$id] ?? null;
    return ($alias !== null && $alias !== '') ? (string) $alias : null;
}

/** Nazwa do wyświetlenia: własna nazwa użytkownika, a gdy jej brak - nazwa z ewidencji/skanu. */
function entity_display_name(string $type, int $id, ?string $fallback = null): string
{
    $alias = entity_alias($type, $id);
    if ($alias !== null) {
        return $alias;
    }
    if ($fallback !== null && $fallback !== '') {
        return $fallback;
    }
    $types = sysmon_all_types();
    return isset($types[$type]) ? row_label($id, $type, $types[$type][0], false) : '#' . $id;
}

function entity_alias_save(string $type, int $id, string $alias): void
{
    $alias = trim($alias);
    if ($alias === '') {
        db()->prepare('DELETE FROM entity_aliases WHERE entity_type = ? AND entity_id = ?')->execute([$type, $id]);
    } else {
        db()->prepare('INSERT INTO entity_aliases (entity_type, entity_id, alias) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE alias = VALUES(alias)')->execute([$type, $id, mb_substr($alias, 0, 190)]);
    }
    entity_aliases($type, true);
}

function render_alias_form(string $type, int $id): string
{
    if (!isset(sysmon_all_types()[$type])) {
        return '';
    }
    $alias = entity_alias($type, $id);
    ob_start();
    ?>
    <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=alias_save&id=<?= (int) $id ?>" class="alias-form mb-3">
        <div class="input-group input-group-sm">
            <div class="input-group-prepend"><span class="input-group-text"><i class="fas fa-tag mr-1"></i><?= te('Własna nazwa') ?></span></div>
            <input class="form-control" name="alias" value="<?= e((string) $alias) ?>" placeholder="<?= te('np. „ESXi produkcja Warszawa” - pokazywana zamiast nazwy ze skanu, nie jest nadpisywana przez skany') ?>">
            <div class="input-group-append"><button class="btn btn-default"><i class="fas fa-save mr-1"></i><?= te('Zapisz nazwę') ?></button></div>
        </div>
    </form>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Projekty / kontakty / licencje ====================== */

function relation_kinds(): array
{
    return [
        'project' => ['table' => 'projects', 'links' => 'project_links', 'fk' => 'project_id', 'title' => t('Projekty'), 'icon' => 'fas fa-folder-open', 'extra' => 'notes', 'extra_label' => t('Rola / uwagi'), 'add' => t('Dopisz do projektu'), 'empty' => t('Element nie należy do żadnego projektu.')],
        'contact' => ['table' => 'contacts', 'links' => 'contact_links', 'fk' => 'contact_id', 'title' => t('Osoby kontaktowe'), 'icon' => 'fas fa-address-card', 'extra' => 'role', 'extra_label' => t('Rola'), 'add' => t('Dopisz osobę'), 'empty' => t('Brak przypisanych osób.')],
        'license' => ['table' => 'licenses', 'links' => 'license_links', 'fk' => 'license_id', 'title' => t('Licencje'), 'icon' => 'fas fa-certificate', 'extra' => 'notes', 'extra_label' => t('Uwagi'), 'add' => t('Przypisz licencję'), 'empty' => t('Brak przypisanych licencji.')],
    ];
}

function contact_roles(): array
{
    return array_values(array_unique(array_merge(job_functions(), ['Właściciel biznesowy', 'Administrator techniczny', 'Administrator zastępczy', 'Support / serwis', 'Opiekun serwerowni', 'Osoba kontaktowa', 'Kierownik projektu', 'Dostawca', 'Księgowość'])));
}

function relation_rows(string $kind, string $type, int $id): array
{
    $k = relation_kinds()[$kind];
    $stmt = db()->prepare("SELECT l.id AS link_id, l.*, t.* , l.id AS link_id, t.id AS target_id FROM {$k['links']} l JOIN {$k['table']} t ON t.id = l.{$k['fk']} WHERE l.entity_type = ? AND l.entity_id = ? ORDER BY t.name");
    $stmt->execute([$type, $id]);
    return $stmt->fetchAll();
}

function relation_add(string $kind, string $type, int $id, int $targetId, ?string $extra): void
{
    $k = relation_kinds()[$kind] ?? null;
    if (!$k || $targetId <= 0 || !isset(sysmon_all_types()[$type])) {
        return;
    }
    $extra = $extra !== null && trim($extra) !== '' ? mb_substr(trim($extra), 0, $k['extra'] === 'role' ? 120 : 255) : null;
    if ($kind === 'license' && $type === 'projects') {
        db()->prepare("INSERT IGNORE INTO project_links (project_id, entity_type, entity_id) VALUES (?, 'licenses', ?)")->execute([$id, $targetId]);
        return;
    }
    if ($kind === 'contact') {
        db()->prepare('INSERT IGNORE INTO contact_links (contact_id, entity_type, entity_id, role) VALUES (?, ?, ?, ?)')->execute([$targetId, $type, $id, $extra]);
        return;
    }
    db()->prepare("INSERT INTO {$k['links']} ({$k['fk']}, entity_type, entity_id, notes) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE notes = VALUES(notes)")->execute([$targetId, $type, $id, $extra]);
}

/** Odpina licencję od elementu (zakładka „Licencje”); projekt trzyma licencje w project_links. */
function license_unlink(string $type, int $id, int $licenseId): void
{
    if ($type === 'projects') {
        db()->prepare("DELETE FROM project_links WHERE project_id = ? AND entity_type = 'licenses' AND entity_id = ?")->execute([$id, $licenseId]);
    } else {
        db()->prepare('DELETE FROM license_links WHERE license_id = ? AND entity_type = ? AND entity_id = ?')->execute([$licenseId, $type, $id]);
    }
}

function relation_remove(string $kind, string $type, int $id, int $linkId): void
{
    $k = relation_kinds()[$kind] ?? null;
    if ($k) {
        db()->prepare("DELETE FROM {$k['links']} WHERE id = ? AND entity_type = ? AND entity_id = ?")->execute([$linkId, $type, $id]);
    }
}

function license_status_badge(?string $validTo, ?int $warnDays = null): string
{
    if (!$validTo) {
        return '<span class="badge badge-light border">' . te('bezterminowa') . '</span>';
    }
    $days = (int) floor((strtotime($validTo) - time()) / 86400);
    if ($days < 0) {
        return '<span class="badge badge-danger"><i class="fas fa-exclamation-triangle mr-1"></i>' . te('wygasła') . ' ' . e($validTo) . '</span>';
    }
    if ($days <= ($warnDays !== null ? max($warnDays, 0) : 60)) {
        return '<span class="badge badge-warning"><i class="fas fa-clock mr-1"></i>' . tf('wygasa za {days} dni', ['days' => $days]) . '</span>';
    }
    return '<span class="badge badge-success">' . te('ważna do') . ' ' . e($validTo) . '</span>';
}

function render_relation_section(string $kind, string $type, int $id): string
{
    $k = relation_kinds()[$kind];
    $rows = relation_rows($kind, $type, $id);
    $options = array_filter(db()->query("SELECT id, name FROM {$k['table']} ORDER BY name")->fetchAll(), fn ($opt) => user_can('view', $k['table'], (int) $opt['id']));

    ob_start();
    ?>
    <div class="relation-section mb-4" id="rel-<?= e($kind) ?>">
        <h6><i class="<?= e($k['icon']) ?> mr-1 text-muted"></i><?= e($k['title']) ?> <span class="badge badge-light border"><?= count($rows) ?></span></h6>
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0">
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><?= entity_link($k['table'], (int) $row['target_id'], $row['name']) ?></td>
                        <?php if ($kind === 'contact'): ?>
                            <td><?= $row['role'] ? badge((string) $row['role'], 'info') : '' ?></td>
                            <td><?= e((string) $row['position']) ?></td>
                            <td><?= $row['email'] ? '<a href="mailto:' . e($row['email']) . '">' . e($row['email']) . '</a>' : '' ?></td>
                            <td><?= $row['phone'] ? '<a href="tel:' . e(preg_replace('/\s+/', '', $row['phone'])) . '">' . e($row['phone']) . '</a>' : '' ?></td>
                        <?php elseif ($kind === 'license'): ?>
                            <td><?= e(trim($row['app_name'] . ' ' . $row['app_version'])) ?></td>
                            <td><?= e((string) $row['license_number']) ?></td>
                            <td><?= license_badge($row) ?></td>
                        <?php else: ?>
                            <td><?= badge((string) $row['status'], ['active' => 'success', 'planned' => 'info', 'on_hold' => 'warning', 'closed' => 'secondary'][$row['status']] ?? 'secondary') ?></td>
                            <td><?= e((string) $row['code']) ?></td>
                            <td class="text-muted small"><?= e(td((string) $row['notes'])) ?></td>
                        <?php endif; ?>
                        <td class="text-right"><a class="btn btn-xs btn-danger" href="index.php?page=entity&type=<?= e($type) ?>&action=relation_remove&kind=<?= e($kind) ?>&id=<?= (int) $id ?>&link_id=<?= (int) $row['link_id'] ?>" onclick="return confirm(<?= tj('Usunąć powiązanie?') ?>)"><i class="fas fa-unlink"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td class="text-muted"><?= e($k['empty']) ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
        <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=relation_add&kind=<?= e($kind) ?>&id=<?= (int) $id ?>" class="mt-2">
            <div class="form-row align-items-end">
                <div class="col-md-4">
                    <select class="form-control form-control-sm" name="target_id" required>
                        <option value="">-- <?= e($k['add']) ?> --</option>
                        <?php foreach ($options as $opt): ?><option value="<?= (int) $opt['id'] ?>"><?= e($opt['name']) ?></option><?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-4">
                    <input class="form-control form-control-sm" name="extra" placeholder="<?= e($k['extra_label']) ?>" <?= $kind === 'contact' ? 'list="contact-roles"' : '' ?>>
                </div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-link mr-1"></i><?= te('Powiąż') ?></button></div>
                <div class="col-md-2 small"><a href="index.php?page=entity&type=<?= e($k['table']) ?>&action=new"><?= te('+ nowy wpis') ?></a></div>
            </div>
        </form>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_relations_tab(string $type, int $id, array $kinds = ['project', 'contact', 'license']): string
{
    $html = '<datalist id="contact-roles">';
    foreach (contact_roles() as $role) {
        $html .= '<option value="' . e($role) . '">';
    }
    $html .= '</datalist>';
    foreach ($kinds as $kind) {
        $html .= render_relation_section($kind, $type, $id);
    }
    return $html;
}

function relations_count(string $type, int $id, array $kinds = ['project', 'contact', 'license']): int
{
    $total = 0;
    foreach ($kinds as $kind) {
        $k = relation_kinds()[$kind];
        $stmt = db()->prepare("SELECT COUNT(*) FROM {$k['links']} WHERE entity_type = ? AND entity_id = ?");
        $stmt->execute([$type, $id]);
        $total += (int) $stmt->fetchColumn();
    }
    return $total;
}

/** Na stronie projektu / osoby / licencji: wszystkie elementy, do których jest przypisana. */
function render_linked_elements(string $kind, int $targetId): string
{
    $k = relation_kinds()[$kind];
    $stmt = db()->prepare("SELECT * FROM {$k['links']} WHERE {$k['fk']} = ? ORDER BY entity_type, entity_id");
    $stmt->execute([$targetId]);
    $rows = $stmt->fetchAll();
    $types = sysmon_all_types();

    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50">
            <thead><tr><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th><th><?= e($k['extra_label']) ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr>
                    <td><?= entity_link($row['entity_type'], (int) $row['entity_id']) ?></td>
                    <td><?= e($types[$row['entity_type']][1] ?? $row['entity_type']) ?></td>
                    <td><?= e((string) ($row[$k['extra']] ?? '')) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr><td colspan="3" class="text-muted"><?= te('Brak powiązanych elementów. Powiązania dodaje się w zakładce „Osoby, licencje” dowolnego elementu.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Mapy do list: ['projects' => [entity_id => [id projektu => nazwa]]] dla danego typu. */
function entity_list_badges(string $type): array
{
    $pdo = db();
    $out = ['projects' => []];
    if ($type === 'sim_cards') {
        return ['projects' => sim_list_projects()];
    }
    $stmt = $pdo->prepare('SELECT pl.entity_id AS eid, p.id, p.name FROM project_links pl JOIN projects p ON p.id = pl.project_id WHERE pl.entity_type = ?');
    $stmt->execute([$type]);
    foreach ($stmt as $row) {
        $out['projects'][(int) $row['eid']][(int) $row['id']] = $row['name'];
    }
    return $out;
}

/* ====================== Zdjęcia ====================== */

function attachments_dir(): string
{
    $dir = dirname(__DIR__) . '/storage/uploads';
    if (!is_dir($dir)) {
        @mkdir($dir, 0770, true);
    }
    return $dir;
}

function attachments_for(string $type, int $id): array
{
    $stmt = db()->prepare('SELECT * FROM attachments WHERE entity_type = ? AND entity_id = ? ORDER BY id');
    $stmt->execute([$type, $id]);
    return $stmt->fetchAll();
}

function attachment_store(string $type, int $id, array $file, ?string $caption): void
{
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])) {
        throw new RuntimeException(($file['error'] ?? 0) === UPLOAD_ERR_INI_SIZE ? t('Plik jest za duży (limit 20 MB).') : t('Nie udało się wgrać pliku.'));
    }
    $mime = (string) (new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
    $extensions = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    if (!isset($extensions[$mime])) {
        throw new RuntimeException(t('Dozwolone są tylko zdjęcia JPG, PNG, WebP lub GIF.'));
    }
    if ((int) $file['size'] > 20 * 1024 * 1024) {
        throw new RuntimeException(t('Plik jest za duży (limit 20 MB).'));
    }
    $stored = bin2hex(random_bytes(16)) . '.' . $extensions[$mime];
    if (!move_uploaded_file($file['tmp_name'], attachments_dir() . '/' . $stored)) {
        throw new RuntimeException(t('Nie mogę zapisać pliku w app/storage/uploads.'));
    }
    db()->prepare('INSERT INTO attachments (entity_type, entity_id, file_name, stored_name, mime, size_bytes, caption) VALUES (?, ?, ?, ?, ?, ?, ?)')
        ->execute([$type, $id, mb_substr(basename((string) $file['name']), 0, 190), $stored, $mime, (int) $file['size'], $caption !== null && trim($caption) !== '' ? mb_substr(trim($caption), 0, 255) : null]);
}

function attachment_delete(string $type, int $id, int $attachmentId): void
{
    $stmt = db()->prepare('SELECT stored_name FROM attachments WHERE id = ? AND entity_type = ? AND entity_id = ?');
    $stmt->execute([$attachmentId, $type, $id]);
    $stored = $stmt->fetchColumn();
    if ($stored) {
        $path = attachments_dir() . '/' . basename((string) $stored);
        if (is_file($path)) {
            @unlink($path);
        }
        db()->prepare('DELETE FROM attachments WHERE id = ?')->execute([$attachmentId]);
    }
}

function attachment_url(int $id): string
{
    return 'index.php?page=file&id=' . $id;
}

/** Wąski pasek zdjęcia (kadr ustawiany suwakiem), po kliknięciu otwiera pełne zdjęcie. */
function render_photo_strip(?array $photo, int $height = 44): string
{
    if (!$photo) {
        return '';
    }
    return '<a href="' . e(attachment_url((int) $photo['id'])) . '" class="photo-strip js-lightbox" data-caption="' . e((string) ($photo['caption'] ?: $photo['file_name'])) . '" style="height: ' . $height . 'px">'
        . '<img src="' . e(attachment_url((int) $photo['id'])) . '" alt="' . e((string) $photo['caption']) . '" loading="lazy" style="object-position: 50% ' . (int) $photo['focus_y'] . '%"></a>';
}

function render_photos_panel(string $type, int $id): string
{
    $photos = attachments_for($type, $id);
    ob_start();
    ?>
    <div id="entity-photos">
        <div class="row">
            <?php foreach ($photos as $photo): ?>
                <div class="col-lg-6 mb-3">
                    <div class="photo-card">
                        <?= render_photo_strip($photo, 90) ?>
                        <div class="p-2">
                            <div class="d-flex justify-content-between align-items-center">
                                <span class="small text-truncate"><?= e((string) ($photo['caption'] ?: $photo['file_name'])) ?> <span class="text-muted">· <?= e(format_bytes_short($photo['size_bytes'])) ?></span></span>
                                <a class="btn btn-xs btn-danger ml-2" href="index.php?page=entity&type=<?= e($type) ?>&action=photo_delete&id=<?= (int) $id ?>&photo_id=<?= (int) $photo['id'] ?>" onclick="return confirm(<?= tj('Usunąć zdjęcie?') ?>)"><i class="fas fa-trash"></i></a>
                            </div>
                            <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=photo_focus&id=<?= (int) $id ?>&photo_id=<?= (int) $photo['id'] ?>" class="form-inline mt-1">
                                <label class="small text-muted mr-2"><?= te('Kadr paska') ?></label>
                                <input type="range" class="custom-range js-photo-focus flex-fill mr-2" name="focus_y" min="0" max="100" value="<?= (int) $photo['focus_y'] ?>">
                                <button class="btn btn-xs btn-default"><?= te('Zapisz kadr') ?></button>
                            </form>
                        </div>
                    </div>
                </div>
            <?php endforeach; ?>
            <?php if (!$photos): ?><div class="col-12 text-muted mb-3"><?= te('Brak zdjęć. Dodaj zdjęcie frontu urządzenia albo szafy - w widoku szafy pokaże się jako pasek, a kliknięcie otwiera je w pełnym rozmiarze.') ?></div><?php endif; ?>
        </div>
        <form method="post" enctype="multipart/form-data" action="index.php?page=entity&type=<?= e($type) ?>&action=photo_upload&id=<?= (int) $id ?>" class="border-top pt-3">
            <div class="form-row align-items-end">
                <div class="col-md-5"><label class="small mb-1"><?= te('Zdjęcie (JPG, PNG, WebP; do 20 MB)') ?></label><input class="form-control form-control-sm" type="file" name="photo" accept="image/*" required></div>
                <div class="col-md-5"><label class="small mb-1"><?= te('Opis') ?></label><input class="form-control form-control-sm" name="caption" placeholder="<?= te('np. front, tył, tabliczka znamionowa') ?>"></div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-upload mr-1"></i><?= te('Wgraj') ?></button></div>
            </div>
        </form>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Dane zarządzania ====================== */

function management_types(): array
{
    return ['physical_servers', 'hypervisors', 'network_devices', 'virtual_machines'];
}

function management_protocols(): array
{
    return ['https' => t('HTTPS (panel WWW)'), 'http' => 'HTTP', 'ssh' => 'SSH', 'idrac' => 'iDRAC', 'ilo' => 'iLO', 'cimc' => 'CIMC', 'ipmi' => 'IPMI', 'api' => 'API', 'winbox' => 'WinBox', 'rdp' => 'RDP', 'telnet' => 'Telnet'];
}

function management_save(string $type, int $id, array $post): void
{
    if (!in_array($type, management_types(), true)) {
        return;
    }
    $url = trim((string) ($post['mgmt_url'] ?? ''));
    if ($url !== '' && !preg_match('#^[a-z][a-z0-9+.\-]*://#i', $url)) {
        $url = 'https://' . $url;
    }
    $protocol = (string) ($post['mgmt_protocol'] ?? '');
    $params = [$url !== '' ? mb_substr($url, 0, 255) : null, isset(management_protocols()[$protocol]) ? $protocol : null, trim((string) ($post['mgmt_login'] ?? '')) ?: null];
    $sql = "UPDATE {$type} SET mgmt_url = ?, mgmt_protocol = ?, mgmt_login = ?";
    $password = (string) ($post['mgmt_password'] ?? '');
    if ($password !== '') {
        $sql .= ', mgmt_secret_enc = ?';
        $params[] = scan_encrypt($password);
    } elseif (!empty($post['mgmt_clear_password'])) {
        $sql .= ', mgmt_secret_enc = NULL';
    }
    $params[] = $id;
    db()->prepare($sql . ' WHERE id = ?')->execute($params);
}

function management_scan_targets(string $type, int $id): array
{
    $pdo = db();
    $pairs = [[$type, $id]];
    if ($type === 'physical_servers') {
        $stmt = $pdo->prepare('SELECT id FROM hypervisors WHERE physical_server_id = ?');
        $stmt->execute([$id]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $hid) {
            $pairs[] = ['hypervisors', (int) $hid];
        }
    }
    $out = [];
    $stmt = $pdo->prepare('SELECT * FROM scan_targets WHERE linked_type = ? AND linked_id = ?');
    foreach ($pairs as [$t, $i]) {
        $stmt->execute([$t, $i]);
        foreach ($stmt->fetchAll() as $row) {
            $out[] = $row;
        }
    }
    return $out;
}

function render_management_panel(string $type, int $id, array $row): string
{
    if (!in_array($type, management_types(), true)) {
        return '';
    }
    $protocols = management_protocols();
    $targets = management_scan_targets($type, $id);
    $suggest = empty($row['mgmt_url']) && !empty($row['management_ip']) && filter_var($row['management_ip'], FILTER_VALIDATE_IP) ? 'https://' . $row['management_ip'] : '';
    $hasSecret = !empty($row['mgmt_secret_enc']);

    ob_start();
    ?>
    <div class="card card-outline card-warning" id="management">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-key mr-1"></i><?= te('Dostęp do zarządzania') ?><?= $type === 'physical_servers' ? ' (iDRAC / iLO / CIMC)' : '' ?></h3></div>
        <div class="card-body">
            <?php if (!empty($row['mgmt_url']) || !empty($row['mgmt_login']) || $hasSecret): ?>
                <div class="mgmt-summary mb-3">
                    <?php if (!empty($row['mgmt_url'])): ?><a class="btn btn-sm btn-primary mr-2" href="<?= e($row['mgmt_url']) ?>" target="_blank" rel="noopener noreferrer"><i class="fas fa-external-link-alt mr-1"></i><?= te('Otwórz') ?> <?= e($protocols[$row['mgmt_protocol'] ?? ''] ?? t('panel')) ?></a><code class="mr-3"><?= e($row['mgmt_url']) ?></code><?php endif; ?>
                    <?php if (!empty($row['mgmt_login'])): ?><span class="mr-3"><span class="text-muted"><?= te('login:') ?></span> <code class="js-copy" title="<?= te('Kliknij, aby skopiować') ?>"><?= e($row['mgmt_login']) ?></code></span><?php endif; ?>
                    <?php if ($hasSecret): ?>
                        <span><span class="text-muted"><?= te('hasło:') ?></span> <code class="js-secret" data-url="index.php?page=secret&type=<?= e($type) ?>&id=<?= (int) $id ?>">••••••••</code>
                            <?php if (is_admin()): ?><button type="button" class="btn btn-xs btn-default js-secret-show ml-1"><i class="fas fa-eye mr-1"></i><?= te('Pokaż') ?></button><?php endif; ?></span>
                    <?php endif; ?>
                </div>
            <?php endif; ?>
            <?php if (is_admin()): ?>
            <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=management_save&id=<?= (int) $id ?>" autocomplete="off">
                <div class="form-row">
                    <div class="form-group col-md-4"><label class="small mb-1"><?= te('Adres zarządzania (URL)') ?></label><input class="form-control form-control-sm" name="mgmt_url" value="<?= e((string) ($row['mgmt_url'] ?? '')) ?>" placeholder="<?= e($suggest ?: 'https://10.0.0.10') ?>"></div>
                    <div class="form-group col-md-2"><label class="small mb-1"><?= te('Tryb') ?></label>
                        <select class="form-control form-control-sm" name="mgmt_protocol">
                            <option value="">-</option>
                            <?php foreach ($protocols as $key => $label): ?><option value="<?= e($key) ?>" <?= ($row['mgmt_protocol'] ?? '') === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group col-md-2"><label class="small mb-1"><?= te('Login') ?></label><input class="form-control form-control-sm" name="mgmt_login" value="<?= e((string) ($row['mgmt_login'] ?? '')) ?>" autocomplete="off"></div>
                    <div class="form-group col-md-2"><label class="small mb-1"><?= te('Hasło') ?></label><input class="form-control form-control-sm" type="password" name="mgmt_password" autocomplete="new-password" placeholder="<?= $hasSecret ? te('bez zmian') : '' ?>"></div>
                    <div class="form-group col-md-2 d-flex align-items-end"><button class="btn btn-sm btn-default btn-block"><i class="fas fa-save mr-1"></i><?= te('Zapisz dostęp') ?></button></div>
                </div>
                <div class="small text-muted"><i class="fas fa-lock mr-1"></i><?= te('Hasło jest szyfrowane w bazie (ten sam klucz co hasła skanów).') ?><?= $hasSecret ? ' <label class="mb-0 ml-2"><input type="checkbox" name="mgmt_clear_password" value="1"> ' . te('usuń zapisane hasło') . '</label>' : '' ?></div>
            </form>
            <?php endif; ?>
            <?php foreach ($targets as $target): ?>
                <div class="border-top mt-3 pt-2 small">
                    <i class="fas fa-satellite-dish mr-1 text-muted"></i><?= te('Skan automatyczny:') ?> <strong><?= e($target['name']) ?></strong> ·
                    <?= e(strtoupper($target['connection_type'])) ?> <code><?= e($target['username'] . '@' . $target['host'] . ':' . $target['port']) ?></code> ·
                    <?= te('ostatnio') ?> <?= e((string) ($target['last_scan_at'] ?? t('nigdy'))) ?> <?= badge((string) $target['last_status'], $target['last_status'] === 'ok' ? 'success' : ($target['last_status'] === 'error' ? 'danger' : 'secondary')) ?>
                    <a class="ml-2" href="index.php?page=agents&edit=<?= (int) $target['id'] ?>"><?= te('zmień dane skanu') ?></a>
                </div>
            <?php endforeach; ?>
            <?php if (!$targets): ?>
                <div class="border-top mt-3 pt-2 small text-muted"><i class="fas fa-satellite-dish mr-1"></i><?= te('To urządzenie nie jest skanowane automatycznie.') ?> <a href="index.php?page=agents&amp;add=1"><?= te('Dodaj je w Agentach skanujących') ?></a>, <?= te('żeby dane aktualizowały się same.') ?></div>
            <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Szafa: układ U ====================== */

/** "U20-U21", "20-21", "U40", "12U" → [start, height] */
function rack_parse_unit(?string $text): ?array
{
    $text = strtoupper(trim((string) $text));
    if (preg_match('/U?\s*(\d{1,2})\s*[-–]\s*U?\s*(\d{1,2})/', $text, $m)) {
        $a = (int) $m[1];
        $b = (int) $m[2];
        return [min($a, $b), abs($b - $a) + 1];
    }
    if (preg_match('/U?\s*(\d{1,2})\s*U?/', $text, $m) && (int) $m[1] > 0) {
        return [(int) $m[1], 1];
    }
    return null;
}

function rack_items(int $rackId): array
{
    $pdo = db();
    $items = [];
    $queries = [
        'physical_servers' => 'SELECT id, hostname AS name, vendor, model, rack_unit, rack_u_start, rack_u_height, management_ip FROM physical_servers WHERE rack_id = ?',
        'network_devices' => 'SELECT id, name, vendor, model, rack_unit, rack_u_start, rack_u_height, management_ip, type AS device_type FROM network_devices WHERE rack_id = ?',
    ];
    foreach ($queries as $type => $sql) {
        $stmt = $pdo->prepare($sql);
        $stmt->execute([$rackId]);
        foreach ($stmt->fetchAll() as $row) {
            $start = $row['rack_u_start'] ? (int) $row['rack_u_start'] : null;
            $height = $row['rack_u_height'] ? (int) $row['rack_u_height'] : null;
            if (!$start && ($parsed = rack_parse_unit($row['rack_unit']))) {
                [$start, $height] = $parsed;
            }
            $photos = attachments_for($type, (int) $row['id']);
            $items[] = $row + ['type' => $type, 'u_start' => $start, 'u_height' => max(1, (int) ($height ?: 1)), 'photo' => $photos[0] ?? null];
        }
    }
    return $items;
}

function render_rack_elevation(int $rackId): string
{
    $stmt = db()->prepare('SELECT * FROM racks WHERE id = ?');
    $stmt->execute([$rackId]);
    $rack = $stmt->fetch();
    if (!$rack) {
        return '';
    }
    $heightU = max(1, (int) ($rack['height_u'] ?: 42));
    $items = rack_items($rackId);
    $types = sysmon_entity_types();

    $slots = [];       // U => item zaczynający się (od góry) w tym U
    $covered = [];     // U zajęte przez element zaczynający się wyżej
    $unplaced = [];
    $conflicts = [];
    $usedU = 0;
    foreach ($items as $item) {
        if (!$item['u_start'] || $item['u_start'] > $heightU) {
            $unplaced[] = $item;
            continue;
        }
        $top = min($heightU, $item['u_start'] + $item['u_height'] - 1);
        $free = true;
        for ($u = $item['u_start']; $u <= $top; $u++) {
            if (isset($slots[$u]) || isset($covered[$u])) {
                $free = false;
            }
        }
        if (!$free) {
            $conflicts[] = $item;
            continue;
        }
        $item['u_top'] = $top;
        $slots[$top] = $item;
        for ($u = $item['u_start']; $u < $top; $u++) {
            $covered[$u] = true;
        }
        $usedU += $top - $item['u_start'] + 1;
    }

    ob_start();
    ?>
    <div class="row">
        <div class="col-xl-7 mb-3">
            <table class="rack-elevation">
                <thead><tr><th class="rack-u">U</th><th><?= e($rack['name']) ?> · <?= $heightU ?><?= te('U · zajęte') ?> <?= $usedU ?><?= te('U, wolne') ?> <?= $heightU - $usedU ?>U</th></tr></thead>
                <tbody>
                <?php for ($u = $heightU; $u >= 1; $u--): ?>
                    <tr>
                        <td class="rack-u"><?= $u ?></td>
                        <?php if (isset($slots[$u])): $item = $slots[$u]; $span = $u - $item['u_start'] + 1; ?>
                            <td rowspan="<?= $span ?>" class="rack-item rack-item-<?= e($item['type']) ?>">
                                <div class="rack-item-body">
                                    <div class="rack-item-info">
                                        <?= entity_link($item['type'], (int) $item['id'], $item['name']) ?>
                                        <span class="text-muted small ml-1"><?= e(trim(($item['vendor'] ?? '') . ' ' . ($item['model'] ?? ''))) ?></span>
                                        <div class="small text-muted">
                                            U<?= (int) $item['u_start'] ?><?= $span > 1 ? '–U' . $u : '' ?> (<?= $span ?>U) · <?= e($types[$item['type']][1]) ?><?= !empty($item['device_type']) ? ' · ' . e($item['device_type']) : '' ?>
                                            <?= $item['management_ip'] ? ' · ' . ip_link($item['management_ip'], false) : '' ?>
                                        </div>
                                    </div>
                                    <?php if ($item['photo']): ?><div class="rack-item-photo"><?= render_photo_strip($item['photo'], max(30, min(120, 24 * $span))) ?></div><?php endif; ?>
                                </div>
                            </td>
                        <?php elseif (!isset($covered[$u])): ?>
                            <td class="rack-empty"></td>
                        <?php endif; ?>
                    </tr>
                <?php endfor; ?>
                </tbody>
            </table>
        </div>
        <div class="col-xl-5">
            <?php if ($conflicts): ?>
                <div class="alert alert-warning"><strong><?= te('Kolizja pozycji:') ?></strong>
                    <?php foreach ($conflicts as $item): ?><div><?= entity_link($item['type'], (int) $item['id'], $item['name']) ?> - U<?= (int) $item['u_start'] ?> (<?= (int) $item['u_height'] ?><?= te('U) nachodzi na inny element') ?></div><?php endforeach; ?>
                </div>
            <?php endif; ?>
            <h6><?= te('Elementy bez pozycji U') ?></h6>
            <?php if ($unplaced): ?>
                <ul class="list-unstyled">
                    <?php foreach ($unplaced as $item): ?>
                        <li class="mb-1"><?= entity_link($item['type'], (int) $item['id'], $item['name']) ?> <span class="text-muted small"><?= e((string) $item['rack_unit']) ?></span>
                            <a class="small ml-1" href="<?= e(entity_url($item['type'], (int) $item['id'], 'tab-form')) ?>"><?= te('ustaw pozycję') ?></a></li>
                    <?php endforeach; ?>
                </ul>
            <?php else: ?><p class="text-muted small"><?= te('Wszystkie elementy tej szafy mają pozycję.') ?></p><?php endif; ?>
            <p class="text-muted small"><i class="fas fa-info-circle mr-1"></i><?= te('Pozycję ustawiasz w danych serwera lub urządzenia sieciowego: pola „Szafa”, „Pozycja U (od dołu)” i „Wysokość U”. Zdjęcie urządzenia (zakładka „Zdjęcia”) pokazuje się tutaj jako pasek - kliknij, żeby powiększyć.') ?></p>
            <a class="btn btn-sm btn-default" href="index.php?page=entity&type=physical_servers&action=new&rack_id=<?= (int) $rackId ?>"><i class="fas fa-plus mr-1"></i><?= te('Serwer w tej szafie') ?></a>
            <a class="btn btn-sm btn-default" href="index.php?page=entity&type=network_devices&action=new&rack_id=<?= (int) $rackId ?>"><i class="fas fa-plus mr-1"></i><?= te('Urządzenie sieciowe') ?></a>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Serwerownia ====================== */

function render_dc_location_panel(array $row): string
{
    layout_add_style('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css');
    layout_add_script('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js');
    layout_add_script('assets/geo.js?v=20261219-lang3');
    $address = trim(implode(', ', array_filter([$row['address'] ?? '', trim(($row['postal_code'] ?? '') . ' ' . ($row['city'] ?? '')), $row['country'] ?? ''])));
    ob_start();
    ?>
    <div class="card card-outline card-secondary" id="dc-location">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-map-marked-alt mr-1"></i><?= te('Położenie na mapie') ?></h3></div>
        <div class="card-body">
            <div class="d-flex flex-wrap align-items-center mb-2">
                <button type="button" class="btn btn-sm btn-default mr-2 js-geo-from-address" data-address="<?= e($address) ?>"><i class="fas fa-search-location mr-1"></i><?= te('Znajdź z adresu') ?></button>
                <span class="small text-muted mr-3"><?= te('albo kliknij na mapie / przeciągnij znacznik. Współrzędne trafiają do pól „Szerokość / Długość” - zapisz formularzem powyżej.') ?></span>
                <span class="small js-geo-status"></span>
            </div>
            <div id="dc-map" class="dc-map" data-lat="<?= e((string) ($row['latitude'] ?? '')) ?>" data-lng="<?= e((string) ($row['longitude'] ?? '')) ?>"></div>
            <div class="small text-muted mt-1"><?= te('Mapa: OpenStreetMap. Wyszukiwanie adresu wysyła wpisany adres do usługi Nominatim (OpenStreetMap).') ?></div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_dc_racks(int $dcId): string
{
    $stmt = db()->prepare('SELECT r.*, (SELECT COUNT(*) FROM physical_servers ps WHERE ps.rack_id = r.id) AS servers, (SELECT COUNT(*) FROM network_devices nd WHERE nd.rack_id = r.id) AS devices FROM racks r WHERE r.data_center_id = ? ORDER BY r.row_label, r.name');
    $stmt->execute([$dcId]);
    $racks = $stmt->fetchAll();
    $nets = db()->prepare('SELECT * FROM networks WHERE data_center_id = ? ORDER BY cidr');
    $nets->execute([$dcId]);
    $nets = $nets->fetchAll();
    ob_start();
    ?>
    <h6><?= te('Szafy') ?></h6>
    <div class="table-responsive mb-3"><table class="table table-sm table-hover mb-0">
        <thead><tr><th><?= te('Szafa') ?></th><th><?= te('Rząd / strefa') ?></th><th><?= te('Wysokość') ?></th><th><?= te('Serwery') ?></th><th><?= te('Urządzenia sieciowe') ?></th></tr></thead>
        <tbody>
        <?php foreach ($racks as $rack): ?>
            <tr><td><?= entity_link('racks', (int) $rack['id'], $rack['name'], 'tab-rack-layout') ?></td><td><?= e((string) $rack['row_label']) ?></td><td><?= $rack['height_u'] ? (int) $rack['height_u'] . 'U' : '' ?></td><td><?= (int) $rack['servers'] ?></td><td><?= (int) $rack['devices'] ?></td></tr>
        <?php endforeach; ?>
        <?php if (!$racks): ?><tr><td colspan="5" class="text-muted"><?= te('Brak szaf w tej serwerowni.') ?></td></tr><?php endif; ?>
        </tbody>
    </table></div>
    <a class="btn btn-sm btn-default mb-3" href="index.php?page=entity&type=racks&action=new&data_center_id=<?= (int) $dcId ?>"><i class="fas fa-plus mr-1"></i><?= te('Dodaj szafę') ?></a>
    <?php if ($nets): ?>
        <h6><?= te('Sieci w tej serwerowni') ?></h6>
        <div class="table-responsive"><table class="table table-sm mb-0"><tbody>
        <?php foreach ($nets as $net): ?>
            <tr><td><?= entity_link('networks', (int) $net['id'], $net['name'], 'network-members') ?></td><td><code><?= e($net['cidr']) ?></code></td><td><?= $net['vlan_id'] ? entity_link('vlans', (int) $net['vlan_id']) : '' ?></td></tr>
        <?php endforeach; ?>
        </tbody></table></div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Firma ====================== */

function render_company_people(int $companyId): string
{
    $stmt = db()->prepare('SELECT * FROM contacts WHERE company_id = ? ORDER BY name');
    $stmt->execute([$companyId]);
    $people = $stmt->fetchAll();
    ob_start();
    ?>
    <h6><i class="fas fa-users mr-1 text-muted"></i><?= te('Osoby z tej firmy') ?> <span class="badge badge-light border"><?= count($people) ?></span></h6>
    <div class="table-responsive mb-2"><table class="table table-sm table-hover mb-0">
        <thead><tr><th><?= te('Osoba') ?></th><th><?= te('Stanowisko') ?></th><th><?= te('E-mail') ?></th><th><?= te('Telefon') ?></th></tr></thead>
        <tbody>
        <?php foreach ($people as $p): ?>
            <tr><td><?= entity_link('contacts', (int) $p['id'], $p['name']) ?></td><td><?= e((string) $p['position']) ?></td><td><?= $p['email'] ? '<a href="mailto:' . e($p['email']) . '">' . e($p['email']) . '</a>' : '' ?></td><td><?= e(trim($p['phone'] . ' ' . $p['phone2'])) ?></td></tr>
        <?php endforeach; ?>
        <?php if (!$people): ?><tr><td colspan="4" class="text-muted"><?= te('Brak osób przypisanych do firmy.') ?></td></tr><?php endif; ?>
        </tbody>
    </table></div>
    <a class="btn btn-sm btn-default mb-4" href="index.php?page=entity&type=contacts&action=new&company_id=<?= (int) $companyId ?>"><i class="fas fa-user-plus mr-1"></i><?= te('Dodaj osobę z tej firmy') ?></a>
    <?= render_relations_tab('companies', $companyId, ['contact']) ?>
    <?php
    return (string) ob_get_clean();
}

function render_company_resources(int $companyId): string
{
    $pdo = db();
    $sections = [
        t('Serwerownie') => ['data_centers', 'SELECT id, name, city AS info FROM data_centers WHERE company_id = ? ORDER BY name'],
        t('Sieci') => ['networks', 'SELECT id, name, cidr AS info FROM networks WHERE company_id = ? ORDER BY cidr'],
        t('Projekty') => ['projects', 'SELECT id, name, status AS info FROM projects WHERE company_id = ? ORDER BY name'],
    ];
    ob_start();
    echo '<div class="row">';
    foreach ($sections as $title => [$type, $sql]) {
        $stmt = $pdo->prepare($sql);
        $stmt->execute([$companyId]);
        $rows = $stmt->fetchAll();
        echo '<div class="col-lg-6 mb-3"><h6>' . e($title) . ' <span class="badge badge-light border">' . count($rows) . '</span></h6><ul class="list-unstyled mb-0">';
        foreach ($rows as $row) {
            echo '<li>' . entity_link($type, (int) $row['id'], $row['name']) . ' <span class="text-muted small">' . e((string) $row['info']) . '</span></li>';
        }
        if (!$rows) {
            echo '<li class="text-muted small">' . te('brak') . '</li>';
        }
        echo '</ul></div>';
    }
    echo '</div>';
    return (string) ob_get_clean();
}

/* ====================== Serwer fizyczny ====================== */

function render_physical_server_overview(int $id): string
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT ps.*, r.name AS rack_name, dc.id AS dc_id, dc.name AS dc_name FROM physical_servers ps LEFT JOIN racks r ON r.id = ps.rack_id LEFT JOIN data_centers dc ON dc.id = r.data_center_id WHERE ps.id = ?');
    $stmt->execute([$id]);
    $ps = $stmt->fetch();
    if (!$ps) {
        return '';
    }
    $hv = $pdo->prepare('SELECT * FROM hypervisors WHERE physical_server_id = ? ORDER BY id');
    $hv->execute([$id]);
    $hypervisors = $hv->fetchAll();
    $agent = $pdo->prepare('SELECT * FROM agent_hosts WHERE physical_server_id = ? ORDER BY last_seen_at DESC LIMIT 1');
    $agent->execute([$id]);
    $agent = $agent->fetch() ?: null;
    $position = $ps['rack_u_start'] ? 'U' . (int) $ps['rack_u_start'] . ((int) $ps['rack_u_height'] > 1 ? '–U' . ((int) $ps['rack_u_start'] + (int) $ps['rack_u_height'] - 1) : '') : (string) $ps['rack_unit'];
    $photos = attachments_for('physical_servers', $id);

    $hvHtml = '';
    foreach ($hypervisors as $h) {
        $hvHtml .= '<div>' . entity_link('hypervisors', (int) $h['id'], $h['name']) . ' <span class="text-muted">' . e(strtoupper((string) $h['type']) . ' ' . $h['version']) . '</span>'
            . ($h['vm_total'] !== null ? ' · <a href="' . e(entity_url('hypervisors', (int) $h['id'], 'tab-hv-vms')) . '">' . (int) $h['vm_running'] . ' / ' . (int) $h['vm_total'] . ' ' . te('VM włączonych') . '</a>' : '') . '</div>';
    }

    ob_start();
    ?>
    <div class="row">
        <div class="col-lg-7 mb-3">
            <?= render_facts([
                t('Sprzęt') => e(trim($ps['vendor'] . ' ' . $ps['model'])) . ($ps['serial_number'] ? ' <span class="text-muted">S/N ' . e($ps['serial_number']) . '</span>' : ''),
                t('Procesor') => e((string) $ps['cpu']),
                t('Pamięć') => $ps['ram_gb'] ? (int) $ps['ram_gb'] . ' GB' : '',
                t('Dyski') => nl2br(e((string) $ps['storage'])),
                t('Lokalizacja') => ($ps['dc_id'] ? entity_link('data_centers', (int) $ps['dc_id'], $ps['dc_name']) . ' › ' : '') . ($ps['rack_id'] ? entity_link('racks', (int) $ps['rack_id'], $ps['rack_name'], 'tab-rack-layout') : '') . ($position !== '' ? ' <span class="badge badge-light border">' . e($position) . '</span>' : ''),
                t('IP zarządzania') => ip_link($ps['management_ip']),
                t('Dostępy do zarządzania') => (function () use ($id) {
                    $accesses = accesses_for('physical_servers', $id);
                    $html = '';
                    foreach ($accesses as $access) {
                        if (!empty($access['url']) && preg_match('#^https?://#i', (string) $access['url'])) {
                            $html .= '<a class="mr-2" href="' . e($access['url']) . '" target="_blank" rel="noopener noreferrer"><i class="fas fa-external-link-alt mr-1"></i>' . e((string) ($access['label'] ?: $access['url'])) . '</a>';
                        }
                    }
                    $total = count($accesses);
                    return $html . '<a href="#management">' . ($total ? $total . ' ' . ($total === 1 ? te('dostęp') : te('dostępy/ów')) . ' (' . te('login, hasło') . ')' : te('brak - dodaj URL, login i hasło')) . '</a>';
                })(),
                t('System / rola') => $hvHtml !== '' ? $hvHtml : ($agent ? e(trim($agent['os_name'] . ' ' . $agent['os_version'])) . ' <span class="text-muted">(agent: ' . e((string) $agent['last_seen_at']) . ')</span>' : '<span class="text-muted">' . te('nieznany - przeskanuj serwer w Agentach skanujących') . '</span>'),
                t('Ostatni skan') => e((string) $ps['last_agent_scan_at']),
            ]) ?>
        </div>
        <div class="col-lg-5">
            <?php foreach (array_slice($photos, 0, 2) as $photo): ?><div class="mb-2"><?= render_photo_strip($photo, 110) ?></div><?php endforeach; ?>
            <?php if (!$photos): ?><a class="text-muted small" href="#tab-photos"><i class="fas fa-camera mr-1"></i><?= te('dodaj zdjęcie serwera') ?></a><?php endif; ?>
        </div>
    </div>
    <?= render_host_usage_overview('physical_server', $id, $ps) ?>
    <?php
    return (string) ob_get_clean();
}

function render_physical_server_virtualization(int $id): string
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM hypervisors WHERE physical_server_id = ? ORDER BY id');
    $stmt->execute([$id]);
    $hypervisors = $stmt->fetchAll();
    if (!$hypervisors) {
        return '';
    }
    ob_start();
    foreach ($hypervisors as $h) {
        ?>
        <div class="d-flex flex-wrap align-items-center mb-2">
            <h6 class="mb-0 mr-3"><?= entity_link('hypervisors', (int) $h['id'], $h['name']) ?></h6>
            <span class="text-muted mr-3"><?= e(strtoupper((string) $h['type']) . ' ' . $h['version']) ?></span>
            <a class="btn btn-xs btn-default mr-1" href="<?= e(entity_url('hypervisors', (int) $h['id'], 'tab-overview')) ?>"><?= te('Przegląd') ?></a>
            <a class="btn btn-xs btn-default mr-1" href="<?= e(entity_url('hypervisors', (int) $h['id'], 'tab-hv-network')) ?>"><?= te('Sieć wirtualna') ?></a>
            <a class="btn btn-xs btn-default mr-1" href="<?= e(entity_url('hypervisors', (int) $h['id'], 'tab-hv-storage')) ?>"><?= te('Datastore\'y') ?></a>
            <?php if (!empty($h['mgmt_url'])): ?><a class="btn btn-xs btn-primary" href="<?= e($h['mgmt_url']) ?>" target="_blank" rel="noopener noreferrer"><i class="fas fa-external-link-alt mr-1"></i><?= te('Panel') ?></a><?php endif; ?>
        </div>
        <?= render_hypervisor_vms((int) $h['id']) ?>
        <?php
    }
    return (string) ob_get_clean();
}

/* ====================== Interfejs VM: kontekst sieci wirtualnej ====================== */

function render_vm_interface_context(int $interfaceId): string
{
    $stmt = db()->prepare('SELECT vmn.*, vm.name AS vm_name, vm.hypervisor_id, vm.stats_json, h.name AS hypervisor_name, n.name AS network_name, n.cidr FROM virtual_machine_networks vmn JOIN virtual_machines vm ON vm.id = vmn.virtual_machine_id LEFT JOIN hypervisors h ON h.id = vm.hypervisor_id LEFT JOIN networks n ON n.id = vmn.network_id WHERE vmn.id = ?');
    $stmt->execute([$interfaceId]);
    $row = $stmt->fetch();
    if (!$row) {
        return '';
    }
    $nic = null;
    foreach ((json_decode((string) $row['stats_json'], true) ?: [])['nics'] ?? [] as $candidate) {
        $ips = array_column($candidate['ips'] ?? [], 'ip');
        if (($row['mac_address'] && strcasecmp((string) ($candidate['mac'] ?? ''), (string) $row['mac_address']) === 0) || ($row['ip_address'] && in_array($row['ip_address'], $ips, true))) {
            $nic = $candidate;
            break;
        }
    }
    $hvNet = $row['hypervisor_id'] ? entity_url('hypervisors', (int) $row['hypervisor_id'], 'tab-hv-network') : '';
    return render_facts([
        t('Maszyna VM') => entity_link('virtual_machines', (int) $row['virtual_machine_id'], $row['vm_name'], 'tab-vm-network'),
        t('Adres IP') => ip_link($row['ip_address']),
        t('Sieć (adresacja)') => $row['network_id'] ? entity_link('networks', (int) $row['network_id'], $row['network_name'] . ' · ' . $row['cidr'], 'network-members') : '',
        t('Wirtualizator') => $row['hypervisor_id'] ? entity_link('hypervisors', (int) $row['hypervisor_id'], $row['hypervisor_name']) : '',
        t('Portgrupa') => $nic ? e((string) ($nic['network'] ?? '')) : '<span class="text-muted">' . te('nieznana - przeskanuj wirtualizator') . '</span>',
        'vSwitch' => $nic && !empty($nic['vswitch']) ? '<a href="' . e($hvNet) . '"><i class="fas fa-project-diagram mr-1 text-muted"></i>' . e($nic['vswitch']) . '</a>' . (!empty($nic['uplinks']) ? ' <span class="text-muted">uplink: ' . e(implode(', ', $nic['uplinks'])) . '</span>' : ' <span class="text-muted">(' . te('sieć wewnętrzna, bez uplinku') . ')</span>') : '',
        t('VLAN portgrupy') => $nic ? (vlan_valid_tag($nic['vlan'] ?? '') ? vlan_link_by_tag($nic['vlan']) : e((string) ($nic['vlan_label'] ?? ''))) : '',
        t('Karta') => $nic ? '<code>' . e((string) ($nic['name'] ?? '')) . '</code> ' . e((string) ($nic['mac'] ?? '')) : '',
    ]);
}

/* ====================== VM bez agenta: podpowiedź ====================== */

function render_agent_hint(array $vm): string
{
    if (!empty($vm['last_agent_scan_at'])) {
        return '';
    }
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $base = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost:8080');
    $isWindows = ($vm['os_type'] ?? '') === 'windows';
    $missing = [];
    if ($vm['disk_usage_percent'] === null) {
        $missing[] = t('zajętości dysków');
    }
    array_push($missing, t('usług'), t('otwartych portów'), t('pakietów'), t('kont lokalnych'));
    ob_start();
    ?>
    <div class="callout callout-info agent-hint">
        <h6><i class="fas fa-satellite-dish mr-1"></i><?= te('Na tej maszynie nie ma jeszcze danych z agenta') ?></h6>
        <p class="mb-2"><?= te('Widzisz tylko to, co raportuje wirtualizator. Brakuje:') ?> <?= e(implode(', ', $missing)) ?>.</p>
        <?php if ($isWindows): ?>
            <p class="mb-1"><?= te('Windows: dodaj maszynę w') ?> <a href="index.php?page=agents&amp;add=1"><?= te('Agentach skanujących') ?></a> (<?= te('typ Windows, SSH - wymaga OpenSSH Server i konta administratora).') ?></p>
        <?php else: ?>
            <p class="mb-1"><?= th('<strong>1. Skan zdalny:</strong> dodaj maszynę w') ?> <a href="index.php?page=agents&amp;add=1"><?= te('Agentach skanujących') ?></a> (<?= te('typ Linux, SSH') ?><?= !empty($vm['ip_address']) ? ', ' . te('adres') . ' ' . e($vm['ip_address']) : '' ?>) - <?= te('nic nie trzeba instalować.') ?></p>
            <p class="mb-1"><?= th('<strong>2. Albo uruchom agenta na maszynie</strong> (sam wyśle wynik do portalu):') ?></p>
            <pre class="code-box mb-2">curl -k -o sysmon-agent.sh "<?= e($base) ?>/agent.php?download=1"
SYS_MON_URL="<?= e($base) ?>/agent.php" sh sysmon-agent.sh</pre>
            <p class="mb-0"><strong><?= te('3. Bez dostępu do portalu z maszyny:') ?></strong> <a href="agent.php?download=1"><?= te('pobierz agenta') ?></a>, <?= th('uruchom go tam, a plik <code>/var/tmp/sysmon-agent/sysmon-agent.xml</code> wklej w') ?> <a href="index.php?page=agents"><?= te('Agenty → Import pliku agenta') ?></a>.</p>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}
