<?php

/**
 * Narzędzia list: ustawienia kolumn per użytkownik, kolumna "Zarządzanie", zmiany hurtowe
 * na zaznaczonych wierszach oraz eksport (CSV / XLSX; PDF powstaje w przeglądarce).
 */

function migrate_listtools(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS user_view_prefs (
        user_id INT NOT NULL,
        view_key VARCHAR(150) NOT NULL,
        prefs_json TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id, view_key)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/* ====================== CSRF (wspólny żeton sesji) ====================== */

function sysmon_csrf(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
    }
    return (string) $_SESSION['csrf'];
}

function sysmon_csrf_ok(mixed $token): bool
{
    return is_string($token) && $token !== '' && !empty($_SESSION['csrf']) && hash_equals((string) $_SESSION['csrf'], $token);
}

/* ====================== Ustawienia widoków (kolumny, kolejność, rozmiar strony) ====================== */

/** Wszystkie zapisane widoki bieżącego użytkownika: [klucz widoku => ustawienia]. */
function view_prefs_all(): array
{
    $user = current_user();
    if (!$user) {
        return [];
    }
    $out = [];
    try {
        $stmt = db()->prepare('SELECT view_key, prefs_json FROM user_view_prefs WHERE user_id = ?');
        $stmt->execute([(int) $user['id']]);
        foreach ($stmt as $row) {
            $prefs = json_decode((string) $row['prefs_json'], true);
            if (is_array($prefs)) {
                $out[$row['view_key']] = $prefs;
            }
        }
    } catch (Throwable $e) {
        // brak tabeli w trakcie pierwszej migracji - widoki domyślne
    }
    return $out;
}

/** Zapis (albo skasowanie, gdy $prefs = null) ustawień jednego widoku. Przyjmuje tylko znane pola. */
function view_prefs_save(string $view, ?array $prefs): bool
{
    $user = current_user();
    $view = trim($view);
    if (!$user || $view === '' || strlen($view) > 150 || !preg_match('/^[A-Za-z0-9_:.#\-]+$/', $view)) {
        return false;
    }
    if ($prefs === null) {
        db()->prepare('DELETE FROM user_view_prefs WHERE user_id = ? AND view_key = ?')->execute([(int) $user['id'], $view]);
        return true;
    }
    $keys = function (mixed $list): array {
        $out = [];
        foreach (is_array($list) ? $list : [] as $key) {
            if (is_string($key) && preg_match('/^[a-z0-9_\-]{1,60}$/', $key) && count($out) < 80) {
                $out[$key] = $key;
            }
        }
        return array_values($out);
    };
    $pageSize = (int) ($prefs['pageSize'] ?? 25);
    $clean = [
        'order' => $keys($prefs['order'] ?? []),
        'hidden' => $keys($prefs['hidden'] ?? []),
        'pageSize' => in_array($pageSize, [10, 25, 50, 100, 250, 100000], true) ? $pageSize : 25,
    ];
    db()->prepare('INSERT INTO user_view_prefs (user_id, view_key, prefs_json) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE prefs_json = VALUES(prefs_json)')
        ->execute([(int) $user['id'], $view, json_encode($clean)]);
    return true;
}

/* ====================== Kolumna "Zarządzanie" ====================== */

/** Protokoły, którymi da się zdalnie zarządzać (wiersz poleceń / API), a nie tylko otworzyć panel WWW. */
function management_remote_protocols(): array
{
    return ['ssh' => 'SSH', 'api' => 'API', 'telnet' => 'Telnet'];
}

/**
 * Dostępy zarządzania dla wszystkich elementów danego typu jednym przejściem:
 * [id => ['remote' => [kod => etykieta], 'other' => [etykiety], 'lines' => [opisy], 'failed' => bool]].
 * Źródła: lista dostępów elementu oraz dostępy skanujące ("Agenty skanujące") - te drugie z wynikiem ostatniego połączenia.
 */
function management_summary(string $type): array
{
    if (!in_array($type, access_entity_types(), true)) {
        return [];
    }
    $pdo = db();
    $out = [];
    $add = function (int $id, string $protocol, string $line, bool $failed = false) use (&$out): void {
        $protocol = strtolower(trim($protocol));
        $remote = management_remote_protocols();
        $out[$id] ??= ['remote' => [], 'other' => [], 'lines' => [], 'failed' => false];
        if (isset($remote[$protocol])) {
            $out[$id]['remote'][$protocol] = $remote[$protocol];
        } elseif ($protocol !== '') {
            $label = management_protocols()[$protocol] ?? strtoupper($protocol);
            $out[$id]['other'][$protocol] = preg_replace('/\s*\(.*$/', '', $label);
        }
        $out[$id]['lines'][] = $line;
        $out[$id]['failed'] = $out[$id]['failed'] || $failed;
    };

    $stmt = $pdo->prepare('SELECT entity_id, label, protocol, url, port, login FROM management_accesses WHERE entity_type = ? ORDER BY id');
    $stmt->execute([$type]);
    foreach ($stmt as $row) {
        $protocol = (string) $row['protocol'];
        if ($protocol === '' && preg_match('#^(https?|ssh|telnet)://#i', (string) $row['url'], $m)) {
            $protocol = strtolower($m[1]);
        }
        $where = trim((string) $row['url']) !== '' ? (string) $row['url'] : '';
        $add((int) $row['entity_id'], $protocol, trim(($row['label'] ?: t('Dostęp')) . ': ' . strtoupper($protocol) . ($where !== '' ? ' ' . $where : '') . ($row['port'] ? ' port ' . (int) $row['port'] : '') . ($row['login'] ? ', login ' . $row['login'] : '')));
    }

    // Dostępy skanujące: przypięte do elementu, a przy serwerze fizycznym także te od jego wirtualizatorów.
    $owners = [];
    if ($type === 'physical_servers') {
        foreach ($pdo->query('SELECT id, physical_server_id FROM hypervisors WHERE physical_server_id IS NOT NULL') as $row) {
            $owners['hypervisors'][(int) $row['id']] = (int) $row['physical_server_id'];
        }
    }
    foreach ($pdo->query("SELECT name, device_type, host, port, connection_type, username, enabled, last_status, last_scan_at, linked_type, linked_id FROM scan_targets WHERE linked_id IS NOT NULL") as $row) {
        $id = null;
        if ($row['linked_type'] === $type) {
            $id = (int) $row['linked_id'];
        } elseif (isset($owners[$row['linked_type']][(int) $row['linked_id']])) {
            $id = $owners[$row['linked_type']][(int) $row['linked_id']];
        }
        if ($id === null) {
            continue;
        }
        $failed = $row['last_status'] === 'error';
        $state = match ($row['last_status']) {
            'ok', 'warning' => t('ostatnie połączenie udane') . ($row['last_scan_at'] ? ' ' . substr((string) $row['last_scan_at'], 0, 16) : ''),
            'error' => t('ostatnie połączenie NIEUDANE') . ($row['last_scan_at'] ? ' ' . substr((string) $row['last_scan_at'], 0, 16) : ''),
            default => t('jeszcze nie sprawdzany'),
        };
        $add($id, (string) $row['connection_type'], t('Dostęp skanujący „{name}”', ['name' => $row['name']]) . ': ' . strtoupper((string) $row['connection_type']) . ' ' . $row['host'] . ':' . (int) $row['port'] . ' – ' . $state . (empty($row['enabled']) ? ' (' . t('wyłączony') . ')' : ''), $failed);
    }
    return $out;
}

/** Tekst komórki (eksport, filtr): "tak: SSH, API" albo "nie". */
function management_cell_text(?array $summary): string
{
    if (!$summary || (!$summary['remote'] && !$summary['other'])) {
        return t('nie');
    }
    if (!$summary['remote']) {
        return t('nie (tylko') . ' ' . implode(', ', $summary['other']) . ')';
    }
    return t('tak') . ': ' . implode(', ', $summary['remote']) . ($summary['failed'] ? ' (' . t('ostatnie połączenie nieudane') . ')' : '');
}

/** Komórka listy: zielony znak ✓ z protokołami, gdy jest dostęp SSH / API / Telnet; w przeciwnym razie minus. */
function render_management_cell(?array $summary): string
{
    $title = $summary ? implode("\n", $summary['lines']) : t('Brak zapisanego dostępu SSH / API / Telnet');
    if (!$summary || !$summary['remote']) {
        $extra = $summary && $summary['other'] ? ' <span class="text-muted small">' . te('tylko') . ' ' . e(implode(', ', $summary['other'])) . '</span>' : '';
        return '<span class="mgmt-flag mgmt-flag-no" title="' . e($title) . '"><i class="fas fa-minus" aria-hidden="true"></i><span class="sr-only">' . te('nie') . '</span></span>' . $extra;
    }
    // Znak ✓ mówi "dostęp jest zapisany"; nieudane ostatnie połączenie to osobna, mniejsza uwaga obok.
    return '<span class="mgmt-flag mgmt-flag-yes" title="' . e($title) . '"><i class="fas fa-check" aria-hidden="true"></i><span class="sr-only">' . te('tak') . '</span></span> '
         . '<span class="small">' . e(implode(' · ', $summary['remote'])) . '</span>'
         . ($summary['failed'] ? ' <span class="mgmt-warn small" title="' . e($title) . '"><i class="fas fa-exclamation-triangle" aria-hidden="true"></i> ' . te('ostatnie połączenie nieudane') . '</span>' : '');
}

/* ====================== Zmiany hurtowe ====================== */

/** Pola formularza, które ma sens ustawiać wielu wierszom naraz (bez nazw, adresów IP, numerów seryjnych, haseł). */
function bulk_fields(array $def): array
{
    $out = [];
    foreach ($def['fields'] as $field => $meta) {
        $kind = $meta['type'] ?? 'text';
        if ($kind === 'secret' || $kind === 'html') {
            continue;
        }
        if (preg_match('/^(name|hostname|fqdn|login|code|ssid|title|label|iccid|imsi|phone_number)$|ip_address|_ip$|^ip$|mac|serial|uuid|cidr|vlan_tag|password|secret|license_key|external_id/', $field)) {
            continue;
        }
        if ($field === 'maintainer_contact_id') {
            continue;     // ma własną operację "Osoba odpowiedzialna"
        }
        $out[$field] = $meta;
    }
    return $out;
}

/** Operacje dostępne dla typu: [kod => etykieta]. */
function bulk_operations(string $type, array $def): array
{
    $ops = [];
    if (isset($def['fields']['maintainer_contact_id'])) {
        $ops['maintainer_set'] = t('Osoba odpowiedzialna – ustaw');
        $ops['maintainer_clear'] = t('Osoba odpowiedzialna – wyczyść');
    }
    if (isset(sysmon_all_types()[$type]) && !in_array($type, ['tags', 'tasks'], true)) {
        $ops['tag_add'] = t('Tagi – dodaj');
        $ops['tag_remove'] = t('Tagi – zdejmij');
    }
    if (isset(sysmon_all_types()[$type]) && !in_array($type, ['tags', 'tasks', 'sim_cards', 'projects', 'documents'], true)) {
        $ops['project_set'] = t('Projekt – zmień (zastąp dotychczasowy)');
        $ops['project_add'] = t('Projekt – dopisz kolejny');
        $ops['project_remove'] = t('Projekt – usuń przypisanie');
    }
    if (isset(sysmon_all_types()[$type]) && !in_array($type, ['tags', 'tasks', 'sim_cards', 'documents'], true)) {
        $ops['contact_add'] = t('Osoba kontaktowa – dopisz');
        $ops['contact_remove'] = t('Osoba kontaktowa – usuń przypisanie');
    }
    if (bulk_fields($def)) {
        $ops['field_set'] = t('Ustaw wartość pola');
    }
    if ($type === 'networks') {
        $ops['zone_set'] = t('Strefa sieciowa – ustaw');
    }
    if (in_array($type, ZONE_TYPES, true)) {
        $ops['zone_set'] = t('Strefa sieciowa – ustaw ręcznie');
        $ops['zone_clear'] = t('Strefa sieciowa – licz z sieci (usuń ręczną)');
    }
    if (in_array($type, ZONE_TYPES, true) && user_has('manage_inventory')) {
        $ops['scan_access'] = t('Dostęp do skanowania – dodaj (SSH / Telnet / SNMP / API)');
    }
    if ($type === 'virtual_machines') {
        $ops['vm_merge'] = t('Połącz – to ten sam host');     // bulk.php kieruje na stronę porównania
    }
    if (in_array($type, ['network_devices', 'physical_servers', 'hypervisors'], true) && user_has('manage_inventory')) {
        $ops['element_merge'] = t('Scal – to to samo urządzenie (dubel w ewidencji)');     // bulk.php kieruje na „Scal ręcznie”
    }
    if ($type === 'tasks') {
        $ops['delete'] = t('Usuń zadania');
    }
    return $ops;
}

function bulk_field_input(string $field, array $meta): string
{
    $name = 'value[' . $field . ']';
    $kind = $meta['type'] ?? 'text';
    if ($kind === 'select' || $kind === 'select_static') {
        $html = '<select class="form-control" name="' . e($name) . '"><option value="">- ' . te('wybierz') . ' -</option>';
        if ($kind === 'select') {
            foreach (option_rows($meta['ref'], $meta['label_field'] ?? 'name') as $option) {
                $html .= '<option value="' . (int) $option['id'] . '">' . e((string) $option['label']) . '</option>';
            }
        } else {
            foreach ($meta['options'] as $value => $label) {
                $html .= '<option value="' . e((string) $value) . '">' . e((string) $label) . '</option>';
            }
        }
        return $html . '</select>';
    }
    if ($kind === 'textarea') {
        return '<textarea class="form-control" rows="3" name="' . e($name) . '"></textarea>';
    }
    return '<input class="form-control" type="' . e(in_array($kind, ['number', 'date', 'email'], true) ? $kind : 'text') . '" name="' . e($name) . '" value="">';
}

/** Okno "Zmiany hurtowe" - jedno na listę; zaznaczone wiersze wpisuje do niego JS. */
function render_bulk_modal(string $type, array $def): string
{
    $ops = bulk_operations($type, $def);
    if (!$ops) {
        return '';
    }
    $select = function (string $name, array $rows, string $placeholder): string {
        $html = '<select class="form-control" name="' . e($name) . '"><option value="">' . e($placeholder) . '</option>';
        foreach ($rows as $id => $label) {
            $html .= '<option value="' . (int) $id . '">' . e((string) $label) . '</option>';
        }
        return $html . '</select>';
    };
    $named = fn (string $table) => array_column(option_rows($table), 'label', 'id');
    $projects = array_filter($named('projects'), fn ($id) => user_can('view', 'projects', (int) $id), ARRAY_FILTER_USE_KEY);
    $fields = bulk_fields($def);

    ob_start();
    ?>
    <div class="modal fade" id="bulk-modal" tabindex="-1" role="dialog" aria-labelledby="bulk-modal-title" aria-hidden="true">
        <div class="modal-dialog" role="document">
            <form class="modal-content" method="post" action="index.php?page=bulk">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <input type="hidden" name="type" value="<?= e($type) ?>">
                <input type="hidden" name="ids" value="">
                <div class="modal-header">
                    <h5 class="modal-title" id="bulk-modal-title"><i class="fas fa-layer-group mr-2"></i><?= te('Zmiany hurtowe:') ?> <?= e($def['title']) ?></h5>
                    <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                </div>
                <div class="modal-body">
                    <p class="mb-3"><?= te('Zaznaczone wiersze:') ?> <strong class="js-bulk-count">0</strong>. <?= te('Zmiana obejmie tylko te, do których masz prawo edycji.') ?></p>
                    <div class="form-group">
                        <label for="bulk-op"><?= te('Co zmienić') ?></label>
                        <select class="form-control" id="bulk-op" name="op" required>
                            <?php foreach ($ops as $code => $label): ?><option value="<?= e($code) ?>"><?= e($label) ?></option><?php endforeach; ?>
                        </select>
                    </div>

                    <?php if (isset($ops['maintainer_set'])): ?>
                        <div class="bulk-section" data-bulk-ops="maintainer_set">
                            <div class="form-group">
                                <label><?= te('Osoba odpowiedzialna za utrzymanie') ?></label>
                                <?= $select('maintainer_id', $named('contacts'), '- ' . t('wybierz osobę') . ' -') ?>
                                <small class="form-text text-muted"><?= te('Zastąpi dotychczasową osobę w zaznaczonych wierszach. Nowe osoby dodaje się w „Osoby kontaktowe”.') ?></small>
                            </div>
                        </div>
                        <div class="bulk-section" data-bulk-ops="maintainer_clear">
                            <p class="text-muted mb-0"><?= te('Zaznaczone wiersze zostaną bez osoby odpowiedzialnej.') ?></p>
                        </div>
                    <?php endif; ?>
                    <?php if (isset($ops['tag_add'])): ?>
                        <div class="bulk-section" data-bulk-ops="tag_add tag_remove">
                            <label><?= te('Tagi') ?></label>
                            <div class="bulk-tags">
                                <?php foreach (tags_assignable() as $tag): ?>
                                    <label class="bulk-tag"><input type="checkbox" name="tag_ids[]" value="<?= (int) $tag['id'] ?>"> <span class="badge badge-<?= e(isset(tag_colors()[$tag['color'] ?? '']) ? $tag['color'] : 'secondary') ?> font-weight-normal"><i class="fas fa-tag mr-1"></i><?= e($tag['name']) ?></span></label>
                                <?php endforeach; ?>
                                <?php if (!tags_assignable()): ?><span class="text-muted"><?= te('Brak tagów do przypinania – zdefiniuj je w „Ustawienia → Słowniki → Tagi”.') ?></span><?php endif; ?>
                            </div>
                        </div>
                        <div class="bulk-section" data-bulk-ops="project_set project_add project_remove">
                            <div class="form-group"><label><span class="bulk-only" data-bulk-ops="project_set"><?= te('Nowy projekt') ?></span><span class="bulk-only" data-bulk-ops="project_add project_remove"><?= te('Projekt') ?></span></label><?= $select('project_id', $projects, '- ' . t('wybierz projekt') . ' -') ?></div>
                            <div class="form-group bulk-only" data-bulk-ops="project_set">
                                <label><?= te('Co zastąpić') ?></label>
                                <?= $select('project_from', $projects, t('wszystkie dotychczasowe projekty elementu')) ?>
                                <small class="form-text text-muted"><?= te('Wybierz konkretny projekt, żeby zamienić tylko jego (elementy bez tego projektu zostaną bez zmian).') ?></small>
                            </div>
                            <div class="form-group bulk-only" data-bulk-ops="project_add project_set"><label><?= te('Rola / uwagi (opcjonalnie)') ?></label><input class="form-control" type="text" name="project_notes" maxlength="255"></div>
                        </div>
                        <div class="bulk-section" data-bulk-ops="contact_add contact_remove">
                            <div class="form-group"><label><?= te('Osoba kontaktowa') ?></label><?= $select('contact_id', $named('contacts'), '- ' . t('wybierz osobę') . ' -') ?></div>
                            <div class="form-group bulk-only" data-bulk-ops="contact_add">
                                <label><?= te('Rola') ?></label>
                                <input class="form-control" type="text" name="contact_role" list="bulk-contact-roles" maxlength="120" placeholder="<?= te('np. Administrator techniczny') ?>">
                                <datalist id="bulk-contact-roles"><?php foreach (contact_roles() as $role): ?><option value="<?= e($role) ?>"><?php endforeach; ?></datalist>
                            </div>
                        </div>
                    <?php endif; ?>
                    <?php if (isset($ops['delete'])): ?>
                        <div class="bulk-section" data-bulk-ops="delete">
                            <p class="text-danger mb-0"><?= te('Zaznaczone zadania znikną na stałe razem z załącznikami i historią. Potrzebne jest prawo usuwania.') ?></p>
                        </div>
                    <?php endif; ?>
                    <?php if (isset($ops['zone_set'])): ?><?= zones_bulk_section($type === 'networks') ?><?php endif; ?>
                    <?php if (isset($ops['scan_access'])): ?><?= render_scan_access_bulk_section() ?><?php endif; ?>
                    <?php if (isset($ops['field_set'])): ?>
                        <div class="bulk-section" data-bulk-ops="field_set">
                            <div class="form-group">
                                <label for="bulk-field"><?= te('Pole') ?></label>
                                <select class="form-control" id="bulk-field" name="field">
                                    <?php foreach ($fields as $field => $meta): ?><option value="<?= e($field) ?>"><?= e($meta['label']) ?></option><?php endforeach; ?>
                                </select>
                            </div>
                            <?php foreach ($fields as $field => $meta): ?>
                                <div class="form-group bulk-field-value" data-bulk-field="<?= e($field) ?>"><label><?= te('Nowa wartość') ?></label><?= bulk_field_input($field, $meta) ?></div>
                            <?php endforeach; ?>
                            <div class="custom-control custom-checkbox">
                                <input type="checkbox" class="custom-control-input" id="bulk-clear" name="clear" value="1">
                                <label class="custom-control-label" for="bulk-clear"><?= te('Wyczyść to pole w zaznaczonych wierszach (zamiast wpisywać wartość)') ?></label>
                            </div>
                            <p class="text-muted small mt-2 mb-0"><?= te('Pola uzupełniane przez skany (np. system operacyjny, liczba CPU) zostaną nadpisane przy następnym skanie.') ?></p>
                        </div>
                    <?php endif; ?>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-check mr-1"></i><?= te('Zastosuj do zaznaczonych') ?></button>
                </div>
            </form>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Sprawdzenie i normalizacja wartości pola przed zapisem hurtowym. Zwraca [wartość, błąd]. */
function bulk_field_value(array $meta, string $raw): array
{
    $raw = trim($raw);
    $kind = $meta['type'] ?? 'text';
    if ($kind === 'select') {
        $ids = array_column(option_rows($meta['ref'], $meta['label_field'] ?? 'name'), 'id');
        return in_array((int) $raw, array_map('intval', $ids), true) ? [(int) $raw, null] : [null, t('Wybrana pozycja nie istnieje.')];
    }
    if ($kind === 'select_static') {
        return array_key_exists($raw, $meta['options']) ? [$raw, null] : [null, t('Niedozwolona wartość.')];
    }
    if ($kind === 'number') {
        return is_numeric($raw) ? [$raw, null] : [null, t('To pole wymaga liczby.')];
    }
    if ($kind === 'date') {
        $date = DateTime::createFromFormat('Y-m-d', $raw);
        return $date && $date->format('Y-m-d') === $raw ? [$raw, null] : [null, t('Data musi mieć postać RRRR-MM-DD.')];
    }
    if ($kind === 'email') {
        return filter_var($raw, FILTER_VALIDATE_EMAIL) ? [$raw, null] : [null, t('Niepoprawny adres e-mail.')];
    }
    return [mb_substr($raw, 0, $kind === 'textarea' ? 5000 : 255), null];
}

/**
 * Zamiana przypisania (projekt) jednego elementu.
 * $from = null: nowe przypisanie zastępuje wszystkie dotychczasowe (tylko te, które użytkownik widzi);
 * $from = id: zamieniane jest tylko to jedno - element bez niego zostaje bez zmian (zwraca false).
 * Uwagi / rola przechodzą ze starego przypisania, o ile nie podano nowych.
 */
function bulk_replace_link(PDO $pdo, array $link, string $type, int $id, int $target, ?int $from, ?string $extra, callable $canSee): bool
{
    $where = implode(' AND ', array_map(fn ($col) => "{$col} = ?", $link['cols']));
    $key = $link['typed'] ? [$type, $id] : [$id];
    $stmt = $pdo->prepare("SELECT {$link['fk']} AS target, {$link['extra']} AS extra FROM {$link['table']} WHERE {$where}");
    $stmt->execute($key);
    $existing = array_column($stmt->fetchAll(), 'extra', 'target');

    if ($from !== null) {
        if (!array_key_exists($from, $existing) || $from === $target) {
            return false;
        }
        $remove = [$from];
        $carry = $extra ?? $existing[$from];
    } else {
        $remove = array_values(array_filter(array_keys($existing), fn ($old) => (int) $old !== $target && $canSee((int) $old)));
        if (!$remove && array_key_exists($target, $existing) && $extra === null) {
            return false;   // już ma dokładnie to przypisanie
        }
        $carry = $extra ?? ($existing[$target] ?? (count($existing) === 1 ? reset($existing) : null));
    }
    $columns = array_merge([$link['fk']], $link['cols'], [$link['extra']]);
    $pdo->prepare("INSERT INTO {$link['table']} (" . implode(', ', $columns) . ') VALUES (' . implode(', ', array_fill(0, count($columns), '?')) . ")
        ON DUPLICATE KEY UPDATE {$link['extra']} = COALESCE(VALUES({$link['extra']}), {$link['extra']})")
        ->execute(array_merge([$target], $key, [$carry !== null ? mb_substr((string) $carry, 0, $link['extra'] === 'role' ? 120 : 255) : null]));
    if ($remove) {
        $pdo->prepare("DELETE FROM {$link['table']} WHERE {$where} AND {$link['fk']} IN (" . implode(',', array_map('intval', $remove)) . ')')->execute($key);
    }
    return true;
}

/**
 * Wykonanie zmiany hurtowej. Każdy wiersz jest sprawdzany osobno pod kątem prawa edycji.
 * Zwraca ['changed' => n, 'skipped' => n, 'error' => ?string, 'what' => opis].
 */
function bulk_apply(string $type, array $ids, string $op, array $post): array
{
    device_write_source('manual');     // zmiana człowieka obowiązuje i nie nadpisze jej skan
    $def = entity_definition($type);
    $result = ['changed' => 0, 'skipped' => 0, 'unchanged' => 0, 'error' => null, 'what' => ''];
    if (!$def || !isset(bulk_operations($type, $def)[$op])) {
        return ['error' => t('Ta operacja nie jest dostępna dla tej listy.')] + $result;
    }
    $ids = array_values(array_unique(array_filter(array_map('intval', $ids), fn ($id) => $id > 0)));
    if (!$ids) {
        return ['error' => t('Nie zaznaczono żadnego wiersza.')] + $result;
    }
    if (count($ids) > 2000) {
        return ['error' => t('Za dużo wierszy naraz (limit 2000).')] + $result;
    }
    $pdo = db();
    $table = preg_replace('/[^a-z0-9_]/i', '', (string) $def['table']);

    // Dostęp do skanowania: każdy element osobno (adres zarządzania / IP), bez wspólnej transakcji.
    if ($op === 'scan_access') {
        $ipColumn = $type === 'virtual_machines' ? 'ip_address' : 'management_ip';
        $nameColumn = $type === 'physical_servers' ? 'hostname' : 'name';
        $load = $pdo->prepare("SELECT id, {$ipColumn} AS ip, {$nameColumn} AS label FROM {$table} WHERE id = ?");
        $items = [];
        foreach ($ids as $id) {
            $load->execute([$id]);
            $row = $load->fetch();
            if (!$row || !user_can('edit', $type, $id) || trim((string) $row['ip']) === '') {
                $result['skipped']++;
                continue;
            }
            $items[] = [trim((string) $row['ip']), (string) $row['label'], ['notes' => 'Dodane hurtowo z listy: ' . $def['title'] . ' (' . date('Y-m-d') . ').']];
        }
        $bulk = scan_access_bulk($pdo, $items, $post);
        $bulk['skipped'] += $result['skipped'];
        if ($bulk['error'] === null && $bulk['errors']) {
            $bulk['what'] .= '.' . rtrim(scan_access_bulk_errors_text($bulk), '.');
        }
        return $bulk;
    }

    // Kasowanie: tą samą drogą co pojedyncze (załączniki, powiązania); każdy wiersz ma własną transakcję.
    if ($op === 'delete') {
        $exists = $pdo->prepare("SELECT id FROM {$table} WHERE id = ?");
        foreach ($ids as $id) {
            $exists->execute([$id]);
            if (!$exists->fetchColumn() || !user_can('delete', $type, $id)) {
                $result['skipped']++;
                continue;
            }
            delete_entity_with_dependencies($type, $id, $def);
            $result['changed']++;
        }
        $result['what'] = t('usunięto');
        return $result;
    }

    // Przygotowanie operacji: funkcja wykonywana dla jednego elementu.
    $apply = null;
    switch ($op) {
        case 'tag_add':
        case 'tag_remove':
            $tagIds = array_values(array_intersect(array_map('intval', (array) ($post['tag_ids'] ?? [])), array_keys(tags_assignable())));
            if (!$tagIds) {
                return ['error' => t('Wybierz przynajmniej jeden tag.')] + $result;
            }
            $names = array_map(fn ($tagId) => tags_all()[$tagId]['name'], $tagIds);
            $result['what'] = ($op === 'tag_add' ? t('dodano tagi') . ': ' : t('zdjęto tagi') . ': ') . implode(', ', $names);
            $apply = function (int $id) use ($type, $tagIds, $op): void {
                foreach ($tagIds as $tagId) {
                    $op === 'tag_add' ? tag_assign($type, $id, $tagId) : tag_unassign($type, $id, $tagId);
                }
            };
            break;

        case 'project_set':
        case 'project_add':
        case 'project_remove':
            $projectId = (int) ($post['project_id'] ?? 0);
            if ($projectId <= 0 || !user_can('view', 'projects', $projectId) || row_label($projectId, 'projects') === '') {
                return ['error' => t('Wybierz projekt.')] + $result;
            }
            $notes = trim((string) ($post['project_notes'] ?? '')) ?: null;
            if ($op === 'project_set') {
                $from = (int) ($post['project_from'] ?? 0) ?: null;
                if ($from !== null && ($from === $projectId || !user_can('view', 'projects', $from) || row_label($from, 'projects') === '')) {
                    return ['error' => t('Projekt do zastąpienia musi być inny niż nowy.')] + $result;
                }
                $name = row_label($projectId, 'projects', 'name', false);
                $result['what'] = $from !== null ? t('projekt „{from}” zamieniono na „{name}”', ['from' => row_label($from, 'projects', 'name', false), 'name' => $name]) : t('projekt zmieniono na „{name}” (zastępując dotychczasowe)', ['name' => $name]);
                $link = ['table' => 'project_links', 'fk' => 'project_id', 'cols' => ['entity_type', 'entity_id'], 'extra' => 'notes', 'typed' => true];
                $apply = fn (int $id) => bulk_replace_link($pdo, $link, $type, $id, $projectId, $from, $notes, fn (int $old) => user_can('view', 'projects', $old));
                break;
            }
            $result['what'] = ($op === 'project_add' ? t('dopisano do projektu') . ': ' : t('usunięto z projektu') . ': ') . row_label($projectId, 'projects', 'name', false);
            $insert = $pdo->prepare('INSERT INTO project_links (project_id, entity_type, entity_id, notes) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE notes = COALESCE(VALUES(notes), notes)');
            $delete = $pdo->prepare('DELETE FROM project_links WHERE project_id = ? AND entity_type = ? AND entity_id = ?');
            $apply = fn (int $id) => $op === 'project_add' ? $insert->execute([$projectId, $type, $id, $notes]) : $delete->execute([$projectId, $type, $id]);
            break;

        case 'maintainer_set':
        case 'maintainer_clear':
            $maintainerId = $op === 'maintainer_set' ? (int) ($post['maintainer_id'] ?? 0) : null;
            if ($op === 'maintainer_set' && ($maintainerId <= 0 || row_label($maintainerId, 'contacts') === '')) {
                return ['error' => t('Wybierz osobę odpowiedzialną.')] + $result;
            }
            $result['what'] = $op === 'maintainer_set' ? t('osoba odpowiedzialna') . ': ' . row_label($maintainerId, 'contacts', 'name', false) : t('usunięto osobę odpowiedzialną');
            $setMaintainer = $pdo->prepare("UPDATE {$table} SET maintainer_contact_id = ? WHERE id = ?");
            $apply = function (int $id) use ($setMaintainer, $maintainerId): void {
                $setMaintainer->execute([$maintainerId, $id]);
            };
            break;

        case 'contact_add':
        case 'contact_remove':
            $contactId = (int) ($post['contact_id'] ?? 0);
            if ($contactId <= 0 || row_label($contactId, 'contacts') === '') {
                return ['error' => t('Wybierz osobę kontaktową.')] + $result;
            }
            $role = mb_substr(trim((string) ($post['contact_role'] ?? '')), 0, 120) ?: null;
            $result['what'] = ($op === 'contact_add' ? t('dopisano osobę') . ': ' : t('usunięto osobę') . ': ') . row_label($contactId, 'contacts', 'name', false) . ($op === 'contact_add' && $role ? ' (' . $role . ')' : '');
            $exists = $pdo->prepare('SELECT id FROM contact_links WHERE contact_id = ? AND entity_type = ? AND entity_id = ? AND (role <=> ?) LIMIT 1');
            $insert = $pdo->prepare('INSERT INTO contact_links (contact_id, entity_type, entity_id, role) VALUES (?, ?, ?, ?)');
            $delete = $pdo->prepare('DELETE FROM contact_links WHERE contact_id = ? AND entity_type = ? AND entity_id = ?');
            $apply = function (int $id) use ($op, $exists, $insert, $delete, $contactId, $type, $role): void {
                if ($op === 'contact_remove') {
                    $delete->execute([$contactId, $type, $id]);
                    return;
                }
                $exists->execute([$contactId, $type, $id, $role]);
                if (!$exists->fetchColumn()) {
                    $insert->execute([$contactId, $type, $id, $role]);
                }
            };
            break;

        case 'field_set':
            $field = (string) ($post['field'] ?? '');
            $fields = bulk_fields($def);
            if (!isset($fields[$field])) {
                return ['error' => t('Tego pola nie można ustawiać hurtem.')] + $result;
            }
            $meta = $fields[$field];
            $raw = trim((string) (($post['value'] ?? [])[$field] ?? ''));
            if (!empty($post['clear'])) {
                if (!empty($meta['required'])) {
                    return ['error' => t('Pole „{label}” jest wymagane – nie można go wyczyścić.', ['label' => $meta['label']])] + $result;
                }
                $value = null;
                $result['what'] = t('wyczyszczono pole „{label}”', ['label' => $meta['label']]);
            } else {
                if ($raw === '') {
                    return ['error' => t('Podaj nową wartość albo zaznacz „Wyczyść to pole”.')] + $result;
                }
                [$value, $error] = bulk_field_value($meta, $raw);
                if ($error !== null) {
                    return ['error' => $meta['label'] . ': ' . $error] + $result;
                }
                $shown = match ($meta['type'] ?? 'text') {
                    'select' => row_label((int) $value, $meta['ref'], $meta['label_field'] ?? 'name'),
                    'select_static' => (string) $meta['options'][$value],
                    default => mb_strimwidth((string) $value, 0, 60, '…'),
                };
                $result['what'] = t('pole „{label}” =', ['label' => $meta['label']]) . ' ' . $shown;
            }
            $column = preg_replace('/[^a-z0-9_]/i', '', $field);
            $update = $pdo->prepare("UPDATE {$table} SET {$column} = ? WHERE id = ?");
            $apply = fn (int $id) => $update->execute([$value, $id]);
            break;

        case 'zone_set':
        case 'zone_clear':
            $zone = false;
            if ($op === 'zone_set') {
                [$zone, $error] = zones_bulk_choice($post);
                if ($error !== null) {
                    return ['error' => $error] + $result;
                }
            }
            if ($type === 'networks') {
                $result['what'] = t('strefa sieciowa') . ': ' . ($zone === null ? t('bez strefy') : zones_all()[$zone]['name']);
                $update = $pdo->prepare('UPDATE networks SET zone_id = ? WHERE id = ?');
                $apply = fn (int $id) => $update->execute([$zone, $id]);
                break;
            }
            $result['what'] = $op === 'zone_clear' ? t('strefa sieciowa liczona z sieci') : t('strefa sieciowa ustawiona ręcznie') . ': ' . ($zone === null ? t('bez strefy') : zones_all()[$zone]['name']);
            $by = (string) (current_user()['name'] ?? '');
            $apply = fn (int $id) => zones_set_override($type, $id, $zone, $by);
            break;
    }

    $exists = $pdo->prepare("SELECT id FROM {$table} WHERE id = ?");
    $pdo->beginTransaction();
    try {
        foreach ($ids as $id) {
            $exists->execute([$id]);
            if (!$exists->fetchColumn() || !user_can('edit', $type, $id)) {
                $result['skipped']++;
                continue;
            }
            if ($apply($id) === false) {
                $result['unchanged']++;     // np. element nie miał przypisania, które miało zostać zamienione
                continue;
            }
            $result['changed']++;
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        return ['changed' => 0, 'skipped' => 0, 'unchanged' => 0, 'error' => t('Zmiana nie została zapisana') . ': ' . td($e->getMessage()), 'what' => $result['what']];
    }
    return $result;
}

/* ====================== Eksport ====================== */

function export_filename(string $title, string $extension): string
{
    $map = ['ą' => 'a', 'ć' => 'c', 'ę' => 'e', 'ł' => 'l', 'ń' => 'n', 'ó' => 'o', 'ś' => 's', 'ź' => 'z', 'ż' => 'z', 'Ą' => 'A', 'Ć' => 'C', 'Ę' => 'E', 'Ł' => 'L', 'Ń' => 'N', 'Ó' => 'O', 'Ś' => 'S', 'Ź' => 'Z', 'Ż' => 'Z'];
    $slug = trim((string) preg_replace('/[^A-Za-z0-9]+/', '-', strtr($title, $map)), '-');
    return 'sysmon-' . strtolower($slug !== '' ? substr($slug, 0, 60) : 'eksport') . '-' . date('Ymd-Hi') . '.' . $extension;
}

/** CSV dla polskiego Excela: średnik, UTF-8 z BOM, CRLF; wartości wyglądające na formułę są neutralizowane. */
function export_csv(array $headers, array $rows): string
{
    $cell = function (mixed $value): string {
        $value = (string) $value;
        if ($value !== '' && preg_match('/^[=+@\t\r]|^-(?![0-9 ]|$)/', $value)) {
            $value = "'" . $value;
        }
        return '"' . str_replace('"', '""', $value) . '"';
    };
    $out = "\xEF\xBB\xBF" . implode(';', array_map($cell, $headers)) . "\r\n";
    foreach ($rows as $row) {
        $out .= implode(';', array_map($cell, $row)) . "\r\n";
    }
    return $out;
}

/** Minimalny zapis ZIP (deflate) - obraz PHP nie ma rozszerzenia zip, a XLSX to archiwum ZIP z plikami XML. */
function zip_build(array $files): string
{
    $body = '';
    $central = '';
    $offset = 0;
    foreach ($files as $name => $content) {
        $crc = crc32($content);
        $packed = gzdeflate($content, 6);
        $head = pack('vvvvvVVVvv', 20, 0x0800, 8, 0, 0x21, $crc, strlen($packed), strlen($content), strlen($name), 0);
        $local = "PK\x03\x04" . $head . $name . $packed;
        $central .= "PK\x01\x02" . pack('v', 20) . $head . pack('vvvVV', 0, 0, 0, 0, $offset) . $name;
        $body .= $local;
        $offset += strlen($local);
    }
    return $body . $central . "PK\x05\x06" . pack('vvvvVVv', 0, 0, count($files), count($files), strlen($central), $offset, 0);
}

/** Arkusz XLSX: pogrubiony, zamrożony nagłówek z filtrem, szerokości kolumn według treści, liczby jako liczby. */
function export_xlsx(string $title, array $headers, array $rows): string
{
    $x = fn (string $text): string => htmlspecialchars((string) preg_replace('/[^\x09\x0A\x0D\x20-\x{D7FF}\x{E000}-\x{FFFD}]/u', '', $text), ENT_XML1 | ENT_QUOTES, 'UTF-8');
    $colName = function (int $index): string {
        $name = '';
        for ($n = $index + 1; $n > 0; $n = intdiv($n - 1, 26)) {
            $name = chr(65 + ($n - 1) % 26) . $name;
        }
        return $name;
    };
    $columns = count($headers);
    $widths = array_map(fn ($header) => mb_strlen((string) $header), $headers);
    $sheetRows = '<row r="1">';
    foreach ($headers as $i => $header) {
        $sheetRows .= '<c r="' . $colName($i) . '1" t="inlineStr" s="1"><is><t xml:space="preserve">' . $x((string) $header) . '</t></is></c>';
    }
    $sheetRows .= '</row>';
    $r = 1;
    foreach ($rows as $row) {
        $r++;
        $sheetRows .= '<row r="' . $r . '">';
        for ($i = 0; $i < $columns; $i++) {
            $value = (string) ($row[$i] ?? '');
            if ($value === '') {
                continue;
            }
            $widths[$i] = max($widths[$i], min(60, mb_strlen($value)));
            $ref = $colName($i) . $r;
            if (preg_match('/^-?(0|[1-9]\d{0,14})(\.\d{1,10})?$/', $value)) {
                $sheetRows .= '<c r="' . $ref . '"><v>' . $value . '</v></c>';
            } else {
                $sheetRows .= '<c r="' . $ref . '" t="inlineStr"><is><t xml:space="preserve">' . $x($value) . '</t></is></c>';
            }
        }
        $sheetRows .= '</row>';
    }
    $cols = '';
    foreach ($widths as $i => $width) {
        $cols .= '<col min="' . ($i + 1) . '" max="' . ($i + 1) . '" width="' . max(8, min(62, $width + 3)) . '" customWidth="1"/>';
    }
    $lastRef = $colName(max(0, $columns - 1)) . $r;
    $sheetName = $x(mb_substr((string) preg_replace('/[\[\]\*\?\/\\\\:]/u', ' ', $title !== '' ? $title : 'Eksport'), 0, 31));
    $ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
    $head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n";

    return zip_build([
        '[Content_Types].xml' => $head . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        '_rels/.rels' => $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        'xl/workbook.xml' => $head . '<workbook xmlns="' . $ns . '" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="' . $sheetName . '" sheetId="1" r:id="rId1"/></sheets></workbook>',
        'xl/_rels/workbook.xml.rels' => $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        'xl/styles.xml' => $head . '<styleSheet xmlns="' . $ns . '"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE9ECEF"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs></styleSheet>',
        'xl/worksheets/sheet1.xml' => $head . '<worksheet xmlns="' . $ns . '"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' . $cols . '</cols><sheetData>' . $sheetRows . '</sheetData>' . ($columns > 0 ? '<autoFilter ref="A1:' . $lastRef . '"/>' : '') . '</worksheet>',
    ]);
}
