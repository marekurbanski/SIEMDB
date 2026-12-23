<?php

/**
 * Licencje: nazwa, aplikacja i wersja, numery, klucz / login i hasło (szyfrowane), okres ważności, powiadomienie
 * X dni przed końcem. Powiązania (wiele): firmy, projekty, urządzenia każdego typu, użytkownicy portalu z rolą
 * (dodatkowi odbiorcy powiadomienia), dokumenty. Historia przedłużeń.
 * Typy firm: słownik z dwoma stałymi typami (Dostawca, Klient) i dowolnymi własnymi.
 */

function license_column_exists(PDO $pdo, string $table, string $column): bool
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?');
    $stmt->execute([$table, $column]);
    return (int) $stmt->fetchColumn() > 0;
}

function migrate_licenses_v2(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

    // Typy firm (słownik). Dostawca i Klient są stałe - nie da się ich usunąć.
    $pdo->exec("CREATE TABLE IF NOT EXISTS company_types (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        description VARCHAR(255) NULL,
        is_system TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_company_types_name (name)
    ) {$charset}");
    $pdo->exec("INSERT IGNORE INTO company_types (name, is_system) VALUES ('Dostawca', 1), ('Klient', 1)");
    $pdo->exec("UPDATE company_types SET is_system = 1 WHERE name IN ('Dostawca', 'Klient')");
    if (!license_column_exists($pdo, 'companies', 'company_type_id')) {
        $pdo->exec('ALTER TABLE companies ADD COLUMN company_type_id INT NULL AFTER name');
    }

    $columns = [
        'description' => 'TEXT NULL AFTER name',
        'app_name' => 'VARCHAR(190) NULL AFTER description',
        'app_version' => 'VARCHAR(120) NULL AFTER app_name',
        'serial_number' => 'VARCHAR(190) NULL AFTER app_version',
        'license_number' => 'VARCHAR(190) NULL AFTER serial_number',
        'key_secret' => 'TEXT NULL AFTER license_number',
        'login' => 'VARCHAR(190) NULL AFTER key_secret',
        'password_secret' => 'TEXT NULL AFTER login',
        'active' => 'TINYINT(1) NOT NULL DEFAULT 1 AFTER valid_to',
        'notify_days' => 'INT NULL AFTER active',
        'notification_ids' => 'VARCHAR(500) NULL AFTER notify_days',
        'notify_sent_for' => 'DATE NULL AFTER notification_ids',
        'notify_sent_state' => 'VARCHAR(10) NULL AFTER notify_sent_for',
        'supplier_company_id' => 'INT NULL',
        'vendor_url' => 'VARCHAR(255) NULL',
        'updated_at' => 'DATETIME NULL',
    ];
    $fresh = !license_column_exists($pdo, 'licenses', 'key_secret');
    foreach ($columns as $column => $definition) {
        if (!license_column_exists($pdo, 'licenses', $column)) {
            $pdo->exec("ALTER TABLE licenses ADD COLUMN {$column} {$definition}");
        }
    }
    if ($fresh) {
        // Dane sprzed przebudowy: "Produkt / edycja" → nazwa aplikacji, jawny "Klucz / numer umowy" → zaszyfrowany klucz.
        $pdo->exec('UPDATE licenses SET app_name = product WHERE app_name IS NULL AND product IS NOT NULL AND product <> ""');
        $update = $pdo->prepare('UPDATE licenses SET key_secret = ?, license_key = NULL WHERE id = ?');
        foreach ($pdo->query('SELECT id, license_key FROM licenses WHERE license_key IS NOT NULL AND license_key <> ""')->fetchAll() as $row) {
            $update->execute([scan_encrypt((string) $row['license_key']), (int) $row['id']]);
        }
        // Licencja przypięta do projektu z jego karty: teraz jak w formularzu licencji (project_links).
        $pdo->exec("INSERT IGNORE INTO project_links (project_id, entity_type, entity_id) SELECT entity_id, 'licenses', license_id FROM license_links WHERE entity_type = 'projects'");
        $pdo->exec("DELETE FROM license_links WHERE entity_type = 'projects'");
    }

    $pdo->exec("CREATE TABLE IF NOT EXISTS license_users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        license_id INT NOT NULL,
        user_id INT NOT NULL,
        role VARCHAR(120) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_license_users (license_id, user_id),
        KEY idx_license_users_user (user_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS license_renewals (
        id INT AUTO_INCREMENT PRIMARY KEY,
        license_id INT NOT NULL,
        old_valid_from DATE NULL,
        old_valid_to DATE NULL,
        new_valid_from DATE NULL,
        new_valid_to DATE NULL,
        changed_by VARCHAR(120) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        KEY idx_license_renewals (license_id)
    ) {$charset}");
}

/* ====================== Typy firm ====================== */

function company_type_is_system(int $id): bool
{
    $stmt = db()->prepare('SELECT is_system FROM company_types WHERE id = ?');
    $stmt->execute([$id]);
    return (bool) $stmt->fetchColumn();
}

/** Firmy typu Dostawca - na górze listy wyboru dostawcy licencji. */
function company_supplier_ids(): array
{
    return array_map('intval', db()->query("SELECT c.id FROM companies c JOIN company_types t ON t.id = c.company_type_id WHERE t.name = 'Dostawca'")->fetchAll(PDO::FETCH_COLUMN));
}

/* ====================== Słowniki i pomocnicze ====================== */

/** Urządzenia i inne elementy, do których można przypiąć licencję. */
function license_device_types(): array
{
    return [
        'network_devices' => t('Urządzenia sieciowe'), 'physical_servers' => t('Serwery fizyczne'), 'hypervisors' => t('Wirtualizatory'), 'virtual_machines' => t('Maszyny VM'),
        'applications' => t('Aplikacje'), 'sim_cards' => t('Karty SIM'), 'networks' => t('Sieci'), 'vlans' => t('VLANy'), 'racks' => t('Szafy rack'), 'data_centers' => t('Serwerownie'),
    ];
}

/** Wszystko, co trafia do license_links: firmy i urządzenia. */
function license_link_types(): array
{
    return ['companies' => t('Firmy')] + license_device_types();
}

function license_user_roles(): array
{
    return ['Właściciel licencji', 'Administrator', 'Osoba odpowiedzialna za odnowienie', 'Księgowość', 'Użytkownik licencji', 'Kierownik projektu'];
}

/** Dni do końca ważności (ujemne = po terminie) albo null dla bezterminowej. */
function license_days_left(?string $validTo): ?int
{
    if (!$validTo) {
        return null;
    }
    return (int) floor((strtotime($validTo . ' 00:00:00') - strtotime(date('Y-m-d') . ' 00:00:00')) / 86400);
}

/** Licencje do odnowienia: aktywne, po terminie albo w oknie powiadomienia (domyślnie 30 dni). */
function licenses_expiring(int $defaultDays = 30): array
{
    $out = [];
    foreach (db()->query('SELECT id, name, app_name, valid_to, notify_days FROM licenses WHERE active = 1 AND valid_to IS NOT NULL ORDER BY valid_to') as $row) {
        $days = license_days_left((string) $row['valid_to']);
        $window = $row['notify_days'] !== null ? (int) $row['notify_days'] : $defaultDays;
        if ($days !== null && $days <= max($window, 0) && user_can('view', 'licenses', (int) $row['id'])) {
            $out[] = $row + ['days' => $days];
        }
    }
    return $out;
}

function license_links_of(int $id): array
{
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM license_links WHERE license_id = ? ORDER BY entity_type, entity_id');
    $stmt->execute([$id]);
    $companies = $elements = [];
    foreach ($stmt as $row) {
        if ($row['entity_type'] === 'companies') {
            $companies[] = (int) $row['entity_id'];
        } else {
            $elements[] = $row['entity_type'] . ':' . (int) $row['entity_id'];
        }
    }
    $stmt = db()->prepare("SELECT project_id FROM project_links WHERE entity_type = 'licenses' AND entity_id = ?");
    $stmt->execute([$id]);
    return ['companies' => $companies, 'projects' => array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)), 'elements' => $elements];
}

function license_users_of(int $id): array
{
    $stmt = db()->prepare('SELECT lu.user_id, lu.role, u.name, u.email, u.phone, u.active FROM license_users lu JOIN users u ON u.id = lu.user_id WHERE lu.license_id = ? ORDER BY u.name');
    $stmt->execute([$id]);
    return $stmt->fetchAll();
}

/** Odznaka ważności z uwzględnieniem wyłączenia i okna powiadomienia. */
function license_badge(array $row): string
{
    if (isset($row['active']) && !(int) $row['active']) {
        return '<span class="badge badge-secondary">' . te('nieaktywna') . '</span>';
    }
    return license_status_badge($row['valid_to'] ?: null, isset($row['notify_days']) && $row['notify_days'] !== null ? (int) $row['notify_days'] : null);
}

/* ====================== Formularz i zapis (haki encji) ====================== */

function license_before_save(array $data, array $post, int $id): array
{
    if ($data['name'] === null) {
        throw new RuntimeException(t('Wpisz nazwę licencji.'));
    }
    $data['name'] = mb_substr($data['name'], 0, 190);
    foreach (['valid_from', 'valid_to', 'support_until'] as $field) {
        if (array_key_exists($field, $data) && $data[$field] !== null && !preg_match('/^\d{4}-\d{2}-\d{2}$/', (string) $data[$field])) {
            throw new RuntimeException(t('Daty wpisz w formacie RRRR-MM-DD.'));
        }
    }
    if ($data['valid_from'] !== null && $data['valid_to'] !== null && $data['valid_from'] > $data['valid_to']) {
        throw new RuntimeException(t('Data „aktywna od” jest późniejsza niż „aktywna do”.'));
    }
    $data['active'] = $data['active'] === '0' ? 0 : 1;
    $data['notify_days'] = $data['notify_days'] !== null ? max(0, min(3650, (int) $data['notify_days'])) : null;
    if ($data['vendor_url'] !== null) {
        if (!preg_match('~^https?://~i', $data['vendor_url'])) {
            $data['vendor_url'] = 'https://' . $data['vendor_url'];
        }
        if (!filter_var($data['vendor_url'], FILTER_VALIDATE_URL)) {
            throw new RuntimeException(t('Adres panelu dostawcy jest niepoprawny.'));
        }
        $data['vendor_url'] = mb_substr($data['vendor_url'], 0, 255);
    }
    $known = notifications_all();
    $ids = array_values(array_filter(array_unique(array_map('intval', (array) ($post['notification_ids'] ?? []))), fn ($nid) => isset($known[$nid])));
    $data['notification_ids'] = $ids ? implode(',', $ids) : null;
    $data['updated_at'] = date('Y-m-d H:i:s');

    if ($id) {
        $stmt = db()->prepare('SELECT valid_from, valid_to, notify_days FROM licenses WHERE id = ?');
        $stmt->execute([$id]);
        $old = $stmt->fetch() ?: [];
        if ($old && ((string) $old['valid_to'] !== (string) $data['valid_to'] || (string) $old['valid_from'] !== (string) $data['valid_from'])) {
            db()->prepare('INSERT INTO license_renewals (license_id, old_valid_from, old_valid_to, new_valid_from, new_valid_to, changed_by) VALUES (?, ?, ?, ?, ?, ?)')
                ->execute([$id, $old['valid_from'], $old['valid_to'], $data['valid_from'], $data['valid_to'], current_user()['name'] ?? null]);
        }
        if ($old && ((string) $old['valid_to'] !== (string) $data['valid_to'] || (string) $old['notify_days'] !== (string) $data['notify_days'])) {
            $data['notify_sent_for'] = null;      // nowy termin: powiadomienie wyjdzie znowu
            $data['notify_sent_state'] = null;
        }
    }
    return $data;
}

function license_after_save(int $id, array $post): void
{
    $pdo = db();
    project_links_sync('licenses', $id, (array) ($post['projects'] ?? []));
    $values = array_merge(
        array_map(fn ($companyId) => 'companies:' . (int) $companyId, (array) ($post['companies'] ?? [])),
        array_map('strval', (array) ($post['elements'] ?? []))
    );
    element_links_sync('license_links', 'license_id', $id, $values, license_link_types());

    // Użytkownicy z rolą: lista dokładnie taka jak w formularzu.
    if (isset($post['lu_user'])) {
        $wanted = [];
        foreach ((array) $post['lu_user'] as $index => $userId) {
            $userId = (int) $userId;
            if ($userId > 0) {
                $wanted[$userId] = mb_substr(trim((string) (($post['lu_role'] ?? [])[$index] ?? '')), 0, 120) ?: null;
            }
        }
        $existing = array_map('intval', array_column(license_users_of($id), 'user_id'));
        foreach (array_diff($existing, array_keys($wanted)) as $userId) {
            $pdo->prepare('DELETE FROM license_users WHERE license_id = ? AND user_id = ?')->execute([$id, $userId]);
        }
        $upsert = $pdo->prepare('INSERT INTO license_users (license_id, user_id, role) SELECT ?, id, ? FROM users WHERE id = ? ON DUPLICATE KEY UPDATE role = VALUES(role)');
        foreach ($wanted as $userId => $role) {
            $upsert->execute([$id, $role, $userId]);
        }
    }

    // Dokument z formularza licencji: pliki + rodzaj z listy (albo nowy rodzaj dopisany do słownika).
    $files = document_uploaded_files($_FILES['lic_files'] ?? []);
    if ($files && user_can_create('documents')) {
        $typeId = license_document_type_from_post($post, 'lic_doc_type', 'lic_doc_type_new');
        $title = mb_substr(trim((string) ($post['lic_doc_title'] ?? '')), 0, 190);
        if ($title === '') {
            $title = mb_substr(pathinfo((string) $files[0]['name'], PATHINFO_FILENAME), 0, 190) ?: t('Dokument licencji');
        }
        $pdo->prepare('INSERT INTO documents (title, document_type_id, author, updated_at) VALUES (?, ?, ?, NOW())')->execute([$title, $typeId, current_user()['name'] ?? null]);
        $docId = (int) $pdo->lastInsertId();
        $pdo->prepare("INSERT IGNORE INTO document_links (document_id, entity_type, entity_id) VALUES (?, 'licenses', ?)")->execute([$docId, $id]);
        if ($errors = document_store_uploads($docId, $_FILES['lic_files'])) {
            $_SESSION['entity_error'] = t('Licencja zapisana, ale nie wszystkie pliki') . ': ' . implode(' ', $errors);
        }
    }
}

/** Rodzaj dokumentu z listy albo nowy, dopisany do słownika (gdy użytkownik może go uzupełniać). */
function license_document_type_from_post(array $post, string $selectField, string $newField): ?int
{
    $new = mb_substr(trim((string) ($post[$newField] ?? '')), 0, 120);
    if ($new !== '' && user_can_create('document_types')) {
        db()->prepare('INSERT IGNORE INTO document_types (name) VALUES (?)')->execute([$new]);
        $stmt = db()->prepare('SELECT id FROM document_types WHERE name = ?');
        $stmt->execute([$new]);
        return (int) $stmt->fetchColumn() ?: null;
    }
    $typeId = (int) ($post[$selectField] ?? 0);
    return $typeId > 0 ? $typeId : null;
}

function document_type_options(?int $selected = null): string
{
    $html = '<option value="">- ' . te('wybierz') . ' -</option>';
    foreach (option_rows('document_types') as $row) {
        $html .= '<option value="' . (int) $row['id'] . '"' . ((int) $row['id'] === $selected ? ' selected' : '') . '>' . e((string) $row['label']) . '</option>';
    }
    return $html;
}

function license_form_extra(int $id, array $row): string
{
    $posted = $_SERVER['REQUEST_METHOD'] === 'POST';
    $links = $id ? license_links_of($id) : ['companies' => array_filter([(int) ($_GET['company_id'] ?? 0)]), 'projects' => array_filter([(int) ($_GET['project_id'] ?? 0)]), 'elements' => array_filter([(string) ($_GET['element'] ?? '')])];
    $companies = $posted ? array_map('intval', (array) ($_POST['companies'] ?? [])) : $links['companies'];
    $projects = $posted ? array_map('intval', (array) ($_POST['projects'] ?? [])) : $links['projects'];
    $elements = $posted ? array_map('strval', (array) ($_POST['elements'] ?? [])) : $links['elements'];
    $chosen = $posted ? array_map('intval', (array) ($_POST['notification_ids'] ?? [])) : array_map('intval', array_filter(explode(',', (string) ($row['notification_ids'] ?? ''))));
    $users = $id ? license_users_of($id) : [];
    $allUsers = db()->query('SELECT id, name, email, phone, active FROM users ORDER BY name')->fetchAll();
    $suppliers = array_flip(company_supplier_ids());

    $companyOptions = '';
    foreach (option_rows('companies') as $company) {
        if (user_can('view', 'companies', (int) $company['id'])) {
            $companyOptions .= '<option value="' . (int) $company['id'] . '"' . (in_array((int) $company['id'], $companies, true) ? ' selected' : '') . '>' . e((string) $company['label']) . (isset($suppliers[(int) $company['id']]) ? ' (' . te('Dostawca') . ')' : '') . '</option>';
        }
    }
    $notificationOptions = '';
    foreach (notifications_all() as $nid => $notification) {
        $notificationOptions .= '<option value="' . (int) $nid . '"' . (in_array((int) $nid, $chosen, true) ? ' selected' : '') . '>' . e((string) $notification['name']) . ' (' . e(strtoupper((string) $notification['channel'])) . ')' . ($notification['active'] ? '' : ' – ' . te('wyłączone')) . '</option>';
    }
    $userSelect = function (int $selected) use ($allUsers): string {
        $html = '<option value="">- ' . te('wybierz') . ' -</option>';
        foreach ($allUsers as $user) {
            $contact = trim((string) $user['email'] . ((string) $user['phone'] !== '' ? ', ' . $user['phone'] : ''));
            $html .= '<option value="' . (int) $user['id'] . '"' . ((int) $user['id'] === $selected ? ' selected' : '') . '>' . e((string) $user['name']) . ($contact !== '' ? ' – ' . e($contact) : '') . ((int) $user['active'] ? '' : ' (' . te('nieaktywny') . ')') . '</option>';
        }
        return $html;
    };
    $userRows = $users ?: [['user_id' => 0, 'role' => '']];
    $extraFields = ['vendor' => t('Producent'), 'license_type' => t('Rodzaj (per core, CAL, subskrypcja...)'), 'seats' => t('Liczba (stanowisk / rdzeni / sztuk)'), 'support_until' => t('Wsparcie do'), 'support_email' => t('E-mail do supportu'), 'support_phone' => t('Telefon do supportu'), 'cost' => t('Koszt'), 'notes' => t('Notatki')];
    $extraMeta = ['seats' => 'number', 'support_until' => 'date', 'support_email' => 'email', 'notes' => 'textarea'];
    $extraFilled = (bool) array_filter(array_keys($extraFields), fn ($field) => (string) ($row[$field] ?? '') !== '');
    ob_start();
    ?>
    <h6 class="mt-2 border-bottom pb-1"><i class="fas fa-bell mr-1 text-muted"></i><?= te('Powiadomienie o końcu ważności') ?></h6>
    <div class="row">
        <div class="col-md-6"><div class="form-group"><label for="lic-notifications"><?= te('Wyślij przez powiadomienia') ?></label>
            <select class="form-control js-picker" id="lic-notifications" name="notification_ids[]" multiple data-placeholder="<?= te('Wybierz powiadomienie…') ?>"><?= $notificationOptions ?></select>
            <small class="form-text text-muted"><?= te('Sposób wysyłki, odbiorcy i harmonogram są w Ustawienia → Powiadomienia. Wiadomość wychodzi raz, gdy do końca ważności zostanie tyle dni, ile wpisano wyżej, i drugi raz w dniu wygaśnięcia. Zmiana daty „aktywna do” uruchamia ją od nowa.') ?></small></div></div>
        <div class="col-md-6"><div class="form-group mb-1"><label><?= te('Użytkownicy i ich role') ?></label>
            <div class="alert alert-info py-1 px-2 small mb-2"><i class="fas fa-info-circle mr-1"></i><?= te('Ci użytkownicy dostaną powiadomienie o końcu ważności dodatkowo, oprócz odbiorców ustawionych w wybranych powiadomieniach (e-mail lub SMS – zależnie od sposobu wysyłki).') ?></div>
            <div class="js-lic-users">
                <?php foreach ($userRows as $userRow): ?>
                    <div class="form-row mb-1 js-lic-user-row">
                        <div class="col-6"><select class="form-control form-control-sm" name="lu_user[]"><?= $userSelect((int) $userRow['user_id']) ?></select></div>
                        <div class="col-5"><input class="form-control form-control-sm" name="lu_role[]" value="<?= e((string) $userRow['role']) ?>" list="lic-roles" placeholder="<?= te('Rola') ?>"></div>
                        <div class="col-1"><button type="button" class="btn btn-sm btn-outline-danger js-lic-user-del" title="<?= te('Usuń') ?>"><i class="fas fa-times"></i></button></div>
                    </div>
                <?php endforeach; ?>
            </div>
            <button type="button" class="btn btn-xs btn-outline-secondary js-lic-user-add"><i class="fas fa-plus mr-1"></i><?= te('Dodaj użytkownika') ?></button>
            <datalist id="lic-roles"><?php foreach (license_user_roles() as $role): ?><option value="<?= e(t($role)) ?>"><?php endforeach; ?></datalist>
        </div></div>
    </div>

    <h6 class="mt-3 border-bottom pb-1"><i class="fas fa-link mr-1 text-muted"></i><?= te('Powiązania') ?></h6>
    <div class="row">
        <div class="col-md-4"><div class="form-group"><label for="lic-companies"><?= te('Firmy') ?></label>
            <select class="form-control js-picker" id="lic-companies" name="companies[]" multiple data-placeholder="<?= te('Szukaj firmy…') ?>"><?= $companyOptions ?></select></div></div>
        <div class="col-md-4"><div class="form-group"><label for="lic-projects"><?= te('Projekty') ?></label>
            <select class="form-control js-picker" id="lic-projects" name="projects[]" multiple data-placeholder="<?= te('Szukaj projektu…') ?>"><?= project_options($projects) ?></select></div></div>
        <div class="col-md-4"><div class="form-group"><label for="lic-elements"><?= te('Konkretne urządzenia i inne elementy') ?></label>
            <select class="form-control js-picker" id="lic-elements" name="elements[]" multiple data-placeholder="<?= te('Szukaj urządzenia, serwera, aplikacji…') ?>"><?= element_options(license_device_types(), $elements) ?></select></div></div>
    </div>

    <?php if (user_can_create('documents')): ?>
    <h6 class="mt-3 border-bottom pb-1"><i class="fas fa-book mr-1 text-muted"></i><?= te('Dodaj dokument') ?></h6>
    <div class="row">
        <div class="col-md-4"><div class="form-group"><label for="lic-files"><?= te('Pliki') ?></label><input class="form-control" type="file" id="lic-files" name="lic_files[]" multiple></div></div>
        <div class="col-md-4"><div class="form-group"><label for="lic-doc-title"><?= te('Tytuł dokumentu (puste = nazwa pliku)') ?></label><input class="form-control" id="lic-doc-title" name="lic_doc_title"></div></div>
        <div class="col-md-4"><div class="form-group"><label for="lic-doc-type"><?= te('Rodzaj dokumentu') ?></label>
            <select class="form-control" id="lic-doc-type" name="lic_doc_type"><?= document_type_options() ?></select>
            <?php if (user_can_create('document_types')): ?><input class="form-control form-control-sm mt-1" name="lic_doc_type_new" placeholder="<?= te('…albo nowy rodzaj (dopisze się do słownika)') ?>"><?php endif; ?>
        </div></div>
        <div class="col-12"><small class="form-text text-muted mt-0 mb-2"><?= te('Pliki zapisują się jako nowy dokument w Dokumentacji, przypięty do tej licencji. Wszystkie dokumenty licencji są w zakładce „Dokumentacja”.') ?></small></div>
    </div>
    <?php endif; ?>

    <h6 class="mt-3 border-bottom pb-1"><a class="text-reset" data-toggle="collapse" href="#lic-extra"><i class="fas fa-angle-down mr-1 text-muted"></i><?= te('Dodatkowe') ?></a></h6>
    <div class="row collapse <?= $extraFilled ? 'show' : '' ?>" id="lic-extra">
        <?php foreach ($extraFields as $field => $label): ?>
            <div class="<?= $field === 'notes' ? 'col-md-12' : 'col-md-6' ?>"><div class="form-group"><label for="<?= e($field) ?>"><?= e($label) ?></label>
                <?= render_field($field, ['type' => $extraMeta[$field] ?? 'text'], $row[$field] ?? null) ?></div></div>
        <?php endforeach; ?>
    </div>
    <script>
    document.addEventListener('click', function (event) {
        var add = event.target.closest('.js-lic-user-add');
        var del = event.target.closest('.js-lic-user-del');
        if (add) {
            var list = add.parentNode.querySelector('.js-lic-users');
            var row = list.querySelector('.js-lic-user-row').cloneNode(true);
            row.querySelector('select').value = '';
            row.querySelector('input').value = '';
            list.appendChild(row);
        } else if (del) {
            var rows = del.closest('.js-lic-users').querySelectorAll('.js-lic-user-row');
            var current = del.closest('.js-lic-user-row');
            if (rows.length > 1) { current.remove(); } else { current.querySelector('select').value = ''; current.querySelector('input').value = ''; }
        }
    });
    </script>
    <?php
    return (string) ob_get_clean();
}

function license_cell(string $column, mixed $value, array $row): ?string
{
    return match ($column) {
        'valid_to' => license_badge($row),
        'active' => (int) $value ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary'),
        'notify' => $row['notify_days'] !== null && $row['notification_ids'] ? '<span class="text-nowrap" title="' . te('Powiadomienie przed końcem ważności') . '"><i class="fas fa-bell text-warning mr-1"></i>' . tf('{days} dni', ['days' => (int) $row['notify_days']]) . '</span>' : '<span class="text-muted" title="' . te('Bez powiadomienia') . '"><i class="far fa-bell-slash"></i></span>',
        'links' => license_links_html((int) $row['id']) ?: '<span class="text-muted">–</span>',
        'supplier_company_id' => $value ? entity_link('companies', (int) $value) : '',
        default => null,
    };
}

function license_links_html(int $id): string
{
    $links = license_links_of($id);
    $html = '';
    foreach ($links['companies'] as $companyId) {
        $html .= user_can('view', 'companies', $companyId) ? '<a class="badge badge-light border font-weight-normal mr-1" href="' . e(entity_url('companies', $companyId)) . '"><i class="fas fa-building mr-1"></i>' . e(row_label($companyId, 'companies')) . '</a>' : '';
    }
    foreach ($links['projects'] as $projectId) {
        $html .= user_can('view', 'projects', $projectId) ? '<a class="badge badge-light border font-weight-normal mr-1" href="' . e(entity_url('projects', $projectId)) . '"><i class="fas fa-folder-open mr-1"></i>' . e(row_label($projectId, 'projects')) . '</a>' : '';
    }
    foreach ($links['elements'] as $element) {
        [$type, $elementId] = explode(':', $element);
        $html .= user_can('view', $type, (int) $elementId) ? '<span class="mr-2">' . entity_link($type, (int) $elementId) . '</span>' : '';
    }
    return $html;
}

/* ====================== Zakładki ====================== */

/** Na karcie licencji: firmy, projekty, urządzenia i użytkownicy z rolą. */
function render_license_overview(int $id, array $row): string
{
    $links = license_links_of($id);
    $users = license_users_of($id);
    $secret = fn (string $field) => !empty($row[$field]) ? secret_mask(true, 'index.php?page=secret&kind=license&field=' . $field . '&id=' . $id, user_can('secrets', 'licenses', $id)) : '';
    $facts = [
        t('Aplikacja') => e(trim((string) $row['app_name'] . ' ' . (string) $row['app_version'])),
        t('Numer seryjny') => $row['serial_number'] ? '<code>' . e((string) $row['serial_number']) . '</code>' : '',
        t('Numer licencji') => $row['license_number'] ? '<code>' . e((string) $row['license_number']) . '</code>' : '',
        t('Serial / klucz') => $secret('key_secret'),
        t('Login') => e((string) $row['login']),
        t('Hasło') => $secret('password_secret'),
        t('Ważność') => license_badge($row),
        t('Aktywna od') => e((string) $row['valid_from']),
        t('Aktywna do') => e((string) ($row['valid_to'] ?: t('bezterminowa'))),
        t('Dostawca') => $row['supplier_company_id'] ? entity_link('companies', (int) $row['supplier_company_id']) : '',
        t('Panel dostawcy') => $row['vendor_url'] ? '<a href="' . e((string) $row['vendor_url']) . '" target="_blank" rel="noopener noreferrer">' . e((string) $row['vendor_url']) . ' <i class="fas fa-external-link-alt small"></i></a>' : '',
        t('Firmy') => implode(' ', array_map(fn ($cid) => entity_link('companies', $cid), array_filter($links['companies'], fn ($cid) => user_can('view', 'companies', $cid)))),
        t('Projekty') => implode(' ', array_map(fn ($pid) => entity_link('projects', $pid), array_filter($links['projects'], fn ($pid) => user_can('view', 'projects', $pid)))),
        t('Urządzenia i elementy') => implode(' ', array_map(function ($element) {
            [$type, $elementId] = explode(':', $element);
            return user_can('view', $type, (int) $elementId) ? '<span class="mr-2">' . entity_link($type, (int) $elementId) . '</span>' : '';
        }, $links['elements'])),
    ];
    $html = $row['description'] ? '<p class="mb-3">' . nl2br(e((string) $row['description'])) . '</p>' : '';
    $html .= '<dl class="row mb-3">';
    foreach ($facts as $label => $value) {
        if (trim(strip_tags($value)) !== '' || str_contains($value, '<button')) {
            $html .= '<dt class="col-sm-3">' . e($label) . '</dt><dd class="col-sm-9">' . $value . '</dd>';
        }
    }
    $html .= '</dl>';
    $html .= '<h6><i class="fas fa-users mr-1 text-muted"></i>' . te('Użytkownicy i ich role') . ' <span class="badge badge-light border">' . count($users) . '</span></h6>';
    if ($users) {
        $html .= '<div class="table-responsive"><table class="table table-sm mb-1"><thead><tr><th>' . te('Użytkownik') . '</th><th>' . te('Rola') . '</th><th>E-mail</th><th>' . te('Telefon') . '</th></tr></thead><tbody>';
        foreach ($users as $user) {
            $html .= '<tr><td>' . e((string) $user['name']) . ((int) $user['active'] ? '' : ' <span class="badge badge-secondary">' . te('nieaktywny') . '</span>') . '</td><td>' . e((string) $user['role']) . '</td><td>' . e((string) $user['email']) . '</td><td>' . e((string) $user['phone']) . '</td></tr>';
        }
        $html .= '</tbody></table></div>';
    }
    $html .= '<p class="small text-muted mb-0"><i class="fas fa-info-circle mr-1"></i>' . te('Ci użytkownicy dostaną powiadomienie o końcu ważności dodatkowo, oprócz odbiorców ustawionych w wybranych powiadomieniach (e-mail lub SMS – zależnie od sposobu wysyłki).') . '</p>';
    return $html;
}

function render_license_renewals(int $id): string
{
    $stmt = db()->prepare('SELECT * FROM license_renewals WHERE license_id = ? ORDER BY id DESC');
    $stmt->execute([$id]);
    $rows = $stmt->fetchAll();
    if (!$rows) {
        return '<p class="text-muted mb-0">' . te('Okres ważności nie był jeszcze zmieniany.') . '</p>';
    }
    $html = '<div class="table-responsive"><table class="table table-sm mb-0"><thead><tr><th>' . te('Kiedy') . '</th><th>' . te('Kto') . '</th><th>' . te('Było') . '</th><th>' . te('Jest') . '</th></tr></thead><tbody>';
    $range = fn ($from, $to) => e(($from ?: '…') . ' – ' . ($to ?: t('bezterminowa')));
    foreach ($rows as $row) {
        $html .= '<tr><td class="text-nowrap">' . e(substr((string) $row['created_at'], 0, 16)) . '</td><td>' . e((string) $row['changed_by']) . '</td><td>' . $range($row['old_valid_from'], $row['old_valid_to']) . '</td><td>' . $range($row['new_valid_from'], $row['new_valid_to']) . '</td></tr>';
    }
    return $html . '</tbody></table></div>';
}

/** Zakładka „Licencje” na karcie urządzenia, firmy albo projektu. */
function license_ids_for_element(string $type, int $id): array
{
    $stmt = $type === 'projects'
        ? db()->prepare("SELECT entity_id FROM project_links WHERE entity_type = 'licenses' AND project_id = ?")
        : db()->prepare('SELECT license_id FROM license_links WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute($type === 'projects' ? [$id] : [$type, $id]);
    return array_values(array_filter(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)), fn ($lid) => user_can('view', 'licenses', $lid)));
}

function render_element_licenses(string $type, int $id): string
{
    $ids = license_ids_for_element($type, $id);
    $rows = [];
    if ($ids) {
        $rows = db()->query('SELECT * FROM licenses WHERE id IN (' . implode(',', $ids) . ') ORDER BY name')->fetchAll();
    }
    $canEdit = user_can('edit', $type, $id);
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th><?= te('Licencja') ?></th><th><?= te('Aplikacja') ?></th><th><?= te('Numer licencji') ?></th><th><?= te('Dostawca') ?></th><th><?= te('Ważność') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr>
                    <td><?= entity_link('licenses', (int) $row['id'], (string) $row['name']) ?></td>
                    <td><?= e(trim($row['app_name'] . ' ' . $row['app_version'])) ?></td>
                    <td><?= e((string) $row['license_number']) ?></td>
                    <td><?= $row['supplier_company_id'] ? entity_link('companies', (int) $row['supplier_company_id']) : '' ?></td>
                    <td><?= license_badge($row) ?></td>
                    <td class="text-right"><?php if ($canEdit): ?><a class="btn btn-xs btn-danger" href="index.php?page=entity&type=<?= e($type) ?>&action=relation_remove&kind=license&id=<?= (int) $id ?>&license_id=<?= (int) $row['id'] ?>" onclick="return confirm(<?= tj('Usunąć powiązanie?') ?>)" title="<?= te('Odepnij') ?>"><i class="fas fa-unlink"></i></a><?php endif; ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr><td colspan="6" class="text-muted"><?= te('Brak przypisanych licencji.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php if ($canEdit): ?>
        <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=relation_add&kind=license&id=<?= (int) $id ?>" class="mt-2">
            <div class="form-row align-items-end">
                <div class="col-md-5"><select class="form-control form-control-sm" name="target_id" required>
                    <option value="">-- <?= te('Przypisz licencję') ?> --</option>
                    <?php foreach (db()->query('SELECT id, name FROM licenses ORDER BY name') as $opt): ?><?php if (!in_array((int) $opt['id'], $ids, true) && user_can('view', 'licenses', (int) $opt['id'])): ?><option value="<?= (int) $opt['id'] ?>"><?= e((string) $opt['name']) ?></option><?php endif; ?><?php endforeach; ?>
                </select></div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-link mr-1"></i><?= te('Powiąż') ?></button></div>
                <?php $prefill = $type === 'projects' ? 'project_id=' . $id : ($type === 'companies' ? 'company_id=' . $id : 'element=' . $type . ':' . $id); ?>
                <?php if (user_can_create('licenses')): ?><div class="col-md-3 small"><a href="index.php?page=entity&type=licenses&action=new&<?= e($prefill) ?>"><?= te('+ nowa licencja') ?></a></div><?php endif; ?>
            </div>
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
        </form>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Powiadomienia ====================== */

/**
 * Wysyła powiadomienia o końcu ważności: raz, gdy do końca zostaje notify_days dni (stan "soon"), i raz w dniu
 * wygaśnięcia (stan "expired"). Odbiorcy = odbiorcy wybranych powiadomień + użytkownicy przypięci do licencji.
 * Poza godzinami harmonogramu czeka do pierwszej dozwolonej minuty.
 */
function licenses_notify(): int
{
    $pdo = db();
    $notifications = notifications_all(true);
    schedules_all(true);
    $sent = 0;
    $rows = $pdo->query('SELECT * FROM licenses WHERE active = 1 AND valid_to IS NOT NULL AND notify_days IS NOT NULL AND notification_ids IS NOT NULL')->fetchAll();
    foreach ($rows as $license) {
        $days = license_days_left((string) $license['valid_to']);
        $state = $days < 0 ? 'expired' : ($days <= (int) $license['notify_days'] ? 'soon' : null);
        if ($state === null || ((string) $license['notify_sent_for'] === (string) $license['valid_to'] && ($license['notify_sent_state'] === $state || $license['notify_sent_state'] === 'expired'))) {
            continue;
        }
        $extraUsers = array_map('intval', array_column(array_filter(license_users_of((int) $license['id']), fn ($u) => (int) $u['active']), 'user_id'));
        $queued = 0;
        $waiting = false;
        foreach (array_filter(array_map('intval', explode(',', (string) $license['notification_ids']))) as $nid) {
            $notification = $notifications[$nid] ?? null;
            if (!$notification || !$notification['active']) {
                continue;
            }
            if (!schedule_open($notification['schedule_id'] !== null ? (int) $notification['schedule_id'] : null)) {
                $waiting = true;
                continue;
            }
            if (in_array($notification['channel'], ['email', 'sms'], true) && $extraUsers) {
                $notification['user_ids'] = implode(',', array_unique(array_merge(array_filter(array_map('intval', explode(',', (string) $notification['user_ids']))), $extraUsers)));
            }
            $queued += count(i18n_with((string) $notification['lang'], fn () => notification_queue($notification, license_notification_values($license, $days, $state), 'license')));
        }
        if ($queued > 0 || !$waiting) {
            $pdo->prepare('UPDATE licenses SET notify_sent_for = ?, notify_sent_state = ? WHERE id = ?')->execute([$license['valid_to'], $state, (int) $license['id']]);
        }
        $sent += $queued;
    }
    return $sent;
}

function license_notification_values(array $license, int $days, string $state): array
{
    $app = trim((string) $license['app_name'] . ' ' . (string) $license['app_version']);
    return [
        'element' => (string) $license['name'] . ($app !== '' ? ' (' . $app . ')' : ''),
        'type' => t('Licencja'),
        'param' => t('Ważność licencji'),
        'value' => (string) $license['valid_to'],
        'condition' => $state === 'expired' ? t('licencja wygasła') : tf('wygasa za {days} dni', ['days' => $days]),
        'reference' => tf('{days} dni przed końcem', ['days' => (int) $license['notify_days']]),
        'state' => t('ALARM'),
        'time' => date('Y-m-d H:i'),
        'ip' => '',
        'link' => portal_url() !== '' ? portal_url() . '/index.php?page=entity&type=licenses&action=edit&id=' . (int) $license['id'] : '',
    ];
}

/** Karta na Dashboardzie: licencje po terminie i w oknie powiadomienia. */
function render_licenses_dashboard_card(): string
{
    if (!user_type_visible('licenses')) {
        return '';
    }
    $rows = licenses_expiring();
    if (!$rows) {
        return '';
    }
    $html = '<div class="card card-outline card-warning"><div class="card-header"><h3 class="card-title"><i class="fas fa-certificate mr-1"></i>' . te('Licencje do odnowienia') . ' <span class="badge badge-warning">' . count($rows) . '</span></h3>'
        . '<div class="card-tools"><a class="btn btn-tool" href="index.php?page=entity&type=licenses&expiring=1">' . te('wszystkie') . '</a></div></div><div class="card-body p-0"><table class="table table-sm mb-0"><tbody>';
    foreach (array_slice($rows, 0, 8) as $row) {
        $html .= '<tr><td>' . entity_link('licenses', (int) $row['id'], (string) $row['name']) . '</td><td class="text-muted small">' . e((string) $row['app_name']) . '</td><td class="text-right">' . license_status_badge((string) $row['valid_to'], $row['notify_days'] !== null ? (int) $row['notify_days'] : null) . '</td></tr>';
    }
    return $html . '</tbody></table></div></div>';
}
