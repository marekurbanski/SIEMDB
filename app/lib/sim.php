<?php

/**
 * Karty SIM: ewidencja kart z przypisaniem jeden do jednego do urządzenia.
 * Karta w urządzeniu należy do tych samych projektów co urządzenie (liczone na bieżąco); karta bez urządzenia ma własne projekty.
 * PIN, PUK i hasło APN są szyfrowane i nie trafiają do HTML-a, wyszukiwarki ani logów - odsłania je tylko przycisk "Pokaż".
 */

function migrate_sim_cards(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS sim_cards (
        id INT AUTO_INCREMENT PRIMARY KEY,
        label VARCHAR(190) NOT NULL,
        iccid VARCHAR(32) NULL,
        phone_number VARCHAR(40) NULL,
        imsi VARCHAR(20) NULL,
        operator VARCHAR(120) NULL,
        status ENUM('active', 'spare', 'suspended', 'blocked', 'cancelled') NOT NULL DEFAULT 'active',
        pin_secret TEXT NULL,
        puk_secret TEXT NULL,
        pin2_secret TEXT NULL,
        puk2_secret TEXT NULL,
        apn VARCHAR(120) NULL,
        apn_login VARCHAR(120) NULL,
        apn_secret TEXT NULL,
        static_ip VARCHAR(45) NULL,
        card_type ENUM('nano', 'micro', 'mini', 'esim', 'm2m') NULL,
        purpose ENUM('data', 'backup', 'm2m', 'voice', 'sms') NULL,
        tariff VARCHAR(190) NULL,
        data_limit VARCHAR(80) NULL,
        contract_number VARCHAR(120) NULL,
        contract_end DATE NULL,
        owner VARCHAR(190) NULL,
        comment TEXT NULL,
        device_type VARCHAR(40) NULL,
        device_id INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_sim_cards_iccid (iccid),
        UNIQUE KEY uq_sim_cards_device (device_type, device_id),
        KEY idx_sim_cards_phone (phone_number)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

function sim_statuses(): array
{
    return ['active' => t('Aktywna'), 'spare' => t('Zapasowa'), 'suspended' => t('Zawieszona'), 'blocked' => t('Zablokowana'), 'cancelled' => t('Wyłączona / rozwiązana')];
}

function sim_status_badge(?string $status): string
{
    $colors = ['active' => 'success', 'spare' => 'info', 'suspended' => 'warning', 'blocked' => 'danger', 'cancelled' => 'secondary'];
    return isset($colors[$status]) ? badge(sim_statuses()[$status], $colors[$status]) : '';
}

/** Rodzaje urządzeń, w których może siedzieć karta SIM. */
function sim_device_types(): array
{
    return ['network_devices' => t('Urządzenia sieciowe'), 'physical_servers' => t('Serwery fizyczne'), 'hypervisors' => t('Wirtualizatory')];
}

/** Pola tajne karty: [kolumna => etykieta]. */
function sim_secret_fields(): array
{
    return ['pin_secret' => 'PIN', 'puk_secret' => 'PUK', 'pin2_secret' => 'PIN2', 'puk2_secret' => 'PUK2', 'apn_secret' => t('Hasło APN')];
}

function sim_for_device(string $type, int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM sim_cards WHERE device_type = ? AND device_id = ?');
    $stmt->execute([$type, $id]);
    $sim = $stmt->fetch() ?: null;
    return $sim && user_can('view', 'sim_cards', (int) $sim['id']) ? $sim : null;
}

/** [idKarty => [idProjektu => nazwa]]: projekty urządzenia, a dla karty bez urządzenia - jej własne. */
function sim_list_projects(): array
{
    $out = [];
    $sql = "SELECT s.id AS sim_id, p.id, p.name
        FROM sim_cards s
        JOIN project_links pl ON (s.device_id IS NOT NULL AND pl.entity_type = s.device_type AND pl.entity_id = s.device_id)
            OR (s.device_id IS NULL AND pl.entity_type = 'sim_cards' AND pl.entity_id = s.id)
        JOIN projects p ON p.id = pl.project_id
        ORDER BY p.name";
    foreach (db()->query($sql) as $row) {
        $out[(int) $row['sim_id']][(int) $row['id']] = (string) $row['name'];
    }
    return $out;
}

function sim_project_ids(int $id): array
{
    return array_keys(sim_list_projects()[$id] ?? []);
}

function sim_ids_for_project(int $projectId): array
{
    return permission_ids(db(), "SELECT s.id FROM sim_cards s JOIN project_links pl
        ON (s.device_id IS NOT NULL AND pl.entity_type = s.device_type AND pl.entity_id = s.device_id) OR (s.device_id IS NULL AND pl.entity_type = 'sim_cards' AND pl.entity_id = s.id)
        WHERE pl.project_id = ?", [$projectId]);
}

function sim_secret_mask(array $sim, string $field): string
{
    return secret_mask(!empty($sim[$field]), 'index.php?page=secret&kind=sim&field=' . $field . '&id=' . (int) $sim['id'], user_can('secrets', 'sim_cards', (int) $sim['id']));
}

/** Zakładka "Karta SIM" na karcie urządzenia. */
function render_sim_card_box(array $sim): string
{
    $facts = [
        t('Karta') => entity_link('sim_cards', (int) $sim['id'], (string) $sim['label']) . ' ' . sim_status_badge($sim['status']),
        t('Numer telefonu') => e((string) $sim['phone_number']),
        t('Numer ID karty') => $sim['iccid'] ? '<code>' . e((string) $sim['iccid']) . '</code>' : '',
        t('Operator') => e((string) $sim['operator']),
        'APN' => e((string) $sim['apn']),
        'Login APN' => e((string) $sim['apn_login']),
        t('Stały adres IP') => $sim['static_ip'] ? ip_link((string) $sim['static_ip'], false) : '',
        t('Właściciel') => e((string) $sim['owner']),
        t('Umowa do') => e((string) $sim['contract_end']),
        t('Komentarz') => nl2br(e((string) $sim['comment'])),
    ];
    foreach (sim_secret_fields() as $field => $label) {
        $facts[$label] = !empty($sim[$field]) ? sim_secret_mask($sim, $field) : '';
    }
    $html = '<dl class="row mb-0">';
    foreach ($facts as $label => $value) {
        if ($value !== '') {
            $html .= '<dt class="col-sm-3">' . e($label) . '</dt><dd class="col-sm-9">' . $value . '</dd>';
        }
    }
    return $html . '</dl>';
}

function render_sim_projects(int $id, array $row): string
{
    $projects = array_filter(sim_list_projects()[$id] ?? [], fn ($projectId) => user_can('view', 'projects', (int) $projectId), ARRAY_FILTER_USE_KEY);
    $html = !empty($row['device_id'])
        ? '<p class="text-muted">' . tf('Karta jest w urządzeniu {device_id} i należy do tych samych projektów co ono. Projekty zmienia się na karcie urządzenia.', ['device_id' => entity_link((string) $row['device_type'], (int) $row['device_id'])]) . '</p>'
        : '<p class="text-muted">' . te('Karta nie jest w żadnym urządzeniu, więc ma własne projekty – wybiera się je w zakładce „Dane”.') . '</p>';
    if (!$projects) {
        return $html . '<p class="mb-0">' . te('Brak projektów.') . '</p>';
    }
    $html .= '<ul class="list-unstyled mb-0">';
    foreach ($projects as $projectId => $name) {
        $html .= '<li>' . entity_link('projects', (int) $projectId, $name) . '</li>';
    }
    return $html . '</ul>';
}

/* ---------- Formularz i zapis (haki encji) ---------- */

function sim_before_save(array $data, array $post, int $id): array
{
    $pdo = db();
    foreach (['iccid', 'imsi'] as $field) {
        $data[$field] = $data[$field] !== null ? strtoupper((string) preg_replace('/[\s\-]+/', '', $data[$field])) : null;
    }
    if ($data['iccid'] !== null && !preg_match('/^[0-9A-F]{5,32}$/', $data['iccid'])) {
        throw new RuntimeException(t('Numer ID karty (ICCID) powinien składać się z cyfr.'));
    }
    if ($data['imsi'] !== null && !preg_match('/^\d{5,20}$/', $data['imsi'])) {
        throw new RuntimeException(t('IMSI powinien składać się z cyfr.'));
    }
    if ($data['static_ip'] !== null && !filter_var($data['static_ip'], FILTER_VALIDATE_IP)) {
        throw new RuntimeException(t('Stały adres IP jest nieprawidłowy.'));
    }
    foreach (['pin_secret' => ['PIN', t('4 do 8 cyfr'), '/^\d{4,8}$/'], 'pin2_secret' => ['PIN2', t('4 do 8 cyfr'), '/^\d{4,8}$/'], 'puk_secret' => ['PUK', '8 cyfr', '/^\d{8}$/'], 'puk2_secret' => ['PUK2', '8 cyfr', '/^\d{8}$/']] as $field => [$label, $rule, $pattern]) {
        $value = trim((string) ($post[$field] ?? ''));
        if ($value !== '' && !preg_match($pattern, $value)) {
            throw new RuntimeException($label . ' ' . t('powinien mieć') . ' ' . $rule . '.');
        }
        if ($value !== '') {
            $data[$field] = scan_encrypt($value);
        }
    }
    foreach ((array) ($post['clear_secret'] ?? []) as $field) {
        if (isset(sim_secret_fields()[$field]) && trim((string) ($post[$field] ?? '')) === '') {
            $data[$field] = null;
        }
    }
    $data['label'] ??= $data['phone_number'] ?? ($data['iccid'] !== null ? 'SIM ' . $data['iccid'] : null);
    if ($data['label'] === null) {
        throw new RuntimeException(t('Podaj numer telefonu, numer ID karty albo własną nazwę.'));
    }
    if (!isset(sim_statuses()[$data['status'] ?? ''])) {
        $data['status'] = 'active';
    }
    if ($data['iccid'] !== null) {
        $stmt = $pdo->prepare('SELECT label FROM sim_cards WHERE iccid = ? AND id <> ?');
        $stmt->execute([$data['iccid'], $id]);
        if (($other = $stmt->fetchColumn()) !== false) {
            throw new RuntimeException(t('Karta o tym numerze ID już jest w ewidencji') . ': ' . $other . '.');
        }
    }

    $data['device_type'] = $data['device_id'] = null;
    $device = trim((string) ($post['device'] ?? ''));
    if ($device !== '') {
        $element = element_parse($device, sim_device_types());
        if (!$element) {
            throw new RuntimeException(t('Wybrane urządzenie nie istnieje albo nie masz do niego dostępu.'));
        }
        $stmt = $pdo->prepare('SELECT label FROM sim_cards WHERE device_type = ? AND device_id = ? AND id <> ?');
        $stmt->execute([$element[0], $element[1], $id]);
        if (($other = $stmt->fetchColumn()) !== false) {
            throw new RuntimeException(t('W tym urządzeniu jest już karta „{other}”. Najpierw odłącz tamtą kartę.', ['other' => $other]));
        }
        [$data['device_type'], $data['device_id']] = $element;
    }
    return $data;
}

function sim_after_save(int $id, array $post): void
{
    $stmt = db()->prepare('SELECT device_id FROM sim_cards WHERE id = ?');
    $stmt->execute([$id]);
    if ($stmt->fetchColumn()) {
        db()->prepare("DELETE FROM project_links WHERE entity_type = 'sim_cards' AND entity_id = ?")->execute([$id]);     // projekty bierze od urządzenia
        return;
    }
    project_links_sync('sim_cards', $id, (array) ($post['projects'] ?? []));
}

function sim_form_extra(int $id, array $row): string
{
    $posted = $_SERVER['REQUEST_METHOD'] === 'POST';
    $device = $posted ? (string) ($_POST['device'] ?? '') : (!empty($row['device_id']) ? $row['device_type'] . ':' . $row['device_id'] : (string) ($_GET['device'] ?? ''));
    $own = $posted ? array_map('intval', (array) ($_POST['projects'] ?? [])) : ($id && empty($row['device_id']) ? sim_project_ids($id) : array_filter([(int) ($_GET['project_id'] ?? 0)]));
    $taken = [];
    foreach (db()->query('SELECT id, label, device_type, device_id FROM sim_cards WHERE device_id IS NOT NULL') as $sim) {
        if ((int) $sim['id'] !== $id) {
            $taken[$sim['device_type'] . ':' . $sim['device_id']] = true;
        }
    }
    $stored = array_filter(sim_secret_fields(), fn ($field) => !empty($row[$field]), ARRAY_FILTER_USE_KEY);
    ob_start();
    ?>
    <hr>
    <div class="row">
        <div class="col-md-6"><div class="form-group">
            <label for="sim-device"><?= te('Urządzenie z tą kartą') ?></label>
            <select class="form-control js-picker" id="sim-device" name="device" data-placeholder="<?= te('Szukaj urządzenia…') ?>"><option value="">- <?= te('bez urządzenia') ?> -</option><?= element_options(sim_device_types(), [$device], $taken) ?></select>
            <small class="form-text text-muted"><?= te('Jedna karta w jednym urządzeniu. Na liście są tylko urządzenia, które nie mają jeszcze karty.') ?></small>
        </div></div>
        <div class="col-md-6"><div class="form-group">
            <label for="sim-projects"><?= te('Projekty') ?></label>
            <select class="form-control js-picker" id="sim-projects" name="projects[]" multiple data-placeholder="<?= te('Szukaj projektu…') ?>"><?= project_options($own) ?></select>
            <small class="form-text text-muted"><?= te('Dla karty bez urządzenia. Karta w urządzeniu przejmuje projekty od niego.') ?></small>
        </div></div>
        <?php if ($stored && user_can('secrets', 'sim_cards', $id)): ?>
            <div class="col-12"><label><?= te('Zapisane kody') ?></label>
                <div class="d-flex flex-wrap">
                    <?php foreach ($stored as $field => $label): ?>
                        <div class="mr-4 mb-2"><span class="text-muted mr-1"><?= e($label) ?>:</span><?= sim_secret_mask($row + ['id' => $id], $field) ?>
                            <label class="font-weight-normal small ml-2 mb-0"><input type="checkbox" name="clear_secret[]" value="<?= e($field) ?>"> <?= te('usuń') ?></label></div>
                    <?php endforeach; ?>
                </div></div>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

function sim_cell(string $column, mixed $value, array $row): ?string
{
    if ($column === 'status') {
        return sim_status_badge((string) $value);
    }
    if ($column === 'device') {
        return !empty($row['device_id']) && user_can('view', (string) $row['device_type'], (int) $row['device_id']) ? entity_link((string) $row['device_type'], (int) $row['device_id']) : '<span class="text-muted">–</span>';
    }
    if ($column === 'iccid' && $value) {
        return '<code>' . e((string) $value) . '</code>';
    }
    if ($column === 'contract_end' && $value) {
        $days = (int) floor((strtotime((string) $value) - strtotime('today')) / 86400);
        return e((string) $value) . ($days < 0 ? ' ' . badge(t('po terminie'), 'danger') : ($days <= 30 ? ' ' . badge(t('za {days} dni', ['days' => $days]), 'warning') : ''));
    }
    return null;
}

/* ---------- Karty SIM ze skanu (komponent "sim" urządzenia → ewidencja Sieć → Karty SIM) ---------- */

/** Operator z kodu MCC+MNC w IMSI (tylko pewne kody polskich sieci). */
function sim_operator_from_imsi(string $imsi): ?string
{
    $map = ['26001' => 'Plus', '26002' => 'T-Mobile', '26003' => 'Orange', '26006' => 'Play'];
    return $map[substr($imsi, 0, 5)] ?? null;
}

/**
 * Karty SIM wykryte przez skan (server_components typu "sim") dopisuje do ewidencji kart.
 * Karta znana po ICCID / IMSI dostaje brakujące dane i to urządzenie; ręcznie wpisanej karcie urządzenia
 * bez numerów uzupełnia numery. Nic nie nadpisuje (status, numer, PIN-y zostają), niczego nie usuwa.
 */
function sim_cards_sync_from_components(PDO $pdo, string $ownerCol, int $ownerId): int
{
    $deviceType = ['network_device_id' => 'network_devices', 'physical_server_id' => 'physical_servers'][$ownerCol] ?? null;
    if ($deviceType === null || $ownerId <= 0) {
        return 0;
    }
    $stmt = $pdo->prepare("SELECT vendor, serial_number, extra_json FROM server_components WHERE {$ownerCol} = ? AND component_type = 'sim' ORDER BY id");
    $stmt->execute([$ownerId]);
    $components = $stmt->fetchAll();
    if (!$components) {
        return 0;
    }
    $nameStmt = $pdo->prepare($deviceType === 'network_devices' ? 'SELECT COALESCE(NULLIF(name, ""), hostname) FROM network_devices WHERE id = ?' : 'SELECT name FROM physical_servers WHERE id = ?');
    $nameStmt->execute([$ownerId]);
    $deviceName = (string) ($nameStmt->fetchColumn() ?: '#' . $ownerId);
    $find = function (string $sql, array $args) use ($pdo): ?array {
        $s = $pdo->prepare($sql);
        $s->execute($args);
        return $s->fetch() ?: null;
    };
    $changed = 0;
    foreach ($components as $component) {
        $extra = json_decode((string) $component['extra_json'], true) ?: [];
        $serial = preg_replace('/\D/', '', (string) $component['serial_number']);
        $iccid = preg_replace('/\D/', '', (string) ($extra['iccid'] ?? $extra['uicc'] ?? ''));
        $imsi = preg_replace('/\D/', '', (string) ($extra['imsi'] ?? ''));
        if ($iccid === '' && preg_match('/^89\d{16,20}$/', $serial)) {
            $iccid = $serial;
        } elseif ($imsi === '' && preg_match('/^\d{14,15}$/', $serial)) {
            $imsi = $serial;
        }
        if ($iccid === '' && $imsi === '') {
            continue;
        }
        $operator = trim((string) ($component['vendor'] ?? ''));
        if (preg_match('/^\d{5,6}$/', $operator)) {
            $operator = sim_operator_from_imsi($operator) ?? $operator;     // RouterOS podaje operatora jako kod MCC+MNC, np. 26003
        }
        $operator = $operator ?: ($imsi !== '' ? sim_operator_from_imsi($imsi) : null);
        $phone = trim((string) ($extra['msisdn'] ?? $extra['phone-number'] ?? ''));

        $card = $iccid !== '' ? $find('SELECT * FROM sim_cards WHERE iccid = ?', [$iccid]) : null;
        if (!$card && $imsi !== '') {
            $card = $find('SELECT * FROM sim_cards WHERE imsi = ? AND (iccid IS NULL OR iccid = "" OR ? = "")', [$imsi, $iccid]);
        }
        $onDevice = $find('SELECT * FROM sim_cards WHERE device_type = ? AND device_id = ?', [$deviceType, $ownerId]);
        if (!$card && $onDevice) {
            // Karta wpisana ręcznie przy tym urządzeniu: ta sama, jeśli nie ma sprzecznych numerów.
            $sameIccid = (string) $onDevice['iccid'] === '' || $iccid === '' || $onDevice['iccid'] === $iccid;
            $sameImsi = (string) $onDevice['imsi'] === '' || $imsi === '' || $onDevice['imsi'] === $imsi;
            if (!$sameIccid || !$sameImsi) {
                continue;     // w ewidencji jest inna karta tego urządzenia - zostaje, skan jej nie podmienia
            }
            $card = $onDevice;
        }
        if ($card) {
            $set = [];
            $args = [];
            foreach (['iccid' => $iccid, 'imsi' => $imsi, 'operator' => $operator, 'phone_number' => $phone] as $column => $value) {
                if ((string) $value !== '' && (string) ($card[$column] ?? '') === '') {
                    $set[] = "{$column} = ?";
                    $args[] = $value;
                }
            }
            if (($card['device_type'] !== $deviceType || (int) $card['device_id'] !== $ownerId) && !$onDevice) {
                $set[] = 'device_type = ?, device_id = ?';     // karta przełożona do tego urządzenia
                array_push($args, $deviceType, $ownerId);
            }
            if ($set) {
                $args[] = (int) $card['id'];
                $pdo->prepare('UPDATE sim_cards SET ' . implode(', ', $set) . ' WHERE id = ?')->execute($args);
                $changed++;
            }
            continue;
        }
        $label = mb_substr(trim('SIM ' . ($operator ?? '') . ' · ' . $deviceName), 0, 190);
        $pdo->prepare('INSERT INTO sim_cards (label, iccid, imsi, operator, phone_number, status, device_type, device_id, comment) VALUES (?, ?, ?, ?, ?, "active", ?, ?, ?)')
            ->execute([$label, $iccid ?: null, $imsi ?: null, $operator, $phone ?: null, $deviceType, $ownerId, 'Dodana automatycznie ze skanu urządzenia.']);
        $changed++;
    }
    return $changed;
}

/** Jednorazowo przy aktualizacji: karty SIM z komponentów zapisanych wcześniejszymi skanami. */
function sim_cards_backfill_from_components(PDO $pdo): void
{
    $rows = $pdo->query("SELECT DISTINCT network_device_id, physical_server_id FROM server_components WHERE component_type = 'sim'")->fetchAll();
    foreach ($rows as $row) {
        try {
            if ($row['network_device_id']) {
                sim_cards_sync_from_components($pdo, 'network_device_id', (int) $row['network_device_id']);
            } elseif ($row['physical_server_id']) {
                sim_cards_sync_from_components($pdo, 'physical_server_id', (int) $row['physical_server_id']);
            }
        } catch (Throwable $e) {
            error_log('sysmon: karta SIM ze skanu nie zapisana: ' . $e->getMessage());
        }
    }
}
