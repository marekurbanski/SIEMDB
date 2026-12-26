<?php

/**
 * Widoki wersji: strona "Wersje i oprogramowanie", zakładka w karcie urządzenia, osoba odpowiedzialna.
 * Dane i zapis: versions.php.
 */

/** Osoby kontaktowe do pokazania przy urządzeniach: [id => wiersz]. */
function versions_contacts(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        foreach (db()->query('SELECT id, name, position, email, phone FROM contacts ORDER BY name') as $row) {
            $cache[(int) $row['id']] = $row;
        }
    }
    return $cache;
}

/** Tekst kontaktu do filtrowania i eksportu: "e-mail · telefon". */
function versions_contact_text(?array $contact): string
{
    return $contact ? implode(' · ', array_filter([(string) $contact['email'], (string) $contact['phone']])) : '';
}

function versions_contact_links(?array $contact): string
{
    if (!$contact) {
        return '';
    }
    $parts = [];
    if ((string) $contact['email'] !== '') {
        $parts[] = '<a href="mailto:' . e($contact['email']) . '">' . e($contact['email']) . '</a>';
    }
    if ((string) $contact['phone'] !== '') {
        $parts[] = '<a href="tel:' . e(preg_replace('/\s+/', '', (string) $contact['phone'])) . '">' . e($contact['phone']) . '</a>';
    }
    return implode(' · ', $parts);
}

/** Nagłówek karty urządzenia: kto odpowiada za utrzymanie (albo podpowiedź, że nikt nie jest wskazany). */
function versions_maintainer_header(string $type, array $row): string
{
    if (!isset(versions_types()[$type]) || !$row) {
        return '';
    }
    $contact = versions_contacts()[(int) ($row['maintainer_contact_id'] ?? 0)] ?? null;
    if (!$contact) {
        return '<a class="ml-3 text-muted small" href="#tab-form" title="' . te('Wskaż osobę w polu „Osoba odpowiedzialna” (zakładka Dane) albo hurtem z listy') . '">' . te('Osoba odpowiedzialna: nie wskazano') . '</a>';
    }
    return '<span class="ml-3"><span class="text-muted small mr-1">' . te('Osoba odpowiedzialna') . ':</span>' . entity_link('contacts', (int) $contact['id'], (string) $contact['name'])
         . (versions_contact_links($contact) !== '' ? ' <span class="small ml-1">' . versions_contact_links($contact) . '</span>' : '') . '</span>';
}

/** Do list: [id elementu => ["Apache HTTP Server 2.4.57", ...]] - tylko oprogramowanie oznaczone jako kluczowe. */
function versions_key_software(string $type): array
{
    $out = [];
    $stmt = db()->prepare('SELECT entity_id, product, version FROM detected_software WHERE entity_type = ? AND is_key = 1 ORDER BY category, product, version');
    $stmt->execute([$type]);
    foreach ($stmt as $row) {
        $out[(int) $row['entity_id']][] = trim($row['product'] . ' ' . $row['version']);
    }
    return $out;
}

/**
 * Wszystkie urządzenia z systemem, firmware i osobą odpowiedzialną - tylko te, które użytkownik widzi
 * (uprawnienia + filtr globalny). Klucz: "typ:id".
 */
function versions_devices(bool $unrestricted = false): array
{
    // $unrestricted: wywołanie z API (token ma dostęp do całej ewidencji, nie ma użytkownika ani filtra globalnego).
    static $caches = [];
    if (isset($caches[(int) $unrestricted])) {
        return $caches[(int) $unrestricted];
    }
    $pdo = db();
    $queries = [
        'network_devices' => 'SELECT id, name, hostname, vendor, model, serial_number, firmware, os_name, os_version, firmware_version, hardware_version, maintainer_contact_id, last_scan_at FROM network_devices',
        'physical_servers' => 'SELECT id, hostname AS name, vendor, model, serial_number, os_name, os_version, firmware_version, hardware_version, maintainer_contact_id, last_agent_scan_at FROM physical_servers',
        'hypervisors' => 'SELECT h.id, h.name, h.type, h.version, h.physical_server_id, h.maintainer_contact_id, h.last_agent_scan_at, p.vendor, p.model, p.serial_number, p.firmware_version, p.hardware_version, p.maintainer_contact_id AS server_maintainer
            FROM hypervisors h LEFT JOIN physical_servers p ON p.id = h.physical_server_id',
        'virtual_machines' => 'SELECT id, name, os_type, os_name, os_version, guest_os, hardware_version, maintainer_contact_id, last_agent_scan_at, last_hypervisor_scan_at FROM virtual_machines',
    ];
    $cache = [];
    $caches[(int) $unrestricted] = &$cache;
    foreach ($queries as $type => $sql) {
        $aliases = entity_aliases($type);
        $projects = entity_list_badges($type)['projects'];
        foreach ($pdo->query($sql . ' ORDER BY 2') as $row) {
            $id = (int) $row['id'];
            if (!$unrestricted && (!user_can('view', $type, $id) || !scope_filter_allows($type, $id))) {
                continue;
            }
            [$osName, $osVersion, $source] = versions_os_of($type, $row);
            $cache[$type . ':' . $id] = [
                'type' => $type,
                'id' => $id,
                'name' => (string) $row['name'],
                'alias' => $aliases[$id] ?? null,
                'vendor' => (string) ($row['vendor'] ?? ''),
                'model' => (string) ($row['model'] ?? ''),
                'serial' => (string) ($row['serial_number'] ?? ''),
                'hardware' => (string) ($row['hardware_version'] ?? ''),
                'firmware' => (string) ($row['firmware_version'] ?? ''),
                'os_name' => $osName,
                'os_version' => $osVersion,
                'os_source' => $source,
                // Wirtualizator bez własnej osoby dziedziczy ją po serwerze, na którym działa.
                'maintainer' => (int) ($row['maintainer_contact_id'] ?: ($row['server_maintainer'] ?? 0)),
                'projects' => $projects[$id] ?? [],
                'server_id' => (int) ($row['physical_server_id'] ?? 0),
                'last_scan' => (string) ($row['last_scan_at'] ?? ($row['last_agent_scan_at'] ?? '') ?: ($row['last_hypervisor_scan_at'] ?? '')),
            ];
        }
    }
    return $cache;
}

function versions_source_labels(): array
{
    return ['skan' => t('skan'), 'ręcznie' => t('wpis ręczny'), 'wirtualizator' => t('wirtualizator (przybliżone)'), 'typ' => t('rodzaj systemu'), '' => ''];
}

function versions_device_link(array $device): string
{
    return entity_link($device['type'], $device['id'], $device['name']);
}

function versions_projects_html(array $projects): string
{
    $html = '';
    foreach ($projects as $pid => $pname) {
        $html .= '<a class="badge badge-info font-weight-normal mr-1" href="' . e(entity_url('projects', (int) $pid)) . '">' . e($pname) . '</a>';
    }
    return $html;
}

function versions_url(string $view, array $params = []): string
{
    return 'index.php?' . http_build_query(['page' => 'software'] + ($view !== 'os' ? ['view' => $view] : []) + array_filter($params, fn ($value) => $value !== '' && $value !== null));
}

function render_versions_tabs(string $active): string
{
    $tabs = [
        'os' => [t('Systemy, firmware i sprzęt'), 'fas fa-microchip'],
        'software' => [t('Oprogramowanie'), 'fas fa-cubes'],
        'cve' => [t('Podatności (CVE)'), 'fas fa-shield-alt'],
        'summary' => [t('Zestawienie wersji'), 'fas fa-layer-group'],
        'packages' => [t('Szukaj w pakietach'), 'fas fa-search'],
        'changes' => [t('Zmiany wersji'), 'fas fa-history'],
    ];
    $html = '<ul class="nav nav-pills mb-3 versions-tabs">';
    foreach ($tabs as $key => [$label, $icon]) {
        $html .= '<li class="nav-item"><a class="nav-link' . ($key === $active ? ' active' : '') . '" href="' . e(versions_url($key)) . '"><i class="' . $icon . ' mr-1"></i>' . e($label) . '</a></li>';
    }
    return $html . '</ul>';
}

/** Pasek "pokazuję tylko X" po wejściu z zestawienia. */
function render_versions_filter_note(string $view, array $parts): string
{
    $parts = array_filter($parts, fn ($value) => $value !== '');
    if (!$parts) {
        return '';
    }
    $html = '<div class="alert alert-info py-2 d-flex align-items-center flex-wrap"><i class="fas fa-filter mr-2"></i>' . te('Pokazuję tylko') . ': ';
    foreach ($parts as $label => $value) {
        $html .= '<span class="badge badge-light border ml-2 font-weight-normal">' . e($label) . ': <strong>' . e($value) . '</strong></span>';
    }
    return $html . '<a class="btn btn-xs btn-default ml-auto" href="' . e(versions_url($view)) . '"><i class="fas fa-times mr-1"></i>' . te('pokaż wszystko') . '</a></div>';
}

/** Okno "ustaw osobę odpowiedzialną" dla zaznaczonych wierszy (różne typy urządzeń naraz). */
function render_versions_maintainer_modal(string $view): string
{
    $query = $_GET;
    unset($query['page']);
    ob_start();
    ?>
    <div class="modal fade" id="maintainer-modal" tabindex="-1" role="dialog" aria-labelledby="maintainer-modal-title" aria-hidden="true">
        <div class="modal-dialog" role="document">
            <form class="modal-content" method="post" action="<?= e('index.php?' . http_build_query(['page' => 'software'] + $query)) ?>">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <input type="hidden" name="action" value="set_maintainer">
                <input type="hidden" name="ids" value="">
                <div class="modal-header">
                    <h5 class="modal-title" id="maintainer-modal-title"><i class="fas fa-user-shield mr-2"></i><?= te('Osoba odpowiedzialna za utrzymanie') ?></h5>
                    <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                </div>
                <div class="modal-body">
                    <p><?= te('Zaznaczone wiersze:') ?> <strong class="js-bulk-count">0</strong>. <?= te('Zmiana obejmie urządzenia, do których masz prawo edycji.') ?></p>
                    <div class="form-group mb-0">
                        <label for="maintainer-contact"><?= te('Osoba') ?></label>
                        <select class="form-control" id="maintainer-contact" name="contact_id" required>
                            <option value="">- <?= te('wybierz osobę') ?> -</option>
                            <?php foreach (versions_contacts() as $contact): ?>
                                <option value="<?= (int) $contact['id'] ?>"><?= e($contact['name'] . ($contact['position'] ? ' · ' . $contact['position'] : '')) ?></option>
                            <?php endforeach; ?>
                            <option value="0">— <?= te('bez osoby odpowiedzialnej (wyczyść)') ?> —</option>
                        </select>
                        <small class="form-text text-muted"><?= te('Zastąpi dotychczasową osobę. Nowe osoby dodaje się w') ?> <a href="index.php?page=entity&type=contacts"><?= te('Osoby kontaktowe') ?></a>.</small>
                    </div>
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

/**
 * Ustawia (albo czyści) osobę odpowiedzialną dla listy "typ:id". Zwraca ['changed', 'skipped', 'error', 'name'].
 * Wirtualizator i jego serwer mają osobne pola - zmieniany jest ten element, którego wiersz zaznaczono.
 */
function versions_set_maintainer(array $refs, ?int $contactId): array
{
    device_write_source('manual');     // zmiana człowieka obowiązuje i nie nadpisze jej skan
    $result = ['changed' => 0, 'skipped' => 0, 'error' => null, 'name' => ''];
    if ($contactId !== null) {
        $contact = versions_contacts(true)[$contactId] ?? null;
        if (!$contact) {
            return ['error' => t('Wybierz osobę odpowiedzialną.')] + $result;
        }
        $result['name'] = (string) $contact['name'];
    }
    $pairs = [];
    foreach ($refs as $ref) {
        if (preg_match('/^([a-z_]+):(\d+)$/', trim((string) $ref), $m) && isset(versions_types()[$m[1]])) {
            $pairs[$m[1] . ':' . $m[2]] = [$m[1], (int) $m[2]];
        }
    }
    if (!$pairs) {
        return ['error' => t('Nie zaznaczono żadnego urządzenia.')] + $result;
    }
    if (count($pairs) > 5000) {
        return ['error' => t('Za dużo wierszy naraz (limit 5000).')] + $result;
    }
    $pdo = db();
    foreach ($pairs as [$type, $id]) {
        $exists = $pdo->prepare("SELECT id FROM {$type} WHERE id = ?");
        $exists->execute([$id]);
        if (!$exists->fetchColumn() || !user_can('edit', $type, $id)) {
            $result['skipped']++;
            continue;
        }
        $pdo->prepare("UPDATE {$type} SET maintainer_contact_id = ? WHERE id = ?")->execute([$contactId, $id]);
        $result['changed']++;
    }
    return $result;
}

/* ====================== Zakładka: systemy, firmware i sprzęt ====================== */

function render_versions_os_page(): string
{
    $devices = versions_devices();
    $filterOs = trim((string) ($_GET['os'] ?? ''));
    $filterVersion = trim((string) ($_GET['ver'] ?? ''));
    $filterModel = trim((string) ($_GET['model'] ?? ''));
    $filterFirmware = trim((string) ($_GET['fw'] ?? ''));
    $exact = isset($_GET['os']) || isset($_GET['model']);
    if ($exact) {
        $devices = array_filter($devices, function ($d) use ($filterOs, $filterVersion, $filterModel, $filterFirmware) {
            if (isset($_GET['os']) && ($d['os_name'] !== $filterOs || (isset($_GET['ver']) && $d['os_version'] !== $filterVersion))) {
                return false;
            }
            if (isset($_GET['model']) && (trim($d['vendor'] . ' ' . $d['model']) !== $filterModel || (isset($_GET['fw']) && $d['firmware'] !== $filterFirmware))) {
                return false;
            }
            return true;
        });
    }
    $contacts = versions_contacts();
    $types = versions_types();
    $sources = versions_source_labels();
    $withoutOs = count(array_filter($devices, fn ($d) => $d['os_name'] === '' && $d['os_version'] === ''));
    $withoutPerson = count(array_filter($devices, fn ($d) => !$d['maintainer']));

    ob_start();
    ?>
    <?= render_versions_filter_note('os', [t('system') => $filterOs, t('wersja') => $filterVersion, t('sprzęt') => $filterModel, t('firmware') => $filterFirmware]) ?>
    <div class="card">
        <div class="card-header">
            <h3 class="card-title"><?= te('Systemy, firmware i sprzęt urządzeń') ?></h3>
            <div class="card-tools text-muted small">
                <?= te('urządzeń:') ?> <strong><?= count($devices) ?></strong>
                · <?= te('bez znanego systemu:') ?> <strong><?= $withoutOs ?></strong>
                · <?= te('bez osoby odpowiedzialnej:') ?> <strong><?= $withoutPerson ?></strong>
            </div>
        </div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap sysmon-data-table" data-view="software-os" data-title="<?= te('Systemy, firmware i sprzęt') ?>" data-bulk="#maintainer-modal" data-page-size="50">
                <thead>
                <tr>
                    <th data-col="element"><?= te('Element') ?></th>
                    <th data-col="cve" title="<?= te('Znane podatności dla tej wersji (baza NVD) – kliknij znaczek') ?>">CVE</th>
                    <th data-col="kind"><?= te('Rodzaj') ?></th>
                    <th data-col="vendor"><?= te('Producent') ?></th>
                    <th data-col="model"><?= te('Model') ?></th>
                    <th data-col="hardware" title="<?= te('Rewizja płyty / wersja sprzętu; dla maszyn VM wersja sprzętu wirtualnego') ?>"><?= te('Wersja sprzętu') ?></th>
                    <th data-col="os"><?= te('System') ?></th>
                    <th data-col="os_version"><?= te('Wersja systemu') ?></th>
                    <th data-col="firmware" title="<?= te('BIOS / UEFI serwera albo bootloader urządzenia sieciowego') ?>"><?= te('Firmware') ?></th>
                    <th data-col="serial"><?= te('Numer seryjny') ?></th>
                    <th data-col="source" title="<?= te('Skąd pochodzi system i wersja') ?>"><?= te('Źródło') ?></th>
                    <th data-col="maintainer"><?= te('Osoba odpowiedzialna') ?></th>
                    <th data-col="contact"><?= te('Kontakt') ?></th>
                    <th data-col="projects"><?= te('Projekty') ?></th>
                    <th data-col="last_scan"><?= te('Ostatni skan') ?></th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($devices as $key => $d): ?>
                    <?php $contact = $contacts[$d['maintainer']] ?? null; $cveReport = cve_reports($d['type'])[$d['id']] ?? null; ?>
                    <tr data-id="<?= e($key) ?>">
                        <td><?= versions_device_link($d) ?></td>
                        <td data-export="<?= $cveReport ? e(cve_badge_text($cveReport)) : '' ?>"><?= render_cve_badge($d['type'], $d['id'], $cveReport) ?></td>
                        <td><?= e($types[$d['type']]) ?></td>
                        <td><?= e($d['vendor']) ?></td>
                        <td><?= e($d['model']) ?></td>
                        <td><?= e(td($d['hardware'])) ?></td>
                        <td<?= in_array($d['os_source'], ['wirtualizator', 'typ'], true) ? ' class="text-muted"' : '' ?>><?= e(td($d['os_name'])) ?></td>
                        <td><?= e($d['os_version']) ?></td>
                        <td><?= e($d['firmware']) ?></td>
                        <td><?= e($d['serial']) ?></td>
                        <td class="text-muted small"><?= e($sources[$d['os_source']] ?? $d['os_source']) ?></td>
                        <td><?= $contact ? entity_link('contacts', (int) $contact['id'], (string) $contact['name']) : '<span class="text-muted">' . te('nie wskazano') . '</span>' ?></td>
                        <td data-export="<?= e(versions_contact_text($contact)) ?>"><?= versions_contact_links($contact) ?></td>
                        <td class="text-wrap"><?= versions_projects_html($d['projects']) ?></td>
                        <td class="text-muted small"><?= e($d['last_scan'] !== '' ? substr($d['last_scan'], 0, 16) : '') ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$devices): ?>
                    <tr class="sysmon-note-row"><td colspan="15" class="text-muted"><?= te('Brak urządzeń') ?><?= $exact ? ' ' . te('pasujących do filtra') : '' ?>.</td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <div class="card-footer text-muted small">
            <?= te('Filtr pod nagłówkiem każdej kolumny zawęża listę (np. „cisco” w Producent i „15.2” w Wersja systemu). Zaznacz wiersze i wybierz „Zmień hurtem”, żeby ustawić im osobę odpowiedzialną. System i wersję zapisują skany; urządzeniom bez skanu można je wpisać ręcznie w karcie elementu albo hurtem z listy danego typu.') ?>

        </div>
    </div>
    <?= render_versions_maintainer_modal('os') ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Zakładka: oprogramowanie ====================== */

/** Wiersze oprogramowania widocznych urządzeń: wykryte przez skany + aplikacje wpisane ręcznie. */
function versions_software_rows(?string $product = null, ?string $version = null, int $limit = 6000): array
{
    $devices = versions_devices();
    $pdo = db();
    $where = [];
    $params = [];
    if ($product !== null) {
        $where[] = 'product = ?';
        $params[] = $product;
    }
    if ($version !== null) {
        $where[] = 'version = ?';
        $params[] = $version;
    }
    $stmt = $pdo->prepare('SELECT * FROM detected_software' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY product, version, entity_type, entity_id');
    $stmt->execute($params);
    $rows = [];
    $truncated = false;
    foreach ($stmt as $row) {
        $key = $row['entity_type'] . ':' . $row['entity_id'];
        if (!isset($devices[$key])) {
            continue;
        }
        if (count($rows) >= $limit) {
            $truncated = true;
            break;
        }
        $rows[] = $row + ['device' => $devices[$key], 'key' => $key];
    }
    // Aplikacje z ewidencji (wpisy ręczne z wersją) - żeby jedno miejsce pokazywało wszystko, co ma wersję.
    foreach ($pdo->query("SELECT id, virtual_machine_id, name, type, version, created_at FROM applications WHERE version IS NOT NULL AND version <> ''") as $app) {
        $key = 'virtual_machines:' . $app['virtual_machine_id'];
        if (!isset($devices[$key]) || ($product !== null && $app['name'] !== $product) || ($version !== null && $app['version'] !== $version) || count($rows) >= $limit) {
            continue;
        }
        $rows[] = ['product' => $app['name'], 'version' => $app['version'], 'category' => t('Aplikacja z ewidencji'), 'detail' => t('wpis ręczny w „Aplikacje”'), 'source' => t('ręcznie'), 'running' => null,
            'first_seen_at' => $app['created_at'], 'last_seen_at' => null, 'device' => $devices[$key], 'key' => $key, 'application_id' => (int) $app['id']];
    }
    return [$rows, $truncated];
}

function render_versions_software_page(): string
{
    $product = isset($_GET['product']) ? trim((string) $_GET['product']) : null;
    $version = isset($_GET['version']) ? trim((string) $_GET['version']) : null;
    [$rows, $truncated] = versions_software_rows($product, $version);
    $contacts = versions_contacts();
    $types = versions_types();

    ob_start();
    ?>
    <?= render_versions_filter_note('software', ['produkt' => (string) $product, 'wersja' => (string) $version]) ?>
    <?php if ($truncated): ?>
        <div class="alert alert-warning py-2"><?= te('Pokazano pierwsze') ?> <?= count($rows) ?> <?= te('wierszy. Zawęź listę – wejdź z zakładki „Zestawienie wersji” w konkretny produkt.') ?></div>
    <?php endif; ?>
    <div class="card">
        <div class="card-header">
            <h3 class="card-title"><?= te('Oprogramowanie wykryte na urządzeniach') ?></h3>
            <div class="card-tools text-muted small"><?= te('pozycji:') ?> <strong><?= count($rows) ?></strong></div>
        </div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap sysmon-data-table" data-view="software-list" data-title="<?= te('Oprogramowanie') ?>" data-bulk="#maintainer-modal" data-page-size="50">
                <thead>
                <tr>
                    <th data-col="product"><?= te('Produkt') ?></th>
                    <th data-col="version"><?= te('Wersja') ?></th>
                    <th data-col="category"><?= te('Kategoria') ?></th>
                    <th data-col="element"><?= te('Element') ?></th>
                    <th data-col="kind"><?= te('Rodzaj') ?></th>
                    <th data-col="os"><?= te('System elementu') ?></th>
                    <th data-col="running" title="<?= te('Usługa tego programu była uruchomiona podczas ostatniego skanu') ?>"><?= te('Działa') ?></th>
                    <th data-col="detail"><?= te('Pakiet / szczegóły') ?></th>
                    <th data-col="maintainer"><?= te('Osoba odpowiedzialna') ?></th>
                    <th data-col="contact"><?= te('Kontakt') ?></th>
                    <th data-col="first_seen"><?= te('Wykryto') ?></th>
                    <th data-col="last_seen"><?= te('Ostatnio') ?></th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <?php $d = $row['device']; $contact = $contacts[$d['maintainer']] ?? null; ?>
                    <tr data-id="<?= e($row['key']) ?>">
                        <td><strong><?= e(td($row['product'])) ?></strong></td>
                        <td><?= e($row['version']) ?></td>
                        <td class="text-muted"><?= e(td((string) $row['category'])) ?></td>
                        <td><?= versions_device_link($d) ?></td>
                        <td><?= e($types[$d['type']]) ?></td>
                        <td><?= e(trim($d['os_name'] . ' ' . $d['os_version'])) ?></td>
                        <td><?= $row['running'] ? '<span class="badge badge-success font-weight-normal">' . te('działa') . '</span>' : '' ?></td>
                        <td class="text-muted small text-wrap"><?= e(td((string) $row['detail'])) ?></td>
                        <td><?= $contact ? entity_link('contacts', (int) $contact['id'], (string) $contact['name']) : '<span class="text-muted">' . te('nie wskazano') . '</span>' ?></td>
                        <td data-export="<?= e(versions_contact_text($contact)) ?>"><?= versions_contact_links($contact) ?></td>
                        <td class="text-muted small"><?= e(substr((string) $row['first_seen_at'], 0, 10)) ?></td>
                        <td class="text-muted small"><?= e(substr((string) $row['last_seen_at'], 0, 16)) ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?>
                    <tr class="sysmon-note-row"><td colspan="12" class="text-muted"><?= te('Brak wykrytego oprogramowania') ?><?= $product !== null ? ' ' . te('pasującego do filtra') : '' ?>. <?= te('Lista wypełnia się po skanie hosta agentem (Linux, Windows) i po skanie urządzeń sieciowych.') ?></td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <div class="card-footer text-muted small">
            <?= te('Na Linuksie lista obejmuje rozpoznawane programy i usługi (serwery WWW, bazy, środowiska, biblioteki systemowe ważne przy podatnościach); każdy inny pakiet znajdziesz w zakładce „Szukaj w pakietach”. Na Windows są to wszystkie pozycje z „Programy i funkcje”. Zaznaczonym wierszom można hurtem ustawić osobę odpowiedzialną za urządzenie.') ?>

        </div>
    </div>
    <?= render_versions_maintainer_modal('software') ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Zakładka: zestawienie ====================== */

function render_versions_summary_page(): string
{
    $devices = versions_devices();
    $os = [];
    $hardware = [];
    foreach ($devices as $d) {
        // Wirtualizator i serwer pod nim to ta sama instalacja systemu - w zestawieniu liczona raz (jako serwer).
        $server = $d['type'] === 'hypervisors' ? ($devices['physical_servers:' . $d['server_id']] ?? null) : null;
        $sameAsServer = $server !== null && $server['os_name'] === $d['os_name'] && $server['os_version'] === $d['os_version'];
        if (($d['os_name'] !== '' || $d['os_version'] !== '') && !$sameAsServer) {
            $id = $d['os_name'] . "\n" . $d['os_version'];
            $os[$id] = ($os[$id] ?? ['name' => $d['os_name'], 'version' => $d['os_version'], 'count' => 0, 'approx' => in_array($d['os_source'], ['wirtualizator', 'typ'], true)]);
            $os[$id]['count']++;
        }
        $model = trim($d['vendor'] . ' ' . $d['model']);
        if ($d['type'] !== 'virtual_machines' && $d['type'] !== 'hypervisors' && ($model !== '' || $d['firmware'] !== '')) {
            $id = $model . "\n" . $d['firmware'] . "\n" . $d['hardware'];
            $hardware[$id] = ($hardware[$id] ?? ['model' => $model, 'firmware' => $d['firmware'], 'hardware' => $d['hardware'], 'count' => 0]);
            $hardware[$id]['count']++;
        }
    }
    uasort($os, fn ($a, $b) => [$a['name'], $a['version']] <=> [$b['name'], $b['version']]);
    uasort($hardware, fn ($a, $b) => [$a['model'], $a['firmware']] <=> [$b['model'], $b['firmware']]);

    [$rows] = versions_software_rows(null, null, 200000);
    $software = [];
    foreach ($rows as $row) {
        $id = $row['product'] . "\n" . $row['version'];
        $software[$id] = ($software[$id] ?? ['product' => $row['product'], 'version' => (string) $row['version'], 'category' => (string) $row['category'], 'hosts' => []]);
        $software[$id]['hosts'][$row['key']] = true;
    }

    ob_start();
    ?>
    <div class="row">
        <div class="col-lg-6">
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Systemy operacyjne (serwery, maszyny, urządzenia sieciowe)') ?></h3></div>
                <div class="card-body table-responsive p-0">
                    <table class="table table-sm table-hover mb-0 sysmon-data-table" data-view="software-summary-os" data-title="<?= te('Zestawienie systemów') ?>" data-page-size="25">
                        <thead><tr><th><?= te('System') ?></th><th><?= te('Wersja') ?></th><th class="text-right"><?= te('Urządzeń') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($os as $item): ?>
                            <tr>
                                <td<?= $item['approx'] ? ' class="text-muted" title="' . te('Nazwa podana przez wirtualizator – bez skanu agentem wersja nie jest znana') . '"' : '' ?>><?= e(td($item['name'])) ?></td>
                                <td><?= e($item['version']) ?></td>
                                <td class="text-right"><a href="<?= e('index.php?' . http_build_query(['page' => 'software', 'os' => $item['name'], 'ver' => $item['version']])) ?>"><strong><?= (int) $item['count'] ?></strong></a></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$os): ?><tr class="sysmon-note-row"><td colspan="3" class="text-muted"><?= te('Żadne urządzenie nie ma jeszcze zapisanego systemu.') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Sprzęt i firmware (BIOS / bootloader)') ?></h3></div>
                <div class="card-body table-responsive p-0">
                    <table class="table table-sm table-hover mb-0 sysmon-data-table" data-view="software-summary-hw" data-title="<?= te('Zestawienie sprzętu i firmware') ?>" data-page-size="25">
                        <thead><tr><th><?= te('Sprzęt') ?></th><th><?= te('Wersja sprzętu') ?></th><th><?= te('Firmware') ?></th><th class="text-right"><?= te('Urządzeń') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($hardware as $item): ?>
                            <tr>
                                <td><?= e($item['model']) ?></td>
                                <td><?= e(td($item['hardware'])) ?></td>
                                <td><?= e($item['firmware']) ?></td>
                                <td class="text-right"><a href="<?= e('index.php?' . http_build_query(['page' => 'software', 'model' => $item['model'], 'fw' => $item['firmware']])) ?>"><strong><?= (int) $item['count'] ?></strong></a></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$hardware): ?><tr class="sysmon-note-row"><td colspan="4" class="text-muted"><?= te('Brak danych o sprzęcie.') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
        <div class="col-lg-6">
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Oprogramowanie') ?></h3></div>
                <div class="card-body table-responsive p-0">
                    <table class="table table-sm table-hover mb-0 sysmon-data-table" data-view="software-summary-sw" data-title="<?= te('Zestawienie oprogramowania') ?>" data-page-size="50">
                        <thead><tr><th><?= te('Produkt') ?></th><th><?= te('Wersja') ?></th><th><?= te('Kategoria') ?></th><th class="text-right"><?= te('Urządzeń') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($software as $item): ?>
                            <tr>
                                <td><?= e(td($item['product'])) ?></td>
                                <td><?= e($item['version']) ?></td>
                                <td class="text-muted"><?= e(td($item['category'])) ?></td>
                                <td class="text-right"><a href="<?= e(versions_url('software', ['product' => $item['product']]) . '&version=' . urlencode($item['version'])) ?>"><strong><?= count($item['hosts']) ?></strong></a></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$software): ?><tr class="sysmon-note-row"><td colspan="4" class="text-muted"><?= te('Brak wykrytego oprogramowania – pojawi się po skanie hostów agentem.') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Zakładka: szukaj w pakietach ====================== */

/** Wszystkie pakiety hostów (pełne listy z agentów) pasujące do nazwy i - opcjonalnie - fragmentu wersji. */
function versions_package_search(string $name, string $version, int $limit = 3000): array
{
    $devices = versions_devices();
    $pdo = db();
    $out = [];
    $like = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $name) . '%';
    foreach (['virtual_machines' => 'name', 'physical_servers' => 'hostname'] as $type => $label) {
        $stmt = $pdo->prepare("SELECT id, installed_packages FROM {$type} WHERE installed_packages LIKE ?");
        $stmt->execute([$like]);
        foreach ($stmt as $row) {
            $key = $type . ':' . $row['id'];
            if (!isset($devices[$key])) {
                continue;
            }
            $windows = stripos($devices[$key]['os_name'], 'windows') !== false;
            foreach (explode("\n", (string) $row['installed_packages']) as $line) {
                if (stripos($line, $name) === false) {
                    continue;
                }
                $parsed = $windows ? null : versions_parse_package($line);
                $package = $parsed[0] ?? trim($line);
                $packageVersion = $parsed[1] ?? '';
                if ($windows && preg_match('/^(.*\S)\s+v?(\d[\w.\-]*)$/', trim($line), $m)) {
                    [$package, $packageVersion] = [$m[1], $m[2]];
                }
                if (stripos($package, $name) === false || ($version !== '' && stripos($packageVersion, $version) === false)) {
                    continue;
                }
                if (count($out) >= $limit) {
                    return [$out, true];
                }
                $out[] = ['package' => $package, 'version' => $packageVersion, 'device' => $devices[$key], 'key' => $key];
            }
        }
    }
    return [$out, false];
}

function render_versions_packages_page(): string
{
    $name = trim((string) ($_GET['q'] ?? ''));
    $version = trim((string) ($_GET['v'] ?? ''));
    $searched = mb_strlen($name) >= 2;
    [$rows, $truncated] = $searched ? versions_package_search($name, $version) : [[], false];
    $contacts = versions_contacts();
    $types = versions_types();

    ob_start();
    ?>
    <div class="card">
        <div class="card-body">
            <form method="get" action="index.php" class="form-row align-items-end">
                <input type="hidden" name="page" value="software">
                <input type="hidden" name="view" value="packages">
                <div class="col-md-5 form-group mb-2">
                    <label for="pkg-q"><?= te('Nazwa pakietu lub programu (fragment)') ?></label>
                    <input class="form-control" id="pkg-q" name="q" value="<?= e($name) ?>" placeholder="<?= te('np. openssl, libwebp, log4j, 7-Zip') ?>" minlength="2" required autofocus>
                </div>
                <div class="col-md-3 form-group mb-2">
                    <label for="pkg-v"><?= te('Wersja zawiera (opcjonalnie)') ?></label>
                    <input class="form-control" id="pkg-v" name="v" value="<?= e($version) ?>" placeholder="<?= te('np. 3.0.') ?>">
                </div>
                <div class="col-md-2 form-group mb-2"><button class="btn btn-primary btn-block"><i class="fas fa-search mr-1"></i><?= te('Szukaj') ?></button></div>
            </form>
            <p class="text-muted small mb-0"><?= te('Przeszukuje pełne listy pakietów zapisane przy ostatnim skanie każdego hosta (wszystkie pakiety, nie tylko rozpoznawane programy).') ?></p>
        </div>
    </div>
    <?php if ($searched): ?>
        <?php if ($truncated): ?><div class="alert alert-warning py-2"><?= te('Pokazano pierwsze') ?> <?= count($rows) ?> <?= te('trafień – doprecyzuj nazwę albo wersję.') ?></div><?php endif; ?>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Trafienia:') ?> <?= count($rows) ?></h3></div>
            <div class="card-body table-responsive p-0">
                <table class="table table-hover text-nowrap sysmon-data-table" data-view="software-packages" data-title="<?= te('Pakiety:') ?> <?= e($name) ?>" data-bulk="#maintainer-modal" data-page-size="50">
                    <thead><tr><th data-col="package"><?= te('Pakiet') ?></th><th data-col="version"><?= te('Wersja pakietu') ?></th><th data-col="element"><?= te('Element') ?></th><th data-col="kind"><?= te('Rodzaj') ?></th><th data-col="os"><?= te('System elementu') ?></th><th data-col="maintainer"><?= te('Osoba odpowiedzialna') ?></th><th data-col="contact"><?= te('Kontakt') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($rows as $row): ?>
                        <?php $d = $row['device']; $contact = $contacts[$d['maintainer']] ?? null; ?>
                        <tr data-id="<?= e($row['key']) ?>">
                            <td><strong><?= e($row['package']) ?></strong></td>
                            <td><?= e($row['version']) ?></td>
                            <td><?= versions_device_link($d) ?></td>
                            <td><?= e($types[$d['type']]) ?></td>
                            <td><?= e(trim($d['os_name'] . ' ' . $d['os_version'])) ?></td>
                            <td><?= $contact ? entity_link('contacts', (int) $contact['id'], (string) $contact['name']) : '<span class="text-muted">' . te('nie wskazano') . '</span>' ?></td>
                            <td data-export="<?= e(versions_contact_text($contact)) ?>"><?= versions_contact_links($contact) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$rows): ?><tr class="sysmon-note-row"><td colspan="7" class="text-muted"><?= te('Żaden przeskanowany host nie ma takiego pakietu.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
        <?= render_versions_maintainer_modal('packages') ?>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Zakładka: zmiany wersji ====================== */

/** Opis zmiany: aktualizacja, pojawienie się albo zniknięcie produktu. */
function versions_change_kind(?string $old, ?string $new): array
{
    if ($old === null || $old === '') {
        return [t('nowe'), 'success'];
    }
    if ($new === null || $new === '') {
        return [t('usunięte'), 'secondary'];
    }
    return [t('zmiana wersji'), 'info'];
}

function render_versions_changes_page(): string
{
    $devices = versions_devices();
    $types = versions_types();
    $rows = [];
    foreach (db()->query('SELECT * FROM version_changes ORDER BY changed_at DESC, id DESC LIMIT 5000') as $row) {
        $key = $row['entity_type'] . ':' . $row['entity_id'];
        if (isset($devices[$key])) {
            $rows[] = $row + ['device' => $devices[$key]];
        }
    }
    ob_start();
    ?>
    <div class="card">
        <div class="card-header"><h3 class="card-title"><?= te('Zmiany wersji wykryte między skanami') ?></h3><div class="card-tools text-muted small"><?= te('wpisów:') ?> <strong><?= count($rows) ?></strong></div></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap sysmon-data-table" data-view="software-changes" data-title="<?= te('Zmiany wersji') ?>" data-page-size="50">
                <thead><tr><th data-col="when"><?= te('Kiedy') ?></th><th data-col="element"><?= te('Element') ?></th><th data-col="kind"><?= te('Rodzaj') ?></th><th data-col="product"><?= te('Produkt') ?></th><th data-col="old"><?= te('Było') ?></th><th data-col="new"><?= te('Jest') ?></th><th data-col="change"><?= te('Zmiana') ?></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <?php [$kind, $class] = versions_change_kind($row['old_version'], $row['new_version']); ?>
                    <tr>
                        <td class="text-muted"><?= e(substr((string) $row['changed_at'], 0, 16)) ?></td>
                        <td><?= versions_device_link($row['device']) ?></td>
                        <td><?= e($types[$row['device']['type']]) ?></td>
                        <td><strong><?= e(td($row['product'])) ?></strong></td>
                        <td><?= e((string) $row['old_version']) ?></td>
                        <td><?= e((string) $row['new_version']) ?></td>
                        <td><span class="badge badge-<?= e($class) ?> font-weight-normal"><?= e($kind) ?></span></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr class="sysmon-note-row"><td colspan="7" class="text-muted"><?= te('Nie zanotowano jeszcze żadnej zmiany. Wpis powstaje, gdy kolejny skan (albo ręczna edycja) pokaże inną wersję niż poprzednio.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Karta urządzenia ====================== */

function versions_software_count(string $type, int $id): int
{
    $stmt = db()->prepare('SELECT COUNT(*) FROM detected_software WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    return (int) $stmt->fetchColumn();
}

/** Zakładka "Wersje i oprogramowanie" w karcie urządzenia: system, firmware, sprzęt, wykryte programy, historia zmian. */
function render_versions_panel(string $type, int $id): string
{
    if (!isset(versions_types()[$type])) {
        return '';
    }
    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM {$type} WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        return '';
    }
    $server = null;
    if ($type === 'hypervisors' && !empty($row['physical_server_id'])) {
        $serverStmt = $pdo->prepare('SELECT id, hostname, vendor, model, firmware_version, hardware_version FROM physical_servers WHERE id = ?');
        $serverStmt->execute([(int) $row['physical_server_id']]);
        $server = $serverStmt->fetch() ?: null;
    }
    [$osName, $osVersion, $source] = versions_os_of($type, $row);
    $contact = versions_contacts()[(int) ($row['maintainer_contact_id'] ?? 0)] ?? null;
    $facts = [
        t('System') => $osName !== '' ? e(td($osName)) . (in_array($source, ['wirtualizator', 'typ'], true) ? ' <span class="text-muted small">(' . te('z wirtualizatora – dokładną wersję zapisze skan agentem') . ')</span>' : '') : '<span class="text-muted">' . te('nieznany') . '</span>',
        t('Wersja systemu') => $osVersion !== '' ? '<strong>' . e($osVersion) . '</strong>' : '<span class="text-muted">' . te('nieznana') . '</span>',
    ];
    $firmware = (string) ($row['firmware_version'] ?? ($server['firmware_version'] ?? ''));
    $hardware = (string) ($row['hardware_version'] ?? ($server['hardware_version'] ?? ''));
    if ($type !== 'virtual_machines') {
        $facts[$type === 'network_devices' ? t('Firmware (bootloader)') : t('Firmware (BIOS / UEFI)')] = $firmware !== '' ? e($firmware) : '<span class="text-muted">' . te('nieznany') . '</span>';
        $model = trim((string) ($row['vendor'] ?? ($server['vendor'] ?? '')) . ' ' . (string) ($row['model'] ?? ($server['model'] ?? '')));
        if ($model !== '') {
            $facts[t('Sprzęt')] = e($model);
        }
    }
    $facts[$type === 'virtual_machines' ? t('Wersja sprzętu wirtualnego') : t('Wersja sprzętu')] = $hardware !== '' ? e(td($hardware)) : '<span class="text-muted">' . te('nieznana') . '</span>';
    $cveReport = cve_reports($type, $id)[$id] ?? null;
    if ($cveReport !== null) {
        $facts[t('Podatności (CVE)')] = render_cve_badge($type, $id, $cveReport) . ' <span class="text-muted small ml-1">' . te('kliknij, żeby zobaczyć, co to za podatności i jak je usunąć') . '</span>';
    }
    $facts[t('Osoba odpowiedzialna')] = $contact
        ? entity_link('contacts', (int) $contact['id'], (string) $contact['name']) . (versions_contact_links($contact) !== '' ? ' · ' . versions_contact_links($contact) : '')
        : '<span class="text-muted">' . te('nie wskazano – ustaw w zakładce „Dane” albo hurtem z listy') . '</span>';

    $software = $pdo->prepare('SELECT * FROM detected_software WHERE entity_type = ? AND entity_id = ? ORDER BY is_key DESC, category, product, version');
    $software->execute([$type, $id]);
    $software = $software->fetchAll();
    $changes = $pdo->prepare('SELECT * FROM version_changes WHERE entity_type = ? AND entity_id = ? ORDER BY changed_at DESC, id DESC LIMIT 300');
    $changes->execute([$type, $id]);
    $changes = $changes->fetchAll();

    ob_start();
    ?>
    <?= render_facts($facts) ?>
    <h6 class="mt-4"><i class="fas fa-cubes mr-1 text-muted"></i><?= te('Wykryte oprogramowanie') ?> <span class="badge badge-light border"><?= count($software) ?></span></h6>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="25" data-title="<?= te('Oprogramowanie') ?>">
            <thead><tr><th><?= te('Produkt') ?></th><th><?= te('Wersja') ?></th><th><?= te('Kategoria') ?></th><th><?= te('Działa') ?></th><th><?= te('Pakiet / szczegóły') ?></th><th><?= te('Wykryto') ?></th><th><?= te('Ostatnio') ?></th></tr></thead>
            <tbody>
            <?php foreach ($software as $item): ?>
                <tr>
                    <td><a href="<?= e(versions_url('software', ['product' => $item['product']])) ?>" title="<?= te('Pokaż wszystkie urządzenia z tym programem') ?>"><strong><?= e(td($item['product'])) ?></strong></a></td>
                    <td><?= e($item['version']) ?></td>
                    <td class="text-muted"><?= e(td((string) $item['category'])) ?></td>
                    <td><?= $item['running'] ? '<span class="badge badge-success font-weight-normal">' . te('działa') . '</span>' : '' ?></td>
                    <td class="text-muted small"><?= e(td((string) $item['detail'])) ?></td>
                    <td class="text-muted small"><?= e(substr((string) $item['first_seen_at'], 0, 10)) ?></td>
                    <td class="text-muted small"><?= e(substr((string) $item['last_seen_at'], 0, 16)) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$software): ?>
                <tr class="sysmon-note-row"><td colspan="7" class="text-muted"><?= in_array($type, ['virtual_machines', 'physical_servers'], true)
                    ? te('Brak danych – lista programów i wersji pojawi się po skanie tego hosta agentem (SSH albo agent w cronie).')
                    : te('Skan nie podał dodatkowych składników oprogramowania tego urządzenia.') ?></td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
    <h6 class="mt-4"><i class="fas fa-history mr-1 text-muted"></i><?= te('Historia zmian wersji') ?> <span class="badge badge-light border"><?= count($changes) ?></span></h6>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="10" data-title="<?= te('Historia wersji') ?>">
            <thead><tr><th><?= te('Kiedy') ?></th><th><?= te('Produkt') ?></th><th><?= te('Było') ?></th><th><?= te('Jest') ?></th><th><?= te('Zmiana') ?></th></tr></thead>
            <tbody>
            <?php foreach ($changes as $change): ?>
                <?php [$kind, $class] = versions_change_kind($change['old_version'], $change['new_version']); ?>
                <tr>
                    <td class="text-muted"><?= e(substr((string) $change['changed_at'], 0, 16)) ?></td>
                    <td><strong><?= e(td($change['product'])) ?></strong></td>
                    <td><?= e((string) $change['old_version']) ?></td>
                    <td><?= e((string) $change['new_version']) ?></td>
                    <td><span class="badge badge-<?= e($class) ?> font-weight-normal"><?= e($kind) ?></span></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$changes): ?><tr class="sysmon-note-row"><td colspan="5" class="text-muted"><?= te('Bez zmian od pierwszego zapisu wersji.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Karta osoby kontaktowej: urządzenia, za których utrzymanie odpowiada. */
function versions_maintained_count(int $contactId): int
{
    $total = 0;
    foreach (array_keys(versions_types()) as $table) {
        $stmt = db()->prepare("SELECT COUNT(*) FROM {$table} WHERE maintainer_contact_id = ?");
        $stmt->execute([$contactId]);
        $total += (int) $stmt->fetchColumn();
    }
    return $total;
}

function render_maintained_by(int $contactId): string
{
    $types = versions_types();
    $rows = array_filter(versions_devices(), fn ($d) => $d['maintainer'] === $contactId);
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-title="<?= te('Urządzenia osoby') ?>">
            <thead><tr><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Sprzęt') ?></th><th><?= te('System') ?></th><th><?= te('Wersja systemu') ?></th><th><?= te('Firmware') ?></th><th><?= te('Systemy') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $d): ?>
                <tr>
                    <td><?= versions_device_link($d) ?></td>
                    <td><?= e($types[$d['type']]) ?></td>
                    <td><?= e(trim($d['vendor'] . ' ' . $d['model'])) ?></td>
                    <td><?= e(td($d['os_name'])) ?></td>
                    <td><?= e($d['os_version']) ?></td>
                    <td><?= e($d['firmware']) ?></td>
                    <td class="text-wrap"><?= versions_projects_html($d['projects']) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr class="sysmon-note-row"><td colspan="7" class="text-muted"><?= te('Ta osoba nie jest wskazana jako odpowiedzialna za żadne urządzenie. Ustawia się to w karcie urządzenia albo hurtem z listy („Zmień hurtem → Osoba odpowiedzialna”).') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}
