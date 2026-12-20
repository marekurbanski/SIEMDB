<?php

/**
 * Filtr globalny z górnego paska: firma / projekt / tagi (wielokrotny wybór, domyślnie "wszystko").
 *
 * Wybór trzymany jest w sesji i automatycznie zawęża listy oraz widoki przekrojowe (pulpit, wykryte hosty, agenty, mapy, wyszukiwarka).
 * To filtr WIDOKU, nie uprawnienie: karta elementu spoza filtra nadal się otwiera, a usuwanie / zmiany hurtowe go nie uwzględniają.
 *
 * Zasada: w obrębie jednego pola wystarczy pasować do którejkolwiek wybranej pozycji, między polami trzeba pasować do wszystkich.
 *  - firma / projekt: elementy do nich przypisane plus infrastruktura, na której stoją (wirtualizator, serwer, sieci, VLAN-y, szafa, serwerownia),
 *  - tag: dokładnie elementy z tym tagiem (bez dociągania infrastruktury).
 */

function scope_filter_dimensions(): array
{
    // kod => [tabela, etykieta przycisku, "wszystkie ...", ikona]
    return [
        'company' => ['companies', t('Firma'), t('wszystkie firmy'), 'fas fa-building'],
        'project' => ['projects', t('Projekt'), t('wszystkie projekty'), 'fas fa-folder'],
        'tag' => ['tags', t('Tagi'), t('wszystkie tagi'), 'fas fa-tag'],
    ];
}

/** Pozycje do wyboru w polu: [id => nazwa] (użytkownik ograniczony widzi tylko swoje projekty). */
function scope_filter_options(string $dim): array
{
    static $cache = [];
    if (isset($cache[$dim])) {
        return $cache[$dim];
    }
    [$table] = scope_filter_dimensions()[$dim];
    $rows = [];
    try {
        foreach (db()->query("SELECT id, name FROM {$table} ORDER BY name") as $row) {
            if ($table === 'projects' && !user_can('view', $table, (int) $row['id'])) {
                continue;
            }
            $rows[(int) $row['id']] = (string) $row['name'];
        }
    } catch (Throwable $e) {
        // tabela jeszcze nie istnieje (pierwsze uruchomienie)
    }
    return $cache[$dim] = $rows;
}

/** Bieżący wybór: ['company' => [id, ...], 'project' => [...], 'tag' => [...]] - tylko istniejące pozycje. */
function scope_filter_get(): array
{
    static $selection = null;
    if ($selection !== null) {
        return $selection;
    }
    $selection = [];
    $stored = is_array($_SESSION['scope_filter'] ?? null) ? $_SESSION['scope_filter'] : [];
    foreach (scope_filter_dimensions() as $dim => $meta) {
        $ids = array_map('intval', (array) ($stored[$dim] ?? []));
        $selection[$dim] = $ids && current_user() ? array_values(array_intersect($ids, array_keys(scope_filter_options($dim)))) : [];
    }
    return $selection;
}

function scope_filter_set(array $selection): void
{
    $clean = [];
    foreach (scope_filter_dimensions() as $dim => $meta) {
        $ids = array_values(array_unique(array_filter(array_map('intval', (array) ($selection[$dim] ?? [])), fn ($id) => $id > 0)));
        $clean[$dim] = array_values(array_intersect($ids, array_keys(scope_filter_options($dim))));
    }
    $_SESSION['scope_filter'] = $clean;
}

function scope_filter_active(): bool
{
    foreach (scope_filter_get() as $ids) {
        if ($ids) {
            return true;
        }
    }
    return false;
}

/** Typy "majątku" podlegające każdemu polu filtra. */
function scope_filter_asset_types(): array
{
    return ['sim_cards', 'applications', 'virtual_machines', 'hypervisors', 'physical_servers', 'racks', 'data_centers', 'networks', 'vlans', 'network_devices'];
}

/** Czy dane pole filtra w ogóle dotyczy typu (tagi nie zawężają firm / projektów; osoby zawęża tylko firma). */
function scope_filter_governs(string $dim, string $type): bool
{
    if (in_array($type, scope_filter_asset_types(), true)) {
        return true;
    }
    if (in_array($type, ['companies', 'projects'], true)) {
        return $dim !== 'tag';
    }
    return $type === 'contacts' && $dim === 'company';
}

/** Dociąga infrastrukturę, na której stoją elementy zakresu : wirtualizator, serwer, sieci, VLAN-y, szafy, serwerownie, aplikacje na VM. */
function scope_filter_expand(array $scope): array
{
    $pdo = db();
    $ids = fn (string $type): string => !empty($scope[$type]) ? implode(',', array_map('intval', array_keys($scope[$type]))) : '0';
    $add = function (string $type, string $sql) use (&$scope, $pdo): void {
        try {
            foreach ($pdo->query($sql)->fetchAll(PDO::FETCH_COLUMN) as $id) {
                if ((int) $id > 0) {
                    $scope[$type][(int) $id] = true;
                }
            }
        } catch (Throwable $e) {
            // tabela z nowszej migracji może jeszcze nie istnieć
        }
    };
    $add('hypervisors', 'SELECT hypervisor_id FROM virtual_machines WHERE id IN (' . $ids('virtual_machines') . ')');
    $add('physical_servers', 'SELECT physical_server_id FROM hypervisors WHERE id IN (' . $ids('hypervisors') . ')');
    $add('applications', 'SELECT id FROM applications WHERE virtual_machine_id IN (' . $ids('virtual_machines') . ')');
    $add('networks', 'SELECT network_id FROM virtual_machine_networks WHERE virtual_machine_id IN (' . $ids('virtual_machines') . ')');
    $add('networks', 'SELECT network_id FROM physical_server_networks WHERE physical_server_id IN (' . $ids('physical_servers') . ')');
    $add('networks', 'SELECT network_id FROM network_device_interfaces WHERE network_device_id IN (' . $ids('network_devices') . ')');
    $add('vlans', 'SELECT vlan_id FROM networks WHERE id IN (' . $ids('networks') . ')');
    $add('vlans', 'SELECT vlan_id FROM virtual_machines WHERE id IN (' . $ids('virtual_machines') . ')');
    $add('vlans', 'SELECT vlan_id FROM vlan_members WHERE (member_type = "virtual_machine" AND member_id IN (' . $ids('virtual_machines') . ')) OR (member_type = "hypervisor" AND member_id IN (' . $ids('hypervisors') . '))'
        . ' OR (member_type = "physical_server" AND member_id IN (' . $ids('physical_servers') . ')) OR (member_type = "network_device" AND member_id IN (' . $ids('network_devices') . '))');
    $add('racks', 'SELECT rack_id FROM physical_servers WHERE id IN (' . $ids('physical_servers') . ')');
    $add('racks', 'SELECT rack_id FROM network_devices WHERE id IN (' . $ids('network_devices') . ')');
    $add('data_centers', 'SELECT data_center_id FROM racks WHERE id IN (' . $ids('racks') . ')');
    foreach (array_keys(sim_device_types()) as $type) {
        $add('sim_cards', "SELECT id FROM sim_cards WHERE device_type = '{$type}' AND device_id IN (" . $ids($type) . ')');
    }
    return $scope;
}

/** Zbiór elementów jednego pola filtra: [typ => [id => true]] dla wszystkich wybranych w nim pozycji. */
function scope_filter_dim_set(string $dim, array $selected): array
{
    $pdo = db();
    $scope = [];
    $merge = function (array $part) use (&$scope): void {
        foreach ($part as $type => $ids) {
            $scope[$type] = ($scope[$type] ?? []) + $ids;
        }
    };
    $list = implode(',', array_map('intval', $selected)) ?: '0';
    $column = fn (string $sql): array => array_map('intval', array_filter($pdo->query($sql)->fetchAll(PDO::FETCH_COLUMN)));

    if ($dim === 'tag') {
        foreach ($selected as $tagId) {
            $merge(tag_scope((int) $tagId));
        }
        return $scope;     // tag = dokładnie oznaczone elementy
    }
    if ($dim === 'company') {
        $scope['companies'] = array_fill_keys(array_map('intval', $selected), true);
        foreach ($column("SELECT id FROM projects WHERE company_id IN ({$list})") as $projectId) {
            $merge(project_scope($projectId));
        }
        // to, co stoi w serwerowniach firmy (osobny łańcuch: nie dociąga maszyn z wirtualizatorów, które weszły do zakresu przez projekt)
        $join = fn (array $ids): string => $ids ? implode(',', array_map('intval', $ids)) : '0';
        $dcs = $column("SELECT id FROM data_centers WHERE company_id IN ({$list})");
        $racks = $column('SELECT id FROM racks WHERE data_center_id IN (' . $join($dcs) . ')');
        $servers = $column('SELECT id FROM physical_servers WHERE rack_id IN (' . $join($racks) . ')');
        $devices = $column('SELECT id FROM network_devices WHERE rack_id IN (' . $join($racks) . ')');
        $hypervisors = $column('SELECT id FROM hypervisors WHERE physical_server_id IN (' . $join($servers) . ')');
        $vms = $column('SELECT id FROM virtual_machines WHERE hypervisor_id IN (' . $join($hypervisors) . ')');
        foreach (['data_centers' => $dcs, 'racks' => $racks, 'physical_servers' => $servers, 'network_devices' => $devices, 'hypervisors' => $hypervisors, 'virtual_machines' => $vms] as $type => $ids) {
            $scope[$type] = ($scope[$type] ?? []) + array_fill_keys($ids, true);
        }
        $scope['networks'] = ($scope['networks'] ?? []) + array_fill_keys($column("SELECT id FROM networks WHERE company_id IN ({$list})"), true);
        $scope['contacts'] = array_fill_keys($column("SELECT id FROM contacts WHERE company_id IN ({$list})"), true);
        return scope_filter_expand($scope);
    }
    // projekt
    foreach ($selected as $projectId) {
        $merge(project_scope((int) $projectId));
    }
    $scope['companies'] = array_fill_keys($column("SELECT company_id FROM projects WHERE id IN ({$list}) AND company_id IS NOT NULL"), true);
    return scope_filter_expand($scope);
}

/** Zbiory aktywnych pól filtra: [pole => [typ => [id => true]]]; null, gdy filtr jest wyłączony ("pokaż wszystko"). */
function scope_filter_sets(): ?array
{
    static $sets = false;
    if ($sets !== false) {
        return $sets;
    }
    $sets = [];
    foreach (scope_filter_get() as $dim => $selected) {
        if ($selected) {
            $sets[$dim] = scope_filter_dim_set($dim, $selected);
        }
    }
    return $sets = ($sets ?: null);
}

/** Czy element mieści się w filtrze (typy, których filtr nie dotyczy, zawsze przechodzą). */
function scope_filter_allows(string $type, int $id): bool
{
    $sets = scope_filter_sets();
    if ($sets === null) {
        return true;
    }
    if ($type === 'documents') {
        // Dokument idzie za swoim projektem albo elementem.
        $links = document_links_of($id);
        foreach ($links['projects'] as $projectId) {
            if (scope_filter_allows('projects', $projectId)) {
                return true;
            }
        }
        foreach ($links['elements'] as $element) {
            [$elementType, $elementId] = explode(':', $element);
            if (scope_filter_allows($elementType, (int) $elementId)) {
                return true;
            }
        }
        return false;
    }
    if ($type === 'tasks') {
        $projectId = (int) row_label($id, 'tasks', 'project_id', false);
        return $projectId > 0 && scope_filter_allows('projects', $projectId);
    }
    foreach ($sets as $dim => $set) {
        if (scope_filter_governs($dim, $type) && !isset($set[$type][$id])) {
            return false;
        }
    }
    return true;
}

/** To samo dla wiersza listy: tabele podrzędne (interfejsy, konta, partycje, sieci WiFi...) idą za elementem nadrzędnym. */
function scope_filter_row(string $type, array $row): bool
{
    if (scope_filter_sets() === null) {
        return true;
    }
    $parents = permission_child_parents()[$type] ?? null;
    if (!$parents) {
        return scope_filter_allows($type, (int) ($row['id'] ?? 0));
    }
    $hasParent = false;
    foreach ($parents as $column => $parentType) {
        if (!empty($row[$column])) {
            $hasParent = true;
            if (scope_filter_allows($parentType, (int) $row[$column])) {
                return true;
            }
        }
    }
    return !$hasParent;
}

function scope_filter_rows(string $type, array $rows): array
{
    return scope_filter_sets() === null ? $rows : array_values(array_filter($rows, fn ($row) => scope_filter_row($type, $row)));
}

/** Wykryty host: liczy się jego firma (wprost albo z projektu), przypisania "na zapas" albo element, z którym jest powiązany. */
function scope_filter_host(array $host, array $assigned): bool
{
    $sets = scope_filter_sets();
    if ($sets === null) {
        return true;
    }
    $selection = scope_filter_get();
    $linked = function_exists('discovery_assign_linked') ? discovery_assign_linked($host) : null;
    foreach ($sets as $dim => $set) {
        if ($linked && isset($set[$linked[0]][$linked[1]])) {
            continue;
        }
        if ($dim === 'company') {
            $companies = array_keys(discovery_assign_implied_companies($assigned));
            if (!empty($host['company_id'])) {
                $companies[] = (int) $host['company_id'];
            }
            if (!array_intersect($companies, $selection['company'])) {
                return false;
            }
        } elseif (!array_intersect($assigned[$dim] ?? [], $selection[$dim])) {
            return false;
        }
    }
    return true;
}

/** Urządzenie skanowane: liczy się element, z którym jest powiązane, albo przypisanie ustawione na urządzeniu. */
function scope_filter_target(array $target): bool
{
    $sets = scope_filter_sets();
    if ($sets === null) {
        return true;
    }
    $selection = scope_filter_get();
    $assign = function_exists('scan_assign_values') ? scan_assign_values($target) : ['company' => 0, 'project' => 0, 'tags' => []];
    $own = ['company' => [$assign['company']], 'project' => [$assign['project']], 'tag' => $assign['tags']];
    $type = (string) ($target['linked_type'] ?? '');
    $id = (int) ($target['linked_id'] ?? 0);
    foreach ($sets as $dim => $set) {
        if (!($type !== '' && isset($set[$type][$id])) && !array_intersect($own[$dim], $selection[$dim])) {
            return false;
        }
    }
    return true;
}

/** Zapis wyboru z górnego paska (strona "scope"). */
function scope_filter_handle_post(array $post): void
{
    if (!empty($post['clear'])) {
        scope_filter_set([]);
        return;
    }
    $selection = scope_filter_get();
    if (!empty($post['remove']) && preg_match('/^(company|project|tag):(\d+)$/', (string) $post['remove'], $m)) {
        $selection[$m[1]] = array_values(array_diff($selection[$m[1]], [(int) $m[2]]));
    } else {
        foreach (scope_filter_dimensions() as $dim => $meta) {
            $selection[$dim] = (array) ($post[$dim] ?? []);
        }
    }
    scope_filter_set($selection);
}

/** Adres powrotu po zmianie filtra: tylko strony tej aplikacji. */
function scope_filter_back(string $candidate): string
{
    return preg_match('~^index\.php(\?[^\s#]*)?(#[\w-]*)?$~', $candidate) ? $candidate : 'index.php';
}

function scope_filter_current_url(): string
{
    $query = (string) ($_SERVER['QUERY_STRING'] ?? '');
    return 'index.php' . ($query !== '' ? '?' . $query : '');
}

/** Pola wyboru w górnym pasku, tuż za wyszukiwarką. */
function render_scope_filter_bar(): string
{
    $selection = scope_filter_get();
    $active = scope_filter_active();
    ob_start();
    ?>
    <form class="scope-filter<?= $active ? ' is-active' : '' ?>" method="post" action="index.php?page=scope" id="scope-filter-form">
        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
        <input type="hidden" name="back" value="<?= e(scope_filter_current_url()) ?>">
        <?php foreach (scope_filter_dimensions() as $dim => [$table, $label, $allLabel, $icon]): ?>
            <?php
            $options = scope_filter_options($dim);
            $chosen = $selection[$dim];
            $text = !$chosen ? $label : (count($chosen) === 1 ? mb_strimwidth($options[$chosen[0]], 0, 22, '…') : $label . ': ' . count($chosen));
            ?>
            <div class="dropdown scope-filter-item">
                <button type="button" class="btn btn-sm <?= $chosen ? 'btn-primary' : 'btn-outline-secondary' ?> dropdown-toggle" data-toggle="dropdown" data-display="static" aria-haspopup="true" aria-expanded="false"
                        title="<?= e($chosen ? $label . ': ' . implode(', ', array_map(fn ($id) => $options[$id], $chosen)) : t('Filtr') . ': ' . $label . ' – ' . $allLabel) ?>">
                    <i class="<?= e($icon) ?>"></i><span class="scope-filter-label ml-1"><?= e($text) ?></span>
                </button>
                <div class="dropdown-menu scope-filter-menu" data-scope-dim="<?= e($dim) ?>">
                    <?php if (count($options) > 8): ?><input type="search" class="form-control form-control-sm scope-filter-search" placeholder="<?= te('Szukaj…') ?>" aria-label="<?= te('Szukaj na liście:') ?> <?= e($label) ?>"><?php endif; ?>
                    <label class="scope-filter-option scope-filter-all"><input type="checkbox" class="js-scope-all" <?= $chosen ? '' : 'checked' ?>> <strong><?= e($allLabel) ?></strong></label>
                    <div class="scope-filter-options">
                        <?php foreach ($options as $id => $name): ?>
                            <label class="scope-filter-option"><input type="checkbox" name="<?= e($dim) ?>[]" value="<?= (int) $id ?>" <?= in_array($id, $chosen, true) ? 'checked' : '' ?>> <span><?= e($name) ?></span></label>
                        <?php endforeach; ?>
                        <?php if (!$options): ?><span class="text-muted small d-block px-2 py-1"><?= te('Brak pozycji do wyboru.') ?></span><?php endif; ?>
                    </div>
                    <div class="scope-filter-actions"><button type="submit" class="btn btn-sm btn-primary btn-block"><i class="fas fa-filter mr-1"></i><?= te('Zastosuj') ?></button></div>
                </div>
            </div>
        <?php endforeach; ?>
        <?php if ($active): ?><button type="submit" name="clear" value="1" class="btn btn-sm btn-link scope-filter-clear" title="<?= te('Wyłącz filtr – pokaż wszystko') ?>"><i class="fas fa-times"></i></button><?php endif; ?>
    </form>
    <?php
    return (string) ob_get_clean();
}

/** Pasek nad treścią każdej strony, gdy filtr jest włączony: co jest wybrane, z możliwością zdjęcia pojedynczej pozycji. */
function render_scope_filter_notice(): string
{
    if (!scope_filter_active()) {
        return '';
    }
    $chips = '';
    foreach (scope_filter_dimensions() as $dim => [$table, $label, $allLabel, $icon]) {
        $options = scope_filter_options($dim);
        foreach (scope_filter_get()[$dim] as $id) {
            $chips .= '<button type="submit" name="remove" value="' . e($dim . ':' . $id) . '" class="scope-chip" title="' . te('Zdejmij z filtra') . '"><i class="' . e($icon) . ' mr-1"></i>' . e($label . ': ' . $options[$id]) . ' <i class="fas fa-times ml-1"></i></button>';
        }
    }
    return '<form class="scope-filter-notice" method="post" action="index.php?page=scope">'
         . '<input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '"><input type="hidden" name="back" value="' . e(scope_filter_current_url()) . '">'
         . '<span class="scope-filter-notice-label"><i class="fas fa-filter mr-1"></i>' . te('Widok zawężony do') . ':</span> ' . $chips
         . ' <button type="submit" name="clear" value="1" class="btn btn-xs btn-outline-secondary ml-1">' . te('pokaż wszystko') . '</button>'
         . '<span class="scope-filter-notice-hint">' . te('Listy i widoki pokazują tylko pasujące elementy.') . '</span></form>';
}
