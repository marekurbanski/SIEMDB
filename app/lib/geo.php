<?php

/**
 * Położenie urządzeń na mapie.
 * Urządzenie ma własne współrzędne (geo_lat/geo_lon, ustawiane ręcznie albo z adresu) albo dziedziczy je:
 *  - szafa -> serwerownia (data_centers.latitude/longitude) - dla serwerów fizycznych i urządzeń sieciowych,
 *  - wirtualizator -> serwer fizyczny, VM -> wirtualizator (dziedziczenie łańcuchowe).
 */

const GEO_TYPES = ['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines'];

// Maszyny VM nie mają własnego położenia - zawsze dziedziczą je z wirtualizatora.
const GEO_EDITABLE_TYPES = ['network_devices', 'physical_servers', 'hypervisors'];

const GEO_TYPE_LABELS = [
    'network_devices' => 'Urządzenie sieciowe',
    'physical_servers' => 'Serwer fizyczny',
    'hypervisors' => 'Wirtualizator',
    'virtual_machines' => 'Maszyna wirtualna',
];

function migrate_device_geo(PDO $pdo): void
{
    foreach (GEO_TYPES as $table) {
        $has = (int) $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{$table}' AND COLUMN_NAME = 'geo_lat'")->fetchColumn();
        if (!$has) {
            $pdo->exec("ALTER TABLE {$table} ADD COLUMN geo_lat DECIMAL(9,6) NULL, ADD COLUMN geo_lon DECIMAL(9,6) NULL, ADD COLUMN geo_address VARCHAR(255) NULL");
        }
    }
}

/** Liczbowa para [lat, lon] albo null, gdy wartość nie jest poprawną współrzędną. */
function geo_point($lat, $lon): ?array
{
    if ($lat === null || $lon === null || trim((string) $lat) === '' || trim((string) $lon) === '') {
        return null;
    }
    if (!is_numeric($lat) || !is_numeric($lon)) {
        return null;
    }
    $lat = (float) $lat;
    $lon = (float) $lon;
    if (abs($lat) > 90 || abs($lon) > 180) {
        return null;
    }
    return [$lat, $lon];
}

/**
 * Efektywne położenie wszystkich urządzeń.
 * Zwraca [type => [id => ['name','point','source','manual','address']]], gdzie point = [lat, lon] albo null.
 */
function geo_resolve_all(): array
{
    $pdo = db();

    $dc = [];
    foreach ($pdo->query('SELECT id, name, latitude, longitude FROM data_centers')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $dc[(int) $r['id']] = ['name' => (string) $r['name'], 'point' => geo_point($r['latitude'], $r['longitude'])];
    }
    $rackDc = [];
    foreach ($pdo->query('SELECT id, data_center_id FROM racks')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $rackDc[(int) $r['id']] = (int) $r['data_center_id'];
    }
    $fromRack = function (?int $rackId) use ($rackDc, $dc): ?array {
        if (!$rackId || empty($rackDc[$rackId])) {
            return null;
        }
        $room = $dc[$rackDc[$rackId]] ?? null;
        if (!$room || !$room['point']) {
            return null;
        }
        return ['point' => $room['point'], 'source' => t('serwerownia „{name}”', ['name' => $room['name']]), 'manual' => false];
    };

    $out = ['network_devices' => [], 'physical_servers' => [], 'hypervisors' => [], 'virtual_machines' => []];

    // Serwery fizyczne: własne -> szafa -> serwerownia.
    $ps = [];
    foreach ($pdo->query('SELECT id, hostname AS name, rack_id, geo_lat, geo_lon, geo_address FROM physical_servers')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $id = (int) $r['id'];
        $own = geo_point($r['geo_lat'], $r['geo_lon']);
        $eff = $own
            ? ['point' => $own, 'source' => t('ręcznie'), 'manual' => true]
            : ($fromRack($r['rack_id'] ? (int) $r['rack_id'] : null) ?? ['point' => null, 'source' => t('brak'), 'manual' => false]);
        $ps[$id] = $eff;
        $out['physical_servers'][$id] = ['name' => (string) $r['name'], 'address' => (string) ($r['geo_address'] ?? '')] + $eff;
    }

    // Urządzenia sieciowe: własne -> szafa -> serwerownia.
    foreach ($pdo->query('SELECT id, name, hostname, rack_id, geo_lat, geo_lon, geo_address FROM network_devices')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $id = (int) $r['id'];
        $own = geo_point($r['geo_lat'], $r['geo_lon']);
        $eff = $own
            ? ['point' => $own, 'source' => t('ręcznie'), 'manual' => true]
            : ($fromRack($r['rack_id'] ? (int) $r['rack_id'] : null) ?? ['point' => null, 'source' => t('brak'), 'manual' => false]);
        $name = (string) ($r['name'] ?: $r['hostname']);
        $out['network_devices'][$id] = ['name' => $name, 'address' => (string) ($r['geo_address'] ?? '')] + $eff;
    }

    // Wirtualizatory: własne -> serwer fizyczny.
    $hv = [];
    foreach ($pdo->query('SELECT id, name, physical_server_id, geo_lat, geo_lon, geo_address FROM hypervisors')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $id = (int) $r['id'];
        $own = geo_point($r['geo_lat'], $r['geo_lon']);
        $psId = (int) $r['physical_server_id'];
        if ($own) {
            $eff = ['point' => $own, 'source' => t('ręcznie'), 'manual' => true];
        } elseif ($psId && isset($ps[$psId]) && $ps[$psId]['point']) {
            $parent = $out['physical_servers'][$psId];
            $eff = ['point' => $parent['point'], 'source' => t('z serwera „{name}”', ['name' => $parent['name']]) . ' (' . $parent['source'] . ')', 'manual' => false];
        } else {
            $eff = ['point' => null, 'source' => t('brak'), 'manual' => false];
        }
        $hv[$id] = $eff;
        $out['hypervisors'][$id] = ['name' => (string) $r['name'], 'address' => (string) ($r['geo_address'] ?? '')] + $eff;
    }

    // Maszyny VM: położenie zawsze z wirtualizatora (nie są edytowalne).
    foreach ($pdo->query('SELECT id, name, hypervisor_id FROM virtual_machines')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $id = (int) $r['id'];
        $hvId = (int) $r['hypervisor_id'];
        if ($hvId && isset($out['hypervisors'][$hvId]) && $out['hypervisors'][$hvId]['point']) {
            $parent = $out['hypervisors'][$hvId];
            $eff = ['point' => $parent['point'], 'source' => t('z wirtualizatora „{name}”', ['name' => $parent['name']]) . ' (' . $parent['source'] . ')', 'manual' => false];
        } else {
            $eff = ['point' => null, 'source' => t('brak'), 'manual' => false];
        }
        $out['virtual_machines'][$id] = ['name' => (string) $r['name'], 'address' => '', 'hypervisor_id' => $hvId] + $eff;
    }

    return $out;
}

/** Położenie jednego urządzenia (pełny wpis z geo_resolve_all) albo null. */
function geo_device_position(string $type, int $id): ?array
{
    if (!in_array($type, GEO_TYPES, true)) {
        return null;
    }
    return geo_resolve_all()[$type][$id] ?? null;
}

/** Zapisuje własne położenie (albo czyści je, wtedy urządzenie dziedziczy). */
function geo_save_position(string $type, int $id, ?array $point, string $address): void
{
    device_write_source('manual');     // zmiana człowieka obowiązuje i nie nadpisze jej skan
    if (!in_array($type, GEO_EDITABLE_TYPES, true)) {
        throw new InvalidArgumentException(t('Nieznany typ urządzenia.'));
    }
    $stmt = db()->prepare("UPDATE {$type} SET geo_lat = ?, geo_lon = ?, geo_address = ? WHERE id = ?");
    $stmt->execute([
        $point ? round($point[0], 6) : null,
        $point ? round($point[1], 6) : null,
        $point && $address !== '' ? mb_substr($address, 0, 255) : null,
        $id,
    ]);
}

/** Panel „Położenie” na karcie urządzenia: stan + edytor z mapą (otwierany przyciskiem). */
function render_device_geo_panel(string $type, int $id): string
{
    if (!in_array($type, GEO_TYPES, true)) {
        return '';
    }
    $pos = geo_device_position($type, $id);
    $point = $pos['point'] ?? null;
    $canEdit = in_array($type, GEO_EDITABLE_TYPES, true) && user_has('manage_inventory') && user_can('edit', $type, $id);
    layout_add_style('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css');
    layout_add_script('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js');
    layout_add_script('assets/devgeo.js?v=20261219-lang3');

    $editorId = 'geo-editor-' . $type . '-' . $id;
    ob_start();
    ?>
    <div class="card card-outline card-secondary">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-map-marker-alt mr-1"></i><?= te('Położenie na mapie') ?></h3></div>
        <div class="card-body">
            <?php if ($point): ?>
                <div class="mb-2">
                    <strong><?= e(number_format($point[0], 6, '.', '')) ?>, <?= e(number_format($point[1], 6, '.', '')) ?></strong>
                    <span class="small text-muted">· <?= te('źródło:') ?> <?= e($pos['source']) ?></span>
                    <?php if (!empty($pos['address'])): ?><div class="small text-muted"><?= e($pos['address']) ?></div><?php endif; ?>
                </div>
            <?php else: ?>
                <div class="mb-2 text-muted"><?= te('Brak położenia. Ustaw ręcznie albo przypisz serwerownię z współrzędnymi (Serwerownie → Szafy → urządzenie).') ?></div>
            <?php endif; ?>
            <?php if ($type === 'virtual_machines'): ?>
                <div class="small text-muted"><?= te('Położenie maszyny wirtualnej wynika z wirtualizatora i nie można go zmienić tutaj. Ustaw je na karcie wirtualizatora.') ?></div>
            <?php endif; ?>
            <?php if ($canEdit): ?>
                <button type="button" class="btn btn-sm btn-primary js-geo-toggle" data-target="#<?= e($editorId) ?>">
                    <i class="fas fa-crosshairs mr-1"></i><?= te('Ustaw położenie') ?>

                </button>
                <div id="<?= e($editorId) ?>" class="js-geo-editor mt-3" hidden
                     data-type="<?= e($type) ?>" data-id="<?= $id ?>"
                     data-lat="<?= $point ? e((string) $point[0]) : '' ?>" data-lon="<?= $point ? e((string) $point[1]) : '' ?>"
                     data-address="<?= e((string) ($pos['address'] ?? '')) ?>"
                     data-csrf="<?= e(sysmon_csrf()) ?>" data-save-url="device_geo.php">
                    <div class="form-row align-items-end">
                        <div class="form-group col-md-6 mb-2">
                            <label class="small mb-0"><?= te('Adres (ulica, miasto) albo ręcznie współrzędne') ?></label>
                            <input class="form-control form-control-sm js-geo-address" value="<?= e((string) ($pos['address'] ?? '')) ?>">
                        </div>
                        <div class="form-group col-md-2 mb-2">
                            <button type="button" class="btn btn-sm btn-default btn-block js-geo-find"><i class="fas fa-search-location mr-1"></i><?= te('Znajdź adres') ?></button>
                        </div>
                        <div class="form-group col-md-2 mb-2">
                            <label class="small mb-0"><?= te('Szerokość') ?></label>
                            <input class="form-control form-control-sm js-geo-lat" placeholder="<?= te('np. 52.229676') ?>">
                        </div>
                        <div class="form-group col-md-2 mb-2">
                            <label class="small mb-0"><?= te('Długość') ?></label>
                            <input class="form-control form-control-sm js-geo-lon" placeholder="<?= te('np. 21.012229') ?>">
                        </div>
                    </div>
                    <div class="js-geo-map border rounded" style="height:340px"></div>
                    <div class="mt-2">
                        <button type="button" class="btn btn-sm btn-success js-geo-save"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
                        <button type="button" class="btn btn-sm btn-default js-geo-clear"><?= te('Usuń ręczne położenie (dziedzicz)') ?></button>
                        <span class="small text-muted ml-2 js-geo-status"><?= te('Kliknij mapę albo przeciągnij znacznik, żeby ustawić punkt.') ?></span>
                    </div>
                </div>
            <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Mapa na stronie głównej z wszystkimi urządzeniami, które mają położenie (z zakresem użytkownika). */
function render_home_geo_map(): string
{
    layout_add_style('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css');
    layout_add_script('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js');
    layout_add_script('assets/devgeo.js?v=20261219-lang3');
    layout_add_style('assets/devgeo.css?v=1');

    $markers = [];
    $all = geo_resolve_all();
    // VM nie mają własnych znaczników: pokazują się w panelu wirtualizatora po najechaniu.
    $vmsByHv = [];
    $vmIds = [];
    foreach ($all['virtual_machines'] as $vmId => $vm) {
        if (!$vm['point'] || empty($vm['hypervisor_id']) || !user_can('view', 'virtual_machines', (int) $vmId) || !scope_filter_allows('virtual_machines', (int) $vmId)) {
            continue;
        }
        $vmIds[(int) $vmId] = true;
        $vmsByHv[(int) $vm['hypervisor_id']][] = (int) $vmId;
    }
    if ($vmIds) {
        availability_preload('virtual_machines', array_keys($vmIds));
    }
    $stateOf = function (string $type, int $id): string {
        $state = (string) (availability_current($type, $id)['state'] ?? 'none');
        return in_array($state, ['up', 'down'], true) ? $state : 'none';
    };

    foreach (['physical_servers', 'network_devices', 'hypervisors'] as $type) {
        $visible = [];
        foreach ($all[$type] as $id => $row) {
            if ($row['point'] && user_can('view', $type, (int) $id) && scope_filter_allows($type, (int) $id)) {
                $visible[(int) $id] = $row;
            }
        }
        if (!$visible) {
            continue;
        }
        availability_preload($type, array_keys($visible));
        foreach ($visible as $id => $row) {
            $state = $stateOf($type, $id);
            $marker = [
                'name' => (string) $row['name'],
                'type' => $type,
                'label' => t(GEO_TYPE_LABELS[$type]),
                'source' => (string) $row['source'],
                'state' => $state,
                'stateLabel' => $state === 'up' ? t('aktywne') : ($state === 'down' ? t('nieaktywne') : t('brak danych')),
                'lat' => $row['point'][0],
                'lon' => $row['point'][1],
                'url' => 'index.php?page=entity&type=' . $type . '&id=' . $id,
            ];
            if ($type === 'hypervisors') {
                $vms = [];
                foreach ($vmsByHv[$id] ?? [] as $vmId) {
                    $vms[] = [
                        'name' => (string) $all['virtual_machines'][$vmId]['name'],
                        'state' => $stateOf('virtual_machines', $vmId),
                        'url' => 'index.php?page=entity&type=virtual_machines&id=' . $vmId,
                    ];
                }
                $marker['vms'] = $vms;
            }
            $markers[] = $marker;
        }
    }
    $json = json_encode($markers, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    ob_start();
    ?>
    <div class="card card-outline card-primary">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-map mr-1"></i><?= te('Mapa urządzeń') ?></h3>
            <span class="small text-muted ml-2"><?= count($markers) ?> <?= te('z położeniem') ?></span>
        </div>
        <div class="card-body p-2">
            <div class="small mb-1">
                <span class="mr-3"><span class="geo-dot geo-dot-up"></span><?= te('aktywne') ?></span>
                <span class="mr-3"><span class="geo-dot geo-dot-down"></span><?= te('nieaktywne') ?></span>
                <span class="mr-3"><span class="geo-dot geo-dot-none"></span><?= te('brak danych') ?></span>
                <span class="text-muted"><?= te('Ikona = rodzaj urządzenia; najedź na wirtualizator, żeby zobaczyć jego maszyny.') ?></span>
            </div>
            <div id="home-map" style="height:520px"></div>
            <script type="application/json" id="home-map-data"><?= $json ?></script>
            <?php if (!$markers): ?>
                <div class="small text-muted mt-2"><?= te('Brak urządzeń z położeniem. Ustaw je na karcie „Położenie” urządzenia albo przypisz szafę do serwerowni z współrzędnymi.') ?></div>
            <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}
