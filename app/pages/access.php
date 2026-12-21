<?php

$sections = [
    'switches' => [
        'title' => t('Switche'),
        'icon' => 'fas fa-network-wired',
        'entity' => 'network_device_users',
        'rows' => network_device_access_rows('switch'),
    ],
    'routers' => [
        'title' => t('Routery i firewalle'),
        'icon' => 'fas fa-route',
        'entity' => 'network_device_users',
        'rows' => network_device_access_rows('router'),
    ],
    'hypervisors' => [
        'title' => t('Wirtualizatory'),
        'icon' => 'fas fa-layer-group',
        'entity' => 'hypervisor_users',
        'rows' => resource_access_rows('hypervisor_users', 'hypervisor_id', 'hypervisors', 'name', t('Wirtualizator')),
    ],
    'servers' => [
        'title' => t('Serwery fizyczne'),
        'icon' => 'fas fa-microchip',
        'entity' => 'physical_server_users',
        'rows' => resource_access_rows('physical_server_users', 'physical_server_id', 'physical_servers', 'hostname', t('Serwer')),
    ],
    'vms' => [
        'title' => t('Maszyny VM'),
        'icon' => 'fas fa-desktop',
        'entity' => 'virtual_machine_users',
        'rows' => resource_access_rows('virtual_machine_users', 'virtual_machine_id', 'virtual_machines', 'name', 'VM'),
    ],
    'applications' => [
        'title' => t('Aplikacje'),
        'icon' => 'fas fa-cubes',
        'entity' => 'application_users',
        'rows' => resource_access_rows('application_users', 'application_id', 'applications', 'name', t('Aplikacja')),
    ],
    'projects' => [
        'title' => t('Projekty'),
        'icon' => 'fas fa-project-diagram',
        'entity' => 'project_users',
        'rows' => resource_access_rows('project_users', 'project_id', 'projects', 'name', t('Projekt')),
    ],
];

if (permission_block_restricted(t('Dostępy zasobów'), 'access_matrix')) {
    return;
}
// Każdy wiersz pamięta swoją tabelę (do odkrycia hasła) i przechodzi filtr uprawnień.
foreach ($sections as $key => $section) {
    $visible = [];
    foreach ($section['rows'] as $row) {
        if (user_can_row('view', $section['entity'], $row) && scope_filter_row($section['entity'], $row)) {
            $visible[] = $row + ['_table' => $section['entity']];
        }
    }
    $sections[$key]['rows'] = $visible;
}

$rows = [];
foreach ($sections as $section) {
    foreach ($section['rows'] as $row) {
        $rows[] = $row + ['_section' => $section['title'], '_icon' => $section['icon']];
    }
}
// Jedna lista: najpierw osoba / konto, potem zasób - łatwo znaleźć wszystkie dostępy jednej osoby.
usort($rows, fn ($a, $b) => strcasecmp(access_person($a), access_person($b)) ?: strcasecmp((string) $a['resource_name'], (string) $b['resource_name']));

ob_start();
?>
<div class="row">
    <?php foreach ($sections as $section): ?>
        <div class="col-xl-2 col-lg-3 col-md-4 col-6">
            <a href="#access-list" class="small-box bg-light access-summary-box d-block js-access-kind" data-kind="<?= e($section['title']) ?>" title="<?= te('Pokaż w tabeli tylko: {x}', ['x' => $section['title']]) ?>">
                <div class="inner">
                    <h3><?= count($section['rows']) ?></h3>
                    <p class="text-dark"><?= e($section['title']) ?></p>
                </div>
                <div class="icon"><i class="<?= e($section['icon']) ?>"></i></div>
            </a>
        </div>
    <?php endforeach; ?>
</div>

<div class="card" id="access-list">
    <div class="card-header d-flex align-items-center flex-wrap">
        <h3 class="card-title mr-auto mb-0"><?= te('Dostępy do zasobów') ?> <span class="badge badge-light"><?= count($rows) ?></span></h3>
        <div class="dropdown">
            <button type="button" class="btn btn-sm btn-primary dropdown-toggle" data-toggle="dropdown" aria-haspopup="true" aria-expanded="false"><i class="fas fa-plus mr-1"></i><?= te('Dodaj') ?></button>
            <div class="dropdown-menu dropdown-menu-right">
                <?php $added = []; foreach ($sections as $section): if (isset($added[$section['entity']]) || !user_can_create($section['entity'])) { continue; } $added[$section['entity']] = true; ?>
                    <a class="dropdown-item" href="index.php?page=entity&type=<?= e($section['entity']) ?>&action=new"><i class="<?= e($section['icon']) ?> mr-2"></i><?= e($section['entity'] === 'network_device_users' ? t('Urządzenie sieciowe') : $section['title']) ?></a>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
    <div class="card-body">
        <div class="d-flex flex-wrap align-items-center mb-2">
            <input type="search" id="access-search" class="form-control form-control-sm mr-3 mb-1" style="max-width: 320px" placeholder="<?= te('Szukaj: osoba, login, zasób…') ?>" aria-label="<?= te('Szukaj w dostępach') ?>">
            <span class="small text-muted mb-1"><?= te('Pole szuka we wszystkich kolumnach naraz; pola pod nagłówkami filtrują jedną kolumnę. Kafelek nad tabelą pokazuje tylko jeden rodzaj zasobu.') ?></span>
        </div>
        <?= render_resource_access_table($rows) ?>
    </div>
</div>
<script>
document.querySelectorAll('.js-access-kind').forEach(function (box) {
    box.addEventListener('click', function () {
        // Kafelek wpisuje rodzaj w filtr kolumny „Rodzaj”; ponowne kliknięcie tego samego kafelka czyści filtr.
        var input = document.querySelector('#access-list .sysmon-filter-row th:nth-child(2) input');
        if (!input) { return; }
        input.value = input.value === box.dataset.kind ? '' : box.dataset.kind;
        input.dispatchEvent(new Event('input', {bubbles: true}));
    });
});
</script>
<?php
render_layout(t('Dostępy zasobów'), ob_get_clean(), 'access_matrix');

function access_person(array $row): string
{
    $person = trim(($row['first_name'] ?? '') . ' ' . ($row['last_name'] ?? ''));
    return $person !== '' ? $person : (string) ($row['login'] ?? '');
}

function network_device_access_rows(string $group): array
{
    $types = $group === 'switch' ? "'switch'" : "'router','firewall'";
    return db()->query("SELECT ndu.*, nd.name AS resource_name, nd.type AS resource_type, nd.management_ip AS resource_meta, 'Router/switch' AS resource_group,
            nd.id AS resource_id, 'network_devices' AS resource_entity
        FROM network_device_users ndu
        JOIN network_devices nd ON nd.id = ndu.network_device_id
        WHERE nd.type IN ({$types})
        ORDER BY nd.name, ndu.last_name, ndu.first_name, ndu.login")->fetchAll();
}

function resource_access_rows(string $accessTable, string $resourceColumn, string $resourceTable, string $labelColumn, string $group): array
{
    $safeAccess = preg_replace('/[^a-z0-9_]/i', '', $accessTable);
    $safeResourceColumn = preg_replace('/[^a-z0-9_]/i', '', $resourceColumn);
    $safeResource = preg_replace('/[^a-z0-9_]/i', '', $resourceTable);
    $safeLabel = preg_replace('/[^a-z0-9_]/i', '', $labelColumn);

    return db()->query("SELECT au.*, r.{$safeLabel} AS resource_name, '' AS resource_type, '' AS resource_meta, '{$group}' AS resource_group,
            r.id AS resource_id, '{$safeResource}' AS resource_entity
        FROM {$safeAccess} au
        JOIN {$safeResource} r ON r.id = au.{$safeResourceColumn}
        ORDER BY r.{$safeLabel}, au.last_name, au.first_name, au.login")->fetchAll();
}

function render_resource_access_table(array $rows): string
{
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-striped access-table sysmon-data-table" data-page-size="50" data-view="access:all" data-search="#access-search">
            <thead>
            <tr>
                <th><?= te('Rodzaj') ?></th>
                <th><?= te('Zasób') ?></th>
                <th><?= te('Login') ?></th>
                <th><?= te('Hasło') ?></th>
                <th><?= te('Osoba') ?></th>
                <th><?= te('Funkcja') ?></th>
                <th><?= te('Poziom') ?></th>
                <th><?= te('Root') ?></th>
                <th><?= te('Techniczny') ?></th>
                <th><?= te('Aktywny') ?></th>
                <th><?= te('Protokół') ?></th>
                <th><?= te('Rola') ?></th>
                <th><?= te('Utworzono') ?></th>
            </tr>
            </thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr>
                    <td class="text-nowrap"><i class="<?= e($row['_icon'] ?? '') ?> text-primary mr-1"></i><?= e($row['_section'] ?? '') ?></td>
                    <td><?php if (!empty($row['resource_entity']) && user_can('view', (string) $row['resource_entity'], (int) $row['resource_id'])): ?><a href="<?= e(entity_url((string) $row['resource_entity'], (int) $row['resource_id'])) ?>"><?= e($row['resource_name']) ?></a><?php else: ?><?= e($row['resource_name']) ?><?php endif; ?>
                        <?php if (trim(($row['resource_type'] ?? '') . ($row['resource_meta'] ?? '')) !== ''): ?><br><small class="text-muted"><?= e(trim(($row['resource_type'] ?? '') . ' ' . ($row['resource_meta'] ?? ''))) ?></small><?php endif; ?></td>
                    <td><?php if (user_can_row('edit', (string) ($row['_table'] ?? ''), $row)): ?><a href="<?= e(entity_url((string) $row['_table'], (int) $row['id'])) ?>" title="<?= te('Edytuj dostęp') ?>"><code><?= e($row['login']) ?></code></a><?php else: ?><code><?= e($row['login']) ?></code><?php endif; ?></td>
                    <td><?= account_secret_mask((string) ($row['_table'] ?? ''), $row) ?></td>
                    <?php $person = trim(($row['first_name'] ?? '') . ' ' . ($row['last_name'] ?? '')); ?>
                    <td style="min-width: 200px; max-width: 280px"><span class="small" title="<?= e($person) ?>"><?= e(mb_strimwidth($person, 0, 70, '…')) ?></span><?php if (!empty($row['email'])): ?><br><small class="text-muted"><?= e($row['email']) ?></small><?php endif; ?></td>
                    <td><?= badge(job_functions()[(int) ($row['function_id'] ?? 0)] ?? '', 'info') ?></td>
                    <td><?= badge($row['access_level'] ?? 'user', ($row['access_level'] ?? 'user') === 'admin' ? 'danger' : 'secondary') ?></td>
                    <td><?= !empty($row['is_root']) ? badge('root', 'danger') : '' ?></td>
                    <td><?= !empty($row['is_technical']) ? badge(t('techniczny'), 'warning') : '' ?></td>
                    <td><?= (int) $row['active'] === 1 ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary') ?></td>
                    <td><?= e($row['protocol']) ?><?= $row['port'] ? ':' . (int) $row['port'] : '' ?></td>
                    <td><?= e(td($row['role'])) ?></td>
                    <td><?= e($row['creation_date']) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?>
                <tr><td colspan="13" class="text-muted"><?= te('Brak zapisanych dostępów.') ?></td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return ob_get_clean();
}
