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

$byPerson = [];
foreach ($sections as $section) {
    foreach ($section['rows'] as $row) {
        $person = trim(($row['first_name'] ?? '') . ' ' . ($row['last_name'] ?? ''));
        if ($person === '') {
            $person = $row['login'];
        }
        $byPerson[$person][] = $row;
    }
}
ksort($byPerson);

ob_start();
?>
<div class="row">
    <?php foreach ($sections as $section): ?>
        <div class="col-lg-4 col-md-6">
            <div class="small-box bg-light access-summary-box">
                <div class="inner">
                    <h3><?= count($section['rows']) ?></h3>
                    <p><?= e($section['title']) ?></p>
                </div>
                <div class="icon"><i class="<?= e($section['icon']) ?>"></i></div>
                <a href="#access-<?= e($section['entity']) ?>" class="small-box-footer"><?= te('Pokaż') ?> <i class="fas fa-arrow-circle-right"></i></a>
            </div>
        </div>
    <?php endforeach; ?>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Lista dostępów według zasobu') ?></h3></div>
    <div class="card-body">
        <?php foreach ($sections as $section): ?>
            <div class="access-section" id="access-<?= e($section['entity']) ?>">
                <div class="d-flex justify-content-between align-items-center mb-2">
                    <h5 class="mb-0"><i class="<?= e($section['icon']) ?> text-primary mr-1"></i><?= e($section['title']) ?></h5>
                    <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=<?= e($section['entity']) ?>&action=new"><i class="fas fa-plus mr-1"></i><?= te('Dodaj') ?></a>
                </div>
                <?= render_resource_access_table($section['rows']) ?>
            </div>
        <?php endforeach; ?>
    </div>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Lista dostępów według osoby / konta') ?></h3></div>
    <div class="card-body">
        <?php foreach ($byPerson as $person => $rows): ?>
            <h5 class="mt-2"><i class="fas fa-user-lock text-primary mr-1"></i><?= e($person) ?></h5>
            <?= render_resource_access_table($rows) ?>
        <?php endforeach; ?>
        <?php if (!$byPerson): ?><div class="text-muted"><?= te('Brak zapisanych dostępów.') ?></div><?php endif; ?>
    </div>
</div>
<?php
render_layout(t('Dostępy zasobów'), ob_get_clean(), 'access_matrix');

function network_device_access_rows(string $group): array
{
    $types = $group === 'switch' ? "'switch'" : "'router','firewall'";
    return db()->query("SELECT ndu.*, nd.name AS resource_name, nd.type AS resource_type, nd.management_ip AS resource_meta, 'Router/switch' AS resource_group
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

    return db()->query("SELECT au.*, r.{$safeLabel} AS resource_name, '{$group}' AS resource_type, '' AS resource_meta, '{$group}' AS resource_group
        FROM {$safeAccess} au
        JOIN {$safeResource} r ON r.id = au.{$safeResourceColumn}
        ORDER BY r.{$safeLabel}, au.last_name, au.first_name, au.login")->fetchAll();
}

function render_resource_access_table(array $rows): string
{
    ob_start();
    ?>
    <div class="table-responsive mb-4">
        <table class="table table-sm table-striped access-table sysmon-data-table" data-page-size="10">
            <thead>
            <tr>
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
                    <td><?= e($row['resource_name']) ?><br><small class="text-muted"><?= e(trim(($row['resource_type'] ?? '') . ' ' . ($row['resource_meta'] ?? ''))) ?></small></td>
                    <td><code><?= e($row['login']) ?></code></td>
                    <td><?= account_secret_mask((string) ($row['_table'] ?? ''), $row) ?></td>
                    <td><?= e(trim(($row['first_name'] ?? '') . ' ' . ($row['last_name'] ?? ''))) ?><br><small class="text-muted"><?= e($row['email']) ?></small></td>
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
                <tr><td colspan="12" class="text-muted"><?= te('Brak dostępów w tej kategorii.') ?></td></tr>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return ob_get_clean();
}
