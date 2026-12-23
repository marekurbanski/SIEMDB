<?php

$metrics = [
    [t('Firmy'), 'companies', 'fas fa-building', 'info'],
    [t('Serwerownie'), 'data_centers', 'fas fa-map-marker-alt', 'success'],
    [t('Serwery fizyczne'), 'physical_servers', 'fas fa-microchip', 'warning'],
    [t('Maszyny VM'), 'virtual_machines', 'fas fa-desktop', 'primary'],
    [t('Aplikacje'), 'applications', 'fas fa-cubes', 'secondary'],
    [t('Projekty'), 'projects', 'fas fa-folder-open', 'danger'],
];

$projects = db()->query('SELECT p.*, c.name AS company_name FROM projects p LEFT JOIN companies c ON c.id = p.company_id ORDER BY p.name')->fetchAll();
// Użytkownik ograniczony widzi na pulpicie tylko swoje projekty i liczniki ze swojego zakresu.
$projects = array_values(array_filter($projects, fn ($project) => user_can('view', 'projects', (int) $project['id'])));
$projects = scope_filter_rows('projects', $projects);
$restrictedUser = user_is_restricted() || scope_filter_active();      // liczniki tylko z zakresu użytkownika / filtra globalnego

$tlsInfo = user_is_admin_role() && request_is_https() && setting_get('https_source') === 'upload' ? tls_current() : null;

ob_start();
?>
<?php if ($tlsInfo && $tlsInfo['days'] <= TLS_RENEW_DAYS): ?><div class="alert alert-warning"><?= te('Certyfikat HTTPS portalu jest ważny do {date}.', ['date' => date('Y-m-d', $tlsInfo['to'])]) ?> <a href="index.php?page=https"><?= te('Wgraj nowy') ?></a></div><?php endif; ?>
<?= render_home_geo_map() ?>
<?= render_compliance_dashboard_card() ?>
<?= render_licenses_dashboard_card() ?>
<div class="row">
    <?php foreach ($metrics as [$label, $table, $icon, $color]): ?>
        <?php
        if ($restrictedUser) {
            $count = count(array_filter(db()->query("SELECT id FROM {$table}")->fetchAll(PDO::FETCH_COLUMN), fn ($rowId) => user_can('view', $table, (int) $rowId) && scope_filter_allows($table, (int) $rowId)));
        } else {
            $count = (int) db()->query("SELECT COUNT(*) FROM {$table}")->fetchColumn();
        }
        ?>
        <div class="col-lg-2 col-md-4 col-sm-6">
            <div class="small-box bg-<?= e($color) ?> mini-metric">
                <div class="inner">
                    <h3><?= $count ?></h3>
                    <p><?= e($label) ?></p>
                </div>
                <div class="icon"><i class="<?= e($icon) ?>"></i></div>
                <a href="index.php?page=entity&type=<?= e($table) ?>" class="small-box-footer"><?= te('Otwórz') ?> <i class="fas fa-arrow-circle-right"></i></a>
            </div>
        </div>
    <?php endforeach; ?>
</div>

<div class="card">
    <div class="card-header">
        <h3 class="card-title"><?= te('Projekty') ?></h3>
        <div class="card-tools">
            <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=projects&action=new">
                <i class="fas fa-plus mr-1"></i><?= te('Dodaj projekt') ?>

            </a>
        </div>
    </div>
    <div class="card-body p-0 table-responsive">
        <table class="table table-hover">
            <thead>
            <tr>
                <th><?= te('Nazwa') ?></th>
                <th><?= te('Firma') ?></th>
                <th><?= te('Właściciel') ?></th>
                <th><?= te('Krytyczność') ?></th>
                <th class="text-right"><?= te('Mapa') ?></th>
            </tr>
            </thead>
            <tbody>
            <?php foreach ($projects as $project): ?>
                <tr>
                    <td><?= entity_link('projects', (int) $project['id'], $project['name']) ?></td>
                    <td><?= e($project['company_name']) ?></td>
                    <td><?= e($project['owner']) ?></td>
                    <td><?= criticality_badge($project['criticality']) ?></td>
                    <td class="text-right">
                        <a class="btn btn-sm btn-info" href="index.php?page=project&id=<?= (int) $project['id'] ?>">
                            <i class="fas fa-project-diagram mr-1"></i><?= te('Pokaż') ?>

                        </a>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout(t('Dashboard'), ob_get_clean(), 'dashboard');

