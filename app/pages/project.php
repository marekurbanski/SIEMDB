<?php

$id = isset($_GET['id']) ? (int) $_GET['id'] : 0;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    project_handle_post($id, $_POST);
}

$stmt = db()->prepare('SELECT p.*, c.name AS company_name FROM projects p LEFT JOIN companies c ON c.id = p.company_id WHERE p.id = ?');
$stmt->execute([$id]);
$project = $stmt->fetch();

if (!$project) {
    render_layout(t('Projekt'), '<div class="alert alert-danger">' . te('Nie znaleziono projektu.') . '</div>', 'projects');
    return;
}
if (!user_can('view', 'projects', $id)) {
    render_forbidden(t('Projekt'), t('tego projektu'), 'projects');
    return;
}

$appsStmt = db()->prepare('
    SELECT
        sa.notes AS role,
        a.*,
        vm.id AS vm_id,
        vm.name AS vm_name,
        vm.ip_address,
        vm.os_type,
        vm.cpu_count,
        vm.ram_gb AS vm_ram_gb,
        vm.storage_gb,
        v.vlan_tag,
        v.name AS vlan_name,
        h.name AS hypervisor_name,
        h.type AS hypervisor_type,
        h.management_ip AS hypervisor_ip,
        ps.hostname AS physical_hostname,
        ps.vendor AS physical_vendor,
        ps.model AS physical_model,
        ps.rack_unit,
        r.name AS rack_name,
        dc.name AS data_center_name,
        dc.city
    FROM project_links sa
    JOIN applications a ON a.id = sa.entity_id AND sa.entity_type = "applications"
    JOIN virtual_machines vm ON vm.id = a.virtual_machine_id
    LEFT JOIN vlans v ON v.id = vm.vlan_id
    JOIN hypervisors h ON h.id = vm.hypervisor_id
    JOIN physical_servers ps ON ps.id = h.physical_server_id
    LEFT JOIN racks r ON r.id = ps.rack_id
    LEFT JOIN data_centers dc ON dc.id = r.data_center_id
    WHERE sa.project_id = ?
    ORDER BY a.name
');
$appsStmt->execute([$id]);
$apps = $appsStmt->fetchAll();

$directVmsStmt = db()->prepare('
    SELECT
        svm.notes AS role,
        NULL AS assignment_notes,
        vm.id AS vm_id,
        vm.name AS vm_name,
        vm.ip_address,
        vm.os_type,
        vm.cpu_count,
        vm.ram_gb AS vm_ram_gb,
        vm.storage_gb,
        vm.power_state,
        vm.guest_os,
        v.vlan_tag,
        v.name AS vlan_name,
        h.name AS hypervisor_name,
        h.type AS hypervisor_type,
        h.management_ip AS hypervisor_ip,
        ps.hostname AS physical_hostname,
        ps.vendor AS physical_vendor,
        ps.model AS physical_model,
        ps.rack_unit,
        r.name AS rack_name,
        dc.name AS data_center_name,
        dc.city
    FROM project_links svm
    JOIN virtual_machines vm ON vm.id = svm.entity_id AND svm.entity_type = "virtual_machines"
    LEFT JOIN vlans v ON v.id = vm.vlan_id
    JOIN hypervisors h ON h.id = vm.hypervisor_id
    JOIN physical_servers ps ON ps.id = h.physical_server_id
    LEFT JOIN racks r ON r.id = ps.rack_id
    LEFT JOIN data_centers dc ON dc.id = r.data_center_id
    WHERE svm.project_id = ?
    ORDER BY vm.name
');
$directVmsStmt->execute([$id]);
$directVms = $directVmsStmt->fetchAll();

$pathsStmt = db()->prepare('
    SELECT sp.*, nd.name AS device_name, nd.type AS device_type, v.vlan_tag, v.name AS vlan_name
    FROM system_paths sp
    JOIN system_project_map m ON m.business_system_id = sp.business_system_id
    LEFT JOIN network_devices nd ON nd.id = sp.via_device_id
    LEFT JOIN vlans v ON v.id = sp.vlan_id
    WHERE m.project_id = ?
    ORDER BY sp.sequence_no
');
$pathsStmt->execute([$id]);
$paths = $pathsStmt->fetchAll();

$accessStmt = db()->prepare('
    SELECT "Projekt" AS resource_group, bs.name AS resource_name, bsu.login, "project_users" AS acc_table, bsu.id AS acc_id, (bsu.password_secret IS NOT NULL AND bsu.password_secret <> "") AS has_secret, NULL AS scan_seen_at, bsu.first_name, bsu.last_name, bsu.email, bsu.protocol, bsu.port, bsu.role, bsu.access_level, bsu.is_root, bsu.is_technical, bsu.active, bsu.creation_date
    FROM project_users bsu
    JOIN projects bs ON bs.id = bsu.project_id
    WHERE bsu.project_id = ?
    UNION ALL
    SELECT "Aplikacja" AS resource_group, a.name AS resource_name, au.login, "application_users" AS acc_table, au.id AS acc_id, (au.password_secret IS NOT NULL AND au.password_secret <> "") AS has_secret, NULL AS scan_seen_at, au.first_name, au.last_name, au.email, au.protocol, au.port, au.role, au.access_level, au.is_root, au.is_technical, au.active, au.creation_date
    FROM application_users au
    JOIN applications a ON a.id = au.application_id
    JOIN project_links sa ON sa.entity_type = "applications" AND sa.entity_id = a.id
    WHERE sa.project_id = ?
    UNION ALL
    SELECT "VM" AS resource_group, vm.name AS resource_name, vmu.login, "virtual_machine_users" AS acc_table, vmu.id AS acc_id, (vmu.password_secret IS NOT NULL AND vmu.password_secret <> "") AS has_secret, vmu.scan_seen_at, vmu.first_name, vmu.last_name, vmu.email, vmu.protocol, vmu.port, vmu.role, vmu.access_level, vmu.is_root, vmu.is_technical, vmu.active, vmu.creation_date
    FROM virtual_machine_users vmu
    JOIN virtual_machines vm ON vm.id = vmu.virtual_machine_id
    WHERE vm.id IN (
        SELECT a.virtual_machine_id
        FROM project_links sa
        JOIN applications a ON a.id = sa.entity_id AND sa.entity_type = "applications"
        WHERE sa.project_id = ?
        UNION
        SELECT svm.entity_id
        FROM project_links svm
        WHERE svm.entity_type = "virtual_machines" AND svm.project_id = ?
    )
    ORDER BY resource_group, resource_name, last_name, first_name, login
');
$accessStmt->execute([$id, $id, $id, $id]);
$accesses = $accessStmt->fetchAll();

$portsStmt = db()->prepare('
    SELECT dp.*, vm.name AS vm_name
    FROM discovered_ports dp
    LEFT JOIN virtual_machines vm ON vm.id = dp.virtual_machine_id
    WHERE dp.virtual_machine_id IN (
        SELECT a.virtual_machine_id
        FROM project_links sa
        JOIN applications a ON a.id = sa.entity_id AND sa.entity_type = "applications"
        WHERE sa.project_id = ?
        UNION
        SELECT svm.entity_id
        FROM project_links svm
        WHERE svm.entity_type = "virtual_machines" AND svm.project_id = ?
    )
    ORDER BY dp.ip_address, dp.port
');
$portsStmt->execute([$id, $id]);
$ports = $portsStmt->fetchAll();

$netStmt = db()->prepare('
    SELECT DISTINCT n.*, v.vlan_tag
    FROM networks n
    LEFT JOIN vlans v ON v.id = n.vlan_id
    JOIN virtual_machine_networks vmn ON vmn.network_id = n.id
    WHERE vmn.virtual_machine_id IN (
        SELECT a.virtual_machine_id
        FROM project_links sa
        JOIN applications a ON a.id = sa.entity_id AND sa.entity_type = "applications"
        WHERE sa.project_id = ?
        UNION
        SELECT svm.entity_id
        FROM project_links svm
        WHERE svm.entity_type = "virtual_machines" AND svm.project_id = ?
    )
    ORDER BY n.name
');
$netStmt->execute([$id, $id]);
$networks = $netStmt->fetchAll();

// Serwery, wirtualizatory, urządzenia, sieci... przypięte do projektu (bez VM i aplikacji - te są niżej osobno).
$linkedStmt = db()->prepare('SELECT * FROM project_links WHERE project_id = ? AND entity_type NOT IN ("virtual_machines", "applications", "documents") ORDER BY FIELD(entity_type, "network_devices", "physical_servers", "hypervisors") = 0, FIELD(entity_type, "network_devices", "physical_servers", "hypervisors"), entity_id');
$linkedStmt->execute([$id]);
$linkedInfra = array_values(array_filter($linkedStmt->fetchAll(), fn ($link) => user_can('view', (string) $link['entity_type'], (int) $link['entity_id'])));
$apps = array_values(array_filter($apps, fn ($app) => user_can('view', 'applications', (int) $app['id'])));
$directVms = array_values(array_filter($directVms, fn ($vm) => user_can('view', 'virtual_machines', (int) $vm['vm_id'])));
$hardware = array_values(array_filter($linkedInfra, fn ($link) => in_array($link['entity_type'], ['network_devices', 'physical_servers', 'hypervisors'], true)));

$diagramNodes = [];
$diagramEdges = [];
$perRow = count($directVms) + count($apps) > 24 ? 8 : 4;      // duże projekty: szersza siatka zamiast bardzo wysokiego schematu
$diagramNodes['entry'] = ['title' => t('Użytkownik / VPN'), 'subtitle' => t('wejście do projektu'), 'x' => 35, 'y' => 75, 'w' => 155, 'h' => 54, 'kind' => 'user'];
$lastNode = 'entry';
foreach ($paths as $idx => $path) {
    $key = 'hop_' . $idx;
    $diagramNodes[$key] = [
        'title' => $path['to_label'],
        'subtitle' => trim(($path['protocol'] ?: '') . ($path['port'] ? ':' . $path['port'] : '') . ($path['vlan_tag'] ? ' VLAN ' . $path['vlan_tag'] : '')),
        'x' => 235 + ($idx % 4) * 235,
        'y' => 45 + intdiv($idx, 4) * 115,
        'w' => 170,
        'h' => 58,
        'kind' => $path['device_name'] ? 'device' : 'service',
        'ref' => !empty($path['via_device_id']) && $path['device_name'] === $path['to_label'] ? ['network_devices', (int) $path['via_device_id']] : null,
    ];
    $diagramEdges[] = [$lastNode, $key, 'route'];
    $lastNode = $key;
}
$hardwareBaseY = 185 + intdiv(max(0, count($paths) - 1), 4) * 115;
foreach ($hardware as $idx => $link) {
    $key = 'hw_' . $idx;
    $diagramNodes[$key] = [
        'title' => entity_display_name((string) $link['entity_type'], (int) $link['entity_id']),
        'subtitle' => (string) ($link['notes'] ?: sysmon_all_types()[$link['entity_type']][1]),
        'x' => 235 + ($idx % $perRow) * 235,
        'y' => $hardwareBaseY + intdiv($idx, $perRow) * 112,
        'w' => 170,
        'h' => 58,
        'kind' => 'device',
        'ref' => [(string) $link['entity_type'], (int) $link['entity_id']],
    ];
    $diagramEdges[] = [$lastNode, $key, 'route'];
}
$appBaseY = $hardwareBaseY + ($hardware ? 125 + intdiv(count($hardware) - 1, $perRow) * 112 : 0);
foreach ($apps as $idx => $app) {
    $key = 'app_' . $idx;
    $diagramNodes[$key] = [
        'title' => $app['name'],
        'subtitle' => $app['vm_name'] . ' ' . $app['ip_address'],
        'x' => 235 + ($idx % $perRow) * 235,
        'y' => $appBaseY + intdiv($idx, $perRow) * 112,
        'w' => 170,
        'h' => 58,
        'kind' => 'app',
        'ref' => ['applications', (int) $app['id']],
    ];
    $diagramEdges[] = [$lastNode, $key, 'app'];
}
$directVmBaseY = $appBaseY + ($apps ? 125 + intdiv(count($apps) - 1, $perRow) * 112 : 0);
foreach ($directVms as $idx => $vm) {
    $key = 'vm_' . $idx;
    $diagramNodes[$key] = [
        'title' => $vm['vm_name'],
        'subtitle' => trim(($vm['role'] ?: 'VM') . ' ' . ($vm['ip_address'] ?: '')),
        'x' => 235 + ($idx % $perRow) * 235,
        'y' => $directVmBaseY + intdiv($idx, $perRow) * 112,
        'w' => 170,
        'h' => 58,
        'kind' => 'vm',
        'ref' => ['virtual_machines', (int) $vm['vm_id']],
    ];
    $diagramEdges[] = [$lastNode, $key, 'vm'];
}
$diagramHeight = max(320, $directVmBaseY + 130 + intdiv(max(0, count($directVms) - 1), $perRow) * 112);
$diagramStyle = ['node' => [], 'edge' => ['route' => ['#007bff', false], 'app' => ['#28a745', true], 'vm' => ['#17a2b8', false]], 'legend' => ['user' => t('Wejście (użytkownik / VPN)'), 'device' => t('Urządzenie / serwer'), 'service' => t('Hop / usługa'), 'app' => t('Aplikacja'), 'vm' => t('Maszyna VM')]];
foreach (['user' => 'VPN', 'device' => 'NET', 'service' => 'SVC', 'app' => 'APP', 'vm' => 'VM'] as $diagramKind => $diagramShort) {
    $diagramStyle['node'][$diagramKind] = [system_node_color($diagramKind), system_node_fill($diagramKind), $diagramShort];
}

ob_start();
?>
<div class="row">
    <div class="col-xl-3 col-lg-4">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Projekt') ?></h3></div>
            <div class="card-body">
                <dl>
                    <dt><?= te('Nazwa') ?></dt><dd><?= entity_link('projects', (int) $id, $project['name']) ?></dd>
                    <dt><?= te('Remedy ID') ?></dt><dd><?= e($project['remedy_id'] ?: '–') ?></dd>
                    <dt><?= te('Firma') ?></dt><dd><?= e($project['company_name']) ?></dd>
                    <dt><?= te('Właściciel') ?></dt><dd><?= e($project['owner']) ?></dd>
                    <dt><?= te('Krytyczność') ?></dt><dd><?= criticality_badge($project['criticality']) ?: '–' ?></dd>
                    <dt><?= te('Opis') ?></dt><dd><?= nl2br(e($project['description'])) ?></dd>
                </dl>
            </div>
        </div>
    </div>
    <div class="col-xl-9 col-lg-8">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Schemat projektu') ?></h3></div>
            <div class="card-body topology-wrap system-topology">
                <?= render_diagram('system-diagram', $diagramNodes, $diagramEdges, $diagramStyle, t('Schemat projektu') . ' ' . $project['name'], min(680, max(440, (int) ($diagramHeight * 0.9)))) ?>
            </div>
        </div>
    </div>
</div>

<div class="row">
    <div class="col-lg-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Ścieżka dostępu / hopy') ?></h3></div>
            <div class="card-body">
                <?php foreach ($paths as $path): ?>
                    <div class="path-step">
                        <strong>#<?= (int) $path['sequence_no'] ?> <?= e($path['from_label']) ?> → <?= e($path['to_label']) ?></strong>
                        <div class="text-muted">
                            <?= e($path['protocol']) ?><?= $path['port'] ? ':' . (int) $path['port'] : '' ?>
                            <?php if ($path['device_name']): ?> <?= te('przez') ?> <?= e($path['device_type']) ?> <?= e($path['device_name']) ?><?php endif; ?>
                            <?php if ($path['vlan_tag']): ?> · VLAN <?= (int) $path['vlan_tag'] ?> <?= e($path['vlan_name']) ?><?php endif; ?>
                        </div>
                        <?php if ($path['notes']): ?><div><?= e($path['notes']) ?></div><?php endif; ?>
                    </div>
                <?php endforeach; ?>
                <?php if (!$paths): ?><div class="text-muted"><?= te('Brak zdefiniowanej ścieżki.') ?></div><?php endif; ?>
            </div>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Sieci używane przez projekt') ?></h3></div>
            <div class="card-body network-grid compact">
                <?php foreach ($networks as $network): ?>
                    <div class="map-node network-node">
                        <strong><?= e($network['name']) ?></strong>
                        <span><?= e($network['cidr']) ?> · <?= e($network['gateway']) ?></span>
                        <small><?= $network['vlan_tag'] ? 'VLAN ' . (int) $network['vlan_tag'] . ' · ' : '' ?><?= zone_badge((int) $network['zone_id']) ?></small>
                    </div>
                <?php endforeach; ?>
                <?php if (!$networks): ?><div class="text-muted"><?= te('Brak sieci powiązanych z VM tego projektu.') ?></div><?php endif; ?>
            </div>
        </div>
    </div>
</div>

<?php $infraTypes = sysmon_all_types(); ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-link mr-1"></i><?= te('Przypisana infrastruktura (wirtualizatory, sieci, VLANy, urządzenia)') ?></h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Rola / uwagi') ?></th></tr></thead>
            <tbody>
            <?php foreach ($linkedInfra as $link): ?>
                <tr><td><?= entity_link($link['entity_type'], (int) $link['entity_id'], null, 'tab-projects') ?></td><td><?= e($infraTypes[$link['entity_type']][1] ?? $link['entity_type']) ?></td><td><?= e($link['notes']) ?></td></tr>
            <?php endforeach; ?>
            <?php if (!$linkedInfra): ?><tr><td colspan="3" class="text-muted"><?= te('Brak. Elementy dopisuje się na karcie projektu albo w zakładce „Projekty” dowolnego elementu.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Aplikacje, VM i infrastruktura') ?></h3></div>
    <div class="card-body">
        <?php foreach ($apps as $app): ?>
            <div class="dependency-hop mb-4">
                <h5><i class="fas fa-cube text-primary mr-1"></i><?= e($app['name']) ?> <?= badge($app['type'], 'info') ?> <?= $app['role'] ? badge($app['role'], 'secondary') : '' ?></h5>
                <div class="row">
                    <div class="col-md-3"><?= th('<strong>Usługa</strong><br>Port:') ?> <?= e((string) $app['port']) ?><?= th('<br>Wersja:') ?> <?= e($app['version']) ?><?= th('<br>Konfig:') ?> <?= e($app['config_path']) ?></div>
                    <div class="col-md-3"><?= th('<strong>Maszyna VM</strong><br>') ?><?= e($app['vm_name']) ?> (<?= e($app['ip_address']) ?>)<br><?= e($app['os_type']) ?>, <?= (int) $app['cpu_count'] ?> <?= te('vCPU,') ?> <?= (int) $app['vm_ram_gb'] ?> GB RAM<br>VLAN <?= e((string) $app['vlan_tag']) ?> <?= e($app['vlan_name']) ?></div>
                    <div class="col-md-3"><?= th('<strong>Wirtualizator</strong><br>') ?><?= e($app['hypervisor_name']) ?><br><?= e($app['hypervisor_type']) ?> · <?= e($app['hypervisor_ip']) ?></div>
                    <div class="col-md-3"><?= th('<strong>Fizycznie</strong><br>') ?><?= e($app['physical_hostname']) ?><br><?= e($app['physical_vendor']) ?> <?= e($app['physical_model']) ?><br><?= e($app['data_center_name']) ?> / <?= e($app['rack_name']) ?> / <?= e($app['rack_unit']) ?></div>
                </div>
            </div>
        <?php endforeach; ?>
        <?php if (!$apps): ?><div class="text-muted"><?= te('Brak przypisanych aplikacji.') ?></div><?php endif; ?>

        <?php if ($directVms): ?>
            <h5 class="mt-4 mb-3"><i class="fas fa-desktop text-success mr-1"></i><?= te('VM przypisane bezpośrednio do projektu') ?></h5>
            <?php foreach ($directVms as $vm): ?>
                <div class="dependency-hop mb-4">
                    <h5>
                        <a href="index.php?page=entity&type=virtual_machines&action=edit&id=<?= (int) $vm['vm_id'] ?>"><?= e($vm['vm_name']) ?></a>
                        <?= $vm['role'] ? badge(td($vm['role']), 'secondary') : '' ?>
                        <?= $vm['power_state'] ? badge($vm['power_state'], strtolower((string) $vm['power_state']) === 'poweredon' ? 'success' : 'secondary') : '' ?>
                    </h5>
                    <div class="row">
                        <div class="col-md-3"><?= th('<strong>Maszyna VM</strong><br>') ?><?= e($vm['ip_address']) ?><br><?= e($vm['guest_os'] ?: $vm['os_type']) ?><br><?= (int) $vm['cpu_count'] ?> <?= te('vCPU,') ?> <?= (int) $vm['vm_ram_gb'] ?> GB RAM, <?= (int) $vm['storage_gb'] ?> GB</div>
                        <div class="col-md-3"><?= th('<strong>Sieć</strong><br>VLAN') ?> <?= e((string) $vm['vlan_tag']) ?><br><?= e($vm['vlan_name']) ?></div>
                        <div class="col-md-3"><?= th('<strong>Wirtualizator</strong><br>') ?><?= e($vm['hypervisor_name']) ?><br><?= e($vm['hypervisor_type']) ?> · <?= e($vm['hypervisor_ip']) ?></div>
                        <div class="col-md-3"><?= th('<strong>Fizycznie</strong><br>') ?><?= e($vm['physical_hostname']) ?><br><?= e($vm['physical_vendor']) ?> <?= e($vm['physical_model']) ?><br><?= e($vm['data_center_name']) ?> / <?= e($vm['rack_name']) ?> / <?= e($vm['rack_unit']) ?></div>
                    </div>
                    <?php if ($vm['assignment_notes']): ?><div class="text-muted mt-2"><?= e($vm['assignment_notes']) ?></div><?php endif; ?>
                </div>
            <?php endforeach; ?>
        <?php endif; ?>
    </div>
</div>

<div class="row">
    <div class="col-lg-7">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Użytkownicy i dostępy w tym projekcie') ?></h3></div>
            <div class="card-body p-0 table-responsive">
                <table class="table table-sm table-hover">
                    <thead><tr><th><?= te('Komponent') ?></th><th><?= te('Osoba') ?></th><th><?= te('Protokół') ?></th><th><?= te('Login') ?></th><th><?= te('Hasło') ?></th><th><?= te('Poziom') ?></th><th><?= te('Znaczniki') ?></th><th><?= te('Rola') ?></th><th><?= te('Aktywny') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($accesses as $access): ?>
                        <tr>
                            <td><?= e($access['resource_name']) ?><br><small><?= e($access['resource_group']) ?></small></td>
                            <td><?= e(trim(($access['first_name'] ?? '') . ' ' . ($access['last_name'] ?? ''))) ?><br><small><?= e($access['email']) ?></small></td>
                            <td><?= e($access['protocol']) ?><?= $access['port'] ? ':' . (int) $access['port'] : '' ?></td>
                            <td><code><?= e($access['login']) ?></code></td>
                            <td><?= empty($access['has_secret']) && !empty($access['scan_seen_at']) ? account_secret_mask('', ['scan_seen_at' => $access['scan_seen_at']]) : secret_mask(!empty($access['has_secret']), 'index.php?page=secret&kind=account&table=' . rawurlencode((string) $access['acc_table']) . '&id=' . (int) $access['acc_id'], user_can('secrets', (string) $access['acc_table'], (int) $access['acc_id'])) ?></td>
                            <td><?= badge($access['access_level'] ?? 'user', ($access['access_level'] ?? 'user') === 'admin' ? 'danger' : 'secondary') ?></td>
                            <td><?= !empty($access['is_root']) ? badge('root', 'danger') : '' ?> <?= !empty($access['is_technical']) ? badge(t('techniczny'), 'warning') : '' ?></td>
                            <td><?= e(td($access['role'])) ?></td>
                            <td><?= (int) $access['active'] === 1 ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary') ?></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$accesses): ?><tr><td colspan="9" class="text-muted"><?= te('Brak przypisanych dostępów.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <div class="col-lg-5">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Otwarte porty') ?></h3></div>
            <div class="card-body p-0 table-responsive">
                <table class="table table-sm table-striped">
                    <thead><tr><th>VM</th><th>IP</th><th><?= te('Port') ?></th><th><?= te('Usługa') ?></th><th><?= te('Źródło') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($ports as $port): ?>
                        <tr><td><?= e($port['vm_name']) ?></td><td><?= e($port['ip_address']) ?></td><td><?= e($port['protocol']) ?>/<?= (int) $port['port'] ?></td><td><?= e($port['service_name']) ?></td><td><?= e($port['source']) ?></td></tr>
                    <?php endforeach; ?>
                    <?php if (!$ports): ?><tr><td colspan="5" class="text-muted"><?= te('Brak wykrytych portów.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
<?php
render_layout(t('Mapa projektu') . ': ' . $project['name'], ob_get_clean(), 'projects');


function system_node_center(array $node): array
{
    return [$node['x'] + (int) ($node['w'] / 2), $node['y'] + (int) ($node['h'] / 2)];
}

function system_short(?string $value, int $limit): string
{
    $value = (string) $value;
    return strlen($value) > $limit ? substr($value, 0, max(0, $limit - 3)) . '...' : $value;
}

function render_system_svg_node(array $node): string
{
    $icon = ['user' => 'VPN', 'device' => 'NET', 'service' => 'SVC', 'app' => 'APP', 'vm' => 'VM'][$node['kind']] ?? 'N';
    ob_start();
    ?>
    <g class="topology-node node-<?= e($node['kind']) ?>">
        <rect x="<?= (int) $node['x'] ?>" y="<?= (int) $node['y'] ?>" width="<?= (int) $node['w'] ?>" height="<?= (int) $node['h'] ?>" rx="6" fill="#ffffff" stroke="<?= e(system_node_color($node['kind'])) ?>" stroke-width="1.5"></rect>
        <circle cx="<?= (int) $node['x'] + 20 ?>" cy="<?= (int) $node['y'] + 28 ?>" r="14" fill="<?= e(system_node_fill($node['kind'])) ?>" stroke="<?= e(system_node_color($node['kind'])) ?>"></circle>
        <text class="node-icon" x="<?= (int) $node['x'] + 20 ?>" y="<?= (int) $node['y'] + 32 ?>" text-anchor="middle" fill="#343a40" font-size="8" font-weight="800"><?= e($icon) ?></text>
        <text class="node-title" x="<?= (int) $node['x'] + 42 ?>" y="<?= (int) $node['y'] + 22 ?>" fill="#212529" font-size="12" font-weight="700"><?= e(system_short($node['title'], 24)) ?></text>
        <text class="node-subtitle" x="<?= (int) $node['x'] + 42 ?>" y="<?= (int) $node['y'] + 40 ?>" fill="#6c757d" font-size="10"><?= e(system_short($node['subtitle'], 25)) ?></text>
    </g>
    <?php
    return ob_get_clean();
}


function system_edge_color(string $kind): string
{
    return ['route' => '#007bff', 'app' => '#28a745', 'vm' => '#17a2b8'][$kind] ?? '#6c757d';
}

function system_node_color(string $kind): string
{
    return ['user' => '#6610f2', 'device' => '#fd7e14', 'service' => '#20c997', 'app' => '#28a745', 'vm' => '#17a2b8'][$kind] ?? '#ced4da';
}

function system_node_fill(string $kind): string
{
    return ['user' => '#e0cffc', 'device' => '#fff3cd', 'service' => '#d2f4ea', 'app' => '#d4edda', 'vm' => '#d1ecf1'][$kind] ?? '#e9ecef';
}
