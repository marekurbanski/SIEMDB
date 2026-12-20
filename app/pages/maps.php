<?php

if (permission_block_restricted(t('Mapy'), 'maps')) {
    return;
}

$selectedProjectId = isset($_GET['project_id']) ? (int) $_GET['project_id'] : 0;
$selectedProject = null;

$dataCenters = db()->query('
    SELECT dc.*, c.name AS company_name
    FROM data_centers dc
    JOIN companies c ON c.id = dc.company_id
    ORDER BY dc.city, dc.name
')->fetchAll();
$devices = db()->query('
    SELECT nd.*, r.name AS rack_name, dc.id AS data_center_id, dc.name AS data_center_name, dc.city
    FROM network_devices nd
    LEFT JOIN racks r ON r.id = nd.rack_id
    LEFT JOIN data_centers dc ON dc.id = r.data_center_id
    ORDER BY dc.city, nd.type DESC, nd.name
')->fetchAll();
$servers = db()->query('
    SELECT ps.*, r.name AS rack_name, dc.id AS data_center_id, dc.name AS data_center_name, dc.city
    FROM physical_servers ps
    LEFT JOIN racks r ON r.id = ps.rack_id
    LEFT JOIN data_centers dc ON dc.id = r.data_center_id
    ORDER BY dc.city, ps.hostname
')->fetchAll();
$vms = db()->query('
    SELECT vm.*, h.physical_server_id, ps.hostname AS physical_hostname, dc.id AS data_center_id, n.name AS network_name
    FROM virtual_machines vm
    JOIN hypervisors h ON h.id = vm.hypervisor_id
    JOIN physical_servers ps ON ps.id = h.physical_server_id
    LEFT JOIN racks r ON r.id = ps.rack_id
    LEFT JOIN data_centers dc ON dc.id = r.data_center_id
    LEFT JOIN virtual_machine_networks vmn ON vmn.virtual_machine_id = vm.id
    LEFT JOIN networks n ON n.id = vmn.network_id
    ORDER BY dc.city, vm.name
')->fetchAll();
$networks = db()->query('
    SELECT n.*, dc.city, v.vlan_tag
    FROM networks n
    LEFT JOIN data_centers dc ON dc.id = n.data_center_id
    LEFT JOIN vlans v ON v.id = n.vlan_id
    LEFT JOIN network_zones z ON z.id = n.zone_id
    ORDER BY n.zone_id IS NULL, z.sort_order, z.name, dc.city, n.name
')->fetchAll();
$links = db()->query('SELECT * FROM network_links ORDER BY name')->fetchAll();
$serverLinks = db()->query('SELECT * FROM physical_server_networks')->fetchAll();
$projects = db()->query('SELECT id, name, criticality FROM projects ORDER BY name')->fetchAll();
foreach ($projects as $projectOption) {
    if ((int) $projectOption['id'] === $selectedProjectId) {
        $selectedProject = $projectOption;
        break;
    }
}
if (!$selectedProject) {
    $selectedProjectId = 0;
}

// Filtr globalny z górnego paska (firma / projekt / tagi).
if (scope_filter_active()) {
    $dataCenters = scope_filter_rows('data_centers', $dataCenters);
    $devices = scope_filter_rows('network_devices', $devices);
    $servers = scope_filter_rows('physical_servers', $servers);
    $vms = scope_filter_rows('virtual_machines', $vms);
    $networks = scope_filter_rows('networks', $networks);
    $projects = scope_filter_rows('projects', $projects);
    $scopeDevices = array_fill_keys(array_map(fn ($device) => (int) $device['id'], $devices), true);
    $scopeServers = array_fill_keys(array_map(fn ($server) => (int) $server['id'], $servers), true);
    $links = array_values(array_filter($links, fn ($link) => isset($scopeDevices[(int) $link['from_device_id']]) && isset($scopeDevices[(int) $link['to_device_id']])));
    $serverLinks = array_values(array_filter($serverLinks, fn ($link) => isset($scopeServers[(int) $link['physical_server_id']])));
}

$scope = $selectedProjectId ? map_project_scope($selectedProjectId) : null;
if ($scope) {
    $vms = array_values(array_filter($vms, fn ($vm) => in_array((int) $vm['id'], $scope['vm_ids'], true)));
    $servers = array_values(array_filter($servers, fn ($server) => in_array((int) $server['id'], $scope['server_ids'], true)));
    $devices = array_values(array_filter($devices, fn ($device) => in_array((int) $device['id'], $scope['device_ids'], true)));
    $networks = array_values(array_filter($networks, fn ($network) => in_array((int) $network['id'], $scope['network_ids'], true)));
    $links = array_values(array_filter($links, fn ($link) => in_array((int) $link['from_device_id'], $scope['device_ids'], true) && in_array((int) $link['to_device_id'], $scope['device_ids'], true)));
    $serverLinks = array_values(array_filter($serverLinks, fn ($link) => in_array((int) $link['physical_server_id'], $scope['server_ids'], true) && (!$link['switch_device_id'] || in_array((int) $link['switch_device_id'], $scope['device_ids'], true))));
    $dcIds = array_values(array_unique(array_filter(array_merge(
        array_map(fn ($vm) => (int) ($vm['data_center_id'] ?? 0), $vms),
        array_map(fn ($server) => (int) ($server['data_center_id'] ?? 0), $servers),
        array_map(fn ($device) => (int) ($device['data_center_id'] ?? 0), $devices),
        array_map(fn ($network) => (int) ($network['data_center_id'] ?? 0), $networks)
    ))));
    $dataCenters = array_values(array_filter($dataCenters, fn ($dc) => in_array((int) $dc['id'], $dcIds, true)));
}

// Podział na strefy sieciowe zamiast serwerowni: te same ramki, inny klucz.
$groupByZone = ($_GET['group'] ?? '') === 'zone';
if ($groupByZone) {
    foreach ([['network_devices', &$devices], ['physical_servers', &$servers], ['virtual_machines', &$vms]] as [$groupType, &$groupRows]) {
        foreach ($groupRows as &$groupRow) {
            $rowZones = array_keys(zones_of($groupType, (int) $groupRow['id']));
            $groupRow['data_center_id'] = count($rowZones) > 1 ? -1 : ($rowZones[0] ?? 0);
        }
        unset($groupRow);
    }
    unset($groupRows);
    $usedZones = array_fill_keys(array_map(fn ($row) => (int) $row['data_center_id'], array_merge($devices, $servers, $vms)), true);
    $dataCenters = [];
    foreach (zones_all() + [-1 => ['name' => t('Kilka stref')]] as $zoneId => $zone) {
        if (isset($usedZones[$zoneId])) {
            $dataCenters[] = ['id' => $zoneId, 'city' => $zone['name'], 'name' => ''];
        }
    }
}
$hasUnassignedResources = false;
foreach (array_merge($devices, $servers, $vms) as $resource) {
    if (empty($resource['data_center_id'])) {
        $hasUnassignedResources = true;
        break;
    }
}
if ($hasUnassignedResources) {
    $dataCenters[] = [
        'id' => 0,
        'company_id' => null,
        'company_name' => '',
        'name' => $groupByZone ? '' : t('Nieprzypisane zasoby'),
        'city' => $groupByZone ? t('Bez strefy') : t('Bez lokalizacji'),
        'address' => '',
        'notes' => '',
    ];
}

$byDc = function (array $rows, int $dcId): array {
    return array_values(array_filter($rows, fn ($row) => (int) ($row['data_center_id'] ?? 0) === $dcId));
};

// Ramka: nagłówek, potem urządzenia, serwery i maszyny po trzy w wierszu. Wysokość zależy od liczby elementów.
$nodes = [];
$edges = [];
$dcPos = [];
$dcHeights = [];
$dcWidth = 500;
$columnY = [80, 80];
foreach ($dataCenters as $dc) {
    $dcId = (int) $dc['id'];
    $lines = 0;
    foreach ([$devices, $servers, $vms] as $group) {
        $lines += (int) ceil(count($byDc($group, $dcId)) / 3);
    }
    $column = $columnY[0] <= $columnY[1] ? 0 : 1;
    $dcPos[$dcId] = [260 + $column * 560, $columnY[$column]];
    $dcHeights[$dcId] = max(130, 90 + $lines * 62 + 30);
    $columnY[$column] += $dcHeights[$dcId] + 60;
}

add_node($nodes, 'vpn', 'VPN / Internet', 'users', 45, 230, 'cloud');
add_node($nodes, 'wan', 'WAN MPLS', '172.16.0.0/24', 610, 25, 'wan');

foreach ($dataCenters as $dc) {
    $dcId = (int) $dc['id'];
    [$x, $y] = $dcPos[$dcId];
    add_node($nodes, 'dc_' . $dcId, $dc['city'], $dc['name'], $x, $y, $groupByZone ? 'zone' : 'dc');
    if ($groupByZone && $dcId > 0) {
        $nodes['dc_' . $dcId]['ref'] = ['network_zones', $dcId];
    }
}

foreach ($dataCenters as $dc) {
    $dcId = (int) $dc['id'];
    [$baseX, $baseY] = $dcPos[$dcId];
    $baseY += 58;
    foreach ($byDc($devices, $dcId) as $idx => $device) {
        $x = $baseX + 22 + ($idx % 3) * 150;
        $y = $baseY + intdiv($idx, 3) * 62;
        add_node($nodes, 'dev_' . (int) $device['id'], $device['name'], $device['type'] . ' ' . $device['management_ip'], $x, $y, $device['type']);
        $edges[] = ['wan', 'dev_' . (int) $device['id'], 'wan'];
    }
    $baseY += (int) ceil(count($byDc($devices, $dcId)) / 3) * 62 + 10;
    foreach ($byDc($servers, $dcId) as $idx => $server) {
        $x = $baseX + 22 + ($idx % 3) * 150;
        $y = $baseY + intdiv($idx, 3) * 62;
        add_node($nodes, 'srv_' . (int) $server['id'], $server['hostname'], $server['management_ip'], $x, $y, 'server');
    }
    $baseY += (int) ceil(count($byDc($servers, $dcId)) / 3) * 62 + 10;
    foreach ($byDc($vms, $dcId) as $idx => $vm) {
        $x = $baseX + 22 + ($idx % 3) * 150;
        $y = $baseY + intdiv($idx, 3) * 62;
        add_node($nodes, 'vm_' . (int) $vm['id'], $vm['name'], $vm['ip_address'] . ' ' . $vm['network_name'], $x, $y, 'vm');
        $edges[] = ['srv_' . (int) $vm['physical_server_id'], 'vm_' . (int) $vm['id'], 'host'];
    }
}

foreach ($links as $link) {
    $edges[] = ['dev_' . (int) $link['from_device_id'], 'dev_' . (int) $link['to_device_id'], 'link'];
}
foreach ($serverLinks as $link) {
    if ($link['switch_device_id']) {
        $edges[] = ['dev_' . (int) $link['switch_device_id'], 'srv_' . (int) $link['physical_server_id'], 'server'];
    }
}

ob_start();
?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Filtr projektu') ?></h3></div>
    <div class="card-body">
        <form method="get" class="form-inline">
            <input type="hidden" name="page" value="maps">
            <label class="mr-2" for="project_id"><?= te('Projekt') ?></label>
            <select class="form-control mr-2" name="project_id" id="project_id" onchange="this.form.submit()">
                <option value="0"><?= te('ALL - cała infrastruktura') ?></option>
                <?php foreach ($projects as $projectOption): ?>
                    <option value="<?= (int) $projectOption['id'] ?>" <?= $selectedProjectId === (int) $projectOption['id'] ? 'selected' : '' ?>><?= e($projectOption['name']) ?></option>
                <?php endforeach; ?>
            </select>
            <label class="mr-2" for="map_group"><?= te('Podział') ?></label>
            <select class="form-control mr-2" name="group" id="map_group" onchange="this.form.submit()">
                <option value="dc"><?= te('Serwerownie') ?></option>
                <option value="zone"<?= $groupByZone ? ' selected' : '' ?>><?= te('Strefy sieciowe') ?></option>
            </select>
            <button class="btn btn-primary" type="submit"><i class="fas fa-filter mr-1"></i><?= te('Pokaż') ?></button>
            <?php if ($selectedProject): ?>
                <a class="btn btn-default ml-2" href="index.php?page=project&id=<?= (int) $selectedProject['id'] ?>"><i class="fas fa-project-diagram mr-1"></i><?= te('Mapa projektu') ?></a>
            <?php endif; ?>
        </form>
    </div>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Topologia lokalizacji, sieci i hostów') ?><?= $selectedProject ? ": " . e($selectedProject['name']) : "" ?></h3></div>
    <div class="card-body topology-wrap">
        <?php
        $mapStyle = ['node' => [], 'edge' => [], 'frames' => [], 'legend' => ['cloud' => 'VPN / Internet', 'wan' => 'WAN', 'router' => t('Router'), 'switch' => t('Switch'), 'firewall' => t('Firewall'), 'server' => t('Serwer fizyczny'), 'vm' => t('Maszyna VM')]];
        foreach (['router' => 'R', 'switch' => 'S', 'firewall' => 'F', 'server' => 'SRV', 'vm' => 'VM', 'cloud' => 'VPN', 'wan' => 'WAN', 'dc' => 'DC'] as $mapKind => $mapShort) {
            $mapStyle['node'][$mapKind] = [node_color($mapKind), node_fill($mapKind), $mapShort];
        }
        foreach (['wan' => true, 'link' => false, 'server' => false, 'host' => false, 'route' => false, 'app' => true] as $mapEdgeKind => $mapDashed) {
            $mapStyle['edge'][$mapEdgeKind] = [edge_color($mapEdgeKind), $mapDashed];
        }
        foreach ($dataCenters as $dc) {
            [$frameX, $frameY] = $dcPos[(int) $dc['id']];
            $mapStyle['frames'][] = [$frameX - 12, $frameY - 18, $dcWidth, $dcHeights[(int) $dc['id']], trim($dc['city'] . ' · ' . $dc['name'], ' ·')];
        }
        // Elementy schematu wskazują na swoje strony: identyfikator węzła niesie typ i numer.
        $mapRefTypes = ['dev' => 'network_devices', 'srv' => 'physical_servers', 'vm' => 'virtual_machines', 'dc' => 'data_centers'];
        foreach ($nodes as $mapNodeId => $mapNode) {
            if (!isset($mapNode['ref']) && preg_match('/^(dev|srv|vm|dc)_([1-9]\d*)$/', (string) $mapNodeId, $mapMatch)) {
                $nodes[$mapNodeId]['ref'] = [$mapRefTypes[$mapMatch[1]], (int) $mapMatch[2]];
            }
        }
        ?>
        <?= render_diagram('maps-diagram', $nodes, $edges, $mapStyle, t('Topologia infrastruktury'), 640) ?>
    </div>
</div>

<div class="row">
    <div class="col-lg-7">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Sieci / VLAN') ?></h3></div>
            <div class="card-body">
                <?php $networkGroups = []; foreach ($networks as $network) { $networkGroups[(int) $network['zone_id']][] = $network; } ?>
                <?php foreach ($networkGroups as $zoneId => $zoneNetworks): ?>
                <h6 class="mt-2"><?= isset(zones_all()[$zoneId]) ? zone_badge($zoneId) : te('Bez strefy') ?> <small class="text-muted"><?= count($zoneNetworks) ?></small></h6>
                <div class="network-grid mb-3">
                <?php foreach ($zoneNetworks as $network): ?>
                    <div class="map-node network-node">
                        <strong><?= e($network['name']) ?></strong>
                        <span><?= e($network['cidr']) ?> · <?= e($network['gateway']) ?></span>
                        <small><?= e(implode(' · ', array_filter([$network['vlan_tag'] ? 'VLAN ' . (int) $network['vlan_tag'] : '', (string) $network['city']]))) ?></small>
                    </div>
                <?php endforeach; ?>
                </div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
    <div class="col-lg-5">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Projekty') ?></h3></div>
            <div class="card-body">
                <a class="btn btn-sm <?= $selectedProjectId === 0 ? 'btn-primary' : 'btn-default' ?> mb-2 mr-1" href="index.php?page=maps">
                    <i class="fas fa-globe mr-1"></i>ALL
                </a>
                <?php foreach ($projects as $project): ?>
                    <a class="btn btn-sm <?= $selectedProjectId === (int) $project['id'] ? 'btn-primary' : 'btn-default' ?> mb-2 mr-1" href="index.php?page=maps&project_id=<?= (int) $project['id'] ?>">
                        <i class="fas fa-project-diagram mr-1"></i><?= e($project['name']) ?>
                    </a>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
</div>
<?php
render_layout(t('Mapy infrastruktury'), ob_get_clean(), 'maps');


function map_project_scope(int $projectId): array
{
    $pdo = db();
    $vmIds = [];
    $serverIds = [];
    $deviceIds = [];
    $networkIds = [];

    $stmt = $pdo->prepare('
        SELECT DISTINCT vm.id AS vm_id, h.physical_server_id
        FROM project_links pl
        JOIN applications a ON a.id = pl.entity_id AND pl.entity_type = "applications"
        JOIN virtual_machines vm ON vm.id = a.virtual_machine_id
        JOIN hypervisors h ON h.id = vm.hypervisor_id
        WHERE pl.project_id = ?
    ');
    $stmt->execute([$projectId]);
    foreach ($stmt->fetchAll() as $row) {
        $vmIds[] = (int) $row['vm_id'];
        $serverIds[] = (int) $row['physical_server_id'];
    }

    $stmt = $pdo->prepare('
        SELECT DISTINCT vm.id AS vm_id, h.physical_server_id
        FROM project_links pl
        JOIN virtual_machines vm ON vm.id = pl.entity_id AND pl.entity_type = "virtual_machines"
        JOIN hypervisors h ON h.id = vm.hypervisor_id
        WHERE pl.project_id = ?
    ');
    $stmt->execute([$projectId]);
    foreach ($stmt->fetchAll() as $row) {
        $vmIds[] = (int) $row['vm_id'];
        $serverIds[] = (int) $row['physical_server_id'];
    }

    // Serwery, wirtualizatory, urządzenia i sieci przypięte do projektu wprost.
    $stmt = $pdo->prepare('SELECT pl.entity_type, pl.entity_id, h.physical_server_id FROM project_links pl LEFT JOIN hypervisors h ON pl.entity_type = "hypervisors" AND h.id = pl.entity_id WHERE pl.project_id = ?');
    $stmt->execute([$projectId]);
    foreach ($stmt->fetchAll() as $row) {
        if ($row['entity_type'] === 'physical_servers') {
            $serverIds[] = (int) $row['entity_id'];
        } elseif ($row['entity_type'] === 'hypervisors' && $row['physical_server_id']) {
            $serverIds[] = (int) $row['physical_server_id'];
        } elseif ($row['entity_type'] === 'network_devices') {
            $deviceIds[] = (int) $row['entity_id'];
        } elseif ($row['entity_type'] === 'networks') {
            $networkIds[] = (int) $row['entity_id'];
        }
    }

    if ($vmIds) {
        $vmIds = array_values(array_unique(array_filter($vmIds)));
        $in = implode(',', array_fill(0, count($vmIds), '?'));
        $stmt = $pdo->prepare("SELECT DISTINCT network_id FROM virtual_machine_networks WHERE virtual_machine_id IN ({$in})");
        $stmt->execute($vmIds);
        foreach ($stmt->fetchAll() as $row) {
            $networkIds[] = (int) $row['network_id'];
        }
    }

    if ($serverIds) {
        $in = implode(',', array_fill(0, count($serverIds), '?'));
        $stmt = $pdo->prepare("SELECT DISTINCT network_id, switch_device_id FROM physical_server_networks WHERE physical_server_id IN ({$in})");
        $stmt->execute($serverIds);
        foreach ($stmt->fetchAll() as $row) {
            $networkIds[] = (int) $row['network_id'];
            if ($row['switch_device_id']) {
                $deviceIds[] = (int) $row['switch_device_id'];
            }
        }
    }

    $stmt = $pdo->prepare('SELECT DISTINCT via_device_id, vlan_id FROM system_paths sp JOIN system_project_map m ON m.business_system_id = sp.business_system_id WHERE m.project_id = ?');
    $stmt->execute([$projectId]);
    foreach ($stmt->fetchAll() as $row) {
        if ($row['via_device_id']) {
            $deviceIds[] = (int) $row['via_device_id'];
        }
        if ($row['vlan_id']) {
            $vlanStmt = $pdo->prepare('SELECT id FROM networks WHERE vlan_id = ?');
            $vlanStmt->execute([(int) $row['vlan_id']]);
            foreach ($vlanStmt->fetchAll() as $networkRow) {
                $networkIds[] = (int) $networkRow['id'];
            }
        }
    }

    if ($networkIds) {
        $networkIds = array_values(array_unique(array_filter($networkIds)));
        $in = implode(',', array_fill(0, count($networkIds), '?'));
        $stmt = $pdo->prepare("SELECT DISTINCT network_device_id FROM network_device_interfaces WHERE network_id IN ({$in})");
        $stmt->execute($networkIds);
        foreach ($stmt->fetchAll() as $row) {
            $deviceIds[] = (int) $row['network_device_id'];
        }
    }

    return [
        'vm_ids' => array_values(array_unique(array_filter($vmIds))),
        'server_ids' => array_values(array_unique(array_filter($serverIds))),
        'device_ids' => array_values(array_unique(array_filter($deviceIds))),
        'network_ids' => array_values(array_unique(array_filter($networkIds))),
    ];
}

function add_node(array &$nodes, string $id, ?string $title, ?string $subtitle, int $x, int $y, string $kind): void
{
    $nodes[$id] = ['id' => $id, 'title' => (string) $title, 'subtitle' => (string) $subtitle, 'x' => $x, 'y' => $y, 'w' => 128, 'h' => 46, 'kind' => $kind];
}

function node_center(array $node): array
{
    return [$node['x'] + (int) ($node['w'] / 2), $node['y'] + (int) ($node['h'] / 2)];
}

function render_svg_node(array $node): string
{
    $icon = ['zone' => 'Z', 'router' => 'R', 'switch' => 'S', 'firewall' => 'F', 'server' => 'SRV', 'vm' => 'VM', 'cloud' => 'VPN', 'wan' => 'WAN', 'dc' => 'DC'][$node['kind']] ?? 'N';
    ob_start();
    ?>
    <g class="topology-node node-<?= e($node['kind']) ?>">
        <rect x="<?= (int) $node['x'] ?>" y="<?= (int) $node['y'] ?>" width="<?= (int) $node['w'] ?>" height="<?= (int) $node['h'] ?>" rx="6" fill="#ffffff" stroke="<?= e(node_color($node['kind'])) ?>" stroke-width="1.5"></rect>
        <circle cx="<?= (int) $node['x'] + 18 ?>" cy="<?= (int) $node['y'] + 23 ?>" r="13" fill="<?= e(node_fill($node['kind'])) ?>" stroke="<?= e(node_color($node['kind'])) ?>"></circle>
        <text class="node-icon" x="<?= (int) $node['x'] + 18 ?>" y="<?= (int) $node['y'] + 27 ?>" text-anchor="middle" fill="#343a40" font-size="8" font-weight="800"><?= e($icon) ?></text>
        <text class="node-title" x="<?= (int) $node['x'] + 38 ?>" y="<?= (int) $node['y'] + 18 ?>" fill="#212529" font-size="12" font-weight="700"><?= e(svg_short($node['title'], 22)) ?></text>
        <text class="node-subtitle" x="<?= (int) $node['x'] + 38 ?>" y="<?= (int) $node['y'] + 34 ?>" fill="#6c757d" font-size="10"><?= e(svg_short($node['subtitle'], 24)) ?></text>
    </g>
    <?php
    return ob_get_clean();
}


function svg_short(?string $value, int $limit): string
{
    $value = (string) $value;
    return strlen($value) > $limit ? substr($value, 0, max(0, $limit - 3)) . '...' : $value;
}


function edge_color(string $kind): string
{
    return ['wan' => '#6f42c1', 'link' => '#fd7e14', 'server' => '#20c997', 'host' => '#007bff', 'route' => '#007bff', 'app' => '#28a745'][$kind] ?? '#6c757d';
}

function node_color(string $kind): string
{
    return ['router' => '#fd7e14', 'device' => '#fd7e14', 'switch' => '#17a2b8', 'firewall' => '#dc3545', 'server' => '#6f42c1', 'vm' => '#007bff', 'app' => '#28a745', 'service' => '#20c997', 'cloud' => '#6610f2', 'user' => '#6610f2', 'wan' => '#6f42c1', 'dc' => '#adb5bd'][$kind] ?? '#ced4da';
}

function node_fill(string $kind): string
{
    return ['router' => '#fff3cd', 'device' => '#fff3cd', 'switch' => '#d1ecf1', 'firewall' => '#f8d7da', 'server' => '#e2d9f3', 'vm' => '#cfe2ff', 'app' => '#d4edda', 'service' => '#d2f4ea', 'cloud' => '#e0cffc', 'user' => '#e0cffc', 'wan' => '#e2d9f3', 'dc' => '#f8f9fa'][$kind] ?? '#e9ecef';
}
