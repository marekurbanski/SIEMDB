<?php

/**
 * Panele widoku szczegółów (zakładki): przegląd z bieżącym zużyciem i wykresami,
 * sieć wirtualna wirtualizatora, adresy w sieci, powiązane systemy.
 */

/* ====================== Wykresy ====================== */

// Stała kolejność kolorów serii (zwalidowana paleta kategoryczna) - kolor idzie za metryką, nie za pozycją.
const CHART_COLORS = ['#2a78d6', '#eb6834', '#1baf7a', '#eda100', '#e87ba4', '#008300'];

function render_range_filter(string $anchor): string
{
    $current = metric_current_range();
    $params = $_GET;
    $html = '<div class="btn-group btn-group-sm mb-3" role="group" aria-label="' . te('Zakres czasu') . '">';
    foreach (metric_ranges() as $key => [$label]) {
        $params['range'] = $key;
        $html .= '<a class="btn ' . ($key === $current ? 'btn-primary' : 'btn-default') . '" href="index.php?' . e(http_build_query($params)) . '#' . e($anchor) . '">' . e($label) . '</a>';
    }
    return $html . '</div>';
}

/**
 * Wykres liniowy z historii metryk. $series = [metric => etykieta]; klucz zakończony "*" bierze wszystkie metryki o tym prefiksie.
 * Jedna oś Y na wykres (ta sama jednostka dla wszystkich serii).
 */
function render_metric_chart(string $title, string $entityType, int $entityId, array $series, string $unit = '%', ?float $max = 100): string
{
    $data = metric_series($entityType, $entityId, array_keys($series));
    if (!$data) {
        return '';
    }
    $out = [];
    $slot = 0;
    foreach ($series as $metric => $label) {
        if (str_ends_with($metric, '*')) {
            $prefix = substr($metric, 0, -1);
            $matching = array_filter(array_keys($data), fn ($m) => str_starts_with($m, $prefix));
            sort($matching);
            foreach (array_slice($matching, 0, count(CHART_COLORS) - $slot) as $m) {
                $out[] = ['label' => substr($m, strlen($prefix)), 'color' => CHART_COLORS[$slot++], 'data' => $data[$m]];
            }
        } else {
            $color = CHART_COLORS[$slot++] ?? null;
            if (isset($data[$metric]) && $color) {
                $out[] = ['label' => $label, 'color' => $color, 'data' => $data[$metric]];
            }
        }
    }
    if (!$out) {
        return '';
    }
    $points = max(array_map(fn ($s) => count($s['data']), $out));
    $config = ['unit' => $unit, 'max' => $max, 'series' => $out];

    ob_start();
    ?>
    <div class="metric-chart-card">
        <div class="metric-chart-title"><?= e($title) ?></div>
        <div class="metric-chart" data-chart="<?= e(json_encode($config, JSON_UNESCAPED_UNICODE)) ?>"><canvas></canvas></div>
        <?php if ($points < 2): ?>
            <div class="text-muted small"><?= te('Jest dopiero 1 pomiar - linia pojawi się po kolejnych skanach.') ?></div>
        <?php endif; ?>
        <details class="metric-chart-table small mt-1"><summary class="text-muted"><?= te('Tabela (ostatnie pomiary)') ?></summary><div class="table-responsive"></div></details>
    </div>
    <?php
    return (string) ob_get_clean();
}

function usage_state(?int $percent): string
{
    return $percent === null ? 'secondary' : ($percent >= 90 ? 'danger' : ($percent >= 75 ? 'warning' : 'success'));
}

/** Kafelek "bieżące zużycie": wartość, pasek, opis. Kolor paska to status (z etykietą obok, nie sam kolor). */
function render_usage_tile(string $label, mixed $percent, string $detail = '', string $col = 'col-lg-3 col-sm-6', string $bell = ''): string
{
    $percent = is_numeric($percent) ? max(0, min(100, (int) $percent)) : null;
    $state = usage_state($percent);
    $stateLabel = ['success' => '', 'warning' => t('wysokie'), 'danger' => t('krytyczne'), 'secondary' => ''][$state];
    ob_start();
    ?>
    <div class="<?= e($col) ?> mb-3">
        <div class="usage-tile">
            <div class="usage-tile-label"><?= e($label) ?><?= $bell ?></div>
            <div class="usage-tile-value"><?= $percent === null ? '<span class="text-muted">' . te('brak danych') . '</span>' : $percent . '<small>%</small>' ?>
                <?php if ($stateLabel): ?><span class="badge badge-<?= e($state) ?> ml-1"><i class="fas fa-exclamation-triangle mr-1"></i><?= e($stateLabel) ?></span><?php endif; ?>
            </div>
            <div class="progress usage-tile-bar"><div class="progress-bar bg-<?= e($state) ?>" style="width: <?= (int) $percent ?>%"></div></div>
            <div class="usage-tile-detail"><?= e($detail) ?>&nbsp;</div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_stat_tile(string $label, string $value, string $detail = '', string $col = 'col-lg-3 col-sm-6'): string
{
    return '<div class="' . e($col) . ' mb-3"><div class="usage-tile"><div class="usage-tile-label">' . e($label) . '</div><div class="usage-tile-value">' . $value . '</div><div class="usage-tile-detail mt-2">' . e($detail) . '&nbsp;</div></div></div>';
}

/** Mały pasek zużycia do tabel. */
function usage_bar(mixed $percent): string
{
    if (!is_numeric($percent)) {
        return '<span class="text-muted">-</span>';
    }
    $percent = max(0, min(100, (int) $percent));
    return '<div class="usage-bar" title="' . $percent . '%"><div class="progress"><div class="progress-bar bg-' . usage_state($percent) . '" style="width: ' . $percent . '%"></div></div><span>' . $percent . '%</span></div>';
}

function render_facts(array $facts): string
{
    $html = '<dl class="row facts mb-0">';
    foreach ($facts as $label => $value) {
        if ($value === null || $value === '') {
            continue;
        }
        $html .= '<dt class="col-sm-4 col-lg-3">' . e($label) . '</dt><dd class="col-sm-8 col-lg-9">' . $value . '</dd>';
    }
    return $html . '</dl>';
}

function power_state_badge(?string $state): string
{
    $state = (string) $state;
    $map = ['poweredon' => ['success', t('włączona')], 'running' => ['success', t('włączona')], 'poweredoff' => ['secondary', t('wyłączona')], 'stopped' => ['secondary', t('wyłączona')], 'suspended' => ['warning', t('wstrzymana')], 'paused' => ['warning', t('wstrzymana')]];
    [$class, $label] = $map[strtolower($state)] ?? ['light', $state !== '' ? $state : t('brak danych')];
    $icon = $class === 'success' ? 'fa-play' : ($class === 'warning' ? 'fa-pause' : 'fa-stop');
    return '<span class="badge badge-' . $class . '"><i class="fas ' . $icon . ' mr-1"></i>' . e($label) . '</span>';
}

function tools_badge(?string $status): string
{
    $status = (string) $status;
    if ($status === '') {
        return '';
    }
    $ok = in_array($status, ['guestToolsRunning', 'toolsOk', 'guestAgentRunning', 'lxc'], true);
    $label = ['guestToolsRunning' => t('Tools działają'), 'guestToolsNotRunning' => t('Tools nie działają'), 'guestAgentRunning' => t('guest agent działa'), 'guestAgentNotRunning' => t('brak guest agenta'), 'lxc' => 'kontener LXC'][$status] ?? $status;
    return '<span class="badge badge-' . ($ok ? 'info' : 'light border') . '">' . e($label) . '</span>';
}

function vlan_link_by_tag(mixed $tag, ?string $fallbackLabel = null): string
{
    $tag = vlan_valid_tag($tag);
    if (!$tag) {
        return e((string) $fallbackLabel);
    }
    static $cache = [];
    if (!array_key_exists($tag, $cache)) {
        $stmt = db()->prepare('SELECT id, name FROM vlans WHERE vlan_tag = ?');
        $stmt->execute([$tag]);
        $cache[$tag] = $stmt->fetch() ?: null;
    }
    if (!$cache[$tag]) {
        return 'VLAN ' . $tag;
    }
    return '<a href="' . e(entity_url('vlans', (int) $cache[$tag]['id'], 'vlan-members')) . '" class="badge badge-primary">VLAN ' . $tag . '</a>' . peek_button('vlans', (int) $cache[$tag]['id'], 'VLAN ' . $tag) . ' <span class="text-muted small">' . e($cache[$tag]['name'] !== 'VLAN ' . $tag ? $cache[$tag]['name'] : '') . '</span>';
}

/* ====================== Wirtualizator ====================== */

function hypervisor_context(int $id): ?array
{
    static $cache = [];
    if (isset($cache[$id])) {
        return $cache[$id];
    }
    $stmt = db()->prepare('SELECT h.*, ps.hostname AS server_name, ps.vendor, ps.model, ps.serial_number, ps.cpu AS server_cpu, ps.ram_gb AS server_ram FROM hypervisors h LEFT JOIN physical_servers ps ON ps.id = h.physical_server_id WHERE h.id = ?');
    $stmt->execute([$id]);
    $h = $stmt->fetch();
    if (!$h) {
        return null;
    }
    $h['inventory'] = json_decode((string) ($h['inventory_json'] ?? ''), true) ?: [];
    $vmStmt = db()->prepare('SELECT * FROM virtual_machines WHERE hypervisor_id = ? ORDER BY name');
    $vmStmt->execute([$id]);
    $h['vms'] = $vmStmt->fetchAll();
    $h['vm_ids'] = array_column($h['vms'], 'id', 'name');
    return $cache[$id] = $h;
}

function render_hypervisor_overview(int $id): string
{
    $h = hypervisor_context($id);
    if (!$h) {
        return '';
    }
    $s = $h['inventory']['summary'] ?? [];
    $running = $h['vm_running'] ?? 0;
    $total = $h['vm_total'] ?? count($h['vms']);

    ob_start();
    ?>
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-2">
        <div class="text-muted small">
            <?php if ($h['last_agent_scan_at']): ?><i class="far fa-clock mr-1"></i><?= te('Dane z ostatniego skanu:') ?> <strong><?= e($h['last_agent_scan_at']) ?></strong><?php else: ?><?= te('Brak skanu - dodaj urządzenie w') ?> <a href="index.php?page=agents"><?= te('Agentach skanujących') ?></a>.<?php endif; ?>
        </div>
    </div>
    <div class="row">
        <?= render_usage_tile('CPU', $h['cpu_usage_percent'], isset($s['cpu_usage_mhz'], $s['cpu_total_mhz']) && $s['cpu_total_mhz'] ? number_format($s['cpu_usage_mhz'] / 1000, 1, i18n_dec(), ' ') . ' / ' . number_format($s['cpu_total_mhz'] / 1000, 1, i18n_dec(), ' ') . ' GHz' : '', bell: monitor_bell('hypervisors', $id, 'm:cpu_percent')) ?>
        <?= render_usage_tile('RAM', $h['memory_usage_percent'], !empty($s['memory_total_mb']) ? number_format(($s['memory_used_mb'] ?? 0) / 1024, 1, i18n_dec(), ' ') . ' / ' . number_format($s['memory_total_mb'] / 1024, 1, i18n_dec(), ' ') . ' GB' : '', bell: monitor_bell('hypervisors', $id, 'm:mem_percent')) ?>
        <?= render_usage_tile(t('Datastore'), $h['storage_usage_percent'], !empty($s['storage_total_bytes']) ? format_bytes_short($s['storage_used_bytes'] ?? 0) . ' / ' . format_bytes_short($s['storage_total_bytes']) : '', bell: monitor_bell('hypervisors', $id, 'm:storage_percent')) ?>
        <?= render_stat_tile(t('Maszyny VM'), (int) $running . ' <small class="text-muted">/ ' . (int) $total . '</small>', t('uruchomione / wszystkie') . (!empty($s['power_watts']) ? ' · ' . t('pobór {n} W', ['n' => (int) $s['power_watts']]) : '')) ?>
    </div>

    <div class="row">
        <div class="col-lg-5 mb-3">
            <?= render_facts([
                t('Nazwa') => e($h['name']) . ($h['hostname'] && $h['hostname'] !== $h['name'] ? ' <span class="text-muted">(hostname: ' . e($h['hostname']) . ')</span>' : ''),
                t('Typ / wersja') => e((string) ($s['product'] ?? (strtoupper((string) $h['type']) . ' ' . $h['version']))),
                t('Serwer fizyczny') => $h['physical_server_id'] ? entity_link('physical_servers', (int) $h['physical_server_id'], $h['server_name']) : '',
                t('Sprzęt') => e(trim(($h['vendor'] ?? '') . ' ' . ($h['model'] ?? ''))) . (!empty($h['serial_number']) ? ' <span class="text-muted">S/N ' . e($h['serial_number']) . '</span>' : ''),
                t('Procesor') => e((string) ($s['cpu_model'] ?? '')) . (!empty($s['cpu_packages']) ? '<br><span class="text-muted">' . (int) $s['cpu_packages'] . ' ' . tf('× CPU, {n} rdzeni, {n_b} wątków', ['n' => (int) $s['cpu_cores'], 'n_b' => (int) $s['cpu_threads']]) . '</span>' : ''),
                t('Pamięć') => !empty($s['memory_total_mb']) ? e(number_format($s['memory_total_mb'] / 1024, 0, i18n_dec(), ' ')) . ' GB' : '',
                t('IP zarządzania') => ip_link($h['management_ip']),
                t('Uptime') => e(format_duration((int) ($s['uptime_seconds'] ?? 0))) . (!empty($s['boot_time']) ? ' <span class="text-muted">(start ' . e(substr((string) $s['boot_time'], 0, 10)) . ')</span>' : ''),
                t('Pobór mocy') => !empty($s['power_watts']) ? (int) $s['power_watts'] . ' W' : '',
                t('Sieć') => count($h['inventory']['vswitches'] ?? []) ? '<a href="#tab-hv-network">' . count($h['inventory']['vswitches']) . ' ' . tf('vSwitchy, {n} portgrup, {n_b} kart fizycznych', ['n' => count($h['inventory']['portgroups'] ?? []), 'n_b' => count($h['inventory']['pnics'] ?? [])]) . '</a>' : '',
            ]) ?>
        </div>
        <div class="col-lg-7">
            <?= render_range_filter('tab-overview') ?>
            <?= render_metric_chart(t('Zużycie zasobów hosta (%)'), 'hypervisor', $id, ['cpu_percent' => 'CPU', 'mem_percent' => 'RAM', 'storage_percent' => t('Datastore')]) ?>
            <?= render_metric_chart(t('Pobór mocy (W)'), 'hypervisor', $id, ['power_watts' => t('Pobór mocy')], 'W', null) ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_hypervisor_vms(int $id): string
{
    $h = hypervisor_context($id);
    if (!$h) {
        return '';
    }
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50">
            <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Stan') ?></th><th>CPU</th><th><?= te('RAM (aktywna)') ?></th><th><?= te('RAM na hoście') ?></th><th><?= te('Dysk gościa') ?></th><th>IP</th><th><?= te('vCPU') ?></th><th>RAM</th><th><?= te('Dysk') ?></th><th><?= te('System') ?></th><th><?= te('Uptime') ?></th><th><?= te('Aktualizacja') ?></th></tr></thead>
            <tbody>
            <?php foreach ($h['vms'] as $vm): ?>
                <?php $st = json_decode((string) ($vm['stats_json'] ?? ''), true) ?: []; $u = $st['usage'] ?? []; ?>
                <tr>
                    <td><?= entity_link('virtual_machines', (int) $vm['id'], $vm['name']) ?></td>
                    <td><?= power_state_badge($vm['power_state']) ?></td>
                    <td><?= usage_bar($vm['cpu_usage_percent']) ?></td>
                    <td><?= usage_bar($u['memory_percent'] ?? $vm['memory_usage_percent']) ?></td>
                    <td><?= isset($u['memory_host_mb']) ? e(number_format($u['memory_host_mb'] / 1024, 1, i18n_dec(), ' ')) . ' GB' : '' ?></td>
                    <td><?= usage_bar($vm['disk_usage_percent']) ?></td>
                    <td><?= ip_link($vm['ip_address'], false) ?></td>
                    <td><?= e((string) $vm['cpu_count']) ?></td>
                    <td><?= $vm['ram_gb'] ? (int) $vm['ram_gb'] . ' GB' : '' ?></td>
                    <td><?= $vm['storage_gb'] ? (int) $vm['storage_gb'] . ' GB' : '' ?></td>
                    <td class="text-wrap" style="max-width: 220px"><?= e($vm['guest_os'] ?: $vm['os_type']) ?></td>
                    <td><?= e(format_duration((int) $vm['uptime_seconds'])) ?></td>
                    <td class="text-muted small"><?= e((string) ($vm['stats_at'] ?? $vm['last_hypervisor_scan_at'])) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$h['vms']): ?><tr><td colspan="13" class="text-muted"><?= te('Brak VM - przeskanuj wirtualizator w Agentach skanujących.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_hypervisor_network(int $id): string
{
    $h = hypervisor_context($id);
    $inv = $h['inventory'] ?? [];
    if (!$h || (empty($inv['vswitches']) && empty($inv['portgroups']))) {
        return '';
    }
    $pnics = array_column($inv['pnics'] ?? [], null, 'name');
    $pgBySwitch = [];
    foreach ($inv['portgroups'] ?? [] as $pg) {
        $pgBySwitch[$pg['vswitch'] ?? ''][] = $pg;
    }

    ob_start();
    ?>
    <p class="text-muted small"><?= te('Układ jak w ESXi: karta fizyczna (uplink) → vSwitch → portgrupa (VLAN) → maszyny VM.') ?></p>
    <div class="row">
    <?php foreach ($inv['vswitches'] ?? [] as $vs): ?>
        <div class="col-xl-6 mb-3">
            <div class="vswitch-card">
                <div class="vswitch-head">
                    <strong><i class="fas fa-project-diagram mr-1"></i><?= e($vs['name']) ?></strong>
                    <span class="text-muted small ml-2">MTU <?= (int) $vs['mtu'] ?> · <?= te('porty') ?> <?= (int) $vs['ports_used'] ?>/<?= (int) $vs['ports_configured'] ?></span>
                    <div class="mt-1">
                        <?php if (!$vs['uplinks']): ?><span class="badge badge-light border"><?= te('bez uplinku (sieć wewnętrzna)') ?></span><?php endif; ?>
                        <?php foreach ($vs['uplinks'] as $uplink): ?>
                            <?php $nic = $pnics[$uplink] ?? null; $up = $nic && strtolower((string) $nic['link']) === 'up'; ?>
                            <span class="badge badge-<?= $up ? 'success' : 'secondary' ?>" title="<?= e($nic['description'] ?? '') ?>"><i class="fas fa-ethernet mr-1"></i><?= e($uplink) ?><?= $nic ? ' · ' . ($up ? ($nic['speed_mbps'] >= 1000 ? ($nic['speed_mbps'] / 1000) . ' Gb/s' : $nic['speed_mbps'] . ' Mb/s') : 'link down') : '' ?></span>
                        <?php endforeach; ?>
                    </div>
                </div>
                <table class="table table-sm mb-0">
                    <thead><tr><th><?= te('Portgrupa') ?></th><th>VLAN</th><th><?= te('Maszyny VM') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($pgBySwitch[$vs['name']] ?? [] as $pg): ?>
                        <tr>
                            <td><?= e($pg['name']) ?></td>
                            <td class="text-nowrap"><?= vlan_valid_tag($pg['vlan'] ?? '') ? vlan_link_by_tag($pg['vlan']) : '<span class="text-muted">' . e(td($pg['vlan_label'] ?? '')) . '</span>' ?></td>
                            <td>
                                <?php foreach (array_unique($pg['vms'] ?? []) as $vmName): ?>
                                    <?php if (isset($h['vm_ids'][$vmName])): ?>
                                        <a class="badge badge-light border font-weight-normal" href="<?= e(entity_url('virtual_machines', (int) $h['vm_ids'][$vmName], 'tab-vm-network')) ?>"><i class="fas fa-desktop mr-1 text-muted"></i><?= e($vmName) ?></a>
                                    <?php else: ?><span class="badge badge-light border font-weight-normal"><?= e($vmName) ?></span><?php endif; ?>
                                <?php endforeach; ?>
                                <?php foreach ($inv['vmkernel'] ?? [] as $vmk): ?>
                                    <?php if (($vmk['portgroup'] ?? '') === $pg['name']): ?><span class="badge badge-info font-weight-normal"><i class="fas fa-server mr-1"></i><?= e($vmk['name']) ?> <?= e($vmk['ip']) ?></span><?php endif; ?>
                                <?php endforeach; ?>
                                <?php if (empty($pg['vms']) && !array_filter($inv['vmkernel'] ?? [], fn ($k) => ($k['portgroup'] ?? '') === $pg['name'])): ?><span class="text-muted small"><?= te('brak') ?></span><?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endforeach; ?>
    </div>

    <?php if (!empty($inv['vmkernel'])): ?>
        <h6 class="mt-2"><?= te('Interfejsy VMkernel (zarządzanie hosta)') ?></h6>
        <div class="table-responsive mb-3"><table class="table table-sm mb-0">
            <thead><tr><th><?= te('Interfejs') ?></th><th>IP</th><th><?= te('Brama') ?></th><th><?= te('Portgrupa') ?></th><th><?= te('vSwitch') ?></th><th>VLAN</th><th>MAC</th><th><?= te('Adresacja') ?></th></tr></thead>
            <tbody>
            <?php foreach ($inv['vmkernel'] as $vmk): ?>
                <tr><td><code><?= e($vmk['name']) ?></code></td><td><?= ip_link($vmk['ip']) ?></td><td><?= e($vmk['gateway']) ?></td><td><?= e($vmk['portgroup']) ?></td><td><?= e($vmk['vswitch']) ?></td><td><?= vlan_valid_tag($vmk['vlan'] ?? '') ? vlan_link_by_tag($vmk['vlan']) : '' ?></td><td><?= e($vmk['mac']) ?></td><td><?= e($vmk['address_type']) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
    <?php endif; ?>

    <?php if ($pnics): ?>
        <h6><?= te('Karty fizyczne') ?></h6>
        <div class="table-responsive"><table class="table table-sm mb-0">
            <thead><tr><th><?= te('Karta') ?></th><th><?= te('Link') ?></th><th><?= te('Prędkość') ?></th><th><?= te('vSwitch') ?></th><th>MAC</th><th><?= te('Sterownik') ?></th><th><?= te('Opis') ?></th></tr></thead>
            <tbody>
            <?php foreach ($pnics as $nic): ?>
                <?php $up = strtolower((string) $nic['link']) === 'up'; ?>
                <tr><td><code><?= e($nic['name']) ?></code></td><td><span class="badge badge-<?= $up ? 'success' : 'secondary' ?>"><?= $up ? 'up' : 'down' ?></span></td><td><?= $up ? e($nic['speed_mbps'] >= 1000 ? ($nic['speed_mbps'] / 1000) . ' Gb/s' : $nic['speed_mbps'] . ' Mb/s') : '' ?></td><td><?= e($nic['vswitch']) ?: '<span class="text-muted">' . te('nieużywana') . '</span>' ?></td><td><?= e($nic['mac']) ?></td><td><?= e($nic['driver']) ?></td><td class="text-wrap"><?= e($nic['description']) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

function render_hypervisor_storage(int $id): string
{
    $h = hypervisor_context($id);
    $inv = $h['inventory'] ?? [];
    if (!$h || empty($inv['datastores'])) {
        return '';
    }
    $byDatastore = [];
    foreach ($inv['vms'] ?? [] as $vm) {
        if (!empty($vm['datastore'])) {
            $byDatastore[$vm['datastore']][] = $vm;
        }
    }
    ob_start();
    ?>
    <div class="row">
        <div class="col-lg-6 mb-3">
            <div class="table-responsive"><table class="table table-sm mb-0">
                <thead><tr><th><?= te('Datastore') ?></th><th><?= te('Typ') ?></th><th><?= te('Zajętość') ?></th><th><?= te('Zajęte') ?></th><th><?= te('Wolne') ?></th><th><?= te('Rozmiar') ?></th></tr></thead>
                <tbody>
                <?php foreach ($inv['datastores'] as $ds): ?>
                    <tr><td><strong><?= e($ds['name']) ?></strong></td><td><?= e($ds['type'] ?? '') ?></td><td><?= usage_bar($ds['used_percent'] ?? null) ?></td><td><?= e(format_bytes_short($ds['used_bytes'] ?? 0)) ?></td><td><?= e(format_bytes_short($ds['free_bytes'] ?? 0)) ?></td><td><?= e(format_bytes_short($ds['size_bytes'] ?? 0)) ?></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table></div>
            <?php if (!empty($inv['system_volumes'])): ?>
                <details class="mt-3 small"><summary class="text-muted"><?= te('Wolumeny systemowe hosta') ?> (<?= count($inv['system_volumes']) ?>)</summary>
                    <table class="table table-sm mb-0 mt-2"><tbody>
                    <?php foreach ($inv['system_volumes'] as $vol): ?>
                        <tr><td><code><?= e($vol['uuid'] ?: $vol['name']) ?></code></td><td><?= e($vol['type']) ?></td><td><?= usage_bar($vol['used_percent']) ?></td><td><?= e(format_bytes_short($vol['size_bytes'])) ?></td></tr>
                    <?php endforeach; ?>
                    </tbody></table>
                </details>
            <?php endif; ?>
        </div>
        <div class="col-lg-6">
            <?= render_range_filter('tab-hv-storage') ?>
            <?= render_metric_chart(t('Zajętość datastore\'ów (%)'), 'hypervisor', $id, ['ds_used_percent:*' => '']) ?>
        </div>
    </div>
    <?php foreach ($byDatastore as $dsName => $vms): ?>
        <?php usort($vms, fn ($a, $b) => ($b['committed_bytes'] ?? 0) <=> ($a['committed_bytes'] ?? 0)); ?>
        <h6 class="mt-3"><?= te('Maszyny na') ?> <?= e($dsName) ?></h6>
        <div class="table-responsive"><table class="table table-sm mb-0">
            <thead><tr><th>VM</th><th><?= te('Zajęte na datastore') ?></th><th><?= te('Niezaalokowane (thin)') ?></th><th><?= te('Plik VMX') ?></th></tr></thead>
            <tbody>
            <?php foreach ($vms as $vm): ?>
                <tr><td><?= isset($h['vm_ids'][$vm['name']]) ? entity_link('virtual_machines', (int) $h['vm_ids'][$vm['name']], $vm['name']) : e($vm['name']) ?></td><td><?= e(format_bytes_short($vm['committed_bytes'] ?? 0)) ?></td><td><?= e(format_bytes_short($vm['uncommitted_bytes'] ?? 0)) ?></td><td><code><?= e($vm['vmx_path'] ?? '') ?></code></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
    <?php endforeach; ?>
    <?php
    return (string) ob_get_clean();
}

function render_hypervisor_sensors(int $id): string
{
    $h = hypervisor_context($id);
    $sensors = $h['inventory']['sensors'] ?? [];
    if (!$sensors) {
        return '';
    }
    ob_start();
    ?>
    <div class="table-responsive"><table class="table table-sm mb-0">
        <thead><tr><th><?= te('Czujnik') ?></th><th><?= te('Odczyt') ?></th><th><?= te('Stan') ?></th></tr></thead>
        <tbody>
        <?php foreach ($sensors as $sensor): ?>
            <tr><td><?= e($sensor['name']) ?> <?= monitor_bell('hypervisors', $id, 's:' . $sensor['name']) ?></td><td><?= e(rtrim(rtrim(number_format((float) $sensor['value'], 1, i18n_dec(), ' '), '0'), i18n_dec())) ?> <?= e($sensor['unit']) ?></td><td><?= badge($sensor['state'] === 'green' ? 'OK' : $sensor['state'], $sensor['state'] === 'green' ? 'success' : 'warning') ?></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Maszyna wirtualna ====================== */

function vm_context(int $id): ?array
{
    static $cache = [];
    if (isset($cache[$id])) {
        return $cache[$id];
    }
    $stmt = db()->prepare('SELECT vm.*, h.name AS hypervisor_name, h.type AS hypervisor_type FROM virtual_machines vm LEFT JOIN hypervisors h ON h.id = vm.hypervisor_id WHERE vm.id = ?');
    $stmt->execute([$id]);
    $vm = $stmt->fetch();
    if (!$vm) {
        return null;
    }
    $vm['stats'] = json_decode((string) ($vm['stats_json'] ?? ''), true) ?: [];
    return $cache[$id] = $vm;
}

function render_vm_overview(int $id): string
{
    $vm = vm_context($id);
    if (!$vm) {
        return '';
    }
    $st = $vm['stats'];
    $u = $st['usage'] ?? [];
    $agent = $st['agent_usage'] ?? [];
    $memMb = (int) ($st['memory_mb'] ?? ((int) $vm['ram_gb'] * 1024));
    $hasHv = !empty($u);

    ob_start();
    ?>
    <div class="text-muted small mb-2">
        <?php if ($vm['stats_at']): ?>
            <i class="far fa-clock mr-1"></i><?= te('Zużycie z:') ?> <strong><?= e($vm['stats_at']) ?></strong>
            (<?= $hasHv ? 'z wirtualizatora ' . e((string) $vm['hypervisor_name']) : te('z agenta w systemie') ?><?= $hasHv && $agent ? ' + ' . te('agent w systemie') : '' ?>)
        <?php else: ?>
            <?= te('Brak danych o zużyciu - przeskanuj wirtualizator albo samą maszynę w') ?> <a href="index.php?page=agents"><?= te('Agentach skanujących') ?></a>.
        <?php endif; ?>
    </div>
    <div class="row">
        <?= render_usage_tile('CPU', $u['cpu_percent'] ?? ($agent['cpu_percent'] ?? $vm['cpu_usage_percent']), isset($u['cpu_mhz']) ? number_format($u['cpu_mhz'], 0, i18n_dec(), ' ') . ' / ' . number_format((float) ($u['cpu_max_mhz'] ?? 0), 0, i18n_dec(), ' ') . ' MHz' : (isset($agent['load1']) ? 'load ' . $agent['load1'] : ''), bell: monitor_bell('virtual_machines', $id, 'm:cpu_percent')) ?>
        <?= render_usage_tile(t('RAM aktywna (gość)'), $u['memory_percent'] ?? ($agent['memory_percent'] ?? $vm['memory_usage_percent']), isset($u['memory_guest_mb']) ? number_format($u['memory_guest_mb'] / 1024, 1, i18n_dec(), ' ') . ' / ' . number_format($memMb / 1024, 1, i18n_dec(), ' ') . ' GB' : (isset($agent['memory_used_mb']) ? number_format($agent['memory_used_mb'] / 1024, 1, i18n_dec(), ' ') . ' / ' . number_format(((float) ($agent['memory_total_mb'] ?? 0)) / 1024, 1, i18n_dec(), ' ') . ' GB' : ''), bell: monitor_bell('virtual_machines', $id, 'm:mem_percent')) ?>
        <?php if ($hasHv): ?>
            <?= render_usage_tile(t('RAM zajęta na hoście'), $u['memory_host_percent'] ?? null, isset($u['memory_host_mb']) ? number_format($u['memory_host_mb'] / 1024, 1, i18n_dec(), ' ') . ' / ' . number_format($memMb / 1024, 1, i18n_dec(), ' ') . ' GB' : '', bell: monitor_bell('virtual_machines', $id, 'm:mem_host_percent')) ?>
        <?php endif; ?>
        <?= render_usage_tile(t('Dyski w systemie'), $vm['disk_usage_percent'], !empty($u['disk_capacity_bytes']) ? format_bytes_short($u['disk_used_bytes']) . ' / ' . format_bytes_short($u['disk_capacity_bytes']) : ($vm['disk_usage_percent'] === null ? t('wymaga Tools albo agenta w systemie') : ''), bell: monitor_bell('virtual_machines', $id, 'm:disk_percent')) ?>
    </div>
    <div class="row">
        <div class="col-lg-5 mb-3">
            <?= render_facts([
                t('Stan') => power_state_badge($vm['power_state']) . ' ' . tools_badge($vm['tools_status']),
                t('Wirtualizator') => $vm['hypervisor_id'] ? entity_link('hypervisors', (int) $vm['hypervisor_id'], $vm['hypervisor_name']) : '',
                t('System') => e((string) ($vm['guest_os'] ?: $vm['os_type'])),
                t('Hostname w systemie') => e((string) $vm['guest_hostname']),
                t('Adres IP') => ip_link($vm['ip_address']),
                t('Zasoby') => e(trim(($vm['cpu_count'] ? (int) $vm['cpu_count'] . ' vCPU' : '') . ($vm['ram_gb'] ? ' · ' . (int) $vm['ram_gb'] . ' GB RAM' : '') . ($vm['storage_gb'] ? ' · ' . (int) $vm['storage_gb'] . ' ' . t('GB dysk') : ''), ' ·')),
                t('Na datastore') => !empty($st['committed_bytes']) ? e(format_bytes_short($st['committed_bytes'])) . ' ' . t('zajęte') . (!empty($st['datastore']) ? ' ' . tf(th('na <strong>{datastore}</strong>'), ['datastore' => e($st['datastore'])]) : '') : '',
                t('Uptime') => e(format_duration((int) $vm['uptime_seconds'])),
                t('Plik') => $vm['hypervisor_path'] ? '<code>' . e($vm['hypervisor_path']) . '</code>' : '',
                'Balloon / swap' => (!empty($u['ballooned_mb']) || !empty($u['swapped_mb'])) ? (int) ($u['ballooned_mb'] ?? 0) . ' MB / ' . (int) ($u['swapped_mb'] ?? 0) . ' MB' : '',
                t('Ostatni skan wirtualizatora') => e((string) $vm['last_hypervisor_scan_at']),
                t('Ostatni skan agenta') => e((string) $vm['last_agent_scan_at']),
            ]) ?>
        </div>
        <div class="col-lg-7">
            <?= render_range_filter('tab-overview') ?>
            <?= render_metric_chart(t('Zużycie zasobów (%)'), 'virtual_machine', $id, ['cpu_percent' => 'CPU', 'mem_percent' => t('RAM aktywna'), 'mem_host_percent' => t('RAM na hoście'), 'disk_percent' => t('Dyski')]) ?>
            <?= render_metric_chart(t('Zajętość partycji (%)'), 'virtual_machine', $id, ['disk_used_percent:*' => '']) ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Karty VM widziane przez wirtualizator: portgrupa, vSwitch, uplink, VLAN, adresy z linkami do sieci. */
function render_vm_hypervisor_nics(int $id): string
{
    $vm = vm_context($id);
    $nics = $vm['stats']['nics'] ?? [];
    $guestIfaces = $vm['stats']['guest_interfaces'] ?? [];
    if (!$vm || (!$nics && !$guestIfaces)) {
        return '';
    }
    ob_start();
    ?>
    <div class="card card-outline card-secondary">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-ethernet mr-1"></i><?= te('Karty sieciowe na wirtualizatorze') ?></h3></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th><?= te('Karta') ?></th><th><?= te('Sieć / portgrupa') ?></th><th><?= te('vSwitch') ?></th><th><?= te('Uplink') ?></th><th>VLAN</th><th><?= te('Adresy IP') ?></th><th>MAC</th><th><?= te('Stan') ?></th></tr></thead>
                <tbody>
                <?php foreach ($nics as $nic): ?>
                    <tr>
                        <td><code><?= e($nic['name'] ?? '') ?></code></td>
                        <td><?= e($nic['network'] ?? ($nic['bridge'] ?? '')) ?></td>
                        <td><?= !empty($nic['vswitch']) && $vm['hypervisor_id'] ? '<a href="' . e(entity_url('hypervisors', (int) $vm['hypervisor_id'], 'tab-hv-network')) . '">' . e($nic['vswitch']) . '</a>' : '' ?></td>
                        <td><?= e(implode(', ', $nic['uplinks'] ?? [])) ?: (!empty($nic['vswitch']) ? '<span class="text-muted">' . te('wewnętrzna') . '</span>' : '') ?></td>
                        <td class="text-nowrap"><?= vlan_valid_tag($nic['vlan'] ?? '') ? vlan_link_by_tag($nic['vlan']) : '<span class="text-muted">' . e(td($nic['vlan_label'] ?? '')) . '</span>' ?></td>
                        <td>
                            <?php foreach ($nic['ips'] ?? [] as $addr): ?><div><?= ip_link($addr['ip'] ?? '') ?></div><?php endforeach; ?>
                            <?php if (empty($nic['ips'])): ?><span class="text-muted small"><?= te('nieznany') ?><?= ($vm['tools_status'] ?? '') === 'guestToolsNotRunning' ? ' (' . te('brak Tools') . ')' : '' ?></span><?php endif; ?>
                        </td>
                        <td><?= e($nic['mac'] ?? '') ?></td>
                        <td><?= !empty($nic['connected']) ? badge(t('podłączona'), 'success') : badge(t('odłączona'), 'secondary') ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php if ($guestIfaces): ?>
            <div class="card-footer">
                <details class="small"><summary class="text-muted"><?= te('Interfejsy wewnątrz systemu (mostki, Docker, tunele):') ?> <?= count($guestIfaces) ?></summary>
                    <div class="mt-2">
                    <?php foreach ($guestIfaces as $iface): ?>
                        <?php foreach ($iface['ips'] ?? [] as $addr): ?><span class="badge badge-light border font-weight-normal mr-1"><?= e(($addr['ip'] ?? '') . (!empty($addr['prefix']) ? '/' . $addr['prefix'] : '')) ?> <span class="text-muted"><?= e($iface['mac'] ?? '') ?></span></span><?php endforeach; ?>
                    <?php endforeach; ?>
                    </div>
                </details>
            </div>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_host_usage_overview(string $entityType, int $id, array $row): string
{
    $agent = (json_decode((string) ($row['stats_json'] ?? ''), true) ?: [])['agent_usage'] ?? [];
    $charts = render_metric_chart(t('Zużycie zasobów (%)'), $entityType, $id, ['cpu_percent' => 'CPU', 'mem_percent' => 'RAM', 'disk_percent' => t('Dysk')]) . render_metric_chart(t('Zajętość partycji (%)'), $entityType, $id, ['disk_used_percent:*' => '']);
    if (!$agent && $charts === '') {
        return '';
    }
    ob_start();
    ?>
    <div class="text-muted small mb-2"><i class="far fa-clock mr-1"></i><?= te('Dane z agenta:') ?> <strong><?= e((string) ($row['stats_at'] ?? '')) ?></strong></div>
    <div class="row">
        <?= render_usage_tile('CPU', $agent['cpu_percent'] ?? null, isset($agent['load1']) ? 'load ' . $agent['load1'] . ' / ' . ($agent['load5'] ?? '') . ' / ' . ($agent['load15'] ?? '') : '', bell: monitor_bell($entityType . 's', $id, 'm:cpu_percent')) ?>
        <?= render_usage_tile('RAM', $agent['memory_percent'] ?? null, isset($agent['memory_used_mb']) ? number_format($agent['memory_used_mb'] / 1024, 1, i18n_dec(), ' ') . ' / ' . number_format(((float) ($agent['memory_total_mb'] ?? 0)) / 1024, 1, i18n_dec(), ' ') . ' GB' : '', bell: monitor_bell($entityType . 's', $id, 'm:mem_percent')) ?>
        <?= render_stat_tile(t('Uptime'), e(format_duration((int) ($agent['uptime_seconds'] ?? 0))) ?: '-', '') ?>
    </div>
    <?= render_range_filter('tab-overview') ?>
    <div class="row"><div class="col-lg-8"><?= $charts ?></div></div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Sieci i VLANy ====================== */

function render_network_members(int $networkId): string
{
    $stmt = db()->prepare('SELECT n.*, v.vlan_tag, v.name AS vlan_name FROM networks n LEFT JOIN vlans v ON v.id = n.vlan_id WHERE n.id = ?');
    $stmt->execute([$networkId]);
    $network = $stmt->fetch();
    if (!$network) {
        return '';
    }
    ipam_sync_comments($network);
    $members = network_members($network);
    // Wpisy ręczne i rezerwacje (także adresy bez urządzenia) pokazują się w tej samej liście.
    $manualStmt = db()->prepare('SELECT * FROM network_addresses WHERE network_id = ?');
    $manualStmt->execute([(int) $network['id']]);
    $manualByIp = [];
    foreach ($manualStmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $manualByIp[(string) $row['ip']] = $row;
    }
    $haveIps = [];
    foreach ($members as $i => $m) {
        $haveIps[$m['ip']] = true;
        $members[$i]['comment'] = (string) ($manualByIp[$m['ip']]['comment'] ?? '');
        if (isset($manualByIp[$m['ip']]) && $manualByIp[$m['ip']]['reserved']) {
            $members[$i]['reserved'] = true;
            $members[$i]['reserved_by'] = (string) $manualByIp[$m['ip']]['reserved_by'];
        }
    }
    foreach ($manualByIp as $ip => $row) {
        if (isset($haveIps[$ip])) {
            continue;
        }
        $members[] = [
            'ip' => (string) $ip, 'type' => '', 'id' => 0,
            'label' => (string) ($row['label'] ?? ''), 'interface' => '', 'mac' => '',
            'source' => $row['reserved'] ? t('rezerwacja') . ' · ' . ($row['reserved_at'] ?? '') : t('ręczny wpis'),
            'reserved' => (bool) $row['reserved'], 'reserved_by' => (string) ($row['reserved_by'] ?? ''),
            'manual' => true,
            'comment' => (string) ($row['comment'] ?? ''),
        ];
    }
    usort($members, fn ($a, $b) => ip2long($a['ip']) <=> ip2long($b['ip']));
    $types = sysmon_entity_types();
    $prefix = str_contains((string) $network['cidr'], '/') ? (int) explode('/', $network['cidr'])[1] : 32;
    $capacity = $prefix >= 31 ? 2 ** (32 - $prefix) : max(0, 2 ** (32 - $prefix) - 2);
    $usedIps = count(array_unique(array_column($members, 'ip')));

    ob_start();
    ?>
    <div id="network-members">
    <div class="row">
        <?= render_stat_tile(t('Adresacja'), '<code>' . e($network['cidr']) . '</code>', $network['gateway'] ? t('brama') . ' ' . $network['gateway'] : '', 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile(t('Znane adresy'), $usedIps . ' <small class="text-muted">/ ' . number_format($capacity, 0, i18n_dec(), ' ') . '</small>', t('zajęte / dostępne w klasie'), 'col-lg-3 col-sm-6') ?>
        <?= render_stat_tile('VLAN', $network['vlan_id'] ? vlan_link_by_tag($network['vlan_tag']) : '<span class="text-muted">' . te('nie przypisano') . '</span>', '', 'col-lg-3 col-sm-6') ?>
    </div>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="100">
            <thead><tr><th><?= te('Adres IP') ?></th><th><?= te('Urządzenie') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Interfejs') ?></th><th>MAC</th><th><?= te('Źródło') ?></th><th><?= te('Komentarz') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($members as $m): ?>
                <tr<?= !empty($m['reserved']) ? ' class="table-primary"' : '' ?>>
                    <td><code><?= e($m['ip']) ?></code><?= $network['gateway'] === $m['ip'] ? ' <span class="badge badge-info">' . te('brama') . '</span>' : '' ?></td>
                    <?php $found = $m['type'] === '' && function_exists('discovery_host_for_ip') ? discovery_host_for_ip((string) $m['ip']) : null; ?>
                    <td><?php if (!empty($m['manual'])): ?><?= e($m['label'] !== '' ? $m['label'] : ($m['reserved'] ? t('zarezerwowany') : t('ręczny wpis'))) ?>
                        <?php elseif ($m['type'] !== ''): ?><?= entity_link($m['type'], (int) $m['id'], $m['label']) ?>
                        <?php elseif ($found): ?><a href="index.php?page=discovery&status=all&host=<?= (int) $found['id'] ?>#host-form" title="<?= te('Szczegóły wykrytego hosta') ?>"><?= $found['hostname'] ? e((string) $found['hostname']) : '<span class="text-muted">' . te('nieznany host') . '</span>' ?> <i class="fas fa-search-plus small"></i></a>
                        <?php elseif (function_exists('discovery_scannable_ip') && discovery_scannable_ip((string) $m['ip'])): ?><a class="text-muted" href="index.php?page=discovery&ip=<?= e(rawurlencode((string) $m['ip'])) ?><?= preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', (string) $m['mac']) ? '&mac=' . e(rawurlencode((string) $m['mac'])) : '' ?>" title="<?= te('Otwórz w wykrytych hostach (opis, skan głęboki, dodanie do ewidencji)') ?>"><?= te('nieznany host') ?> <i class="fas fa-search-plus small"></i></a>
                        <?php else: ?><span class="text-muted"><?= te('nieznany host') ?></span><?php endif; ?></td>
                    <td><?= e($types[$m['type']][1] ?? ($found ? trim(t('wykryty host') . (!empty($found['device_kind']) && function_exists('discovery_kinds') ? ' · ' . (discovery_kinds()[$found['device_kind']] ?? '') : ''), ' ·') : '')) ?></td>
                    <td><?= e($m['interface']) ?></td>
                    <td><?= e($m['mac']) ?></td>
                    <td class="text-muted small"><?= e(td($m['source'])) ?><?= !empty($m['reserved']) && empty($m['manual']) ? ' · ' . te('rezerwacja') . ': ' . e((string) $m['reserved_by']) : '' ?></td>
                    <td class="small"><?= e((string) ($m['comment'] ?? '')) ?></td>
                    <td class="text-right text-nowrap">
                        <?php if (!empty($m['manual']) && user_has('manage_inventory')): ?>
                        <form method="post" action="network_address.php" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć wpis adresu?') ?>);">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                            <input type="hidden" name="network_id" value="<?= (int) $network['id'] ?>">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="ip" value="<?= e((string) $m['ip']) ?>">
                            <input type="hidden" name="return" value="index.php?page=entity&type=networks&action=edit&id=<?= (int) $network['id'] ?>#network-members">
                            <button class="btn btn-xs btn-outline-danger" type="submit"><?= te('Usuń wpis') ?></button>
                        </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$members): ?><tr><td colspan="8" class="text-muted"><?= te('Brak znanych adresów w tej sieci.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function render_vlan_networks(int $vlanId): string
{
    $stmt = db()->prepare('SELECT n.*, dc.name AS dc_name FROM networks n LEFT JOIN data_centers dc ON dc.id = n.data_center_id WHERE n.vlan_id = ? ORDER BY n.cidr');
    $stmt->execute([$vlanId]);
    $networks = $stmt->fetchAll();
    $links = db()->prepare('SELECT nl.*, a.name AS from_name, b.name AS to_name FROM network_links nl JOIN network_devices a ON a.id = nl.from_device_id JOIN network_devices b ON b.id = nl.to_device_id WHERE nl.vlan_id = ?');
    $links->execute([$vlanId]);
    $links = $links->fetchAll();
    $paths = db()->prepare('SELECT sp.*, p.name AS project_name, m.project_id FROM system_paths sp JOIN system_project_map m ON m.business_system_id = sp.business_system_id JOIN projects p ON p.id = m.project_id WHERE sp.vlan_id = ? ORDER BY p.name, sp.sequence_no');
    $paths->execute([$vlanId]);
    $paths = $paths->fetchAll();

    ob_start();
    ?>
    <h6><?= te('Sieci (adresacja) w tym VLANie') ?></h6>
    <div class="table-responsive mb-3"><table class="table table-sm table-hover mb-0">
        <thead><tr><th><?= te('Sieć') ?></th><th>CIDR</th><th><?= te('Brama') ?></th><th><?= te('Serwerownia') ?></th><th><?= te('Znane adresy') ?></th></tr></thead>
        <tbody>
        <?php foreach ($networks as $network): ?>
            <tr><td><?= entity_link('networks', (int) $network['id'], $network['name'], 'network-members') ?></td><td><code><?= e($network['cidr']) ?></code></td><td><?= e($network['gateway']) ?></td><td><?= e($network['dc_name']) ?></td><td><?= count(array_unique(array_column(network_members($network), 'ip'))) ?></td></tr>
        <?php endforeach; ?>
        <?php if (!$networks): ?><tr><td colspan="5" class="text-muted"><?= te('Żadna sieć nie jest przypisana do tego VLANu.') ?></td></tr><?php endif; ?>
        </tbody>
    </table></div>
    <?php if ($links): ?>
        <h6><?= te('Połączenia między urządzeniami') ?></h6>
        <div class="table-responsive mb-3"><table class="table table-sm mb-0"><tbody>
        <?php foreach ($links as $link): ?>
            <tr><td><?= e($link['name']) ?></td><td><?= entity_link('network_devices', (int) $link['from_device_id'], $link['from_name']) ?> <code><?= e($link['from_port']) ?></code></td><td><i class="fas fa-arrows-alt-h text-muted"></i></td><td><?= entity_link('network_devices', (int) $link['to_device_id'], $link['to_name']) ?> <code><?= e($link['to_port']) ?></code></td></tr>
        <?php endforeach; ?>
        </tbody></table></div>
    <?php endif; ?>
    <?php if ($paths): ?>
        <h6><?= te('Ścieżki projektów przechodzące przez ten VLAN') ?></h6>
        <div class="table-responsive"><table class="table table-sm mb-0"><tbody>
        <?php foreach ($paths as $path): ?>
            <tr><td><a href="index.php?page=project&id=<?= (int) $path['project_id'] ?>"><?= e($path['project_name']) ?></a></td><td><?= e($path['from_label']) ?> → <?= e($path['to_label']) ?></td><td><?= e(trim($path['protocol'] . ' ' . $path['port'])) ?></td></tr>
        <?php endforeach; ?>
        </tbody></table></div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Zakładki ====================== */

/**
 * Buduje listę zakładek widoku szczegółów. Każda: [key, label, icon, html, count].
 * Puste panele są pomijane, formularz edycji jest zawsze ostatnią zakładką "Dane".
 */
function entity_detail_tabs(string $type, int $id, string $formHtml, array $row = []): array
{
    // Kolejność: [Przegląd] → Dane → Projekty → panele tematyczne → Osoby/licencje → Zdjęcia → Dostępy.
    $first = [];
    $rest = [];
    $tab = function (array &$list, string $key, string $label, string $icon, string $html, ?int $count = null) {
        if (trim($html) !== '') {
            $list[] = ['key' => $key, 'label' => $label, 'icon' => $icon, 'html' => $html, 'count' => $count];
        }
    };
    $count = function (string $sql, array $params): int {
        $stmt = db()->prepare($sql);
        $stmt->execute($params);
        return (int) $stmt->fetchColumn();
    };
    $memberType = ['network_devices' => 'network_device', 'physical_servers' => 'physical_server', 'hypervisors' => 'hypervisor', 'virtual_machines' => 'virtual_machine'][$type] ?? null;
    $vlanCount = $memberType ? $count('SELECT COUNT(DISTINCT vlan_id) FROM vlan_members WHERE member_type = ? AND member_id = ?', [$memberType, $id]) : 0;
    $allTypes = sysmon_all_types();
    $relationKinds = ['project', 'contact', 'license'];

    // Historia dostępności ("żył / nie żył" przy każdym sprawdzeniu) - pierwsza z zakładek tematycznych.
    if (availability_tracked($type)) {
        $tab($rest, 'availability', t('Dostępność'), 'fas fa-heartbeat', render_availability_panel($type, $id));
    }
    // Kontenery hosta (z agenta/skanu SSH albo przypisane z wykrytych hostów) - zakładka tylko, gdy jakieś są.
    if (in_array($type, CONTAINER_HOST_TYPES, true)) {
        $tab($rest, 'containers', t('Kontenery'), 'fab fa-docker', containers_render_tab($type, $id), containers_count($type, $id) ?: null);
    }

    if ($type === 'hypervisors') {
        $h = hypervisor_context($id);
        $inv = $h['inventory'] ?? [];
        $tab($first, 'overview', t('Przegląd'), 'fas fa-tachometer-alt', render_availability_summary($type, $id) . render_device_card($type, $id) . render_hypervisor_overview($id) . render_entity_scan_card($type, $id));
        $tab($rest, 'hv-vms', t('Maszyny VM'), 'fas fa-desktop', render_hypervisor_vms($id), count($h['vms'] ?? []));
        $tab($rest, 'hv-network', t('Sieć wirtualna'), 'fas fa-project-diagram', render_hypervisor_network($id), count($inv['vswitches'] ?? []) ?: null);
        $tab($rest, 'hv-storage', t('Datastore\'y'), 'fas fa-database', render_hypervisor_storage($id), count($inv['datastores'] ?? []) ?: null);
        $tab($rest, 'vlans', t('VLANy'), 'fas fa-route', render_device_vlans_panel($type, $id) . render_l2_seen_by($type, $id), $vlanCount);
        $tab($rest, 'hv-sensors', t('Czujniki'), 'fas fa-thermometer-half', render_hypervisor_sensors($id), count($inv['sensors'] ?? []) ?: null);
        $tab($rest, 'ports', t('Porty'), 'fas fa-door-open', render_discovered_ports_panel($type, $id), $count('SELECT COUNT(*) FROM discovered_ports WHERE hypervisor_id = ?', [$id]) ?: null);
        $tab($rest, 'console', t('Konsola'), 'fas fa-terminal', render_device_console($type, $id));
        $tab($rest, 'rce', 'RCE', 'fas fa-code', render_rce_device_panel($type, $id));
        $tab($rest, 'geo', t('Położenie'), 'fas fa-map-marker-alt', render_device_geo_panel($type, $id));
    } elseif ($type === 'virtual_machines') {
        $vm = vm_context($id);
        $tab($first, 'overview', t('Przegląd'), 'fas fa-tachometer-alt', render_availability_summary($type, $id) . render_device_card($type, $id) . render_vm_overview($id) . ($vm ? render_agent_hint($vm) : '') . render_entity_scan_card($type, $id));
        $tab($rest, 'vm-network', t('Sieć'), 'fas fa-network-wired', render_vm_hypervisor_nics($id) . render_virtual_machine_interfaces_panel($type, $id) . render_device_vlans_panel($type, $id) . render_l2_seen_by($type, $id), $vlanCount ?: null);
        $tab($rest, 'vm-ports', t('Porty i usługi'), 'fas fa-door-open', render_discovered_ports_panel($type, $id) . '<details class="mt-3"><summary class="text-muted">' . te('Powiązania portów z aplikacjami i ręczne dodawanie') . '</summary><div class="mt-2">' . render_virtual_machine_ports_panel($type, $id) . '</div></details>', $count('SELECT COUNT(*) FROM discovered_ports WHERE virtual_machine_id = ?', [$id]));
        $tab($rest, 'vm-disks', t('Dyski'), 'fas fa-hdd', render_machine_partitions_panel($type, $id), $count('SELECT COUNT(*) FROM virtual_machine_partitions WHERE virtual_machine_id = ?', [$id]));
        $tab($rest, 'console', t('Konsola'), 'fas fa-terminal', render_device_console($type, $id));
        $tab($rest, 'rce', 'RCE', 'fas fa-code', render_rce_device_panel($type, $id));
        $tab($rest, 'geo', t('Położenie'), 'fas fa-map-marker-alt', render_device_geo_panel($type, $id));
    } elseif ($type === 'physical_servers') {
        $tab($first, 'overview', t('Przegląd'), 'fas fa-tachometer-alt', render_availability_summary($type, $id) . render_device_card($type, $id) . render_physical_server_overview($id) . render_entity_scan_card($type, $id));
        $tab($rest, 'ps-virt', t('Wirtualizacja i VM'), 'fas fa-layer-group', render_physical_server_virtualization($id), $count('SELECT COUNT(*) FROM virtual_machines vm JOIN hypervisors h ON h.id = vm.hypervisor_id WHERE h.physical_server_id = ?', [$id]) ?: null);
        $tab($rest, 'vm-disks', t('Dyski'), 'fas fa-hdd', render_machine_partitions_panel($type, $id), $count('SELECT COUNT(*) FROM physical_server_partitions WHERE physical_server_id = ?', [$id]));
        $tab($rest, 'console', t('Konsola'), 'fas fa-terminal', render_device_console($type, $id));
        $tab($rest, 'rce', 'RCE', 'fas fa-code', render_rce_device_panel($type, $id));
        $tab($rest, 'geo', t('Położenie'), 'fas fa-map-marker-alt', render_device_geo_panel($type, $id));
        $tab($rest, 'ports', t('Porty'), 'fas fa-door-open', render_discovered_ports_panel($type, $id), $count('SELECT COUNT(*) FROM discovered_ports WHERE physical_server_id = ?', [$id]) ?: null);
        $tab($rest, 'vlans', t('VLANy'), 'fas fa-route', render_device_vlans_panel($type, $id) . render_l2_seen_by($type, $id), $vlanCount);
    } elseif ($type === 'network_devices') {
        // Interfejsy jako domyślna (pierwsza) zakładka, Przegląd zaraz za nią.
        $ndTabs = netdev_detail_tabs($id);
        $ndTabs = array_merge(
            array_values(array_filter($ndTabs, fn ($t) => $t['key'] === 'nd-interfaces')),
            array_values(array_filter($ndTabs, fn ($t) => $t['key'] !== 'nd-interfaces'))
        );
        foreach ($ndTabs as $t) {
            if ($t['key'] === 'overview') {
                $tab($first, $t['key'], $t['label'], $t['icon'], render_availability_summary($type, $id) . render_device_card($type, $id) . $t['html'] . render_entity_scan_card($type, $id), $t['count'] ?? null);
            } else {
                $tab($rest, $t['key'], $t['label'], $t['icon'], $t['html'], $t['count'] ?? null);
            }
        }
        $tab($rest, 'nd-links', t('Połączenia wykryte'), 'fas fa-link', render_l2_device_links($id), $count('SELECT COUNT(*) FROM l2_links WHERE network_device_id = ?', [$id]) ?: null);
        $tab($rest, 'vlans', t('VLANy'), 'fas fa-route', render_device_vlans_panel($type, $id) . render_l2_seen_by($type, $id), $vlanCount);
        $tab($rest, 'ports', t('Porty'), 'fas fa-door-open', render_discovered_ports_panel($type, $id), $count('SELECT COUNT(*) FROM discovered_ports WHERE network_device_id = ?', [$id]) ?: null);
        $tab($rest, 'nd-console', t('Konsola'), 'fas fa-terminal', render_device_console($type, $id));
        $tab($rest, 'rce', 'RCE', 'fas fa-code', render_rce_device_panel($type, $id));
        $tab($rest, 'geo', t('Położenie'), 'fas fa-map-marker-alt', render_device_geo_panel($type, $id));
    } elseif ($type === 'wifi_networks') {
        $tab($first, 'wifi-detail', t('Sieć, nadajniki i klienci'), 'fas fa-wifi', render_wifi_network_detail($id));
    } elseif ($type === 'network_device_interfaces') {
        $tab($first, 'interface-detail', t('Ruch i urządzenia na porcie'), 'fas fa-chart-line', netdev_interface_detail($id));
    } elseif ($type === 'virtual_machine_networks') {
        $tab($rest, 'ifc-context', t('Sieć wirtualna (vSwitch, portgrupa)'), 'fas fa-project-diagram', render_vm_interface_context($id));
    } elseif ($type === 'networks') {
        $tab($first, 'network-members', t('Adresy w sieci'), 'fas fa-list-ol', render_ipam_panel($id, isset($_GET['block']) ? (int) $_GET['block'] : null) . render_network_members($id) . render_wifi_for('network_id', $id));
    } elseif ($type === 'vlans') {
        $tab($first, 'vlan-members', t('Urządzenia'), 'fas fa-sitemap', render_vlan_members_panel($type, $id), $count('SELECT COUNT(DISTINCT member_type, member_id) FROM vlan_members WHERE vlan_id = ?', [$id]));
        $tab($rest, 'vlan-networks', t('Sieci i połączenia'), 'fas fa-globe-europe', render_vlan_networks($id) . render_wifi_for('vlan_id', $id), $count('SELECT COUNT(*) FROM networks WHERE vlan_id = ?', [$id]) + $count('SELECT COUNT(*) FROM wifi_networks WHERE vlan_id = ?', [$id]));
    } elseif ($type === 'racks') {
        $tab($first, 'rack-layout', t('Układ szafy (U)'), 'fas fa-server', render_rack_elevation($id));
    } elseif ($type === 'data_centers') {
        $tab($rest, 'dc-racks', t('Szafy i sieci'), 'fas fa-server', render_dc_racks($id), $count('SELECT COUNT(*) FROM racks WHERE data_center_id = ?', [$id]));
    } elseif ($type === 'companies') {
        $tab($rest, 'company-people', t('Osoby kontaktowe'), 'fas fa-address-card', render_company_people($id), $count('SELECT COUNT(*) FROM contacts WHERE company_id = ?', [$id]) + relations_count($type, $id, ['contact']));
        $tab($rest, 'company-resources', t('Zasoby firmy'), 'fas fa-sitemap', render_company_resources($id));
        $relationKinds = ['project', 'license'];
    } elseif ($type === 'tags') {
        $tab($rest, 'tag-elements', t('Elementy z tym tagiem'), 'fas fa-tags', render_tag_elements($id), $count('SELECT COUNT(*) FROM entity_tags WHERE tag_id = ?', [$id]));
        $relationKinds = [];
    } elseif ($type === 'projects') {
        $members = project_members($id);
        $tab($first, 'linked', t('Elementy'), 'fas fa-cubes', render_project_elements($id), $count("SELECT COUNT(*) FROM project_links WHERE project_id = ? AND entity_type <> 'documents'", [$id]));
        $tab($first, 'members', t('Uczestnicy'), 'fas fa-users', render_project_members($id, $members), count($members) ?: null);
        $tab($first, 'tasks', t('Zadania'), 'fas fa-tasks', render_tasks_for_project($id), $count('SELECT COUNT(*) FROM tasks WHERE project_id = ?', [$id]) ?: null);
        $relationKinds = ['contact', 'license'];
    } elseif ($type === 'network_zones') {
        $members = zone_members($id);
        $tab($first, 'networks', t('Sieci'), 'fas fa-network-wired', render_zone_networks($id), $count('SELECT COUNT(*) FROM networks WHERE zone_id = ?', [$id]) ?: null);
        $tab($first, 'members', t('Urządzenia i serwery'), 'fas fa-server', render_zone_members($members), count($members) ?: null);
        $relationKinds = [];
    } elseif ($type === 'job_functions') {
        $tab($rest, 'usage', t('Użycie'), 'fas fa-link', render_job_function_usage($id));
        $relationKinds = [];
    } elseif ($type === 'document_types') {
        $relationKinds = [];
    } elseif ($type === 'sim_cards') {
        $relationKinds = [];
    } elseif ($type === 'documents') {
        $tab($first, 'view', t('Treść'), 'fas fa-book-open', render_document_view($id, $row));
        $relationKinds = [];
    } elseif ($type === 'tasks') {
        $relationKinds = [];
    } elseif ($type === 'licenses') {
        $tab($first, 'license-overview', t('Przegląd'), 'fas fa-certificate', render_license_overview($id, $row));
        $tab($rest, 'license-renewals', t('Historia przedłużeń'), 'fas fa-history', render_license_renewals($id), $count('SELECT COUNT(*) FROM license_renewals WHERE license_id = ?', [$id]) ?: null);
        $relationKinds = [];
    } elseif ($type === 'services') {
        $tab($first, 'service-overview', t('Przegląd'), 'fas fa-concierge-bell', render_service_overview($id, $row));
        $relationKinds = [];
    } elseif ($type === 'risks') {
        $tab($first, 'risk-overview', t('Przegląd'), 'fas fa-exclamation-triangle', render_risk_overview($id, $row));
        $tab($rest, 'risk-plan', t('Plan naprawczy'), 'fas fa-route', render_remediation_panel('risk', (string) $id), count(risk_tasks($id)) ?: null);
        $relationKinds = [];
    } elseif ($type === 'contacts') {
        $kind = 'contact';
        $k = relation_kinds()[$kind];
        $tab($rest, 'linked', t('Powiązane elementy'), 'fas fa-link', render_linked_elements($kind, $id), $count("SELECT COUNT(*) FROM {$k['links']} WHERE {$k['fk']} = ?", [$id]));
        if ($type === 'contacts') {
            $tab($rest, 'maintained', t('Odpowiada za utrzymanie'), 'fas fa-user-shield', render_maintained_by($id), versions_maintained_count($id) ?: null);
        }
        $relationKinds = [];
    }

    // Wersje: system, firmware, sprzęt, wykryte oprogramowanie i historia zmian wersji.
    if (isset(versions_types()[$type])) {
        $tab($rest, 'versions', t('Wersje i oprogramowanie'), 'fas fa-code-branch', render_versions_panel($type, $id) . render_package_changes($type, $id), versions_software_count($type, $id) ?: null);
    }

    // --- Dane obiektu: własna nazwa, dostęp do zarządzania, formularz, położenie
    $canEdit = user_can('edit', $type, $id);
    $dataHtml = ($canEdit ? render_alias_form($type, $id) : '')
        . render_tags_editor($type, $id, $canEdit)
        . render_accesses_panel($type, $id, $row, $canEdit)
        . $formHtml
        . ($type === 'data_centers' ? render_dc_location_panel($row) : '');

    $tabs = $first;
    $tabs[] = ['key' => 'form', 'label' => $first ? t('Dane i edycja') : t('Dane'), 'icon' => 'fas fa-edit', 'html' => $dataHtml, 'count' => null];

    if (isset(sysmon_entity_types()[$type])) {
        $tabs[] = ['key' => 'projects', 'label' => t('Projekty'), 'icon' => 'fas fa-folder-open', 'html' => render_entity_projects($type, $id), 'count' => relations_count($type, $id, ['project']) ?: null];
        $relationKinds = array_values(array_diff($relationKinds, ['project']));
    } elseif ($type === 'sim_cards') {
        $tabs[] = ['key' => 'projects', 'label' => t('Projekty'), 'icon' => 'fas fa-folder-open', 'html' => render_sim_projects($id, $row), 'count' => count(sim_project_ids($id)) ?: null];
    }
    if (isset(sim_device_types()[$type]) && ($sim = sim_for_device($type, $id))) {
        $tabs[] = ['key' => 'sim', 'label' => t('Karta SIM'), 'icon' => 'fas fa-sim-card', 'html' => render_sim_card_box($sim), 'count' => null];
    }
    if (isset(task_device_types()[$type])) {
        $deviceTasks = tasks_for_element($type, $id);
        $tabs[] = ['key' => 'tasks', 'label' => t('Zadania'), 'icon' => 'fas fa-tasks', 'html' => render_tasks_for_element($type, $id, $deviceTasks), 'count' => count($deviceTasks) ?: null];
    }
    if ($type === 'projects' || isset(document_element_types()[$type])) {
        $docs = documents_for($type, $id);
        $tabs[] = ['key' => 'documents', 'label' => t('Dokumentacja'), 'icon' => 'fas fa-book', 'html' => render_documents_panel($type, $id, $docs), 'count' => count($docs) ?: null];
    } elseif ($type === 'documents') {
        $files = attachments_for('documents', $id);
        $tabs[] = ['key' => 'files', 'label' => t('Załączniki'), 'icon' => 'fas fa-paperclip', 'html' => render_document_files($id, $files), 'count' => count($files) ?: null];
    }
    foreach ($rest as $t) {
        $tabs[] = $t;
    }
    if (function_exists('access_paths_for_entity') && isset($allTypes[$type])) {
        $paths = access_paths_for_entity($type, $id);
        if ($paths) {
            layout_add_style('assets/paths.css?v=1');
            $html = '';
            foreach ($paths as $path) {
                $html .= '<h6 class="mt-2"><a href="index.php?page=paths&id=' . (int) $path['id'] . '"><i class="fas fa-shoe-prints mr-1 text-muted"></i>' . e((string) $path['name']) . '</a></h6>' . render_access_path_chain((int) $path['id']);
            }
            $tabs[] = ['key' => 'paths', 'label' => t('Ścieżki dostępu'), 'icon' => 'fas fa-shoe-prints', 'html' => $html, 'count' => count($paths)];
        }
    }
    if (isset($allTypes[$type]) && in_array('license', $relationKinds, true)) {
        // Licencje mają własną zakładkę (moduł Licencje), osobno od osób kontaktowych.
        $relationKinds = array_values(array_diff($relationKinds, ['license']));
        $tabs[] = ['key' => 'licenses', 'label' => t('Licencje'), 'icon' => 'fas fa-certificate', 'html' => render_element_licenses($type, $id), 'count' => count(license_ids_for_element($type, $id)) ?: null];
    }
    if ((isset($allTypes[$type]) || $type === 'licenses') && !in_array($type, ['services', 'risks', 'contacts', 'tags', 'tasks', 'documents'], true)) {
        $serviceCount = count(service_ids_for_element($type, $id));
        if ($serviceCount || user_type_visible('services')) {
            $tabs[] = ['key' => 'services', 'label' => t('Usługi'), 'icon' => 'fas fa-concierge-bell', 'html' => render_element_services($type, $id), 'count' => $serviceCount ?: null];
        }
    }
    if (isset($allTypes[$type]) && $relationKinds) {
        $labels = ['project' => t('Projekty'), 'contact' => t('osoby'), 'license' => t('licencje')];
        $label = implode(', ', array_map(fn ($kind) => $labels[$kind], $relationKinds));
        $label = mb_strtoupper(mb_substr($label, 0, 1)) . mb_substr($label, 1);
        $tabs[] = ['key' => 'relations', 'label' => $label, 'icon' => 'fas fa-folder-open', 'html' => render_relations_tab($type, $id, $relationKinds), 'count' => relations_count($type, $id, $relationKinds) ?: null];
    }
    if (in_array($type, ['racks', 'physical_servers', 'network_devices', 'data_centers'], true)) {
        $tabs[] = ['key' => 'photos', 'label' => t('Zdjęcia'), 'icon' => 'fas fa-camera', 'html' => render_photos_panel($type, $id), 'count' => count(attachments_for($type, $id)) ?: null];
    }
    $access = render_resource_access_panel($type, $id);
    if (trim($access) !== '') {
        $tabs[] = ['key' => 'resource-access', 'label' => t('Konta i dostępy'), 'icon' => 'fas fa-key', 'html' => $access, 'count' => null];
    }
    if (($security = render_security_tab($type, $id)) !== '') {
        $tabs[] = ['key' => 'security', 'label' => t('Bezpieczeństwo'), 'icon' => 'fas fa-shield-alt', 'html' => $security, 'count' => null];
    }
    if (isset(MONITOR_TYPES[$type])) {
        $active = count(array_filter(monitors_for($type, $id), fn ($m) => $m['state'] === 'alert'));
        $tabs[] = ['key' => 'monitor', 'label' => t('Monitorowanie') . ($active ? ' (' . t('alarm') . ')' : ''), 'icon' => $active ? 'fas fa-bell text-danger' : 'fas fa-bell', 'html' => render_monitor_tab($type, $id), 'count' => count(monitors_for($type, $id)) ?: null];
    }
    return $tabs;
}

function render_detail_tabs(array $tabs): string
{
    if (count($tabs) === 1) {
        return $tabs[0]['html'];
    }
    ob_start();
    ?>
    <div class="card card-primary card-outline card-outline-tabs sysmon-tabs">
        <div class="card-header p-0 border-bottom-0">
            <ul class="nav nav-tabs" role="tablist">
                <?php foreach ($tabs as $index => $tab): ?>
                    <li class="nav-item">
                        <a class="nav-link <?= $index === 0 ? 'active' : '' ?>" data-toggle="pill" href="#tab-<?= e($tab['key']) ?>" role="tab">
                            <i class="<?= e($tab['icon']) ?> mr-1"></i><?= e($tab['label']) ?><?= $tab['count'] ? ' <span class="badge badge-light border ml-1">' . (int) $tab['count'] . '</span>' : '' ?>
                        </a>
                    </li>
                <?php endforeach; ?>
            </ul>
        </div>
        <div class="card-body">
            <div class="tab-content">
                <?php foreach ($tabs as $index => $tab): ?>
                    <div class="tab-pane <?= $index === 0 ? 'active' : '' ?>" id="tab-<?= e($tab['key']) ?>" role="tabpanel"><?= $tab['html'] ?></div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}
