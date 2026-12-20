<?php

/**
 * Szybki podgląd elementu: karta z najważniejszymi danymi otwierana ikoną przy linku,
 * bez wchodzenia na podstronę. Treść zwraca app/pages/peek.php (AJAX), z kontrolą uprawnień.
 */

/** Ikona podglądu doklejana za linkiem do szczegółów. */
function peek_button(string $type, int $id, string $label = ''): string
{
    if ($id <= 0) {
        return '';
    }
    return ' <button type="button" class="peek-btn js-peek" data-peek-type="' . e($type) . '" data-peek-id="' . $id . '" title="' . te('Szybki podgląd') . '" aria-label="' . te('Szybki podgląd') . ($label !== '' ? ': ' . e($label) : '') . '"><i class="far fa-eye"></i></button>';
}

function peek_badges(string $type, int $id): string
{
    $html = '';
    $allTags = tags_all();
    foreach (entity_tag_ids($type, $id) as $tagId) {
        if (isset($allTags[$tagId])) {
            $html .= tag_badge($allTags[$tagId], 'mr-1');
        }
    }
    return $html;
}

function peek_projects(string $type, int $id): string
{
    if (!isset(sysmon_entity_types()[$type])) {
        return '';
    }
    $names = [];
    foreach (entity_projects($type, $id) as $row) {
        $names[(int) $row['id']] = $row['name'];
    }
    foreach (entity_indirect_projects($type, $id) as $row) {
        $names[(int) $row['id']] = $row['name'];
    }
    $html = '';
    foreach ($names as $projectId => $name) {
        $html .= '<a class="badge badge-info font-weight-normal mr-1" href="index.php?page=entity&type=projects&action=edit&id=' . (int) $projectId . '">' . e($name) . '</a>';
    }
    return $html;
}

function peek_count(string $sql, array $params): int
{
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    return (int) $stmt->fetchColumn();
}

/** Pola z definicji encji (bez haseł i długich tekstów technicznych) - podgląd dla typów bez własnego układu. */
function peek_generic_facts(string $type, array $row, array $skip = []): array
{
    $def = entity_definition($type);
    $facts = [];
    foreach ($def['fields'] ?? [] as $field => $meta) {
        $value = $row[$field] ?? null;
        if ($value === null || $value === '' || in_array($field, $skip, true) || in_array($meta['type'] ?? '', ['secret', 'html'], true) || in_array($field, ['license_key', 'detected_services', 'installed_packages'], true)) {
            continue;
        }
        if (($meta['type'] ?? '') === 'select') {
            $refTypes = sysmon_all_types();
            $html = isset($refTypes[$meta['ref']]) ? entity_link($meta['ref'], (int) $value) : e(row_label((int) $value, $meta['ref'], $meta['label_field'] ?? 'name'));
        } elseif (($meta['type'] ?? '') === 'select_static') {
            $html = e((string) ($meta['options'][$value] ?? $value));
        } elseif (in_array($field, ['ip_address', 'management_ip'], true)) {
            $html = ip_link((string) $value);
        } elseif (($meta['type'] ?? '') === 'email') {
            $html = '<a href="mailto:' . e((string) $value) . '">' . e((string) $value) . '</a>';
        } else {
            $text = (string) $value;
            $html = nl2br(e(mb_strlen($text) > 220 ? mb_substr($text, 0, 220) . '…' : $text));
        }
        $label = preg_replace('/\s*\(.*$/u', '', (string) $meta['label']);
        $facts[$label] = $html;
        if (count($facts) >= 14) {
            break;
        }
    }
    return $facts;
}

/**
 * Zwraca dane podglądu: ['title', 'kind', 'icon', 'subtitle', 'facts' => [etykieta => html], 'extra' => html, 'url'].
 */
function entity_peek(string $type, int $id): ?array
{
    $types = sysmon_all_types();
    $def = entity_definition($type);
    if (!$def || $id <= 0) {
        return null;
    }
    $safe = preg_replace('/[^a-z0-9_]/i', '', (string) $def['table']);
    $stmt = db()->prepare("SELECT * FROM {$safe} WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        return null;
    }
    $labelField = $types[$type][0] ?? (isset($row['name']) ? 'name' : null);
    $name = $labelField ? (string) ($row[$labelField] ?? '') : '';
    $alias = isset($types[$type]) ? entity_alias($type, $id) : null;
    $peek = [
        'title' => $alias ?? ($name !== '' ? $name : $def['singular'] . ' #' . $id),
        'kind' => $def['singular'],
        'icon' => $types[$type][2] ?? 'fas fa-file-alt',
        'subtitle' => $alias !== null && $name !== '' && $name !== $alias ? t('nazwa w ewidencji') . ': ' . $name : '',
        'facts' => [],
        'extra' => '',
        'url' => entity_url($type, $id),
    ];
    $facts = [];

    if ($type === 'virtual_machines') {
        $vm = vm_context($id);
        $u = $vm['stats']['usage'] ?? [];
        $facts = [
            t('Stan') => power_state_badge($vm['power_state']) . ' ' . tools_badge($vm['tools_status']),
            t('Wirtualizator') => $vm['hypervisor_id'] ? entity_link('hypervisors', (int) $vm['hypervisor_id'], $vm['hypervisor_name']) : '',
            t('System') => e((string) ($vm['guest_os'] ?: $vm['os_type'])),
            t('Hostname') => e((string) $vm['guest_hostname']),
            t('Adres IP') => ip_link($vm['ip_address']),
            t('Zasoby') => e(trim(($vm['cpu_count'] ? (int) $vm['cpu_count'] . ' vCPU' : '') . ($vm['ram_gb'] ? ' · ' . (int) $vm['ram_gb'] . ' GB RAM' : '') . ($vm['storage_gb'] ? ' · ' . (int) $vm['storage_gb'] . ' ' . t('GB dysk') : ''), ' ·')),
            'CPU' => $vm['cpu_usage_percent'] !== null ? usage_bar($vm['cpu_usage_percent']) : '',
            'RAM' => $vm['memory_usage_percent'] !== null ? usage_bar($u['memory_percent'] ?? $vm['memory_usage_percent']) : '',
            t('Dyski') => $vm['disk_usage_percent'] !== null ? usage_bar($vm['disk_usage_percent']) : '',
            t('Uptime') => e(format_duration((int) $vm['uptime_seconds'])),
            t('Dane z') => e((string) ($vm['stats_at'] ?: $vm['last_agent_scan_at'])),
        ];
    } elseif ($type === 'hypervisors') {
        $h = hypervisor_context($id);
        $s = $h['inventory']['summary'] ?? [];
        $facts = [
            t('Typ / wersja') => e((string) ($s['product'] ?? (strtoupper((string) $h['type']) . ' ' . $h['version']))),
            t('Serwer fizyczny') => $h['physical_server_id'] ? entity_link('physical_servers', (int) $h['physical_server_id'], $h['server_name']) : '',
            t('Sprzęt') => e(trim(($h['vendor'] ?? '') . ' ' . ($h['model'] ?? ''))),
            t('IP zarządzania') => ip_link($h['management_ip']),
            'CPU' => $h['cpu_usage_percent'] !== null ? usage_bar($h['cpu_usage_percent']) : '',
            'RAM' => $h['memory_usage_percent'] !== null ? usage_bar($h['memory_usage_percent']) : '',
            t('Datastore') => $h['storage_usage_percent'] !== null ? usage_bar($h['storage_usage_percent']) : '',
            t('Maszyny VM') => $h['vm_total'] !== null ? '<a href="' . e(entity_url('hypervisors', $id, 'tab-hv-vms')) . '">' . (int) $h['vm_running'] . ' ' . te('włączonych z') . ' ' . (int) $h['vm_total'] . '</a>' : '',
            t('Pobór mocy') => !empty($s['power_watts']) ? (int) $s['power_watts'] . ' W' : '',
            t('Ostatni skan') => e((string) $h['last_agent_scan_at']),
        ];
    } elseif ($type === 'physical_servers') {
        $loc = db()->prepare('SELECT r.id AS rack_id, r.name AS rack_name, dc.id AS dc_id, dc.name AS dc_name FROM racks r LEFT JOIN data_centers dc ON dc.id = r.data_center_id WHERE r.id = ?');
        $loc->execute([(int) ($row['rack_id'] ?? 0)]);
        $loc = $loc->fetch() ?: [];
        $hv = db()->prepare('SELECT id, name, type, vm_running, vm_total FROM hypervisors WHERE physical_server_id = ? ORDER BY id LIMIT 1');
        $hv->execute([$id]);
        $hv = $hv->fetch() ?: null;
        $facts = [
            t('Sprzęt') => e(trim($row['vendor'] . ' ' . $row['model'])) . ($row['serial_number'] ? ' <span class="text-muted">S/N ' . e($row['serial_number']) . '</span>' : ''),
            t('Procesor') => e((string) $row['cpu']),
            t('Pamięć') => $row['ram_gb'] ? (int) $row['ram_gb'] . ' GB' : '',
            t('Lokalizacja') => (!empty($loc['dc_id']) ? entity_link('data_centers', (int) $loc['dc_id'], $loc['dc_name']) . ' › ' : '') . (!empty($loc['rack_id']) ? entity_link('racks', (int) $loc['rack_id'], $loc['rack_name'], 'tab-rack-layout') : '') . ($row['rack_u_start'] ? ' <span class="badge badge-light border">U' . (int) $row['rack_u_start'] . '</span>' : ''),
            t('IP zarządzania') => ip_link($row['management_ip']),
            t('Wirtualizator') => $hv ? entity_link('hypervisors', (int) $hv['id'], $hv['name']) . ($hv['vm_total'] !== null ? ' <span class="text-muted">' . (int) $hv['vm_running'] . ' / ' . (int) $hv['vm_total'] . ' VM</span>' : '') : '',
            t('Dostępy') => ($n = count(accesses_for($type, $id))) ? '<a href="' . e(entity_url($type, $id, 'management')) . '">' . $n . ' ' . te('zapisanych') . '</a>' : '',
            t('Ostatni skan') => e((string) $row['last_agent_scan_at']),
        ];
    } elseif ($type === 'network_devices') {
        $loc = db()->prepare('SELECT id, name FROM racks WHERE id = ?');
        $loc->execute([(int) ($row['rack_id'] ?? 0)]);
        $rack = $loc->fetch() ?: null;
        $facts = [
            t('Rodzaj') => e(['switch' => t('Switch'), 'router' => t('Router'), 'firewall' => t('Firewall')][$row['type']] ?? (string) $row['type']),
            t('Sprzęt') => e(trim($row['vendor'] . ' ' . $row['model'])) . ($row['serial_number'] ? ' <span class="text-muted">S/N ' . e($row['serial_number']) . '</span>' : ''),
            t('Oprogramowanie') => e((string) ($row['firmware'] ?? '')),
            t('IP zarządzania') => ip_link($row['management_ip']),
            'CPU' => isset($row['cpu_usage_percent']) && $row['cpu_usage_percent'] !== null ? usage_bar($row['cpu_usage_percent']) : '',
            'RAM' => isset($row['memory_usage_percent']) && $row['memory_usage_percent'] !== null ? usage_bar($row['memory_usage_percent']) : '',
            t('Interfejsy') => ($n = peek_count('SELECT COUNT(*) FROM network_device_interfaces WHERE network_device_id = ?', [$id])) ? '<a href="' . e(entity_url($type, $id, 'tab-nd-interfaces')) . '">' . $n . '</a>' : '',
            'VLANy' => ($n = peek_count('SELECT COUNT(DISTINCT vlan_id) FROM vlan_members WHERE member_type = "network_device" AND member_id = ?', [$id])) ? '<a href="' . e(entity_url($type, $id, 'tab-vlans')) . '">' . $n . '</a>' : '',
            t('Szafa') => $rack ? entity_link('racks', (int) $rack['id'], $rack['name'], 'tab-rack-layout') . ($row['rack_unit'] ? ' <span class="text-muted">' . e($row['rack_unit']) . '</span>' : '') : '',
            t('Uptime') => e((string) ($row['uptime'] ?? '')),
            t('Ostatni skan') => e((string) ($row['last_scan_at'] ?? '')),
        ];
    } elseif ($type === 'networks') {
        $members = network_members($row);
        // Lista w podglądzie pokazuje tylko elementy, które użytkownik może oglądać.
        $known = array_slice(array_filter($members, fn ($m) => $m['type'] !== '' && user_can('view', $m['type'], (int) $m['id'])), 0, 8);
        $list = '';
        foreach ($known as $m) {
            $list .= '<div><code>' . e($m['ip']) . '</code> ' . entity_link($m['type'], (int) $m['id'], $m['label']) . '</div>';
        }
        $facts = [
            t('Adresacja') => '<code>' . e((string) $row['cidr']) . '</code>',
            t('Brama') => e((string) $row['gateway']),
            'VLAN' => $row['vlan_id'] ? entity_link('vlans', (int) $row['vlan_id']) : '',
            t('Serwerownia') => $row['data_center_id'] ? entity_link('data_centers', (int) $row['data_center_id']) : '',
            t('Przeznaczenie') => e((string) ($row['purpose'] ?? '')),
            t('Strefa sieciowa') => zone_badge((int) ($row['zone_id'] ?? 0)),
            t('Znane adresy') => '<a href="' . e(entity_url($type, $id, 'network-members')) . '">' . count(array_unique(array_column($members, 'ip'))) . '</a>',
        ];
        $peek['extra'] = $list !== '' ? '<div class="peek-section-title">' . te('Urządzenia w sieci') . (count($members) > count($known) ? ' (' . te('pierwsze') . ' ' . count($known) . ')' : '') . '</div>' . $list : '';
    } elseif ($type === 'vlans') {
        $peek['title'] = 'VLAN ' . $row['vlan_tag'] . ($row['name'] !== 'VLAN ' . $row['vlan_tag'] ? ' · ' . $row['name'] : '');
        $stmt = db()->prepare('SELECT DISTINCT member_type, member_id FROM vlan_members WHERE vlan_id = ? ORDER BY FIELD(member_type, "network_device", "physical_server", "hypervisor", "virtual_machine"), member_id LIMIT 9');
        $stmt->execute([$id]);
        $list = '';
        $typeMap = ['network_device' => 'network_devices', 'physical_server' => 'physical_servers', 'hypervisor' => 'hypervisors', 'virtual_machine' => 'virtual_machines'];
        foreach (array_slice($stmt->fetchAll(), 0, 8) as $member) {
            if (user_can('view', $typeMap[$member['member_type']], (int) $member['member_id'])) {
                $list .= '<div>' . entity_link($typeMap[$member['member_type']], (int) $member['member_id']) . '</div>';
            }
        }
        $nets = db()->prepare('SELECT id, name, cidr FROM networks WHERE vlan_id = ? ORDER BY cidr LIMIT 5');
        $nets->execute([$id]);
        $netHtml = '';
        foreach ($nets->fetchAll() as $net) {
            $netHtml .= '<div>' . entity_link('networks', (int) $net['id'], $net['name'] . ' · ' . $net['cidr'], 'network-members') . '</div>';
        }
        $devices = peek_count('SELECT COUNT(DISTINCT member_type, member_id) FROM vlan_members WHERE vlan_id = ?', [$id]);
        $facts = [
            t('Numer') => '<strong>' . (int) $row['vlan_tag'] . '</strong>',
            t('Podsieć') => e((string) $row['subnet']),
            t('Brama') => e((string) $row['gateway']),
            t('Urządzenia') => '<a href="' . e(entity_url($type, $id, 'vlan-members')) . '">' . $devices . '</a>',
            t('Sieci') => $netHtml,
            t('Notatki') => e(td((string) $row['notes'])),
        ];
        $peek['extra'] = $list !== '' ? '<div class="peek-section-title">' . te('Urządzenia w VLANie') . ($devices > 8 ? ' (' . te('pierwsze 8') . ')' : '') . '</div>' . $list : '';
    } elseif ($type === 'projects') {
        $contacts = '';
        foreach (relation_rows('contact', $type, $id) as $c) {
            $contacts .= '<div>' . entity_link('contacts', (int) $c['target_id'], $c['name']) . ($c['role'] ? ' <span class="text-muted">' . e($c['role']) . '</span>' : '') . '</div>';
        }
        $facts = [
            t('Firma') => $row['company_id'] ? entity_link('companies', (int) $row['company_id']) : '',
            t('Krytyczność') => criticality_badge($row['criticality']),
            t('Właściciel') => e((string) $row['owner']),
            t('Osoby') => $contacts,
            t('Adres') => !empty($row['url']) ? '<a href="' . e($row['url']) . '" target="_blank" rel="noopener noreferrer">' . e($row['url']) . '</a>' : '',
            'Support' => e(trim(($row['support_email'] ?? '') . ' ' . ($row['support_phone'] ?? ''))),
            'Remedy ID' => e((string) $row['remedy_id']),
            t('Elementy') => (string) peek_count('SELECT COUNT(*) FROM project_links WHERE project_id = ? AND entity_type <> "documents"', [$id]),
            t('Zadania') => (string) peek_count("SELECT COUNT(*) FROM tasks WHERE project_id = ? AND status <> 'done'", [$id]) . ' ' . t('niezakończonych'),
            t('Opis') => nl2br(e(mb_substr((string) $row['description'], 0, 260))),
        ];
        $peek['extra'] = '<a class="btn btn-xs btn-info mt-2" href="index.php?page=project&id=' . $id . '"><i class="fas fa-project-diagram mr-1"></i>' . te('Mapa zależności') . '</a>';
    } elseif ($type === 'tasks') {
        $facts = [
            t('Projekt') => entity_link('projects', (int) $row['project_id']),
            t('Status') => task_status_badge($row['status']),
            t('Wykonanie') => task_progress_html($row),
            t('Start') => e(task_when($row, 'start')),
            t('Stop') => task_end_html($row),
            t('Osoby') => task_people_html($id),
            t('Nadrzędne') => task_links_html(task_parents($id)),
            t('Zależne') => task_links_html(task_children($id)),
            t('Urządzenia') => task_devices_html($id),
            t('Opis') => nl2br(e(mb_substr((string) $row['description'], 0, 260))),
        ];
    } elseif ($type === 'applications') {
        $facts = [
            t('Rodzaj') => e(trim($row['type'] . ' ' . $row['version'])),
            t('Port') => $row['port'] ? (int) $row['port'] : '',
            t('Maszyna VM') => $row['virtual_machine_id'] ? entity_link('virtual_machines', (int) $row['virtual_machine_id']) : '',
            t('Konfiguracja') => $row['config_path'] ? '<code>' . e($row['config_path']) . '</code>' : '',
            t('Notatki') => nl2br(e(mb_substr(td((string) $row['notes']), 0, 220))),
        ];
    } elseif ($type === 'racks') {
        $items = rack_items($id);
        $used = 0;
        $list = '';
        usort($items, fn ($a, $b) => ($b['u_start'] ?? 0) <=> ($a['u_start'] ?? 0));
        foreach (array_slice($items, 0, 10) as $item) {
            $used += $item['u_start'] ? $item['u_height'] : 0;
            if (!user_can('view', $item['type'], (int) $item['id'])) {
                continue;
            }
            $list .= '<div>' . ($item['u_start'] ? '<span class="badge badge-light border mr-1">U' . (int) $item['u_start'] . '</span>' : '') . entity_link($item['type'], (int) $item['id'], $item['name']) . '</div>';
        }
        $facts = [
            t('Serwerownia') => $row['data_center_id'] ? entity_link('data_centers', (int) $row['data_center_id']) : '',
            t('Rząd / strefa') => e((string) $row['row_label']),
            t('Wysokość') => $row['height_u'] ? (int) $row['height_u'] . 'U' . ($used ? ' <span class="text-muted">' . tf('zajęte ok. {used}U', ['used' => $used]) . '</span>' : '') : '',
            t('Elementy') => '<a href="' . e(entity_url($type, $id, 'tab-rack-layout')) . '">' . count($items) . '</a>',
        ];
        $peek['extra'] = $list !== '' ? '<div class="peek-section-title">' . te('W szafie') . '</div>' . $list : '';
    } elseif ($type === 'data_centers') {
        $facts = [
            t('Firma') => $row['company_id'] ? entity_link('companies', (int) $row['company_id']) : '',
            t('Adres') => e(trim(implode(', ', array_filter([$row['address'] ?? '', trim(($row['postal_code'] ?? '') . ' ' . ($row['city'] ?? '')), $row['country'] ?? ''])))),
            t('Kontakt') => e(trim(($row['contact_email'] ?? '') . ' ' . ($row['contact_phone'] ?? ''))),
            t('Szafy') => (string) peek_count('SELECT COUNT(*) FROM racks WHERE data_center_id = ?', [$id]),
            t('Sieci') => (string) peek_count('SELECT COUNT(*) FROM networks WHERE data_center_id = ?', [$id]),
            t('Wejście') => nl2br(e(mb_substr((string) ($row['access_info'] ?? ''), 0, 220))),
        ];
    } elseif ($type === 'licenses') {
        $facts = peek_generic_facts($type, $row, ['valid_to']);
        $facts = [t('Ważność') => license_status_badge($row['valid_to'] ?: null)] + $facts;
    } else {
        $facts = peek_generic_facts($type, $row, [$labelField ?? '']);
    }

    if (isset($types[$type])) {
        $facts[t('Projekty')] = peek_projects($type, $id);
        $facts[t('Tagi')] = peek_badges($type, $id);
    }
    $peek['facts'] = array_filter($facts, fn ($value) => $value !== null && $value !== '');
    return $peek;
}

function render_entity_peek(string $type, int $id): string
{
    $peek = entity_peek($type, $id);
    if (!$peek) {
        return '<div class="peek-body text-muted">' . te('Nie znaleziono elementu.') . '</div>';
    }
    ob_start();
    ?>
    <div class="peek-head">
        <div class="peek-kind"><i class="<?= e($peek['icon']) ?> mr-1"></i><?= e($peek['kind']) ?></div>
        <div class="peek-title"><?= e($peek['title']) ?></div>
        <?php if ($peek['subtitle'] !== ''): ?><div class="peek-subtitle"><?= e($peek['subtitle']) ?></div><?php endif; ?>
    </div>
    <div class="peek-body">
        <?php if ($peek['facts']): ?>
            <dl class="peek-facts">
                <?php foreach ($peek['facts'] as $label => $value): ?>
                    <dt><?= e($label) ?></dt><dd><?= $value ?></dd>
                <?php endforeach; ?>
            </dl>
        <?php else: ?>
            <div class="text-muted"><?= te('Brak dodatkowych danych.') ?></div>
        <?php endif; ?>
        <?= $peek['extra'] ?>
    </div>
    <div class="peek-foot">
        <a class="btn btn-sm btn-primary" href="<?= e($peek['url']) ?>"><i class="fas fa-external-link-alt mr-1"></i><?= te('Otwórz pełne dane') ?></a>
    </div>
    <?php
    return (string) ob_get_clean();
}
