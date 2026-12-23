<?php

// Funkcje karty elementu (pola formularza, komórki listy, panele zakładek, usuwanie z zależnościami) - używane przez
// stronę elementu i przez kartę wykrytego hosta powiązanego z elementem.

function render_field(string $field, array $meta, mixed $value): string
{
    $required = !empty($meta['required']) ? ' required' : '';
    $value = (string) ($value ?? ($meta['default'] ?? ''));

    if ($meta['type'] === 'textarea') {
        return '<textarea class="form-control" rows="4" name="' . e($field) . '" id="' . e($field) . '"' . $required . '>' . e($value) . '</textarea>';
    }

    if (($meta['choices'] ?? '') === 'vendor') {
        return render_vendor_field($field, $value);
    }

    if ($meta['type'] === 'select') {
        $labelField = $meta['label_field'] ?? 'name';
        $html = '<select class="form-control" name="' . e($field) . '" id="' . e($field) . '"' . $required . '>';
        $html .= '<option value="">- ' . te('wybierz') . ' -</option>';
        foreach (option_rows($meta['ref'], $labelField) as $option) {
            $selected = ((string) $option['id'] === $value) ? ' selected' : '';
            $html .= '<option value="' . (int) $option['id'] . '"' . $selected . '>' . e($option['label']) . '</option>';
        }
        return $html . '</select>';
    }

    if ($meta['type'] === 'select_static') {
        $html = '<select class="form-control" name="' . e($field) . '" id="' . e($field) . '"' . $required . '>';
        $html .= '<option value="">- ' . te('wybierz') . ' -</option>';
        foreach ($meta['options'] as $optionValue => $label) {
            $selected = ((string) $optionValue === $value) ? ' selected' : '';
            $html .= '<option value="' . e($optionValue) . '"' . $selected . '>' . e($label) . '</option>';
        }
        return $html . '</select>';
    }

    $type = $meta['type'] ?? 'text';
    if ($type === 'html') {
        return render_html_editor($field, $value);
    }
    if ($type === 'secret') {
        // Hasła nigdy nie trafiają do HTML - pole jest puste, a wpisanie nowej wartości ją podmienia.
        return '<input class="form-control" type="password" name="' . e($field) . '" id="' . e($field) . '" value="" autocomplete="new-password" placeholder="' . ($value !== '' ? te('zapisane - wpisz, aby zmienić') : '') . '">';
    }
    $extra = (isset($meta['placeholder']) ? ' placeholder="' . e((string) $meta['placeholder']) . '"' : '') . (isset($meta['pattern']) ? ' pattern="' . e((string) $meta['pattern']) . '"' : '');
    return '<input class="form-control" type="' . e($type) . '" name="' . e($field) . '" id="' . e($field) . '" value="' . e($value) . '"' . $required . $extra . '>';
}

/**
 * Usuwa element razem ze wszystkim, co należy tylko do niego (także do elementów podrzędnych usuwanych kaskadowo).
 * Zwraca krótki opis tego, co zniknęło i co celowo zostało - do komunikatu po usunięciu.
 */
function delete_entity_with_dependencies(string $type, int $id, array $def): string
{
    $pdo = db();
    $pdo->beginTransaction();

    try {
        $report = delete_owned_dependencies($pdo, $type, $id);

        $stmt = $pdo->prepare('DELETE FROM ' . $def['table'] . ' WHERE id = ?');
        $stmt->execute([$id]);

        $pdo->commit();
        return $report;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

/**
 * Usuwa firmę / projekt razem z elementami z planu (cleanup_cascade_plan) - w jednej transakcji.
 * Elementy, do których użytkownik nie ma prawa usuwania, są pomijane. Zwraca komunikat dla użytkownika.
 */
function delete_cascade(string $type, int $id, array $def, array $plan): string
{
    $pdo = db();
    $GLOBALS['sysmon_delete_notes'] = [];
    $counts = [];
    $skipped = 0;
    $pdo->beginTransaction();
    try {
        foreach (cleanup_delete_order() as $itemType) {
            $itemDef = entity_definition($itemType);
            if (!$itemDef) {
                continue;
            }
            $exists = $pdo->prepare('SELECT 1 FROM ' . $itemDef['table'] . ' WHERE id = ?');
            $remove = $pdo->prepare('DELETE FROM ' . $itemDef['table'] . ' WHERE id = ?');
            foreach (array_keys($plan['delete'][$itemType] ?? []) as $itemId) {
                $exists->execute([$itemId]);
                if (!$exists->fetchColumn()) {
                    continue;   // zniknął już razem z elementem nadrzędnym
                }
                if (!user_can('delete', $itemType, (int) $itemId)) {
                    $skipped++;
                    continue;
                }
                delete_owned_dependencies($pdo, $itemType, (int) $itemId);
                $remove->execute([$itemId]);
                $counts[$itemType] = ($counts[$itemType] ?? 0) + 1;
            }
        }
        delete_owned_dependencies($pdo, $type, $id);
        $pdo->prepare('DELETE FROM ' . $def['table'] . ' WHERE id = ?')->execute([$id]);
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
    $parts = [];
    foreach ($counts as $itemType => $count) {
        $parts[] = mb_strtolower((string) entity_definition($itemType)['title']) . ': ' . $count;
    }
    return t('Usunięto') . ': ' . mb_strtolower((string) $def['singular']) . ($parts ? ' ' . t('oraz elementy należące wyłącznie do tego wpisu') . ' – ' . implode(', ', $parts) : '') . '.'
         . (count($plan['keep']) ? ' ' . t('Zostało elementów współdzielonych') . ': ' . count($plan['keep']) . '.' : '')
         . ($skipped ? ' ' . t('Pominięto (brak prawa usuwania)') . ': ' . $skipped . '.' : '')
         . ($GLOBALS['sysmon_delete_notes'] ? ' ' . implode(' ', array_unique($GLOBALS['sysmon_delete_notes'])) : '');
}

/** Ekran przed usunięciem firmy / projektu: co zniknie razem z nim, a co zostanie i dlaczego. */
function render_delete_confirmation(string $type, int $id, array $def, array $plan): string
{
    $pdo = db();
    $name = entity_display_name($type, $id) ?: '#' . $id;
    $what = mb_strtolower((string) $def['singular']);
    $total = array_sum(array_map('count', $plan['delete']));
    $back = 'index.php?page=entity&type=' . $type . '&action=edit&id=' . $id;
    $link = function (string $itemType, int $itemId, string $label): string {
        return isset(sysmon_all_types()[$itemType]) ? entity_link($itemType, $itemId, $label) : e($label);
    };
    ob_start();
    ?>
    <div class="card card-outline card-danger">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-trash mr-2"></i><?= te('Usuwanie:') ?> <?= e($what) ?> <?= te('„') ?><?= e($name) ?><?= te('”') ?></h3></div>
        <div class="card-body">
            <p><?= th('Razem z tym wpisem mogą zniknąć elementy, które należą <strong>wyłącznie do tego wpisu</strong>. Elementy przypisane także do innego projektu zostają – tracą tylko to przypisanie. Tej operacji nie da się cofnąć.') ?></p>
            <div class="row">
                <div class="col-lg-6">
                    <h6 class="text-danger"><i class="fas fa-minus-circle mr-1"></i><?= te('Zostanie usunięte') ?> (<?= (int) $total ?>)</h6>
                    <?php if (!$total): ?><p class="text-muted"><?= te('Nic poza samym wpisem.') ?></p><?php endif; ?>
                    <?php foreach (cleanup_delete_order() as $itemType): ?>
                        <?php if (empty($plan['delete'][$itemType])) { continue; } ?>
                        <div class="mb-2">
                            <div class="text-muted small text-uppercase"><?= e((string) entity_definition($itemType)['title']) ?> (<?= count($plan['delete'][$itemType]) ?>)</div>
                            <ul class="list-unstyled mb-0">
                                <?php foreach ($plan['delete'][$itemType] as $itemId => $label): ?>
                                    <?php $below = count(cleanup_tree($pdo, $itemType, (int) $itemId)); ?>
                                    <li><?= $link($itemType, (int) $itemId, (string) $label) ?><?= $below ? ' <span class="text-muted small">+ ' . te('elementy podrzędne') . ': ' . $below . '</span>' : '' ?></li>
                                <?php endforeach; ?>
                            </ul>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="col-lg-6">
                    <h6 class="text-success"><i class="fas fa-check-circle mr-1"></i><?= te('Zostaje') ?> (<?= count($plan['keep']) ?>)</h6>
                    <?php if (!$plan['keep']): ?><p class="text-muted"><?= te('Brak elementów współdzielonych.') ?></p><?php endif; ?>
                    <ul class="list-unstyled mb-0">
                        <?php foreach ($plan['keep'] as [$itemType, $itemId, $label, $reason]): ?>
                            <li class="mb-1"><?= $link((string) $itemType, (int) $itemId, (string) $label) ?> <span class="text-muted small">– <?= e((string) $reason) ?></span></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
            <?php if (!empty($plan['delete']['virtual_machines'])): ?>
                <p class="text-muted small mt-3 mb-0"><i class="fas fa-info-circle mr-1"></i><?= te('Maszyny VM odczytywane ze skanu wirtualizatora pojawią się ponownie przy następnym skanie, jeśli nadal istnieją na wirtualizatorze.') ?></p>
            <?php endif; ?>
        </div>
        <div class="card-footer">
            <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=delete&id=<?= (int) $id ?>" class="d-inline">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <button type="submit" name="mode" value="cascade" class="btn btn-danger" onclick="return confirm(<?= tj('Usunąć {what} razem z wymienionymi elementami ({n})? Tego nie da się cofnąć.', ['what' => $what, 'n' => (int) $total]) ?>)"><i class="fas fa-trash mr-1"></i><?= te('Usuń razem z tym, co należy tylko do tego wpisu') ?></button>
                <?php if ($type !== 'companies'): ?>
                    <button type="submit" name="mode" value="only" class="btn btn-default ml-2"><i class="fas fa-unlink mr-1"></i><?= te('Usuń tylko') ?> <?= e($what) ?><?= !empty($plan['delete']['tasks']) ? ' ' . te('i jego zadania') : '' ?>, <?= te('elementy zostaw') ?></button>
                <?php endif; ?>
            </form>
            <a class="btn btn-default ml-2" href="<?= e($back) ?>"><?= te('Anuluj') ?></a>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function delete_owned_dependencies(PDO $pdo, string $type, int $id): string
{
    // Najpierw powiązania, historia, zdjęcia i dostępy: dla samego elementu i dla każdego elementu podrzędnego,
    // który zniknie razem z nim (VM pod wirtualizatorem, aplikacje na VM, interfejsy i sieci WiFi urządzenia...).
    $tree = cleanup_tree($pdo, $type, $id);
    $notes = [];
    $counts = [];
    foreach (array_merge($tree, [[$type, $id]]) as [$itemType, $itemId]) {
        $notes = array_merge($notes, cleanup_entity_links($pdo, $itemType, $itemId));
    }
    foreach ($tree as [$itemType]) {
        $counts[$itemType] = ($counts[$itemType] ?? 0) + 1;
    }
    $parts = [];
    foreach ($counts as $itemType => $count) {
        $parts[] = mb_strtolower((string) (entity_definition($itemType)['title'] ?? $itemType)) . ': ' . $count;
    }
    $report = ($parts ? t('Razem z tym wpisem usunięto') . ' – ' . implode(', ', $parts) . '. ' : '') . implode(' ', $notes);
    $GLOBALS['sysmon_delete_notes'] = array_merge($GLOBALS['sysmon_delete_notes'] ?? [], $notes);

    if ($type === 'vlans' || $type === 'tags' || $type === 'projects' || $type === 'contacts' || $type === 'licenses' || $type === 'services' || $type === 'risks' || in_array($type, ['tasks', 'documents', 'document_types', 'job_functions', 'network_zones', 'sim_cards'], true)) {
        return $report;     // słowniki: wszystko załatwiło sprzątanie powiązań
    }

    if ($type === 'physical_servers') {
        $hypervisorIds = ids_for($pdo, 'SELECT id FROM hypervisors WHERE physical_server_id = ?', [$id]);
        $vmIds = $hypervisorIds ? ids_for($pdo, 'SELECT id FROM virtual_machines WHERE hypervisor_id IN (' . placeholders($hypervisorIds) . ')', $hypervisorIds) : [];

        foreach ($vmIds as $vmId) {
            delete_virtual_machine_dependencies($pdo, $vmId);
        }
        foreach ($hypervisorIds as $hypervisorId) {
            delete_hypervisor_dependencies($pdo, $hypervisorId);
        }

        delete_rows($pdo, 'virtual_machines', 'hypervisor_id', $hypervisorIds);
        delete_rows($pdo, 'hypervisors', 'physical_server_id', [$id]);
        delete_rows($pdo, 'agent_scan_results', 'agent_host_id', ids_for($pdo, 'SELECT id FROM agent_hosts WHERE physical_server_id = ?', [$id]));
        delete_rows($pdo, 'agent_hosts', 'physical_server_id', [$id]);
        delete_rows($pdo, 'access_credentials', 'physical_server_id', [$id]);
        delete_rows($pdo, 'discovered_ports', 'physical_server_id', [$id]);
        delete_rows($pdo, 'physical_server_networks', 'physical_server_id', [$id]);
        delete_rows($pdo, 'physical_server_users', 'physical_server_id', [$id]);
        delete_rows($pdo, 'physical_server_partitions', 'physical_server_id', [$id]);
        delete_rows($pdo, 'server_components', 'physical_server_id', [$id]);
        return $report;
    }

    if ($type === 'hypervisors') {
        $vmIds = ids_for($pdo, 'SELECT id FROM virtual_machines WHERE hypervisor_id = ?', [$id]);
        foreach ($vmIds as $vmId) {
            delete_virtual_machine_dependencies($pdo, $vmId);
        }
        delete_hypervisor_dependencies($pdo, $id);
        delete_rows($pdo, 'virtual_machines', 'hypervisor_id', [$id]);
        return $report;
    }

    if ($type === 'virtual_machines') {
        delete_virtual_machine_dependencies($pdo, $id);
        return $report;
    }

    if ($type === 'applications') {
        delete_application_dependencies($pdo, $id);
        return $report;
    }

    if ($type === 'wifi_networks') {
        wifi_delete_network($pdo, $id);
        return $report;
    }

    if ($type === 'network_devices') {
        delete_rows($pdo, 'access_credentials', 'network_device_id', [$id]);
        delete_rows($pdo, 'discovered_ports', 'network_device_id', [$id]);
        delete_rows($pdo, 'network_device_interfaces', 'network_device_id', [$id]);
        delete_rows($pdo, 'network_device_users', 'network_device_id', [$id]);
        wifi_delete_for_device($pdo, $id);
        delete_by_sql($pdo, 'DELETE FROM network_links WHERE from_device_id = ? OR to_device_id = ?', [$id, $id]);
        delete_by_sql($pdo, 'UPDATE physical_server_networks SET switch_device_id = NULL, switch_port = NULL WHERE switch_device_id = ?', [$id]);
        return $report;
    }

    return $report;
}

function delete_virtual_machine_dependencies(PDO $pdo, int $vmId): void
{
    $applicationIds = ids_for($pdo, 'SELECT id FROM applications WHERE virtual_machine_id = ?', [$vmId]);
    foreach ($applicationIds as $applicationId) {
        delete_application_dependencies($pdo, $applicationId);
    }

    $agentIds = ids_for($pdo, 'SELECT id FROM agent_hosts WHERE virtual_machine_id = ?', [$vmId]);
    delete_rows($pdo, 'agent_scan_results', 'agent_host_id', $agentIds);
    delete_rows($pdo, 'agent_hosts', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'access_credentials', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'applications', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'discovered_ports', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'system_virtual_machines', 'virtual_machine_id', [$vmId]);     // dawne powiązania (tabela sprzed scalenia z projektami)
    delete_rows($pdo, 'virtual_machine_networks', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'virtual_machine_partitions', 'virtual_machine_id', [$vmId]);
    delete_rows($pdo, 'virtual_machine_users', 'virtual_machine_id', [$vmId]);
    delete_by_sql($pdo, 'DELETE FROM vlan_members WHERE member_type = "virtual_machine" AND member_id = ?', [$vmId]);
}

function delete_hypervisor_dependencies(PDO $pdo, int $hypervisorId): void
{
    delete_rows($pdo, 'access_credentials', 'hypervisor_id', [$hypervisorId]);
    delete_rows($pdo, 'discovered_ports', 'hypervisor_id', [$hypervisorId]);
    delete_rows($pdo, 'hypervisor_users', 'hypervisor_id', [$hypervisorId]);
    delete_by_sql($pdo, 'DELETE FROM vlan_members WHERE member_type = "hypervisor" AND member_id = ?', [$hypervisorId]);
}

function delete_application_dependencies(PDO $pdo, int $applicationId): void
{
    delete_rows($pdo, 'access_credentials', 'application_id', [$applicationId]);
    delete_rows($pdo, 'application_users', 'application_id', [$applicationId]);
    delete_rows($pdo, 'system_applications', 'application_id', [$applicationId]);
}

function ids_for(PDO $pdo, string $sql, array $params = []): array
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
}

function delete_rows(PDO $pdo, string $table, string $field, array $ids): void
{
    $ids = array_values(array_unique(array_map('intval', $ids)));
    if (!$ids) {
        return;
    }

    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $safeField = preg_replace('/[^a-z0-9_]/i', '', $field);
    if (!table_has_column($pdo, $safeTable, $safeField)) {
        return;
    }

    delete_by_sql($pdo, "DELETE FROM {$safeTable} WHERE {$safeField} IN (" . placeholders($ids) . ')', $ids);
}

function table_has_column(PDO $pdo, string $table, string $field): bool
{
    static $cache = [];
    $key = "{$table}.{$field}";
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }

    $stmt = $pdo->prepare('
        SELECT COUNT(*)
        FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = ?
          AND COLUMN_NAME = ?
    ');
    $stmt->execute([$table, $field]);
    $cache[$key] = (int) $stmt->fetchColumn() > 0;
    return $cache[$key];
}

function delete_by_sql(PDO $pdo, string $sql, array $params = []): void
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
}

function placeholders(array $values): string
{
    return implode(',', array_fill(0, count($values), '?'));
}

function column_label(array $def, string $column): string
{
    return $def['fields'][$column]['list_label'] ?? $def['fields'][$column]['label'] ?? ($def['column_labels'][$column] ?? ucfirst(str_replace('_', ' ', $column)));
}

function render_cell(array $def, string $column, mixed $value, array $row = []): string
{
    if ($column === 'ipam_summary') {
        return ipam_summary_html($row);
    }
    if ($column === 'zones') {
        return zones_badges((string) $def['table'], (int) ($row['id'] ?? 0));
    }
    if ($column === 'found_by') {
        return found_by_badges((string) $def['table'], (int) ($row['id'] ?? 0));
    }
    $meta = $def['fields'][$column] ?? [];

    if ($column === 'os_name' && ($value === null || $value === '') && isset(versions_types()[$def['table'] ?? ''])) {
        [$guess] = versions_os_of((string) $def['table'], $row);
        return $guess !== '' ? '<span class="text-muted" title="' . te('Nazwa podana przez wirtualizator – dokładny system i wersję zapisze skan agentem') . '">' . e($guess) . '</span>' : '';
    }
    if (in_array($column, ['rx_bps', 'tx_bps'], true)) {
        return $value === null || $value === '' ? '' : e(netdev_rate_label($value));
    }
    if ($column === 'access_vlan') {
        return $value ? vlan_link_by_tag($value) : '';
    }
    if ($column === 'allowed_vlans' && $value) {
        $html = '';
        foreach (array_slice(vlan_expand_list((string) $value), 0, 24) as $tag) {
            $html .= '<span class="mr-1">' . vlan_link_by_tag($tag) . '</span>';
        }
        return $html !== '' ? $html : e((string) $value);
    }
    if ($column === 'vm_total') {
        return $value === null ? '' : (string) (int) $value;
    }
    if ($column === 'vlan_tags') {
        // Połączenia: numery VLANów jako linki; access pokazuje swój jeden VLAN.
        $tags = vlan_expand_list((string) $value);
        if (!$tags && !empty($row['vlan_id'])) {
            return entity_link('vlans', (int) $row['vlan_id']);
        }
        $html = '';
        foreach ($tags as $tag) {
            $html .= '<span class="mr-1">' . vlan_link_by_tag($tag) . '</span>';
        }
        if (!empty($row['native_vlan'])) {
            $html .= '<span class="text-muted small">' . te('natywny') . ' ' . (int) $row['native_vlan'] . '</span>';
        }
        return $html !== '' ? $html : '<span class="text-muted">' . e((string) $value) . '</span>';
    }
    if (in_array($column, ['valid_to', 'support_until'], true) && ($def['table'] ?? '') === 'licenses') {
        return $column === 'valid_to' ? license_status_badge($value ? (string) $value : null) : e((string) $value);
    }
    if (in_array($column, ['email', 'contact_email', 'support_email'], true) && $value) {
        return '<a href="mailto:' . e((string) $value) . '">' . e((string) $value) . '</a>';
    }

    if (($meta['type'] ?? '') === 'select' && $value) {
        // Wskazanie na inny element: link do jego szczegółów z ikoną szybkiego podglądu.
        if (empty($row['_plain']) && isset(sysmon_all_types()[$meta['ref']])) {
            return entity_link($meta['ref'], (int) $value);
        }
        return e(row_label((int) $value, $meta['ref'], $meta['label_field'] ?? 'name'));
    }

    if (isset($def['handler']) && ($special = ($def['handler'] . '_cell')($column, $value, $row)) !== null) {
        return $special;
    }

    if (($meta['type'] ?? '') === 'select_static' && $value) {
        return e($meta['options'][$value] ?? (string) $value);
    }

    if ($column === 'model' && in_array(($def['table'] ?? ''), ['physical_servers', 'network_devices'], true) && $value) {
        // Model jest klikalny jak IP: wyszukiwanie po modelu w całym portalu.
        return '<a href="index.php?page=search&q=' . rawurlencode((string) $value) . '" title="' . te('Szukaj tego modelu w portalu') . '">' . e((string) $value) . '</a>';
    }
    if (in_array($column, ['ip_address', 'management_ip'], true)) {
        return ip_link((string) $value, false);
    }
    if (str_ends_with($column, '_usage_percent')) {
        return usage_bar($value);
    }
    if ($column === 'power_state') {
        return $value ? power_state_badge((string) $value) : '';
    }
    if ($column === 'vlan_id' && $value) {
        return entity_link('vlans', (int) $value);
    }
    if ($column === 'cidr' && $value) {
        return '<code>' . e((string) $value) . '</code>';
    }
    if (($def['table'] ?? '') === 'wifi_networks') {
        if ($column === 'enabled') {
            return empty($row['_plain']) ? wifi_status_badge(['enabled' => $value]) : e($value ? t('włączona') : t('wyłączona'));
        }
        if ($column === 'source') {
            return '<span class="text-muted small">' . ($value === 'scan' ? te('skan') : te('ręcznie')) . '</span>';
        }
        if ($column === 'ssid' && empty($row['_plain'])) {
            return '<i class="fas fa-wifi text-muted mr-1"></i>' . e((string) $value);
        }
    }

    if ($column === 'criticality') {
        return criticality_badge($value === null ? null : (string) $value);
    }

    // Teksty, które zapisał sam portal (notatka ze skanu, opis roli konta), wyświetlamy w języku osoby.
    if (in_array($column, ['notes', 'hardware_version', 'description', 'role', 'security', 'category', 'detail', 'source_host', 'interface_name', 'origin', 'reason', 'vendor', 'seen_from', 'vlan'], true)) {
        return e(td((string) $value));
    }

    return e((string) $value);
}



function render_hypervisor_inventory_panel(string $type, int $resourceId): string
{
    if ($type !== 'hypervisors') {
        return '';
    }

    $stmt = db()->prepare('SELECT * FROM hypervisors WHERE id = ?');
    $stmt->execute([$resourceId]);
    $hypervisor = $stmt->fetch();
    if (!$hypervisor) {
        return '';
    }

    $inventory = [];
    if (!empty($hypervisor['inventory_json'])) {
        $decoded = json_decode((string) $hypervisor['inventory_json'], true);
        if (is_array($decoded)) {
            $inventory = $decoded;
        }
    }
    $datastores = is_array($inventory['datastores'] ?? null) ? $inventory['datastores'] : [];

    $vmStmt = db()->prepare('SELECT * FROM virtual_machines WHERE hypervisor_id = ? ORDER BY FIELD(power_state, "poweredOn") DESC, name');
    $vmStmt->execute([$resourceId]);
    $vms = $vmStmt->fetchAll();

    $vmTotal = $hypervisor['vm_total'] ?? count($vms);
    $vmRunning = $hypervisor['vm_running'] ?? count(array_filter($vms, fn ($vm) => strtolower((string) ($vm['power_state'] ?? '')) === 'poweredon'));

    ob_start();
    ?>
    <div class="card" id="hypervisor-inventory">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-layer-group mr-1"></i><?= te('Podsumowanie wirtualizatora') ?></h3>
            <?php if (!empty($hypervisor['last_agent_scan_at'])): ?>
                <div class="card-tools text-muted small"><?= te('Ostatni skan:') ?> <?= e($hypervisor['last_agent_scan_at']) ?></div>
            <?php endif; ?>
        </div>
        <div class="card-body">
            <div class="row">
                <?= render_metric_box('CPU', $hypervisor['cpu_usage_percent'] ?? null, '%') ?>
                <?= render_metric_box('RAM', $hypervisor['memory_usage_percent'] ?? null, '%') ?>
                <?= render_metric_box(t('Datastore'), $hypervisor['storage_usage_percent'] ?? null, '%') ?>
                <div class="col-md-3 col-sm-6 mb-3">
                    <div class="border rounded p-3 h-100">
                        <div class="text-muted small"><?= te('Maszyny VM') ?></div>
                        <div class="h4 mb-0"><?= (int) $vmRunning ?> / <?= (int) $vmTotal ?></div>
                        <div class="text-muted small"><?= te('uruchomione / wszystkie') ?></div>
                    </div>
                </div>
            </div>

            <?php if ($datastores): ?>
                <h5 class="mt-2"><?= te('Datastore\'y') ?></h5>
                <div class="table-responsive mb-3">
                    <table class="table table-sm table-striped mb-0">
                        <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Typ') ?></th><th><?= te('Mount') ?></th><th><?= te('Rozmiar') ?></th><th><?= te('Wolne') ?></th><th><?= te('Zajętość') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($datastores as $datastore): ?>
                            <tr>
                                <td><?= e($datastore['name'] ?? '') ?></td>
                                <td><?= e($datastore['type'] ?? '') ?></td>
                                <td><code><?= e($datastore['mount'] ?? '') ?></code></td>
                                <td><?= e(format_bytes_label($datastore['size_bytes'] ?? null)) ?></td>
                                <td><?= e(format_bytes_label($datastore['free_bytes'] ?? null)) ?></td>
                                <td><?= e((string) ($datastore['used_percent'] ?? '')) ?><?= isset($datastore['used_percent']) && $datastore['used_percent'] !== '' ? '%' : '' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>

            <h5><?= te('Maszyny VM na wirtualizatorze') ?></h5>
            <div class="table-responsive">
                <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="10">
                    <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Stan') ?></th><th><?= te('Guest OS') ?></th><th>IP</th><th><?= te('vCPU') ?></th><th>RAM</th><th><?= te('Dysk') ?></th><th><?= te('VMX / ścieżka') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($vms as $vm): ?>
                        <tr>
                            <td><a href="index.php?page=entity&type=virtual_machines&action=edit&id=<?= (int) $vm['id'] ?>"><?= e($vm['name']) ?></a></td>
                            <td><?= badge((string) ($vm['power_state'] ?: t('brak')), strtolower((string) $vm['power_state']) === 'poweredon' ? 'success' : 'secondary') ?></td>
                            <td><?= e($vm['guest_os'] ?: $vm['os_type']) ?></td>
                            <td><code><?= e($vm['ip_address']) ?></code></td>
                            <td><?= e((string) $vm['cpu_count']) ?></td>
                            <td><?= $vm['ram_gb'] ? (int) $vm['ram_gb'] . ' GB' : '' ?></td>
                            <td><?= $vm['storage_gb'] ? (int) $vm['storage_gb'] . ' GB' : '' ?></td>
                            <td><code><?= e($vm['hypervisor_path']) ?></code></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$vms): ?><tr><td colspan="8" class="text-muted"><?= te('Brak VM zaimportowanych z inventory wirtualizatora.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function render_metric_box(string $label, mixed $value, string $suffix): string
{
    $value = is_numeric($value) ? max(0, min(100, (int) $value)) : null;
    $stateClass = $value === null ? 'muted' : ($value >= 90 ? 'danger' : ($value >= 75 ? 'warning' : 'good'));
    ob_start();
    ?>
    <div class="col-md-3 col-sm-6 mb-3">
        <div class="hv-gauge-card">
            <div class="hv-gauge hv-gauge-<?= e($stateClass) ?>" style="--value: <?= $value === null ? 0 : $value ?>;">
                <div class="hv-gauge-inner">
                    <span><?= $value === null ? '-' : $value . e($suffix) ?></span>
                </div>
            </div>
            <div class="hv-gauge-label"><?= e($label) ?></div>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function format_bytes_label(mixed $bytes): string
{
    $bytes = is_numeric($bytes) ? (float) $bytes : 0.0;
    if ($bytes <= 0) {
        return '';
    }
    $units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    $idx = 0;
    while ($bytes >= 1024 && $idx < count($units) - 1) {
        $bytes /= 1024;
        $idx++;
    }
    return round($bytes, $idx >= 3 ? 1 : 0) . ' ' . $units[$idx];
}

function resource_access_meta(string $type): ?array
{
    return [
        'network_devices' => ['table' => 'network_device_users', 'field' => 'network_device_id', 'title' => t('Dostępy do routera/switcha')],
        'hypervisors' => ['table' => 'hypervisor_users', 'field' => 'hypervisor_id', 'title' => t('Dostępy do wirtualizatora')],
        'virtual_machines' => ['table' => 'virtual_machine_users', 'field' => 'virtual_machine_id', 'title' => t('Dostępy do maszyny VM')],
        'applications' => ['table' => 'application_users', 'field' => 'application_id', 'title' => t('Dostępy do aplikacji')],
        'physical_servers' => ['table' => 'physical_server_users', 'field' => 'physical_server_id', 'title' => t('Konta na serwerze')],
        'projects' => ['table' => 'project_users', 'field' => 'project_id', 'title' => t('Konta projektu')],
    ][$type] ?? null;
}

function render_resource_access_panel(string $type, int $resourceId): string
{
    $meta = resource_access_meta($type);
    if (!$meta) {
        return '';
    }

    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $meta['table']);
    $safeField = preg_replace('/[^a-z0-9_]/i', '', $meta['field']);
    $stmt = db()->prepare("SELECT * FROM {$safeTable} WHERE {$safeField} = ? ORDER BY active DESC, is_root DESC, access_level, login");
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="resource-access">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-key mr-1"></i><?= e($meta['title']) ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=<?= e($meta['table']) ?>&action=new&<?= e($meta['field']) ?>=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj dostęp') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped access-table mb-0 sysmon-data-table">
                <thead><tr><th><?= te('Login') ?></th><th><?= te('Hasło') ?></th><th><?= te('Osoba') ?></th><th><?= te('Funkcja') ?></th><th><?= te('Poziom') ?></th><th><?= te('Root') ?></th><th><?= te('Techniczny') ?></th><th><?= te('Protokół') ?></th><th><?= te('Status') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><code><?= e($row['login']) ?></code></td>
                        <td><?= account_secret_mask($meta['table'], $row) ?></td>
                        <td><?= e(trim(($row['first_name'] ?? '') . ' ' . ($row['last_name'] ?? ''))) ?><br><small><?= e($row['email']) ?></small></td>
                        <td><?= badge(job_functions()[(int) ($row['function_id'] ?? 0)] ?? '', 'info') ?></td>
                        <td><?= badge($row['access_level'] ?? 'user', ($row['access_level'] ?? 'user') === 'admin' ? 'danger' : 'secondary') ?></td>
                        <td><?= !empty($row['is_root']) ? badge('root', 'danger') : '' ?></td>
                        <td><?= !empty($row['is_technical']) ? badge(t('techniczny'), 'warning') : '' ?></td>
                        <td><?= e($row['protocol']) ?><?= $row['port'] ? ':' . (int) $row['port'] : '' ?></td>
                        <td><?= (int) $row['active'] === 1 ? badge(t('aktywny'), 'success') : badge(t('wyłączony'), 'secondary') ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=<?= e($meta['table']) ?>&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="10" class="text-muted"><?= te('Brak przypisanych dostępów.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function render_virtual_machine_interfaces_panel(string $type, int $resourceId): string
{
    if ($type !== 'virtual_machines') {
        return '';
    }

    $stmt = db()->prepare('SELECT vmn.*, n.name AS network_name, n.cidr, n.gateway, n.zone_id, v.vlan_tag, v.name AS vlan_name
        FROM virtual_machine_networks vmn
        JOIN networks n ON n.id = vmn.network_id
        LEFT JOIN vlans v ON v.id = n.vlan_id
        WHERE vmn.virtual_machine_id = ?
        ORDER BY vmn.interface_name, vmn.ip_address');
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="vm-interfaces">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-ethernet mr-1"></i><?= te('Interfejsy, adresy IP i VLANy VM') ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=virtual_machine_networks&action=new&virtual_machine_id=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj interfejs') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="10">
                <thead><tr><th><?= te('Interfejs') ?></th><th><?= te('Adres IP') ?></th><th><?= te('Sieć') ?></th><th>VLAN</th><th>MAC</th><th><?= te('Porty') ?></th><th><?= te('Firewall') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><code><?= e(td($row['interface_name'])) ?></code></td>
                        <td><?= ip_link($row['ip_address'], false) ?></td>
                        <td><?= entity_link('networks', (int) $row['network_id'], $row['network_name'], 'network-members') ?><br><small class="text-muted"><?= e($row['cidr']) ?><?= $row['gateway'] ? ' / GW ' . e($row['gateway']) : '' ?><?= $row['zone_id'] ? ' / ' . zone_badge((int) $row['zone_id']) : '' ?></small></td>
                        <td><?= $row['vlan_tag'] ? vlan_link_by_tag($row['vlan_tag']) : '<span class="text-muted">' . te('brak') . '</span>' ?></td>
                        <td><code><?= e($row['mac_address']) ?></code></td>
                        <td><?= e($row['open_ports']) ?></td>
                        <td><?= e($row['firewall_profile']) ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=virtual_machine_networks&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak interfejsów VM. Import agenta albo dodanie ręczne utworzy tu wiele adresów IP/VLANów.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}


function render_virtual_machine_ports_panel(string $type, int $resourceId): string
{
    if ($type !== 'virtual_machines') {
        return '';
    }

    $stmt = db()->prepare('SELECT dp.*, a.name AS application_name, a.type AS application_type, a.version AS application_version
        FROM discovered_ports dp
        LEFT JOIN applications a ON a.virtual_machine_id = dp.virtual_machine_id AND a.port = dp.port
        WHERE dp.virtual_machine_id = ?
        ORDER BY dp.protocol, dp.port, dp.ip_address');
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="vm-ports">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-door-open mr-1"></i><?= te('Otwarte porty, usługi i procesy VM') ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=discovered_ports&action=new&virtual_machine_id=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj port') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="10">
                <thead><tr><th>IP</th><th><?= te('Protokół') ?></th><th><?= te('Port') ?></th><th><?= te('Proces / usługa z netstat/ss') ?></th><th><?= te('Aplikacja') ?></th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td><code><?= e($row['ip_address']) ?></code></td>
                        <td><?= badge($row['protocol'], $row['protocol'] === 'tcp' ? 'primary' : 'secondary') ?></td>
                        <td><strong><?= (int) $row['port'] ?></strong></td>
                        <td><code class="service-code"><?= e($row['service_name']) ?></code><?= function_exists('discovery_port_process_html') ? discovery_port_process_html($row, (string) $row['service_name']) : '' ?></td>
                        <td>
                            <?php if ($row['application_name']): ?>
                                <?= e($row['application_name']) ?><br><small class="text-muted"><?= e(trim(($row['application_type'] ?? '') . ' ' . ($row['application_version'] ?? ''))) ?></small>
                            <?php else: ?>
                                <span class="text-muted"><?= te('brak powiązanej aplikacji po porcie') ?></span>
                            <?php endif; ?>
                        </td>
                        <td><?= badge($row['source'] ?? 'manual', ($row['source'] ?? '') === 'agent' ? 'info' : 'secondary') ?></td>
                        <td><?= e($row['last_seen_at']) ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=discovered_ports&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak wykrytych portów. Import agenta wypełni listę z ss/netstat.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function render_machine_partitions_panel(string $type, int $resourceId): string
{
    $config = [
        'virtual_machines' => ['table' => 'virtual_machine_partitions', 'field' => 'virtual_machine_id', 'entity' => 'virtual_machine_partitions', 'title' => t('Partycje i zajętość dysków VM')],
        'physical_servers' => ['table' => 'physical_server_partitions', 'field' => 'physical_server_id', 'entity' => 'physical_server_partitions', 'title' => t('Partycje i zajętość dysków serwera')],
    ][$type] ?? null;
    if (!$config) {
        return '';
    }

    $stmt = db()->prepare("SELECT * FROM {$config['table']} WHERE {$config['field']} = ? ORDER BY mount_point, filesystem");
    $stmt->execute([$resourceId]);
    $rows = $stmt->fetchAll();

    ob_start();
    ?>
    <div class="card" id="machine-partitions">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-hdd mr-1"></i><?= e($config['title']) ?></h3>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=entity&type=<?= e($config['entity']) ?>&action=new&<?= e($config['field']) ?>=<?= (int) $resourceId ?>">
                    <i class="fas fa-plus mr-1"></i><?= te('Dodaj partycję') ?>

                </a>
            </div>
        </div>
        <div class="card-body p-0 table-responsive">
            <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="10">
                <thead><tr><th><?= te('Mount') ?></th><th><?= te('System plików') ?></th><th><?= te('Rozmiar') ?></th><th><?= te('Zajęte') ?></th><th><?= te('Zajętość') ?></th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <?php $percent = max(0, min(100, (int) ($row['used_percent'] ?? 0))); ?>
                    <tr>
                        <td><code><?= e($row['mount_point']) ?></code></td>
                        <td><?= e($row['filesystem']) ?></td>
                        <td><?= e($row['size_text']) ?></td>
                        <td><?= e($row['used_text']) ?></td>
                        <td style="min-width: 150px;">
                            <div class="progress progress-xs"><div class="progress-bar bg-<?= e(partition_bar_class($percent)) ?>" style="width: <?= $percent ?>%"></div></div>
                            <small><?= $percent ?>%</small>
                        </td>
                        <td><?= badge($row['source'] ?? 'manual', ($row['source'] ?? '') === 'agent' ? 'info' : 'secondary') ?></td>
                        <td><?= e($row['last_seen_at']) ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-default" href="index.php?page=entity&type=<?= e($config['entity']) ?>&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-edit"></i></a></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak partycji. Import agenta wypełni listę z df.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return ob_get_clean();
}

function partition_bar_class(int $percent): string
{
    if ($percent >= 90) {
        return 'danger';
    }
    if ($percent >= 75) {
        return 'warning';
    }
    return 'success';
}


function vlan_mode_badge(string $mode): string
{
    $classes = ['access' => 'primary', 'tagged' => 'info', 'untagged' => 'primary', 'native' => 'secondary', 'svi' => 'success', 'subinterface' => 'success', 'portgroup' => 'warning', 'bridge' => 'secondary', 'defined' => 'light', 'other' => 'secondary'];
    $labels = ['defined' => t('zdefiniowany'), 'portgroup' => 'portgroup', 'svi' => 'SVI (L3)', 'subinterface' => t('subinterfejs')];
    return badge($labels[$mode] ?? $mode, $classes[$mode] ?? 'secondary');
}

/** Widok VLANu: wszystkie urządzenia, które go mają (switche, routery, firewalle, serwery, wirtualizatory, VM). */
function render_vlan_members_panel(string $type, int $vlanId): string
{
    if ($type !== 'vlans') {
        return '';
    }
    $stmt = db()->prepare('SELECT * FROM vlan_members WHERE vlan_id = ? ORDER BY FIELD(member_type, "network_device", "physical_server", "hypervisor", "virtual_machine"), member_id, interface_name');
    $stmt->execute([$vlanId]);
    $grouped = [];
    foreach ($stmt->fetchAll() as $row) {
        $grouped[$row['member_type'] . ':' . $row['member_id']][] = $row;
    }

    $options = [
        'network_device' => [t('Urządzenia sieciowe'), 'SELECT id, name AS label FROM network_devices ORDER BY name'],
        'physical_server' => [t('Serwery fizyczne'), 'SELECT id, hostname AS label FROM physical_servers ORDER BY hostname'],
        'hypervisor' => [t('Wirtualizatory'), 'SELECT id, name AS label FROM hypervisors ORDER BY name'],
        'virtual_machine' => [t('Maszyny VM'), 'SELECT id, name AS label FROM virtual_machines ORDER BY name'],
    ];

    ob_start();
    ?>
    <div class="card" id="vlan-members">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-sitemap mr-1"></i><?= te('Urządzenia w tym VLANie') ?> (<?= count($grouped) ?>)</h3>
        </div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="vlan-members" data-title="<?= te('Urządzenia w VLANie') ?>">
                <thead><tr><th><?= te('Urządzenie') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Interfejsy / tryb') ?></th><th>IP</th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio widziany') ?></th></tr></thead>
                <tbody>
                <?php foreach ($grouped as $rows): ?>
                    <?php $first = $rows[0]; $label = vlan_member_label($first['member_type'], (int) $first['member_id']); ?>
                    <tr>
                        <td><a href="<?= e($label['url']) ?>"><?= e($label['label']) ?></a></td>
                        <td><?= e($label['kind']) ?></td>
                        <td class="text-wrap">
                            <?php foreach ($rows as $row): ?>
                                <div>
                                    <?= $row['interface_name'] !== '' ? '<code>' . e(td($row['interface_name'])) . '</code> ' : '' ?><?= vlan_mode_badge($row['mode']) ?>
                                    <?php if ($row['source'] === 'manual'): ?>
                                        <a class="text-danger ml-1" href="index.php?page=entity&type=vlans&action=delete_member&id=<?= (int) $vlanId ?>&member_id=<?= (int) $row['id'] ?>" onclick="return confirm(<?= tj('Usunąć ręczne przypisanie?') ?>)"><i class="fas fa-times"></i></a>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </td>
                        <td><?= e(implode(', ', array_unique(array_filter(array_column($rows, 'ip_address'))))) ?></td>
                        <td><?= e(implode(', ', array_unique(array_column($rows, 'source')))) ?></td>
                        <td><?= e(max(array_column($rows, 'last_seen_at')) ?? '') ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$grouped): ?>
                    <tr><td colspan="6" class="text-muted"><?= te('Brak urządzeń. VLANy przypisują się automatycznie po skanie (Agenty skanujące) albo dodaj ręcznie poniżej.') ?></td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <form method="post" action="index.php?page=entity&type=vlans&action=add_member&id=<?= (int) $vlanId ?>" class="card-footer">
            <div class="form-row align-items-end">
                <div class="col-md-4">
                    <label class="small mb-1"><?= te('Urządzenie') ?></label>
                    <select class="form-control form-control-sm" name="member" required>
                        <option value="">-- <?= te('wybierz') ?> --</option>
                        <?php foreach ($options as $memberType => [$groupLabel, $sql]): ?>
                            <optgroup label="<?= e($groupLabel) ?>">
                                <?php foreach (db()->query($sql)->fetchAll() as $opt): ?>
                                    <option value="<?= e($memberType . ':' . $opt['id']) ?>"><?= e($opt['label']) ?></option>
                                <?php endforeach; ?>
                            </optgroup>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2"><label class="small mb-1"><?= te('Interfejs') ?></label><input class="form-control form-control-sm" name="interface_name" placeholder="<?= te('np. Gi1/0/1') ?>"></div>
                <div class="col-md-2">
                    <label class="small mb-1"><?= te('Tryb') ?></label>
                    <select class="form-control form-control-sm" name="mode">
                        <?php foreach (['access', 'tagged', 'untagged', 'native', 'svi', 'subinterface', 'portgroup', 'other'] as $mode): ?>
                            <option value="<?= e($mode) ?>"><?= e($mode) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2"><label class="small mb-1">IP</label><input class="form-control form-control-sm" name="ip_address"></div>
                <div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-plus mr-1"></i><?= te('Przypisz') ?></button></div>
            </div>
        </form>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Widok urządzenia: wszystkie jego VLANy z interfejsami. */
function render_device_vlans_panel(string $type, int $resourceId): string
{
    $memberType = ['network_devices' => 'network_device', 'physical_servers' => 'physical_server', 'hypervisors' => 'hypervisor', 'virtual_machines' => 'virtual_machine'][$type] ?? null;
    if (!$memberType) {
        return '';
    }
    $stmt = db()->prepare('SELECT m.*, v.vlan_tag, v.name AS vlan_name, v.subnet, (SELECT COUNT(DISTINCT m2.member_type, m2.member_id) FROM vlan_members m2 WHERE m2.vlan_id = m.vlan_id) AS devices FROM vlan_members m JOIN vlans v ON v.id = m.vlan_id WHERE m.member_type = ? AND m.member_id = ? ORDER BY v.vlan_tag, m.interface_name');
    $stmt->execute([$memberType, $resourceId]);
    $byVlan = [];
    foreach ($stmt->fetchAll() as $row) {
        $byVlan[(int) $row['vlan_id']][] = $row;
    }

    $ifaces = [];   // pełna tabela interfejsów urządzenia jest w zakładce „Interfejsy”

    ob_start();
    ?>
    <div class="card" id="device-vlans">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-route mr-1"></i><?= te('VLANy urządzenia') ?> (<?= count($byVlan) ?>)</h3></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="device-vlans" data-title="<?= te('VLANy urządzenia') ?>">
                <thead><tr><th>VLAN</th><th><?= te('Nazwa') ?></th><th><?= te('Podsieć') ?></th><th><?= te('Interfejsy / tryb') ?></th><th><?= te('Urządzeń w VLANie') ?></th></tr></thead>
                <tbody>
                <?php foreach ($byVlan as $vlanId => $rows): ?>
                    <tr>
                        <td><a href="index.php?page=entity&type=vlans&action=edit&id=<?= (int) $vlanId ?>#vlan-members"><strong><?= (int) $rows[0]['vlan_tag'] ?></strong></a></td>
                        <td><?= e($rows[0]['vlan_name']) ?></td>
                        <td><?= e($rows[0]['subnet']) ?></td>
                        <td class="text-wrap">
                            <?php foreach ($rows as $row): ?>
                                <span class="mr-2 d-inline-block"><?= $row['interface_name'] !== '' ? '<code>' . e(td($row['interface_name'])) . '</code> ' : '' ?><?= vlan_mode_badge($row['mode']) ?></span>
                            <?php endforeach; ?>
                        </td>
                        <td><?= (int) $rows[0]['devices'] ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$byVlan): ?><tr><td colspan="5" class="text-muted"><?= te('Brak VLANów - przeskanuj urządzenie w Agentach skanujących.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php if ($ifaces): ?>
    <div class="card" id="device-interfaces">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-ethernet mr-1"></i><?= te('Interfejsy') ?> (<?= count($ifaces) ?>)</h3></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-sm table-hover text-nowrap mb-0 sysmon-data-table" data-page-size="50">
                <thead><tr><th><?= te('Interfejs') ?></th><th><?= te('Status') ?></th><th><?= te('Tryb') ?></th><th><?= te('Access VLAN') ?></th><th><?= te('VLANy trunk') ?></th><th>IP</th><th>MAC</th><th><?= te('Opis') ?></th></tr></thead>
                <tbody>
                <?php foreach ($ifaces as $iface): ?>
                    <tr>
                        <td><code><?= e($iface['name']) ?></code></td>
                        <td><?= badge($iface['status'] ?? '', ($iface['status'] ?? '') === 'up' || ($iface['status'] ?? '') === 'connected' ? 'success' : 'secondary') ?></td>
                        <td><?= e($iface['mode']) ?></td>
                        <td><?= e((string) ($iface['access_vlan'] ?? '')) ?></td>
                        <td class="text-wrap" style="max-width: 260px"><?= e($iface['allowed_vlans']) ?></td>
                        <td><?= e($iface['ip_address']) ?></td>
                        <td><?= e($iface['mac_address']) ?></td>
                        <td><?= e($iface['description'] ?? '') ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}
