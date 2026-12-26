<?php

/**
 * Łączenie podwójnych wpisów tej samej maszyny wirtualnej.
 *
 * Skąd się biorą: agent albo skan SSH trafia na hosta, zanim portal pozna jego wirtualizator (wpis pod "agent-discovered"),
 * a potem ten sam host przychodzi z listy maszyn wirtualizatora. Podpowiedzi opierają się na adresie MAC,
 * połączyć można dowolne wpisy - decyduje użytkownik.
 */

/** Tabele powiązań (entity_type, entity_id) przenoszone na zostawiany wpis. Historia dostępności zostaje jego własna. */
const VM_MERGE_LINKS = ['project_links', 'document_links', 'task_links', 'contact_links', 'license_links', 'entity_tags', 'entity_aliases', 'external_refs',
    'management_accesses', 'attachments', 'detected_software', 'version_changes', 'cve_reviews', 'monitors', 'alert_events', 'siem_incidents',
    'access_path_hops', 'discovered_hosts', 'scan_target_assigned'];

/** Adresy MAC maszyn: [id => [mac => true]]. */
function vm_merge_macs(PDO $pdo): array
{
    $out = [];
    $rows = $pdo->query("SELECT virtual_machine_id, LOWER(mac_address) AS mac FROM virtual_machine_networks WHERE mac_address IS NOT NULL AND mac_address <> '' AND mac_address <> '00:00:00:00:00:00'");
    foreach ($rows->fetchAll() as $row) {
        $out[(int) $row['virtual_machine_id']][$row['mac']] = true;
    }
    return $out;
}

/** Grupy wpisów z tym samym adresem MAC, które użytkownik widzi i może połączyć: [[id => nazwa, ...], ...]. */
function vm_merge_groups(PDO $pdo, ?int $onlyId = null): array
{
    $byMac = [];
    foreach (vm_merge_macs($pdo) as $id => $macs) {
        foreach (array_keys($macs) as $mac) {
            $byMac[$mac][$id] = $id;
        }
    }
    $groups = [];
    foreach ($byMac as $ids) {
        if (count($ids) < 2 || count($ids) > 10 || ($onlyId && !isset($ids[$onlyId]))) {
            continue;   // ten sam MAC na wielu maszynach to adres wirtualny (np. VRRP), nie podwójny wpis
        }
        sort($ids);
        $groups[implode(',', $ids)] = $ids;
    }
    $out = [];
    foreach ($groups as $ids) {
        $names = [];
        foreach ($ids as $id) {
            if (user_can('edit', 'virtual_machines', $id) && user_can('delete', 'virtual_machines', $id)) {
                $names[$id] = row_label($id, 'virtual_machines', 'name');
            }
        }
        if (count($names) > 1 && (!$onlyId || isset($names[$onlyId]))) {
            $out[] = $names;
        }
    }
    return $out;
}

/** Podpowiedź na liście maszyn i na stronie maszyny. */
function vm_merge_notice(PDO $pdo, ?int $onlyId = null): string
{
    $groups = vm_merge_groups($pdo, $onlyId);
    if (!$groups) {
        return '';
    }
    ob_start(); ?>
    <div class="alert alert-warning">
        <i class="fas fa-clone mr-1"></i><?= te('Wygląda na to, że ten sam host jest wpisany więcej niż raz (ten sam adres MAC):') ?>
        <ul class="mb-0 mt-1 pl-4">
        <?php foreach ($groups as $names): ?>
            <li><?php $first = true; foreach ($names as $id => $name): ?><?= $first ? '' : ' · ' ?><a class="text-dark" href="<?= e(entity_url('virtual_machines', $id)) ?>"><?= e($name) ?></a> <small>#<?= $id ?></small><?php $first = false; endforeach; ?>
                <a class="btn btn-xs btn-default text-dark ml-2" href="index.php?page=vm_merge&amp;ids=<?= implode(',', array_keys($names)) ?>"><i class="fas fa-compress-arrows-alt mr-1"></i><?= te('Połącz wpisy') ?></a></li>
        <?php endforeach; ?>
        </ul>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Który wpis zostawić: ten pod prawdziwym wirtualizatorem, przy remisie starszy. */
function vm_merge_default_main(array $rows): int
{
    usort($rows, fn ($a, $b) => [$a['hypervisor_name'] === 'agent-discovered', (int) $a['id']] <=> [$b['hypervisor_name'] === 'agent-discovered', (int) $b['id']]);
    return (int) $rows[0]['id'];
}

/** Grupy danych, które przy łączeniu można zostawić albo odrzucić osobno z każdego wpisu: [kod => [etykieta, tabela, pole nazwy albo null]]. */
function vm_merge_groups_data(): array
{
    return [
        'projects' => [t('Projekty'), 'project_links', ['projects', 'project_id', 'name']],
        'tags' => [t('Tagi'), 'entity_tags', ['tags', 'tag_id', 'name']],
        'contacts' => [t('Osoby'), 'contact_links', ['contacts', 'contact_id', 'name']],
        'documents' => [t('Dokumenty'), 'document_links', ['documents', 'document_id', 'title']],
        'licenses' => [t('Licencje'), 'license_links', ['licenses', 'license_id', 'name']],
        'accesses' => [t('Dostępy (zarządzanie)'), 'management_accesses', null],
        'ports' => [t('Porty'), 'discovered_ports', null],
        'networks' => [t('Interfejsy i adresy IP'), 'virtual_machine_networks', null],
        'partitions' => [t('Partycje'), 'virtual_machine_partitions', null],
        'users' => [t('Konta lokalne'), 'virtual_machine_users', null],
        'metrics' => [t('Wykresy zużycia'), 'metric_samples', null],
    ];
}

/** Warunek wskazujący wiersze jednej maszyny w tabeli grupy: [sql, parametry]. */
function vm_merge_group_where(string $table, int $id): array
{
    return match (true) {
        in_array($table, ['discovered_ports', 'virtual_machine_networks', 'virtual_machine_partitions', 'virtual_machine_users'], true) => ['virtual_machine_id = ?', [$id]],
        $table === 'metric_samples' => ['entity_type = ? AND entity_id = ?', ['virtual_machine', $id]],
        default => ['entity_type = ? AND entity_id = ?', ['virtual_machines', $id]],
    };
}

/** Co wpis ma w danej grupie: [liczba, nazwy (najwyżej 5)]. */
function vm_merge_group_content(PDO $pdo, array $group, int $id): array
{
    [, $table, $ref] = $group;
    [$where, $params] = vm_merge_group_where($table, $id);
    $count = $pdo->prepare("SELECT COUNT(*) FROM {$table} WHERE {$where}");
    $count->execute($params);
    $names = [];
    if ($ref) {
        [$refTable, $column, $field] = $ref;
        $stmt = $pdo->prepare("SELECT DISTINCT {$column} FROM {$table} WHERE {$where} LIMIT 5");
        $stmt->execute($params);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $refId) {
            // Nazwa tylko tego, co użytkownik może zobaczyć.
            $names[] = user_can('view', $refTable, (int) $refId) ? row_label((int) $refId, $refTable, $field) : '#' . (int) $refId;
        }
    }
    return [(int) $count->fetchColumn(), $names];
}

/** Pola do wyboru: te z formularza maszyny poza wirtualizatorem (ten idzie razem z zostawianym wpisem). */
function vm_merge_fields(): array
{
    $fields = entity_definition('virtual_machines')['fields'];
    unset($fields['hypervisor_id'], $fields['detected_services'], $fields['installed_packages']);
    return $fields;
}

/**
 * Łączy kilka wpisów w jeden według wyboru użytkownika, w jednej transakcji.
 * $rows: [id => wiersz]; $choice: [pole => id wpisu, z którego bierzemy wartość]; $drop: [[kod grupy, id wpisu], ...] - te dane odrzucamy.
 */
function vm_merge_all(PDO $pdo, int $mainId, array $rows, array $choice, array $drop): void
{
    $groups = vm_merge_groups_data();
    $pdo->beginTransaction();
    try {
        foreach ($drop as [$code, $id]) {
            [$where, $params] = vm_merge_group_where($groups[$code][1], $id);
            $pdo->prepare("DELETE FROM {$groups[$code][1]} WHERE {$where}")->execute($params);
        }
        foreach (array_keys($rows) as $id) {
            if ($id !== $mainId) {
                vm_merge($pdo, $mainId, $id);
            }
        }
        $set = [];
        foreach (array_intersect_key($choice, vm_merge_fields()) as $field => $fromId) {
            $set[$field] = $rows[$fromId][$field] ?? null;
        }
        if (isset($set['name']) && trim((string) $set['name']) === '') {
            unset($set['name']);
        }
        if ($set) {
            $pdo->prepare('UPDATE virtual_machines SET ' . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($set))) . ' WHERE id = ?')->execute([...array_values($set), $mainId]);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

/** Łączy wpis $otherId z $mainId: przenosi dane i powiązania, potem usuwa $otherId. W jednej transakcji (własnej albo wywołującego). */
function vm_merge(PDO $pdo, int $mainId, int $otherId): void
{
    if ($mainId === $otherId) {
        throw new InvalidArgumentException('Ten sam wpis.');
    }
    $type = 'virtual_machines';
    $run = function (string $sql, array $params) use ($pdo): void {
        $pdo->prepare($sql)->execute($params);
    };
    $own = !$pdo->inTransaction();
    if ($own) {
        $pdo->beginTransaction();
    }
    try {
        $lock = $pdo->prepare('SELECT * FROM virtual_machines WHERE id IN (?, ?) ORDER BY id FOR UPDATE');
        $lock->execute([$mainId, $otherId]);
        $rows = array_column($lock->fetchAll(PDO::FETCH_ASSOC), null, 'id');
        if (count($rows) !== 2) {
            throw new RuntimeException(t('Jeden z wpisów już nie istnieje.'));
        }
        [$main, $other] = [$rows[$mainId], $rows[$otherId]];

        // Puste pola zostawianego wpisu uzupełniamy drugim (np. system i pakiety z agenta); wypełnionych nie ruszamy.
        $fill = [];
        foreach ($main as $column => $value) {
            if (!in_array($column, ['id', 'hypervisor_id', 'created_at', 'updated_at'], true) && ($value === null || $value === '') && $other[$column] !== null && $other[$column] !== '') {
                $fill[$column] = $other[$column];
            }
        }
        if ($fill) {
            $run('UPDATE virtual_machines SET ' . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($fill))) . ' WHERE id = ?', [...array_values($fill), $mainId]);
        }

        // Powtórzenia tego samego (port, adres, partycja, konto) zostają raz, reszta przechodzi.
        $same = [
            'discovered_ports' => 'COALESCE(a.ip_address, "") = COALESCE(b.ip_address, "") AND a.protocol = b.protocol AND a.port = b.port AND a.source = b.source',
            'virtual_machine_networks' => 'a.ip_address = b.ip_address',
            'virtual_machine_partitions' => 'COALESCE(a.mount_point, "") = COALESCE(b.mount_point, "") AND COALESCE(a.source, "") = COALESCE(b.source, "")',
            'virtual_machine_users' => 'a.login = b.login AND COALESCE(b.password_secret, "") = ""',
        ];
        foreach ($same as $table => $condition) {
            $run("DELETE b FROM {$table} b JOIN {$table} a ON a.virtual_machine_id = ? AND {$condition} WHERE b.virtual_machine_id = ?", [$mainId, $otherId]);
        }
        foreach ([...array_keys($same), 'agent_hosts', 'applications', 'access_credentials'] as $table) {
            $run("UPDATE {$table} SET virtual_machine_id = ? WHERE virtual_machine_id = ?", [$mainId, $otherId]);
        }

        // System rozpoznany przez agenta jest dokładniejszy niż podany przez wirtualizator.
        if ($other['os_name'] && !$main['os_name']) {
            $run('DELETE FROM version_os_state WHERE entity_type = ? AND entity_id = ?', [$type, $mainId]);
        }
        foreach ([...VM_MERGE_LINKS, 'version_os_state'] as $table) {
            // IGNORE: powiązanie, które zostawiany wpis już ma - kopię usunie sprzątanie niżej.
            $run("UPDATE IGNORE {$table} SET entity_id = ? WHERE entity_type = ? AND entity_id = ?", [$mainId, $type, $otherId]);
        }
        $run('UPDATE metric_samples SET entity_id = ? WHERE entity_type = "virtual_machine" AND entity_id = ?', [$mainId, $otherId]);
        $run('UPDATE IGNORE vlan_members SET member_id = ? WHERE member_type = "virtual_machine" AND member_id = ?', [$mainId, $otherId]);
        $run('UPDATE l2_links SET peer_id = ? WHERE peer_type = ? AND peer_id = ?', [$mainId, $type, $otherId]);
        $run('UPDATE scan_targets SET linked_id = ? WHERE linked_type = ? AND linked_id = ?', [$mainId, $type, $otherId]);
        $run('UPDATE network_access_rules SET device_id = ? WHERE device_type = ? AND device_id = ?', [$mainId, $type, $otherId]);
        $run('UPDATE IGNORE sim_cards SET device_id = ? WHERE device_type = ? AND device_id = ?', [$mainId, $type, $otherId]);
        $run('DELETE FROM cve_host_cache WHERE entity_type = ? AND entity_id IN (?, ?)', [$type, $mainId, $otherId]);     // policzy się od nowa
        foreach (['scan_target_assigned', 'monitors', 'version_os_state'] as $table) {
            $run("DELETE FROM {$table} WHERE entity_type = ? AND entity_id = ?", [$type, $otherId]);
        }

        // Kontenery przechodzą na zostawiany wpis (to samo, co ma już on sam, usunie sprzątanie niżej).
        $ids = $pdo->prepare('SELECT id FROM host_containers WHERE host_type = ? AND host_id = ?');
        $ids->execute([$type, $otherId]);
        foreach ($ids->fetchAll(PDO::FETCH_COLUMN) as $containerId) {
            $run('UPDATE IGNORE host_containers SET host_id = ? WHERE id = ?', [$mainId, (int) $containerId]);
            $run('UPDATE host_container_events SET host_id = ? WHERE container_row_id = ? AND host_type = ?', [$mainId, (int) $containerId, $type]);
        }

        // Agent i dostęp skanujący wskazują już na zostawiany wpis, więc sprzątanie niczego nie blokuje ani nie wyłącza.
        cleanup_entity_links($pdo, $type, $otherId);
        $run('DELETE FROM virtual_machines WHERE id = ?', [$otherId]);
        if ($own) {
            $pdo->commit();
        }
    } catch (Throwable $e) {
        if ($own && $pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
    log_event('data', 'vm_merge', 'Połączono maszyny wirtualne: ' . $other['name'] . ' (#' . $otherId . ') → ' . $main['name'] . ' (#' . $mainId . ')', 'info');
}
