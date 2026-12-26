<?php

/**
 * Sprzątanie po usuwanych elementach - żeby w bazie nie zostawał "śmietnik".
 *
 * Zasada: znika wszystko, co należy WYŁĄCZNIE do usuwanego elementu (jego historia, wykresy, zdjęcia, dostępy,
 * interfejsy, sieci WiFi, przypisania do projektów / tagów / osób). Zasoby współdzielone zostają:
 * VLANy, sieci IP, projekty, tagi, osoby, licencje, wykryte hosty - z nich usuwane jest tylko powiązanie.
 * Ścieżki dostępu zachowują hop jako opis z nazwą usuniętego elementu, dziennik akcji zostaje (ślad audytowy).
 */

/** Typ elementu (nazwa tabeli) → typ używany w metric_samples i vlan_members. */
function cleanup_short_type(string $type): ?string
{
    return ['network_devices' => 'network_device', 'physical_servers' => 'physical_server', 'hypervisors' => 'hypervisor', 'virtual_machines' => 'virtual_machine'][$type] ?? null;
}

/** Elementy podrzędne usuwane razem z elementem: [typ => [tabela dziecka => kolumna wskazująca rodzica]]. */
function cleanup_children(): array
{
    return [
        'physical_servers' => ['hypervisors' => 'physical_server_id'],
        'hypervisors' => ['virtual_machines' => 'hypervisor_id'],
        'virtual_machines' => ['applications' => 'virtual_machine_id'],
        'network_devices' => ['network_device_interfaces' => 'network_device_id', 'wifi_networks' => 'network_device_id'],
        'companies' => ['data_centers' => 'company_id'],
        'data_centers' => ['racks' => 'data_center_id'],
    ];
}

/** Wszystkie elementy podrzędne (dowolnie głęboko), które znikną razem z elementem: [[typ, id], ...] - najgłębsze na początku. */
function cleanup_tree(PDO $pdo, string $type, int $id): array
{
    $out = [];
    foreach (cleanup_children()[$type] ?? [] as $childTable => $column) {
        try {
            $stmt = $pdo->prepare("SELECT id FROM {$childTable} WHERE {$column} = ?");
            $stmt->execute([$id]);
        } catch (Throwable $e) {
            continue;
        }
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $childId) {
            $out = array_merge($out, cleanup_tree($pdo, $childTable, (int) $childId), [[$childTable, (int) $childId]]);
        }
    }
    return $out;
}

function cleanup_exec(PDO $pdo, string $sql, array $params = []): int
{
    try {
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->rowCount();
    } catch (Throwable $e) {
        return 0;   // tabela / kolumna z nowszej migracji może jeszcze nie istnieć
    }
}

/**
 * Usuwa wszystko, co wskazuje na JEDEN element przez pary (typ, id) - powiązania, historię, zdjęcia, dostępy.
 * Nie usuwa samego elementu ani jego tabel podrzędnych (to robi kod usuwania danego typu).
 * Zwraca uwagi dla użytkownika (np. który dostęp skanujący został wyłączony).
 */
function cleanup_entity_links(PDO $pdo, string $type, int $id): array
{
    $notes = [];
    $short = cleanup_short_type($type);

    // Raporty agentów usuwanego elementu: znikają z listy "Agenty" i są blokowane (agent w cronie hosta nie odtworzy elementu).
    if ($type === 'virtual_machines') {
        $notes = array_merge($notes, agent_remove_for($pdo, 'virtual_machine_id', $id, 'usunięto maszynę VM'));
    } elseif ($type === 'physical_servers') {
        $notes = array_merge($notes, agent_remove_for($pdo, 'physical_server_id', $id, 'usunięto serwer'));
    } elseif ($type === 'hypervisors') {
        // Raport wirtualizatora jest przypięty do serwera fizycznego - rozpoznajemy go po dostępie skanującym tego wirtualizatora.
        try {
            $stmt = $pdo->prepare("SELECT a.id FROM agent_hosts a JOIN scan_targets t ON (t.id = a.scan_target_id OR (t.host = a.ip_address AND a.ip_address <> '')) WHERE t.linked_type = 'hypervisors' AND t.linked_id = ?");
            $stmt->execute([$id]);
            foreach (array_unique($stmt->fetchAll(PDO::FETCH_COLUMN)) as $agentId) {
                $notes = array_merge($notes, agent_remove($pdo, (int) $agentId, 'usunięto wirtualizator'));
            }
        } catch (Throwable $e) {
            // brak kolumn agentów z nowszej migracji
        }
    } elseif ($type === 'agent_hosts') {
        $notes = array_merge($notes, agent_remove($pdo, $id, 'usunięto ręcznie', false));
    }

    // Dostęp skanujący: zostaje (z hasłem), ale wyłączony i odpięty - inaczej następny skan odtworzyłby usunięty element.
    try {
        $stmt = $pdo->prepare('SELECT id, name FROM scan_targets WHERE linked_type = ? AND linked_id = ?');
        $stmt->execute([$type, $id]);
        foreach ($stmt->fetchAll() as $target) {
            $pdo->prepare("UPDATE scan_targets SET enabled = 0, linked_type = NULL, linked_id = NULL, last_message = 'Wyłączony: element, który skanował, został usunięty. Usuń ten dostęp albo włącz go ponownie.' WHERE id = ?")->execute([(int) $target['id']]);
            $notes[] = t('Dostęp skanujący „{name}” został wyłączony (żeby skan nie odtworzył usuniętego elementu) – usuń go w „Agenty skanujące”, jeśli nie jest już potrzebny.', ['name' => $target['name']]);
        }
    } catch (Throwable $e) {
        // brak tabeli dostępów skanujących
    }

    cleanup_host_containers($pdo, $type, $id);

    // Zdjęcia: razem z plikami na dysku.
    try {
        foreach (attachments_for($type, $id) as $photo) {
            attachment_delete($type, $id, (int) $photo['id']);
        }
    } catch (Throwable $e) {
        // brak tabeli załączników
    }

    // Ścieżki dostępu: hop zostaje jako opis z nazwą usuniętego elementu.
    $nameField = sysmon_all_types()[$type][0] ?? null;
    if ($nameField) {
        cleanup_exec($pdo, 'UPDATE access_path_hops SET label = COALESCE(label, ?), entity_type = NULL, entity_id = NULL WHERE entity_type = ? AND entity_id = ?', [row_label($id, $type, $nameField), $type, $id]);
    }
    // Wykryte hosty zostają na liście, tracą tylko wskazanie "to jest ten element".
    cleanup_exec($pdo, 'UPDATE discovered_hosts SET entity_type = NULL, entity_id = NULL, status = IF(status = "known", "new", status) WHERE entity_type = ? AND entity_id = ?', [$type, $id]);

    // Powiązania i historia należące tylko do tego elementu.
    foreach (['project_links', 'document_links', 'task_links', 'contact_links', 'license_links', 'service_links', 'risk_links', 'incident_links', 'entity_tags', 'entity_aliases', 'management_accesses', 'availability_spans'] as $table) {
        cleanup_exec($pdo, "DELETE FROM {$table} WHERE entity_type = ? AND entity_id = ?", [$type, $id]);
    }
    cleanup_exec($pdo, 'DELETE FROM l2_links WHERE peer_type = ? AND peer_id = ?', [$type, $id]);
    // Wykryte oprogramowanie, historia wersji i zapamiętany system elementu.
    foreach (['detected_software', 'version_changes', 'version_os_state', 'external_refs', 'cve_reviews', 'cve_host_cache'] as $table) {
        cleanup_exec($pdo, "DELETE FROM {$table} WHERE entity_type = ? AND entity_id = ?", [$type, $id]);
    }
    if ($short !== null) {
        cleanup_exec($pdo, 'DELETE FROM vlan_members WHERE member_type = ? AND member_id = ?', [$short, $id]);
        cleanup_exec($pdo, 'DELETE FROM metric_samples WHERE entity_type = ? AND entity_id = ?', [$short, $id]);
    }

    // Ręczne wpisy "dostęp między sieciami" zapisane na usuwanym urządzeniu.
    cleanup_exec($pdo, 'DELETE FROM network_access_rules WHERE device_type = ? AND device_id = ?', [$type, $id]);

    // Karta SIM włożona w usuwane urządzenie wraca do puli (bez urządzenia).
    cleanup_exec($pdo, 'UPDATE sim_cards SET device_type = NULL, device_id = NULL WHERE device_type = ? AND device_id = ?', [$type, $id]);

    // Powiązania "w drugą stronę" i wskazania z innych tabel - zależnie od typu.
    switch ($type) {
        case 'network_devices':
            cleanup_exec($pdo, 'DELETE FROM l2_links WHERE network_device_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE FROM vlan_members WHERE origin = ?', ['l2:' . $id]);
            cleanup_exec($pdo, 'UPDATE physical_server_networks SET switch_device_id = NULL, switch_port = NULL WHERE switch_device_id = ?', [$id]);
            break;
        case 'vlans':
            cleanup_exec($pdo, 'DELETE FROM vlan_members WHERE vlan_id = ?', [$id]);
            cleanup_exec($pdo, 'UPDATE networks SET vlan_id = NULL WHERE vlan_id = ?', [$id]);
            cleanup_exec($pdo, 'UPDATE wifi_networks SET vlan_id = NULL WHERE vlan_id = ?', [$id]);
            break;
        case 'networks':
            foreach (['network_device_interfaces', 'physical_server_networks', 'virtual_machine_networks', 'wifi_networks'] as $table) {
                cleanup_exec($pdo, "UPDATE {$table} SET network_id = NULL WHERE network_id = ?", [$id]);
            }
            cleanup_exec($pdo, 'DELETE FROM network_access_rules WHERE from_network_id = ? OR to_network_id = ?', [$id, $id]);
            break;
        case 'projects':
            cleanup_exec($pdo, 'DELETE FROM project_links WHERE project_id = ?', [$id]);
            cleanup_exec($pdo, "DELETE FROM discovered_host_assignments WHERE kind = 'project' AND target_id = ?", [$id]);
            cleanup_exec($pdo, 'UPDATE scan_targets SET assign_project_id = NULL WHERE assign_project_id = ?', [$id]);
            cleanup_exec($pdo, "DELETE FROM user_grants WHERE scope_type = 'project' AND scope_id = ?", [$id]);
            cleanup_exec($pdo, "DELETE FROM retention_rules WHERE scope_type = 'project' AND scope_id = ?", [$id]);
            cleanup_exec($pdo, 'DELETE h FROM access_path_hops h JOIN access_paths p ON p.id = h.access_path_id WHERE p.from_project_id = ? OR p.to_project_id = ?', [$id, $id]);
            cleanup_exec($pdo, 'DELETE FROM access_paths WHERE from_project_id = ? OR to_project_id = ?', [$id, $id]);
            cleanup_exec($pdo, 'DELETE FROM project_users WHERE project_id = ?', [$id]);
            cleanup_exec($pdo, 'UPDATE access_credentials SET project_id = NULL WHERE project_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE a FROM task_assignees a JOIN tasks t ON t.id = a.task_id WHERE t.project_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE l FROM task_links l JOIN tasks t ON t.id = l.task_id WHERE t.project_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE d FROM task_dependencies d JOIN tasks t ON t.id IN (d.task_id, d.parent_id) WHERE t.project_id = ?', [$id]);
            $taskCount = cleanup_exec($pdo, 'DELETE FROM tasks WHERE project_id = ?', [$id]);
            if ($taskCount) {
                $notes[] = t('Usunięto też zadania projektu') . ': ' . $taskCount . '.';
            }
            break;
        case 'tasks':
            cleanup_exec($pdo, 'UPDATE tasks t JOIN tasks d ON d.id = ? AND t.project_id = d.project_id AND t.sort_order > d.sort_order SET t.sort_order = t.sort_order - 1, t.updated_at = t.updated_at', [$id]);
            cleanup_exec($pdo, 'DELETE FROM task_assignees WHERE task_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE FROM task_links WHERE task_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE FROM task_dependencies WHERE task_id = ? OR parent_id = ?', [$id, $id]);
            break;
        case 'documents':
            cleanup_exec($pdo, 'DELETE FROM document_links WHERE document_id = ?', [$id]);
            break;
        case 'document_types':
            cleanup_exec($pdo, 'UPDATE documents SET document_type_id = NULL WHERE document_type_id = ?', [$id]);
            break;
        case 'network_zones':
            cleanup_exec($pdo, 'UPDATE networks SET zone_id = NULL WHERE zone_id = ?', [$id]);
            break;
        case 'job_functions':
            foreach (array_merge(job_function_tables(), ['task_assignees']) as $table) {
                cleanup_exec($pdo, "UPDATE {$table} SET function_id = NULL WHERE function_id = ?", [$id]);
            }
            break;
        case 'tags':
            cleanup_exec($pdo, 'DELETE FROM entity_tags WHERE tag_id = ?', [$id]);
            cleanup_exec($pdo, "DELETE FROM discovered_host_assignments WHERE kind = 'tag' AND target_id = ?", [$id]);
            cleanup_exec($pdo, "DELETE FROM user_grants WHERE scope_type = 'tag' AND scope_id = ?", [$id]);
            cleanup_exec($pdo, "DELETE FROM retention_rules WHERE scope_type = 'tag' AND scope_id = ?", [$id]);
            break;
        case 'contacts':
            cleanup_exec($pdo, 'DELETE FROM contact_links WHERE contact_id = ?', [$id]);
            cleanup_exec($pdo, "DELETE FROM task_assignees WHERE person_type = 'contact' AND person_id = ?", [$id]);
            // Urządzenia, za które osoba odpowiadała, zostają bez osoby odpowiedzialnej.
            foreach (array_keys(versions_types()) as $table) {
                cleanup_exec($pdo, "UPDATE {$table} SET maintainer_contact_id = NULL WHERE maintainer_contact_id = ?", [$id]);
            }
            break;
        case 'licenses':
            cleanup_exec($pdo, 'DELETE FROM license_links WHERE license_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE FROM license_users WHERE license_id = ?', [$id]);
            cleanup_exec($pdo, 'DELETE FROM license_renewals WHERE license_id = ?', [$id]);
            break;
        case 'services':
            cleanup_exec($pdo, 'DELETE FROM service_links WHERE service_id = ?', [$id]);
            break;
        case 'risks':
            cleanup_exec($pdo, 'DELETE FROM risk_links WHERE risk_id = ?', [$id]);
            break;
        case 'company_types':
            cleanup_exec($pdo, 'UPDATE companies SET company_type_id = NULL WHERE company_type_id = ?', [$id]);
            break;
        case 'companies':
            cleanup_exec($pdo, 'UPDATE licenses SET supplier_company_id = NULL WHERE supplier_company_id = ?', [$id]);
            // urządzenie skanowane przestaje cokolwiek przypisywać (projekt bez firmy nie mają tu sensu)
            cleanup_exec($pdo, 'UPDATE scan_targets SET assign_company_id = NULL, assign_project_id = NULL, assign_tag_ids = NULL WHERE assign_company_id = ?', [$id]);
            foreach (['networks', 'contacts', 'projects', 'discovered_hosts'] as $table) {
                cleanup_exec($pdo, "UPDATE {$table} SET company_id = NULL WHERE company_id = ?", [$id]);
            }
            break;
        case 'data_centers':
            cleanup_exec($pdo, 'UPDATE networks SET data_center_id = NULL WHERE data_center_id = ?', [$id]);
            break;
        case 'wifi_networks':
            cleanup_exec($pdo, 'DELETE FROM wifi_radios WHERE wifi_network_id = ?', [$id]);
            cleanup_exec($pdo, 'UPDATE wifi_clients SET wifi_network_id = NULL WHERE wifi_network_id = ?', [$id]);
            break;
    }
    return $notes;
}

/** Usuwa kontenery (i ich zdarzenia) działające na usuwanym elemencie. */
function cleanup_host_containers(PDO $pdo, string $type, int $id): int
{
    cleanup_exec($pdo, 'DELETE FROM host_container_events WHERE host_type = ? AND host_id = ?', [$type, $id]);
    return cleanup_exec($pdo, 'DELETE FROM host_containers WHERE host_type = ? AND host_id = ?', [$type, $id]);
}

/* ====================== Wpisy osierocone (po dawnych usunięciach) ====================== */

/** Typy, na które mogą wskazywać pary (entity_type, entity_id): wszystkie tabele z definicji elementów + dwa typy techniczne. */
function cleanup_known_tables(): array
{
    $tables = [];
    foreach (entity_definitions() as $def) {
        $tables[(string) $def['table']] = true;
    }
    return array_keys($tables + ['sim_cards' => true, 'scan_targets' => true, 'discovered_hosts' => true]);
}

/**
 * Usuwa wpisy wskazujące na elementy, których już nie ma (pozostałości po usunięciach sprzed wprowadzenia pełnego sprzątania
 * albo po usunięciach kaskadowych w bazie). Zwraca [opis => liczba usuniętych / odpiętych wierszy] - tylko niezerowe.
 */
function cleanup_orphans(PDO $pdo, bool $dryRun = false): array
{
    if ($dryRun) {
        // Tryb próbny: to samo w transakcji, która na końcu jest wycofywana (pliki zdjęć nie są ruszane).
        $pdo->beginTransaction();
        try {
            return cleanup_orphans_run($pdo, true);
        } finally {
            $pdo->rollBack();
        }
    }
    return cleanup_orphans_run($pdo, false);
}

function cleanup_orphans_run(PDO $pdo, bool $dryRun): array
{
    $done = [];
    $add = function (string $what, int $count) use (&$done): void {
        if ($count > 0) {
            $done[$what] = ($done[$what] ?? 0) + $count;
        }
    };
    $known = cleanup_known_tables();
    $types = function (string $table, string $column = 'entity_type') use ($pdo): array {
        try {
            return array_filter($pdo->query("SELECT DISTINCT {$column} FROM {$table} WHERE {$column} IS NOT NULL")->fetchAll(PDO::FETCH_COLUMN));
        } catch (Throwable $e) {
            return [];
        }
    };

    // 1. Tabele z parą (entity_type, entity_id), gdzie typ to nazwa tabeli.
    $polymorphic = [
        'project_links' => t('przypisania do projektów'), 'document_links' => t('powiązania dokumentów'), 'task_links' => t('urządzenia zadań'), 'contact_links' => t('przypisania osób'),
        'license_links' => t('przypisania licencji'), 'service_links' => t('elementy usług'), 'risk_links' => t('aktywa ryzyk'), 'incident_links' => t('elementy incydentów'), 'entity_tags' => t('tagi'), 'entity_aliases' => t('własne nazwy'),
        'management_accesses' => t('dostępy do zarządzania'), 'availability_spans' => t('historia dostępności'),
        'detected_software' => t('wykryte oprogramowanie'), 'version_changes' => t('historia wersji'), 'version_os_state' => t('zapamiętane wersje systemów'),
        'external_refs' => t('identyfikatory zewnętrzne (API)'),
    ];
    foreach ($polymorphic as $table => $label) {
        foreach ($types($table) as $type) {
            if (!in_array($type, $known, true)) {
                continue;
            }
            $add($label, cleanup_exec($pdo, "DELETE l FROM {$table} l LEFT JOIN {$type} t ON t.id = l.entity_id WHERE l.entity_type = ? AND t.id IS NULL", [$type]));
        }
    }
    // Zdjęcia: wiersz i plik.
    foreach ($types('attachments') as $type) {
        if (!in_array($type, $known, true)) {
            continue;
        }
        $stmt = $pdo->prepare("SELECT a.id, a.entity_id FROM attachments a LEFT JOIN {$type} t ON t.id = a.entity_id WHERE a.entity_type = ? AND t.id IS NULL");
        $stmt->execute([$type]);
        foreach ($stmt->fetchAll() as $photo) {
            if (!$dryRun) {
                attachment_delete($type, (int) $photo['entity_id'], (int) $photo['id']);
            }
            $add(t('zdjęcia'), 1);
        }
    }
    foreach ($types('l2_links', 'peer_type') as $type) {
        if (in_array($type, $known, true)) {
            $add(t('połączenia wykryte'), cleanup_exec($pdo, "DELETE l FROM l2_links l LEFT JOIN {$type} t ON t.id = l.peer_id WHERE l.peer_type = ? AND t.id IS NULL", [$type]));
        }
    }
    foreach ($types('discovered_hosts') as $type) {
        if (in_array($type, $known, true)) {
            $add(t('wykryte hosty (odpięte)'), cleanup_exec($pdo, "UPDATE discovered_hosts h LEFT JOIN {$type} t ON t.id = h.entity_id SET h.entity_type = NULL, h.entity_id = NULL, h.status = IF(h.status = 'known', 'new', h.status) WHERE h.entity_type = ? AND t.id IS NULL", [$type]));
        }
    }
    foreach ($types('access_path_hops') as $type) {
        if (in_array($type, $known, true)) {
            $add(t('hopy ścieżek (zamienione na opis)'), cleanup_exec($pdo, "UPDATE access_path_hops h LEFT JOIN {$type} t ON t.id = h.entity_id SET h.label = COALESCE(h.label, '(usunięty element)'), h.entity_type = NULL, h.entity_id = NULL WHERE h.entity_type = ? AND t.id IS NULL", [$type]));
        }
    }
    // Kontenery po usuniętych maszynach i serwerach. Parami (typ, id), bo w układzie 4.0 host_containers jest widokiem.
    foreach ($types('host_containers', 'host_type') as $type) {
        if (!in_array($type, $known, true)) {
            continue;
        }
        $stmt = $pdo->prepare("SELECT DISTINCT c.host_id FROM host_containers c LEFT JOIN {$type} t ON t.id = c.host_id WHERE c.host_type = ? AND t.id IS NULL");
        $stmt->execute([$type]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $hostId) {
            $add(t('kontenery'), cleanup_host_containers($pdo, $type, (int) $hostId));
        }
    }
    // 2. Tabele z typem skróconym (wykresy, członkostwo w VLAN-ach).
    foreach (['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines'] as $table) {
        $short = cleanup_short_type($table);
        $add(t('wykresy zużycia'), cleanup_exec($pdo, "DELETE m FROM metric_samples m LEFT JOIN {$table} t ON t.id = m.entity_id WHERE m.entity_type = ? AND t.id IS NULL", [$short]));
        $add(t('przypisania do VLAN-ów'), cleanup_exec($pdo, "DELETE m FROM vlan_members m LEFT JOIN {$table} t ON t.id = m.member_id WHERE m.member_type = ? AND t.id IS NULL", [$short]));
    }
    $add(t('przypisania do VLAN-ów'), cleanup_exec($pdo, 'DELETE m FROM vlan_members m LEFT JOIN vlans v ON v.id = m.vlan_id WHERE v.id IS NULL'));

    // 3. Tabele podrzędne bez klucza obcego w bazie: wiersze, których rodzic zniknął.
    $children = [
        ['network_device_interfaces', 'network_device_id', 'network_devices', t('interfejsy urządzeń')],
        ['network_device_users', 'network_device_id', 'network_devices', t('konta dostępowe')],
        ['wifi_networks', 'network_device_id', 'network_devices', 'sieci WiFi'],
        ['wifi_access_points', 'network_device_id', 'network_devices', t('punkty dostępowe WiFi')],
        ['wifi_clients', 'network_device_id', 'network_devices', 'klienci WiFi'],
        ['wifi_radios', 'wifi_network_id', 'wifi_networks', 'nadajniki WiFi'],
        ['physical_server_networks', 'physical_server_id', 'physical_servers', t('interfejsy serwerów')],
        ['physical_server_partitions', 'physical_server_id', 'physical_servers', t('partycje serwerów')],
        ['virtual_machine_networks', 'virtual_machine_id', 'virtual_machines', t('interfejsy VM')],
        ['virtual_machine_partitions', 'virtual_machine_id', 'virtual_machines', t('partycje VM')],
        ['virtual_machine_users', 'virtual_machine_id', 'virtual_machines', t('konta dostępowe')],
        ['hypervisor_users', 'hypervisor_id', 'hypervisors', t('konta dostępowe')],
        ['application_users', 'application_id', 'applications', t('konta dostępowe')],
        ['project_users', 'project_id', 'projects', t('konta dostępowe')],
        ['physical_server_users', 'physical_server_id', 'physical_servers', t('konta dostępowe')],
        ['task_assignees', 'task_id', 'tasks', t('osoby przypisane do zadań')],
        ['task_links', 'task_id', 'tasks', t('urządzenia zadań')],
        ['task_dependencies', 'task_id', 'tasks', t('zależności zadań')],
        ['task_dependencies', 'parent_id', 'tasks', t('zależności zadań')],
        ['document_links', 'document_id', 'documents', t('powiązania dokumentów')],
        ['project_links', 'project_id', 'projects', t('przypisania do projektów')],
        ['contact_links', 'contact_id', 'contacts', t('przypisania osób')],
        ['license_links', 'license_id', 'licenses', t('przypisania licencji')],
        ['service_links', 'service_id', 'services', t('elementy usług')],
        ['risk_links', 'risk_id', 'risks', t('aktywa ryzyk')],
        ['entity_tags', 'tag_id', 'tags', t('tagi')],
        ['agent_scan_results', 'agent_host_id', 'agent_hosts', t('raporty agentów')],
    ];
    foreach ($children as [$table, $column, $parent, $label]) {
        $add($label, cleanup_exec($pdo, "DELETE c FROM {$table} c LEFT JOIN {$parent} p ON p.id = c.{$column} WHERE c.{$column} IS NOT NULL AND p.id IS NULL"));
    }
    // Przypisania wykrytych hostów "na zapas": do usuniętych projektów / tagów albo po usuniętych hostach.
    foreach (['project' => 'projects', 'tag' => 'tags'] as $kind => $parent) {
        $add(t('przypisania wykrytych hostów'), cleanup_exec($pdo, "DELETE a FROM discovered_host_assignments a LEFT JOIN {$parent} p ON p.id = a.target_id WHERE a.kind = ? AND p.id IS NULL", [$kind]));
    }
    $add(t('przypisania wykrytych hostów'), cleanup_exec($pdo, 'DELETE a FROM discovered_host_assignments a LEFT JOIN discovered_hosts h ON h.id = a.discovered_host_id WHERE h.id IS NULL'));
    $add(t('znaczniki przypisań po usuniętych urządzeniach skanowanych'), cleanup_exec($pdo, 'DELETE m FROM scan_target_assigned m LEFT JOIN scan_targets t ON t.id = m.scan_target_id WHERE t.id IS NULL'));
    $add(t('nieaktualne wskazania (wyzerowane)'), cleanup_exec($pdo, 'UPDATE scan_targets t LEFT JOIN companies c ON c.id = t.assign_company_id SET t.assign_company_id = NULL, t.assign_project_id = NULL, t.assign_tag_ids = NULL WHERE t.assign_company_id IS NOT NULL AND c.id IS NULL'));
    $add(t('nieaktualne wskazania (wyzerowane)'), cleanup_exec($pdo, 'UPDATE scan_targets t LEFT JOIN projects p ON p.id = t.assign_project_id SET t.assign_project_id = NULL WHERE t.assign_project_id IS NOT NULL AND p.id IS NULL'));
    $add(t('nieaktualne wskazania (wyzerowane)'), cleanup_exec($pdo, 'UPDATE discovered_hosts h LEFT JOIN companies c ON c.id = h.company_id SET h.company_id = NULL WHERE h.company_id IS NOT NULL AND c.id IS NULL'));
    // Wskazania opcjonalne: zerowane zamiast usuwania wiersza.
    $optional = [
        ['network_device_interfaces', 'network_id', 'networks'], ['physical_server_networks', 'network_id', 'networks'], ['virtual_machine_networks', 'network_id', 'networks'],
        ['wifi_networks', 'network_id', 'networks'], ['wifi_networks', 'vlan_id', 'vlans'], ['networks', 'vlan_id', 'vlans'],
        ['physical_server_networks', 'switch_device_id', 'network_devices'], ['wifi_clients', 'wifi_network_id', 'wifi_networks'],
    ];
    foreach ($optional as [$table, $column, $parent]) {
        $add(t('nieaktualne wskazania (wyzerowane)'), cleanup_exec($pdo, "UPDATE {$table} c LEFT JOIN {$parent} p ON p.id = c.{$column} SET c.{$column} = NULL WHERE c.{$column} IS NOT NULL AND p.id IS NULL"));
    }
    // Uprawnienia i reguły przechowywania dla usuniętych projektów / tagów.
    foreach (['project' => 'projects', 'tag' => 'tags'] as $scope => $table) {
        $add(t('nadania uprawnień'), cleanup_exec($pdo, "DELETE g FROM user_grants g LEFT JOIN {$table} t ON t.id = g.scope_id WHERE g.scope_type = ? AND t.id IS NULL", [$scope]));
        $add(t('wyjątki przechowywania historii'), cleanup_exec($pdo, "DELETE r FROM retention_rules r LEFT JOIN {$table} t ON t.id = r.scope_id WHERE r.scope_type = ? AND t.id IS NULL", [$scope]));
    }
    return $done;
}

function cleanup_orphans_text(array $done): string
{
    if (!$done) {
        return t('nie znaleziono osieroconych wpisów');
    }
    $parts = [];
    foreach ($done as $what => $count) {
        $parts[] = $what . ': ' . $count;
    }
    return implode(', ', $parts);
}

/* ====================== Usuwanie firmy / projektu razem z tym, co należy tylko do nich ====================== */

/** Typy "majątku", które mogą zniknąć razem z projektem / firmą. Reszta (VLANy, sieci, szafy, osoby, licencje...) to zasoby wspólne. */
function cleanup_asset_types(): array
{
    return ['applications', 'virtual_machines', 'hypervisors', 'physical_servers', 'network_devices'];
}

/** Przynależność elementów: ['typ:id' => ['projects' => [id => true]]] - jednym przejściem po tabelach powiązań. */
function cleanup_owner_map(PDO $pdo): array
{
    $map = [];
    $put = function (string $type, int $id, string $kind, int $ownerId) use (&$map): void {
        $map[$type . ':' . $id][$kind][$ownerId] = true;
    };
    foreach ($pdo->query('SELECT project_id, entity_type, entity_id FROM project_links') as $row) {
        $put((string) $row['entity_type'], (int) $row['entity_id'], 'projects', (int) $row['project_id']);
    }
    return $map;
}

/**
 * Plan usunięcia firmy albo projektu razem z zawartością.
 * Element znika, gdy należy WYŁĄCZNIE do usuwanych projektów (i żaden jego element podrzędny nie należy gdzie indziej).
 * Element należący także do innego projektu zostaje - traci tylko przypisanie.
 *
 * Zwraca ['delete' => [typ => [id => nazwa]], 'keep' => [[typ, id, nazwa, powód], ...]] albo null dla innych typów.
 */
function cleanup_cascade_plan(PDO $pdo, string $type, int $id): ?array
{
    if (!in_array($type, ['companies', 'projects'], true)) {
        return null;
    }
    $owners = cleanup_owner_map($pdo);
    $ids = function (string $sql, array $params = []) use ($pdo): array {
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    };
    $name = fn (string $t, int $i): string => entity_display_name($t, $i) ?: '#' . $i;
    $delete = [];
    $keep = [];
    $projects = [];     // usuwane projekty [id => true]
    $candidates = [];   // 'typ:id' => [typ, id]

    if ($type === 'projects') {
        $projects[$id] = true;
    } else {
        foreach ($ids('SELECT id FROM projects WHERE company_id = ?', [$id]) as $projectId) {
            $projects[$projectId] = true;
            $delete['projects'][$projectId] = $name('projects', $projectId);
        }
        foreach ($ids('SELECT id FROM data_centers WHERE company_id = ?', [$id]) as $dcId) {
            $delete['data_centers'][$dcId] = $name('data_centers', $dcId);
            foreach ($ids('SELECT id FROM racks WHERE data_center_id = ?', [$dcId]) as $rackId) {
                $delete['racks'][$rackId] = $name('racks', $rackId);
                // Sprzęt stojący w szafach firmy: kandydat do usunięcia, o ile nie należy do cudzego projektu.
                foreach (['physical_servers', 'network_devices'] as $table) {
                    foreach ($ids("SELECT id FROM {$table} WHERE rack_id = ?", [$rackId]) as $itemId) {
                        $candidates[$table . ':' . $itemId] = [$table, $itemId];
                    }
                }
            }
        }
        foreach ($ids('SELECT id FROM networks WHERE company_id = ?', [$id]) as $networkId) {
            $delete['networks'][$networkId] = $name('networks', $networkId);
        }
        foreach ($ids('SELECT id FROM contacts WHERE company_id = ?', [$id]) as $contactId) {
            $delete['contacts'][$contactId] = $name('contacts', $contactId);
        }
    }

    // Kandydaci: wszystko przypięte do usuwanych projektów.
    foreach (array_keys($projects) as $projectId) {
        $stmt = $pdo->prepare("SELECT entity_type, entity_id FROM project_links WHERE project_id = ?");
        $stmt->execute([$projectId]);
        foreach ($stmt as $row) {
            $candidates[$row['entity_type'] . ':' . (int) $row['entity_id']] = [(string) $row['entity_type'], (int) $row['entity_id']];
        }
    }
    // Powód pozostawienia: element (albo coś pod nim) należy do projektu spoza usuwanych.
    $outside = function (string $t, int $i) use ($owners, $projects, $name): ?string {
        $own = $owners[$t . ':' . $i] ?? [];
        $otherProjects = array_diff_key($own['projects'] ?? [], $projects);
        if ($otherProjects) {
            return t('projektu „{other_projects}”', ['other_projects' => $name('projects', (int) array_key_first($otherProjects))]) . (count($otherProjects) > 1 ? ' ' . t('i {n} innych', ['n' => (count($otherProjects) - 1)]) : '');
        }
        return null;
    };
    foreach (array_keys($projects) as $projectId) {
        foreach ($ids('SELECT id FROM tasks WHERE project_id = ?', [$projectId]) as $taskId) {
            $delete['tasks'][$taskId] = $name('tasks', $taskId);
        }
    }
    $assetTypes = cleanup_asset_types();
    $exists = function (string $t, int $i) use ($pdo): bool {
        try {
            $stmt = $pdo->prepare("SELECT 1 FROM {$t} WHERE id = ?");
            $stmt->execute([$i]);
            return (bool) $stmt->fetchColumn();
        } catch (Throwable $e) {
            return false;
        }
    };
    $known = cleanup_known_tables();
    foreach ($candidates as [$t, $i]) {
        if (!in_array($t, $known, true) || !$exists($t, $i) || isset($delete[$t][$i])) {
            continue;
        }
        $label = $name($t, $i);
        if (!in_array($t, $assetTypes, true)) {
            $keep[] = [$t, $i, $label, t('zasób wspólny – zostaje, znika tylko przypisanie')];
            continue;
        }
        $reason = $outside($t, $i);
        if ($reason !== null) {
            $keep[] = [$t, $i, $label, t('należy też do') . ' ' . $reason];
            continue;
        }
        foreach (cleanup_tree($pdo, $t, $i) as [$childType, $childId]) {
            $childReason = $outside($childType, $childId);
            if ($childReason !== null) {
                $reason = t('jego element „{child_id}” należy do', ['child_id' => $name($childType, $childId)]) . ' ' . $childReason;
                break;
            }
        }
        if ($reason !== null) {
            $keep[] = [$t, $i, $label, $reason];
        } else {
            $delete[$t][$i] = $label;
        }
    }
    return ['delete' => $delete, 'keep' => $keep];
}

/** Kolejność usuwania: najpierw to, co "najgłębiej", na końcu kontenery. */
function cleanup_delete_order(): array
{
    return ['tasks', 'applications', 'virtual_machines', 'hypervisors', 'physical_servers', 'network_devices', 'networks', 'contacts', 'projects', 'racks', 'data_centers'];
}
