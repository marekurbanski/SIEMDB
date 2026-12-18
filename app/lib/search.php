<?php

/**
 * Wyszukiwarka globalna: podpowiedzi podczas pisania i strona wyników.
 * Szuka w polach wszystkich list (definicje encji), własnych nazwach, wykrytych hostach, ścieżkach dostępu,
 * danych ze skanów (vSwitche, portgrupy, datastore'y, trasy, tunele, dzierżawy DHCP, karty VM) i w pozycjach menu.
 * Każdy wynik zna swoje miejsce: menu → element → zakładka, i respektuje uprawnienia użytkownika.
 */

/** Klucz pozycji menu → "Grupa → Pozycja". */
function search_menu_paths(): array
{
    static $paths = null;
    if ($paths !== null) {
        return $paths;
    }
    $paths = [];
    foreach (menu_items() as $item) {
        if (is_array($item[3])) {
            foreach ($item[3] as $sub) {
                $paths[$sub[0]] = ['path' => $item[1] . ' → ' . $sub[1], 'url' => $sub[3], 'icon' => $sub[2], 'label' => $sub[1]];
            }
        } else {
            $paths[$item[0]] = ['path' => $item[1], 'url' => $item[3], 'icon' => $item[2], 'label' => $item[1]];
        }
    }
    return $paths;
}

/** Tabele podrzędne: wynik pokazujemy przy elemencie nadrzędnym, z właściwą zakładką. */
function search_child_map(): array
{
    return [
        'virtual_machine_networks' => [['virtual_machine_id', 'virtual_machines', 'vm-network', 'Sieć']],
        'virtual_machine_partitions' => [['virtual_machine_id', 'virtual_machines', 'vm-disks', 'Dyski']],
        'virtual_machine_users' => [['virtual_machine_id', 'virtual_machines', 'resource-access', 'Konta i dostępy']],
        'physical_server_networks' => [['physical_server_id', 'physical_servers', 'form', 'Interfejsy']],
        'physical_server_partitions' => [['physical_server_id', 'physical_servers', 'vm-disks', 'Dyski']],
        'server_components' => [['physical_server_id', 'physical_servers', 'form', 'Komponenty urządzeń'], ['network_device_id', 'network_devices', 'form', 'Komponenty urządzeń']],
        'network_device_interfaces' => [['network_device_id', 'network_devices', 'nd-interfaces', 'Interfejsy']],
        'network_device_users' => [['network_device_id', 'network_devices', 'resource-access', 'Konta i dostępy']],
        'hypervisor_users' => [['hypervisor_id', 'hypervisors', 'resource-access', 'Konta i dostępy']],
        'application_users' => [['application_id', 'applications', 'resource-access', 'Konta i dostępy']],
        'project_users' => [['project_id', 'projects', 'resource-access', 'Konta i dostępy']],
        'physical_server_users' => [['physical_server_id', 'physical_servers', 'resource-access', 'Konta i dostępy']],
        'discovered_ports' => [['virtual_machine_id', 'virtual_machines', 'vm-ports', 'Porty i usługi'], ['physical_server_id', 'physical_servers', 'ports', 'Porty'], ['hypervisor_id', 'hypervisors', 'ports', 'Porty'], ['network_device_id', 'network_devices', 'ports', 'Porty']],
    ];
}

/** Zakładki najważniejszych typów - do szybkich linków w wynikach. */
function search_type_tabs(): array
{
    return [
        'hypervisors' => ['overview' => 'Przegląd', 'form' => 'Dane', 'projects' => 'Projekty', 'hv-vms' => 'Maszyny VM', 'hv-network' => 'Sieć wirtualna', 'hv-storage' => 'Datastore\'y', 'vlans' => 'VLANy'],
        'virtual_machines' => ['overview' => 'Przegląd', 'form' => 'Dane', 'projects' => 'Projekty', 'vm-network' => 'Sieć', 'vm-ports' => 'Porty', 'vm-disks' => 'Dyski'],
        'physical_servers' => ['overview' => 'Przegląd', 'form' => 'Dane', 'projects' => 'Projekty', 'ps-virt' => 'Wirtualizacja i VM', 'vm-disks' => 'Dyski'],
        'network_devices' => ['overview' => 'Przegląd', 'form' => 'Dane', 'projects' => 'Projekty', 'nd-interfaces' => 'Interfejsy', 'nd-routing' => 'Routing', 'nd-neighbors' => 'Urządzenia w sieci', 'nd-links' => 'Połączenia', 'vlans' => 'VLANy'],
        'networks' => ['network-members' => 'Adresy w sieci', 'form' => 'Dane', 'projects' => 'Projekty'],
        'vlans' => ['vlan-members' => 'Urządzenia', 'vlan-networks' => 'Sieci i połączenia', 'form' => 'Dane', 'projects' => 'Projekty'],
        'applications' => ['form' => 'Dane', 'projects' => 'Projekty', 'resource-access' => 'Konta i dostępy'],
        'racks' => ['rack-layout' => 'Układ szafy', 'form' => 'Dane', 'photos' => 'Zdjęcia'],
        'data_centers' => ['form' => 'Dane', 'dc-racks' => 'Szafy i sieci', 'projects' => 'Projekty'],
        'companies' => ['form' => 'Dane', 'company-people' => 'Osoby kontaktowe', 'company-resources' => 'Zasoby firmy'],
        'projects' => ['linked' => 'Elementy', 'members' => 'Uczestnicy', 'tasks' => 'Zadania', 'documents' => 'Dokumentacja', 'form' => 'Dane'],
        'sim_cards' => ['form' => 'Dane', 'projects' => 'Projekty'],
        'documents' => ['view' => 'Treść', 'files' => 'Załączniki', 'form' => 'Edycja'],
    ];
}

function search_snippet(string $text, string $q, int $radius = 46): string
{
    $text = trim(preg_replace('/\s+/u', ' ', $text));
    $pos = mb_stripos($text, $q);
    if ($pos === false) {
        return mb_strlen($text) > 2 * $radius ? mb_substr($text, 0, 2 * $radius) . '…' : $text;
    }
    $start = max(0, $pos - $radius);
    $snippet = mb_substr($text, $start, mb_strlen($q) + 2 * $radius);
    return ($start > 0 ? '…' : '') . $snippet . ($start + mb_strlen($snippet) < mb_strlen($text) ? '…' : '');
}

/** Bezpieczne wyróżnienie szukanej frazy (tekst jest escapowany, znacznik dodajemy sami). */
function search_highlight(string $text, string $q): string
{
    $pos = $q !== '' ? mb_stripos($text, $q) : false;
    if ($pos === false) {
        return e($text);
    }
    return e(mb_substr($text, 0, $pos)) . '<mark>' . e(mb_substr($text, $pos, mb_strlen($q))) . '</mark>' . e(mb_substr($text, $pos + mb_strlen($q)));
}

function search_score(string $title, string $q, int $base): int
{
    $t = mb_strtolower($title);
    $needle = mb_strtolower($q);
    if ($t === $needle) {
        return $base + 60;
    }
    if (str_starts_with($t, $needle)) {
        return $base + 40;
    }
    if (preg_match('/(^|[\s\-_.\/])' . preg_quote($needle, '/') . '/u', $t)) {
        return $base + 30;
    }
    return mb_stripos($title, $q) !== false ? $base + 20 : $base;
}

/**
 * Szuka frazy. Zwraca listę wyników posortowaną trafnością:
 * [title, kind, type, id, menu, path, tab, tab_label, url, field, snippet, score]
 */
function search_run(string $q, int $limit = 60, int $perSource = 12): array
{
    $q = trim($q);
    if (mb_strlen($q) < 2) {
        return [];
    }
    $pdo = db();
    $like = '%' . addcslashes($q, '%_\\') . '%';
    $menu = search_menu_paths();
    $defs = entity_definitions();
    $types = sysmon_all_types();
    $childMap = search_child_map();
    $results = [];
    $seen = [];

    $push = function (array $r) use (&$results, &$seen) {
        $key = $r['url'] . '|' . ($r['field'] ?? '');
        $elementKey = ($r['type'] ?? '') . ':' . ($r['id'] ?? '') . ':' . ($r['tab'] ?? '');
        if (isset($seen[$key]) || (($r['type'] ?? '') !== '' && isset($seen['el:' . $elementKey]) && $seen['el:' . $elementKey] >= $r['score'])) {
            return;
        }
        $seen[$key] = true;
        if (($r['type'] ?? '') !== '') {
            $seen['el:' . $elementKey] = $r['score'];
        }
        $results[] = $r + ['tab' => '', 'tab_label' => '', 'field' => '', 'snippet' => '', 'type' => '', 'id' => 0];
    };

    /** Wynik wskazujący element (z opcjonalną zakładką). */
    $element = function (string $type, int $id, ?string $title, int $score, string $field = '', string $snippet = '', string $tab = '', string $tabLabel = '', ?string $kind = null) use ($push, $menu, $defs, $types, $q) {
        if ($id <= 0 || !isset($defs[$type]) || !user_can('view', $type, $id) || !scope_filter_allows($type, $id)) {
            return;
        }
        $labelField = $types[$type][0] ?? null;
        $name = $title ?? ($labelField ? row_label($id, $type, $labelField, false) : '');
        $alias = isset($types[$type]) ? entity_alias($type, $id) : null;
        if ($type === 'vlans') {
            $tag = row_label($id, 'vlans', 'vlan_tag');
            $name = 'VLAN ' . $tag . ($name !== '' && $name !== 'VLAN ' . $tag ? ' · ' . $name : '');
        }
        $display = $alias !== null && $alias !== $name ? $alias . ' (' . $name . ')' : $name;
        $menuPath = $menu[$type]['path'] ?? ($defs[$type]['title'] ?? $type);
        $push([
            'title' => $display !== '' ? $display : $defs[$type]['singular'] . ' #' . $id,
            'kind' => $kind ?? $defs[$type]['singular'],
            'type' => $type,
            'id' => $id,
            'menu' => $menuPath,
            'path' => $menuPath . ' → ' . ($display !== '' ? $display : '#' . $id) . ($tabLabel !== '' ? ' → zakładka „' . $tabLabel . '”' : ''),
            'tab' => $tab,
            'tab_label' => $tabLabel,
            'url' => entity_url($type, $id, $tab !== '' ? 'tab-' . $tab : ''),
            'field' => $field,
            'snippet' => $snippet,
            'score' => $score,
        ]);
    };

    // --- 1. Pozycje menu
    foreach ($menu as $key => $m) {
        if (mb_stripos($m['label'], $q) !== false) {
            $push(['title' => $m['label'], 'kind' => 'Menu', 'menu' => $m['path'], 'path' => 'Menu → ' . $m['path'], 'url' => $m['url'], 'score' => search_score($m['label'], $q, 45)]);
        }
    }

    // --- 1b. "vlan 22" / "vlan": VLANy po numerze (nazwa VLANu zwykle nie zawiera słowa "VLAN")
    if (preg_match('/^vlan\s*(\d*)$/iu', $q, $vm)) {
        $stmt = $vm[1] !== ''
            ? $pdo->prepare('SELECT id, name, vlan_tag FROM vlans WHERE CAST(vlan_tag AS CHAR) LIKE ? ORDER BY vlan_tag LIMIT 12')
            : $pdo->prepare('SELECT id, name, vlan_tag FROM vlans WHERE ? IS NOT NULL ORDER BY vlan_tag LIMIT 12');
        $stmt->execute([$vm[1] !== '' ? $vm[1] . '%' : '']);
        foreach ($stmt as $row) {
            $element('vlans', (int) $row['id'], (string) $row['name'], $vm[1] !== '' && (string) $row['vlan_tag'] === $vm[1] ? 110 : 72);
        }
    }

    // --- 2. Własne nazwy elementów
    $stmt = $pdo->prepare('SELECT entity_type, entity_id, alias FROM entity_aliases WHERE alias LIKE ? LIMIT 20');
    $stmt->execute([$like]);
    foreach ($stmt as $row) {
        $element((string) $row['entity_type'], (int) $row['entity_id'], null, search_score((string) $row['alias'], $q, 60), 'Własna nazwa', (string) $row['alias']);
    }

    // --- 3. Wszystkie listy (definicje encji): pola tekstowe, adresy, numery
    $numeric = ctype_digit($q);
    foreach ($defs as $type => $def) {
        if (in_array($type, ['agent_scan_results', 'agent_hosts'], true)) {
            continue;
        }
        $columns = [];
        foreach ($def['fields'] as $field => $meta) {
            $fieldType = $meta['type'] ?? 'text';
            if (in_array($fieldType, ['text', 'textarea', 'email'], true) || ($numeric && $fieldType === 'number' && in_array($field, ['vlan_tag', 'port', 'access_vlan', 'native_vlan'], true))) {
                $columns[$field] = preg_replace('/\s*\(.*$/u', '', (string) $meta['label']);
            }
        }
        if ($type === 'documents') {
            $columns['content_text'] = 'Treść';
        }
        unset($columns['license_key']);
        if (!$columns) {
            continue;
        }
        $table = preg_replace('/[^a-z0-9_]/i', '', (string) $def['table']);
        $where = implode(' OR ', array_map(fn ($col) => "`{$col}` LIKE ?", array_keys($columns)));
        try {
            $stmt = $pdo->prepare("SELECT * FROM `{$table}` WHERE {$where} LIMIT " . (int) ($perSource * 3));
            $stmt->execute(array_fill(0, count($columns), $like));
            $rows = $stmt->fetchAll();
        } catch (Throwable $e) {
            continue;   // kolumna z definicji nie istnieje jeszcze w bazie
        }
        $labelField = $types[$type][0] ?? (isset($columns['name']) ? 'name' : (isset($columns['hostname']) ? 'hostname' : (isset($columns['login']) ? 'login' : array_key_first($columns))));
        $taken = 0;
        foreach ($rows as $row) {
            if ($taken >= $perSource) {
                break;
            }
            $matchField = '';
            $matchValue = '';
            foreach ([$labelField => $columns[$labelField] ?? ''] + $columns as $field => $label) {
                if (isset($row[$field]) && mb_stripos((string) $row[$field], $q) !== false) {
                    $matchField = (string) $label;
                    $matchValue = (string) $row[$field];
                    $isLabel = $field === $labelField;
                    break;
                }
            }
            if ($matchField === '') {
                continue;
            }
            $title = (string) ($row[$labelField] ?? '');
            $score = !empty($isLabel) ? search_score($title, $q, 50) : 30;
            if (!isset($types[$type]) && !isset($childMap[$type])) {
                $score -= 15;   // listy pomocnicze (np. konta dostępowe) poniżej głównych elementów
            }

            if (isset($childMap[$type])) {
                // Wiersz tabeli podrzędnej → element nadrzędny + zakładka
                foreach ($childMap[$type] as [$fk, $parentType, $tab, $tabLabel]) {
                    if (!empty($row[$fk])) {
                        $childTitle = $title !== '' ? $title : $matchValue;
                        $element($parentType, (int) $row[$fk], null, min(44, $score - 25), $def['singular'] . ' · ' . $matchField, search_snippet(($childTitle !== $matchValue ? $childTitle . ': ' : '') . $matchValue, $q), $tab, $tabLabel);
                        $taken++;
                        continue 2;
                    }
                }
            }
            $element($type, (int) $row['id'], isset($types[$type]) ? $title : ($title !== '' ? $title : $def['singular'] . ' #' . $row['id']), $score, !empty($isLabel) ? '' : $matchField, !empty($isLabel) ? '' : search_snippet($matchValue, $q));
            $taken++;
        }
    }

    // --- 4. Dane ze skanów zapisane przy elementach (JSON)
    $inJson = function (array $items, array $keys) use ($q): array {
        $hits = [];
        foreach ($items as $item) {
            foreach ($keys as $key) {
                $value = $item[$key] ?? null;
                if (is_array($value)) {
                    $value = implode(', ', array_map(fn ($v) => is_array($v) ? implode(' ', array_map('strval', array_filter($v, 'is_scalar'))) : (string) $v, $value));
                }
                if (is_scalar($value) && $value !== '' && mb_stripos((string) $value, $q) !== false) {
                    $hits[] = (string) $value;
                    break;
                }
            }
            if (count($hits) >= 4) {
                break;
            }
        }
        return $hits;
    };
    foreach ($pdo->query('SELECT id, name, inventory_json FROM hypervisors WHERE inventory_json IS NOT NULL') as $h) {
        if (mb_stripos((string) $h['inventory_json'], $q) === false) {
            continue;
        }
        $inv = json_decode((string) $h['inventory_json'], true) ?: [];
        foreach ([
            ['vswitches', ['name'], 'hv-network', 'Sieć wirtualna', 'vSwitch'],
            ['portgroups', ['name'], 'hv-network', 'Sieć wirtualna', 'Portgrupa'],
            ['pnics', ['name', 'mac', 'description'], 'hv-network', 'Sieć wirtualna', 'Karta fizyczna'],
            ['vmkernel', ['name', 'ip', 'mac'], 'hv-network', 'Sieć wirtualna', 'VMkernel'],
            ['datastores', ['name', 'uuid'], 'hv-storage', 'Datastore\'y', 'Datastore'],
        ] as [$section, $keys, $tab, $tabLabel, $what]) {
            if ($hits = $inJson($inv[$section] ?? [], $keys)) {
                $element('hypervisors', (int) $h['id'], (string) $h['name'], 34, $what, implode(', ', $hits), $tab, $tabLabel);
            }
        }
    }
    foreach ($pdo->query('SELECT id, name, inventory_json FROM network_devices WHERE inventory_json IS NOT NULL') as $d) {
        if (mb_stripos((string) $d['inventory_json'], $q) === false) {
            continue;
        }
        $inv = json_decode((string) $d['inventory_json'], true) ?: [];
        foreach ([
            ['routes', ['dst', 'destination', 'gateway', 'comment'], 'nd-routing', 'Routing', 'Trasa'],
            ['tunnels', ['name', 'remote', 'remote-address', 'comment', 'endpoint'], 'nd-vpn', 'VPN i tunele', 'Tunel'],
            ['bonds', ['name', 'slaves'], 'nd-l2', 'Bonding / agregacje', 'Agregacja'],
            ['dhcp_leases', ['hostname', 'ip', 'mac', 'comment'], 'nd-neighbors', 'Urządzenia w sieci', 'Dzierżawa DHCP'],
            ['neighbors', ['device', 'ip', 'mac'], 'nd-neighbors', 'Urządzenia w sieci', 'Sąsiad'],
            ['host_names', ['name', 'ip'], 'nd-neighbors', 'Urządzenia w sieci', 'Nazwa hosta'],
            ['services', ['name', 'port'], 'nd-services', 'Usługi zarządzania', 'Usługa'],
        ] as [$section, $keys, $tab, $tabLabel, $what]) {
            if ($hits = $inJson($inv[$section] ?? [], $keys)) {
                $element('network_devices', (int) $d['id'], (string) $d['name'], 32, $what, implode(', ', $hits), $tab, $tabLabel);
            }
        }
    }
    $stmt = $pdo->prepare('SELECT id, name, stats_json FROM virtual_machines WHERE stats_json LIKE ? LIMIT 40');
    $stmt->execute([$like]);
    foreach ($stmt as $vm) {
        $stats = json_decode((string) $vm['stats_json'], true) ?: [];
        if ($hits = $inJson($stats['nics'] ?? [], ['network', 'vswitch', 'mac', 'ip'])) {
            $element('virtual_machines', (int) $vm['id'], (string) $vm['name'], 32, 'Karta sieciowa', implode(', ', $hits), 'vm-network', 'Sieć');
        }
    }

    // --- 5. Dostępy do zarządzania (bez haseł)
    $stmt = $pdo->prepare('SELECT * FROM management_accesses WHERE label LIKE ? OR url LIKE ? OR login LIKE ? OR notes LIKE ? LIMIT 20');
    $stmt->execute([$like, $like, $like, $like]);
    foreach ($stmt as $row) {
        $element((string) $row['entity_type'], (int) $row['entity_id'], null, 30, 'Dostęp do zarządzania', search_snippet(trim($row['label'] . ' ' . $row['url'] . ' ' . $row['login']), $q), 'form', 'Dane i edycja');
    }

    // --- 5b. Numer telefonu SIM wpisany z innymi odstępami, nazwy załączników, osoby przypisane do zadań
    $digits = (string) preg_replace('/\D+/', '', $q);
    if (strlen($digits) >= 5 && preg_match('/^[\d\s+\-()]+$/', $q)) {
        $stmt = $pdo->prepare("SELECT id, label, phone_number, iccid FROM sim_cards WHERE REGEXP_REPLACE(phone_number, '[^0-9]', '') LIKE ? OR iccid LIKE ? LIMIT 12");
        $stmt->execute(['%' . $digits . '%', '%' . $digits . '%']);
        foreach ($stmt as $row) {
            $element('sim_cards', (int) $row['id'], (string) $row['label'], 70, 'Numer', trim($row['phone_number'] . ' · ' . $row['iccid'], ' ·'));
        }
    }
    $stmt = $pdo->prepare("SELECT entity_type, entity_id, file_name, caption FROM attachments WHERE entity_type <> 'documents_draft' AND (file_name LIKE ? OR caption LIKE ?) LIMIT 30");
    $stmt->execute([$like, $like]);
    foreach ($stmt as $row) {
        $isDocument = $row['entity_type'] === 'documents';
        $element((string) $row['entity_type'], (int) $row['entity_id'], null, 36, $isDocument ? 'Załącznik' : 'Zdjęcie', trim($row['file_name'] . ' · ' . $row['caption'], ' ·'), $isDocument ? 'files' : 'photos', $isDocument ? 'Załączniki' : 'Zdjęcia');
    }
    $stmt = $pdo->prepare("SELECT a.task_id, COALESCE(c.name, u.name) AS person FROM task_assignees a LEFT JOIN contacts c ON a.person_type = 'contact' AND c.id = a.person_id LEFT JOIN users u ON a.person_type = 'user' AND u.id = a.person_id WHERE c.name LIKE ? OR u.name LIKE ? LIMIT 20");
    $stmt->execute([$like, $like]);
    foreach ($stmt as $row) {
        $element('tasks', (int) $row['task_id'], null, 34, 'Osoba', (string) $row['person']);
    }

    // Zadania znalezione po nazwie urządzenia, którego dotyczą (także po własnej nazwie).
    $found = 0;
    foreach (task_devices_map() as $taskId => $devices) {
        foreach ($devices as [$deviceType, $deviceId]) {
            $name = user_can('view', $deviceType, $deviceId) ? task_device_name($deviceType, $deviceId) : '';
            if ($name !== '' && mb_stripos($name, $q) !== false && $found < 20) {
                $element('tasks', $taskId, null, 33, 'Urządzenie', $name);
                $found++;
                break;
            }
        }
    }

    // --- 6. Widoki przekrojowe: tylko dla użytkowników bez ograniczenia zakresu
    if (!user_is_restricted()) {
        try {
            $stmt = $pdo->prepare('SELECT * FROM discovered_hosts WHERE ip LIKE ? OR mac LIKE ? OR hostname LIKE ? OR description LIKE ? OR os_guess LIKE ? ORDER BY last_seen_at DESC LIMIT ' . (int) $perSource);
            $stmt->execute([$like, $like, $like, $like, $like]);
            $foundHosts = $stmt->fetchAll();
            $foundMap = scope_filter_active() ? discovery_assign_map($pdo, $foundHosts) : [];
            foreach ($foundHosts as $h) {
                if (!scope_filter_host($h, $foundMap[(int) $h['id']] ?? [])) {
                    continue;
                }
                $title = (string) ($h['hostname'] ?: $h['ip']);
                $push([
                    'title' => $title . ($h['hostname'] ? ' (' . $h['ip'] . ')' : ''), 'kind' => 'Wykryty host', 'menu' => $menu['discovery']['path'] ?? 'Sieć → Wykryte hosty',
                    'path' => ($menu['discovery']['path'] ?? 'Sieć → Wykryte hosty') . ' → ' . $title, 'url' => 'index.php?page=discovery&host=' . (int) $h['id'] . '#host-form',
                    'field' => 'IP / MAC / nazwa', 'snippet' => trim($h['ip'] . ' · ' . $h['mac'] . ' · ' . $h['os_guess'], ' ·'), 'score' => search_score($title, $q, 38),
                ]);
            }
        } catch (Throwable $e) {
            // brak tabeli wykrytych hostów
        }
        try {
            $stmt = $pdo->prepare('SELECT DISTINCT p.id, p.name, p.description FROM access_paths p LEFT JOIN access_path_hops h ON h.access_path_id = p.id WHERE p.name LIKE ? OR p.description LIKE ? OR h.label LIKE ? OR h.notes LIKE ? OR h.method LIKE ? LIMIT ' . (int) $perSource);
            $stmt->execute([$like, $like, $like, $like, $like]);
            foreach ($stmt as $p) {
                $push([
                    'title' => (string) $p['name'], 'kind' => 'Ścieżka dostępu', 'menu' => $menu['paths']['path'] ?? 'Projekty → Ścieżki dostępu',
                    'path' => ($menu['paths']['path'] ?? 'Projekty → Ścieżki dostępu') . ' → ' . $p['name'], 'url' => 'index.php?page=paths&id=' . (int) $p['id'],
                    'field' => mb_stripos((string) $p['name'], $q) === false ? 'Hop / opis' : '', 'snippet' => mb_stripos((string) $p['name'], $q) === false ? search_snippet((string) $p['description'], $q) : '', 'score' => search_score((string) $p['name'], $q, 40),
                ]);
            }
        } catch (Throwable $e) {
            // brak tabel ścieżek
        }
        if (user_has('manage_inventory')) {
            $stmt = $pdo->prepare('SELECT id, name, host, device_type FROM scan_targets WHERE name LIKE ? OR host LIKE ? LIMIT 10');
            $stmt->execute([$like, $like]);
            foreach ($stmt as $t) {
                $push([
                    'title' => (string) $t['name'], 'kind' => 'Urządzenie skanowane', 'menu' => $menu['agent_hosts']['path'] ?? 'Agenty skanujące',
                    'path' => ($menu['agent_hosts']['path'] ?? 'Agenty skanujące') . ' → ' . $t['name'], 'url' => 'index.php?page=agents&edit=' . (int) $t['id'] . '#scan-form',
                    'field' => 'Adres', 'snippet' => $t['host'] . ' · ' . $t['device_type'], 'score' => search_score((string) $t['name'], $q, 36),
                ]);
            }
        }
    }
    if (user_has('manage_users')) {
        $stmt = $pdo->prepare('SELECT id, name, email FROM users WHERE name LIKE ? OR email LIKE ? LIMIT 10');
        $stmt->execute([$like, $like]);
        foreach ($stmt as $u) {
            $push([
                'title' => (string) $u['name'], 'kind' => 'Użytkownik', 'menu' => $menu['users']['path'] ?? 'Użytkownicy i uprawnienia',
                'path' => ($menu['users']['path'] ?? 'Użytkownicy i uprawnienia') . ' → ' . $u['name'], 'url' => 'index.php?page=users&action=edit&id=' . (int) $u['id'],
                'field' => 'E-mail', 'snippet' => (string) $u['email'], 'score' => search_score((string) $u['name'], $q, 36),
            ]);
        }
    }

    // --- 7. Pomoc i dokumentacja API: "jak coś zrobić" obok "gdzie coś jest"
    foreach (help_search($q, $perSource) as $hit) {
        $title = $hit['title'] . ($hit['section'] !== '' ? ' → ' . $hit['section'] : '');
        $push([
            'title' => $title, 'kind' => 'Pomoc', 'menu' => 'Pomoc', 'path' => 'Pomoc → ' . $title, 'url' => help_url($hit['topic'], $hit['anchor']),
            'field' => 'Treść', 'snippet' => $hit['snippet'], 'score' => min(70, 20 + $hit['score']),
        ]);
    }
    $apiGroups = apidocs_groups();
    $apiFound = 0;
    foreach (apidocs_operations() as $op) {
        $apiTitle = $op['method'] . ' ' . $op['path'] . ' – ' . $op['summary'];
        if ($apiFound >= $perSource || mb_stripos($apiTitle . ' ' . $op['description'], $q) === false) {
            continue;
        }
        $apiFound++;
        $push([
            'title' => $apiTitle, 'kind' => 'API', 'menu' => 'API → Dokumentacja API', 'path' => 'API → Dokumentacja API → ' . $apiGroups[$op['group']][0], 'url' => 'index.php?page=apidocs#op-' . $op['id'],
            'field' => mb_stripos($apiTitle, $q) === false ? 'Opis' : '', 'snippet' => mb_stripos($apiTitle, $q) === false ? search_snippet($op['description'], $q) : 'zakres: ' . $op['scope'], 'score' => search_score($op['path'] . ' ' . $op['summary'], $q, 30),
        ]);
    }

    // Kolejność: trafność, przy remisie elementy najważniejszych typów wyżej.
    $priority = array_flip(['projects', 'applications', 'virtual_machines', 'hypervisors', 'physical_servers', 'network_devices', 'networks', 'vlans', 'tasks', 'documents', 'sim_cards', 'data_centers', 'racks', 'companies', 'contacts', 'licenses', 'tags']);
    usort($results, function ($a, $b) use ($priority) {
        return [$b['score'], $priority[$a['type']] ?? 99, mb_strtolower($a['title'])] <=> [$a['score'], $priority[$b['type']] ?? 99, mb_strtolower($b['title'])];
    });
    return array_slice($results, 0, $limit);
}
