<?php

/**
 * Układ 4.0: pola wspólne urządzenia są zapisane tylko w `devices`; tabele ról (`*_details`) trzymają
 * wyłącznie własne cechy. Widoki pod dawnymi nazwami tabel służą do odczytu, zapis idzie przez
 * device_store_insert() / _update() / _delete().

 * Włącza się samo, gdy tabele urządzeń są puste (świeża instalacja albo po wyczyszczeniu danych).
 */

/** rola => [kolumna widoku => kolumna w devices]. Adresy IP / MAC i identyfikatory skanu zostają przy roli. */
function device_store_map(): array
{
    $place = ['maintainer_contact_id' => 'maintainer_contact_id', 'geo_lat' => 'geo_lat', 'geo_lon' => 'geo_lon', 'geo_address' => 'geo_address'];
    return [
        'network_devices' => ['name' => 'name', 'vendor' => 'vendor', 'model' => 'model', 'os_name' => 'os'] + $place,
        'physical_servers' => ['hostname' => 'name', 'vendor' => 'vendor', 'model' => 'model', 'os_name' => 'os'] + $place,
        'hypervisors' => ['name' => 'name'] + $place,
        'virtual_machines' => ['name' => 'name', 'guest_os' => 'os'] + $place,
        'host_containers' => ['name' => 'name'],
        'discovered_hosts' => ['device_vendor' => 'vendor', 'device_model' => 'model', 'os_guess' => 'os', 'device_kind' => 'kind'],
    ];
}

/** Kolumny, po których skan rozpoznaje wpis u źródła - zostają przy roli jako `source_name`. */
const DEVICE_SOURCE_NAME = ['virtual_machines' => 'name', 'hypervisors' => 'name', 'host_containers' => 'name'];

function device_store_columns(PDO $pdo, string $table): array
{
    return array_column($pdo->query("SHOW COLUMNS FROM `{$table}`")->fetchAll(PDO::FETCH_ASSOC), null, 'Field');
}

/** Przebudowa PUSTYCH tabel na nowy układ. Z danymi odmawia - przed przejściem trzeba je usunąć. */
function device_store_install(PDO $pdo): void
{
    $map = device_store_map();
    foreach ($map as $role => $fields) {
        $type = $pdo->query('SELECT table_type FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ' . $pdo->quote($role))->fetchColumn();
        if ($type !== 'BASE TABLE') {
            continue;
        }
        if ((int) $pdo->query("SELECT COUNT(*) FROM `{$role}`")->fetchColumn() > 0) {
            throw new RuntimeException("Tabela {$role} nie jest pusta - układ 4.0 wymaga wyczyszczenia urządzeń.");
        }
        $details = $role . '_details';
        $columns = device_store_columns($pdo, $role);
        $pdo->exec("RENAME TABLE `{$role}` TO `{$details}`");
        $pdo->exec("ALTER TABLE `{$details}` ADD device_id INT UNSIGNED NOT NULL, ADD KEY idx_{$role}_device (device_id)");
        $source = DEVICE_SOURCE_NAME[$role] ?? null;
        if ($source !== null && !isset($columns['source_name'])) {
            $pdo->exec("ALTER TABLE `{$details}` ADD source_name VARCHAR(255) NULL, ADD KEY idx_{$role}_source (source_name(100))");
        }
        foreach (array_keys($fields) as $column) {
            if (!isset($columns[$column])) {
                continue;
            }
            // indeksy i klucze na usuwanej kolumnie MySQL usuwa sam albo przycina; unikalne trzeba zdjąć wcześniej
            foreach ($pdo->query("SHOW INDEX FROM `{$details}` WHERE Column_name = " . $pdo->quote($column) . ' AND Non_unique = 0')->fetchAll(PDO::FETCH_ASSOC) as $index) {
                $pdo->exec("ALTER TABLE `{$details}` DROP INDEX `{$index['Key_name']}`");
            }
            $fks = $pdo->query('SELECT constraint_name FROM information_schema.key_column_usage WHERE table_schema = DATABASE() AND referenced_table_name IS NOT NULL AND table_name = '
                . $pdo->quote($details) . ' AND column_name = ' . $pdo->quote($column))->fetchAll(PDO::FETCH_COLUMN);
            foreach ($fks as $fk) {
                $pdo->exec("ALTER TABLE `{$details}` DROP FOREIGN KEY `{$fk}`");
            }
            $pdo->exec("ALTER TABLE `{$details}` DROP COLUMN `{$column}`");
        }
    }
    device_store_views($pdo);
}

function device_store_views(PDO $pdo): void
{
    foreach (device_store_map() as $role => $fields) {
        $details = $role . '_details';
        $select = ['r.*', 'd.parent_id'];
        foreach ($fields as $column => $common) {
            $select[] = "d.`{$common}` AS `{$column}`";
        }
        $pdo->exec("CREATE OR REPLACE VIEW `{$role}` AS SELECT " . implode(', ', $select) . " FROM `{$details}` r JOIN devices d ON d.id = r.device_id");
    }
    // karta „Jedno urządzenie” czyta członkostwo tak samo w obu układach
    $union = [];
    foreach (array_keys(device_store_map()) as $role) {
        $union[] = "SELECT '{$role}' AS member_type, id AS member_id, device_id, NULL AS snapshot FROM `{$role}_details`";
    }
    if ($pdo->query("SELECT table_type FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'device_members'")->fetchColumn() === 'BASE TABLE') {
        $pdo->exec('DROP TABLE device_members');
    }
    $pdo->exec('CREATE OR REPLACE VIEW device_members AS ' . implode(' UNION ALL ', $union));
}

/** Przechodzi na układ 4.0, jeśli jeszcze nie przeszedł i nie ma żadnych urządzeń do przeniesienia. */
function device_store_auto_install(PDO $pdo): bool
{
    if (device_layout_active($pdo, true)) {
        return true;
    }
    foreach (array_keys(device_store_map()) as $role) {
        if ((int) $pdo->query("SELECT COUNT(*) FROM `{$role}`")->fetchColumn() > 0) {
            return false;
        }
    }
    $pdo->exec('DELETE FROM device_members');
    $pdo->exec('DELETE FROM devices');
    device_store_install($pdo);
    return device_layout_active($pdo, true);
}

/** Po zapisach: łączy role tego samego urządzenia (jeden rekord), ustawia „na czym działa”, usuwa puste. */
function device_store_link(PDO $pdo): void
{
    $rows = device_load_roles($pdo);
    $device = [];
    foreach (array_keys(device_store_map()) as $role) {
        foreach ($pdo->query("SELECT id, device_id FROM `{$role}_details`") as $r) {
            $device[$role . ':' . $r['id']] = (int) $r['device_id'];
        }
    }
    $join = function (string $key, ?string $same) use ($pdo, &$device): void {
        if ($same === null || !isset($device[$same], $device[$key]) || $device[$same] === $device[$key]) {
            return;
        }
        [$role, $id] = explode(':', $key);
        $to = $device[$same];
        $q = $pdo->prepare('SELECT * FROM devices WHERE id = ?');
        $q->execute([$device[$key]]);
        $old = $q->fetch(PDO::FETCH_ASSOC) ?: [];
        device_store_common($pdo, $to, array_intersect_key($old, array_flip(DEVICE_FIELDS)), 'guess');
        $pdo->prepare("UPDATE `{$role}_details` SET device_id = ? WHERE id = ?")->execute([$to, (int) $id]);
        $device[$key] = $to;
    };
    foreach ($rows as $role => $list) {
        foreach ($list as $id => $row) {
            $join($role . ':' . $id, device_same_as($role, $id, $row, $rows));
        }
    }
    // Po powyższym wiadomo, które role to jedno urządzenie - dopiero teraz da się ocenić, kto widział dany adres.
    foreach (device_same_by_ip($pdo, $rows, $device) as $key => $same) {
        $join($key, $same);
    }
    // Nazwa, IP i MAC: u części ról to ich własne kolumny (np. wykryty host), więc dopisujemy je do urządzenia stąd.
    // Kolejność ról z device_role_map(): ewidencja przed wykrytym hostem. Nazwa raz nadana zostaje, adresy są aktualizowane.
    $identity = [];
    foreach (array_keys(device_role_map()) as $role) {
        foreach ($rows[$role] ?? [] as $id => $r) {
            foreach (['name', 'ip', 'mac'] as $field) {
                $value = device_value($r["f_{$field}"] ?? '');
                if ($value !== '' && isset($device[$role . ':' . $id])) {
                    $identity[$device[$role . ':' . $id]][$field] ??= $value;
                }
            }
        }
    }
    $fill = $pdo->prepare('UPDATE devices SET name = IF(COALESCE(name, "") = "", COALESCE(?, name), name), ip = COALESCE(?, ip), mac = COALESCE(?, mac) WHERE id = ?');
    foreach ($identity as $id => $v) {
        $fill->execute([$v['name'] ?? null, $v['ip'] ?? null, $v['mac'] ?? null, $id]);
    }
    $parents = [];
    foreach ($rows['hypervisors'] as $id => $r) {
        $parents[$device['hypervisors:' . $id] ?? 0] = $device['physical_servers:' . (int) $r['physical_server_id']] ?? 0;
    }
    foreach ($rows['virtual_machines'] as $id => $r) {
        $parents[$device['virtual_machines:' . $id] ?? 0] = $device['hypervisors:' . (int) $r['hypervisor_id']] ?? 0;
    }
    foreach ($rows['host_containers'] as $id => $r) {
        $parents[$device['host_containers:' . $id] ?? 0] = $device[$r['host_type'] . ':' . (int) $r['host_id']] ?? 0;
    }
    $pdo->exec("UPDATE virtual_machines_details v JOIN devices d ON d.id = v.device_id SET v.os_type = 'routeros'
        WHERE v.os_type_manual = 0 AND v.os_type <> 'routeros' AND CONCAT_WS(' ', d.vendor, d.os, d.model) REGEXP 'mikrotik|routeros'");
    $used = array_flip($device);
    $set = $pdo->prepare('UPDATE devices SET parent_id = ? WHERE id = ?');
    foreach ($pdo->query('SELECT id, parent_id, parent_manual FROM devices')->fetchAll(PDO::FETCH_ASSOC) as $d) {
        $id = (int) $d['id'];
        if (!isset($used[$id])) {
            $pdo->prepare('UPDATE devices SET parent_id = NULL WHERE parent_id = ?')->execute([$id]);
            $pdo->prepare('DELETE FROM devices WHERE id = ?')->execute([$id]);
            continue;
        }
        $parent = $parents[$id] ?? 0;
        $parent = $parent === $id ? 0 : $parent;
        if (!(int) $d['parent_manual'] && (int) $d['parent_id'] !== $parent) {
            $set->execute([$parent ?: null, $id]);
        }
    }
}

/** Dzieli dane formularza / skanu na część wspólną (devices) i własną roli. */
function device_store_split(string $role, array $data): array
{
    $common = [];
    $own = [];
    foreach ($data as $column => $value) {
        if (isset(device_store_map()[$role][$column])) {
            $common[device_store_map()[$role][$column]] = $value;
        } else {
            $own[$column] = $value;
        }
    }
    if (isset(DEVICE_SOURCE_NAME[$role]) && array_key_exists('name', $data)) {
        $own['source_name'] = $data['name'];
    }
    return [$common, $own];
}

/**
 * Zapis pól wspólnych. $source: 'manual' (człowiek - obowiązuje i blokuje pole), 'scan' (skan urządzenia),
 * 'guess' (zgadywanie przy przeglądaniu sieci - tylko uzupełnia puste).
 */
function device_store_common(PDO $pdo, int $deviceId, array $common, string $source): void
{
    if (!$common) {
        return;
    }
    $stmt = $pdo->prepare('SELECT * FROM devices WHERE id = ?');
    $stmt->execute([$deviceId]);
    $device = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$device) {
        return;
    }
    $manual = array_filter(explode(',', (string) $device['manual_fields']));
    $set = [];
    foreach ($common as $column => $value) {
        $value = $value === null ? '' : trim((string) $value);
        $old = (string) ($device[$column] ?? '');
        if ($source === 'manual') {
            if ($value === $old) {
                continue;
            }
            $manual = $value === '' ? array_diff($manual, [$column]) : array_merge($manual, [$column]);
        } elseif ($value === '' || $value === $old || in_array($column, $manual, true) || ($source === 'guess' && $old !== '')) {
            continue;
        }
        $set[$column] = $value === '' ? null : $value;
    }
    if (!$set) {
        return;
    }
    $set['manual_fields'] = implode(',', array_unique($manual));
    $pdo->prepare('UPDATE devices SET ' . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($set))) . ' WHERE id = ?')
        ->execute([...array_values($set), $deviceId]);
}

/** Nowy wpis roli; $deviceId = dołącz do istniejącego urządzenia. Zwraca id wpisu. */
function device_store_insert(PDO $pdo, string $role, array $data, string $source = 'scan', int $deviceId = 0): int
{
    [$common, $own] = device_store_split($role, $data);
    if ($deviceId === 0) {
        $pdo->exec('INSERT INTO devices () VALUES ()');
        $deviceId = (int) $pdo->lastInsertId();
    }
    device_store_common($pdo, $deviceId, $common, $source);
    $own['device_id'] = $deviceId;
    $pdo->prepare("INSERT INTO `{$role}_details` (`" . implode('`, `', array_keys($own)) . '`) VALUES (' . implode(', ', array_fill(0, count($own), '?')) . ')')
        ->execute(array_values($own));
    return (int) $pdo->lastInsertId();
}

function device_store_update(PDO $pdo, string $role, int $id, array $data, string $source = 'scan'): void
{
    [$common, $own] = device_store_split($role, $data);
    if ($own) {
        $pdo->prepare("UPDATE `{$role}_details` SET " . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($own))) . ' WHERE id = ?')
            ->execute([...array_values($own), $id]);
    }
    $stmt = $pdo->prepare("SELECT device_id FROM `{$role}_details` WHERE id = ?");
    $stmt->execute([$id]);
    device_store_common($pdo, (int) $stmt->fetchColumn(), $common, $source);
}

/** Usuwa wpis roli; urządzenie znika razem z ostatnią rolą. */
function device_store_delete(PDO $pdo, string $role, int $id): void
{
    $stmt = $pdo->prepare("SELECT device_id FROM `{$role}_details` WHERE id = ?");
    $stmt->execute([$id]);
    $deviceId = (int) $stmt->fetchColumn();
    $pdo->prepare("DELETE FROM `{$role}_details` WHERE id = ?")->execute([$id]);
    foreach (array_keys(device_store_map()) as $other) {
        $left = $pdo->prepare("SELECT 1 FROM `{$other}_details` WHERE device_id = ? LIMIT 1");
        $left->execute([$deviceId]);
        if ($left->fetchColumn()) {
            return;
        }
    }
    $pdo->prepare('UPDATE devices SET parent_id = NULL WHERE parent_id = ?')->execute([$deviceId]);
    $pdo->prepare('DELETE FROM devices WHERE id = ?')->execute([$deviceId]);
}
