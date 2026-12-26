<?php

/**
 * Scalanie dwóch elementów ewidencji tego samego rodzaju (urządzenie sieciowe, maszyna VM, serwer fizyczny,
 * wirtualizator), gdy to jedno i to samo urządzenie: element "dubel" znika, a wszystko, co na niego wskazywało
 * (wykryte hosty, powiązania, historia, dostępy, skany, elementy podrzędne), przechodzi na element, który zostaje.
 * Szczegóły odczytane skanem (interfejsy, partycje, konta, pakiety...) zostają z elementu, który je już ma -
 * z dubla przechodzą tylko wtedy, gdy element główny ich nie ma; następny skan i tak je odświeży.
 */

function entitymerge_types(): array
{
    return array_keys(hostmerge_element_types());
}

/** Tabele ze szczegółami ze skanu: element główny zachowuje swoje, z dubla przechodzą tylko, gdy główny ich nie ma. */
function entitymerge_detail_tables(): array
{
    return ['network_device_interfaces', 'network_device_users', 'netsec_state', 'netsec_risks', 'physical_server_networks', 'physical_server_partitions',
        'physical_server_users', 'server_components', 'virtual_machine_networks', 'virtual_machine_partitions', 'virtual_machine_users', 'hypervisor_users',
        'package_state', 'version_os_state', 'detected_software', 'cve_host_cache', 'host_containers', 'wifi_access_points', 'wifi_clients', 'wifi_networks', 'wifi_radios'];
}

/**
 * Wszystkie miejsca w bazie wskazujące na element danego rodzaju: [tabela, kolumna id, kolumna typu|null].
 * Odczytywane ze schematu bazy, żeby nowe tabele z entity_type/entity_id nie zostały pominięte.
 */
function entitymerge_refs(PDO $pdo, string $type): array
{
    $short = cleanup_short_type($type);
    $refs = [];
    $cols = [];
    foreach ($pdo->query('SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name AND t.table_type = "BASE TABLE" WHERE c.table_schema = DATABASE()')->fetchAll(PDO::FETCH_NUM) as [$table, $column]) {
        $cols[$table][$column] = true;
    }
    foreach ($cols as $table => $columns) {
        if ($table === $type) {
            continue;
        }
        if ($short !== null && isset($columns[$short . '_id'])) {
            $refs[] = [$table, $short . '_id', null];
        }
        foreach (['entity', 'host', 'linked', 'element', 'device', 'member', 'peer', 'scope'] as $prefix) {
            if (isset($columns[$prefix . '_type'], $columns[$prefix . '_id'])) {
                $refs[] = [$table, $prefix . '_id', $prefix . '_type'];
            }
        }
    }
    if ($type === 'network_devices') {
        foreach ([['network_links', 'from_device_id'], ['network_links', 'to_device_id'], ['physical_server_networks', 'switch_device_id'], ['system_paths', 'via_device_id']] as [$table, $column]) {
            if (isset($cols[$table][$column])) {
                $refs[] = [$table, $column, null];
            }
        }
    }
    return $refs;
}

/** Warunek WHERE dla jednego odniesienia i parametry (typ zapisany w liczbie mnogiej albo pojedynczej). */
function entitymerge_where(string $type, array $ref, int $id): array
{
    [, $idCol, $typeCol] = $ref;
    if ($typeCol === null) {
        return ["`{$idCol}` = ?", [$id]];
    }
    return ["`{$typeCol}` IN (?, ?) AND `{$idCol}` = ?", [$type, (string) cleanup_short_type($type), $id]];
}

/** Odczyt elementu; wyjątek, gdy go nie ma. */
function entitymerge_row(PDO $pdo, string $type, int $id): array
{
    $stmt = $pdo->prepare('SELECT * FROM `' . $type . '` WHERE id = ?');
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        throw new RuntimeException(t('Wybranego elementu ewidencji już nie ma.'));
    }
    return $row;
}

/** Puste pola elementu głównego, które uzupełnią się z dubla: [kolumna => wartość]. */
function entitymerge_fill(array $keep, array $dup): array
{
    $fill = [];
    foreach ($dup as $column => $value) {
        if (in_array($column, ['id', 'created_at', 'updated_at'], true) || $value === null || $value === '') {
            continue;
        }
        if (!array_key_exists($column, $keep) || $keep[$column] === null || $keep[$column] === '') {
            $fill[$column] = $value;
        }
    }
    return $fill;
}

/** Podgląd przed scaleniem: ile wpisów przejdzie (wg tabel) i które pola się uzupełnią. */
function entitymerge_preview(PDO $pdo, string $type, int $keepId, int $dupId): array
{
    $keep = entitymerge_row($pdo, $type, $keepId);
    $dup = entitymerge_row($pdo, $type, $dupId);
    $moves = [];
    foreach (entitymerge_refs($pdo, $type) as $ref) {
        [$where, $params] = entitymerge_where($type, $ref, $dupId);
        $stmt = $pdo->prepare('SELECT COUNT(*) FROM `' . $ref[0] . '` WHERE ' . $where);
        $stmt->execute($params);
        if ($count = (int) $stmt->fetchColumn()) {
            $moves[$ref[0]] = ($moves[$ref[0]] ?? 0) + $count;
        }
    }
    return ['keep' => $keep, 'dup' => $dup, 'moves' => $moves, 'fill' => entitymerge_fill($keep, $dup)];
}

/**
 * Scala element $dupId w element $keepId. Zwraca ['moved' => liczba przeniesionych wpisów, 'filled' => [pola],
 * 'label' => nazwa usuniętego dubla]. Wymaga prawa edycji elementu głównego i usuwania dubla.
 */
function entitymerge_run(PDO $pdo, string $type, int $keepId, int $dupId): array
{
    if (!in_array($type, entitymerge_types(), true)) {
        throw new RuntimeException(t('Tego rodzaju elementów nie można scalać.'));
    }
    if ($keepId <= 0 || $dupId <= 0 || $keepId === $dupId) {
        throw new RuntimeException(t('Wybierz dwa różne elementy ewidencji.'));
    }
    if (!user_can('edit', $type, $keepId) || !user_can('delete', $type, $dupId)) {
        throw new RuntimeException(t('Do scalenia potrzebne jest prawo edycji elementu głównego i usuwania dubla.'));
    }
    $keep = entitymerge_row($pdo, $type, $keepId);
    $dup = entitymerge_row($pdo, $type, $dupId);
    $labelCol = hostmerge_element_types()[$type][0];
    $dupLabel = (string) ($dup[$labelCol] ?? '') !== '' ? (string) $dup[$labelCol] : '#' . $dupId;
    $keepLabel = (string) ($keep[$labelCol] ?? '') !== '' ? (string) $keep[$labelCol] : '#' . $keepId;
    $fill = entitymerge_fill($keep, $dup);
    $detail = array_flip(entitymerge_detail_tables());
    $own = $pdo->inTransaction();
    if (!$own) {
        $pdo->beginTransaction();
    }
    try {
        $moved = 0;
        foreach (entitymerge_refs($pdo, $type) as $ref) {
            [$table, $idCol] = $ref;
            [$whereDup, $paramsDup] = entitymerge_where($type, $ref, $dupId);
            if (isset($detail[$table])) {
                [$whereKeep, $paramsKeep] = entitymerge_where($type, $ref, $keepId);
                $stmt = $pdo->prepare('SELECT COUNT(*) FROM `' . $table . '` WHERE ' . $whereKeep);
                $stmt->execute($paramsKeep);
                if ((int) $stmt->fetchColumn() > 0) {
                    $pdo->prepare('DELETE FROM `' . $table . '` WHERE ' . $whereDup)->execute($paramsDup);
                    continue;
                }
            }
            $stmt = $pdo->prepare('UPDATE IGNORE `' . $table . '` SET `' . $idCol . '` = ? WHERE ' . $whereDup);
            $stmt->execute(array_merge([$keepId], $paramsDup));
            $moved += $stmt->rowCount();
            // to, czego nie dało się przenieść (element główny ma już taki sam wpis), znika razem z dublem
            $pdo->prepare('DELETE FROM `' . $table . '` WHERE ' . $whereDup)->execute($paramsDup);
        }
        $pdo->prepare('DELETE FROM `' . $type . '` WHERE id = ?')->execute([$dupId]);
        if ($fill) {
            $pdo->prepare('UPDATE `' . $type . '` SET ' . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($fill))) . ' WHERE id = ?')
                ->execute(array_merge(array_values($fill), [$keepId]));
        }
        $user = current_user() ?? [];
        $pdo->prepare('INSERT INTO action_log (user_id, user_name, action, entity_type, entity_id, entity_label, status, message, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([$user['id'] ?? null, $user['name'] ?? null, 'merge', $type, $keepId, $keepLabel, 'ok',
                'Scalono z ' . $dupLabel . ' (#' . $dupId . '): przeniesione wpisy ' . $moved . ($fill ? ', uzupełnione pola: ' . implode(', ', array_keys($fill)) : ''), $_SERVER['REMOTE_ADDR'] ?? null]);
        if (!$own) {
            $pdo->commit();
        }
    } catch (Throwable $e) {
        if (!$own && $pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
    return ['moved' => $moved, 'filled' => array_keys($fill), 'label' => $dupLabel];
}

/**
 * Podejrzane duble w ewidencji: element, którego adres jest adresem (głównym albo dodatkowym) wykrytego hosta
 * powiązanego z innym elementem tego samego rodzaju - typowo po scaleniu wykrytych hostów, gdy każdy z nich
 * miał wcześniej swój element. Zwraca [['type', 'keep', 'dup', 'ip', 'host_id'], ...].
 */
function entitymerge_suspects(PDO $pdo): array
{
    $out = [];
    foreach (hostmerge_element_types() as $type => [, , $ipCol]) {
        try {
            $rows = $pdo->query("SELECT DISTINCT h.id AS host_id, h.entity_id AS keep_id, e.id AS dup_id, x.ip
                FROM discovered_hosts h
                JOIN (SELECT discovered_host_id AS hid, ip FROM discovered_host_aliases UNION SELECT id, ip FROM discovered_hosts) x ON x.hid = h.id
                JOIN `{$type}` e ON e.`{$ipCol}` = x.ip AND e.id <> h.entity_id
                JOIN `{$type}` k ON k.id = h.entity_id
                WHERE h.entity_type = '{$type}' AND x.ip <> ''
                ORDER BY h.entity_id, e.id")->fetchAll();
        } catch (Throwable $e) {
            continue;
        }
        foreach ($rows as $row) {
            $key = $type . ':' . $row['dup_id'];
            if (!isset($out[$key]) && user_can('view', $type, (int) $row['keep_id']) && user_can('view', $type, (int) $row['dup_id'])) {
                $out[$key] = ['type' => $type, 'keep' => (int) $row['keep_id'], 'dup' => (int) $row['dup_id'], 'ip' => (string) $row['ip'], 'host_id' => (int) $row['host_id']];
            }
        }
    }
    return array_values($out);
}

/**
 * Elementy zaznaczone na liście ewidencji (zmiana hurtowa „Scal”) i wykryte hosty z nimi powiązane - do karty
 * „Scal ręcznie”. Klucze w postaci „typ:id”; zwraca [hosty, elementy] jak hostmerge_search().
 */
function entitymerge_selected(PDO $pdo, array $keys): array
{
    $types = hostmerge_element_types();
    $elements = [];
    $hosts = [];
    foreach (array_slice($keys, 0, 20) as $key) {
        [$type, $id] = array_pad(explode(':', (string) $key, 2), 2, '0');
        $id = (int) $id;
        if (!isset($types[$type]) || $id <= 0 || isset($elements[$type . ':' . $id]) || !user_can('view', $type, $id)) {
            continue;
        }
        $stmt = $pdo->prepare('SELECT ' . $types[$type][0] . ' AS label, ' . $types[$type][2] . ' AS ip FROM ' . $type . ' WHERE id = ?');
        $stmt->execute([$id]);
        if ($row = $stmt->fetch()) {
            $elements[$type . ':' . $id] = ['type' => $type, 'id' => $id, 'label' => (string) $row['label'], 'ip' => (string) $row['ip']];
            $stmt = $pdo->prepare('SELECT * FROM discovered_hosts WHERE entity_type = ? AND entity_id = ? ORDER BY INET_ATON(ip)');
            $stmt->execute([$type, $id]);
            foreach ($stmt->fetchAll() as $host) {
                $hosts[(int) $host['id']] = $host;
            }
        }
    }
    return [array_values($hosts), array_values($elements)];
}
