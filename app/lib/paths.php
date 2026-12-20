<?php

/**
 * Ścieżki dostępu między systemami: ciąg hopów (system → sieć → router → ... → system), każdy z opisem metody.
 *
 * Kontrakt z resztą aplikacji:
 *  - migrate_access_paths(PDO $pdo): void - tabele access_paths / access_path_hops (wołane z run_migrations)
 *  - strona: app/pages/paths.php (index.php?page=paths)
 *  - render_access_path_chain(int $pathId, bool $editable = false): string - graficzny łańcuch hopów
 *  - access_paths_for_entity(string $entityType, int $entityId): array - ścieżki przechodzące przez element
 *
 * Tabele (stały kontrakt, czyta je też mapa warstwowa):
 *  access_paths(id, name, description, from_system_id, to_system_id, created_at, updated_at)
 *  access_path_hops(id, access_path_id, seq, entity_type, entity_id, label, method, protocol, port, notes)
 *    entity_type = nazwa tabeli (business_systems, applications, virtual_machines, hypervisors,
 *                  physical_servers, network_devices, networks, vlans) albo NULL dla hopa opisowego (label).
 *    method = jak dostajemy się z poprzedniego hopa do tego (routing, tunel SSH, PDMenu...).
 */

function migrate_access_paths(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

    $pdo->exec("CREATE TABLE IF NOT EXISTS access_paths (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        description TEXT NULL,
        from_system_id INT NULL,
        to_system_id INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_access_paths_from (from_system_id),
        INDEX idx_access_paths_to (to_system_id)
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS access_path_hops (
        id INT AUTO_INCREMENT PRIMARY KEY,
        access_path_id INT NOT NULL,
        seq INT NOT NULL DEFAULT 0,
        entity_type VARCHAR(40) NULL,
        entity_id INT NULL,
        label VARCHAR(190) NULL,
        method VARCHAR(80) NULL,
        protocol VARCHAR(40) NULL,
        port INT NULL,
        notes TEXT NULL,
        INDEX idx_access_path_hops_path (access_path_id, seq),
        INDEX idx_access_path_hops_entity (entity_type, entity_id)
    ) {$charset}");

    // Jednorazowo: stare hopy z system_paths → po jednej ścieżce na system (stara tabela zostaje bez zmian).
    $seed = 'access_paths_from_system_paths';
    try {
        $state = $pdo->prepare('SELECT 1 FROM sysmon_seed_state WHERE seed_name = ? LIMIT 1');
        $state->execute([$seed]);
        if ($state->fetchColumn()) {
            return;
        }
        // Znacznik wstawiamy przed konwersją - tylko jedno żądanie ją wykona, nawet przy równoległych wejściach.
        $claim = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
        $claim->execute([$seed]);
        if ($claim->rowCount() !== 1 || (int) $pdo->query('SELECT COUNT(*) FROM access_paths')->fetchColumn() > 0) {
            return;
        }
    } catch (Throwable $e) {
        return;   // brak tabeli stanu (pierwsze uruchomienie) - konwersja przy kolejnym żądaniu
    }

    try {
        $pdo->beginTransaction();
        access_paths_import_legacy($pdo);
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $pdo->prepare('DELETE FROM sysmon_seed_state WHERE seed_name = ?')->execute([$seed]);
    }
}

/** Zamienia wiersze system_paths (od → do przez urządzenie) na ciągi hopów. */
function access_paths_import_legacy(PDO $pdo): int
{
    $rows = $pdo->query('
        SELECT sp.*, bs.name AS system_name, nd.name AS via_name, nd.type AS via_type, v.vlan_tag, v.name AS vlan_name
        FROM system_paths sp
        JOIN business_systems bs ON bs.id = sp.business_system_id
        LEFT JOIN network_devices nd ON nd.id = sp.via_device_id
        LEFT JOIN vlans v ON v.id = sp.vlan_id
        ORDER BY sp.business_system_id, sp.sequence_no, sp.id
    ')->fetchAll();
    $bySystem = [];
    foreach ($rows as $row) {
        $bySystem[(int) $row['business_system_id']][] = $row;
    }

    $resolve = function (string $label) use ($pdo): array {
        static $cache = [];
        $label = trim($label);
        if (isset($cache[$label])) {
            return $cache[$label];
        }
        foreach ([['network_devices', 'name'], ['virtual_machines', 'name'], ['business_systems', 'name'], ['hypervisors', 'name'], ['physical_servers', 'hostname'], ['applications', 'name']] as [$table, $field]) {
            $stmt = $pdo->prepare("SELECT id FROM {$table} WHERE {$field} = ? ORDER BY id LIMIT 1");
            $stmt->execute([$label]);
            $id = $stmt->fetchColumn();
            if ($id) {
                return $cache[$label] = ['entity_type' => $table, 'entity_id' => (int) $id, 'label' => null];
            }
        }
        return $cache[$label] = ['entity_type' => null, 'entity_id' => null, 'label' => mb_substr($label, 0, 190)];
    };

    $insertPath = $pdo->prepare('INSERT INTO access_paths (name, description, from_system_id, to_system_id) VALUES (?, ?, NULL, ?)');
    $insertHop = $pdo->prepare('INSERT INTO access_path_hops (access_path_id, seq, entity_type, entity_id, label, method, protocol, port, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $count = 0;

    foreach ($bySystem as $systemId => $hops) {
        $insertPath->execute([$hops[0]['system_name'] . ' - ścieżka dostępu', 'Przeniesione z dawnej listy hopów systemu.', $systemId]);
        $pathId = (int) $pdo->lastInsertId();
        $seq = 0;
        $last = null;
        $push = function (array $target, ?string $method, ?string $protocol, ?int $port, ?string $notes) use ($insertHop, $pathId, &$seq, &$last) {
            $seq++;
            $insertHop->execute([$pathId, $seq, $target['entity_type'], $target['entity_id'], $target['label'], $method, $protocol, $port, $notes]);
            $last = $target;
        };
        $same = fn (?array $a, array $b) => $a !== null && $a['entity_type'] === $b['entity_type'] && $a['entity_id'] === $b['entity_id'] && $a['label'] === $b['label'];

        foreach ($hops as $row) {
            $from = $resolve((string) $row['from_label']);
            $to = $resolve((string) $row['to_label']);
            if (!$same($last, $from)) {
                $push($from, null, null, null, null);
            }
            $vlanNote = $row['vlan_tag'] ? 'VLAN ' . $row['vlan_tag'] . ($row['vlan_name'] ? ' (' . $row['vlan_name'] . ')' : '') : null;
            // Urządzenie pośrednie inne niż oba końce staje się osobnym hopem.
            if ($row['via_device_id'] && $row['via_name'] !== $row['from_label'] && $row['via_name'] !== $row['to_label']) {
                $via = ['entity_type' => 'network_devices', 'entity_id' => (int) $row['via_device_id'], 'label' => null];
                if (!$same($last, $via)) {
                    $push($via, $row['via_type'] === 'switch' ? 'switching' : 'routing', $row['protocol'] ?: null, $row['port'] ? (int) $row['port'] : null, $vlanNote);
                }
            }
            $method = null;
            if ($to['entity_type'] === 'network_devices') {
                $typeStmt = $pdo->prepare('SELECT type FROM network_devices WHERE id = ?');
                $typeStmt->execute([$to['entity_id']]);
                $method = $typeStmt->fetchColumn() === 'switch' ? 'switching' : 'routing';
            }
            $notes = trim(implode(' · ', array_filter([$vlanNote, trim((string) $row['notes'])])));
            $push($to, $method, $row['protocol'] ?: null, $row['port'] ? (int) $row['port'] : null, $notes !== '' ? $notes : null);
        }
        $count++;
    }
    return $count;
}

/* ---------- Rejestr typów hopów ---------- */

/** typ (tabela) => [pole etykiety, nazwa rodzaju, ikona, klasa koloru] */
function access_path_hop_types(): array
{
    $types = ['projects' => ['name', t('Projekt'), 'fas fa-project-diagram', 'system']];
    $colors = [
        'applications' => 'app', 'virtual_machines' => 'vm', 'hypervisors' => 'hv', 'physical_servers' => 'server',
        'network_devices' => 'netdev', 'networks' => 'network', 'vlans' => 'vlan',
    ];
    $registry = function_exists('sysmon_entity_types') ? sysmon_entity_types() : [];
    foreach ($colors as $type => $color) {
        if (isset($registry[$type])) {
            $types[$type] = [$registry[$type][0], $registry[$type][1], $registry[$type][2], $color];
        }
    }
    return $types;
}

function access_path_methods(): array
{
    return [t('routing'), 'switching', 'NAT', 'VPN', t('tunel SSH'), 'PDMenu', 'RDP', 'jump host', 'proxy', 'load balancer', t('bezpośrednio')];
}

function access_path_entity_url(string $type, int $id): string
{
    return $type === 'projects' ? 'index.php?page=project&id=' . $id : entity_url($type, $id);
}

/** Opis hopa do wyświetlenia: tytuł, podtytuł (CIDR / VLAN / IP), ikona, link, rodzaj. */
function access_path_hop_view(array $hop): array
{
    static $cache = [];
    $types = access_path_hop_types();
    $type = (string) ($hop['entity_type'] ?? '');
    $id = (int) ($hop['entity_id'] ?? 0);

    if ($type === '' || !isset($types[$type]) || $id <= 0) {
        return ['title' => (string) ($hop['label'] ?? '') !== '' ? (string) $hop['label'] : '(' . t('bez nazwy') . ')', 'subtitle' => '', 'icon' => 'fas fa-user-tag', 'url' => null, 'kind' => t('Opis'), 'color' => 'free', 'missing' => false];
    }
    $key = $type . ':' . $id;
    if (!isset($cache[$key])) {
        $stmt = db()->prepare('SELECT * FROM ' . $type . ' WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch() ?: null;
        $title = $row ? (string) ($row[$types[$type][0]] ?? '') : '';
        $subtitle = '';
        if ($row) {
            $subtitle = match ($type) {
                'networks' => (string) $row['cidr'] . (($tag = !empty($row['vlan_id']) ? row_label((int) $row['vlan_id'], 'vlans', 'vlan_tag') : '') !== '' ? ' · VLAN ' . $tag : ''),
                'vlans' => 'VLAN ' . $row['vlan_tag'] . (!empty($row['subnet']) ? ' · ' . $row['subnet'] : ''),
                'network_devices' => trim((string) ($row['type'] ?? '') . ' ' . (string) ($row['management_ip'] ?? '')),
                'virtual_machines' => (string) ($row['ip_address'] ?? ''),
                'hypervisors', 'physical_servers' => (string) ($row['management_ip'] ?? ''),
                'applications' => trim((string) ($row['type'] ?? '') . (!empty($row['port']) ? ' :' . $row['port'] : '')),
                'projects' => (string) ($row['owner'] ?? ''),
                default => '',
            };
        }
        $cache[$key] = ['row' => $row, 'title' => $title, 'subtitle' => $subtitle];
    }
    $data = $cache[$key];
    return [
        'title' => $data['row'] ? ($data['title'] !== '' ? $data['title'] : '#' . $id) : ((string) ($hop['label'] ?? '') !== '' ? (string) $hop['label'] : t('usunięty element') . ' #' . $id),
        'subtitle' => $data['subtitle'],
        'icon' => $types[$type][2],
        'url' => $data['row'] ? access_path_entity_url($type, $id) : null,
        'kind' => $types[$type][1],
        'color' => $types[$type][3],
        'missing' => !$data['row'],
    ];
}

/* ---------- Odczyt ---------- */

function access_path_load(int $pathId): ?array
{
    $stmt = db()->prepare('SELECT p.*, f.name AS from_name, t.name AS to_name FROM access_paths p LEFT JOIN projects f ON f.id = p.from_project_id LEFT JOIN projects t ON t.id = p.to_project_id WHERE p.id = ?');
    $stmt->execute([$pathId]);
    return $stmt->fetch() ?: null;
}

function access_path_hops(int $pathId): array
{
    $stmt = db()->prepare('SELECT * FROM access_path_hops WHERE access_path_id = ? ORDER BY seq, id');
    $stmt->execute([$pathId]);
    return $stmt->fetchAll();
}

/**
 * Wyszukiwarka: ścieżki od projektu $fromId do projektu $toId (oba opcjonalne) z filtrem tekstowym.
 * Gdy podano oba końce, zwraca też ścieżki w odwrotnym kierunku (pole reversed = 1).
 */
function access_paths_search(?int $fromId, ?int $toId, string $query = ''): array
{
    $where = [];
    $params = [];
    $reversedExpr = '0';
    if ($fromId && $toId) {
        $where[] = '((p.from_project_id = ? AND p.to_project_id = ?) OR (p.from_project_id = ? AND p.to_project_id = ?))';
        array_push($params, $fromId, $toId, $toId, $fromId);
        $reversedExpr = '(p.from_project_id = ' . (int) $toId . ' AND p.to_project_id = ' . (int) $fromId . ' AND ' . (int) $fromId . ' <> ' . (int) $toId . ')';
    } elseif ($fromId) {
        $where[] = 'p.from_project_id = ?';
        $params[] = $fromId;
    } elseif ($toId) {
        $where[] = 'p.to_project_id = ?';
        $params[] = $toId;
    }
    $query = trim($query);
    if ($query !== '') {
        $like = '%' . addcslashes($query, '%_\\') . '%';
        $where[] = '(p.name LIKE ? OR p.description LIKE ? OR EXISTS (SELECT 1 FROM access_path_hops h WHERE h.access_path_id = p.id AND (h.label LIKE ? OR h.notes LIKE ? OR h.method LIKE ?)))';
        array_push($params, $like, $like, $like, $like, $like);
    }
    $sql = "SELECT p.*, f.name AS from_name, t.name AS to_name, {$reversedExpr} AS reversed,
                   (SELECT COUNT(*) FROM access_path_hops h WHERE h.access_path_id = p.id) AS hop_count
            FROM access_paths p
            LEFT JOIN projects f ON f.id = p.from_project_id
            LEFT JOIN projects t ON t.id = p.to_project_id"
        . ($where ? ' WHERE ' . implode(' AND ', $where) : '')
        . ' ORDER BY reversed, p.name';
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll();
}

/** Ścieżki przechodzące przez element (także gdy jest początkiem/końcem jako projekt). */
function access_paths_for_entity(string $entityType, int $entityId): array
{
    if ($entityId <= 0) {
        return [];
    }
    $sql = 'SELECT DISTINCT p.*, f.name AS from_name, t.name AS to_name,
                   (SELECT COUNT(*) FROM access_path_hops h2 WHERE h2.access_path_id = p.id) AS hop_count
            FROM access_paths p
            LEFT JOIN projects f ON f.id = p.from_project_id
            LEFT JOIN projects t ON t.id = p.to_project_id
            LEFT JOIN access_path_hops h ON h.access_path_id = p.id AND h.entity_type = ? AND h.entity_id = ?
            WHERE h.id IS NOT NULL';
    $params = [$entityType, $entityId];
    if ($entityType === 'projects') {
        $sql .= ' OR p.from_project_id = ? OR p.to_project_id = ?';
        array_push($params, $entityId, $entityId);
    }
    $stmt = db()->prepare($sql . ' ORDER BY p.name');
    $stmt->execute($params);
    return $stmt->fetchAll();
}

/* ---------- Zapis ---------- */

function access_path_renumber(PDO $pdo, int $pathId): void
{
    $stmt = $pdo->prepare('SELECT id FROM access_path_hops WHERE access_path_id = ? ORDER BY seq, id');
    $stmt->execute([$pathId]);
    $update = $pdo->prepare('UPDATE access_path_hops SET seq = ? WHERE id = ?');
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $index => $hopId) {
        $update->execute([$index + 1, (int) $hopId]);
    }
}

/** Końce ścieżki (od/do projektu) idą za pierwszym i ostatnim hopem, jeśli są projektami; inaczej zostają ustawione ręcznie. */
function access_path_sync_endpoints(PDO $pdo, int $pathId): void
{
    $hops = access_path_hops($pathId);
    if (!$hops) {
        return;
    }
    $first = $hops[0];
    $last = $hops[count($hops) - 1];
    if ($first['entity_type'] === 'projects' && $first['entity_id']) {
        $pdo->prepare('UPDATE access_paths SET from_project_id = ? WHERE id = ?')->execute([(int) $first['entity_id'], $pathId]);
    }
    if (count($hops) > 1 && $last['entity_type'] === 'projects' && $last['entity_id']) {
        $pdo->prepare('UPDATE access_paths SET to_project_id = ? WHERE id = ?')->execute([(int) $last['entity_id'], $pathId]);
    }
}

/** Dane hopa z formularza: element "typ:id" albo tekst własny + metoda, protokół, port, opis. */
function access_path_hop_input(array $post): array
{
    $types = access_path_hop_types();
    $entityType = null;
    $entityId = null;
    $element = (string) ($post['element'] ?? '');
    if (preg_match('/^([a-z_]+):(\d+)$/', $element, $m) && isset($types[$m[1]])) {
        $entityType = $m[1];
        $entityId = (int) $m[2];
    }
    $label = trim((string) ($post['label'] ?? ''));
    if (!$entityType && $label === '') {
        throw new RuntimeException(t('Wybierz element z listy albo wpisz własny opis hopa.'));
    }
    $port = (int) ($post['port'] ?? 0);
    $text = fn (string $key, int $max) => ($v = trim((string) ($post[$key] ?? ''))) !== '' ? mb_substr($v, 0, $max) : null;
    return [
        'entity_type' => $entityType,
        'entity_id' => $entityId,
        'label' => $label !== '' ? mb_substr($label, 0, 190) : null,
        'method' => $text('method', 80),
        'protocol' => $text('protocol', 40),
        'port' => ($port >= 1 && $port <= 65535) ? $port : null,
        'notes' => $text('notes', 4000),
    ];
}

/** Dodaje hop na końcu ($beforeSeq = null) albo przed hopem o podanym numerze. Zwraca id hopa. */
function access_path_add_hop(PDO $pdo, int $pathId, array $hop, ?int $beforeSeq = null): int
{
    access_path_renumber($pdo, $pathId);
    $count = (int) $pdo->query('SELECT COUNT(*) FROM access_path_hops WHERE access_path_id = ' . (int) $pathId)->fetchColumn();
    $seq = ($beforeSeq !== null && $beforeSeq >= 1 && $beforeSeq <= $count) ? $beforeSeq : $count + 1;
    $pdo->prepare('UPDATE access_path_hops SET seq = seq + 1 WHERE access_path_id = ? AND seq >= ?')->execute([$pathId, $seq]);
    $pdo->prepare('INSERT INTO access_path_hops (access_path_id, seq, entity_type, entity_id, label, method, protocol, port, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        ->execute([$pathId, $seq, $hop['entity_type'], $hop['entity_id'], $hop['label'], $hop['method'], $hop['protocol'], $hop['port'], $hop['notes']]);
    $hopId = (int) $pdo->lastInsertId();
    access_path_sync_endpoints($pdo, $pathId);
    return $hopId;
}

function access_path_move_hop(PDO $pdo, int $pathId, int $hopId, string $direction): void
{
    access_path_renumber($pdo, $pathId);
    $ids = array_map('intval', array_column(access_path_hops($pathId), 'id'));
    $index = array_search($hopId, $ids, true);
    $swap = $index === false ? false : $index + ($direction === 'up' ? -1 : 1);
    if ($index === false || $swap < 0 || $swap >= count($ids)) {
        return;
    }
    [$ids[$index], $ids[$swap]] = [$ids[$swap], $ids[$index]];
    access_path_apply_order($pdo, $pathId, $ids);
}

/** Ustawia kolejność hopów według listy id (przeciągnij-i-upuść). Nieznane id są ignorowane, brakujące trafiają na koniec. */
function access_path_apply_order(PDO $pdo, int $pathId, array $hopIds): void
{
    $existing = array_map('intval', array_column(access_path_hops($pathId), 'id'));
    $ordered = array_values(array_unique(array_filter(array_map('intval', $hopIds), fn ($id) => in_array($id, $existing, true))));
    foreach ($existing as $id) {
        if (!in_array($id, $ordered, true)) {
            $ordered[] = $id;
        }
    }
    $update = $pdo->prepare('UPDATE access_path_hops SET seq = ? WHERE id = ? AND access_path_id = ?');
    foreach ($ordered as $index => $id) {
        $update->execute([$index + 1, $id, $pathId]);
    }
    access_path_sync_endpoints($pdo, $pathId);
}

function access_path_delete(PDO $pdo, int $pathId): void
{
    $pdo->prepare('DELETE FROM access_path_hops WHERE access_path_id = ?')->execute([$pathId]);
    $pdo->prepare('DELETE FROM access_paths WHERE id = ?')->execute([$pathId]);
}

/** Opcje do wyboru elementu hopa, pogrupowane typami: [typ => [nazwa rodzaju, [[id, etykieta], ...]]] */
function access_path_element_options(): array
{
    $out = [];
    foreach (access_path_hop_types() as $type => [$field, $kind]) {
        $extra = match ($type) {
            'networks' => ', cidr AS extra',
            'vlans' => ', CONCAT("VLAN ", vlan_tag) AS extra',
            'network_devices' => ', management_ip AS extra',
            'virtual_machines' => ', ip_address AS extra',
            default => ', NULL AS extra',
        };
        $order = $type === 'vlans' ? 'vlan_tag' : $field;
        $rows = [];
        foreach (db()->query("SELECT id, {$field} AS label{$extra} FROM {$type} ORDER BY {$order}") as $row) {
            $rows[] = [(int) $row['id'], trim((string) $row['label'] . ($row['extra'] ? ' (' . $row['extra'] . ')' : ''))];
        }
        $out[$type] = [$kind, $rows];
    }
    return $out;
}

/* ---------- Rysunek łańcucha ---------- */

function access_path_arrow_html(array $hop): string
{
    $proto = trim((string) ($hop['protocol'] ?? '') . (!empty($hop['port']) ? ':' . (int) $hop['port'] : ''));
    $notes = trim((string) ($hop['notes'] ?? ''));
    $html = '<div class="ap-link">';
    $html .= '<div class="ap-link-method">' . (($hop['method'] ?? '') !== '' && $hop['method'] !== null ? '<span class="badge badge-dark">' . e((string) $hop['method']) . '</span>' : '&nbsp;') . '</div>';
    $html .= '<div class="ap-link-line"><i class="fas fa-chevron-right"></i></div>';
    $html .= '<div class="ap-link-proto">' . ($proto !== '' ? '<code>' . e($proto) . '</code>' : '&nbsp;') . '</div>';
    if ($notes !== '') {
        $html .= '<div class="ap-link-notes" title="' . e($notes) . '">' . e(mb_strimwidth($notes, 0, 60, '…')) . '</div>';
    }
    return $html . '</div>';
}

/**
 * Graficzny łańcuch hopów ścieżki. W trybie edycji każdy węzeł ma przyciski: przesuń, wstaw przed, edytuj, usuń
 * (formularze POST działają bez JS; przeciąganie węzłów to dodatek z paths.js).
 */
function render_access_path_chain(int $pathId, bool $editable = false): string
{
    $hops = access_path_hops($pathId);
    if (!$hops) {
        return '<div class="ap-empty text-muted">' . te('Ta ścieżka nie ma jeszcze żadnego hopa.') . ($editable ? ' ' . te('Dodaj pierwszy w formularzu poniżej.') : '') . '</div>';
    }
    $csrf = (string) ($_SESSION['csrf'] ?? '');
    $base = 'index.php?page=paths&id=' . $pathId;
    $total = count($hops);

    ob_start();
    ?>
    <div class="ap-chain<?= $editable ? ' ap-chain-editable' : '' ?>" data-path-id="<?= (int) $pathId ?>">
        <?php foreach ($hops as $index => $hop): ?>
            <?php $view = access_path_hop_view($hop); ?>
            <div class="ap-step" data-hop-id="<?= (int) $hop['id'] ?>"<?= $editable ? ' draggable="true"' : '' ?>>
                <?= $index > 0 ? access_path_arrow_html($hop) : '' ?>
                <div class="ap-node ap-node-<?= e($view['color']) ?><?= $view['missing'] ? ' ap-node-missing' : '' ?>">
                    <div class="ap-node-seq"><?= $index + 1 ?></div>
                    <div class="ap-node-icon"><i class="<?= e($view['icon']) ?>"></i></div>
                    <div class="ap-node-body">
                        <div class="ap-node-kind"><?= e($view['kind']) ?></div>
                        <div class="ap-node-title">
                            <?php if ($view['url']): ?><a href="<?= e($view['url']) ?>"><?= e($view['title']) ?></a><?php else: ?><?= e($view['title']) ?><?php endif; ?>
                        </div>
                        <?php if ($view['subtitle'] !== ''): ?><div class="ap-node-sub"><?= e($view['subtitle']) ?></div><?php endif; ?>
                        <?php if ($index === 0 && trim((string) $hop['notes']) !== ''): ?><div class="ap-node-sub" title="<?= e((string) $hop['notes']) ?>"><?= e(mb_strimwidth((string) $hop['notes'], 0, 40, '…')) ?></div><?php endif; ?>
                    </div>
                    <?php if ($editable): ?>
                        <div class="ap-node-tools">
                            <form method="post" action="<?= e($base) ?>&amp;edit=1">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="hop_id" value="<?= (int) $hop['id'] ?>">
                                <button class="btn btn-xs btn-default" name="action" value="move_up" title="<?= te('Przesuń wcześniej') ?>" <?= $index === 0 ? 'disabled' : '' ?>><i class="fas fa-arrow-left"></i></button>
                                <button class="btn btn-xs btn-default" name="action" value="move_down" title="<?= te('Przesuń dalej') ?>" <?= $index === $total - 1 ? 'disabled' : '' ?>><i class="fas fa-arrow-right"></i></button>
                                <a class="btn btn-xs btn-default" href="<?= e($base) ?>&amp;edit=1&amp;insert_before=<?= $index + 1 ?>#hop-form" title="<?= te('Wstaw hop przed tym') ?>"><i class="fas fa-plus"></i></a>
                                <a class="btn btn-xs btn-default" href="<?= e($base) ?>&amp;edit=1&amp;hop=<?= (int) $hop['id'] ?>#hop-form" title="<?= te('Edytuj hop') ?>"><i class="fas fa-pen"></i></a>
                                <button class="btn btn-xs btn-danger" name="action" value="delete_hop" title="<?= te('Usuń hop') ?>" onclick="return confirm(<?= tj('Usunąć ten hop?') ?>)"><i class="fas fa-trash"></i></button>
                            </form>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        <?php endforeach; ?>
        <?php if ($editable): ?>
            <div class="ap-step ap-step-add">
                <div class="ap-link"><div class="ap-link-method">&nbsp;</div><div class="ap-link-line"><i class="fas fa-chevron-right"></i></div><div class="ap-link-proto">&nbsp;</div></div>
                <a class="ap-node ap-node-add" href="<?= e($base) ?>&amp;edit=1#hop-form"><i class="fas fa-plus mr-1"></i><?= te('Dodaj hop') ?></a>
            </div>
        <?php endif; ?>
    </div>
    <?php if ($editable): ?>
        <form method="post" action="<?= e($base) ?>&amp;edit=1" class="ap-reorder-form d-none">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="reorder">
            <input type="hidden" name="order" value="">
        </form>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/** Tabela "Opis hopów" - pełne notatki, których nie zmieści strzałka. */
function render_access_path_table(int $pathId): string
{
    $hops = access_path_hops($pathId);
    if (!$hops) {
        return '';
    }
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th style="width: 3rem">#</th><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Jak się tu dostajemy') ?></th><th><?= te('Protokół / port') ?></th><th><?= te('Opis') ?></th></tr></thead>
            <tbody>
            <?php foreach ($hops as $index => $hop): ?>
                <?php $view = access_path_hop_view($hop); ?>
                <tr>
                    <td><?= $index + 1 ?></td>
                    <td><i class="<?= e($view['icon']) ?> mr-1 text-muted"></i><?php if ($view['url']): ?><a href="<?= e($view['url']) ?>"><?= e($view['title']) ?></a><?php else: ?><?= e($view['title']) ?><?php endif; ?>
                        <?= $view['subtitle'] !== '' ? '<br><small class="text-muted">' . e($view['subtitle']) . '</small>' : '' ?></td>
                    <td><?= e($view['kind']) ?></td>
                    <td><?= $index === 0 ? '<span class="text-muted">' . te('początek') . '</span>' : e((string) $hop['method']) ?></td>
                    <td><?= e(trim((string) $hop['protocol'] . (!empty($hop['port']) ? ' / ' . (int) $hop['port'] : ''))) ?></td>
                    <td class="text-wrap"><?= nl2br(e((string) $hop['notes'])) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}
