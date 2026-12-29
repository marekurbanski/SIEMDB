<?php

/**
 * Uprawnienia użytkowników.
 *
 * Kontrakt dla reszty aplikacji (stabilny):
 *  - user_can(string $action, string $type, int $id): bool
 *      $action: 'view' | 'edit' | 'delete' | 'secrets' (podgląd haseł) | 'power' (reboot / shutdown / power on)
 *      $type:   nazwa tabeli elementu (virtual_machines, hypervisors, network_devices, physical_servers, ...)
 *  - user_has(string $permission): bool
 *      uprawnienia globalne: 'manage_users' (użytkownicy i uprawnienia), 'manage_inventory' (dodawanie/skanowanie
 *      urządzeń, akceptowanie wykrytych hostów), 'translate' (poprawianie tekstów interfejsu), 'secrets' (widzi hasła gdziekolwiek), 'power' (akcje zasilania gdziekolwiek)
 *  - migrate_permissions(PDO $pdo): void
 *
 * Model:
 *  - profil uprawnień konta (lib/profiles.php): co wolno z każdym rodzajem elementu i które menu widać; profil Administrator: wszystko;
 *  - znaczniki na koncie dodają prawa ponad profil: widzi hasła, akcje zasilania, zarządzanie użytkownikami, zarządzanie skanami;
 *  - "ograniczony": widzi tylko elementy z przypisanych projektów i tagów;
 *  - nadania (user_grants) per system albo per tag: podgląd / edycja / usuwanie / hasła / zasilanie -
 *    działają na elementy należące do systemu (aplikacje, VM, ich wirtualizatory, serwery, sieci, VLANy, urządzenia)
 *    albo oznaczone tagiem.
 */

const PERMISSION_ACTIONS = ['view', 'edit', 'delete', 'secrets', 'power'];

function migrate_permissions(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS user_grants (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        scope_type ENUM('system', 'tag') NOT NULL,
        scope_id INT NOT NULL,
        can_view TINYINT(1) NOT NULL DEFAULT 1,
        can_edit TINYINT(1) NOT NULL DEFAULT 0,
        can_delete TINYINT(1) NOT NULL DEFAULT 0,
        can_secrets TINYINT(1) NOT NULL DEFAULT 0,
        can_power TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_user_grants (user_id, scope_type, scope_id)
    ) {$charset}");

    // Nadania także per projekt.
    $scopeType = (string) $pdo->query("SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user_grants' AND COLUMN_NAME = 'scope_type'")->fetchColumn();
    if ($scopeType !== '' && !str_contains($scopeType, "'project'")) {
        $pdo->exec("ALTER TABLE user_grants MODIFY scope_type ENUM('project', 'system', 'tag') NOT NULL");
    }

    $alters = [
        "ALTER TABLE users ADD COLUMN restricted TINYINT(1) NOT NULL DEFAULT 0 AFTER active",
        "ALTER TABLE users ADD COLUMN can_view_secrets TINYINT(1) NOT NULL DEFAULT 0 AFTER restricted",
        "ALTER TABLE users ADD COLUMN can_power TINYINT(1) NOT NULL DEFAULT 0 AFTER can_view_secrets",
        "ALTER TABLE users ADD COLUMN can_manage_users TINYINT(1) NOT NULL DEFAULT 0 AFTER can_power",
        "ALTER TABLE users ADD COLUMN can_manage_inventory TINYINT(1) NOT NULL DEFAULT 0 AFTER can_manage_users",
    ];
    foreach ($alters as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // Kolumna już istnieje.
        }
    }
}

/** Bieżący użytkownik prosto z bazy (uprawnienia zmienione przez administratora działają od razu, bez ponownego logowania). */
function current_user_record(): ?array
{
    static $record = false;
    if ($record !== false) {
        return $record;
    }
    $session = current_user();
    if (!$session) {
        return $record = null;
    }
    $stmt = db()->prepare('SELECT * FROM users WHERE id = ? AND active = 1');
    $stmt->execute([(int) $session['id']]);
    return $record = ($stmt->fetch() ?: null);
}

function user_is_admin_role(): bool
{
    return !empty(current_profile()['is_admin']);
}

function user_is_restricted(): bool
{
    $user = current_user_record();
    return $user !== null && !user_is_admin_role() && !empty($user['restricted']);
}

function user_has(string $permission): bool
{
    $user = current_user_record();
    if (!$user) {
        return false;
    }
    if (user_is_admin_role()) {
        return true;
    }
    $profile = current_profile();
    if (isset(PROFILE_FLAGS[$permission])) {
        return !empty($profile['flags'][$permission]) || !empty($user[PROFILE_FLAGS[$permission]]);
    }
    if ($permission === 'secrets' || $permission === 'power') {
        return !empty($user[$permission === 'secrets' ? 'can_view_secrets' : 'can_power'])
            || (bool) array_filter($profile['rights'] ?? [], fn ($rights) => !empty($rights[$permission]));
    }
    return false;
}

/** Czy użytkownik w ogóle widzi elementy tego rodzaju (z profilu albo z nadań na projekty i tagi). */
function user_type_visible(string $type): bool
{
    if (user_is_admin_role()) {
        return true;
    }
    if (profile_allows(current_profile(), $type, 'view')) {
        return true;
    }
    return !user_is_restricted() && !empty(user_scope_sets()['view'][$type]);
}

/** Typy, które należą do zakresu systemu/tagu. */
function permission_scoped_types(): array
{
    return ['projects', 'sim_cards', 'licenses', 'services', 'risks', 'applications', 'virtual_machines', 'hypervisors', 'physical_servers', 'racks', 'data_centers', 'networks', 'vlans', 'network_devices'];
}

/** Tabele podrzędne: uprawnienia dziedziczą po elemencie nadrzędnym (kolumna → typ). */
function permission_child_parents(): array
{
    return [
        'virtual_machine_networks' => ['virtual_machine_id' => 'virtual_machines'],
        'virtual_machine_partitions' => ['virtual_machine_id' => 'virtual_machines'],
        'virtual_machine_users' => ['virtual_machine_id' => 'virtual_machines'],
        'physical_server_networks' => ['physical_server_id' => 'physical_servers'],
        'physical_server_partitions' => ['physical_server_id' => 'physical_servers'],
        'server_components' => ['physical_server_id' => 'physical_servers', 'network_device_id' => 'network_devices'],
        'network_device_interfaces' => ['network_device_id' => 'network_devices'],
        'network_device_users' => ['network_device_id' => 'network_devices'],
        'wifi_networks' => ['network_device_id' => 'network_devices'],
        'hypervisor_users' => ['hypervisor_id' => 'hypervisors'],
        'application_users' => ['application_id' => 'applications'],
        'project_users' => ['project_id' => 'projects'],
        'physical_server_users' => ['physical_server_id' => 'physical_servers'],
        'tasks' => ['project_id' => 'projects'],
        'discovered_ports' => ['virtual_machine_id' => 'virtual_machines', 'physical_server_id' => 'physical_servers', 'hypervisor_id' => 'hypervisors', 'network_device_id' => 'network_devices'],
        'agent_hosts' => ['virtual_machine_id' => 'virtual_machines', 'physical_server_id' => 'physical_servers'],
        'access_credentials' => ['project_id' => 'projects', 'application_id' => 'applications', 'virtual_machine_id' => 'virtual_machines', 'physical_server_id' => 'physical_servers', 'hypervisor_id' => 'hypervisors', 'network_device_id' => 'network_devices'],
        'network_links' => ['from_device_id' => 'network_devices', 'to_device_id' => 'network_devices'],
    ];
}

function permission_ids(PDO $pdo, string $sql, array $params = []): array
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return array_map('intval', array_filter($stmt->fetchAll(PDO::FETCH_COLUMN)));
}

/**
 * Zakres projektu: elementy przypięte do niego bezpośrednio, karty SIM włożone w jego urządzenia i sam projekt.
 */
function project_scope(int $projectId): array
{
    static $cache = [];
    if (isset($cache[$projectId])) {
        return $cache[$projectId];
    }
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM project_links WHERE project_id = ?');
    $stmt->execute([$projectId]);
    $scope = [];
    foreach ($stmt as $row) {
        $scope[$row['entity_type']][(int) $row['entity_id']] = true;
    }
    $scope['sim_cards'] = array_fill_keys(sim_ids_for_project($projectId), true);
    $scope['projects'][$projectId] = true;
    return $cache[$projectId] = $scope;
}

function permission_scope_for(string $scopeType, int $scopeId): array
{
    return match ($scopeType) {
        'project' => project_scope($scopeId),
        default => tag_scope($scopeId),
    };
}

function tag_scope(int $tagId): array
{
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM entity_tags WHERE tag_id = ?');
    $stmt->execute([$tagId]);
    $scope = [];
    foreach ($stmt as $row) {
        $scope[$row['entity_type']][(int) $row['entity_id']] = true;
    }
    return $scope;
}

function user_grants(int $userId): array
{
    $stmt = db()->prepare('SELECT * FROM user_grants WHERE user_id = ?');
    $stmt->execute([$userId]);
    return $stmt->fetchAll();
}

/** Zbiory elementów bieżącego użytkownika per akcja: [akcja => [typ => [id => true]]]. */
function user_scope_sets(bool $refresh = false): array
{
    static $sets = null;
    if ($sets !== null && !$refresh) {
        return $sets;
    }
    $sets = array_fill_keys(PERMISSION_ACTIONS, []);
    $user = current_user_record();
    if (!$user) {
        return $sets;
    }
    foreach (user_grants((int) $user['id']) as $grant) {
        $scope = permission_scope_for((string) $grant['scope_type'], (int) $grant['scope_id']);
        foreach (PERMISSION_ACTIONS as $action) {
            if ($action !== 'view' && empty($grant['can_' . $action])) {
                continue;
            }
            foreach ($scope as $type => $ids) {
                $sets[$action][$type] = ($sets[$action][$type] ?? []) + $ids;
            }
        }
    }
    return $sets;
}

/**
 * Sprawdza element należący do projektu / tagu. $rightsType: rodzaj, którego dotyczą prawa z profilu -
 * inny niż $type przy elementach podrzędnych (zakres liczy się po serwerze, prawa po jego interfejsie).
 */
function permission_check_scoped(string $action, string $type, int $id, ?string $rightsType = null): bool
{
    $user = current_user_record();
    if (!$user) {
        return false;
    }
    $restricted = !empty($user['restricted']);
    $sets = user_scope_sets();
    $in = fn (string $a) => isset($sets[$a][$type][$id]);
    $profile = current_profile();
    $byProfile = fn (string $a) => profile_allows($profile, $rightsType ?? $type, $a);
    $visible = $restricted ? ($in('view') && $byProfile('view')) : ($byProfile('view') || $in('view'));
    if (!$visible) {
        return false;
    }
    return match ($action) {
        'view' => true,
        'edit', 'delete' => $restricted ? $in($action) : ($byProfile($action) || $in($action)),
        'secrets' => !empty($user['can_view_secrets']) || $byProfile('secrets') || $in('secrets'),
        'power' => !empty($user['can_power']) || $byProfile('power') || $in('power'),
        default => false,
    };
}

/** Czy bieżący użytkownik może wykonać akcję na elemencie. */
function user_can(string $action, string $type, int $id): bool
{
    if (automation_is_system()) {
        return true;     // automatyzacja administratorów: konto bez wpisu w tabeli users
    }
    $user = current_user_record();
    if (!$user) {
        return false;
    }
    if (user_is_admin_role()) {
        return true;
    }
    if (in_array($type, permission_scoped_types(), true)) {
        return permission_check_scoped($action, $type, $id);
    }
    $parents = permission_child_parents()[$type] ?? null;
    if ($parents) {
        static $rows = [];
        $key = $type . ':' . $id;
        if (!array_key_exists($key, $rows)) {
            $safe = preg_replace('/[^a-z0-9_]/i', '', $type);
            $stmt = db()->prepare("SELECT * FROM {$safe} WHERE id = ?");
            $stmt->execute([$id]);
            $rows[$key] = $stmt->fetch() ?: [];
        }
        return user_can_row($action, $type, $rows[$key]);
    }
    $profile = current_profile();
    if (!profile_allows($profile, $type, 'view')) {
        return false;
    }
    if ($type === 'documents' && !empty($user['restricted'])) {
        return document_allowed_scoped($action, $id);
    }
    // Słowniki i typy spoza zakresu systemów (firmy, osoby, projekty, licencje, tagi...)
    return match ($action) {
        'view' => true,
        'edit', 'delete' => empty($user['restricted']) && profile_allows($profile, $type, $action),
        'secrets' => !empty($user['can_view_secrets']) || profile_allows($profile, $type, 'secrets'),
        'power' => !empty($user['can_power']) || profile_allows($profile, $type, 'power'),
        default => false,
    };
}

/** To samo co user_can(), ale na podstawie już wczytanego wiersza (szybkie filtrowanie list). */
function user_can_row(string $action, string $type, array $row): bool
{
    if (automation_is_system()) {
        return true;     // automatyzacja administratorów: konto bez wpisu w tabeli users
    }
    $user = current_user_record();
    if (!$user) {
        return false;
    }
    if (user_is_admin_role()) {
        return true;
    }
    $parents = permission_child_parents()[$type] ?? null;
    if (!$parents) {
        return user_can($action, $type, (int) ($row['id'] ?? 0));
    }
    foreach ($parents as $column => $parentType) {
        if (!empty($row[$column]) && permission_check_scoped($action, $parentType, (int) $row[$column], $type)) {
            return true;
        }
    }
    return false;
}

function user_can_create(string $type): bool
{
    $user = current_user_record();
    if (!$user) {
        return false;
    }
    if (user_is_admin_role()) {
        return true;
    }
    // Użytkownik ograniczony nie tworzy nowych elementów (nie miałyby jeszcze systemu ani tagu, więc by ich nie widział).
    return empty($user['restricted']) && profile_allows(current_profile(), $type, 'create');
}

function render_forbidden(string $title, ?string $what = null, ?string $active = null): void
{
    $what ??= t('tej strony');
    http_response_code(403);
    render_layout($title, '<div class="alert alert-warning"><i class="fas fa-lock mr-1"></i>' . te('Nie masz uprawnień do {what}. Poproś administratora o przypisanie projektu lub tagu.', ['what' => $what]) . '</div>', $active);
}

/** Strony przekrojowe (mapy, ścieżki, agenty) - niedostępne dla użytkowników ograniczonych do projektów/tagów. */
function permission_block_restricted(string $title, ?string $active = null): bool
{
    if (user_is_restricted()) {
        render_forbidden($title, t('widoków przekrojowych całej infrastruktury'), $active);
        return true;
    }
    return false;
}

function permission_action_labels(): array
{
    return ['view' => t('Podgląd'), 'edit' => t('Edycja'), 'delete' => t('Usuwanie'), 'secrets' => t('Hasła'), 'power' => t('Zasilanie')];
}

/** Kopiuje uprawnienia (znaczniki, ograniczenie, nadania) z jednego użytkownika na innych. */
function permissions_clone(int $sourceId, array $targetIds, bool $withRole = false): int
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
    $stmt->execute([$sourceId]);
    $source = $stmt->fetch();
    if (!$source) {
        return 0;
    }
    $grants = user_grants($sourceId);
    $count = 0;
    foreach (array_unique(array_map('intval', $targetIds)) as $targetId) {
        if ($targetId <= 0 || $targetId === $sourceId) {
            continue;
        }
        $pdo->beginTransaction();
        try {
            $sql = 'UPDATE users SET restricted = ?, can_view_secrets = ?, can_power = ?, can_manage_users = ?, can_manage_inventory = ?, can_translate = ?';
            $params = [(int) $source['restricted'], (int) $source['can_view_secrets'], (int) $source['can_power'], (int) $source['can_manage_users'], (int) $source['can_manage_inventory'], (int) $source['can_translate']];
            if ($withRole) {
                $sql .= ', role = ?, profile_id = ?';
                array_push($params, $source['role'], $source['profile_id']);
            }
            $params[] = $targetId;
            $pdo->prepare($sql . ' WHERE id = ?')->execute($params);
            $pdo->prepare('DELETE FROM user_grants WHERE user_id = ?')->execute([$targetId]);
            $insert = $pdo->prepare('INSERT INTO user_grants (user_id, scope_type, scope_id, can_view, can_edit, can_delete, can_secrets, can_power) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
            foreach ($grants as $g) {
                $insert->execute([$targetId, $g['scope_type'], (int) $g['scope_id'], 1, (int) $g['can_edit'], (int) $g['can_delete'], (int) $g['can_secrets'], (int) $g['can_power']]);
            }
            $pdo->commit();
            $count++;
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }
    return $count;
}
