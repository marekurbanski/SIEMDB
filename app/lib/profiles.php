<?php

/**
 * Profile uprawnień: nazwany zestaw praw przypisywany kontom (np. Administrator, Serwis, Księgowość).
 *
 * Profil mówi trzy rzeczy:
 *  - co wolno z każdym rodzajem elementu (podgląd, dodawanie, edycja, usuwanie, hasła, zasilanie) - rights_json,
 *  - które pozycje menu widać - menus_json; ukryta pozycja blokuje też wejście na jej stronę z paska adresu,
 *  - jakie ma uprawnienia globalne (skany, użytkownicy, teksty portalu).
 * Profil "Administrator" może wszystko i nie da się go zmienić ani usunąć.
 *
 * Nadania na projekty i tagi oraz ograniczenie zakresu zostają przy koncie (lib/permissions.php) i działają razem z profilem.
 * Nowy rodzaj elementu albo nowa strona w menu pojawia się w edytorze profili sama - z entity_definitions() i menu_items_all().
 */

const PROFILE_ACTIONS = ['view', 'create', 'edit', 'delete', 'secrets', 'power'];

/** Uprawnienia globalne profilu (nazwa w user_has() => kolumna dawnego znacznika na koncie). */
const PROFILE_FLAGS = ['manage_inventory' => 'can_manage_inventory', 'manage_users' => 'can_manage_users', 'translate' => 'can_translate'];

/** Strony tylko dla administratora - profil nie może ich włączyć. */
const PROFILE_ADMIN_MENUS = ['settings', 'messaging', 'profiles', 'backup', 'api', 'siem', 'https', 'compliance_settings', 'remediation_templates', 'compliance_review'];

/** Pozycje ukryte, dopóki profil ich wyraźnie nie włączy (dane innych osób, adresaci powiadomień). */
const PROFILE_OPT_IN_MENUS = ['logs', 'notifications', 'schedules', 'incidents', 'ai', 'automation',
    'reports_incidents', 'reports_vulns', 'reports_system', 'reports_tasks', 'reports_ai'];

/** Pozycje, które poza zaznaczeniem w menu wymagają uprawnienia globalnego. */
const PROFILE_FLAG_MENUS = ['agent_add' => 'manage_inventory', 'rce' => 'manage_inventory', 'rce_runs' => 'manage_inventory', 'rce_add' => 'manage_inventory',
    'rce_variables' => 'manage_inventory', 'rce_credentials' => 'manage_inventory', 'users' => 'manage_users', 'translations' => 'translate'];

function migrate_profiles(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS permission_profiles (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        description VARCHAR(255) NULL,
        code VARCHAR(20) NULL,
        is_admin TINYINT(1) NOT NULL DEFAULT 0,
        rights_json MEDIUMTEXT NULL,
        menus_json TEXT NULL,
        flags_json TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_profile_name (name),
        UNIQUE KEY uq_profile_code (code)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if (!$pdo->query("SHOW COLUMNS FROM users LIKE 'profile_id'")->fetch()) {
        $pdo->exec('ALTER TABLE users ADD COLUMN profile_id INT NULL AFTER role');
    }
    $insert = $pdo->prepare('INSERT IGNORE INTO permission_profiles (name, code, is_admin, rights_json, menus_json, flags_json) VALUES (?, ?, ?, ?, ?, ?)');
    $empty = json_encode(['hidden' => [], 'extra' => []]);
    foreach ([
        ['Administrator', 'admin', 1, []],
        ['Edytor', 'editor', 0, ['*' => ['view' => 1, 'create' => 1, 'edit' => 1, 'delete' => 1]]],
        ['Podgląd', 'viewer', 0, ['*' => ['view' => 1]]],
    ] as [$name, $code, $isAdmin, $rights]) {
        $insert->execute([$name, $code, $isAdmin, json_encode((object) $rights), $empty, '{}']);
    }
    // Konta sprzed profili: dawna rola staje się profilem o tym samym znaczeniu.
    $pdo->exec('UPDATE users u JOIN permission_profiles p ON p.code = u.role SET u.profile_id = p.id WHERE u.profile_id IS NULL');
}

function profile_decode(array $row): array
{
    $menus = json_decode((string) $row['menus_json'], true) ?: [];
    return [
        'id' => (int) $row['id'], 'name' => (string) $row['name'], 'description' => (string) $row['description'], 'code' => $row['code'],
        'is_admin' => (bool) $row['is_admin'],
        'rights' => json_decode((string) $row['rights_json'], true) ?: [],
        'hidden' => (array) ($menus['hidden'] ?? []), 'extra' => (array) ($menus['extra'] ?? []),
        'flags' => json_decode((string) $row['flags_json'], true) ?: [],
    ];
}

/** [id => profil] */
function profiles_all(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        foreach (db()->query('SELECT * FROM permission_profiles ORDER BY is_admin DESC, name') as $row) {
            $cache[(int) $row['id']] = profile_decode($row);
        }
    }
    return $cache;
}

/** Nazwa do pokazania: wbudowane profile są tłumaczone, własne - takie, jak wpisano. */
function profile_label(?array $profile): string
{
    return $profile === null ? t('brak profilu') : ($profile['code'] !== null ? td($profile['name']) : $profile['name']);
}

/** Profil konta. Konto bez profilu (np. świeżo założone przez instalator) działa według dawnej roli. */
function profile_for_user(?array $user): ?array
{
    if (!$user) {
        return null;
    }
    $all = profiles_all();
    if (isset($all[(int) ($user['profile_id'] ?? 0)])) {
        return $all[(int) $user['profile_id']];
    }
    foreach ($all as $profile) {
        if ($profile['code'] === $user['role'] && $user['role'] !== 'admin') {
            return $profile;
        }
    }
    foreach ($all as $profile) {
        if ($profile['code'] === ($user['role'] === 'admin' && empty($user['profile_id']) ? 'admin' : 'viewer')) {
            return $profile;
        }
    }
    return null;
}

function current_profile(): ?array
{
    return profile_for_user(current_user_record());
}

/** Czy profil daje akcję na rodzaj elementu ("*" = wszystkie rodzaje, których profil nie wymienia osobno). */
function profile_allows(?array $profile, string $type, string $action): bool
{
    if (!$profile) {
        return false;
    }
    if ($profile['is_admin']) {
        return true;
    }
    $rights = $profile['rights'][$type] ?? $profile['rights']['*'] ?? [];
    return !empty($rights[$action]) && ($action === 'view' || !empty($rights['view']));
}

/** Dawna kolumna role: zostaje jako skrót (admin / coś zmienia / tylko ogląda) dla starszych zapytań i listy kont. */
function profile_role(array $profile): string
{
    if ($profile['is_admin']) {
        return 'admin';
    }
    foreach ($profile['rights'] as $rights) {
        if (!empty($rights['edit']) || !empty($rights['create']) || !empty($rights['delete'])) {
            return 'editor';
        }
    }
    return 'viewer';
}

/* ====================== Menu ====================== */

/** Czy bieżący użytkownik widzi pozycję menu (i może wejść na jej stronę). */
function menu_allowed(string $key): bool
{
    if (user_is_admin_role()) {
        return true;
    }
    $profile = current_profile();
    if (!$profile || in_array($key, PROFILE_ADMIN_MENUS, true)) {
        return false;
    }
    if (isset(PROFILE_FLAG_MENUS[$key]) && !user_has(PROFILE_FLAG_MENUS[$key])) {
        return false;
    }
    if ($key === 'help') {
        return true;
    }
    if ($key === 'licenses_expiring') {
        return menu_allowed('licenses');
    }
    if ($key === 'risks_matrix') {
        return menu_allowed('risks');
    }
    if ($key === 'vulns_handled') {
        return menu_allowed('vulns');
    }
    if (in_array($key, ['incidents_new', 'incidents_resolved', 'incidents_report'], true)) {
        return menu_allowed('incidents');
    }
    if (in_array($key, ['automation_runs', 'automation_approvals', 'automation_new', 'automation_exclusions'], true)) {
        return menu_allowed('automation');
    }
    if ($key === 'reports') {
        return (bool) array_filter(array_keys(REPORT_MENUS), fn ($type) => menu_allowed('reports_' . $type));
    }
    if (in_array($key, PROFILE_OPT_IN_MENUS, true)) {
        // Raport pokazuje dane z innego menu, więc wymaga też prawa do niego.
        return in_array($key, $profile['extra'], true) && (!str_starts_with($key, 'reports_') || report_source_allowed(substr($key, 8)));
    }
    if (in_array($key, $profile['hidden'], true)) {
        return false;
    }
    if (user_is_restricted() && in_array($key, ['topology', 'maps', 'paths', 'access_matrix', 'agent_hosts', 'agent_add', 'discovery', 'hostmerge'], true)) {
        return false;
    }
    return !entity_definition($key) || user_type_visible($key);
}

/** Pozycja menu, do której należy otwierana strona (null = strona pomocnicza, pilnuje jej własne sprawdzenie). */
function menu_key_for_page(string $page, array $get): ?string
{
    if ($page === 'entity') {
        return empty($get['id']) ? (string) ($get['type'] ?? '') : null;     // karta elementu zależy od praw do elementu, nie od menu
    }
    if ($page === 'agents' && isset($get['add'])) {
        return 'agent_add';
    }
    if ($page === 'automation') {
        return match ((string) ($get['view'] ?? '')) {
            'runs' => 'automation_runs', 'approvals' => 'automation_approvals', 'exclusions' => 'automation_exclusions', default => 'automation',
        };
    }
    if ($page === 'reports') {
        return isset(REPORT_MENUS[$get['type'] ?? '']) ? 'reports_' . $get['type'] : 'reports';
    }
    if ($page === 'vulns') {
        return ($get['view'] ?? '') === 'handled' ? 'vulns_handled' : 'vulns';
    }
    if ($page === 'rce') {
        return match ((string) ($get['view'] ?? '')) {
            'runs' => 'rce_runs', 'edit' => !empty($get['id']) ? 'rce' : 'rce_add', 'credentials' => 'rce_credentials', default => 'rce',
        };
    }
    return [
        'dashboard' => 'dashboard', 'noc' => 'noc', 'gantt' => 'gantt', 'paths' => 'paths', 'components' => 'server_components',
        'discovery' => 'discovery', 'hostmerge' => 'hostmerge', 'containers' => 'containers', 'rce' => 'rce', 'rce_variables' => 'rce_variables', 'software' => 'software',
        'topology' => 'topology', 'maps' => 'maps', 'access' => 'access_matrix', 'alerts' => 'alerts', 'agents' => 'agent_hosts', 'relay' => 'agent_relay',
        'relay_hosts' => 'agent_relay', 'apidocs' => 'apidocs', 'power' => 'power', 'users' => 'users', 'translations' => 'translations', 'settings' => 'settings',
        'messaging' => 'messaging', 'profiles' => 'profiles', 'notifications' => 'notifications', 'schedules' => 'schedules', 'backup' => 'backup',
        'logs' => 'logs', 'api' => 'api', 'incidents' => 'incidents', 'compliance' => 'compliance_settings', 'risks' => 'risks_matrix', 'remediation_templates' => 'remediation_templates', 'compliance_review' => 'compliance_review', 'ai' => 'ai', 'siem' => 'siem', 'https' => 'https', 'netsec' => 'netsec',
    ][$page] ?? null;
}

/** Pierwsza widoczna pozycja menu - tu trafia osoba, której profil ukrywa Dashboard. */
function menu_first_url(array $items): string
{
    foreach ($items as $item) {
        $url = is_array($item[3]) ? menu_first_url($item[3]) : $item[3];
        if ($url !== '') {
            return $url;
        }
    }
    return 'index.php?page=help';
}

/* ====================== Edytor ====================== */

/** Rodzaje elementów pogrupowane tak jak menu: [grupa => [typ => etykieta]]. */
function profile_type_groups(): array
{
    $defs = entity_definitions();
    $groups = [];
    $seen = [];
    $walk = function (array $items, string $group) use (&$walk, &$groups, &$seen, $defs): void {
        foreach ($items as $item) {
            if (is_array($item[3])) {
                $walk($item[3], t($item[1]));
            } elseif (isset($defs[$item[0]])) {
                $groups[$group][$item[0]] = t($item[1]);
                $seen[$item[0]] = true;
            }
        }
    };
    $walk(menu_items_all(), '');
    $groups[t('Projekty')]['access_paths'] = t('Ścieżki dostępu');
    foreach ($defs as $type => $def) {
        if (!isset($seen[$type])) {
            $groups[t('Konta i pozostałe')][$type] = (string) $def['title'];
        }
    }
    return $groups;
}

/** Które akcje mają sens dla rodzaju elementu. */
function profile_actions_for(string $type): array
{
    if ($type === 'access_paths') {
        return ['edit'];        // podgląd ścieżek włącza się widocznością menu
    }
    $actions = ['view', 'create', 'edit', 'delete'];
    if (in_array($type, permission_scoped_types(), true) || str_ends_with($type, '_users') || in_array($type, ['wifi_networks', 'access_credentials'], true)) {
        $actions[] = 'secrets';
    }
    if (isset(power_entity_types()[$type])) {
        $actions[] = 'power';
    }
    return $actions;
}

function profile_action_labels(): array
{
    return ['view' => t('Podgląd'), 'create' => t('Dodawanie'), 'edit' => t('Edycja'), 'delete' => t('Usuwanie'), 'secrets' => t('Hasła'), 'power' => t('Zasilanie')];
}

/** Zapisuje profil z formularza. Zwraca id. */
function profile_save(int $id, array $post): int
{
    $name = mb_substr(trim((string) ($post['name'] ?? '')), 0, 120);
    if ($name === '') {
        throw new RuntimeException(t('Podaj nazwę profilu.'));
    }
    $current = $id ? (profiles_all()[$id] ?? null) : null;
    if ($id && !$current) {
        throw new RuntimeException(t('Nie ma takiego profilu.'));
    }
    if ($current && $current['is_admin']) {
        throw new RuntimeException(t('Profilu Administrator nie da się zmienić – zawsze może wszystko.'));
    }
    $rights = [];
    foreach (profile_type_groups() as $types) {
        foreach (array_keys($types) as $type) {
            $row = [];
            foreach (profile_actions_for($type) as $action) {
                if (!empty($post['right'][$type][$action])) {
                    $row[$action] = 1;
                }
            }
            if ($row) {
                $row['view'] = 1;       // każda zmiana wymaga podglądu
            }
            $rights[$type] = (object) $row;
        }
    }
    $shown = array_map('strval', array_keys((array) ($post['menu'] ?? [])));
    $hidden = [];
    $extra = [];
    foreach (menu_keys(menu_items_all()) as $key) {
        if (in_array($key, PROFILE_ADMIN_MENUS, true) || $key === 'help') {
            continue;
        }
        if (in_array($key, PROFILE_OPT_IN_MENUS, true)) {
            if (in_array($key, $shown, true)) {
                $extra[] = $key;
            }
        } elseif (!in_array($key, $shown, true)) {
            $hidden[] = $key;
        }
    }
    $flags = [];
    foreach (array_keys(PROFILE_FLAGS) as $flag) {
        if (!empty($post['flag'][$flag])) {
            $flags[$flag] = 1;
        }
    }
    $params = [$current && $current['code'] !== null ? $current['name'] : $name, mb_substr(trim((string) ($post['description'] ?? '')), 0, 255) ?: null,
        json_encode((object) $rights), json_encode(['hidden' => $hidden, 'extra' => $extra]), json_encode((object) $flags)];
    $pdo = db();
    try {
        if ($id) {
            $pdo->prepare('UPDATE permission_profiles SET name = ?, description = ?, rights_json = ?, menus_json = ?, flags_json = ? WHERE id = ?')->execute([...$params, $id]);
        } else {
            $pdo->prepare('INSERT INTO permission_profiles (name, description, rights_json, menus_json, flags_json) VALUES (?, ?, ?, ?, ?)')->execute($params);
            $id = (int) $pdo->lastInsertId();
        }
    } catch (PDOException $e) {
        throw str_contains($e->getMessage(), 'Duplicate') ? new RuntimeException(t('Profil o tej nazwie już istnieje.')) : $e;
    }
    $profile = profiles_all(true)[$id];
    $pdo->prepare('UPDATE users SET role = ? WHERE profile_id = ?')->execute([profile_role($profile), $id]);
    return $id;
}

/** Wszystkie klucze pozycji menu (bez grup). */
function menu_keys(array $items): array
{
    $keys = [];
    foreach ($items as $item) {
        $keys = array_merge($keys, is_array($item[3]) ? menu_keys($item[3]) : [$item[0]]);
    }
    return $keys;
}
