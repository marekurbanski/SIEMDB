<?php
declare(strict_types=1);

/**
 * Konta odczytane ze skanu → zakładka „Dostępy” elementu (tabele *_users).
 *
 * Skan widzi login, rolę/profil, uprawnienia i stan konta, ale nigdy hasła (urządzenia trzymają tylko skrót),
 * więc hasło zostaje puste, a w tabeli widać „NIEDOSTĘPNE”. Wiersz dodany albo potwierdzony skanem ma
 * scan_seen_at; konto, którego kolejny skan już nie widzi, zostaje wyłączone (nie usunięte).
 * Wpisy dodane ręcznie (scan_seen_at = NULL) skan uzupełnia tylko wtedy, gdy login się zgadza.
 */

const SCAN_ACCOUNT_TABLES = [
    'network_devices' => ['network_device_users', 'network_device_id'],
    'physical_servers' => ['physical_server_users', 'physical_server_id'],
    'hypervisors' => ['hypervisor_users', 'hypervisor_id'],
    'virtual_machines' => ['virtual_machine_users', 'virtual_machine_id'],
];

function migrate_scan_accounts(PDO $pdo): void
{
    foreach (SCAN_ACCOUNT_TABLES as [$table]) {
        if (function_exists('table_has_column') && table_has_column($pdo, $table, 'scan_seen_at')) {
            continue;
        }
        try {
            $pdo->exec("ALTER TABLE {$table} ADD COLUMN scan_seen_at DATETIME NULL");
        } catch (Throwable $e) {
            // kolumna już jest albo tabeli jeszcze nie ma (physical_server_users tworzy migracja projektów)
        }
    }
}

/**
 * Zapisuje konta ze skanu. $accounts: lista ['login', 'role', 'admin', 'root', 'technical', 'active', 'protocol', 'port', 'person', 'details'].
 * Pusta lista nic nie zmienia - nieudany odczyt nie może wyłączyć wszystkich kont.
 */
function scan_accounts_sync(PDO $pdo, string $type, int $id, array $accounts, string $source): int
{
    if ($id <= 0 || !$accounts || !isset(SCAN_ACCOUNT_TABLES[$type])) {
        return 0;
    }
    [$table, $field] = SCAN_ACCOUNT_TABLES[$type];
    $now = function_exists('vlan_db_now') ? vlan_db_now($pdo) : date('Y-m-d H:i:s');

    $select = $pdo->prepare("SELECT id, first_name FROM {$table} WHERE {$field} = ? AND login = ? ORDER BY id LIMIT 1");
    $insert = $pdo->prepare("INSERT INTO {$table} ({$field}, login, password_secret, first_name, last_name, email, protocol, port, role, access_level, is_root, is_technical, active, creation_date, notes, scan_seen_at)
        VALUES (?, ?, '', ?, '', '', ?, ?, ?, ?, ?, ?, ?, CURDATE(), ?, ?)");
    $update = $pdo->prepare("UPDATE {$table} SET role = ?, access_level = ?, is_root = ?, is_technical = ?, active = ?,
        protocol = COALESCE(NULLIF(protocol, ''), ?), port = COALESCE(port, ?), first_name = COALESCE(NULLIF(first_name, ''), ?), notes = ?, scan_seen_at = ? WHERE id = ?");

    $seen = [];
    foreach ($accounts as $account) {
        $login = mb_substr(trim((string) ($account['login'] ?? '')), 0, 190);
        if ($login === '' || isset($seen[$login])) {
            continue;
        }
        $root = !empty($account['root']);
        $admin = $root || !empty($account['admin']);
        $technical = !empty($account['technical']);
        $active = !array_key_exists('active', $account) || !empty($account['active']);
        $role = mb_substr(trim((string) ($account['role'] ?? '')), 0, 120) ?: ($root ? 'root' : ($admin ? 'admin' : 'konto lokalne'));
        $protocol = mb_substr((string) ($account['protocol'] ?? ''), 0, 80) ?: null;
        $port = isset($account['port']) && (int) $account['port'] > 0 ? (int) $account['port'] : null;
        $person = mb_substr(trim((string) ($account['person'] ?? '')), 0, 120);
        $notes = trim($source . '. ' . trim((string) ($account['details'] ?? '')), '. ') . '.';

        $select->execute([$id, $login]);
        $existing = $select->fetch();
        if ($existing) {
            $update->execute([$role, $admin ? 'admin' : 'user', $root ? 1 : 0, $technical ? 1 : 0, $active ? 1 : 0, $protocol, $port, $person, $notes, $now, (int) $existing['id']]);
        } else {
            $insert->execute([$id, $login, $person, $protocol, $port, $role, $admin ? 'admin' : 'user', $root ? 1 : 0, $technical ? 1 : 0, $active ? 1 : 0, $notes, $now]);
        }
        $seen[$login] = true;
    }

    // Konta, które wcześniej przyszły ze skanu, a teraz ich nie ma - wyłączamy (historia zostaje).
    $gone = $pdo->prepare("UPDATE {$table} SET active = 0, notes = ? WHERE {$field} = ? AND scan_seen_at IS NOT NULL AND scan_seen_at < ? AND active = 1");
    $gone->execute([$source . '. Konta nie ma już na urządzeniu.', $id, $now]);

    return count($seen);
}

/** Wiersz konta pochodzi ze skanu i nie ma zapisanego hasła → „NIEDOSTĘPNE” zamiast kreski. */
function scan_account_password_unavailable(array $row): bool
{
    return empty($row['password_secret']) && !empty($row['scan_seen_at']);
}

/* ---------- Parsery kont z urządzeń sieciowych ---------- */

/**
 * Fortinet (FortiGate: "config system admin", FortiManager / FortiAnalyzer: "config system admin user").
 * Hasła w zrzucie są tylko w postaci ENC i i tak ich nie czytamy.
 */
function fortinet_admin_accounts(string $config): array
{
    $accounts = [];
    $inSection = false;
    $depth = 0;          // zagnieżdżenie "config ... end" wewnątrz sekcji kont
    $current = null;
    foreach (explode("\n", $config) as $line) {
        $line = trim($line);
        if (!$inSection) {
            if (preg_match('/^config system admin(?: user)?$/', $line)) {
                $inSection = true;
                $depth = 0;
            }
            continue;
        }
        if (str_starts_with($line, 'config ')) {
            $depth++;
            continue;
        }
        if ($line === 'end') {
            if ($depth === 0) {
                $inSection = false;
                if ($current) {
                    $accounts[] = $current;
                    $current = null;
                }
                continue;
            }
            $depth--;
            continue;
        }
        if ($depth > 0) {
            continue;
        }
        if (preg_match('/^edit "?([^"]+)"?$/', $line, $m)) {
            $current = ['name' => $m[1], 'set' => []];
        } elseif ($line === 'next' && $current) {
            $accounts[] = $current;
            $current = null;
        } elseif ($current && preg_match('/^set (\S+)\s*(.*)$/', $line, $m)) {
            $current['set'][$m[1]] = trim($m[2], '"');
        }
    }

    $out = [];
    foreach ($accounts as $acc) {
        $set = $acc['set'];
        $profile = (string) ($set['accprofile'] ?? ($set['profileid'] ?? ''));
        $details = [];
        if ($profile !== '') {
            $details[] = 'profil ' . $profile;
        }
        $trust = [];
        foreach ($set as $key => $value) {
            if (preg_match('/^(ip6-)?trusthost\d+$/', $key) && !in_array($value, ['0.0.0.0 0.0.0.0', '::/0'], true)) {
                $trust[] = preg_match('/^(\S+) (\d+\.\d+\.\d+\.\d+)$/', $value, $m) && function_exists('net_mask_to_cidr') ? net_mask_to_cidr($m[1], $m[2]) : $value;
            }
        }
        if ($trust) {
            $details[] = 'zaufane adresy ' . implode(', ', $trust);
        }
        if (($set['remote-auth'] ?? '') === 'enable' || in_array($set['user_type'] ?? ($set['type'] ?? ''), ['radius', 'ldap', 'tacacs-plus', 'remote', 'group', 'pki-auth'], true)) {
            $details[] = 'logowanie zdalne' . (!empty($set['remote-group']) ? ' (' . $set['remote-group'] . ')' : '');
        }
        if (!empty($set['two-factor']) && $set['two-factor'] !== 'disable') {
            $details[] = '2FA ' . $set['two-factor'];
        }
        if (!empty($set['vdom'])) {
            $details[] = 'VDOM ' . $set['vdom'];
        }
        if (!empty($set['adom-access'])) {
            $details[] = 'ADOM ' . $set['adom-access'];
        }
        $super = (bool) preg_match('/super/i', $profile);
        $out[] = [
            'login' => $acc['name'],
            'role' => $profile,
            'admin' => $super || (bool) preg_match('/admin/i', $profile),
            'root' => $super,
            'technical' => (bool) preg_match('/^(api|svc|service|backup|monitor)/i', $acc['name']) || ($set['user_type'] ?? '') === 'api',
            'active' => ($set['status'] ?? 'enable') !== 'disable',
            'protocol' => 'SSH / HTTPS',
            'details' => implode(', ', $details),
        ];
    }
    return $out;
}

/** Cisco IOS / NX-OS: "username NAME privilege 15 secret ..." albo "username NAME password 5 ... role network-admin". */
function cisco_config_accounts(string $config): array
{
    $out = [];
    foreach (explode("\n", $config) as $line) {
        if (!preg_match('/^username (\S+)(.*)$/', trim($line), $m)) {
            continue;
        }
        $privilege = preg_match('/\bprivilege (\d+)/', $m[2], $p) ? (int) $p[1] : null;
        $role = preg_match('/\brole (\S+)/', $m[2], $r) ? $r[1] : '';
        if (isset($out[$m[1]])) {
            // NX-OS: kolejne wiersze tego samego konta dopisują role
            if ($role !== '' && !str_contains($out[$m[1]]['role'], $role)) {
                $out[$m[1]]['role'] = trim($out[$m[1]]['role'] . ', ' . $role, ', ');
                $out[$m[1]]['admin'] = $out[$m[1]]['admin'] || str_contains($role, 'admin');
            }
            continue;
        }
        $admin = $privilege === 15 || str_contains($role, 'admin');
        $out[$m[1]] = [
            'login' => $m[1],
            'role' => $role !== '' ? $role : ($privilege !== null ? 'privilege ' . $privilege : ''),
            'admin' => $admin,
            'root' => $privilege === 15 || $role === 'network-admin',
            'technical' => false,
            'active' => true,
            'protocol' => 'SSH',
            'port' => 22,
            'details' => $privilege !== null ? 'privilege ' . $privilege : '',
        ];
    }
    return array_values($out);
}

/** Konta urządzenia sieciowego z danych skanu (MikroTik /user, zrzut Fortinet / Cisco). */
function netdev_scan_accounts(array $dev): array
{
    if (!empty($dev['admin_users'])) {
        $out = [];
        foreach ($dev['admin_users'] as $user) {
            $group = (string) ($user['group'] ?? '');
            $details = array_filter([
                $group !== '' ? 'grupa ' . $group : '',
                !empty($user['address']) ? 'dozwolone adresy ' . $user['address'] : '',
                !empty($user['last_login']) ? 'ostatnie logowanie ' . $user['last_login'] : '',
                !empty($user['comment']) ? $user['comment'] : '',
            ]);
            $out[] = [
                'login' => (string) ($user['name'] ?? ''),
                'role' => $group,
                'admin' => $group === 'full',
                'root' => $group === 'full' && ($user['name'] ?? '') === 'admin',
                'technical' => $group === 'read' && preg_match('/^(api|monitor|backup|svc|snmp)/i', (string) ($user['name'] ?? '')) === 1,
                'active' => empty($user['disabled']),
                'protocol' => 'SSH / Winbox',
                'details' => implode(', ', $details),
            ];
        }
        return $out;
    }
    $dump = (string) ($dev['config_dump'] ?? '');
    if ($dump === '') {
        return [];
    }
    if (preg_match('/^\s*config system admin/m', $dump)) {
        return fortinet_admin_accounts($dump);
    }
    if (preg_match('/^username \S+/m', $dump)) {
        return cisco_config_accounts($dump);
    }
    return [];
}

/** Konta Linux / ESXi z /etc/passwd (agent albo skan SSH). */
function host_scan_accounts(array $localUsers, string $hostname): array
{
    $out = [];
    foreach ($localUsers as $user) {
        $login = trim((string) ($user['login'] ?? ''));
        if ($login === '') {
            continue;
        }
        $root = !empty($user['is_root']) || $login === 'root' || (string) ($user['uid'] ?? '') === '0';
        $technical = !empty($user['is_technical']) || $root;
        $out[] = [
            'login' => $login,
            'role' => $root ? 'root' : ($technical ? 'konto techniczne' : 'konto lokalne'),
            'admin' => $root || ($user['access_level'] ?? '') === 'admin',
            'root' => $root,
            'technical' => $technical,
            'active' => !array_key_exists('active', $user) || !empty($user['active']),
            'protocol' => 'SSH',
            'port' => 22,
            'person' => trim(explode(',', (string) ($user['gecos'] ?? ''))[0]),
            'details' => sprintf('UID=%s GID=%s HOME=%s SHELL=%s', (string) ($user['uid'] ?? ''), (string) ($user['gid'] ?? ''), (string) ($user['home'] ?? ''), (string) ($user['shell'] ?? '')),
        ];
    }
    return $out;
}
