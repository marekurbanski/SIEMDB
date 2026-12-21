<?php

/**
 * Strefy sieciowe (LAN, DMZ, WAN…). Strefę ma sieć - z listy w Ustawienia → Słowniki. Strefy urządzeń i serwerów portal wylicza:
 *
 *  1. element ma adres (interfejs) w sieci z danej strefy,
 *  2. element widzi ktoś, kto w tej strefie jest: urządzenie na interfejsie z tej strefy albo agent relay, którego sieć jest w strefie.
 *
 * W punkcie 2 liczy się interfejs, na którym obserwator widzi hosta. Router łączący pięć stref nie wpisuje więc każdego hosta do pięciu.
 * Gdy interfejs nie jest znany, strefa przechodzi dalej tylko z obserwatora, który sam jest w jednej strefie.
 */

const ZONE_TYPES = ['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines'];

function migrate_zones(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS network_zones (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        color VARCHAR(20) NOT NULL DEFAULT 'secondary',
        sort_order INT NOT NULL DEFAULT 0,
        description VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_network_zones_name (name)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    project_add_column($pdo, 'networks', 'zone_id', 'INT NULL', true);
    // Strefa ustawiona ręcznie przy elemencie (zmiana hurtowa) - zastępuje wyliczoną. zone_id NULL = „bez strefy”.
    $pdo->exec("CREATE TABLE IF NOT EXISTS zone_overrides (
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        zone_id INT NULL,
        set_by VARCHAR(190) NULL,
        set_at DATETIME NULL,
        PRIMARY KEY (entity_type, entity_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if (project_seed_claim($pdo, 'network_zones_v1')) {
        $insert = $pdo->prepare('INSERT IGNORE INTO network_zones (name, color, sort_order) VALUES (?, ?, ?)');
        foreach ([['WAN', 'danger'], ['DMZ', 'warning'], ['LAN', 'success'], ['SERVERS', 'primary'], ['MGMT', 'dark'], ['VPN', 'info'], ['GUEST', 'secondary'], ['IoT', 'secondary']] as $i => [$name, $color]) {
            $insert->execute([$name, $color, ($i + 1) * 10]);
        }
    }
    // Dawne pole tekstowe „Strefa bezpieczeństwa”: wpisy użytkownika stają się strefami, techniczne „discovered” znika.
    $pdo->exec("UPDATE networks SET security_zone = NULL WHERE security_zone IN ('', 'discovered')");
    foreach ($pdo->query('SELECT DISTINCT TRIM(security_zone) FROM networks WHERE security_zone IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN) as $name) {
        $pdo->prepare('INSERT IGNORE INTO network_zones (name, sort_order) VALUES (?, 100)')->execute([$name]);
        $pdo->prepare('UPDATE networks n JOIN network_zones z ON z.name = ? SET n.zone_id = COALESCE(n.zone_id, z.id), n.security_zone = NULL WHERE TRIM(n.security_zone) = ?')->execute([$name, $name]);
    }
}

/** Słownik stref: [id => wiersz], w kolejności z ustawień. */
function zones_all(): array
{
    static $cache = null;
    if ($cache === null) {
        $cache = [];
        foreach (db()->query('SELECT id, name, color, description FROM network_zones ORDER BY sort_order, name')->fetchAll() as $row) {
            $cache[(int) $row['id']] = $row;
        }
    }
    return $cache;
}

/** Wyszukiwarka sieci ze strefą: adres → lista sieci o najdłuższym prefiksie. */
function zones_lookup(): array
{
    static $index = null;
    if ($index === null) {
        $index = ['bits' => [], 'byId' => []];
        foreach (db()->query('SELECT id, name, cidr, zone_id FROM networks WHERE zone_id IS NOT NULL')->fetchAll() as $row) {
            $row = ['id' => (int) $row['id'], 'name' => (string) $row['name'], 'cidr' => (string) $row['cidr'], 'zone' => (int) $row['zone_id']];
            $index['byId'][$row['id']] = $row;
            [$net, $bits] = explode('/', trim($row['cidr'])) + [1 => '32'];
            if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit((string) $bits) && (int) $bits >= 1 && (int) $bits <= 32) {
                $index['bits'][(int) $bits][ip2long($net) >> (32 - (int) $bits)][] = $row;
            }
        }
        krsort($index['bits']);
    }
    return $index;
}

/** Sieci ze strefą, do których należy adres (zwykle jedna). */
function zones_networks_of_ip(string $ip): array
{
    $ip = explode('/', trim($ip))[0];
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return [];
    }
    $long = ip2long($ip);
    foreach (zones_lookup()['bits'] as $bits => $nets) {
        if (isset($nets[$long >> (32 - $bits)])) {
            return $nets[$long >> (32 - $bits)];
        }
    }
    return [];
}

/** Strefy ręczne: ['typ:id' => ['zone' => ?int, 'by' => string]]. */
function zones_overrides(bool $reload = false): array
{
    static $rows = null;
    if ($rows === null || $reload) {
        $rows = [];
        foreach (db()->query('SELECT entity_type, entity_id, zone_id, set_by FROM zone_overrides') as $r) {
            $rows[$r['entity_type'] . ':' . $r['entity_id']] = ['zone' => $r['zone_id'] !== null ? (int) $r['zone_id'] : null, 'by' => (string) $r['set_by']];
        }
    }
    return $rows;
}

/**
 * Ustawia strefę ręczną elementu. $zone: id strefy, null = „bez strefy”, false = wróć do liczenia automatycznego.
 * Zwraca true, gdy coś się zmieniło.
 */
function zones_set_override(string $type, int $id, int|null|false $zone, string $by): bool
{
    $pdo = db();
    $current = zones_overrides()[$type . ':' . $id] ?? false;
    if ($zone === false) {
        if ($current === false) {
            return false;
        }
        $pdo->prepare('DELETE FROM zone_overrides WHERE entity_type = ? AND entity_id = ?')->execute([$type, $id]);
    } else {
        if ($current !== false && $current['zone'] === $zone) {
            return false;
        }
        $pdo->prepare('INSERT INTO zone_overrides (entity_type, entity_id, zone_id, set_by, set_at) VALUES (?, ?, ?, ?, NOW())
            ON DUPLICATE KEY UPDATE zone_id = VALUES(zone_id), set_by = VALUES(set_by), set_at = VALUES(set_at)')
            ->execute([$type, $id, $zone, mb_substr($by, 0, 190)]);
    }
    zones_overrides(true);
    return true;
}

/** Czy strefa elementu jest ustawiona ręcznie (także przejęta przez wykryty host z elementu w ewidencji). */
function zones_manual(string $type, int $id): ?array
{
    zones_map();
    return zones_manual_keys()[$type . ':' . $id] ?? null;
}

function zones_manual_keys(?array $set = null): array
{
    static $keys = [];
    if ($set !== null) {
        $keys = $set;
    }
    return $keys;
}

/** Czy adres leży w którejkolwiek sieci z ewidencji (także bez strefy). */
function zones_ip_in_any_network(string $ip): bool
{
    static $nets = null;
    $ip = explode('/', trim($ip))[0];
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return false;
    }
    if ($nets === null) {
        $nets = [];
        foreach (db()->query('SELECT cidr FROM networks')->fetchAll(PDO::FETCH_COLUMN) as $cidr) {
            [$net, $bits] = explode('/', trim((string) $cidr)) + [1 => '32'];
            if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit((string) $bits) && (int) $bits >= 1 && (int) $bits <= 32) {
                $nets[(int) $bits][ip2long($net) >> (32 - (int) $bits)] = true;
            }
        }
    }
    $long = ip2long($ip);
    foreach ($nets as $bits => $keys) {
        if (isset($keys[$long >> (32 - $bits)])) {
            return true;
        }
    }
    return false;
}

/**
 * Strefy wszystkich elementów i wykrytych hostów: ['typ:id' => [strefa => [powody]]].
 * Powód: ['own', interfejs, adres, sieć] albo ['seen', obserwator ('typ:id' lub 'agent:ID'), interfejs].
 */
function zones_map(): array
{
    static $map = null;
    if ($map !== null) {
        return $map;
    }
    $map = [];
    $known = zones_lookup()['byId'];
    if (!$known && !zones_overrides()) {
        return $map;
    }
    $pdo = db();
    $add = function (string $key, int $zone, array $why) use (&$map): void {
        // Ten sam adres bywa zapisany dwa razy: przy interfejsie i jako adres zarządzania.
        if ($why[0] === 'own' && $why[1] === '' && in_array($why[2], array_column(array_filter($map[$key][$zone] ?? [], fn ($old) => $old[0] === 'own'), 2), true)) {
            return;
        }
        if (count($map[$key][$zone] ?? []) < 5 && !in_array($why, $map[$key][$zone] ?? [], true)) {
            $map[$key][$zone][] = $why;
        }
    };
    $own = function (string $key, string $iface, ?string $ips, int $networkId = 0) use ($add, $known): array {
        $nets = [];
        foreach (preg_split('/[\s,;]+/', (string) $ips, -1, PREG_SPLIT_NO_EMPTY) as $ip) {
            foreach (zones_networks_of_ip($ip) as $net) {
                $add($key, $net['zone'], ['own', $iface, explode('/', $ip)[0], $net['name']]);
                $nets[$net['zone']] = true;
            }
        }
        if (!$nets && isset($known[$networkId])) {
            $add($key, $known[$networkId]['zone'], ['own', $iface, (string) $ips, $known[$networkId]['name']]);
            $nets[$known[$networkId]['zone']] = true;
        }
        return array_keys($nets);
    };

    // 1. Własne adresy.
    $ifaceZones = [];
    $ifaceKnown = [];
    foreach ($pdo->query("SELECT network_device_id AS id, network_id, name, ip_address FROM network_device_interfaces
        WHERE (network_id IS NOT NULL OR ip_address <> '') AND COALESCE(status, '') NOT IN ('disabled', 'administratively down')") as $r) {
        $key = 'network_devices:' . $r['id'];
        $ifaceKnown[$key][(string) $r['name']] = true;
        foreach ($own($key, (string) $r['name'], $r['ip_address'], (int) $r['network_id']) as $zone) {
            $ifaceZones[$key][(string) $r['name']][$zone] = true;
        }
    }
    foreach (['physical_server_networks' => ['physical_servers', 'physical_server_id'], 'virtual_machine_networks' => ['virtual_machines', 'virtual_machine_id']] as $table => [$type, $column]) {
        foreach ($pdo->query("SELECT {$column} AS id, network_id, interface_name, ip_address FROM {$table}") as $r) {
            $own($type . ':' . $r['id'], (string) $r['interface_name'], $r['ip_address'], (int) $r['network_id']);
        }
    }
    foreach (['network_devices' => 'management_ip', 'physical_servers' => 'management_ip', 'hypervisors' => 'management_ip', 'virtual_machines' => 'ip_address'] as $type => $column) {
        foreach ($pdo->query("SELECT id, {$column} AS ip FROM {$type} WHERE {$column} <> ''") as $r) {
            $own($type . ':' . $r['id'], '', $r['ip']);
        }
    }
    $hosts = [];
    foreach ($pdo->query("SELECT id, ip, entity_type, entity_id FROM discovered_hosts WHERE status <> 'ignored'") as $r) {
        $keys = ['discovered_hosts:' . $r['id']];
        if ($r['entity_id'] && in_array($r['entity_type'], ZONE_TYPES, true)) {
            $keys[] = $r['entity_type'] . ':' . $r['entity_id'];
        }
        $hosts[(int) $r['id']] = [$keys, (string) $r['ip']];
        foreach ($keys as $key) {
            $own($key, '', $r['ip']);
        }
    }
    // Wirtualizator i serwer, na którym stoi, to jedno urządzenie.
    $same = $pdo->query('SELECT id, physical_server_id FROM hypervisors WHERE physical_server_id IS NOT NULL')->fetchAll(PDO::FETCH_KEY_PAIR);
    $share = function () use (&$map, $same, $add): void {
        foreach ($same as $hypervisor => $server) {
            foreach ([['hypervisors:' . $hypervisor, 'physical_servers:' . $server], ['physical_servers:' . $server, 'hypervisors:' . $hypervisor]] as [$from, $to]) {
                foreach ($map[$from] ?? [] as $zone => $reasons) {
                    foreach ($reasons as $why) {
                        $add($to, $zone, $why);
                    }
                }
            }
        }
    };
    $share();

    // 2. Obserwacje. Strefy obserwatorów są ustalone wyżej, więc nie przenoszą się dalej łańcuchem.
    $base = array_map('array_keys', $map);
    $agentZones = [];
    foreach ($pdo->query('SELECT agent_id, networks FROM relay_agents') as $r) {
        foreach (preg_split('/[\s,;]+/', (string) $r['networks'], -1, PREG_SPLIT_NO_EMPTY) as $net) {
            foreach (zones_networks_of_ip($net) as $row) {
                $agentZones['agent ' . $r['agent_id']][$row['zone']] = true;
            }
        }
    }
    $seen = $pdo->query('SELECT o.discovered_host_id AS host, o.source_label, o.seen_via, o.mac, t.linked_type, t.linked_id
        FROM discovered_host_observations o LEFT JOIN scan_targets t ON t.id = o.scan_target_id');
    foreach ($seen as $r) {
        if (!isset($hosts[(int) $r['host']])) {
            continue;
        }
        [$keys, $ip] = $hosts[(int) $r['host']];
        $label = (string) $r['source_label'];
        if (isset($agentZones[$label])) {
            $zones = array_keys($agentZones[$label]);
            $by = 'agent:' . substr($label, 6);
            $via = '';
            // Agent bez adresu MAC hosta mógł go zobaczyć przez router - wtedy decyduje sieć samego hosta.
            $sure = !empty($r['mac']);
        } else {
            $by = $r['linked_type'] . ':' . $r['linked_id'];
            $via = (string) $r['seen_via'];
            $zones = array_keys($ifaceZones[$by][$via] ?? []);
            $sure = $zones && !empty($r['mac']);
            // Strefy całego urządzenia tylko wtedy, gdy nie wiadomo, który to interfejs, a adres hosta nie leży
            // w żadnej znanej sieci. Interfejs w sieci bez strefy albo host w sieci bez strefy = brak strefy.
            if (!$zones && !isset($ifaceKnown[$by][$via]) && !zones_ip_in_any_network($ip)) {
                $zones = $base[$by] ?? [];
            }
        }
        if (!$sure && (count($zones) !== 1 || zones_networks_of_ip($ip))) {
            continue;
        }
        foreach ($keys as $key) {
            if ($key !== $by) {
                foreach ($zones as $zone) {
                    $add($key, (int) $zone, ['seen', $by, $via]);
                }
            }
        }
    }
    $share();

    // 3. Strefy ustawione ręcznie zastępują wyliczone. Wykryty host w ewidencji bierze strefę ręczną elementu.
    $manual = zones_overrides();
    foreach ($hosts as $hostId => [$keys]) {
        if (isset($keys[1], $manual[$keys[1]]) && !isset($manual['discovered_hosts:' . $hostId])) {
            $manual['discovered_hosts:' . $hostId] = $manual[$keys[1]];
        }
    }
    foreach ($manual as $key => $row) {
        $map[$key] = $row['zone'] !== null ? [$row['zone'] => [['manual', $row['by']]]] : [];
    }
    zones_manual_keys($manual);
    $order = array_flip(array_keys(zones_all()));
    foreach ($map as &$zones) {
        uksort($zones, fn ($a, $b) => ($order[$a] ?? 999) <=> ($order[$b] ?? 999));
    }
    unset($zones);
    return $map;
}

/** Strefy elementu: [id strefy => [powody]]. */
function zones_of(string $type, int $id): array
{
    return array_intersect_key(zones_map()[$type . ':' . $id] ?? [], zones_all());
}

/* ====================== Widok ====================== */

function zone_badge(int $zoneId): string
{
    $zone = zones_all()[$zoneId] ?? null;
    return $zone ? '<span class="badge badge-' . (isset(tag_colors()[$zone['color']]) ? e($zone['color']) : 'secondary') . ' mr-1">' . e($zone['name']) . '</span>' : '';
}

function zones_badges(string $type, int $id): string
{
    $html = implode('', array_map('zone_badge', array_keys(zones_of($type, $id))));
    $manual = zones_manual($type, $id);
    if ($manual !== null) {
        $title = e(t('Strefa ustawiona ręcznie') . ($manual['by'] !== '' ? ' (' . $manual['by'] . ')' : ''));
        $html = ($html !== '' ? $html : '<span class="badge badge-light border font-weight-normal mr-1">' . te('bez strefy') . '</span>')
            . '<i class="fas fa-hand-paper text-muted small" title="' . $title . '"></i>';
    }
    return $html;
}

function zone_reason(array $why): string
{
    if ($why[0] === 'manual') {
        return t('ustawiona ręcznie') . ($why[1] !== '' ? ' (' . $why[1] . ')' : '');
    }
    if ($why[0] === 'own') {
        return trim($why[1] . ' ' . $why[2]) . ' · ' . t('sieć') . ' ' . $why[3];
    }
    if (str_starts_with($why[1], 'agent:')) {
        return t('widzi go agent') . ' ' . substr($why[1], 6);
    }
    [$type, $id] = explode(':', $why[1]) + [1 => 0];
    $name = isset(entity_definitions()[$type]) && user_can('view', $type, (int) $id) ? (string) entity_display_name($type, (int) $id, '') : '';
    return t('widzi go') . ' ' . ($name !== '' ? $name : t('inne urządzenie')) . ($why[2] !== '' && $name !== '' ? ' (' . $why[2] . ')' : '');
}

/** Nagłówek karty urządzenia lub serwera: strefy, a po kliknięciu powód każdej z nich. */
function zones_header(string $type, array $row): string
{
    if (!in_array($type, ZONE_TYPES, true) || empty($row['id'])) {
        return '';
    }
    $zones = zones_of($type, (int) $row['id']);
    if (!$zones) {
        return '<span class="ml-3 text-muted small">' . te('Strefy sieciowe: brak') . (zones_manual($type, (int) $row['id']) !== null ? ' (' . te('ustawiona ręcznie') . ')' : '') . '</span>';
    }
    $html = '';
    foreach ($zones as $id => $reasons) {
        $html .= '<li>' . zone_badge((int) $id) . e(implode('; ', array_map('zone_reason', $reasons))) . '</li>';
    }
    return '<details class="ml-3 d-inline-block align-top"><summary><span class="text-muted small mr-1">' . te('Strefy sieciowe') . ':</span>' . zones_badges($type, (int) $row['id']) . '</summary>'
        . '<ul class="list-unstyled small mb-0 mt-1">' . $html . '</ul></details>';
}

/** Karta strefy: zaznaczanie sieci, które do niej należą. */
function render_zone_networks(int $zoneId): string
{
    $rows = array_values(array_filter(db()->query('SELECT n.id, n.name, n.cidr, n.zone_id, v.vlan_tag, dc.name AS dc FROM networks n LEFT JOIN vlans v ON v.id = n.vlan_id LEFT JOIN data_centers dc ON dc.id = n.data_center_id
        ORDER BY n.zone_id <=> ' . $zoneId . ' DESC, INET_ATON(SUBSTRING_INDEX(n.cidr, "/", 1)), n.name')->fetchAll(), fn ($r) => user_can('view', 'networks', (int) $r['id'])));
    if (!$rows) {
        return '<p class="text-muted mb-0">' . te('Brak sieci.') . '</p>';
    }
    ob_start();
    ?>
    <form method="post" action="index.php?page=zones">
        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="networks"><input type="hidden" name="zone" value="<?= $zoneId ?>">
        <p class="text-muted"><?= te('Zaznacz sieci, które należą do tej strefy. Sieć ma jedną strefę, więc zaznaczenie przenosi ją z poprzedniej.') ?></p>
        <div class="table-responsive" style="max-height: 60vh"><table class="table table-sm table-hover mb-0">
            <thead><tr><th></th><th>CIDR</th><th><?= te('Sieć') ?></th><th>VLAN</th><th><?= te('Serwerownia') ?></th><th><?= te('Strefa sieciowa') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $r): $id = (int) $r['id']; $can = user_can('edit', 'networks', $id); ?>
                <tr>
                    <td><input type="checkbox" id="zn-<?= $id ?>" name="networks[]" value="<?= $id ?>"<?= (int) $r['zone_id'] === $zoneId ? ' checked' : '' ?><?= $can ? '' : ' disabled' ?>><input type="hidden" name="shown[]" value="<?= $id ?>"></td>
                    <td><label class="mb-0 font-weight-normal" for="zn-<?= $id ?>"><code><?= e($r['cidr']) ?></code></label></td>
                    <td class="text-wrap"><?= entity_link('networks', $id, (string) $r['name']) ?></td>
                    <td><?= e((string) $r['vlan_tag']) ?></td><td><?= e((string) $r['dc']) ?></td><td><?= zone_badge((int) $r['zone_id']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
        <button class="btn btn-primary mt-3"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
    </form>
    <?php
    return (string) ob_get_clean();
}

/** Karta strefy: urządzenia i serwery, które portal do niej zaliczył. */
function zone_members(int $zoneId): array
{
    $out = [];
    foreach (zones_map() as $key => $zones) {
        [$type, $id] = explode(':', $key);
        if (isset($zones[$zoneId]) && in_array($type, ZONE_TYPES, true) && user_can('view', $type, (int) $id)) {
            $out[] = [$type, (int) $id, $zones[$zoneId]];
        }
    }
    return $out;
}

function render_zone_members(array $members): string
{
    if (!$members) {
        return '<p class="text-muted mb-0">' . te('Brak. Portal dopisuje urządzenia sam, gdy strefa ma przypisane sieci.') . '</p>';
    }
    $defs = entity_definitions();
    $html = '';
    foreach ($members as [$type, $id, $reasons]) {
        $html .= '<tr><td>' . entity_link($type, $id) . '</td><td>' . e($defs[$type]['singular']) . '</td><td class="text-wrap small">' . e(implode('; ', array_map('zone_reason', $reasons))) . '</td></tr>';
    }
    return '<div class="table-responsive"><table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50"><thead><tr><th>' . te('Element') . '</th><th>' . te('Rodzaj') . '</th><th>' . te('Dlaczego') . '</th></tr></thead><tbody>' . $html . '</tbody></table></div>';
}

/** Pole wyboru strefy w oknie zmian hurtowych (wspólne dla list w ewidencji i wykrytych hostów). */
function zones_bulk_section(bool $networks = false): string
{
    if ($networks) {
        $html = '<div class="bulk-section" data-bulk-ops="zone_set"><div class="form-group"><label>' . te('Strefa sieciowa') . '</label><select class="form-control" name="zone_id">'
            . '<option value="">- ' . te('wybierz') . ' -</option><option value="none">' . te('bez strefy') . '</option>';
        foreach (zones_all() as $id => $zone) {
            $html .= '<option value="' . (int) $id . '">' . e((string) $zone['name']) . '</option>';
        }
        return $html . '</select><small class="form-text text-muted">' . te('Urządzenia i serwery z adresami w tych sieciach od razu dostaną tę strefę (chyba że mają strefę ustawioną ręcznie).') . '</small></div></div>';
    }
    $html = '<div class="bulk-section" data-bulk-ops="zone_set"><div class="form-group"><label>' . te('Strefa sieciowa') . '</label><select class="form-control" name="zone_id">'
        . '<option value="">- ' . te('wybierz') . ' -</option><option value="none">' . te('bez strefy') . '</option>';
    foreach (zones_all() as $id => $zone) {
        $html .= '<option value="' . (int) $id . '">' . e((string) $zone['name']) . '</option>';
    }
    return $html . '</select><small class="form-text text-muted">' . te('Strefa ręczna zastępuje strefę wyliczoną z sieci – także wtedy, gdy sieć ma inną strefę.') . '</small></div></div>'
        . '<div class="bulk-section" data-bulk-ops="zone_clear"><p class="text-muted mb-0">' . te('Zaznaczone wiersze wrócą do strefy wyliczanej z sieci, w których leżą ich adresy.') . '</p></div>';
}

/** Odczyt wyboru strefy z formularza: [strefa (int|null), błąd]. */
function zones_bulk_choice(array $post): array
{
    $raw = (string) ($post['zone_id'] ?? '');
    if ($raw === 'none') {
        return [null, null];
    }
    if ($raw === '' || !isset(zones_all()[(int) $raw])) {
        return [false, t('Wybierz strefę sieciową.')];
    }
    return [(int) $raw, null];
}
