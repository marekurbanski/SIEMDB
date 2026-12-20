<?php

/**
 * Połączenia wykryte w warstwie 2: jeśli urządzenie sieciowe widzi adres MAC innego hosta
 * (ARP, tablica MAC mostka, LLDP/MNDP/CDP), to są w tym samym segmencie - przez konkretny VLAN
 * albo kablem / segmentem bez tagu. Z tego powstają:
 *  - wpisy l2_links (kto, na którym porcie, w jakim VLANie, kogo widzi),
 *  - przynależność znanych elementów do VLANów (vlan_members, źródło: "l2:<urządzenie>"),
 *  - automatyczne połączenia między znanymi urządzeniami sieciowymi (network_links, source = scan),
 *  - krawędzie i hosty na mapie warstwowej.
 */

function migrate_l2(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS l2_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        network_device_id INT NOT NULL,
        interface_name VARCHAR(120) NOT NULL DEFAULT '',
        vlan_tag INT NULL,
        kind ENUM('neighbor', 'port', 'arp') NOT NULL,
        direct TINYINT(1) NOT NULL DEFAULT 0,
        port_hosts INT NULL,
        peer_mac VARCHAR(20) NOT NULL DEFAULT '',
        peer_ip VARCHAR(45) NULL,
        peer_name VARCHAR(190) NULL,
        peer_type VARCHAR(40) NULL,
        peer_id INT NULL,
        discovered_host_id INT NULL,
        scan_target_id INT NULL,
        last_seen_at DATETIME NULL,
        UNIQUE KEY uq_l2_links (network_device_id, peer_mac, peer_ip, interface_name, kind),
        INDEX idx_l2_links_peer (peer_type, peer_id),
        INDEX idx_l2_links_host (discovered_host_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    static $checked = false;
    if ($checked) {
        return;
    }
    $checked = true;
    $cols = $pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'network_links'")->fetchAll(PDO::FETCH_COLUMN);
    foreach ([
        'source' => "ALTER TABLE network_links ADD COLUMN source ENUM('manual', 'scan') NOT NULL DEFAULT 'manual' AFTER notes",
        'last_seen_at' => "ALTER TABLE network_links ADD COLUMN last_seen_at DATETIME NULL AFTER source",
    ] as $column => $sql) {
        if (!in_array($column, $cols, true)) {
            try {
                $pdo->exec($sql);
            } catch (Throwable $e) {
                // równoległe żądanie dodało kolumnę
            }
        }
    }
}

function l2_kind_label(string $kind): string
{
    return ['neighbor' => t('sąsiad (LLDP / MNDP / CDP)'), 'port' => t('MAC na porcie'), 'arp' => 'ARP'][$kind] ?? $kind;
}

/** Opis medium: konkretny VLAN albo segment bez tagu. */
function l2_medium_html(?int $vlanTag): string
{
    return $vlanTag ? vlan_link_by_tag($vlanTag, 'VLAN ' . $vlanTag) : '<span class="badge badge-light border font-weight-normal">' . te('bez VLAN (kabel / segment nietagowany)') . '</span>';
}

/**
 * Przelicza połączenia L2 jednego urządzenia z jego ostatniego skanu (sąsiedzi, ARP, tablica MAC).
 * Zwraca liczniki: ['links', 'known', 'vlans', 'device_links'].
 */
function l2_rebuild_for_device(int $deviceId, ?int $scanTargetId = null): array
{
    $pdo = db();
    $device = netdev_context($deviceId);
    if (!$device) {
        return ['links' => 0, 'known' => 0, 'vlans' => 0, 'device_links' => 0];
    }
    $inv = $device['inventory'];
    $rows = netdev_neighbor_rows($device);
    $byMac = [];
    $byIp = [];
    foreach ($rows as $row) {
        if ($row['mac'] !== '') {
            $byMac[$row['mac']] = $row;
        }
        foreach ($row['ips'] as $ip) {
            $byIp[$ip] ??= $row;
        }
    }

    // Interfejs urządzenia → numer VLAN (interfejsy VLAN / SVI / podinterfejsy / porty access)
    $ifaceVlan = [];
    $stmt = $pdo->prepare('SELECT m.interface_name, v.vlan_tag, m.mode FROM vlan_members m JOIN vlans v ON v.id = m.vlan_id WHERE m.member_type = "network_device" AND m.member_id = ? AND m.origin = "host" AND m.mode IN ("svi", "subinterface", "access")');
    $stmt->execute([$deviceId]);
    foreach ($stmt as $r) {
        if ($r['interface_name'] !== '') {
            $ifaceVlan[$r['interface_name']] ??= (int) $r['vlan_tag'];
        }
    }

    $ownMacs = [];
    foreach ($device['interfaces'] as $iface) {
        if (($mac = netdev_mac($iface['mac_address'])) !== '') {
            $ownMacs[$mac] = true;
        }
    }

    // Ile różnych hostów jest za każdym portem (jeden host = połączenie bezpośrednie)
    $portHosts = [];
    foreach ($inv['mac_table'] ?? [] as $entry) {
        $mac = netdev_mac($entry['mac'] ?? '');
        $port = (string) ($entry['port'] ?? '');
        if ($mac !== '' && $port !== '' && !isset($ownMacs[$mac])) {
            $portHosts[$port][$mac] = true;
        }
    }

    $links = [];
    $add = function (string $kind, string $mac, string $ip, string $port, ?int $tag, string $name = '') use (&$links, $byMac, $byIp, $ownMacs, $portHosts, $deviceId) {
        $mac = netdev_mac($mac);
        if (($mac === '' && $ip === '') || isset($ownMacs[$mac]) || $mac === 'ff:ff:ff:ff:ff:ff' || str_starts_with($mac, '01:00:5e') || str_starts_with($mac, '33:33')) {
            return;
        }
        $row = $mac !== '' ? ($byMac[$mac] ?? null) : ($byIp[$ip] ?? null);
        if ($row && !empty($row['element']) && $row['element']['type'] === 'network_devices' && (int) $row['element']['id'] === $deviceId) {
            return;
        }
        if ($ip === '' && $row && !empty($row['ips'])) {
            $ip = (string) $row['ips'][0];
        }
        $key = $kind . '|' . $mac . '|' . $ip . '|' . $port;
        $hosts = $kind === 'port' ? count($portHosts[$port] ?? []) : null;
        $links[$key] = [
            'kind' => $kind,
            'mac' => $mac,
            'ip' => $ip,
            'port' => mb_substr($port, 0, 120),
            'tag' => ($tag && $tag >= 1 && $tag <= 4094) ? $tag : null,
            'name' => mb_substr($name !== '' ? $name : (string) ($row['hostname'] ?? ''), 0, 190),
            'element' => $row['element'] ?? null,
            'host_id' => isset($row['discovered']['id']) ? (int) $row['discovered']['id'] : null,
            // Bezpośrednio: jedyny host za portem albo sąsiad LLDP/MNDP/CDP na porcie bez VLAN (przez VLAN to "ten sam segment").
            'direct' => ($kind === 'neighbor' && !$tag) || ($kind === 'port' && $hosts === 1),
            'port_hosts' => $hosts,
        ];
    };

    foreach ($inv['neighbors'] ?? [] as $n) {
        $port = (string) ($n['interface'] ?? '');
        $source = strtolower((string) ($n['source'] ?? 'arp'));
        $add($source === 'arp' ? 'arp' : 'neighbor', (string) ($n['mac'] ?? ''), (string) ($n['ip'] ?? ''), $port, $ifaceVlan[$port] ?? null, (string) ($n['device'] ?? ''));
    }
    foreach ($inv['mac_table'] ?? [] as $entry) {
        $port = (string) ($entry['port'] ?? '');
        $tag = vlan_valid_tag($entry['vlan'] ?? '') ?: ($ifaceVlan[$port] ?? null);
        $add('port', (string) ($entry['mac'] ?? ''), '', $port, $tag ? (int) $tag : null);
    }

    $now = vlan_db_now($pdo);
    $pdo->beginTransaction();
    try {
        $pdo->prepare('DELETE FROM l2_links WHERE network_device_id = ?')->execute([$deviceId]);
        $insert = $pdo->prepare('INSERT INTO l2_links (network_device_id, interface_name, vlan_tag, kind, direct, port_hosts, peer_mac, peer_ip, peer_name, peer_type, peer_id, discovered_host_id, scan_target_id, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        foreach ($links as $l) {
            $insert->execute([$deviceId, $l['port'], $l['tag'], $l['kind'], $l['direct'] ? 1 : 0, $l['port_hosts'], $l['mac'], $l['ip'] !== '' ? $l['ip'] : null, $l['name'] !== '' ? $l['name'] : null, $l['element']['type'] ?? null, $l['element']['id'] ?? null, $l['host_id'], $scanTargetId, $now]);
        }

        // Znane elementy widziane w konkretnym VLANie należą do tego VLANu (z informacją, kto i gdzie je widzi).
        $origin = 'l2:' . $deviceId;
        $pdo->prepare('DELETE FROM vlan_members WHERE origin = ? AND source <> "manual"')->execute([$origin]);
        $memberTypes = ['network_devices' => 'network_device', 'physical_servers' => 'physical_server', 'hypervisors' => 'hypervisor', 'virtual_machines' => 'virtual_machine'];
        $vlanCount = 0;
        $knownCount = 0;
        foreach ($links as $l) {
            if (!$l['element']) {
                continue;
            }
            $knownCount++;
            if (!$l['tag'] || !isset($memberTypes[$l['element']['type']])) {
                continue;
            }
            vlan_member_upsert($pdo, vlan_ensure($pdo, (int) $l['tag']), $memberTypes[$l['element']['type']], (int) $l['element']['id'], mb_substr('widziany przez ' . $device['name'] . ($l['port'] !== '' ? ' · ' . $l['port'] : ''), 0, 120), 'other', $l['ip'] !== '' ? $l['ip'] : null, 'scan', $scanTargetId, 'MAC ' . $l['mac'] . ' (' . l2_kind_label($l['kind']) . ')', $origin);
            $vlanCount++;
        }

        // Połączenia między znanymi urządzeniami sieciowymi: sąsiad LLDP/MNDP/CDP albo jedyny MAC na porcie.
        $deviceLinks = 0;
        $seenPairs = [];
        $vlanIdByTag = fn (?int $tag) => $tag ? vlan_ensure($pdo, $tag) : null;
        foreach ($links as $l) {
            if (!$l['element'] || $l['element']['type'] !== 'network_devices' || !($l['direct'] || $l['kind'] === 'neighbor')) {
                continue;
            }
            $peerId = (int) $l['element']['id'];
            $pairKey = $peerId . '|' . $l['port'];
            if (isset($seenPairs[$pairKey])) {
                continue;
            }
            $seenPairs[$pairKey] = true;
            // Ręcznie opisany kabel tej pary ma pierwszeństwo - automatu nie dublujemy.
            $manual = $pdo->prepare('SELECT COUNT(*) FROM network_links WHERE source = "manual" AND ((from_device_id = ? AND to_device_id = ?) OR (from_device_id = ? AND to_device_id = ?))');
            $manual->execute([$deviceId, $peerId, $peerId, $deviceId]);
            if ((int) $manual->fetchColumn() > 0) {
                continue;
            }
            $existing = $pdo->prepare('SELECT id FROM network_links WHERE source = "scan" AND ((from_device_id = ? AND to_device_id = ? AND COALESCE(from_port, "") = ?) OR (from_device_id = ? AND to_device_id = ? AND COALESCE(to_port, "") = ?)) LIMIT 1');
            $existing->execute([$deviceId, $peerId, $l['port'], $peerId, $deviceId, $l['port']]);
            $linkId = $existing->fetchColumn();
            $note = 'Wykryte automatycznie: ' . $device['name'] . ' widzi ' . $l['element']['label'] . ' (' . i18n_stored_pl(fn () => l2_kind_label($l['kind'])) . ($l['port'] !== '' ? ', port ' . $l['port'] : '') . ($l['tag'] ? ', VLAN ' . $l['tag'] : ', bez VLAN') . ').';
            if ($linkId) {
                $pdo->prepare('UPDATE network_links SET vlan_id = ?, notes = ?, last_seen_at = ? WHERE id = ?')->execute([$vlanIdByTag($l['tag']), $note, $now, (int) $linkId]);
            } else {
                $pdo->prepare('INSERT INTO network_links (vlan_id, link_mode, from_device_id, to_device_id, name, from_port, to_port, notes, source, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, "scan", ?)')
                    ->execute([$vlanIdByTag($l['tag']), $l['tag'] ? 'access' : 'other', $deviceId, $peerId, mb_substr($device['name'] . ' ↔ ' . $l['element']['label'], 0, 190), $l['port'] !== '' ? mb_substr($l['port'], 0, 80) : null, $note, $now]);
            }
            $deviceLinks++;
        }
        // Automatyczne połączenia tego urządzenia, których skan już nie potwierdza.
        $pdo->prepare('DELETE FROM network_links WHERE source = "scan" AND from_device_id = ? AND (last_seen_at IS NULL OR last_seen_at < ?)')->execute([$deviceId, $now]);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }

    return ['links' => count($links), 'known' => $knownCount, 'vlans' => $vlanCount, 'device_links' => $deviceLinks];
}

function l2_links_of_device(int $deviceId): array
{
    $stmt = db()->prepare('SELECT * FROM l2_links WHERE network_device_id = ? ORDER BY interface_name, vlan_tag, INET_ATON(peer_ip), peer_mac');
    $stmt->execute([$deviceId]);
    return $stmt->fetchAll();
}

function l2_peer_html(array $link): string
{
    if ($link['peer_type'] && $link['peer_id']) {
        return entity_link((string) $link['peer_type'], (int) $link['peer_id']);
    }
    $name = trim((string) $link['peer_name']);
    $label = $name !== '' ? e($name) : '<span class="text-muted">' . te('nieznany host') . '</span>';
    return $link['discovered_host_id'] ? '<a href="index.php?page=discovery&host=' . (int) $link['discovered_host_id'] . '#host-form"><i class="fas fa-search-location mr-1 text-muted"></i>' . $label . '</a>' : $label;
}

/** Zakładka urządzenia: co jest za którym portem i w jakim VLANie. */
function render_l2_device_links(int $deviceId): string
{
    $links = l2_links_of_device($deviceId);
    if (!$links) {
        return '';
    }
    $groups = [];
    foreach ($links as $link) {
        $groups[$link['interface_name'] . '|' . (int) $link['vlan_tag']][] = $link;
    }
    $ifaceIds = [];
    $stmt = db()->prepare('SELECT id, name FROM network_device_interfaces WHERE network_device_id = ?');
    $stmt->execute([$deviceId]);
    foreach ($stmt as $r) {
        $ifaceIds[$r['name']] = (int) $r['id'];
    }

    ob_start();
    ?>
    <p class="text-muted small"><i class="fas fa-info-circle mr-1"></i><?= te('Jeśli urządzenie widzi adres MAC hosta, to są w jednym segmencie: przez podany VLAN albo kablem / segmentem bez tagu. „Bezpośrednio” oznacza jedyny host na porcie albo sąsiada z LLDP/MNDP/CDP; przy większej liczbie hostów za portem jest switch, punkt dostępowy albo tunel.') ?></p>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="100">
            <thead><tr><th><?= te('Port / interfejs') ?></th><th><?= te('Połączenie') ?></th><th><?= te('Host') ?></th><th>IP</th><th>MAC</th><th><?= te('Jak wykryto') ?></th><th><?= te('Bezpośrednio') ?></th></tr></thead>
            <tbody>
            <?php foreach ($groups as $rows): ?>
                <?php foreach ($rows as $link): ?>
                    <tr>
                        <td><?php if (isset($ifaceIds[$link['interface_name']])): ?><a href="<?= e(entity_url('network_device_interfaces', $ifaceIds[$link['interface_name']])) ?>"><code><?= e($link['interface_name']) ?></code></a><?php else: ?><code><?= e($link['interface_name'] !== '' ? $link['interface_name'] : '-') ?></code><?php endif; ?></td>
                        <td class="text-nowrap"><?= l2_medium_html($link['vlan_tag'] ? (int) $link['vlan_tag'] : null) ?></td>
                        <td><?= l2_peer_html($link) ?></td>
                        <td><?= ip_link($link['peer_ip'], false) ?></td>
                        <td><code><?= e($link['peer_mac']) ?></code></td>
                        <td class="small text-muted"><?= e(l2_kind_label($link['kind'])) ?></td>
                        <td><?= $link['direct'] ? badge(t('tak'), 'success') : ($link['port_hosts'] ? '<span class="text-muted small">' . (int) $link['port_hosts'] . ' ' . te('hostów za portem') . '</span>' : '<span class="text-muted small">' . te('ten sam segment') . '</span>') ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Panel elementu (VM, serwer, wirtualizator, urządzenie): które urządzenia sieciowe go widzą i jak. */
function render_l2_seen_by(string $type, int $id): string
{
    $stmt = db()->prepare('SELECT l.*, nd.name AS device_name FROM l2_links l JOIN network_devices nd ON nd.id = l.network_device_id WHERE l.peer_type = ? AND l.peer_id = ? ORDER BY nd.name, l.interface_name');
    $stmt->execute([$type, $id]);
    $links = $stmt->fetchAll();
    if (!$links) {
        return '';
    }
    ob_start();
    ?>
    <div class="card card-outline card-secondary" id="l2-seen-by">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-link mr-1"></i><?= te('Połączenia wykryte przez urządzenia sieciowe') ?></h3></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th><?= te('Widziany przez') ?></th><th><?= te('Port / interfejs') ?></th><th><?= te('Połączenie') ?></th><th>IP</th><th>MAC</th><th><?= te('Jak wykryto') ?></th><th><?= te('Bezpośrednio') ?></th><th><?= te('Ostatnio') ?></th></tr></thead>
                <tbody>
                <?php foreach ($links as $link): ?>
                    <tr>
                        <td><?= entity_link('network_devices', (int) $link['network_device_id'], $link['device_name'], 'tab-nd-links') ?></td>
                        <td><code><?= e($link['interface_name']) ?></code></td>
                        <td class="text-nowrap"><?= l2_medium_html($link['vlan_tag'] ? (int) $link['vlan_tag'] : null) ?></td>
                        <td><?= ip_link($link['peer_ip'], false) ?></td>
                        <td><code><?= e($link['peer_mac']) ?></code></td>
                        <td class="small text-muted"><?= e(l2_kind_label($link['kind'])) ?></td>
                        <td><?= $link['direct'] ? badge(t('tak'), 'success') : '<span class="text-muted small">' . ($link['port_hosts'] ? (int) $link['port_hosts'] . ' ' . te('hostów za portem') : te('ten sam segment')) . '</span>' ?></td>
                        <td class="small text-muted"><?= e((string) $link['last_seen_at']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}
