<?php

/**
 * Producenci urządzeń: jedna lista nazw (te same co w rozpoznawaniu po TLS/HTTP), sprowadzanie opisów
 * (producent karty z OUI, system, model, opis ze skanu) do tej nazwy i podpowiedź z wykrytego hosta.
 * Od nazwy zależą gotowe polecenia (np. wysyłanie logów do SIEM), więc „Routerboard.com” musi dać „MikroTik”.
 */

/** Nazwa producenta => wzorzec, po którym go poznać w dowolnym opisie. Kolejność ma znaczenie (Cisco Meraki przed Cisco). */
function vendor_patterns(): array
{
    return [
        'MikroTik' => '/mikro\s*tik|routerboard|router\s*os|\bRB\d{3}|\bCCR\d|\bCRS\d|\bhAP\b|webfig/i',
        'Fortinet' => '/forti(net|gate|os|switch|ap|analyzer|manager|web|authenticator)|\bFGT\d/i',
        'Cisco Meraki' => '/meraki/i',
        'Cisco' => '/cisco|\bIOS[- ]?XE\b|\bNX-?OS\b|linksys/i',
        'Juniper Networks' => '/juniper|junos/i',
        'Palo Alto Networks' => '/palo\s*alto|pan-?os/i',
        'Ubiquiti' => '/ubiquiti|unifi|\bubnt\b|edgeos|airos/i',
        'HPE / Aruba' => '/aruba|procurve|hewlett|\bHPE?\b|officeconnect/i',
        'Huawei' => '/huawei|\bVRP\b/i',
        'TP-Link' => '/tp-?link|omada/i',
        'Zyxel' => '/zyxel/i',
        'D-Link' => '/d-?link/i',
        'Netgear' => '/netgear/i',
        'Teltonika' => '/teltonika|rutos/i',
        'Digi' => '/\bdigi\b|digi international/i',
        'Sophos' => '/sophos/i',
        'SonicWall' => '/sonicwall|sonicos/i',
        'WatchGuard' => '/watchguard/i',
        'Check Point' => '/check\s*point|\bgaia\b/i',
        'Netgate' => '/netgate|pfsense/i',
        'Deciso' => '/deciso|opnsense/i',
        'Dell' => '/\bdell\b|idrac|force10/i',
        'Lenovo' => '/lenovo|\bXCC\b/i',
        'Supermicro' => '/super\s*micro/i',
        'Synology' => '/synology|diskstation/i',
        'QNAP' => '/qnap/i',
        'VMware' => '/vmware|esxi|vcenter|vsphere/i',
        'Proxmox' => '/proxmox|pve-manager/i',
        'Hikvision' => '/hikvision/i',
        'Dahua' => '/dahua/i',
        'Extreme Networks' => '/extreme\s*networks|exos/i',
        'Allied Telesis' => '/allied\s*telesis/i',
        'Cambium Networks' => '/cambium/i',
        'Ruckus' => '/ruckus/i',
        'Mellanox / NVIDIA' => '/mellanox|cumulus/i',
        'Arista' => '/arista|\bEOS\b/i',
    ];
}

/** Pierwsza znana nazwa producenta z podanych opisów (pierwszy opis ma pierwszeństwo), albo "". */
function vendor_canonical(?string ...$texts): string
{
    foreach ($texts as $text) {
        $text = trim((string) $text);
        if ($text === '') {
            continue;
        }
        foreach (vendor_patterns() as $name => $pattern) {
            if (preg_match($pattern, $text)) {
                return $name;
            }
        }
    }
    return '';
}

/** Lista do wyboru w polu „Producent”: znani producenci i to, co już wpisano w ewidencji. */
function vendor_choices(string $current = ''): array
{
    $names = array_keys(vendor_patterns());
    static $used = null;
    if ($used === null) {
        $used = [];
        try {
            foreach (['network_devices', 'physical_servers', 'hypervisors'] as $table) {
                if (table_has_column(db(), $table, 'vendor')) {
                    $used = array_merge($used, db()->query('SELECT DISTINCT vendor FROM ' . $table . ' WHERE vendor IS NOT NULL AND vendor <> ""')->fetchAll(PDO::FETCH_COLUMN));
                }
            }
        } catch (Throwable) {
            $used = [];
        }
    }
    $all = array_merge($names, array_map('strval', $used), $current !== '' ? [$current] : []);
    $out = [];
    foreach ($all as $name) {
        $name = trim($name);
        if ($name !== '' && !isset($out[mb_strtolower($name)])) {
            $out[mb_strtolower($name)] = $name;
        }
    }
    natcasesort($out);
    return array_values($out);
}

/** Pole „Producent”: lista wyboru z opcją „inny – wpisz”, gdy producenta nie ma na liście. */
function render_vendor_field(string $field, string $value): string
{
    $html = '<div class="js-select-other"><select class="form-control" name="' . e($field) . '" id="' . e($field) . '">';
    $html .= '<option value="">- ' . te('wybierz') . ' -</option>';
    foreach (vendor_choices($value) as $name) {
        $html .= '<option value="' . e($name) . '"' . ($name === $value ? ' selected' : '') . '>' . e($name) . '</option>';
    }
    $html .= '<option value="__other">' . te('inny – wpisz') . '…</option></select>';
    return $html . '<input class="form-control mt-1 d-none" type="text" name="' . e($field) . '__other" maxlength="120" placeholder="' . te('nazwa producenta') . '" aria-label="' . te('nazwa producenta') . '"></div>';
}

/** Producent podany w formularzu (lista albo pole „inny”). */
function vendor_posted(string $field, string $value): string
{
    return $value === '__other' ? trim((string) ($_POST[$field . '__other'] ?? '')) : $value;
}

/**
 * Producent wynikający z wykrytych hostów powiązanych z elementem: rozpoznanie po TLS/HTTP i skanie, system,
 * a na końcu producent karty sieciowej (tylko gdy to producent sprzętu sieciowego - karta Intela nic nie mówi o serwerze).
 */
function vendor_from_discovery(string $type, int $id): string
{
    try {
        $stmt = db()->prepare('SELECT device_vendor, os_guess, deep_os, vendor, device_model FROM discovered_hosts WHERE entity_type = ? AND entity_id = ? ORDER BY os_confidence = "confirmed" DESC, last_seen_at DESC');
        $stmt->execute([$type, $id]);
        foreach ($stmt->fetchAll() as $h) {
            $name = vendor_canonical($h['device_vendor'], $h['os_guess'], $h['deep_os'], $h['device_model'], $h['vendor']);
            if ($name !== '') {
                return $name;
            }
        }
    } catch (Throwable) {
    }
    return '';
}

/** Producent elementu do gotowych poleceń: wpisany, a gdy pusty albo nieznany - z systemu, modelu i wykrytych hostów. */
function vendor_effective(string $type, int $id, array $row): string
{
    return vendor_canonical($row['vendor'] ?? '', $row['os_name'] ?? '', $row['model'] ?? '', $row['firmware'] ?? '')
        ?: vendor_from_discovery($type, $id)
        ?: trim((string) ($row['vendor'] ?? ''));
}

/** Uzupełnia pusty producent elementu tym, co wiadomo z wykrytych hostów. Zwraca wpisaną nazwę albo "". */
function vendor_fill_empty(PDO $pdo, string $type, int $id): string
{
    if (!in_array($type, ['network_devices', 'physical_servers'], true) || $id <= 0) {
        return '';
    }
    $stmt = $pdo->prepare('SELECT vendor FROM ' . $type . ' WHERE id = ?');
    $stmt->execute([$id]);
    $current = $stmt->fetchColumn();
    if ($current === false || trim((string) $current) !== '') {
        return '';
    }
    $name = vendor_from_discovery($type, $id);
    if ($name !== '') {
        $pdo->prepare('UPDATE ' . $type . ' SET vendor = ? WHERE id = ? AND (vendor IS NULL OR vendor = "")')->execute([$name, $id]);
    }
    return $name;
}

/** Migracja: urządzenia sieciowe bez producenta dostają go z powiązanych wykrytych hostów (raz, potem przy przypisaniu). */
function migrate_vendor_backfill(PDO $pdo): void
{
    if (!table_has_column($pdo, 'discovered_hosts', 'device_vendor')) {
        return;
    }
    $ids = $pdo->query('SELECT DISTINCT d.id FROM network_devices d JOIN discovered_hosts h ON h.entity_type = "network_devices" AND h.entity_id = d.id WHERE d.vendor IS NULL OR d.vendor = ""')->fetchAll(PDO::FETCH_COLUMN);
    foreach ($ids as $id) {
        vendor_fill_empty($pdo, 'network_devices', (int) $id);
    }
}
