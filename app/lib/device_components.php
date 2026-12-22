<?php

/**
 * Komponenty urządzeń: wyjmowalne i dokładane elementy serwerów fizycznych oraz urządzeń sieciowych
 * (moduły, SFP / wkładki światłowodowe, zasilacze, wentylatory, SIM, karty, kontrolery, RAID, czujniki).
 * Tabela server_components obsługuje oba typy właścicieli: physical_server_id albo network_device_id.
 * Zapis z skanu: wiersze source='scan' są odświeżane, a te, których nie było w ostatnim skanie, znikają.
 * Ręczne wpisy (source='manual') nie są ruszane.
 */

function device_component_types(): array
{
    return [
        'cpu' => 'CPU',
        'ram' => 'RAM',
        'disk' => t('Dysk'),
        'raid' => t('Kontroler RAID / HBA'),
        'nic' => t('Karta sieciowa'),
        'transceiver' => t('Wkładka SFP / optyka'),
        'sim' => t('Karta SIM'),
        'gpu' => t('Karta graficzna'),
        'psu' => t('Zasilacz'),
        'fan' => t('Wentylator'),
        'module' => t('Moduł / karta'),
        'sensor' => t('Czujnik (temperatura, napięcie)'),
        'chassis' => t('Obudowa / płyta'),
        'other' => t('Inny'),
    ];
}

function migrate_device_components(PDO $pdo): void
{
    $columns = $pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'server_components'")->fetchAll(PDO::FETCH_COLUMN);
    $has = fn (string $c) => in_array($c, $columns, true);

    if (!$has('network_device_id')) {
        $pdo->exec('ALTER TABLE server_components ADD COLUMN network_device_id INT NULL AFTER physical_server_id');
        $pdo->exec('ALTER TABLE server_components ADD CONSTRAINT fk_server_components_network_device FOREIGN KEY (network_device_id) REFERENCES network_devices (id) ON DELETE CASCADE');
    }
    // Kolumna może być pusta, gdy właścicielem jest urządzenie sieciowe.
    $pdo->exec('ALTER TABLE server_components MODIFY physical_server_id INT NULL');
    // Typy są teraz szersze niż stały enum (sim, transceiver, sensor, ...).
    $pdo->exec("ALTER TABLE server_components MODIFY component_type VARCHAR(30) NOT NULL DEFAULT 'other'");

    $extra = [
        'description' => 'ALTER TABLE server_components ADD COLUMN description VARCHAR(500) NULL AFTER name',
        'custom_name' => 'ALTER TABLE server_components ADD COLUMN custom_name VARCHAR(190) NULL AFTER name',
        'user_description' => 'ALTER TABLE server_components ADD COLUMN user_description TEXT NULL',
        'vendor' => 'ALTER TABLE server_components ADD COLUMN vendor VARCHAR(120) NULL AFTER name',
        'model' => 'ALTER TABLE server_components ADD COLUMN model VARCHAR(190) NULL AFTER vendor',
        'slot' => 'ALTER TABLE server_components ADD COLUMN slot VARCHAR(190) NULL AFTER model',
        'interface_name' => 'ALTER TABLE server_components ADD COLUMN interface_name VARCHAR(120) NULL AFTER slot',
        'temperature_c' => 'ALTER TABLE server_components ADD COLUMN temperature_c DECIMAL(6,1) NULL AFTER capacity',
        'status' => 'ALTER TABLE server_components ADD COLUMN status VARCHAR(60) NULL AFTER temperature_c',
        'source' => "ALTER TABLE server_components ADD COLUMN source VARCHAR(20) NOT NULL DEFAULT 'manual'",
        'source_key' => 'ALTER TABLE server_components ADD COLUMN source_key VARCHAR(190) NULL',
        'owner_key' => 'ALTER TABLE server_components ADD COLUMN owner_key VARCHAR(40) NULL',
        'extra_json' => 'ALTER TABLE server_components ADD COLUMN extra_json MEDIUMTEXT NULL',
        'last_seen_at' => 'ALTER TABLE server_components ADD COLUMN last_seen_at DATETIME NULL',
    ];
    foreach ($extra as $column => $sql) {
        if (!$has($column)) {
            $pdo->exec($sql);
        }
    }

    $indexes = $pdo->query("SELECT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'server_components'")->fetchAll(PDO::FETCH_COLUMN);
    if (!in_array('uq_server_components_source', $indexes, true)) {
        $pdo->exec('ALTER TABLE server_components ADD UNIQUE KEY uq_server_components_source (owner_key, source_key)');
    }
}

/**
 * Zapisuje komponenty skanu dla właściciela ("p<id>" serwer, "n<id>" urządzenie sieciowe).
 * $items: [['type', 'name', 'vendor', 'model', 'serial', 'slot', 'interface', 'capacity', 'temperature', 'status', 'extra'], ...]
 * Usuwa wiersze ze skanu, których nie widziano od $since (zdemontowane / wyjęte).
 */
/** RAW dla komponentów: kolumna raw_json (pełne dane ze skanu). */
function migrate_component_raw(PDO $pdo): void
{
    $has = $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'server_components' AND COLUMN_NAME = 'raw_json'")->fetchColumn();
    if (!$has) {
        $pdo->exec('ALTER TABLE server_components ADD COLUMN raw_json MEDIUMTEXT NULL');
    }
}

function device_components_sync(PDO $pdo, string $ownerCol, int $ownerId, array $items, string $since): int
{
    $prefix = $ownerCol === 'network_device_id' ? 'n' : 'p';
    $ownerKey = $prefix . $ownerId;
    $ownerValue = $ownerCol === 'network_device_id' ? null : $ownerId;
    $networkValue = $ownerCol === 'network_device_id' ? $ownerId : null;
    $types = device_component_types();
    $upsert = $pdo->prepare('INSERT INTO server_components (physical_server_id, network_device_id, owner_key, component_type, name, description, vendor, model, serial_number, slot, interface_name, capacity, temperature_c, status, extra_json, raw_json, source, source_key, last_seen_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "scan", ?, NOW())
        ON DUPLICATE KEY UPDATE component_type = VALUES(component_type), name = VALUES(name), description = VALUES(description), vendor = VALUES(vendor), model = VALUES(model),
            serial_number = VALUES(serial_number), slot = VALUES(slot), interface_name = VALUES(interface_name), capacity = VALUES(capacity),
            temperature_c = VALUES(temperature_c), status = VALUES(status), extra_json = VALUES(extra_json), raw_json = VALUES(raw_json), last_seen_at = NOW()');
    $seen = 0;
    $keys = [];
    foreach ($items as $item) {
        $type = array_key_exists($item['type'] ?? '', $types) ? $item['type'] : 'other';
        $name = mb_substr(trim((string) ($item['name'] ?? '')), 0, 190);
        if ($name === '') {
            continue;
        }
        $serial = mb_substr(trim((string) ($item['serial'] ?? '')), 0, 120);
        $slot = mb_substr(trim((string) ($item['slot'] ?? '')), 0, 190);
        $sourceKey = mb_substr(strtolower($type . '|' . ($serial !== '' ? 'sn:' . $serial : 'slot:' . $slot . '|' . $name)), 0, 190);
        if (isset($keys[$sourceKey])) {
            continue;
        }
        $keys[$sourceKey] = true;
        $temperature = isset($item['temperature']) && is_numeric($item['temperature']) ? round((float) $item['temperature'], 1) : null;
        $extra = !empty($item['extra']) ? json_encode($item['extra'], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) : null;
        // RAW: wszystko, co scanner wyciągnął dla tego elementu (pełny zestaw pól, bez obcinania).
        $raw = json_encode($item, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_PRETTY_PRINT);
        $upsert->execute([
            $ownerValue, $networkValue, $ownerKey, $type, $name,
            mb_substr(trim((string) ($item['description'] ?? '')), 0, 500) ?: null,
            mb_substr(trim((string) ($item['vendor'] ?? '')), 0, 120) ?: null,
            mb_substr(trim((string) ($item['model'] ?? '')), 0, 190) ?: null,
            $serial !== '' ? $serial : null,
            $slot !== '' ? $slot : null,
            mb_substr(trim((string) ($item['interface'] ?? '')), 0, 120) ?: null,
            mb_substr(trim((string) ($item['capacity'] ?? '')), 0, 120) ?: null,
            $temperature,
            mb_substr(trim((string) ($item['status'] ?? '')), 0, 60) ?: null,
            $extra,
            $raw !== false ? $raw : null,
            $sourceKey,
        ]);
        $seen++;
    }
    // Usunięte z urządzenia: wiersze skanu nieodświeżone w tym przebiegu.
    if ($items) {
        $pdo->prepare('DELETE FROM server_components WHERE owner_key = ? AND source = "scan" AND (last_seen_at IS NULL OR last_seen_at < ?)')->execute([$ownerKey, $since]);
    }
    // Karta SIM z modemu trafia też do ewidencji Sieć → Karty SIM.
    try {
        sim_cards_sync_from_components($pdo, $ownerCol, $ownerId);
    } catch (Throwable $e) {
        error_log('sysmon: karta SIM ze skanu nie zapisana: ' . $e->getMessage());
    }
    return $seen;
}

/* ---------- Cisco IOS / IOS-XE: show inventory ---------- */

/** Wiersze "NAME: ..., DESCR: ..." + "PID: ..., VID: ..., SN: ..." z "show inventory". */
function cisco_inventory_components(string $out): array
{
    $items = [];
    $pattern = '/NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"\s*\R\s*PID:\s*([^,\r\n]*?)[ \t]*,[ \t]*VID:[ \t]*([^,\r\n]*?)[ \t]*,[ \t]*SN:[ \t]*([^\s,]*)/';
    if (!preg_match_all($pattern, $out, $matches, PREG_SET_ORDER)) {
        return [];
    }
    foreach ($matches as [, $name, $descr, $pid, $vid, $sn]) {
        $sn = trim($sn);
        $pid = trim($pid);
        if (preg_match('/chassis/i', $name) && !preg_match('/module|power|fan/i', $name)) {
            $type = 'chassis';
        } elseif (preg_match('/SFP|GLC|QSFP|XFP|GBIC|transceiver|optic|CWDM|DWDM|\bSR\b|\bLR\b|\bER\b|\bZR\b/i', $descr . ' ' . $pid)) {
            $type = 'transceiver';
        } elseif (preg_match('/power|PWR|PSU/i', $name . ' ' . $descr . ' ' . $pid)) {
            $type = 'psu';
        } elseif (preg_match('/fan/i', $name . ' ' . $descr)) {
            $type = 'fan';
        } elseif (preg_match('/module|line ?card|supervisor|stack|switch|card|linecard/i', $name . ' ' . $descr)) {
            $type = 'module';
        } else {
            $type = 'other';
        }
        // Port optyczny często ma nazwę typu "TenGigabitEthernet1/0/1 transceiver" - wyciągamy interfejs.
        $interface = null;
        if (preg_match('/((?:Gigabit|TenGigabit|TwentyFiveGig|FortyGig|HundredGig|FastEthernet|Ethernet|Port|Te|Gi|Fo|Hu)[A-Za-z]*\d+(?:\/\d+)+)/i', $name, $m)) {
            $interface = $m[1];
        }
        $items[] = [
            'type' => $type,
            'name' => $name,
            'description' => $descr,
            'model' => $pid,
            'vendor' => $vid !== '' ? 'VID ' . $vid : null,
            'serial' => $sn,
            'slot' => $name,
            'interface' => $interface,
            'extra' => ['nazwa_w_inventory' => $name],
        ];
    }
    return $items;
}

/* ---------- MikroTik RouterOS: health, SFP, LTE ---------- */

/**
 * Wejście: surowe wyjścia z mikrotik_hw_commands(): health (terse), ethmon (monitor once), lte (info once).
 * Wyjście: lista komponentów (czujniki, wentylatory, SFP, karty SIM).
 */
function mikrotik_hw_components(array $raw): array
{
    $items = [];

    // health terse: name=... value=... type=...
    foreach (mikrotik_parse_terse((string) ($raw['health'] ?? '')) as $row) {
        $name = (string) ($row['name'] ?? '');
        $value = (string) ($row['value'] ?? '');
        if ($name === '' || $value === '') {
            continue;
        }
        if (preg_match('/temp/i', $name)) {
            $items[] = ['type' => 'sensor', 'name' => $name, 'slot' => $name, 'temperature' => is_numeric($value) ? $value : null, 'capacity' => $value . ' ' . ((string) ($row['type'] ?? '') ?: '°C'), 'extra' => $row];
        } elseif (preg_match('/fan|speed/i', $name)) {
            $items[] = ['type' => 'fan', 'name' => $name, 'slot' => $name, 'capacity' => $value . ' ' . ((string) ($row['type'] ?? '') ?: 'rpm'), 'extra' => $row];
        } elseif (preg_match('/volt|power|current/i', $name)) {
            $items[] = ['type' => 'sensor', 'name' => $name, 'slot' => $name, 'capacity' => $value . ' ' . ((string) ($row['type'] ?? '')), 'extra' => $row];
        } elseif (preg_match('/^psu|state/i', $name)) {
            $items[] = ['type' => 'psu', 'name' => $name, 'slot' => $name, 'status' => $value, 'extra' => $row];
        }
    }

    // ethernet monitor once: bloki "name: ether5" + pola sfp-*. Tylko porty z wkładką.
    $blocks = preg_split('/^\s*name:\s*/mi', (string) ($raw['ethmon'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
    foreach ($blocks as $block) {
        $lines = preg_split('/\R/', $block);
        $port = trim(strtok((string) array_shift($lines), " \t\r\n"));
        $fields = [];
        foreach ($lines as $line) {
            if (preg_match('/^\s*([a-z][a-z0-9-]*)\s*:\s*(.*?)\s*$/i', $line, $m)) {
                $fields[strtolower($m[1])] = $m[2];
            }
        }
        $serial = $fields['sfp-serial'] ?? $fields['sfp-serial-number'] ?? $fields['sfp-vendor-serial'] ?? '';
        $part = $fields['sfp-part-number'] ?? $fields['sfp-vendor-part-number'] ?? $fields['sfp-part'] ?? '';
        $vendor = $fields['sfp-vendor-name'] ?? $fields['sfp-manufacturer'] ?? '';
        if ($port === '' || ($serial === '' && $part === '' && $vendor === '')) {
            continue;
        }
        $temp = $fields['sfp-temperature'] ?? null;
        $items[] = [
            'type' => 'transceiver',
            'name' => trim($vendor . ' ' . $part) ?: 'SFP',
            'vendor' => $vendor,
            'model' => $part,
            'serial' => $serial,
            'slot' => $port,
            'interface' => $port,
            'temperature' => $temp !== null && is_numeric(preg_replace('/[^0-9.\-]/', '', $temp)) ? preg_replace('/[^0-9.\-]/', '', $temp) : null,
            'extra' => array_intersect_key($fields, array_flip(array_filter(array_keys($fields), fn ($k) => str_starts_with($k, 'sfp-')))),
        ];
    }

    // LTE info: karta SIM (ICCID / IMSI / operator), jeśli modem LTE jest w urządzeniu.
    // "lte info number=0 once" (pierwszy modem), "lte info [find] once" (RouterOS 6) i "lte monitor" (RouterOS 7).
    // Te same pola w kilku wyjściach: wygrywa pierwsze niepuste.
    $lte = (string) ($raw['lte_info0'] ?? '') . "\n" . (string) ($raw['lte'] ?? '') . "\n" . (string) ($raw['lte_mon'] ?? '');
    if (trim($lte) !== '') {
        $fields = [];
        foreach (preg_split('/\R/', $lte) as $line) {
            if (preg_match('/^\s*([a-z][a-z0-9-]*)\s*:\s*(.*?)\s*$/i', $line, $m) && trim($m[2], " \"") !== '' && !isset($fields[strtolower($m[1])])) {
                $fields[strtolower($m[1])] = preg_match('/^"([^"]*)"$/', $m[2], $q) ? $q[1] : $m[2];     // RouterOS: manufacturer: "MikroTik"
            }
        }
        $iccid = $fields['iccid'] ?? $fields['sim-iccid'] ?? $fields['uicc'] ?? '';     // RouterOS 7: ICCID w polu "uicc"
        $imsi = $fields['imsi'] ?? '';
        $operator = $fields['operator'] ?? $fields['current-operator'] ?? $fields['provider'] ?? '';
        if (preg_match('/^\d{5,6}$/', $operator) && function_exists('sim_operator_from_imsi')) {
            $operator = sim_operator_from_imsi($operator) ?? $operator;     // kod sieci MCC+MNC, np. 26003 → Orange
        }
        if ($iccid !== '' || $imsi !== '') {
            // Parametry: technologia, pasmo i sygnał (to, co widać w "lte info"), np. "LTE B3, RSRP -95dBm, SINR 12dB".
            $signal = [];
            foreach (['rssi' => 'RSSI', 'rsrp' => 'RSRP', 'rsrq' => 'RSRQ', 'sinr' => 'SINR'] as $key => $label) {
                if (($fields[$key] ?? '') !== '') {
                    $signal[] = $label . ' ' . $fields[$key];
                }
            }
            $band = preg_replace('/@.*$/', '', (string) ($fields['primary-band'] ?? ''));
            $tech = trim(($fields['access-technology'] ?? '') . ' ' . trim($band));
            $modem = trim(($fields['manufacturer'] ?? '') . ' ' . ($fields['model'] ?? ''));
            $items[] = [
                'type' => 'sim',
                'name' => trim('SIM ' . $operator),
                'vendor' => $operator !== '' ? $operator : null,
                'model' => $modem !== '' ? $modem : null,
                'description' => $modem !== '' ? trim('Modem ' . $modem . (($fields['revision'] ?? '') !== '' ? ', firmware ' . $fields['revision'] : '') . (($fields['imei'] ?? '') !== '' ? ', IMEI ' . $fields['imei'] : '')) : null,
                'serial' => $iccid !== '' ? $iccid : $imsi,
                'slot' => $fields['sim-slot'] ?? $fields['name'] ?? 'lte',
                'capacity' => implode(', ', array_filter([$tech, implode(', ', $signal)])) ?: ($fields['sim-state'] ?? null),
                'status' => $fields['registration-status'] ?? $fields['status'] ?? $fields['pin-status'] ?? $fields['sim-state'] ?? null,
                'extra' => $fields,     // wszystkie pola z lte info / monitor (modem, komórka, pasma, sygnał)
            ];
        }
    }

    return $items;
}

/** Dodatkowe polecenia MikroTik dla komponentów (tylko SSH; brak wyjścia = sekcja pusta). */
function mikrotik_hw_commands(): array
{
    return [
        'health' => '/system health print terse without-paging',
        'ethmon' => '/interface ethernet monitor [find] once',
        'lte_info0' => '/interface lte info number=0 once',
        'lte' => '/interface lte info [find] once',
        'lte_mon' => '/interface lte monitor [find] once',
    ];
}

/** Zakładka "Komponenty" na karcie urządzenia sieciowego / serwera. */
function device_components_render(string $ownerCol, int $ownerId): string
{
    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM server_components WHERE {$ownerCol} = ? ORDER BY FIELD(component_type, 'chassis', 'module', 'transceiver', 'sim', 'psu', 'fan', 'raid', 'nic', 'gpu', 'ram', 'cpu', 'disk', 'sensor', 'other'), slot, name");
    $stmt->execute([$ownerId]);
    $rows = $stmt->fetchAll();
    if (!$rows) {
        return '<p class="text-muted small mb-0">' . te('Brak komponentów. Pojawią się po następnym skanie (SSH) albo dodaj je ręcznie w menu „Komponenty urządzeń”.') . '</p>';
    }
    $vlanMap = $ownerCol === 'network_device_id' ? netdev_interface_vlans($ownerId) : [];
    $types = device_component_types();
    $ownerType = $ownerCol === 'network_device_id' ? 'network_devices' : 'physical_servers';
    $html = '<div class="table-responsive"><table class="table table-sm table-striped mb-0"><thead><tr>'
         . '<th>' . te('Typ') . '</th><th>' . te('Nazwa') . '</th><th>Model / PID</th><th>Serial</th><th>' . te('Gniazdo / port') . '</th><th>' . te('Parametry') . '</th><th>Temp. °C</th><th>' . te('Stan') . '</th><th>' . te('Źródło') . '</th><th>' . te('Ostatnio widziano') . '</th>'
         . '</tr></thead><tbody>';
    foreach ($rows as $r) {
        $shown = $r['custom_name'] !== null && $r['custom_name'] !== '' ? $r['custom_name'] : $r['name'];
        $html .= '<tr>'
            . '<td>' . e($types[$r['component_type']] ?? $r['component_type']) . '</td>'
            . '<td><a href="index.php?page=components&id=' . (int) $r['id'] . '">' . e($shown) . '</a>' . ($r['vendor'] ? '<br><small class="text-muted">' . e($r['vendor']) . '</small>' : '') . '</td>'
            . '<td>' . e((string) $r['model']) . '</td>'
            . '<td><code>' . e((string) $r['serial_number']) . '</code></td>'
            . '<td>' . e((string) ($r['interface_name'] ?: $r['slot'])) . device_components_vlan_hint($vlanMap, (string) $r['interface_name']) . '</td>'
            . '<td>' . e((string) $r['capacity']) . '</td>'
            . '<td>' . ($r['temperature_c'] !== null ? e(rtrim(rtrim((string) $r['temperature_c'], '0'), '.')) . ' ' . monitor_bell($ownerType, $ownerId, 'c:' . $r['id'] . ':temp') : '') . '</td>'
            . '<td>' . e((string) $r['status']) . ' ' . monitor_bell($ownerType, $ownerId, 'c:' . $r['id'] . ':status') . '</td>'
            . '<td>' . ($r['source'] === 'scan' ? '<span class="badge badge-info">' . te('skan') . '</span>' : '<span class="badge badge-secondary">' . te('ręcznie') . '</span>') . '</td>'
            . '<td class="small text-nowrap">' . e((string) $r['last_seen_at']) . '</td>'
            . '</tr>';
    }
    $html .= '</tbody></table></div>';
    return $html;
}

function device_components_count(string $ownerCol, int $ownerId): int
{
    $stmt = db()->prepare("SELECT COUNT(*) FROM server_components WHERE {$ownerCol} = ?");
    $stmt->execute([$ownerId]);
    return (int) $stmt->fetchColumn();
}

/* ---------- Serwery fizyczne: surowe wyjścia agenta (Linux: lspci, dmidecode, ipmitool; ESXi: esxcli) ---------- */

/** Wejście: <hw_raw><cmd name="..."> z agenta. Wyjście: komponenty do device_components_sync(). */
function hw_components_from_raw(array $raw): array
{
    $items = [];
    if (!empty($raw['lspci'])) {
        $items = array_merge($items, hw_pci_components($raw['lspci'], 'lspci'));
    }
    if (!empty($raw['esxi_pci'])) {
        $items = array_merge($items, hw_pci_components($raw['esxi_pci'], 'esxi'));
    }
    if (!empty($raw['dmi_memory'])) {
        $items = array_merge($items, hw_dmi_memory_components($raw['dmi_memory']));
    }
    if (!empty($raw['ipmi_sensor'])) {
        $items = array_merge($items, hw_ipmi_components($raw['ipmi_sensor']));
    }
    if (!empty($raw['esxi_ipmi'])) {
        $items = array_merge($items, hw_esxi_ipmi_components($raw['esxi_ipmi']));
    }
    if (!empty($raw['esxi_adapters'])) {
        $items = array_merge($items, hw_esxi_adapter_components($raw['esxi_adapters']));
    }
    return $items;
}

/** Klasa PCI → typ komponentu. Mosty, USB i inne magistrale pomijamy (szum). */
function hw_pci_type(string $class): ?string
{
    if (preg_match('/Ethernet|Network controller|Infiniband|Fibre Channel controller/i', $class)) {
        return 'nic';
    }
    if (preg_match('/VGA|3D controller|Display controller/i', $class)) {
        return 'gpu';
    }
    if (preg_match('/RAID|SAS|Serial Attached|SCSI storage|Fibre|Non-Volatile|NVM/i', $class)) {
        return preg_match('/NVM|Non-Volatile/i', $class) ? 'disk' : 'raid';
    }
    return null;
}

function hw_pci_components(string $raw, string $source): array
{
    $items = [];
    if ($source === 'lspci') {
        // lspci -mm -nn: 00:1f.2 "SATA controller [0106]" "Intel Corporation [8086]" "C600 [8086:1d02]" ...
        foreach (preg_split('/\R/', $raw) as $line) {
            if (!preg_match('/^(\S+)\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"/', $line, $m)) {
                continue;
            }
            [, $slot, $class, $vendor, $device] = $m;
            $type = hw_pci_type($class);
            if ($type === null) {
                continue;
            }
            $items[] = [
                'type' => $type,
                'name' => trim(preg_replace('/\s*\[[0-9a-f]{4}(:[0-9a-f]{4})?\]\s*$/i', '', $device)),
                'description' => trim(preg_replace('/\s*\[[0-9a-f]{4}\]\s*$/i', '', $class)),
                'vendor' => trim(preg_replace('/\s*\[[0-9a-f]{4}\]\s*$/i', '', $vendor)),
                'slot' => 'PCI ' . $slot,
                'extra' => ['klasa' => trim(preg_replace('/\s*\[[0-9a-f]{4}\]\s*$/i', '', $class))],
            ];
        }
        return $items;
    }
    // esxcli hardware pci list: bloki "Address: ..." z polami "Device Name", "Vendor Name", "Device Class Name".
    foreach (array_filter(preg_split('/^\s*Address:\s*/mi', $raw)) as $block) {
        $fields = [];
        foreach (preg_split('/\R/', $block) as $i => $line) {
            if ($i === 0) {
                $fields['address'] = trim($line);
            } elseif (preg_match('/^\s*([^:]+?)\s*:\s*(.*?)\s*$/', $line, $m)) {
                $fields[strtolower($m[1])] = $m[2];
            }
        }
        $class = (string) ($fields['device class name'] ?? $fields['class name'] ?? '');
        $type = hw_pci_type($class);
        if ($type === null || trim((string) ($fields['device name'] ?? '')) === '') {
            continue;
        }
        $items[] = [
            'type' => $type,
            'name' => (string) $fields['device name'],
            'description' => $class,
            'vendor' => (string) ($fields['vendor name'] ?? ''),
            'slot' => 'PCI ' . ($fields['address'] ?? ''),
            'extra' => ['klasa' => $class],
        ];
    }
    return $items;
}

/** dmidecode -t memory: tylko zainstalowane moduły RAM (z numerem seryjnym). */
function hw_dmi_memory_components(string $raw): array
{
    $items = [];
    foreach (array_filter(preg_split('/^Memory Device\s*$/m', $raw), fn ($b) => str_contains($b, 'Size:')) as $block) {
        $fields = [];
        foreach (preg_split('/\R/', $block) as $line) {
            if (preg_match('/^\s*([A-Za-z][A-Za-z \/]*?):\s*(.*?)\s*$/', $line, $m)) {
                $fields[trim($m[1])] = $m[2];
            }
        }
        $size = (string) ($fields['Size'] ?? '');
        if ($size === '' || stripos($size, 'No Module') !== false || stripos($size, 'Not Installed') !== false) {
            continue;
        }
        $serial = trim((string) ($fields['Serial Number'] ?? ''));
        $items[] = [
            'type' => 'ram',
            'name' => 'RAM ' . ($fields['Locator'] ?? ''),
            'vendor' => (string) ($fields['Manufacturer'] ?? ''),
            'model' => trim((string) ($fields['Part Number'] ?? '')),
            'serial' => in_array(strtolower($serial), ['', 'not specified', 'unknown'], true) ? '' : $serial,
            'slot' => (string) ($fields['Locator'] ?? ''),
            'capacity' => $size . ' ' . ($fields['Type'] ?? ''),
            'extra' => ['bank' => $fields['Bank Locator'] ?? null, 'speed' => $fields['Configured Memory Speed'] ?? ($fields['Speed'] ?? null)],
        ];
    }
    return $items;
}

/** Klasa czujnika IPMI (ipmitool sensor / esxcli sdr) → typ i nazwa jednostki. */
function hw_sensor_item(string $name, string $value, string $unit, string $status): ?array
{
    $value = trim($value);
    $unit = trim($unit);
    if ($name === '' || $value === '' || preg_match('/^(na|nc|nr|--|)$/i', $value)) {
        return null;
    }
    $numeric = is_numeric($value) ? (float) $value : null;
    $type = 'sensor';
    if (preg_match('/temp|°C|degrees C/i', $unit . ' ' . $name)) {
        $type = 'sensor';
        $temperature = $numeric;
    } elseif (preg_match('/fan/i', $name) || preg_match('/RPM/i', $unit)) {
        $type = 'fan';
        $temperature = null;
    } elseif (preg_match('/psu|power supply|pwr/i', $name)) {
        $type = 'psu';
        $temperature = null;
    } else {
        $temperature = null;
    }
    return [
        'type' => $type,
        'name' => $name,
        'slot' => $name,
        'capacity' => trim($value . ' ' . $unit),
        'temperature' => $temperature !== null && preg_match('/temp|°C|degrees C/i', $unit . ' ' . $name) ? $temperature : null,
        'status' => $status !== '' ? $status : null,
    ];
}

/** ipmitool sensor: "Name | Value | Unit | Status | ...". */
function hw_ipmi_components(string $raw): array
{
    $items = [];
    foreach (preg_split('/\R/', $raw) as $line) {
        $cols = array_map('trim', explode('|', $line));
        if (count($cols) < 4) {
            continue;
        }
        $item = hw_sensor_item($cols[0], $cols[1], $cols[2], $cols[3]);
        if ($item) {
            $items[] = $item;
        }
    }
    return $items;
}

/** esxcli --formatter=csv hardware ipmi sdr list: nagłówki CSV wykrywamy po nazwach kolumn. */
function hw_esxi_ipmi_components(string $raw): array
{
    $lines = array_values(array_filter(preg_split('/\R/', $raw), fn ($l) => trim($l) !== ''));
    if (count($lines) < 2) {
        return [];
    }
    $head = str_getcsv(array_shift($lines));
    $col = function (string $pattern) use ($head): ?int {
        foreach ($head as $i => $name) {
            if (preg_match($pattern, (string) $name)) {
                return $i;
            }
        }
        return null;
    };
    $nameCol = $col('/^name$/i');
    $readingCol = $col('/reading|value/i');
    $statusCol = $col('/status/i');
    if ($nameCol === null || $readingCol === null) {
        return [];
    }
    $items = [];
    foreach ($lines as $line) {
        $row = str_getcsv($line);
        $reading = (string) ($row[$readingCol] ?? '');
        // Odczyt bywa "37 degrees C" albo "37": jednostkę bierzemy z tekstu odczytu.
        preg_match('/^\s*(-?[0-9.]+)\s*(.*)$/', $reading, $m);
        $value = $m[1] ?? '';
        $unit = trim($m[2] ?? '');
        $item = hw_sensor_item((string) ($row[$nameCol] ?? ''), $value, $unit, (string) ($row[$statusCol ?? -1] ?? ''));
        if ($item) {
            $items[] = $item;
        }
    }
    return $items;
}

/** esxcli --formatter=csv storage core adapter list: kontrolery (pomijamy zwykłe SATA/AHCI i USB). */
function hw_esxi_adapter_components(string $raw): array
{
    $lines = array_values(array_filter(preg_split('/\R/', $raw), fn ($l) => trim($l) !== ''));
    if (count($lines) < 2) {
        return [];
    }
    $head = str_getcsv(array_shift($lines));
    $idx = array_flip($head);
    $items = [];
    foreach ($lines as $line) {
        $row = str_getcsv($line);
        $driver = strtolower((string) ($row[$idx['Driver'] ?? -1] ?? ''));
        $desc = (string) ($row[$idx['Description'] ?? -1] ?? '');
        if ($desc === '' || preg_match('/ahci|usb|ata_|sata|ide|ahci|vmk|block/', $driver)) {
            continue;
        }
        $items[] = [
            'type' => 'raid',
            'name' => $desc,
            'model' => (string) ($row[$idx['Driver'] ?? -1] ?? ''),
            'slot' => (string) ($row[$idx['HBAName'] ?? -1] ?? ''),
            'status' => (string) ($row[$idx['LinkState'] ?? -1] ?? ''),
            'extra' => ['uid' => (string) ($row[$idx['UID'] ?? -1] ?? '')],
        ];
    }
    return $items;
}

/** Czy host to maszyna wirtualna (wtedy jej sprzętu nie zapisujemy jako komponentów serwera). */
function hw_is_virtual_host(array $hardware): bool
{
    $text = implode(' ', array_map('strval', array_values($hardware)));
    return (bool) preg_match('/VMware|QEMU|Xen|VirtualBox|Virtual Machine|KVM|Bochs|Parallels|Hyper-V|Google Compute|Amazon EC2/i', $text);
}

/** Przy porcie z komponentu (np. wkładka SFP) pokazuje VLANy przypisane do tego interfejsu na urządzeniu. */
function device_components_vlan_hint(array $vlanMap, string $interface): string
{
    if ($interface === '' || empty($vlanMap[$interface])) {
        return '';
    }
    $parts = [];
    foreach ($vlanMap[$interface] as $mode => $tags) {
        $parts[] = e(netdev_mode_label((string) $mode)) . ': ' . e(implode(', ', array_unique($tags)));
    }
    return '<br><small class="text-muted">VLAN ' . implode(' · ', $parts) . '</small>';
}

/** Nazwa sprzętu do kolumny "Miejsce instalacji": nazwa hosta, a gdy jest tylko adres IP - model. IP nie jest tu pokazywane. */
function components_hardware_label(string $name, string $model, string $ip, string $fallback): string
{
    $name = trim($name);
    $model = trim($model);
    if ($name !== '' && !filter_var($name, FILTER_VALIDATE_IP)) {
        return $name;
    }
    if ($model !== '') {
        return $model;
    }
    return $name !== '' ? $name : (trim($ip) !== '' ? trim($ip) : $fallback);
}


/** Identyfikator z zewnętrznego systemu (SEAiS) na elementach fizycznych: sprzęt, serwery, wirtualizatory, komponenty. */
function migrate_seais_id(PDO $pdo): void
{
    foreach (['network_devices', 'physical_servers', 'hypervisors', 'server_components'] as $table) {
        $has = $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{$table}' AND COLUMN_NAME = 'seais_id'")->fetchColumn();
        if (!$has) {
            $pdo->exec("ALTER TABLE {$table} ADD COLUMN seais_id VARCHAR(120) NULL");
            $pdo->exec("ALTER TABLE {$table} ADD INDEX idx_{$table}_seais_id (seais_id)");
        }
    }
}

/** Remedy ID: identyfikator z zewnętrznego systemu na systemach wewnętrznych. */
function migrate_remedy_id(PDO $pdo): void
{
    $has = $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'business_systems' AND COLUMN_NAME = 'remedy_id'")->fetchColumn();
    if (!$has) {
        $pdo->exec('ALTER TABLE business_systems ADD COLUMN remedy_id VARCHAR(120) NULL');
        $pdo->exec('ALTER TABLE business_systems ADD INDEX idx_business_systems_remedy_id (remedy_id)');
    }
}
