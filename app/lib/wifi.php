<?php

/**
 * Sieci WiFi: ewidencja SSID przy routerze / kontrolerze, nadajniki (interfejsy radiowe, BSSID, kanał),
 * punkty dostępowe zarządzane przez kontroler i podłączeni klienci.
 *
 * Źródła: ręczne dodanie ("Sieć → Sieci WiFi") oraz skan urządzenia:
 *  - MikroTik: CAPsMAN (/caps-man), nowy sterownik (/interface wifi, wifiwave2) i klasyczny (/interface wireless);
 *    konfiguracja ze zrzutu /export albo z REST, klienci z tablic rejestracji,
 *  - FortiGate: wireless-controller vap (API albo zrzut konfiguracji),
 *  - Cisco IOS: bloki "dot11 ssid" z running-config.
 * Haseł sieci skan NIE pobiera (zrzuty konfiguracji są bez wartości wrażliwych) - hasło można wpisać ręcznie,
 * jest szyfrowane i odkrywane tylko użytkownikom z prawem do haseł.
 */

function migrate_wifi(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS wifi_networks (
        id INT AUTO_INCREMENT PRIMARY KEY,
        network_device_id INT NOT NULL,
        ssid VARCHAR(190) NOT NULL,
        profile_name VARCHAR(190) NULL,
        controller VARCHAR(60) NULL,
        band VARCHAR(20) NULL,
        security VARCHAR(120) NULL,
        encryption VARCHAR(120) NULL,
        vlan_id INT NULL,
        network_id INT NULL,
        bridge_name VARCHAR(120) NULL,
        hidden TINYINT(1) NOT NULL DEFAULT 0,
        enabled TINYINT(1) NOT NULL DEFAULT 1,
        radios_count INT NOT NULL DEFAULT 0,
        clients_count INT NOT NULL DEFAULT 0,
        password_secret TEXT NULL,
        source VARCHAR(20) NOT NULL DEFAULT 'manual',
        last_seen_at DATETIME NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_wifi_network (network_device_id, ssid),
        KEY idx_wifi_vlan (vlan_id),
        KEY idx_wifi_network (network_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS wifi_radios (
        id INT AUTO_INCREMENT PRIMARY KEY,
        wifi_network_id INT NOT NULL,
        network_device_id INT NOT NULL,
        interface_name VARCHAR(120) NOT NULL,
        bssid VARCHAR(40) NULL,
        radio_mac VARCHAR(40) NULL,
        master_interface VARCHAR(120) NULL,
        band VARCHAR(10) NULL,
        frequency INT NULL,
        channel INT NULL,
        tx_power VARCHAR(20) NULL,
        status VARCHAR(20) NULL,
        last_seen_at DATETIME NULL,
        KEY idx_wifi_radio_network (wifi_network_id),
        KEY idx_wifi_radio_device (network_device_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS wifi_clients (
        id INT AUTO_INCREMENT PRIMARY KEY,
        wifi_network_id INT NULL,
        network_device_id INT NOT NULL,
        interface_name VARCHAR(120) NULL,
        mac_address VARCHAR(40) NOT NULL,
        ip_address VARCHAR(80) NULL,
        hostname VARCHAR(190) NULL,
        signal_dbm INT NULL,
        tx_rate VARCHAR(60) NULL,
        rx_rate VARCHAR(60) NULL,
        uptime VARCHAR(60) NULL,
        last_seen_at DATETIME NULL,
        KEY idx_wifi_client_network (wifi_network_id),
        KEY idx_wifi_client_device (network_device_id),
        KEY idx_wifi_client_mac (mac_address)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS wifi_access_points (
        id INT AUTO_INCREMENT PRIMARY KEY,
        network_device_id INT NOT NULL,
        name VARCHAR(190) NOT NULL,
        address VARCHAR(80) NULL,
        model VARCHAR(120) NULL,
        version VARCHAR(80) NULL,
        base_mac VARCHAR(40) NULL,
        state VARCHAR(60) NULL,
        radios INT NULL,
        last_seen_at DATETIME NULL,
        KEY idx_wifi_ap_device (network_device_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Jednorazowo: sieci WiFi z już zapisanych zrzutów konfiguracji (bez łączenia się z urządzeniami).
    try {
        $claim = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
        $claim->execute(['wifi_from_stored_configs_v1']);
        if ($claim->rowCount() === 1) {
            wifi_import_from_stored_configs($pdo);
        }
    } catch (Throwable $e) {
        // brak tabel bazowych przy pierwszym uruchomieniu - sieci pojawią się po skanie
    }
}

/** Odczyt sieci WiFi ze zrzutów konfiguracji zapisanych przy wcześniejszych skanach. Zwraca liczbę zapisanych sieci. */
function wifi_import_from_stored_configs(PDO $pdo, ?int $onlyDeviceId = null): int
{
    $sql = "SELECT id, vendor, config_dump FROM network_devices WHERE config_dump IS NOT NULL AND config_dump <> ''" . ($onlyDeviceId ? ' AND id = ' . (int) $onlyDeviceId : '');
    $total = 0;
    foreach ($pdo->query($sql)->fetchAll() as $device) {
        $wifi = wifi_from_config_dump((string) $device['vendor'], (string) $device['config_dump']);
        if ($wifi !== null && $wifi['networks']) {
            $total += wifi_import_scan($pdo, (int) $device['id'], $wifi)['networks'];
        }
    }
    return $total;
}

/** Zrzut konfiguracji dowolnego producenta → sieci WiFi (albo null, gdy formatu nie rozpoznano). */
function wifi_from_config_dump(string $vendor, string $dump): ?array
{
    if (preg_match('#^/(caps-man|interface wifi|interface wifiwave2|interface wireless)\b#m', $dump)) {
        return wifi_from_mikrotik(mikrotik_export_sections($dump));
    }
    if (preg_match('/^config wireless-controller vap\b/m', $dump)) {
        return wifi_from_fortigate_config($dump);
    }
    if (preg_match('/^dot11 ssid /m', $dump)) {
        return wifi_from_cisco_config($dump);
    }
    return null;
}

/* ====================== Słowniki i drobne przeliczenia ====================== */

function wifi_bands(): array
{
    return ['2.4' => '2,4 GHz', '5' => '5 GHz', '6' => '6 GHz', '2.4+5' => '2,4 + 5 GHz', '5+6' => '5 + 6 GHz', '2.4+5+6' => '2,4 + 5 + 6 GHz'];
}

function wifi_band_label(?string $band): string
{
    $band = (string) $band;
    return $band === '' ? '' : (wifi_bands()[$band] ?? str_replace('.', i18n_dec(), $band) . ' GHz');
}

/** "2ghz-b/g/n", "5ghz-ax", "802.11ac", częstotliwość w MHz → '2.4' | '5' | '6' | null. */
function wifi_band_of(?string $band, mixed $frequency = null): ?string
{
    $band = strtolower((string) $band);
    if (preg_match('/^(2\.?4|2)\s*g/', $band)) {
        return '2.4';
    }
    if (preg_match('/^(5|6)\s*g/', $band, $m)) {
        return $m[1];
    }
    $mhz = (int) preg_replace('/\D.*$/', '', (string) $frequency);
    if ($mhz >= 2400 && $mhz <= 2500) {
        return '2.4';
    }
    if ($mhz >= 4900 && $mhz < 5925) {
        return '5';
    }
    if ($mhz >= 5925 && $mhz <= 7125) {
        return '6';
    }
    return null;
}

function wifi_channel_of(mixed $frequency): ?int
{
    $mhz = (int) preg_replace('/\D.*$/', '', (string) $frequency);
    if ($mhz === 2484) {
        return 14;
    }
    if ($mhz >= 2412 && $mhz <= 2472) {
        return intdiv($mhz - 2407, 5);
    }
    if ($mhz >= 5000 && $mhz < 5925) {
        return intdiv($mhz - 5000, 5);
    }
    if ($mhz >= 5955 && $mhz <= 7115) {
        return intdiv($mhz - 5950, 5);
    }
    return null;
}

function wifi_bands_join(array $bands): ?string
{
    $bands = array_values(array_intersect(['2.4', '5', '6'], array_unique(array_filter($bands))));
    return $bands ? implode('+', $bands) : null;
}

/** Typy uwierzytelniania z urządzenia → krótka etykieta ("WPA2-PSK", "WPA2/WPA3-PSK", "WPA2-Enterprise", "otwarta"). */
function wifi_security_label(string $types): string
{
    $types = strtolower($types);
    if (trim($types) === '' || $types === 'none' || $types === 'open') {
        return 'otwarta (bez hasła)';
    }
    $versions = [];
    foreach (['wpa3' => 'WPA3', 'wpa2' => 'WPA2', 'wpa' => 'WPA'] as $needle => $label) {
        if (preg_match('/\b' . $needle . '(?![0-9a-z])/', $types)) {
            $versions[$label] = $label;
        }
    }
    $kind = preg_match('/eap|enterprise|802\.1x|radius/', $types) ? 'Enterprise' : (preg_match('/psk|personal|sae/', $types) ? 'PSK' : '');
    if (str_contains($types, 'owe')) {
        return 'OWE (szyfrowana bez hasła)';
    }
    if (!$versions) {
        return str_contains($types, 'wep') ? 'WEP' : mb_substr($types, 0, 60);
    }
    return implode('/', array_reverse($versions)) . ($kind !== '' ? '-' . $kind : '');
}

/* ====================== MikroTik: zrzut /export → sekcje ====================== */

/** "add name=x channel.frequency=2437 .tx-power=40 comment=\"a b\"" → ['name' => 'x', 'channel.frequency' => '2437', 'channel.tx-power' => '40', ...] */
function mikrotik_export_props(string $line): array
{
    $props = [];
    $group = '';
    preg_match_all('/(?<![\w\-\.])([a-z\.][a-z0-9\-\.]*)=("(?:[^"\\\\]|\\\\.)*"|\S*)/i', $line, $pairs, PREG_SET_ORDER);
    foreach ($pairs as $pair) {
        $key = strtolower($pair[1]);
        if ($key[0] === '.') {
            $key = $group . $key;      // skrót: ".tx-power" dziedziczy grupę poprzedniego klucza ("channel")
        } elseif (str_contains($key, '.')) {
            $group = substr($key, 0, (int) strrpos($key, '.'));
        }
        $value = $pair[2];
        if (strlen($value) >= 2 && $value[0] === '"') {
            $value = stripcslashes(substr($value, 1, -1));
        }
        $props[$key] = $value;
    }
    return $props;
}

/** Zrzut /export → ['caps-man configuration' => [wiersz, ...], 'interface wifi' => [...]] (tylko menu WiFi). */
function mikrotik_export_sections(string $export): array
{
    $sections = [];
    $current = null;
    $buffer = '';
    foreach (explode("\n", str_replace("\r", '', $export)) as $line) {
        if ($buffer !== '') {
            $line = $buffer . ltrim($line);
            $buffer = '';
        }
        if (str_ends_with($line, '\\')) {
            $buffer = substr($line, 0, -1);
            continue;
        }
        if ($line === '' || $line[0] === '#') {
            continue;
        }
        if ($line[0] === '/') {
            $menu = trim(substr($line, 1));
            $current = preg_match('#^(caps-man|interface wifi|interface wifiwave2|interface wireless)\b#', $menu) ? $menu : null;
            continue;
        }
        if ($current === null || !preg_match('/^(add|set)\s+(.*)$/', $line, $m)) {
            continue;
        }
        $rest = $m[2];
        $found = [];
        if (preg_match('/^\[\s*find\s+([^\]]*)\]\s*(.*)$/', $rest, $f)) {
            $found = mikrotik_export_props($f[1]);
            $rest = $f[2];
        }
        $row = mikrotik_export_props($rest);
        if (!isset($row['name']) && isset($found['default-name'])) {
            $row['name'] = $found['default-name'];
        } elseif (!isset($row['name']) && isset($found['name'])) {
            $row['name'] = $found['name'];
        }
        $row['.set'] = $m[1] === 'set';
        $sections[$current][] = $row;
    }
    return $sections;
}

/* ====================== MikroTik: sekcje → sieci ====================== */

function wifi_empty(string $controller = ''): array
{
    return ['controller' => $controller, 'networks' => [], 'clients' => [], 'aps' => []];
}

function wifi_add_radio(array &$wifi, string $ssid, array $network, ?array $radio): void
{
    $ssid = trim($ssid);
    if ($ssid === '') {
        return;
    }
    $wifi['networks'][$ssid] ??= ['ssid' => $ssid, 'profile' => null, 'bands' => [], 'security' => null, 'encryption' => null, 'vlan_tag' => null, 'bridge' => null, 'hidden' => false, 'radios' => []];
    $n = &$wifi['networks'][$ssid];
    foreach (['profile', 'security', 'encryption', 'vlan_tag', 'bridge'] as $key) {
        if (($n[$key] === null || $n[$key] === '') && isset($network[$key]) && $network[$key] !== '') {
            $n[$key] = $network[$key];
        }
    }
    $n['hidden'] = $n['hidden'] || !empty($network['hidden']);
    foreach ((array) ($network['bands'] ?? []) as $band) {
        if ($band) {
            $n['bands'][$band] = $band;
        }
    }
    if ($radio !== null) {
        if (!empty($radio['band'])) {
            $n['bands'][$radio['band']] = $radio['band'];
        }
        $n['radios'][] = $radio;
    }
    unset($n);
}

function wifi_truthy(mixed $value): bool
{
    return in_array(strtolower((string) $value), ['yes', 'true', '1', 'enable', 'enabled'], true);
}

/**
 * Sterowniki z profilami (CAPsMAN, /interface wifi, wifiwave2): ustawienia mogą być wpisane wprost na interfejsie
 * ("configuration.ssid=..."), w profilu konfiguracji albo w profilach kanału / datapath / security, do których konfiguracja wskazuje.
 */
function wifi_mikrotik_profiled(array $sections, string $base, string $ifaceSection, string $controller, array &$wifi): void
{
    $byName = function (string $section) use ($sections, $base): array {
        $out = [];
        foreach ($sections[$base . ' ' . $section] ?? [] as $row) {
            if (isset($row['name'])) {
                $out[$row['name']] = $row;
            }
        }
        return $out;
    };
    $profiles = ['channel' => $byName('channel'), 'datapath' => $byName('datapath'), 'security' => $byName('security')];
    $configs = $byName('configuration');

    // Wartość ustawienia "grupa.klucz": interfejs wprost → profil wskazany przez interfejs → konfiguracja wprost → profil wskazany przez konfigurację.
    $value = function (array $iface, array $config, string $group, string $key) use ($profiles): ?string {
        foreach ([$iface, $config] as $holder) {
            if (isset($holder[$group . '.' . $key]) && $holder[$group . '.' . $key] !== '') {
                return (string) $holder[$group . '.' . $key];
            }
            $ref = $holder[$group] ?? null;
            if ($ref !== null && isset($profiles[$group][$ref][$key]) && $profiles[$group][$ref][$key] !== '') {
                return (string) $profiles[$group][$ref][$key];
            }
        }
        return null;
    };
    $describe = function (array $iface, array $config) use ($value): array {
        $auth = $value($iface, $config, 'security', 'authentication-types');
        $hasSecurity = $auth !== null || isset($iface['security']) || isset($config['security']);
        return [
            'profile' => $config['name'] ?? null,
            'security' => wifi_security_label($hasSecurity ? (string) ($auth ?? 'wpa2-psk') : ''),
            'encryption' => $value($iface, $config, 'security', 'encryption'),
            'vlan_tag' => vlan_valid_tag($value($iface, $config, 'datapath', 'vlan-id') ?? ''),
            'bridge' => $value($iface, $config, 'datapath', 'bridge'),
            'hidden' => wifi_truthy($iface['configuration.hide-ssid'] ?? ($config['hide-ssid'] ?? '')),
            'bands' => [wifi_band_of($value($iface, $config, 'channel', 'band'), $value($iface, $config, 'channel', 'frequency'))],
        ];
    };

    $found = false;
    foreach ($sections[$ifaceSection] ?? [] as $iface) {
        $config = $configs[$iface['configuration'] ?? ''] ?? [];
        $ssid = (string) ($iface['configuration.ssid'] ?? ($config['ssid'] ?? ''));
        $mode = strtolower((string) ($iface['configuration.mode'] ?? ($config['mode'] ?? 'ap')));
        if ($ssid === '' || str_contains($mode, 'station')) {
            continue;
        }
        $frequency = $value($iface, $config, 'channel', 'frequency');
        $network = $describe($iface, $config);
        $master = (string) ($iface['master-interface'] ?? '');
        wifi_add_radio($wifi, $ssid, $network, [
            'interface' => (string) ($iface['name'] ?? ''),
            'bssid' => netdev_mac($iface['mac-address'] ?? ''),
            'radio_mac' => netdev_mac(($iface['radio-mac'] ?? '') === '00:00:00:00:00:00' ? '' : ($iface['radio-mac'] ?? '')),
            'master' => $master === 'none' ? '' : $master,
            'band' => $network['bands'][0],
            'frequency' => $frequency !== null ? (int) $frequency : null,
            'channel' => wifi_channel_of($frequency),
            'tx_power' => $value($iface, $config, 'channel', 'tx-power'),
            'status' => wifi_truthy($iface['disabled'] ?? 'no') ? 'disabled' : 'enabled',
        ]);
        $found = true;
    }
    // Konfiguracje bez statycznego interfejsu: sieć rozgłaszana przez punkty dostępowe przypinane dynamicznie (provisioning).
    foreach ($configs as $config) {
        $mode = strtolower((string) ($config['mode'] ?? 'ap'));
        if (!empty($config['ssid']) && !str_contains($mode, 'station')) {
            wifi_add_radio($wifi, (string) $config['ssid'], $describe([], $config), null);
            $found = true;
        }
    }
    if ($found && $wifi['controller'] === '') {
        $wifi['controller'] = $controller;
    }
}

/** Klasyczny sterownik /interface wireless z profilami security-profiles. */
function wifi_mikrotik_legacy(array $sections, array &$wifi): void
{
    $security = [];
    foreach ($sections['interface wireless security-profiles'] ?? [] as $row) {
        $security[$row['name'] ?? 'default'] = $row;
    }
    $rows = $sections['interface wireless'] ?? [];
    $masters = [];
    foreach ($rows as $row) {
        if (isset($row['name']) && empty($row['master-interface'])) {
            $masters[$row['name']] = $row;
        }
    }
    foreach ($rows as $row) {
        $virtual = !empty($row['master-interface']);
        $mode = strtolower((string) ($row['mode'] ?? ($virtual ? 'ap-bridge' : 'station')));
        $ssid = (string) ($row['ssid'] ?? '');
        if ($ssid === '' || (!str_contains($mode, 'ap') && $mode !== 'bridge' && $mode !== 'wds-slave')) {
            continue;
        }
        $master = $virtual ? ($masters[$row['master-interface']] ?? []) : $row;
        $profile = $security[$row['security-profile'] ?? 'default'] ?? [];
        $open = strtolower((string) ($profile['mode'] ?? 'none')) === 'none';
        $band = wifi_band_of($master['band'] ?? null, $master['frequency'] ?? null);
        wifi_add_radio($wifi, $ssid, [
            'profile' => $row['security-profile'] ?? null,
            'security' => wifi_security_label($open ? '' : (string) ($profile['authentication-types'] ?? 'wpa2-psk')),
            'encryption' => $profile['unicast-ciphers'] ?? null,
            'vlan_tag' => strtolower((string) ($row['vlan-mode'] ?? '')) === 'use-tag' ? vlan_valid_tag($row['vlan-id'] ?? '') : null,
            'hidden' => wifi_truthy($row['hide-ssid'] ?? ''),
            'bands' => [$band],
        ], [
            'interface' => (string) ($row['name'] ?? ''),
            'bssid' => netdev_mac($row['mac-address'] ?? ''),
            'radio_mac' => $virtual ? '' : netdev_mac($row['mac-address'] ?? ''),
            'master' => (string) ($row['master-interface'] ?? ''),
            'band' => $band,
            'frequency' => is_numeric($master['frequency'] ?? null) ? (int) $master['frequency'] : null,
            'channel' => wifi_channel_of($master['frequency'] ?? null),
            'tx_power' => $master['tx-power'] ?? null,
            'status' => wifi_truthy($row['disabled'] ?? 'no') ? 'disabled' : 'enabled',
        ]);
        if ($wifi['controller'] === '') {
            $wifi['controller'] = 'MikroTik wireless';
        }
    }
}

/**
 * Sekcje konfiguracji MikroTika (ze zrzutu albo z REST) + dane "na żywo" → sieci, klienci, punkty dostępowe.
 * $live: ['interfaces' => wiersze /interface (flagi R/X), 'registrations' => [wiersze tablic rejestracji], 'remote_caps' => [wiersze remote-cap]]
 */
function wifi_from_mikrotik(array $sections, array $live = []): array
{
    $wifi = wifi_empty();
    wifi_mikrotik_profiled($sections, 'caps-man', 'caps-man interface', 'MikroTik CAPsMAN', $wifi);
    wifi_mikrotik_profiled($sections, 'interface wifi', 'interface wifi', 'MikroTik WiFi', $wifi);
    wifi_mikrotik_profiled($sections, 'interface wifiwave2', 'interface wifiwave2', 'MikroTik WiFi (wifiwave2)', $wifi);
    wifi_mikrotik_legacy($sections, $wifi);

    // Nadajnik wirtualny (kolejny SSID na tym samym radiu) pracuje na kanale swojego interfejsu nadrzędnego.
    $physical = [];
    foreach ($wifi['networks'] as $network) {
        foreach ($network['radios'] as $radio) {
            if ($radio['master'] === '') {
                $physical[$radio['interface']] = $radio;
            }
        }
    }
    foreach ($wifi['networks'] as &$network) {
        foreach ($network['radios'] as &$radio) {
            $master = $physical[$radio['master']] ?? null;
            if ($master !== null) {
                foreach (['band', 'frequency', 'channel', 'tx_power'] as $key) {
                    $radio[$key] = $master[$key];
                }
            }
        }
        unset($radio);
        $network['bands'] = array_filter(array_unique(array_merge(array_column($network['radios'], 'band'), $network['radios'] ? [] : array_values($network['bands']))));
    }
    unset($network);

    // Stan nadajników z listy interfejsów: R = działa, X = wyłączony.
    $state = [];
    foreach ($live['interfaces'] ?? [] as $row) {
        if (isset($row['name'])) {
            $state[$row['name']] = wifi_truthy($row['disabled'] ?? '') ? 'disabled' : (wifi_truthy($row['running'] ?? '') ? 'up' : 'down');
        }
    }
    $ssidOfInterface = [];
    foreach ($wifi['networks'] as $ssid => &$network) {
        foreach ($network['radios'] as &$radio) {
            if (isset($state[$radio['interface']])) {
                $radio['status'] = $state[$radio['interface']];
            }
            $ssidOfInterface[$radio['interface']] = $ssid;
        }
        unset($radio);
    }
    unset($network);

    foreach ($live['registrations'] ?? [] as $row) {
        $mac = netdev_mac($row['mac-address'] ?? '');
        if ($mac === '') {
            continue;
        }
        $interface = (string) ($row['interface'] ?? '');
        $signal = $row['rx-signal'] ?? ($row['signal'] ?? ($row['signal-strength'] ?? null));
        $wifi['clients'][] = [
            'ssid' => (string) ($row['ssid'] ?? ($ssidOfInterface[$interface] ?? '')),
            'interface' => $interface,
            'mac' => $mac,
            'signal' => $signal !== null && preg_match('/-?\d+/', (string) $signal, $m) ? (int) $m[0] : null,
            'tx_rate' => mb_substr((string) ($row['tx-rate'] ?? ''), 0, 60),
            'rx_rate' => mb_substr((string) ($row['rx-rate'] ?? ''), 0, 60),
            'uptime' => mb_substr((string) ($row['uptime'] ?? ''), 0, 60),
        ];
    }
    foreach ($live['remote_caps'] ?? [] as $row) {
        $name = (string) ($row['identity'] ?? ($row['name'] ?? ''));
        if ($name === '') {
            continue;
        }
        $wifi['aps'][] = [
            'name' => $name,
            'address' => preg_replace('/[\/,%].*$/', '', (string) ($row['address'] ?? '')),
            'model' => (string) ($row['board'] ?? ($row['board-name'] ?? '')),
            'version' => (string) ($row['version'] ?? ''),
            'base_mac' => netdev_mac($row['base-mac'] ?? ''),
            'state' => (string) ($row['state'] ?? ''),
            'radios' => is_numeric($row['radios'] ?? null) ? (int) $row['radios'] : null,
        ];
    }
    return $wifi;
}

/** Dane "na żywo" z wyników komend skanera MikroTika (lista interfejsów, tablice rejestracji, punkty dostępowe). */
function wifi_mikrotik_live(array $data): array
{
    return [
        'interfaces' => $data['interface'] ?? [],
        'registrations' => array_merge($data['capsman_reg'] ?? [], $data['wireless_reg'] ?? [], $data['wifi_reg'] ?? []),
        'remote_caps' => array_merge($data['capsman_remote'] ?? [], $data['wifi_remote'] ?? []),
    ];
}

/** Menu konfiguracji WiFi w REST MikroTika: [nazwa sekcji jak w zrzucie /export => ścieżka]. */
function wifi_mikrotik_rest_paths(): array
{
    $paths = ['interface wireless' => '/interface/wireless', 'interface wireless security-profiles' => '/interface/wireless/security-profiles'];
    foreach (['caps-man' => '/caps-man', 'interface wifi' => '/interface/wifi'] as $base => $path) {
        foreach (['channel', 'datapath', 'security', 'configuration'] as $part) {
            $paths[$base . ' ' . $part] = $path . '/' . $part;
        }
    }
    $paths['caps-man interface'] = '/caps-man/interface';
    $paths['interface wifi'] = '/interface/wifi';
    return $paths;
}

/** FortiGate przez API: sieci (vap), klienci i zarządzane punkty dostępowe. Null, gdy urządzenie nie ma kontrolera WiFi. */
function wifi_fortigate_api(array &$ctx, array $headers): ?array
{
    $get = function (string $path) use (&$ctx, $headers): ?array {
        try {
            $res = scan_http($ctx, 'GET', $path, $headers, null, ['allow_fail' => true]);
        } catch (Throwable $e) {
            return null;
        }
        return ($res['status'] < 400 && is_array($res['json'] ?? null)) ? scan_list($res['json']['results'] ?? []) : null;
    };
    $vaps = $get('/api/v2/cmdb/wireless-controller/vap');
    if ($vaps === null) {
        return null;
    }
    $vaps = array_map(fn ($vap) => is_array($vap) ? array_diff_key($vap, array_flip(['passphrase', 'sae-password', 'key', 'portal-message-overrides'])) : [], $vaps);
    return wifi_from_fortigate_rows($vaps, $get('/api/v2/monitor/wifi/client') ?? [], $get('/api/v2/monitor/wifi/managed_ap') ?? []);
}

/* ====================== FortiGate i Cisco ====================== */

/** FortiGate: wiersze wireless-controller/vap (API) + klienci i zarządzane punkty dostępowe z monitora. */
function wifi_from_fortigate_rows(array $vaps, array $clients = [], array $aps = []): array
{
    $wifi = wifi_empty('FortiGate (kontroler WiFi)');
    $ssidOfVap = [];
    foreach ($vaps as $vap) {
        $ssid = (string) ($vap['ssid'] ?? '');
        if ($ssid === '') {
            continue;
        }
        $ssidOfVap[(string) ($vap['name'] ?? '')] = $ssid;
        $security = strtolower((string) ($vap['security'] ?? ''));
        wifi_add_radio($wifi, $ssid, [
            'profile' => $vap['name'] ?? null,
            'security' => wifi_security_label(str_replace(['-only', 'captive-portal'], ['', 'open'], $security)),
            'encryption' => $vap['encrypt'] ?? null,
            'vlan_tag' => vlan_valid_tag((string) ($vap['vlanid'] ?? '')),
            'hidden' => strtolower((string) ($vap['broadcast-ssid'] ?? 'enable')) === 'disable',
            'bands' => [],
        ], null);
    }
    foreach ($clients as $row) {
        $mac = netdev_mac($row['mac'] ?? '');
        if ($mac === '') {
            continue;
        }
        $wifi['clients'][] = [
            'ssid' => (string) ($row['ssid'] ?? ($ssidOfVap[(string) ($row['vap_name'] ?? '')] ?? '')),
            'interface' => (string) ($row['wtp_name'] ?? ($row['wtp_id'] ?? '')),
            'mac' => $mac,
            'ip' => (string) ($row['ip'] ?? ''),
            'hostname' => (string) ($row['hostname'] ?? ($row['host'] ?? '')),
            'signal' => is_numeric($row['signal'] ?? null) ? (int) $row['signal'] : null,
            'tx_rate' => isset($row['data_rate_bps']) ? round((int) $row['data_rate_bps'] / 1000000) . ' Mb/s' : '',
            'rx_rate' => '',
            'uptime' => isset($row['association_time']) ? (string) $row['association_time'] : '',
        ];
    }
    foreach ($aps as $row) {
        $name = (string) ($row['name'] ?? ($row['wtp_id'] ?? ''));
        if ($name === '') {
            continue;
        }
        $wifi['aps'][] = [
            'name' => $name,
            'address' => (string) ($row['local_ipv4_addr'] ?? ($row['connecting_from'] ?? '')),
            'model' => (string) ($row['os_version'] ?? ($row['wtp_profile'] ?? '')),
            'version' => (string) ($row['os_version'] ?? ''),
            'base_mac' => netdev_mac($row['board_mac'] ?? ''),
            'state' => (string) ($row['status'] ?? ($row['connection_state'] ?? '')),
            'radios' => isset($row['radio']) && is_array($row['radio']) ? count($row['radio']) : null,
        ];
    }
    return $wifi;
}

/** FortiGate: blok "config wireless-controller vap" ze zrzutu konfiguracji. */
function wifi_from_fortigate_config(string $config): array
{
    $vaps = [];
    $inside = false;
    $current = null;
    foreach (explode("\n", str_replace("\r", '', $config)) as $line) {
        $line = trim($line);
        if (!$inside) {
            $inside = $line === 'config wireless-controller vap';
            continue;
        }
        if ($line === 'end' && $current === null) {
            break;
        }
        if (preg_match('/^edit "?([^"]+)"?$/', $line, $m)) {
            $current = ['name' => $m[1]];
        } elseif ($line === 'next' && $current !== null) {
            $vaps[] = $current;
            $current = null;
        } elseif ($current !== null && preg_match('/^set (\S+) (.*)$/', $line, $m) && !in_array($m[1], ['passphrase', 'sae-password', 'key', 'radius-mac-auth-usergroups'], true)) {
            $current[$m[1]] = trim($m[2], '"');
        }
    }
    return wifi_from_fortigate_rows($vaps);
}

/** Cisco IOS (autonomiczny AP / router z radiem): bloki "dot11 ssid NAZWA" i przypięcie do interfejsów Dot11Radio. */
function wifi_from_cisco_config(string $config): array
{
    $wifi = wifi_empty('Cisco IOS');
    $ssids = [];
    $radios = [];
    $ssid = null;
    $iface = null;
    foreach (explode("\n", str_replace("\r", '', $config)) as $line) {
        if (preg_match('/^dot11 ssid (.+)$/', $line, $m)) {
            $ssid = trim($m[1]);
            $ssids[$ssid] = ['auth' => '', 'vlan' => null, 'broadcast' => false];
            $iface = null;
            continue;
        }
        if (preg_match('/^interface (Dot11Radio\S+)/i', $line, $m)) {
            $iface = $m[1];
            $ssid = null;
            $radios[$iface] = ['ssids' => [], 'shutdown' => false, 'band' => preg_match('/Dot11Radio0?1/i', $iface) ? '5' : '2.4'];
            continue;
        }
        if ($line === '' || $line[0] !== ' ') {
            $ssid = null;
            $iface = null;
            continue;
        }
        $line = trim($line);
        if ($ssid !== null) {
            if (preg_match('/^vlan (\d+)/', $line, $m)) {
                $ssids[$ssid]['vlan'] = (int) $m[1];
            } elseif (preg_match('/^authentication key-management (.+)$/', $line, $m)) {
                // "wpa version 2" = tylko WPA2, "wpa version 1" = tylko WPA, samo "wpa" = oba.
                $ssids[$ssid]['auth'] .= preg_match('/wpa version (\d)/', $m[1], $v) ? ($v[1] === '2' ? ' wpa2' : ' wpa') : (str_contains($m[1], 'wpa') ? ' wpa wpa2' : ' ' . $m[1]);
            } elseif (preg_match('/^authentication (network-eap|open eap)/', $line)) {
                $ssids[$ssid]['auth'] .= ' eap';
            } elseif (str_starts_with($line, 'wpa-psk')) {
                $ssids[$ssid]['auth'] .= ' psk';
            } elseif (str_starts_with($line, 'guest-mode') || str_starts_with($line, 'mbssid guest-mode')) {
                $ssids[$ssid]['broadcast'] = true;
            }
        } elseif ($iface !== null) {
            if (preg_match('/^ssid (.+)$/', $line, $m)) {
                $radios[$iface]['ssids'][] = trim($m[1]);
            } elseif ($line === 'shutdown') {
                $radios[$iface]['shutdown'] = true;
            }
        }
    }
    foreach ($ssids as $name => $info) {
        $auth = trim($info['auth']);
        $network = ['security' => wifi_security_label((string) $auth), 'vlan_tag' => $info['vlan'], 'hidden' => !$info['broadcast'], 'bands' => []];
        $attached = false;
        foreach ($radios as $ifaceName => $radio) {
            if (in_array($name, $radio['ssids'], true)) {
                wifi_add_radio($wifi, $name, $network, ['interface' => $ifaceName, 'bssid' => '', 'radio_mac' => '', 'master' => '', 'band' => $radio['band'], 'frequency' => null, 'channel' => null, 'tx_power' => null, 'status' => $radio['shutdown'] ? 'disabled' : 'enabled']);
                $attached = true;
            }
        }
        if (!$attached) {
            wifi_add_radio($wifi, $name, $network, null);
        }
    }
    return $wifi;
}

/* ====================== Zapis wyniku skanu ====================== */

/**
 * Zapis sieci WiFi urządzenia. Sieć rozpoznawana po (urządzenie, SSID): skan uzupełnia dane techniczne,
 * nie rusza hasła ani notatek wpisanych ręcznie. Nadajniki, klienci i punkty dostępowe są zastępowane w całości.
 * $leases: [mac => ['ip' => ..., 'hostname' => ...]] - do opisania klientów.
 */
function wifi_import_scan(PDO $pdo, int $deviceId, array $wifi, array $leases = []): array
{
    $now = vlan_db_now($pdo);
    $summary = ['networks' => 0, 'radios' => 0, 'clients' => 0, 'aps' => 0];

    // Sieć IP po nazwie mostu / interfejsu, do którego wpięta jest sieć WiFi.
    $ifaceNetworks = [];
    $stmt = $pdo->prepare('SELECT name, network_id FROM network_device_interfaces WHERE network_device_id = ? AND network_id IS NOT NULL');
    $stmt->execute([$deviceId]);
    foreach ($stmt as $row) {
        $ifaceNetworks[$row['name']] = (int) $row['network_id'];
    }
    $vlanNetwork = $pdo->prepare('SELECT id FROM networks WHERE vlan_id = ? ORDER BY id LIMIT 1');

    $find = $pdo->prepare('SELECT id FROM wifi_networks WHERE network_device_id = ? AND ssid = ?');
    $insert = $pdo->prepare("INSERT INTO wifi_networks (network_device_id, ssid, profile_name, controller, band, security, encryption, vlan_id, network_id, bridge_name, hidden, enabled, radios_count, source, last_seen_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'scan', ?)");
    $update = $pdo->prepare('UPDATE wifi_networks SET profile_name = ?, controller = ?, band = COALESCE(?, band), security = COALESCE(?, security), encryption = COALESCE(?, encryption),
        vlan_id = COALESCE(?, vlan_id), network_id = COALESCE(?, network_id), bridge_name = COALESCE(?, bridge_name), hidden = ?, enabled = ?, radios_count = ?, last_seen_at = ? WHERE id = ?');

    $pdo->prepare('DELETE FROM wifi_radios WHERE network_device_id = ?')->execute([$deviceId]);
    $radioInsert = $pdo->prepare('INSERT INTO wifi_radios (wifi_network_id, network_device_id, interface_name, bssid, radio_mac, master_interface, band, frequency, channel, tx_power, status, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');

    $ids = [];
    foreach ($wifi['networks'] as $network) {
        $ssid = mb_substr((string) $network['ssid'], 0, 190);
        $vlanId = !empty($network['vlan_tag']) ? vlan_ensure($pdo, (int) $network['vlan_tag']) : null;
        $networkId = $ifaceNetworks[(string) ($network['bridge'] ?? '')] ?? null;
        if ($networkId === null && $vlanId) {
            $vlanNetwork->execute([$vlanId]);
            $networkId = $vlanNetwork->fetchColumn() ?: null;
        }
        $radios = $network['radios'] ?? [];
        // Włączona = ma przynajmniej jeden nadajnik, który nie jest wyłączony; sieć bez statycznych nadajników (provisioning) liczymy jako włączoną.
        $enabled = !$radios || count(array_filter($radios, fn ($r) => ($r['status'] ?? '') !== 'disabled')) > 0;
        $band = wifi_bands_join($network['bands'] ?? []);
        $values = [$network['profile'] ?? null, $wifi['controller'] ?: null, $band, $network['security'] ?? null, isset($network['encryption']) ? mb_substr((string) $network['encryption'], 0, 120) : null,
            $vlanId, $networkId, $network['bridge'] ?? null, !empty($network['hidden']) ? 1 : 0, $enabled ? 1 : 0, count($radios), $now];

        $find->execute([$deviceId, $ssid]);
        $id = (int) $find->fetchColumn();
        if ($id) {
            $update->execute(array_merge($values, [$id]));
        } else {
            $insert->execute(array_merge([$deviceId, $ssid], $values));
            $id = (int) $pdo->lastInsertId();
        }
        $ids[$ssid] = $id;
        $summary['networks']++;
        foreach ($radios as $radio) {
            $radioInsert->execute([$id, $deviceId, mb_substr((string) $radio['interface'], 0, 120), $radio['bssid'] ?: null, $radio['radio_mac'] ?: null, $radio['master'] ?: null,
                $radio['band'] ?: null, $radio['frequency'] ?: null, $radio['channel'] ?: null, isset($radio['tx_power']) ? mb_substr((string) $radio['tx_power'], 0, 20) : null, $radio['status'] ?: null, $now]);
            $summary['radios']++;
        }
    }

    // Sieci ze skanu, których nie ma już w konfiguracji: bez ręcznych danych - usuwane, z hasłem / notatką - zostają jako wyłączone.
    $stale = $pdo->prepare("SELECT id, ssid, password_secret, notes FROM wifi_networks WHERE network_device_id = ? AND source = 'scan'");
    $stale->execute([$deviceId]);
    foreach ($stale->fetchAll() as $row) {
        if (isset($ids[$row['ssid']])) {
            continue;
        }
        if (trim((string) $row['password_secret']) === '' && trim((string) $row['notes']) === '' && wifi_network_unlinked($pdo, (int) $row['id'])) {
            $pdo->prepare('DELETE FROM wifi_networks WHERE id = ?')->execute([(int) $row['id']]);
        } else {
            $pdo->prepare('UPDATE wifi_networks SET enabled = 0, radios_count = 0, clients_count = 0 WHERE id = ?')->execute([(int) $row['id']]);
        }
    }

    // Klienci
    $pdo->prepare('DELETE FROM wifi_clients WHERE network_device_id = ?')->execute([$deviceId]);
    $clientInsert = $pdo->prepare('INSERT INTO wifi_clients (wifi_network_id, network_device_id, interface_name, mac_address, ip_address, hostname, signal_dbm, tx_rate, rx_rate, uptime, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $perNetwork = [];
    foreach (array_slice($wifi['clients'] ?? [], 0, 5000) as $client) {
        $lease = $leases[$client['mac']] ?? [];
        $networkId = $ids[$client['ssid'] ?? ''] ?? null;
        $clientInsert->execute([$networkId, $deviceId, $client['interface'] ?: null, $client['mac'], ($client['ip'] ?? '') ?: ($lease['ip'] ?? null), mb_substr((string) (($client['hostname'] ?? '') ?: ($lease['hostname'] ?? '')), 0, 190) ?: null,
            $client['signal'] ?? null, $client['tx_rate'] ?: null, $client['rx_rate'] ?: null, $client['uptime'] ?: null, $now]);
        if ($networkId) {
            $perNetwork[$networkId] = ($perNetwork[$networkId] ?? 0) + 1;
        }
        $summary['clients']++;
    }
    $pdo->prepare('UPDATE wifi_networks SET clients_count = 0 WHERE network_device_id = ?')->execute([$deviceId]);
    $count = $pdo->prepare('UPDATE wifi_networks SET clients_count = ? WHERE id = ?');
    foreach ($perNetwork as $networkId => $n) {
        $count->execute([$n, $networkId]);
    }

    // Punkty dostępowe zarządzane przez kontroler
    $pdo->prepare('DELETE FROM wifi_access_points WHERE network_device_id = ?')->execute([$deviceId]);
    $apInsert = $pdo->prepare('INSERT INTO wifi_access_points (network_device_id, name, address, model, version, base_mac, state, radios, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
    foreach (array_slice($wifi['aps'] ?? [], 0, 2000) as $ap) {
        $apInsert->execute([$deviceId, mb_substr((string) $ap['name'], 0, 190), $ap['address'] ?: null, mb_substr((string) $ap['model'], 0, 120) ?: null, mb_substr((string) $ap['version'], 0, 80) ?: null, $ap['base_mac'] ?: null, mb_substr((string) $ap['state'], 0, 60) ?: null, $ap['radios'], $now]);
        $summary['aps']++;
    }
    return $summary;
}

/** Czy sieć nie ma niczego dopiętego ręcznie (tagi, projekty, osoby, własna nazwa) - wtedy skan może ją usunąć. */
function wifi_network_unlinked(PDO $pdo, int $id): bool
{
    foreach (['entity_tags', 'project_links', 'contact_links', 'entity_aliases'] as $table) {
        try {
            $stmt = $pdo->prepare("SELECT 1 FROM {$table} WHERE entity_type = 'wifi_networks' AND entity_id = ? LIMIT 1");
            $stmt->execute([$id]);
            if ($stmt->fetchColumn()) {
                return false;
            }
        } catch (Throwable $e) {
            // tabela bez takiego powiązania
        }
    }
    return true;
}

/** Sprzątanie po usunięciu sieci albo urządzenia. */
function wifi_delete_for_device(PDO $pdo, int $deviceId): void
{
    foreach (['wifi_clients', 'wifi_radios', 'wifi_access_points', 'wifi_networks'] as $table) {
        $pdo->prepare("DELETE FROM {$table} WHERE network_device_id = ?")->execute([$deviceId]);
    }
}

function wifi_delete_network(PDO $pdo, int $id): void
{
    $pdo->prepare('DELETE FROM wifi_radios WHERE wifi_network_id = ?')->execute([$id]);
    $pdo->prepare('UPDATE wifi_clients SET wifi_network_id = NULL WHERE wifi_network_id = ?')->execute([$id]);
}

/* ====================== Widoki ====================== */

function wifi_status_badge(array $network): string
{
    if (empty($network['enabled'])) {
        return '<span class="badge badge-secondary"><i class="fas fa-power-off mr-1"></i>' . te('wyłączona') . '</span>';
    }
    return '<span class="badge badge-success"><i class="fas fa-wifi mr-1"></i>' . te('włączona') . '</span>';
}

function wifi_radio_status(?string $status): string
{
    return match ((string) $status) {
        'up' => '<span class="badge badge-success"><i class="fas fa-broadcast-tower mr-1"></i>' . te('nadaje') . '</span>',
        'down' => '<span class="badge badge-warning"><i class="fas fa-pause mr-1"></i>' . te('nieaktywny') . '</span>',
        'disabled' => '<span class="badge badge-secondary"><i class="fas fa-power-off mr-1"></i>' . te('wyłączony') . '</span>',
        'enabled' => '<span class="badge badge-light border"><i class="fas fa-check mr-1"></i>' . te('włączony w konfiguracji') . '</span>',
        default => '<span class="text-muted">–</span>',
    };
}

function wifi_signal_label(mixed $dbm): string
{
    if (!is_numeric($dbm)) {
        return '';
    }
    $dbm = (int) $dbm;
    $word = $dbm >= -60 ? t('bardzo dobry') : ($dbm >= -70 ? t('dobry') : ($dbm >= -80 ? t('słaby') : t('bardzo słaby')));
    return $dbm . ' dBm <span class="text-muted small">(' . $word . ')</span>';
}

/** Nazwa mostu / interfejsu jako link do tego interfejsu na urządzeniu (jeśli jest w ewidencji). */
function wifi_bridge_link(int $deviceId, ?string $name): string
{
    $name = (string) $name;
    if ($name === '') {
        return '';
    }
    static $cache = [];
    if (!isset($cache[$deviceId])) {
        $stmt = db()->prepare('SELECT name, id FROM network_device_interfaces WHERE network_device_id = ?');
        $stmt->execute([$deviceId]);
        $cache[$deviceId] = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
    }
    $id = $cache[$deviceId][$name] ?? null;
    return $id ? '<a href="' . e(entity_url('network_device_interfaces', (int) $id)) . '"><code>' . e($name) . '</code></a>' : '<code>' . e($name) . '</code>';
}

function wifi_networks_for_device(int $deviceId): array
{
    $stmt = db()->prepare('SELECT * FROM wifi_networks WHERE network_device_id = ? ORDER BY enabled DESC, ssid');
    $stmt->execute([$deviceId]);
    return $stmt->fetchAll();
}

function wifi_password_cell(array $network): string
{
    if (trim((string) $network['password_secret']) === '') {
        return '<span class="text-muted small">' . te('nie zapisano') . '</span>';
    }
    return secret_mask(true, 'index.php?page=secret&kind=account&table=wifi_networks&id=' . (int) $network['id'], user_can_row('secrets', 'wifi_networks', $network));
}

function wifi_radios_table(array $radios, bool $withSsid, array $ssidById = []): string
{
    if (!$radios) {
        return '<p class="text-muted mb-0">' . te('Brak statycznych nadajników – sieć rozgłaszają punkty dostępowe przypinane przez kontroler dynamicznie albo dodano ją ręcznie.') . '</p>';
    }
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover text-nowrap mb-0 sysmon-data-table" data-view="wifi-radios<?= $withSsid ? '-device' : '' ?>" data-title="<?= te('Nadajniki WiFi') ?>">
            <thead><tr><th><?= te('Interfejs') ?></th><?= $withSsid ? '<th>' . te('Sieć (SSID)') . '</th>' : '' ?><th><?= te('Pasmo') ?></th><th><?= te('Kanał') ?></th><th><?= te('Częstotliwość') ?></th><th>BSSID</th><th><?= te('Radio / nadrzędny') ?></th><th><?= te('Moc') ?></th><th><?= te('Stan') ?></th></tr></thead>
            <tbody>
            <?php foreach ($radios as $radio): ?>
                <tr>
                    <td><code><?= e((string) $radio['interface_name']) ?></code></td>
                    <?php if ($withSsid): ?><td><?= isset($ssidById[$radio['wifi_network_id']]) ? '<a href="' . e(entity_url('wifi_networks', (int) $radio['wifi_network_id'])) . '">' . e($ssidById[$radio['wifi_network_id']]) . '</a>' : '' ?></td><?php endif; ?>
                    <td><?= e(wifi_band_label($radio['band'])) ?></td>
                    <td><?= $radio['channel'] ? (int) $radio['channel'] : '' ?></td>
                    <td><?= $radio['frequency'] ? (int) $radio['frequency'] . ' MHz' : '' ?></td>
                    <td><?= $radio['bssid'] ? '<code>' . e((string) $radio['bssid']) . '</code>' : '' ?></td>
                    <td><?= $radio['master_interface'] ? tf(th('wirtualny na <code>{master_interface}</code>'), ['master_interface' => e((string) $radio['master_interface'])]) : ($radio['radio_mac'] ? '<code>' . e((string) $radio['radio_mac']) . '</code>' : '') ?></td>
                    <td><?= e((string) $radio['tx_power']) ?></td>
                    <td><?= wifi_radio_status($radio['status']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

function wifi_clients_table(array $clients, bool $withSsid, array $ssidById = []): string
{
    if (!$clients) {
        return '<p class="text-muted mb-0">' . te('Brak podłączonych klientów w ostatnim skanie.') . '</p>';
    }
    $known = netdev_known_endpoints();
    $netOf = fn (int $deviceId) => (string) (array_slice(host_net_of_device($deviceId), -1)[0] ?? '');
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover text-nowrap mb-0 sysmon-data-table" data-view="wifi-clients<?= $withSsid ? '-device' : '' ?>" data-title="<?= te('Klienci WiFi') ?>">
            <thead><tr><th><?= te('Urządzenie') ?></th><th>MAC</th><th><?= te('Adres IP') ?></th><?= $withSsid ? '<th>' . te('Sieć (SSID)') . '</th>' : '' ?><th><?= te('Nadajnik') ?></th><th><?= te('Sygnał') ?></th><th><?= te('Prędkość (tx / rx)') ?></th><th><?= te('Połączony od') ?></th></tr></thead>
            <tbody>
            <?php foreach ($clients as $client): ?>
                <?php $element = $known['mac'][netdev_mac($client['mac_address'])] ?? ($client['ip_address'] ? host_net_element_for_ip((string) $client['ip_address'], $netOf((int) $client['network_device_id'])) : null); ?>
                <tr>
                    <td><?= $element ? entity_link($element['type'], (int) $element['id'], $element['label']) : ($client['hostname'] ? e((string) $client['hostname']) : '<span class="text-muted">' . te('nieznane') . '</span>') ?></td>
                    <td><code><?= e((string) $client['mac_address']) ?></code></td>
                    <td><?= $client['ip_address'] ? ip_link((string) $client['ip_address'], false) : '' ?></td>
                    <?php if ($withSsid): ?><td><?= isset($ssidById[$client['wifi_network_id']]) ? '<a href="' . e(entity_url('wifi_networks', (int) $client['wifi_network_id'])) . '">' . e($ssidById[$client['wifi_network_id']]) . '</a>' : '' ?></td><?php endif; ?>
                    <td><?= $client['interface_name'] ? '<code>' . e((string) $client['interface_name']) . '</code>' : '' ?></td>
                    <td><?= wifi_signal_label($client['signal_dbm']) ?></td>
                    <td><?= e(trim((string) $client['tx_rate'] . ($client['rx_rate'] ? ' / ' . $client['rx_rate'] : ''))) ?></td>
                    <td><?= e((string) $client['uptime']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Zakładka "WiFi" w szczegółach urządzenia sieciowego. */
function render_wifi_device_tab(int $deviceId): string
{
    $pdo = db();
    $networks = wifi_networks_for_device($deviceId);
    $canEdit = user_can('edit', 'network_devices', $deviceId);
    $addUrl = 'index.php?page=entity&type=wifi_networks&action=new&network_device_id=' . $deviceId;
    if (!$networks) {
        return $canEdit
            ? '<div class="text-muted">' . te('Brak sieci WiFi przy tym urządzeniu. Skan dopisze je sam, jeśli urządzenie ma radio albo jest kontrolerem punktów dostępowych.') . ' <a class="btn btn-sm btn-primary ml-2" href="' . e($addUrl) . '"><i class="fas fa-plus mr-1"></i>' . te('Dodaj sieć WiFi') . '</a></div>'
            : '';
    }
    $ssidById = array_column($networks, 'ssid', 'id');
    $fetch = function (string $sql) use ($pdo, $deviceId): array {
        $stmt = $pdo->prepare($sql);
        $stmt->execute([$deviceId]);
        return $stmt->fetchAll();
    };
    $radios = $fetch('SELECT * FROM wifi_radios WHERE network_device_id = ? ORDER BY interface_name');
    $clients = $fetch('SELECT * FROM wifi_clients WHERE network_device_id = ? ORDER BY signal_dbm DESC, mac_address');
    $aps = $fetch('SELECT * FROM wifi_access_points WHERE network_device_id = ? ORDER BY name');
    $controller = implode(', ', array_unique(array_filter(array_column($networks, 'controller'))));
    $lastSeen = max(array_map(fn ($n) => (string) $n['last_seen_at'], $networks));

    ob_start();
    ?>
    <div class="d-flex flex-wrap align-items-center mb-2">
        <span class="text-muted small">
            <?= $controller !== '' ? tf(th('Źródło: <strong>{controller}</strong>'), ['controller' => e($controller)]) . ' · ' : '' ?><?= te('sieci:') ?> <strong><?= count($networks) ?></strong> · <?= te('nadajniki:') ?> <strong><?= count($radios) ?></strong> · <?= te('klienci:') ?> <strong><?= count($clients) ?></strong><?= $lastSeen !== '' ? ' · ' . te('odczyt z') . ' ' . e(substr($lastSeen, 0, 16)) : '' ?>
        </span>
        <?php if ($canEdit): ?><a class="btn btn-sm btn-primary ml-auto" href="<?= e($addUrl) ?>"><i class="fas fa-plus mr-1"></i><?= te('Dodaj sieć WiFi') ?></a><?php endif; ?>
    </div>
    <div class="table-responsive mb-3">
        <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="wifi-networks-device" data-title="<?= te('Sieci WiFi urządzenia') ?>">
            <thead><tr><th><?= te('Sieć (SSID)') ?></th><th><?= te('Stan') ?></th><th><?= te('Pasmo') ?></th><th><?= te('Zabezpieczenia') ?></th><th>VLAN</th><th><?= te('Sieć IP / most') ?></th><th><?= te('Nadajniki') ?></th><th><?= te('Klienci') ?></th><th><?= te('Hasło') ?></th><th><?= te('Źródło') ?></th></tr></thead>
            <tbody>
            <?php foreach ($networks as $network): ?>
                <tr>
                    <td><a href="<?= e(entity_url('wifi_networks', (int) $network['id'])) ?>"><i class="fas fa-wifi text-muted mr-1"></i><strong><?= e((string) $network['ssid']) ?></strong></a><?= !empty($network['hidden']) ? ' <span class="badge badge-light border" title="' . te('Sieć nie rozgłasza nazwy') . '">' . te('ukryta') . '</span>' : '' ?></td>
                    <td><?= wifi_status_badge($network) ?></td>
                    <td><?= e(wifi_band_label($network['band'])) ?></td>
                    <td><?= e(td((string) $network['security'])) ?></td>
                    <td><?= $network['vlan_id'] ? entity_link('vlans', (int) $network['vlan_id']) : '<span class="text-muted small">' . te('bez znacznika') . '</span>' ?></td>
                    <td><?= $network['network_id'] ? entity_link('networks', (int) $network['network_id']) . ' ' : '' ?><?= wifi_bridge_link((int) $network['network_device_id'], $network['bridge_name']) ?></td>
                    <td><?= (int) $network['radios_count'] ?></td>
                    <td><?= (int) $network['clients_count'] ?></td>
                    <td data-export="<?= trim((string) $network['password_secret']) !== '' ? te('zapisane') : '' ?>"><?= wifi_password_cell($network) ?></td>
                    <td><?= $network['source'] === 'scan' ? '<span class="text-muted small">' . te('skan') . '</span>' : '<span class="text-muted small">' . te('ręcznie') . '</span>' ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <h6 class="text-muted"><?= te('Nadajniki (interfejsy radiowe)') ?></h6>
    <div class="mb-3"><?= wifi_radios_table($radios, true, $ssidById) ?></div>
    <?php if ($aps): ?>
        <h6 class="text-muted"><?= te('Punkty dostępowe zarządzane przez kontroler') ?></h6>
        <div class="table-responsive mb-3">
            <table class="table table-sm table-hover text-nowrap mb-0">
                <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Adres') ?></th><th><?= te('Model') ?></th><th><?= te('Wersja') ?></th><th>MAC</th><th><?= te('Stan') ?></th><th><?= te('Radia') ?></th></tr></thead>
                <tbody>
                <?php foreach ($aps as $ap): ?>
                    <tr><td><?= e((string) $ap['name']) ?></td><td><?= $ap['address'] ? ip_link((string) $ap['address'], false) : '' ?></td><td><?= e((string) $ap['model']) ?></td><td><?= e((string) $ap['version']) ?></td><td><?= $ap['base_mac'] ? '<code>' . e((string) $ap['base_mac']) . '</code>' : '' ?></td><td><?= e((string) $ap['state']) ?></td><td><?= $ap['radios'] !== null ? (int) $ap['radios'] : '' ?></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
    <h6 class="text-muted"><?= te('Podłączeni klienci') ?></h6>
    <?= wifi_clients_table($clients, true, $ssidById) ?>
    <?php
    return (string) ob_get_clean();
}

/** Zakładka przeglądowa w szczegółach jednej sieci WiFi. */
function render_wifi_network_detail(int $id): string
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM wifi_networks WHERE id = ?');
    $stmt->execute([$id]);
    $network = $stmt->fetch();
    if (!$network) {
        return '';
    }
    $fetch = function (string $sql) use ($pdo, $id): array {
        $stmt = $pdo->prepare($sql);
        $stmt->execute([$id]);
        return $stmt->fetchAll();
    };
    $radios = $fetch('SELECT * FROM wifi_radios WHERE wifi_network_id = ? ORDER BY interface_name');
    $clients = $fetch('SELECT * FROM wifi_clients WHERE wifi_network_id = ? ORDER BY signal_dbm DESC, mac_address');
    $channels = array_unique(array_filter(array_map(fn ($r) => $r['channel'] ? (int) $r['channel'] : null, $radios)));
    sort($channels);

    ob_start();
    ?>
    <div class="row">
        <div class="col-lg-5">
            <?= render_facts([
                t('Nazwa sieci (SSID)') => '<strong>' . e((string) $network['ssid']) . '</strong>' . (!empty($network['hidden']) ? ' <span class="badge badge-light border">' . te('ukryta') . '</span>' : ''),
                t('Stan') => wifi_status_badge($network),
                t('Urządzenie') => entity_link('network_devices', (int) $network['network_device_id'], null, 'tab-nd-wifi'),
                t('Sterownik / kontroler') => e((string) $network['controller']),
                t('Profil konfiguracji') => $network['profile_name'] ? '<code>' . e((string) $network['profile_name']) . '</code>' : '',
                t('Pasmo') => e(wifi_band_label($network['band'])),
                t('Kanały') => $channels ? e(implode(', ', $channels)) : '',
                t('Zabezpieczenia') => e(trim(td((string) $network['security']) . ($network['encryption'] ? ' · ' . $network['encryption'] : ''))),
                t('Hasło sieci') => wifi_password_cell($network),
                'VLAN' => $network['vlan_id'] ? entity_link('vlans', (int) $network['vlan_id']) : '<span class="text-muted">' . te('bez znacznika (ruch trafia do mostu bez tagu)') . '</span>',
                t('Sieć IP') => $network['network_id'] ? entity_link('networks', (int) $network['network_id']) : '',
                t('Most / interfejs') => wifi_bridge_link((int) $network['network_device_id'], $network['bridge_name']),
                t('Źródło') => $network['source'] === 'scan' ? t('skan urządzenia') . ($network['last_seen_at'] ? ' · ' . t('ostatnio') . ' ' . e(substr((string) $network['last_seen_at'], 0, 16)) : '') : t('dodana ręcznie'),
            ]) ?>
        </div>
        <div class="col-lg-7">
            <h6 class="text-muted"><?= te('Nadajniki') ?> (<?= count($radios) ?>)</h6>
            <div class="mb-3"><?= wifi_radios_table($radios, false) ?></div>
            <h6 class="text-muted"><?= te('Podłączeni klienci') ?> (<?= count($clients) ?>)</h6>
            <?= wifi_clients_table($clients, false) ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Sieci WiFi wpięte w VLAN albo sieć IP (do zakładek tych elementów). */
function render_wifi_for(string $column, int $id): string
{
    if (!in_array($column, ['vlan_id', 'network_id'], true)) {
        return '';
    }
    $stmt = db()->prepare("SELECT w.*, d.name AS device_name FROM wifi_networks w JOIN network_devices d ON d.id = w.network_device_id WHERE w.{$column} = ? ORDER BY w.ssid");
    $stmt->execute([$id]);
    $rows = array_values(array_filter($stmt->fetchAll(), fn ($row) => user_can_row('view', 'wifi_networks', $row)));
    if (!$rows) {
        return '';
    }
    $html = '<div class="card card-outline card-secondary"><div class="card-header"><h3 class="card-title"><i class="fas fa-wifi mr-1"></i>' . te('Sieci WiFi') . ' (' . count($rows) . ')</h3></div><div class="card-body p-0"><table class="table table-sm table-hover mb-0"><thead><tr><th>SSID</th><th>' . te('Urządzenie') . '</th><th>' . te('Pasmo') . '</th><th>' . te('Zabezpieczenia') . '</th><th>' . te('Stan') . '</th></tr></thead><tbody>';
    foreach ($rows as $row) {
        $html .= '<tr><td><a href="' . e(entity_url('wifi_networks', (int) $row['id'])) . '"><i class="fas fa-wifi text-muted mr-1"></i>' . e((string) $row['ssid']) . '</a></td><td>' . entity_link('network_devices', (int) $row['network_device_id'], null, 'tab-nd-wifi') . '</td><td>' . e(wifi_band_label($row['band'])) . '</td><td>' . e(td((string) $row['security'])) . '</td><td>' . wifi_status_badge($row) . '</td></tr>';
    }
    return $html . '</tbody></table></div></div>';
}
