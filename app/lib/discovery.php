<?php

/**
 * Skan otoczenia: urządzenie z zaznaczonym "użyj do skanowania otoczenia" sprawdza hosty widziane w sieci
 * (ping z urządzenia, porty), zgaduje system (TTL + porty) i zapisuje wykryte hosty oraz porty "widziane z".
 *
 * Kontrakt z resztą aplikacji:
 *  - migrate_discovery(PDO $pdo): void
 *  - strona: app/pages/discovery.php (index.php?page=discovery) - lista wykrytych hostów, potwierdzanie, tworzenie elementów
 *  - render_discovered_ports_panel(string $type, int $id): string - porty elementu z informacją, skąd są widoczne
 *  - discovery_run_for_target(array &$ctx): ?array - wołane po udanym skanie (scan_run_target)
 *
 * Zasady ostrożności (skan dotyka prawdziwej sieci):
 *  - sprawdzamy wyłącznie hosty, które urządzenie samo już widzi (ARP, DHCP, tablica MAC, sąsiedzi) - żadnych
 *    przeglądów całych podsieci, żadnych adresów publicznych, bez UDP;
 *  - ping: 2 pakiety na hosta na skan, limit hostów i budżet czasu;
 *  - porty: krótka lista typowych portów TCP z kontenera portalu, dany adres najwyżej raz na 12 godzin.
 */

const DISCOVERY_MAX_HOSTS = 150;
const DISCOVERY_PING_BUDGET_SECONDS = 60;
const DISCOVERY_PORT_HOSTS_PER_RUN = 40;
const DISCOVERY_PORT_INTERVAL_HOURS = 12;
const DISCOVERY_PORTAL_LABEL = 'portal SIEMDB';

function discovery_tcp_ports(): array
{
    return [
        21 => 'ftp', 22 => 'ssh', 23 => 'telnet', 25 => 'smtp', 53 => 'dns', 80 => 'http', 110 => 'pop3', 135 => 'msrpc', 139 => 'netbios-ssn',
        143 => 'imap', 443 => 'https', 445 => 'smb', 465 => 'smtps', 515 => 'lpd', 554 => 'rtsp', 587 => 'submission', 631 => 'ipp', 902 => 'vmware-auth',
        993 => 'imaps', 995 => 'pop3s', 1433 => 'mssql', 1521 => 'oracle', 1883 => 'mqtt', 3306 => 'mysql', 3389 => 'rdp', 5000 => 'upnp/dsm', 5432 => 'postgresql',
        5900 => 'vnc', 5985 => 'winrm', 8006 => 'proxmox', 8080 => 'http-alt', 8291 => 'winbox', 8443 => 'https-alt', 8728 => 'routeros-api', 9100 => 'jetdirect', 10000 => 'webmin',
    ];
}

function discovery_kinds(): array
{
    return [
        '' => '- ' . t('nie wiem') . ' -', 'linux' => 'Linux / Unix', 'windows' => 'Windows', 'router' => t('Router'), 'switch' => t('Switch'), 'firewall' => t('Firewall'), 'access_point' => 'Access point',
        'hypervisor' => t('Wirtualizator'), 'vm' => t('Maszyna wirtualna'), 'printer' => t('Drukarka'), 'camera' => t('Kamera / rejestrator'), 'nas' => t('NAS / macierz'),
        'iot' => t('IoT / automatyka'), 'phone' => t('Telefon / tablet'), 'tv' => 'TV / multimedia', 'other' => t('Inne'),
    ];
}

/* ====================== Schemat ====================== */

function migrate_discovery(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

    $pdo->exec("CREATE TABLE IF NOT EXISTS discovered_hosts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        ip VARCHAR(45) NOT NULL,
        mac VARCHAR(20) NULL,
        hostname VARCHAR(190) NULL,
        hostname_source VARCHAR(60) NULL,
        description VARCHAR(255) NULL,
        vendor VARCHAR(80) NULL,
        os_guess VARCHAR(120) NULL,
        device_kind VARCHAR(40) NULL,
        os_confidence ENUM('guess', 'confirmed') NOT NULL DEFAULT 'guess',
        guess_reason VARCHAR(255) NULL,
        ttl INT NULL,
        last_ping_ok TINYINT(1) NULL,
        last_ping_at DATETIME NULL,
        ports_probed_at DATETIME NULL,
        entity_type VARCHAR(40) NULL,
        entity_id INT NULL,
        status ENUM('new', 'known', 'ignored') NOT NULL DEFAULT 'new',
        confirmed_by INT NULL,
        confirmed_at DATETIME NULL,
        notes TEXT NULL,
        first_source VARCHAR(190) NULL,
        first_seen_at DATETIME NULL,
        last_seen_at DATETIME NULL,
        UNIQUE KEY uq_discovered_hosts_ip (ip),
        INDEX idx_discovered_hosts_mac (mac),
        INDEX idx_discovered_hosts_entity (entity_type, entity_id),
        INDEX idx_discovered_hosts_status (status)
    ) {$charset}");

    // Ostatnia obserwacja hosta z każdego punktu widzenia (urządzenie skanujące albo portal).
    $pdo->exec("CREATE TABLE IF NOT EXISTS discovered_host_observations (
        id INT AUTO_INCREMENT PRIMARY KEY,
        discovered_host_id INT NOT NULL,
        scan_target_id INT NULL,
        source_label VARCHAR(190) NOT NULL,
        ping_ok TINYINT(1) NULL,
        ttl INT NULL,
        rtt_ms DECIMAL(9,2) NULL,
        seen_via VARCHAR(120) NULL,
        checked_at DATETIME NULL,
        UNIQUE KEY uq_host_observation (discovered_host_id, source_label),
        INDEX idx_host_observation_target (scan_target_id)
    ) {$charset}");

    static $checked = false;
    if ($checked) {
        return;
    }
    $checked = true;
    $columns = [];
    foreach ($pdo->query("SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('scan_targets', 'discovered_ports')") as $row) {
        $columns[$row['TABLE_NAME']][$row['COLUMN_NAME']] = $row['COLUMN_TYPE'];
    }
    $add = [
        'scan_targets' => [
            'discover_enabled' => "ALTER TABLE scan_targets ADD COLUMN discover_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER enabled",
            'discover_last_at' => "ALTER TABLE scan_targets ADD COLUMN discover_last_at DATETIME NULL AFTER discover_enabled",
            'discover_summary' => "ALTER TABLE scan_targets ADD COLUMN discover_summary VARCHAR(255) NULL AFTER discover_last_at",
        ],
        'discovered_ports' => [
            'seen_from' => "ALTER TABLE discovered_ports ADD COLUMN seen_from VARCHAR(190) NULL AFTER source",
            'scan_target_id' => "ALTER TABLE discovered_ports ADD COLUMN scan_target_id INT NULL AFTER seen_from",
            'state' => "ALTER TABLE discovered_ports ADD COLUMN state VARCHAR(20) NOT NULL DEFAULT 'open' AFTER scan_target_id",
            'discovered_host_id' => "ALTER TABLE discovered_ports ADD COLUMN discovered_host_id INT NULL AFTER state",
            'banner' => "ALTER TABLE discovered_ports ADD COLUMN banner VARCHAR(255) NULL AFTER discovered_host_id",
            // Proces przy porcie nasłuchującym (agent): nazwa, właściciel, jednostka systemd, program i polecenie.
            'process_name' => "ALTER TABLE discovered_ports ADD COLUMN process_name VARCHAR(120) NULL AFTER banner",
            'process_user' => "ALTER TABLE discovered_ports ADD COLUMN process_user VARCHAR(64) NULL AFTER process_name",
            'process_unit' => "ALTER TABLE discovered_ports ADD COLUMN process_unit VARCHAR(120) NULL AFTER process_user",
            'process_path' => "ALTER TABLE discovered_ports ADD COLUMN process_path VARCHAR(255) NULL AFTER process_unit",
            'process_cmd' => "ALTER TABLE discovered_ports ADD COLUMN process_cmd VARCHAR(255) NULL AFTER process_path",
        ],
    ];
    foreach ($add as $table => $defs) {
        if (!isset($columns[$table])) {
            continue;
        }
        foreach ($defs as $column => $sql) {
            if (!isset($columns[$table][$column])) {
                try {
                    $pdo->exec($sql);
                } catch (Throwable $e) {
                    // równoległe żądanie dodało kolumnę
                }
            }
        }
    }
    if (isset($columns['discovered_ports']['source']) && !str_contains($columns['discovered_ports']['source'], "'scan'")) {
        try {
            $pdo->exec("ALTER TABLE discovered_ports MODIFY source ENUM('manual', 'agent', 'scan') NOT NULL DEFAULT 'manual'");
            $pdo->exec("ALTER TABLE discovered_ports ADD INDEX idx_discovered_ports_ip (ip_address, protocol, port)");
        } catch (Throwable $e) {
            // już zmienione
        }
    }
}

/* ====================== Pomocnicze ====================== */

/**
 * Adres IPv4, który wolno skanować w sieci wewnętrznej: każdy zwykły adres hosta, także publiczny
 * (sieci wewnętrzne bywają adresowane publicznymi pulami). Odpada tylko 0.0.0.0/8, loopback 127/8,
 * link-local 169.254/16 i multicast / zarezerwowane 224.0.0.0 i wyżej.
 */
function discovery_private_ipv4(string $ip): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return false;
    }
    $long = ip2long($ip);
    $in = fn (string $net, int $bits) => ($long & (~((1 << (32 - $bits)) - 1) & 0xFFFFFFFF)) === (ip2long($net) & 0xFFFFFFFF);
    return !($in('0.0.0.0', 8) || $in('127.0.0.0', 8) || $in('169.254.0.0', 16) || $in('224.0.0.0', 3));
}

/** Adres nadaje się do sprawdzania: zwykły adres IPv4 hosta, nie rozgłoszeniowy / sieciowy. */
function discovery_scannable_ip(string $ip): bool
{
    if (!discovery_private_ipv4($ip)) {
        return false;
    }
    $last = (int) substr($ip, strrpos($ip, '.') + 1);
    return $last !== 0 && $last !== 255;
}

/** Krótka lista prefiksów MAC (OUI) → producent i podpowiedź rodzaju. Tylko wskazówka do zgadywania. */
function discovery_mac_vendor(string $mac): array
{
    static $oui = [
        '00:0c:29' => ['VMware', 'vm'], '00:50:56' => ['VMware', 'vm'], '00:05:69' => ['VMware', 'vm'], '00:1c:14' => ['VMware', 'vm'],
        '52:54:00' => ['QEMU/KVM', 'vm'], 'bc:24:11' => ['Proxmox', 'vm'], '00:15:5d' => ['Hyper-V', 'vm'], '08:00:27' => ['VirtualBox', 'vm'],
        '48:8f:5a' => ['MikroTik', 'router'], '4c:5e:0c' => ['MikroTik', 'router'], '64:d1:54' => ['MikroTik', 'router'], '6c:3b:6b' => ['MikroTik', 'router'],
        'b8:69:f4' => ['MikroTik', 'router'], 'cc:2d:e0' => ['MikroTik', 'router'], 'dc:2c:6e' => ['MikroTik', 'router'], 'e4:8d:8c' => ['MikroTik', 'router'],
        '74:4d:28' => ['MikroTik', 'router'], '2c:c8:1b' => ['MikroTik', 'router'], '18:fd:74' => ['MikroTik', 'router'], '08:55:31' => ['MikroTik', 'router'],
        'b8:27:eb' => ['Raspberry Pi', 'linux'], 'dc:a6:32' => ['Raspberry Pi', 'linux'], 'e4:5f:01' => ['Raspberry Pi', 'linux'], 'd8:3a:dd' => ['Raspberry Pi', 'linux'],
        '00:11:32' => ['Synology', 'nas'], '90:09:d0' => ['Synology', 'nas'], '24:5e:be' => ['QNAP', 'nas'], '00:08:9b' => ['QNAP', 'nas'],
        '24:a4:3c' => ['Ubiquiti', 'access_point'], '78:8a:20' => ['Ubiquiti', 'access_point'], 'fc:ec:da' => ['Ubiquiti', 'access_point'], '74:83:c2' => ['Ubiquiti', 'access_point'],
        '00:09:0f' => ['Fortinet', 'firewall'], '90:6c:ac' => ['Fortinet', 'firewall'], '70:4c:a5' => ['Fortinet', 'firewall'],
        '24:6e:96' => ['Dell', ''], 'b4:96:91' => ['Intel', ''], '00:0e:1e' => ['QLogic', ''],
        '30:4a:26' => ['kamera IP', 'camera'], '44:19:b6' => ['Hikvision', 'camera'], 'c0:56:e3' => ['Hikvision', 'camera'], '3c:ef:8c' => ['Dahua', 'camera'], 'e0:50:8b' => ['Dahua', 'camera'],
        'ac:cf:5c' => ['Espressif', 'iot'], '24:0a:c4' => ['Espressif', 'iot'], '84:f3:eb' => ['Espressif', 'iot'], 'a4:cf:12' => ['Espressif', 'iot'], '30:ae:a4' => ['Espressif', 'iot'],
        'dc:4f:22' => ['Espressif', 'iot'], '48:3f:da' => ['Espressif', 'iot'], '2c:f4:32' => ['Espressif', 'iot'], '5c:cf:7f' => ['Espressif', 'iot'], '60:01:94' => ['Espressif', 'iot'],
        '80:7d:3a' => ['Espressif', 'iot'], 'bc:dd:c2' => ['Espressif', 'iot'], 'cc:50:e3' => ['Espressif', 'iot'], 'd8:f1:5b' => ['Espressif', 'iot'], 'ec:fa:bc' => ['Espressif', 'iot'],
        '24:62:ab' => ['Espressif', 'iot'], '8c:aa:b5' => ['Espressif', 'iot'], 'e8:db:84' => ['Espressif', 'iot'], '40:f5:20' => ['Espressif', 'iot'], 'c8:2b:96' => ['Espressif', 'iot'],
        '00:17:88' => ['Philips Hue', 'iot'], 'b0:be:76' => ['TP-Link', ''], '50:c7:bf' => ['TP-Link', ''], '00:1b:a9' => ['Brother', 'printer'], '00:80:77' => ['Brother', 'printer'],
        '00:1e:0b' => ['HP', ''], '3c:d9:2b' => ['HP', ''], '00:00:48' => ['Epson', 'printer'], '00:26:ab' => ['Epson', 'printer'],
    ];
    $prefix = strtolower(substr($mac, 0, 8));
    if (isset($oui[$prefix])) {
        return $oui[$prefix];
    }
    // Rejestr IEEE (wybrani producenci): producent karty, rodzaj tylko jako podpowiedź.
    $ieee = function_exists('oui_vendor_table') ? (oui_vendor_table()[str_replace([':', '-'], '', $prefix)] ?? null) : null;
    if ($ieee) {
        return $ieee;
    }
    // Bit "locally administered" - losowy/prywatny MAC (telefony, tablety, kontenery)
    if (strlen($mac) >= 2 && (hexdec($mac[1]) & 0x2)) {
        return ['adres losowy/prywatny', ''];
    }
    return ['', ''];
}

/**
 * Zgadywanie systemu i rodzaju urządzenia z TTL, otwartych portów, banerów, nazwy i producenta karty.
 * Zwraca [os, kind, reason]. To zawsze PRZYPUSZCZENIE - potwierdza dopiero użytkownik albo skan agentem.
 */
function discovery_guess(?int $ttl, array $openPorts, array $banners, string $hostname, string $mac): array
{
    $os = '';
    $kind = '';
    $why = [];
    $osFromTtlOnly = false;   // samo TTL to słaba przesłanka - ustępuje nazwie hosta i producentowi karty
    $has = fn (int ...$ports) => (bool) array_intersect($ports, $openPorts);
    [$vendor, $vendorKind] = discovery_mac_vendor($mac);
    $banner = strtolower(implode(' ', $banners));
    $name = strtolower($hostname);

    if ($ttl !== null) {
        if ($ttl > 128) {
            $kind = 'router';
            $os = 'urządzenie sieciowe';
            $why[] = 'TTL ' . $ttl . ' (typowe dla urządzeń sieciowych)';
        } elseif ($ttl > 64) {
            $os = 'Windows';
            $kind = 'windows';
            $why[] = 'TTL ' . $ttl . ' (typowe dla Windows)';
        } else {
            $os = 'Linux / Unix';
            $kind = 'linux';
            $why[] = 'TTL ' . $ttl . ' (typowe dla Linux/Unix)';
        }
        $osFromTtlOnly = true;
    }
    $afterTtl = [$os, $kind];

    if ($has(3389, 445, 135, 5985) && !$has(8291)) {
        if ($has(22) && !$has(3389, 135) && $has(445)) {
            $os = 'Linux / Unix (Samba)';
            $kind = $has(5000) ? 'nas' : 'linux';
            $why[] = 'porty 22 + 445 bez RDP';
        } else {
            $os = 'Windows';
            $kind = 'windows';
            $why[] = 'porty Windows (' . implode(', ', array_intersect([135, 445, 3389, 5985], $openPorts)) . ')';
            if ($has(902)) {
                $why[] = 'port 902: VMware Workstation / Server na Windows';
            }
        }
    } elseif ($has(8291, 8728)) {
        $os = 'MikroTik RouterOS';
        $kind = 'router';
        $why[] = 'port WinBox/API';
    } elseif ($has(8006)) {
        $os = 'Proxmox VE';
        $kind = 'hypervisor';
        $why[] = 'port 8006';
    } elseif ($has(902)) {
        // 902/tcp to vmware-auth: na hoście bez portów Windows oznacza ESXi, nawet gdy TTL i SSH wyglądają jak zwykły Linux.
        $os = 'VMware ESXi';
        $kind = 'hypervisor';
        $why[] = $has(443) ? 'porty 443 + 902 (vmware-auth)' : 'port 902 (vmware-auth)';
    } elseif ($has(9100, 631, 515)) {
        $os = 'drukarka';
        $kind = 'printer';
        $why[] = 'porty drukowania';
    } elseif ($has(554)) {
        $os = 'kamera / rejestrator';
        $kind = 'camera';
        $why[] = 'port RTSP 554';
    } elseif ($has(22) && $os === '') {
        $os = 'Linux / Unix';
        $kind = 'linux';
        $why[] = 'otwarty SSH';
    }

    if ($banner !== '' && str_contains($banner, 'vmware authentication daemon') && $kind !== 'windows') {
        [$os, $kind] = ['VMware ESXi', 'hypervisor'];
        $why[] = 'baner usługi VMware (port 902)';
    }
    if ($banner !== '' && $kind === 'hypervisor') {
        // Wirtualizator rozpoznany po portach: baner SSH (OpenSSH, Debian pod Proxmoksem) niczego tu nie zmienia.
    } elseif ($banner !== '') {
        if (str_contains($banner, 'rosssh') || str_contains($banner, 'mikrotik')) {
            [$os, $kind] = ['MikroTik RouterOS', 'router'];
            $why[] = 'baner SSH/FTP MikroTik';
        } elseif (str_contains($banner, 'openssh_for_windows')) {
            [$os, $kind] = ['Windows', 'windows'];
            $why[] = 'baner OpenSSH for Windows';
        } elseif (preg_match('/ubuntu|debian|raspbian/', $banner, $m)) {
            [$os, $kind] = ['Linux (' . ucfirst($m[0]) . ')', 'linux'];
            $why[] = 'baner SSH';
        } elseif (str_contains($banner, 'dropbear')) {
            $os = 'Linux (wbudowany)';
            $kind = $kind === 'windows' ? 'linux' : ($kind ?: 'linux');
            $why[] = 'baner Dropbear';
        } elseif (str_contains($banner, 'cisco')) {
            [$os, $kind] = ['Cisco IOS', 'switch'];
            $why[] = 'baner Cisco';
        } elseif (str_contains($banner, 'openssh')) {
            if ($kind !== 'router') {
                [$os, $kind] = [$os !== '' && $kind === 'linux' ? $os : 'Linux / Unix', 'linux'];
            }
            $why[] = 'baner OpenSSH';
        }
    }

    if ([$os, $kind] !== $afterTtl) {
        $osFromTtlOnly = false;   // porty albo baner doprecyzowały system
    }
    $weak = function () use (&$os, &$osFromTtlOnly) {
        if ($osFromTtlOnly) {
            $os = '';   // rodzaj znamy z nazwy/producenta, systemu samo TTL nie przesądza
        }
    };
    if ($vendorKind !== '' && in_array($vendorKind, ['camera', 'printer', 'nas', 'access_point', 'iot', 'firewall'], true)) {
        $kind = $vendorKind;
        $weak();
        $why[] = 'producent karty: ' . $vendor;
    } elseif ($vendorKind !== '' && in_array($vendorKind, ['router', 'switch'], true) && $kind !== 'windows') {
        $vendorOs = ['MikroTik' => 'MikroTik RouterOS', 'Juniper' => 'Juniper Junos', 'Digi' => 'Digi', 'Teltonika' => 'Teltonika RutOS'][$vendor] ?? '';
        if ($vendorOs !== '') {
            $os = $vendorOs;
        } else {
            $weak();
        }
        $kind = $vendorKind;
        $why[] = 'producent karty: ' . $vendor;
    } elseif ($vendorKind === 'vm' && $vendor !== '') {
        $why[] = 'karta wirtualna ' . $vendor;
    }

    foreach (['cam' => 'camera', 'ipc' => 'camera', 'nvr' => 'camera', 'printer' => 'printer', 'drukark' => 'printer', 'nas' => 'nas', 'iphone' => 'phone', 'ipad' => 'phone', 'android' => 'phone', 'galaxy' => 'phone', 'tv' => 'tv', 'chromecast' => 'tv', 'esp' => 'iot', 'shelly' => 'iot', 'sonoff' => 'iot', 'tasmota' => 'iot'] as $needle => $hintKind) {
        if ($name !== '' && preg_match('/(^|[^a-z])' . preg_quote($needle, '/') . '/', $name)) {
            if (!in_array($kind, ['windows', 'hypervisor'], true) || $osFromTtlOnly) {
                $kind = $hintKind;
                $weak();
                $why[] = 'nazwa hosta „' . trim($hostname) . '”';
            }
            break;
        }
    }

    // Certyfikat TLS / strona WWW: odpowiedź samego urządzenia - mocniejsza niż TTL, porty i producent karty.
    foreach ($banners as $text) {
        $found = function_exists('fingerprint_identify') ? fingerprint_identify((string) $text) : null;
        if ($found) {
            if ($found['os'] !== '') {
                $os = $found['os'];
            } elseif ($osFromTtlOnly) {
                $os = '';
            }
            if ($found['kind'] !== '' && !($kind === 'hypervisor' && $found['kind'] === 'vm')) {
                $kind = $found['kind'];
            }
            if ($osFromTtlOnly || $found['os'] !== '') {
                $why = array_values(array_filter($why, fn ($w) => !str_starts_with((string) $w, 'TTL ')));    // certyfikat przesądza, TTL już nic nie wnosi
            }
            $why[] = $found['why'];
            break;
        }
    }

    return [mb_substr($os, 0, 120), $kind, mb_substr(implode('; ', array_unique($why)), 0, 255)];
}

/** Pewna wiedza o hoście, gdy jest dopasowany do elementu z ewidencji: [os, kind, źródło] albo null. */
function discovery_known_facts(string $type, int $id): ?array
{
    if (function_exists('discovery_entity_facts')) {
        $facts = discovery_entity_facts($type, $id);
        return $facts ? [$facts['os'], $facts['kind'], $facts['source']] : null;
    }
    $pdo = db();
    if ($type === 'virtual_machines') {
        $stmt = $pdo->prepare('SELECT os_type, guest_os, last_agent_scan_at, last_hypervisor_scan_at FROM virtual_machines WHERE id = ?');
        $stmt->execute([$id]);
        $vm = $stmt->fetch();
        if ($vm && ($vm['last_agent_scan_at'] || $vm['last_hypervisor_scan_at']) && ($vm['guest_os'] || $vm['os_type'])) {
            $kind = ['linux' => 'linux', 'windows' => 'windows'][$vm['os_type']] ?? 'vm';
            return [(string) ($vm['guest_os'] ?: ucfirst((string) $vm['os_type'])), $kind, $vm['last_agent_scan_at'] ? 'skan agentem' : 'dane z wirtualizatora'];
        }
        return null;
    }
    if ($type === 'network_devices') {
        $stmt = $pdo->prepare('SELECT type, vendor, firmware, last_scan_at FROM network_devices WHERE id = ?');
        $stmt->execute([$id]);
        $dev = $stmt->fetch();
        if ($dev && $dev['last_scan_at']) {
            return [trim($dev['vendor'] . ' ' . $dev['firmware']), (string) $dev['type'], 'skan urządzenia'];
        }
        return null;
    }
    if ($type === 'hypervisors') {
        $stmt = $pdo->prepare('SELECT type, version, last_agent_scan_at FROM hypervisors WHERE id = ?');
        $stmt->execute([$id]);
        $h = $stmt->fetch();
        if ($h && $h['last_agent_scan_at']) {
            return [strtoupper((string) $h['type']) . ' ' . $h['version'], 'hypervisor', 'skan wirtualizatora'];
        }
    }
    return null;
}

/**
 * Host wykryty w otoczeniu, który został potem zeskanowany (SSH / API / agent), należy do elementu utworzonego przez ten skan.
 * Bez tego wisiałby na liście "Nowe (nieznane)" do następnego skanu otoczenia. Zwraca liczbę powiązanych hostów.
 */
function discovery_link_scanned(PDO $pdo): int
{
    $allowed = ['virtual_machines', 'physical_servers', 'hypervisors', 'network_devices'];
    $rows = $pdo->query("SELECT h.id, h.ip, h.net, t.probe_id, t.linked_type, t.linked_id FROM discovered_hosts h JOIN scan_targets t ON t.host = h.ip
        WHERE h.entity_type IS NULL AND t.linked_type IS NOT NULL AND t.linked_id IS NOT NULL")->fetchAll();
    $done = 0;
    foreach ($rows as $row) {
        if (!in_array($row['linked_type'], $allowed, true) || (string) $row['net'] !== host_net_for_probe((int) $row['probe_id'])) {
            continue;   // ten sam adres w innej sieci to inne urządzenie
        }
        $exists = $pdo->prepare("SELECT 1 FROM {$row['linked_type']} WHERE id = ?");
        $exists->execute([(int) $row['linked_id']]);
        if ($exists->fetchColumn()) {
            $pdo->prepare("UPDATE discovered_hosts SET entity_type = ?, entity_id = ?, status = IF(status = 'ignored', 'ignored', 'known') WHERE id = ? AND entity_type IS NULL")
                ->execute([$row['linked_type'], (int) $row['linked_id'], (int) $row['id']]);
            // Tak samo jak przy ręcznym przypięciu: porty wykryte z zewnątrz i przypisania nadane "na zapas" przechodzą na element.
            $cols = discovery_element_columns(['type' => $row['linked_type'], 'id' => (int) $row['linked_id']]);
            $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = ?, physical_server_id = ?, hypervisor_id = ?, network_device_id = ? WHERE source = "scan" AND (discovered_host_id = ? OR (discovered_host_id IS NULL AND ip_address = ?))')
                ->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], (int) $row['id'], $row['ip']]);
            if (function_exists('discovery_assign_transfer')) {
                discovery_assign_transfer($pdo, (int) $row['id'], (string) $row['linked_type'], (int) $row['linked_id']);
            }
            $done++;
        }
    }
    return $done;
}

function discovery_match_element(string $ip, string $mac, string $net = ''): ?array
{
    $known = netdev_known_endpoints();
    $mac = netdev_mac($mac);
    if (discovery_mac_usable($mac) && isset($known['mac'][$mac])) {
        return $known['mac'][$mac];
    }
    return host_net_element_for_ip($ip, $net);
}

/* ====================== Kandydaci: hosty, które urządzenie już widzi ====================== */

/**
 * Zwraca [ip => [mac, hostname, hostname_source, description, via]] dla celu skanu.
 * Urządzenia sieciowe: ARP, DHCP, nazwy; hosty (Linux/ESXi/Proxmox/Windows): lista sąsiadów z ostatniego skanu agenta.
 */
function discovery_candidates(array $target): array
{
    $pdo = db();
    $hosts = [];
    $put = function (string $ip, string $mac = '', string $via = '') use (&$hosts) {
        $ip = trim(explode('/', $ip)[0]);
        if (!discovery_scannable_ip($ip)) {
            return;
        }
        $hosts[$ip] ??= ['mac' => '', 'hostname' => '', 'hostname_source' => '', 'description' => '', 'via' => ''];
        $mac = netdev_mac($mac);
        if ($mac !== '' && $mac !== '00:00:00:00:00:00' && $hosts[$ip]['mac'] === '') {
            $hosts[$ip]['mac'] = $mac;
        }
        if ($via !== '' && $hosts[$ip]['via'] === '') {
            $hosts[$ip]['via'] = mb_substr($via, 0, 120);
        }
    };
    // Kolejność = ważność źródła nazwy
    $priority = ['DHCP' => 1, 'MNDP/LLDP' => 2, 'CDP' => 2, 'LLDP' => 2, 'DNS statyczny' => 3, 'DNS' => 3, 'opis DHCP' => 4, 'opis ARP' => 5];
    $names = [];

    if (($target['linked_type'] ?? '') === 'network_devices' && !empty($target['linked_id'])) {
        $stmt = $pdo->prepare('SELECT inventory_json, management_ip FROM network_devices WHERE id = ?');
        $stmt->execute([(int) $target['linked_id']]);
        $device = $stmt->fetch() ?: [];
        $inv = json_decode((string) ($device['inventory_json'] ?? ''), true) ?: [];
        foreach ($inv['neighbors'] ?? [] as $n) {
            if (!empty($n['mac'])) {
                $put((string) ($n['ip'] ?? ''), (string) $n['mac'], (string) ($n['interface'] ?? ''));
            }
            if (!empty($n['device']) && !empty($n['ip'])) {
                $names[] = ['ip' => (string) $n['ip'], 'mac' => (string) ($n['mac'] ?? ''), 'name' => (string) $n['device'], 'source' => strtoupper((string) ($n['source'] ?? '')) === 'CDP' ? 'CDP' : 'MNDP/LLDP'];
            }
        }
        foreach ($inv['dhcp_leases'] ?? [] as $lease) {
            if (in_array(strtolower((string) ($lease['status'] ?? 'bound')), ['bound', 'active', ''], true)) {
                $put((string) ($lease['ip'] ?? ''), (string) ($lease['mac'] ?? ''), 'DHCP ' . ($lease['server'] ?? ''));
            }
            if (!empty($lease['hostname'])) {
                $names[] = ['ip' => (string) ($lease['ip'] ?? ''), 'mac' => (string) ($lease['mac'] ?? ''), 'name' => (string) $lease['hostname'], 'source' => 'DHCP'];
            }
            if (!empty($lease['comment'])) {
                $names[] = ['ip' => (string) ($lease['ip'] ?? ''), 'mac' => (string) ($lease['mac'] ?? ''), 'name' => (string) $lease['comment'], 'source' => 'opis DHCP'];
            }
        }
        foreach ($inv['host_names'] ?? [] as $n) {
            $names[] = $n;
        }
        unset($hosts[(string) ($device['management_ip'] ?? '')], $hosts[(string) $target['host']]);
    } else {
        // Host skanowany agentem: sąsiedzi (ip neigh / arp) z ostatniego payloadu tego celu
        // Raport rozpoznajemy po urządzeniu skanującym (agent ze stałym identyfikatorem ma token "uid-...", nie "scan-target-N").
        $stmt = $pdo->prepare('SELECT r.payload FROM agent_scan_results r JOIN agent_hosts ah ON ah.id = r.agent_host_id WHERE ah.scan_target_id = ? OR ah.token = ? ORDER BY r.id DESC LIMIT 1');
        $stmt->execute([(int) $target['id'], 'scan-target-' . (int) $target['id']]);
        $payload = json_decode((string) $stmt->fetchColumn(), true) ?: [];
        $own = [];
        foreach ($payload['interfaces'] ?? [] as $iface) {
            $own[explode('/', (string) ($iface['address'] ?? ''))[0]] = true;
        }
        foreach ($payload['neighbors'] ?? [] as $n) {
            $state = strtolower((string) ($n['state'] ?? ''));
            $ip = (string) ($n['ip'] ?? '');
            if ($ip === '' || isset($own[$ip]) || in_array($state, ['failed', 'incomplete'], true) || empty($n['mac'])) {
                continue;
            }
            $put($ip, (string) $n['mac'], (string) ($n['dev'] ?? ''));
        }
        unset($hosts[(string) ($payload['primary_ip'] ?? '')], $hosts[(string) $target['host']]);
    }

    // Nazwy: po MAC albo po IP; wygrywa źródło o najwyższym priorytecie, opisy trafiają do "description"
    $macToIp = [];
    foreach ($hosts as $ip => $h) {
        if ($h['mac'] !== '') {
            $macToIp[$h['mac']] = $ip;
        }
    }
    usort($names, fn ($a, $b) => ($priority[$a['source'] ?? ''] ?? 9) <=> ($priority[$b['source'] ?? ''] ?? 9));
    foreach ($names as $n) {
        $name = trim((string) ($n['name'] ?? ''));
        $mac = netdev_mac($n['mac'] ?? '');
        $ip = trim((string) ($n['ip'] ?? ''));
        $key = ($mac !== '' && isset($macToIp[$mac])) ? $macToIp[$mac] : (isset($hosts[$ip]) ? $ip : null);
        if ($name === '' || $key === null) {
            continue;
        }
        $source = (string) ($n['source'] ?? '');
        if (str_starts_with($source, 'opis')) {
            if ($hosts[$key]['description'] === '') {
                $hosts[$key]['description'] = mb_substr($name, 0, 255);
            }
            continue;
        }
        if ($hosts[$key]['hostname'] === '') {
            $hosts[$key]['hostname'] = mb_substr($name, 0, 190);
            $hosts[$key]['hostname_source'] = $source;
        }
    }

    ksort($hosts, SORT_NATURAL);
    return array_slice($hosts, 0, DISCOVERY_MAX_HOSTS, true);
}

/* ====================== Ping z urządzenia ====================== */

/** Wyjście /ping RouterOS (kilka hostów oddzielonych znacznikiem "@@P ip") → [ip => [ok, ttl, rtt]] */
function discovery_parse_mikrotik_ping(string $out): array
{
    $results = [];
    foreach (preg_split('/^@@P /m', $out) as $chunk) {
        if (!preg_match('/^(\d+\.\d+\.\d+\.\d+)\s*\n(.*)$/s', $chunk, $m)) {
            continue;
        }
        $body = $m[2];
        $received = preg_match('/received=(\d+)/', $body, $r) ? (int) $r[1] : 0;
        $ttl = null;
        $rtt = null;
        // Wiersz odpowiedzi: "    0 192.168.0.36    56  64 3ms243us"
        if (preg_match('/^\s*\d+\s+\d+\.\d+\.\d+\.\d+\s+\d+\s+(\d+)\s+(\S+)/m', $body, $row)) {
            $ttl = (int) $row[1];
            $rtt = discovery_mikrotik_time_ms($row[2]);
        }
        if (preg_match('/avg-rtt=(\S+)/', $body, $avg)) {
            $rtt = discovery_mikrotik_time_ms($avg[1]) ?? $rtt;
        }
        $results[$m[1]] = ['ok' => $received > 0, 'ttl' => $received > 0 ? $ttl : null, 'rtt' => $received > 0 ? $rtt : null];
    }
    return $results;
}

/** "3ms243us" / "1s20ms" / "450us" → milisekundy */
function discovery_mikrotik_time_ms(string $value): ?float
{
    if (!preg_match_all('/(\d+)(ms|us|s)/', $value, $m, PREG_SET_ORDER)) {
        return null;
    }
    $ms = 0.0;
    foreach ($m as $part) {
        $ms += match ($part[2]) { 's' => (int) $part[1] * 1000, 'ms' => (int) $part[1], default => (int) $part[1] / 1000 };
    }
    return round($ms, 2);
}

/** Wyjście uniksowego ping (znacznik "@@P ip" przed każdym hostem) → [ip => [ok, ttl, rtt]] */
function discovery_parse_unix_ping(string $out): array
{
    $results = [];
    foreach (preg_split('/^@@P /m', $out) as $chunk) {
        if (!preg_match('/^(\d+\.\d+\.\d+\.\d+)\s*\n?(.*)$/s', $chunk, $m)) {
            continue;
        }
        $body = $m[2];
        $ok = (bool) preg_match('/bytes from|ttl=\d+/i', $body);
        $ttl = preg_match('/ttl=(\d+)/i', $body, $t) ? (int) $t[1] : null;
        $rtt = preg_match('/time[=<]\s*([\d.]+)\s*ms/i', $body, $r) ? (float) $r[1] : null;
        $results[$m[1]] = ['ok' => $ok, 'ttl' => $ok ? $ttl : null, 'rtt' => $ok ? $rtt : null];
    }
    return $results;
}

/** Pinguje hosty z urządzenia skanującego. Zwraca [ip => [ok, ttl, rtt]] (tylko sprawdzone) albo null, gdy typ nie ma pinga. */
function discovery_ping_from_target(array &$ctx, array $ips): ?array
{
    $target = $ctx['target'];
    // Telnet wykonuje te same komendy co SSH - dalej traktowany tak samo.
    $type = $target['device_type'] . '/' . (in_array($target['connection_type'], ['telnet', 'winrm'], true) ? 'ssh' : $target['connection_type']);
    $started = microtime(true);
    $results = [];
    if (!$ips) {
        return [];
    }

    if ($type === 'mikrotik/ssh') {
        // Kilkadziesiąt pingów w jednej sesji SSH (router ogranicza liczbę nowych połączeń).
        foreach (array_chunk($ips, 30) as $chunk) {
            if (microtime(true) - $started > DISCOVERY_PING_BUDGET_SECONDS) {
                scan_log($ctx, 'Skan otoczenia: budżet czasu na ping wyczerpany, reszta hostów przy kolejnym skanie.');
                break;
            }
            $script = implode('; ', array_map(fn ($ip) => ':put "@@P ' . $ip . '"; :do { /ping address=' . $ip . ' count=2 interval=200ms } on-error={}', $chunk));
            $res = scan_ssh_exec($ctx, $script, null, 100);
            $results += discovery_parse_mikrotik_ping(scan_clean_output($res['stdout']));
        }
        return $results;
    }

    if ($type === 'mikrotik/api') {
        $auth = ['userpwd' => $target['username'] . ':' . $ctx['secret'], 'allow_fail' => true, 'timeout' => 8];
        foreach ($ips as $ip) {
            if (microtime(true) - $started > DISCOVERY_PING_BUDGET_SECONDS) {
                break;
            }
            try {
                $res = scan_http($ctx, 'POST', '/rest/ping', ['Content-Type: application/json'], json_encode(['address' => $ip, 'count' => '2', 'interval' => '200ms']), $auth);
            } catch (Throwable $e) {
                break;
            }
            array_pop($ctx['log']);   // nie zaśmiecamy logu wpisem na każdy host
            $rows = scan_list($res['json'] ?? []);
            $ok = false;
            $ttl = null;
            $rtt = null;
            foreach ($rows as $row) {
                if (!empty($row['ttl'])) {
                    $ok = true;
                    $ttl = (int) $row['ttl'];
                    $rtt = discovery_mikrotik_time_ms((string) ($row['time'] ?? '')) ?? $rtt;
                }
            }
            $results[$ip] = ['ok' => $ok, 'ttl' => $ttl, 'rtt' => $rtt];
        }
        return $results;
    }

    if (in_array($type, ['linux/ssh', 'proxmox/ssh', 'esxi/ssh'], true)) {
        // Jedna sesja: pingi równolegle w tle, każdy do własnego pliku, na końcu wypisanie ze znacznikami.
        $list = implode(' ', array_filter($ips, 'discovery_scannable_ip'));
        $script = 'D=/tmp/sysmon-ping-$$; mkdir -p "$D" || exit 1; n=0; for ip in ' . $list . '; do ( ping -c 2 -W 1 "$ip" > "$D/$ip" 2>&1 ) & n=$((n+1)); if [ $((n % 25)) -eq 0 ]; then wait; fi; done; wait; '
            . 'for ip in ' . $list . '; do echo "@@P $ip"; grep -E "ttl=|bytes from" "$D/$ip" 2>/dev/null | head -1; done; rm -rf "$D"';
        $res = scan_ssh_exec($ctx, 'sh -s', $script . "\n", 120);
        return discovery_parse_unix_ping($res['stdout']);
    }

    if ($type === 'fortigate/ssh') {
        $script = "execute ping-options repeat-count 2\nexecute ping-options timeout 1\n";
        foreach (array_slice($ips, 0, 60) as $ip) {
            $script .= "execute ping {$ip}\n";
        }
        $res = scan_ssh_exec($ctx, '', $script . "exit\n", 150);
        $out = preg_replace('/^.*PING (\d+\.\d+\.\d+\.\d+) .*$/m', '@@P $1', scan_clean_output($res['stdout']));
        return discovery_parse_unix_ping((string) $out);
    }

    return null;   // Cisco, Windows, API bez pinga: tylko porty z portalu
}

/* ====================== Porty z portalu ====================== */

/**
 * Sprawdza listę portów TCP na kilku hostach naraz (połączenia nieblokujące). Zwraca [ip => [port => baner|'']].
 * Tylko zwykłe adresy IPv4 hostów; krótki limit czasu; z wybranych portów czyta baner powitalny (bez wysyłania czegokolwiek).
 */
function discovery_probe_ports(array $ips, float $timeout = 0.8): array
{
    $ports = array_keys(discovery_tcp_ports());
    $open = [];
    foreach (array_chunk(array_values(array_filter($ips, 'discovery_scannable_ip')), 6) as $chunk) {
        $socks = [];
        $meta = [];
        foreach ($chunk as $ip) {
            $open[$ip] = [];
            foreach ($ports as $port) {
                $s = @stream_socket_client("tcp://{$ip}:{$port}", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
                if ($s) {
                    stream_set_blocking($s, false);
                    $id = (int) $s;
                    $socks[$id] = $s;
                    $meta[$id] = [$ip, $port];
                }
            }
        }
        $connected = [];
        $deadline = microtime(true) + $timeout;
        while ($socks && microtime(true) < $deadline) {
            $read = null;
            $write = array_values($socks);
            $except = array_values($socks);
            if (@stream_select($read, $write, $except, 0, 150000) === false) {
                break;
            }
            foreach (array_merge($write, $except ?: []) as $s) {
                $id = (int) $s;
                if (!isset($socks[$id])) {
                    continue;
                }
                [$ip, $port] = $meta[$id];
                unset($socks[$id]);
                if (@stream_socket_get_name($s, true) !== false) {
                    $open[$ip][$port] = '';
                    if (in_array($port, [21, 22, 25, 110, 143, 587, 902], true)) {
                        $connected[$id] = $s;   // usługi, które same wysyłają baner
                        continue;
                    }
                }
                fclose($s);
            }
        }
        foreach ($socks as $s) {
            fclose($s);
        }
        // Banery: czekamy chwilę na powitanie serwera
        $bannerDeadline = microtime(true) + 0.6;
        while ($connected && microtime(true) < $bannerDeadline) {
            $read = array_values($connected);
            $write = null;
            $except = null;
            if (@stream_select($read, $write, $except, 0, 150000) === false) {
                break;
            }
            foreach ($read as $s) {
                $id = (int) $s;
                [$ip, $port] = $meta[$id];
                $data = @fread($s, 200);
                $open[$ip][$port] = mb_substr(trim(preg_replace('/[^\x20-\x7E]+/', ' ', (string) $data)), 0, 200);
                fclose($s);
                unset($connected[$id]);
            }
        }
        foreach ($connected as $s) {
            fclose($s);
        }
    }
    // Porty WWW: certyfikat TLS i nagłówki HTTP mówią zwykle, jaki to producent i produkt.
    return function_exists('fingerprint_ports') ? fingerprint_ports($open) : $open;
}

/* ====================== Zapis ====================== */

function discovery_element_columns(?array $element): array
{
    $map = ['virtual_machines' => 'virtual_machine_id', 'physical_servers' => 'physical_server_id', 'hypervisors' => 'hypervisor_id', 'network_devices' => 'network_device_id'];
    $cols = ['virtual_machine_id' => null, 'physical_server_id' => null, 'hypervisor_id' => null, 'network_device_id' => null];
    if ($element && isset($map[$element['type']])) {
        $cols[$map[$element['type']]] = (int) $element['id'];
    }
    return $cols;
}

/** Zapisuje wynik sprawdzenia portów z jednego punktu widzenia: otwarte dodaje/odświeża, te które zniknęły oznacza jako zamknięte. */
function discovery_store_ports(PDO $pdo, array $host, array $openPorts, string $seenFrom, ?int $scanTargetId, string $now): int
{
    $services = discovery_tcp_ports();
    $element = $host['entity_type'] ? ['type' => $host['entity_type'], 'id' => (int) $host['entity_id']] : null;
    $cols = discovery_element_columns($element);
    $select = $pdo->prepare('SELECT id, port FROM discovered_ports WHERE ip_address = ? AND protocol = "tcp" AND source = "scan" AND seen_from = ?');
    $select->execute([$host['ip'], $seenFrom]);
    $existing = array_column($select->fetchAll(), 'id', 'port');
    $note = 'Port otwarty z hosta ' . $seenFrom . ' - wykryty automatycznym skanem ' . substr($now, 0, 16);
    $insert = $pdo->prepare('INSERT INTO discovered_ports (virtual_machine_id, physical_server_id, hypervisor_id, network_device_id, ip_address, protocol, port, service_name, source, seen_from, scan_target_id, state, discovered_host_id, banner, last_seen_at, notes) VALUES (?, ?, ?, ?, ?, "tcp", ?, ?, "scan", ?, ?, "open", ?, ?, ?, ?)');
    $update = $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = ?, physical_server_id = ?, hypervisor_id = ?, network_device_id = ?, state = "open", discovered_host_id = ?, banner = COALESCE(NULLIF(?, ""), banner), last_seen_at = ?, notes = ? WHERE id = ?');
    foreach ($openPorts as $port => $banner) {
        if (isset($existing[$port])) {
            $update->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], (int) $host['id'], (string) $banner, $now, $note, (int) $existing[$port]]);
        } else {
            $insert->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], $host['ip'], (int) $port, $services[$port] ?? null, $seenFrom, $scanTargetId, (int) $host['id'], $banner !== '' ? $banner : null, $now, $note]);
        }
        unset($existing[$port]);
    }
    if ($existing) {
        $closed = $pdo->prepare('UPDATE discovered_ports SET state = "closed", notes = ? WHERE id = ?');
        foreach ($existing as $port => $id) {
            $closed->execute(['Port nie odpowiada z hosta ' . $seenFrom . ' - sprawdzenie ' . substr($now, 0, 16) . ' (wcześniej otwarty)', (int) $id]);
        }
    }
    return count($openPorts);
}

/**
 * Pełny przebieg skanu otoczenia dla celu ($ctx z scan_run_target). Nie rzuca wyjątków poza własne - wołający łapie.
 * Zwraca ['message' => ..., 'summary' => [...]] albo null, gdy nie ma czego sprawdzać.
 */
function discovery_run_for_target(array &$ctx, ?array $remote = null): ?array
{
    // $remote = ['pings' => [ip => [...]] | null, 'ports' => [ip => [...]], 'label' => nazwa sondy]: ping i porty wykonała sonda
    // (portal nie widzi tamtej sieci) - tu tylko zapis. Bez $remote wszystko wykonuje portal, jak dotąd.
    // $remote['portal']: hosty i pingi zebrał sam portal (portal_scan.php); cel skanu nie istnieje, więc jego id jest puste.
    $byPortal = !empty($remote['portal']);
    // $remote['sweep']: sieci dodatkowe przeszukane z samego urządzenia (discovery_sweep_store) - hosty, ping i porty od niego.
    $bySweep = !empty($remote['sweep']);
    $pdo = db();
    $target = $ctx['target'];   // linked_type/linked_id uzupełnione przez scan_run_target po skanie
    $started = microtime(true);
    $now = vlan_db_now($pdo);
    $label = (string) $target['name'];

    $candidates = $byPortal || $bySweep ? $remote['candidates'] : discovery_candidates($target);
    // Świeża tablica ARP po pingu rozgłoszeniowym: hosty, których ostatni skan urządzenia jeszcze nie widział.
    $fresh = 0;
    if ($remote === null && function_exists('discovery_refresh_neighbors')) {
        foreach (discovery_refresh_neighbors($ctx) as $ip => $n) {
            if (isset($candidates[$ip])) {
                if ($candidates[$ip]['mac'] === '') {
                    $candidates[$ip]['mac'] = $n['mac'];
                }
            } elseif (count($candidates) < DISCOVERY_MAX_HOSTS) {
                $candidates[$ip] = ['mac' => $n['mac'], 'hostname' => '', 'hostname_source' => '', 'description' => '', 'via' => trim('ARP po pingu rozgłoszeniowym ' . $n['via'])];
                $fresh++;
            }
        }
        if ($fresh > 0) {
            scan_log($ctx, 'Skan otoczenia: ' . $fresh . ' hostów doszło ze świeżej tablicy ARP.');
        }
    }
    if (!$candidates) {
        scan_log($ctx, 'Skan otoczenia: urządzenie nie zgłasza żadnych sąsiadów do sprawdzenia.');
        return null;
    }
    scan_log($ctx, ($bySweep ? 'Sieci dodatkowe: ' : 'Skan otoczenia: ') . count($candidates) . ' hostów widzianych przez urządzenie.');

    $pings = null;
    if ($remote !== null) {
        $pings = is_array($remote['pings'] ?? null) ? array_intersect_key($remote['pings'], $candidates) : null;
    } else {
        try {
            $pings = discovery_ping_from_target($ctx, array_keys($candidates));
        } catch (Throwable $e) {
            scan_log($ctx, 'Skan otoczenia: ping z urządzenia nie powiódł się - ' . $e->getMessage());
        }
    }
    if ($pings === null) {
        scan_log($ctx, 'Skan otoczenia: ping z tego typu urządzenia nie jest obsługiwany - tylko porty z portalu.');
    } else {
        scan_log($ctx, 'Skan otoczenia: ping z urządzenia - sprawdzono ' . count($pings) . ', odpowiada ' . count(array_filter($pings, fn ($p) => $p['ok'])) . ' (' . round(microtime(true) - $started, 1) . ' s).');
    }

    $selectHost = $pdo->prepare('SELECT * FROM discovered_hosts WHERE net = ? AND ip = ?');
    $insertHost = $pdo->prepare('INSERT INTO discovered_hosts (ip, net, mac, hostname, hostname_source, description, vendor, status, entity_type, entity_id, first_source, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $observe = $pdo->prepare('INSERT INTO discovered_host_observations (discovered_host_id, scan_target_id, source_label, ping_ok, ttl, rtt_ms, seen_via, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE scan_target_id = VALUES(scan_target_id), ttl = IF(VALUES(ping_ok) IS NULL, ttl, VALUES(ttl)), rtt_ms = IF(VALUES(ping_ok) IS NULL, rtt_ms, VALUES(rtt_ms)), ping_ok = COALESCE(VALUES(ping_ok), ping_ok), seen_via = COALESCE(VALUES(seen_via), seen_via), checked_at = IF(VALUES(ping_ok) IS NULL, checked_at, VALUES(checked_at))');

    $rows = [];
    $new = 0;
    $baseNet = host_net_for_probe((int) ($target['probe_id'] ?? 0));
    host_net_element_map(true);
    // Jeden MAC przy wielu adresach to router odpowiadający za inne hosty (proxy ARP) - nie rozpoznaje pojedynczego hosta.
    $macUses = array_count_values(array_filter(array_column($candidates, 'mac')));
    foreach ($candidates as $ip => $c) {
        $idMac = ($macUses[$c['mac']] ?? 0) <= 3 ? (string) $c['mac'] : '';
        $at = host_net_resolve($pdo, (string) $ip, $idMac, $baseNet, $label, $byPortal ? null : (int) $target['id']);
        $row = $at['row'];
        $element = discovery_match_element((string) $ip, $c['mac'], $at['net']);
        if ($at['alias']) {
            // Adres dodatkowy scalonego hosta: nie odtwarzamy dubla, tylko odnotowujemy, że host nadal jest widziany.
            $pdo->prepare('UPDATE discovered_hosts SET last_seen_at = ? WHERE id = ?')->execute([$now, $at['alias']]);
            continue;
        }
        if (!$row) {
            [$vendor] = discovery_mac_vendor($c['mac']);
            $insertHost->execute([$ip, $at['net'], $c['mac'] ?: null, $c['hostname'] ?: null, $c['hostname_source'] ?: null, $c['description'] ?: null, $vendor ?: null, $element ? 'known' : 'new', $element['type'] ?? null, $element['id'] ?? null, $label, $now, $now]);
            $selectHost->execute([$at['net'], $ip]);
            $row = $selectHost->fetch();
            if (!$element) {
                $new++;
            }
        }
        $ping = $pings[$ip] ?? null;
        $observe->execute([(int) $row['id'], $byPortal ? null : (int) $target['id'], $label, $ping === null ? null : ($ping['ok'] ? 1 : 0), $ping['ttl'] ?? null, $ping['rtt'] ?? null, $c['via'] ?: null, $now]);
        host_net_seen($pdo, (int) $row['id'], (string) $ip, $label, $idMac, $now);
        $rows[$ip] = ['row' => $row, 'candidate' => $c, 'element' => $element, 'ping' => $ping];
    }

    // Porty z portalu: host najwyżej raz na 12 h, najpierw te, które odpowiadają na ping
    $due = [];
    $cutoff = strtotime($now) - DISCOVERY_PORT_INTERVAL_HOURS * 3600;
    foreach ($rows as $ip => $info) {
        $probedAt = $info['row']['ports_probed_at'] ? strtotime((string) $info['row']['ports_probed_at']) : 0;
        // Segment rozdzielony po adresach MAC: nie wiadomo, do którego z hostów trafi połączenie, więc portów nie przypisujemy.
        if ($info['row']['status'] !== 'ignored' && empty($info['candidate']['silent']) && $probedAt < $cutoff && !str_starts_with((string) $info['row']['net'], 'target:')) {
            $due[$ip] = ($info['ping']['ok'] ?? false) ? 0 : 1;
        }
    }
    asort($due);
    $dueAll = array_keys($due);
    $due = array_slice($dueAll, 0, DISCOVERY_PORT_HOSTS_PER_RUN);
    $probeStarted = microtime(true);
    $portsFrom = DISCOVERY_PORTAL_LABEL;
    if ($bySweep) {
        // Porty sprawdziło samo urządzenie (portal i agent relay nie mają trasy do tej sieci).
        $probed = array_intersect_key((array) ($remote['ports'] ?? []), $rows);
        $due = array_keys($probed);
        $portsFrom = mb_substr('urządzenie ' . (string) ($remote['label'] ?? ''), 0, 60);
    } elseif ($remote !== null && !$byPortal) {
        // Sonda sprawdza porty tylko na hostach wskazanych przez portal jako "do sprawdzenia" - inne wyniki pomijamy.
        $probed = array_slice(array_intersect_key((array) ($remote['ports'] ?? []), array_flip($dueAll)), 0, DISCOVERY_PORT_HOSTS_PER_RUN, true);
        $due = array_keys($probed);
        $portsFrom = mb_substr('sonda ' . (string) ($remote['label'] ?? ''), 0, 60);
    } else {
        $probed = $due ? discovery_probe_ports($due) : [];
    }
    $openTotal = 0;
    if ($due) {
        scan_log($ctx, 'Skan otoczenia: porty TCP (' . $portsFrom . ') - ' . count($due) . ' hostów' . ($remote === null ? ' w ' . round(microtime(true) - $probeStarted, 1) . ' s' : '') . '.');
    }

    $availabilityPings = [];
    $updateHost = $pdo->prepare('UPDATE discovered_hosts SET mac = COALESCE(?, mac), vendor = COALESCE(?, vendor), ttl = COALESCE(?, ttl), last_ping_ok = COALESCE(?, last_ping_ok), last_ping_at = IF(? IS NULL, last_ping_at, ?), ports_probed_at = IF(? = 1, ?, ports_probed_at), entity_type = ?, entity_id = ?, status = ?, last_seen_at = ? WHERE id = ?');
    $updateGuess = $pdo->prepare('UPDATE discovered_hosts SET hostname = ?, hostname_source = ?, description = COALESCE(?, description), os_guess = ?, device_kind = ?, os_confidence = ?, guess_reason = ? WHERE id = ?');
    $portsOf = $pdo->prepare('SELECT port, banner FROM discovered_ports WHERE ip_address = ? AND protocol = "tcp" AND state = "open" AND (discovered_host_id = ? OR (discovered_host_id IS NULL AND ? = ""))');

    foreach ($rows as $ip => $info) {
        $row = $info['row'];
        $c = $info['candidate'];
        $element = $info['element'];
        $ping = $info['ping'];
        $wasProbed = array_key_exists($ip, $probed);
        // Ręczne powiązanie zostaje; automatyczne dopasowanie tylko gdy host nie ma jeszcze elementu
        $entityType = $row['entity_type'] ?: ($element['type'] ?? null);
        $entityId = $row['entity_id'] ?: ($element['id'] ?? null);
        $status = $row['status'] === 'ignored' ? 'ignored' : ($entityType ? 'known' : $row['status']);
        [$vendor] = discovery_mac_vendor($c['mac']);
        $updateHost->execute([$c['mac'] ?: null, $vendor ?: null, $ping['ttl'] ?? null, $ping === null ? null : ($ping['ok'] ? 1 : 0), $ping === null ? null : 1, $now, $wasProbed ? 1 : 0, $now, $entityType, $entityId, $status, empty($c['silent']) ? $now : $row['last_seen_at'], (int) $row['id']]);

        if ($ping !== null) {
            $availabilityPings[(int) $row['id']] = ['ok' => !empty($ping['ok']), 'entity_type' => $entityType, 'entity_id' => $entityId];
        }

        $hostRef = ['id' => (int) $row['id'], 'ip' => $ip, 'entity_type' => $entityType, 'entity_id' => $entityId];
        if ($wasProbed) {
            $openTotal += discovery_store_ports($pdo, $hostRef, (array) $probed[$ip], $portsFrom, null, $now);
        }
        if ($row['os_confidence'] === 'confirmed' && $row['confirmed_by']) {
            continue;   // potwierdzone przez użytkownika - nie nadpisujemy nazwy ani systemu
        }

        $portsOf->execute([$ip, (int) $row['id'], (string) $row['net']]);
        $openPorts = [];
        $banners = [];
        foreach ($portsOf->fetchAll() as $p) {
            $openPorts[] = (int) $p['port'];
            if (!empty($p['banner'])) {
                $banners[] = (string) $p['banner'];
            }
        }
        $hostname = $c['hostname'] !== '' ? $c['hostname'] : (string) $row['hostname'];
        $hostnameSource = $c['hostname'] !== '' ? $c['hostname_source'] : (string) $row['hostname_source'];
        discovery_apply_fingerprint($pdo, $row, $banners, $hostname, $hostnameSource);
        $deepKnown = trim((string) ($row['deep_os'] ?? '')) !== '' || trim((string) ($row['deep_kind'] ?? '')) !== '';
        $weakFacts = $entityType && function_exists('discovery_entity_facts') && !empty((discovery_entity_facts((string) $entityType, (int) $entityId) ?? [])['weak']);
        $override = (int) ($row['deep_override'] ?? 0);
        $deepWins = $deepKnown && ($override === 1 || ($override === 0 && $weakFacts && empty($row['confirmed_by'])));
        $facts = $entityType && !$deepWins ? discovery_known_facts((string) $entityType, (int) $entityId) : null;
        if ($facts) {
            [$os, $kind, $why] = [$facts[0], $facts[1], 'pewne: ' . $facts[2]];
            $confidence = 'confirmed';
        } else {
            [$os, $kind, $why] = discovery_guess($ping['ttl'] ?? ($row['ttl'] !== null ? (int) $row['ttl'] : null), array_values(array_unique($openPorts)), $banners, $hostname . ' ' . $c['description'], $c['mac']);
            $confidence = 'guess';
            // Skan głęboki wie więcej niż przesłanki z kilku portów - jego rozpoznanie ma pierwszeństwo.
            if (trim((string) ($row['deep_os'] ?? '')) !== '' || trim((string) ($row['deep_kind'] ?? '')) !== '') {
                $os = trim((string) ($row['deep_os'] ?? '')) ?: $os;
                $kind = trim((string) ($row['deep_kind'] ?? '')) ?: $kind;
                $why = mb_substr('skan głęboki: ' . (string) ($row['deep_reason'] ?? ''), 0, 255);
            }
            if ($os === '' && $kind === '') {
                [$os, $kind, $why] = [(string) $row['os_guess'], (string) $row['device_kind'], (string) $row['guess_reason']];
            }
        }
        $updateGuess->execute([$hostname !== '' ? $hostname : null, $hostnameSource !== '' ? $hostnameSource : null, $c['description'] !== '' ? $c['description'] : null, $os !== '' ? $os : null, $kind !== '' ? $kind : null, $confidence, $why !== '' ? $why : null, (int) $row['id']]);
    }

    // Historia dostępności: wynik pingu każdego hosta w chwili tego skanu otoczenia.
    if (!empty($availabilityPings) && function_exists('availability_record_pings')) {
        try {
            availability_record_pings($pdo, $availabilityPings, $now);
        } catch (Throwable $e) {
            scan_log($ctx, 'Historia dostępności (ping) pominięta: ' . mb_substr($e->getMessage(), 0, 160));
        }
    }

    $alive = $pings === null ? null : count(array_filter($pings, fn ($p) => $p['ok']));
    $summary = ['hosts' => count($candidates), 'alive' => $alive, 'new' => $new, 'ports_hosts' => count($due), 'open_ports' => $openTotal, 'seconds' => round(microtime(true) - $started, 1)];
    $text = ($bySweep ? 'Sieci dodatkowe: ' : 'Otoczenie: ') . count($candidates) . ' hostów' . ($alive !== null ? ', ping odpowiada ' . $alive : '') . ($new ? ', nowych ' . $new : '') . ($due ? ', porty sprawdzone na ' . count($due) . ' (otwartych ' . $openTotal . ')' : '') . '.';
    if (!$byPortal && !$bySweep) {
        $pdo->prepare('UPDATE scan_targets SET discover_last_at = ?, discover_summary = ? WHERE id = ?')->execute([$now, mb_substr($text, 0, 255), (int) $target['id']]);
    }
    scan_log($ctx, 'Skan otoczenia zakończony w ' . $summary['seconds'] . ' s: ' . $text);
    return ['message' => $text, 'summary' => $summary];
}

/**
 * Plan skanu otoczenia dla sondy: które hosty pingować z urządzenia i na których wolno sprawdzić porty
 * (te same reguły co na portalu: tylko hosty widziane przez urządzenie, zwykłe IPv4, porty najwyżej raz na 12 h).
 * Zwraca null, gdy nie ma czego sprawdzać.
 */
function discovery_plan(array $target): ?array
{
    $candidates = discovery_candidates($target);
    if (!$candidates) {
        return null;
    }
    $pdo = db();
    $cutoff = strtotime(vlan_db_now($pdo)) - DISCOVERY_PORT_INTERVAL_HOURS * 3600;
    $net = host_net_for_probe((int) ($target['probe_id'] ?? 0));
    $portIps = [];
    foreach ($candidates as $ip => $c) {
        $row = host_net_resolve($pdo, (string) $ip, (string) $c['mac'], $net, (string) $target['name'], (int) $target['id'])['row'];
        $probedAt = $row && $row['ports_probed_at'] ? strtotime((string) $row['ports_probed_at']) : 0;
        if ((!$row || ($row['status'] !== 'ignored' && !str_starts_with((string) $row['net'], 'target:'))) && $probedAt < $cutoff) {
            $portIps[] = (string) $ip;
        }
    }
    return ['ips' => array_map('strval', array_keys($candidates)), 'port_ips' => $portIps, 'port_limit' => DISCOVERY_PORT_HOSTS_PER_RUN];
}

/* ====================== Sieci dodatkowe przeszukiwane z urządzenia ====================== */

/*
 * Urządzenie skanowane (Linux, Proxmox przez SSH) samo przeszukuje podane sieci, do których ma trasę - np. sieć
 * za routerem z NAT, której nie widzi ani portal, ani agent relay. Ping każdego adresu (fping, gdy jest), potem
 * porty TCP hostów, które odpowiedziały - wszystko z urządzenia. Adresów MAC nie ma (ARP nie przechodzi przez router).
 */
const DISCOVERY_SWEEP_MIN_PREFIX = 16;
const DISCOVERY_SWEEP_MAX_NETWORKS = 32;
const DISCOVERY_SWEEP_MAX_ADDRESSES = 65536;      // razem jedna sieć /16 na urządzenie
const DISCOVERY_SWEEP_PING_SECONDS = 420;         // potem urządzenie przestaje pingować (reszta przy kolejnym skanie)
const DISCOVERY_SWEEP_TOTAL_SECONDS = 560;        // ping i porty razem
const DISCOVERY_SWEEP_PORT_HOSTS = 128;           // tyle hostów najwyżej dostaje sprawdzenie portów w jednym skanie
const DISCOVERY_SWEEP_DETAIL_SECONDS = 50;     // banery, certyfikaty i strony WWW po sprawdzeniu portów
const DISCOVERY_SWEEP_HTTP_BYTES = 24576;
const DISCOVERY_SWEEP_BANNER_PORTS = [21, 22, 25, 110, 143, 587, 902];
const DISCOVERY_SWEEP_TYPES = ['linux', 'proxmox'];

/**
 * Lista sieci z pola tekstowego: jedna w wierszu (przecinki i spacje też dzielą), tekst po # to komentarz.
 * Adres bez maski = jeden host (/32), adres hosta z maską zamieniany na adres sieci. Każde zwykłe IPv4, także publiczne.
 * @return string[]
 */
function discovery_sweep_parse(string $text, int $minPrefix = DISCOVERY_SWEEP_MIN_PREFIX, int $maxNetworks = DISCOVERY_SWEEP_MAX_NETWORKS, int $maxAddresses = DISCOVERY_SWEEP_MAX_ADDRESSES): array
{
    $out = [];
    $total = 0;
    foreach (preg_split('/\R/', $text) as $line) {
        $line = trim((string) preg_replace('/#.*$/', '', $line));
        foreach (preg_split('/[\s,;]+/', $line, -1, PREG_SPLIT_NO_EMPTY) as $item) {
            if (!preg_match('~^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$~', $item, $m) || ip2long($m[1]) === false) {
                throw new RuntimeException(t('„{net}” to nie jest sieć IPv4 (np. 10.20.0.0/16).', ['net' => $item]));
            }
            if (!discovery_private_ipv4($m[1])) {
                throw new RuntimeException(t('Sieci {net} nie da się skanować (0.x, loopback 127.x, link-local 169.254.x, multicast i zarezerwowane od 224.x).', ['net' => $item]));
            }
            $prefix = isset($m[2]) && $m[2] !== '' ? (int) $m[2] : 32;
            if ($prefix < $minPrefix || $prefix > 32) {
                throw new RuntimeException(t('Sieć {net} jest za duża. Najwyżej /{n} – większą podziel na części.', ['net' => $item, 'n' => $minPrefix]));
            }
            $mask = ~((1 << (32 - $prefix)) - 1) & 0xFFFFFFFF;
            $cidr = long2ip(ip2long($m[1]) & $mask) . '/' . $prefix;
            if (!isset($out[$cidr])) {
                $total += 2 ** (32 - $prefix);
                $out[$cidr] = $cidr;
            }
        }
    }
    if (count($out) > $maxNetworks) {
        throw new RuntimeException(t('Za dużo sieci dodatkowych: najwyżej {n}.', ['n' => $maxNetworks]));
    }
    if ($total > $maxAddresses) {
        throw new RuntimeException(t('Sieci dodatkowe mają razem {count} adresów, najwyżej {n}.', ['count' => $total, 'n' => $maxAddresses]));
    }
    return array_values($out);
}

/** Sieci dodatkowe celu skanu (puste, gdy brak, błędne albo typ urządzenia ich nie obsługuje). @return string[] */
function discovery_sweep_networks(array $target): array
{
    if (!in_array((string) ($target['device_type'] ?? ''), DISCOVERY_SWEEP_TYPES, true) || (string) ($target['connection_type'] ?? '') !== 'ssh') {
        return [];
    }
    try {
        return discovery_sweep_parse((string) ($target['extra_networks'] ?? ''));
    } catch (RuntimeException $e) {
        return [];
    }
}

/**
 * Skrypt sh dla urządzenia: ping (fping albo równoległe ping), potem porty TCP hostów, które odpowiedziały.
 * $workers > 1: tyle procesów naraz, każdy na innych adresach (adres modulo liczba procesów) i innych hostach przy portach.
 */
function discovery_sweep_script(array $nets, int $workers = 1): string
{
    $workers = max(1, min(16, $workers));
    $ranges = [];
    foreach ($nets as $cidr) {
        [$addr, $prefix] = explode('/', $cidr);
        $start = ip2long($addr);
        $end = $start + 2 ** (32 - (int) $prefix) - 1;
        if ((int) $prefix < 31) {
            [$start, $end] = [$start + 1, $end - 1];      // bez adresu sieci i rozgłoszeniowego
        }
        $ranges[] = $start . ':' . $end;
    }
    $cidrs = implode(' ', $nets);
    $ranges = implode(' ', $ranges);
    $ports = implode(' ', array_keys(discovery_tcp_ports()));
    $pingBudget = DISCOVERY_SWEEP_PING_SECONDS;
    $totalBudget = DISCOVERY_SWEEP_TOTAL_SECONDS;
    $portHosts = DISCOVERY_SWEEP_PORT_HOSTS * $workers;
    $details = discovery_sweep_details_script();
    return <<<SH
D=/tmp/sysmon-sweep-\$\$; rm -rf "\$D"; mkdir -p "\$D" && cd "\$D" || exit 1
T0=\$(date +%s); END=\$((T0 + {$pingBudget})); END2=\$((T0 + {$totalBudget})); W={$workers}
FP=0
if command -v fping >/dev/null 2>&1; then
  FP=1; : > alive
  for c in {$cidrs}; do fping -a -r 1 -t 500 -i 1 -g "\$c" >> alive 2>/dev/null; [ \$? -ge 3 ] && FP=0; done
fi
echo "@@M \$FP"
echo "@@P \$W"
sweep() {
  k=\$1; mkdir -p "\$D/w\$k" && cd "\$D/w\$k" || return; STOP=0; n=0; : > hits
  batch() { wait; cat p.* 2>/dev/null | grep -i "ttl=" >> hits; rm -f p.*; n=0; [ "\$(date +%s)" -ge "\$END" ] && STOP=1; }
  one() { ping -c 1 -W 1 "\$1" > "p.\$1" 2>&1 & n=\$((n + 1)); [ \$n -ge 256 ] && batch; }
  if [ \$FP = 1 ]; then
    j=0
    while read ip; do [ \$STOP = 1 ] && break; [ \$((j % W)) -eq \$k ] && one "\$ip"; j=\$((j + 1)); done < "\$D/alive"
  else
    for r in {$ranges}; do
      i=\${r%:*}; e=\${r#*:}
      while [ \$i -le \$e ] && [ \$STOP = 0 ]; do [ \$((i % W)) -eq \$k ] && one "\$((i >> 24 & 255)).\$((i >> 16 & 255)).\$((i >> 8 & 255)).\$((i & 255))"; i=\$((i + 1)); done
    done
  fi
  batch
  echo \$STOP > stop
}
k=0; while [ \$k -lt \$W ]; do ( sweep \$k ) & k=\$((k + 1)); done; wait
cd "\$D"; cat w*/hits > hits 2>/dev/null; STOP=0; grep -q 1 w*/stop 2>/dev/null && STOP=1
echo "@@S \$STOP"
sed 's/^/@@H /' hits
if command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then PC=bash; elif command -v nc >/dev/null 2>&1; then PC=nc; else PC=; fi
echo "@@T \$PC"
chk() { if [ "\$PC" = bash ]; then timeout 2 bash -c ": </dev/tcp/\$1/\$2" >/dev/null 2>&1; else nc -z -w 1 "\$1" "\$2" >/dev/null 2>&1; fi; }
if [ -n "\$PC" ]; then
  sed -n 's/.*from \\([^ :]* (\\)\\{0,1\\}\\([0-9][0-9.]*\\)[):].*/\\2/p' hits | sort -u | head -{$portHosts} > targets
  ports() {
    k=\$1; j=0; m=0
    while read ip; do
      [ "\$(date +%s)" -ge "\$END2" ] && break
      [ \$((j % W)) -eq \$k ] || { j=\$((j + 1)); continue; }
      j=\$((j + 1)); echo "@@C \$ip"
      for p in {$ports}; do ( chk "\$ip" "\$p" && echo "\$ip \$p" >> "\$D/open" ) & done
      m=\$((m + 1)); [ \$((m % 4)) -eq 0 ] && wait
    done < "\$D/targets"
    wait
  }
  k=0; while [ \$k -lt \$W ]; do ports \$k > "c.\$k" & k=\$((k + 1)); done; wait
  cat c.* 2>/dev/null
  sed 's/^/@@O /' open 2>/dev/null
fi
{$details}
cd /; rm -rf "\$D"
SH;
}

/**
 * Druga część skryptu przeszukania: na otwartych portach urządzenie samo czyta baner usługi (SSH, FTP, SMTP…), certyfikat
 * TLS (openssl) i początek strony WWW (curl, a bez niego openssl / bash). Wyniki idą w base64: @@B (baner), @@X (PEM
 * certyfikatu), @@W (odpowiedź HTTP). Portal rozpoznaje je tymi samymi regułami co przy skanie z portalu.
 */
function discovery_sweep_details_script(): string
{
    $banner = implode(' ', DISCOVERY_SWEEP_BANNER_PORTS);
    $tls = implode(' ', FINGERPRINT_TLS_PORTS);
    $http = implode(' ', FINGERPRINT_HTTP_PORTS);
    $all = $banner . ' ' . $tls . ' ' . $http;
    $budget = DISCOVERY_SWEEP_TOTAL_SECONDS + DISCOVERY_SWEEP_DETAIL_SECONDS;
    $bytes = DISCOVERY_SWEEP_HTTP_BYTES;
    return <<<SH
END3=\$((T0 + {$budget}))
B64=0; command -v base64 >/dev/null 2>&1 && command -v tr >/dev/null 2>&1 && B64=1
OS=0; command -v openssl >/dev/null 2>&1 && OS=1
CU=0; command -v curl >/dev/null 2>&1 && CU=1
echo "@@D \$B64 \$OS \$CU"
RQ='GET / HTTP/1.0\\r\\nHost: %s\\r\\nUser-Agent: SIEMDB\\r\\nAccept: text/html\\r\\nConnection: close\\r\\n\\r\\n'; export RQ
enc() { base64 | tr -d '\\n'; }
ban() {
  if [ "\$PC" = bash ]; then timeout 2 bash -c 'exec 3<>/dev/tcp/\$0/\$1 && dd bs=200 count=1 <&3 2>/dev/null' "\$1" "\$2"
  else nc -w 2 "\$1" "\$2" </dev/null 2>/dev/null | dd bs=200 count=1 2>/dev/null; fi
}
web() {
  if [ \$CU = 1 ]; then
    u=http; [ "\$3" = 1 ] && u=https
    curl -sk --http1.1 -m 4 -i -A SIEMDB -H 'Accept: text/html' "\$u://\$1:\$2/" 2>/dev/null | head -c {$bytes}
  elif [ "\$3" = 1 ]; then
    [ \$OS = 1 ] && printf "\$RQ" "\$1" | timeout 4 openssl s_client -quiet -connect "\$1:\$2" 2>/dev/null | head -c {$bytes}
  elif [ "\$PC" = bash ]; then
    timeout 4 bash -c 'exec 3<>/dev/tcp/\$0/\$1 && printf "\$RQ" "\$0" >&3 && head -c {$bytes} <&3' "\$1" "\$2" 2>/dev/null
  else
    printf "\$RQ" "\$1" | nc -w 3 "\$1" "\$2" 2>/dev/null | head -c {$bytes}
  fi
}
det() {
  case " {$banner} " in *" \$2 "*) b=\$(ban "\$1" "\$2" | enc); [ -n "\$b" ] && echo "@@B \$1 \$2 \$b";; esac
  case " {$tls} " in *" \$2 "*)
    if [ \$OS = 1 ]; then x=\$(timeout 4 openssl s_client -connect "\$1:\$2" </dev/null 2>/dev/null | openssl x509 2>/dev/null | enc); [ -n "\$x" ] && echo "@@X \$1 \$2 \$x"; fi
    w=\$(web "\$1" "\$2" 1 | enc); [ -n "\$w" ] && echo "@@W \$1 \$2 1 \$w";;
  esac
  case " {$http} " in *" \$2 "*) w=\$(web "\$1" "\$2" 0 | enc); [ -n "\$w" ] && echo "@@W \$1 \$2 0 \$w";; esac
}
if [ \$B64 = 1 ] && [ -n "\$PC" ] && [ -s open ]; then
  k=0
  while read ip p; do
    [ "\$(date +%s)" -ge "\$END3" ] && break
    case " {$all} " in *" \$p "*) ;; *) continue;; esac
    det "\$ip" "\$p" > "d.\$ip.\$p" 2>/dev/null &
    k=\$((k + 1)); [ \$((k % 8)) -eq 0 ] && { wait; cat d.* 2>/dev/null; rm -f d.*; }
  done < open
  wait; cat d.* 2>/dev/null; rm -f d.*
fi
SH;
}

/**
 * Certyfikat TLS / strona WWW z banerów portów: nazwa hosta z CN (gdy żadne inne źródło jej nie zna) i producent
 * urządzenia (gdy pusty). Wspólne dla skanu z portalu, sondy i agenta relay.
 */
function discovery_apply_fingerprint(PDO $pdo, array &$row, array $banners, string &$hostname, string &$hostnameSource): void
{
    foreach ($banners as $text) {
        if ($hostname === '' && function_exists('fingerprint_hostname') && ($cn = fingerprint_hostname((string) $text)) !== '') {
            [$hostname, $hostnameSource] = [$cn, 'certyfikat TLS'];
        }
        $found = function_exists('fingerprint_identify') ? fingerprint_identify((string) $text) : null;
        if ($found && trim((string) ($row['device_vendor'] ?? '')) === '') {
            $pdo->prepare("UPDATE discovered_hosts SET device_vendor = ? WHERE id = ? AND COALESCE(device_vendor, '') = ''")->execute([mb_substr($found['vendor'], 0, 120), (int) $row['id']]);
            $row['device_vendor'] = $found['vendor'];
        }
    }
}

/** Czy adres IPv4 należy do którejś z sieci (CIDR). */
function discovery_sweep_in_nets(string $ip, array $nets): bool
{
    $long = ip2long($ip);
    if ($long === false) {
        return false;
    }
    foreach ($nets as $cidr) {
        [$addr, $prefix] = explode('/', $cidr);
        $mask = ~((1 << (32 - (int) $prefix)) - 1) & 0xFFFFFFFF;
        if (($long & $mask) === (ip2long($addr) & $mask)) {
            return true;
        }
    }
    return false;
}

/**
 * Wynik skryptu: ['hosts' => [ip => [ok, ttl, rtt]], 'ports' => [ip => [port => baner]], 'fping' => bool, 'stopped' => bool,
 * 'port_tool' => str, 'tools' => [base64, openssl, curl] albo null, 'details' => liczba portów z banerem / certyfikatem / stroną].
 */
function discovery_sweep_parse_output(string $out, array $nets): array
{
    $res = ['hosts' => [], 'ports' => [], 'fping' => false, 'stopped' => false, 'port_tool' => '', 'tools' => null, 'details' => 0];
    $detail = [];
    foreach (preg_split('/\R/', $out) as $line) {
        if (preg_match('/^@@H .*?from (?:\S+ \()?(\d+\.\d+\.\d+\.\d+)\)?:?.*?ttl=(\d+)(?:.*?time[=<]\s*([\d.]+))?/i', $line, $m)) {
            if (discovery_sweep_in_nets($m[1], $nets) && !isset($res['hosts'][$m[1]])) {
                $res['hosts'][$m[1]] = ['ok' => true, 'ttl' => (int) $m[2], 'rtt' => isset($m[3]) && $m[3] !== '' ? (float) $m[3] : null];
            }
        } elseif (preg_match('/^@@C (\d+\.\d+\.\d+\.\d+)\s*$/', $line, $m)) {
            $res['ports'][$m[1]] ??= [];
        } elseif (preg_match('/^@@O (\d+\.\d+\.\d+\.\d+) (\d+)\s*$/', $line, $m)) {
            $res['ports'][$m[1]][(int) $m[2]] = '';
        } elseif (preg_match('/^@@M (\d)/', $line, $m)) {
            $res['fping'] = $m[1] === '1';
        } elseif (preg_match('/^@@S (\d)/', $line, $m)) {
            $res['stopped'] = $m[1] === '1';
        } elseif (preg_match('/^@@T (\S*)/', $line, $m)) {
            $res['port_tool'] = $m[1];
        } elseif (preg_match('/^@@D (\d) (\d) (\d)/', $line, $m)) {
            $res['tools'] = ['base64' => $m[1] === '1', 'openssl' => $m[2] === '1', 'curl' => $m[3] === '1'];
        } elseif (preg_match('/^@@([BXW]) (\d+\.\d+\.\d+\.\d+) (\d+) (?:([01]) )?([A-Za-z0-9+\/=]+)\s*$/', $line, $m)) {
            $raw = base64_decode($m[5], true);
            if ($raw !== false && $raw !== '') {
                $detail[$m[2]][(int) $m[3]][$m[1]] = match ($m[1]) {
                    'B' => mb_substr(trim((string) preg_replace('/[^\x20-\x7E]+/', ' ', $raw)), 0, 200),
                    'X' => function_exists('fingerprint_tls_text') ? fingerprint_tls_text($raw) : '',
                    'W' => function_exists('fingerprint_http_text') ? fingerprint_http_text($raw, $m[4] === '1') : '',
                };
            }
        }
    }
    $res['ports'] = array_intersect_key($res['ports'], $res['hosts']);
    // Baner portu: jak przy skanie z portalu - certyfikat, a gdy nic nie mówi, strona po HTTPS.
    foreach ($detail as $ip => $byPort) {
        foreach ($byPort as $port => $d) {
            if (!isset($res['ports'][$ip][$port])) {
                continue;
            }
            $tls = (string) ($d['X'] ?? '');
            $web = (string) ($d['W'] ?? '');
            $banner = (string) ($d['B'] ?? '');
            if ($tls !== '') {
                $banner = ($web === '' || (function_exists('fingerprint_identify') && fingerprint_identify($tls))) ? $tls : mb_substr($tls . ' | ' . substr($web, 7), 0, 250);
            } elseif ($web !== '') {
                $banner = $web;
            }
            if ($banner !== '') {
                $res['ports'][$ip][$port] = $banner;
                $res['details']++;
            }
        }
    }
    return $res;
}

/**
 * Przeszukanie sieci dodatkowych z urządzenia (sesja SSH skanu). Zwraca dane do zapisu (discovery_sweep_store) albo
 * null, gdy urządzenie nie ma sieci dodatkowych. Działa tak samo na portalu, w sondzie i w agencie relay.
 */
function discovery_sweep_collect(array &$ctx): ?array
{
    $nets = discovery_sweep_networks($ctx['target']);
    if (!$nets) {
        return null;
    }
    $started = microtime(true);
    scan_log($ctx, 'Sieci dodatkowe: przeszukuję z urządzenia ' . implode(', ', $nets) . '.');
    $workers = max(1, min(16, (int) ($ctx['target']['sweep_workers_run'] ?? 1)));
    if ($workers > 1) {
        scan_log($ctx, 'Sieci dodatkowe: ' . $workers . ' procesy naraz, każdy na innych adresach.');
    }
    $res = scan_ssh_exec($ctx, 'sh -s', discovery_sweep_script($nets, $workers) . "\n", DISCOVERY_SWEEP_TOTAL_SECONDS + DISCOVERY_SWEEP_DETAIL_SECONDS + 60);
    $data = discovery_sweep_parse_output((string) $res['stdout'], $nets);
    $open = array_sum(array_map('count', $data['ports']));
    scan_log($ctx, 'Sieci dodatkowe: ping ' . ($data['fping'] ? '(fping)' : '(ping)') . ' – odpowiada ' . count($data['hosts'])
        . ', porty sprawdzone na ' . count($data['ports']) . ($data['port_tool'] === '' ? ' (brak bash i nc na urządzeniu – porty pominięte)' : '')
        . ', otwartych ' . $open . ', z banerem / certyfikatem / stroną WWW ' . $data['details'] . ' (' . round(microtime(true) - $started, 1) . ' s).');
    $tools = $data['tools'] ?? null;
    if ($open > 0 && $tools !== null) {
        $missing = array_keys(array_filter($tools, fn ($has) => !$has));
        if ($missing) {
            scan_log($ctx, 'Sieci dodatkowe: na urządzeniu brak ' . implode(', ', $missing) . ' – ' . (in_array('base64', $missing, true) ? 'banery i certyfikaty pominięte.' : 'część banerów / certyfikatów pominięta.'));
        }
    }
    if ($data['stopped']) {
        $ctx['warnings'][] = 'Sieci dodatkowe: nie zdążono spingować wszystkich adresów (limit czasu) – zainstaluj fping na urządzeniu albo zmniejsz sieci.';
    }
    return ['kind' => 'netsweep', 'networks' => $nets] + $data;
}

/** Zapis wyniku przeszukania sieci dodatkowych: hosty do „Wykrytych hostów”, z pingiem i portami z urządzenia. */
function discovery_sweep_store(array &$ctx, array $data): ?array
{
    $nets = discovery_sweep_networks($ctx['target']);
    if (!$nets) {
        return null;
    }
    if (function_exists('sweep_mark_done') && !empty($data)) {
        sweep_mark_done((int) ($ctx['target']['id'] ?? 0));
    }
    $hosts = [];
    $candidates = [];
    foreach (is_array($data['hosts'] ?? null) ? $data['hosts'] : [] as $ip => $ping) {
        $ip = (string) $ip;
        if (!is_array($ping) || !discovery_scannable_ip($ip) || !discovery_sweep_in_nets($ip, $nets)) {
            continue;
        }
        if (count($candidates) >= 4096) {
            break;
        }
        $hosts[$ip] = ['ok' => true, 'ttl' => isset($ping['ttl']) && is_numeric($ping['ttl']) ? (int) $ping['ttl'] : null, 'rtt' => isset($ping['rtt']) && is_numeric($ping['rtt']) ? (float) $ping['rtt'] : null];
        $candidates[$ip] = ['mac' => '', 'hostname' => '', 'hostname_source' => '', 'description' => '', 'via' => 'sieć dodatkowa przeszukana z urządzenia'];
    }
    $ports = [];
    foreach (is_array($data['ports'] ?? null) ? $data['ports'] : [] as $ip => $open) {
        if (isset($hosts[(string) $ip]) && is_array($open)) {
            foreach ($open as $port => $banner) {
                if ((int) $port > 0 && (int) $port < 65536) {
                    $ports[(string) $ip][(int) $port] = mb_substr(trim((string) preg_replace('/[^\P{C}]+/u', ' ', is_scalar($banner) ? (string) $banner : '')), 0, 250);
                }
            }
        }
    }
    if (!$candidates) {
        scan_log($ctx, 'Sieci dodatkowe: żaden host nie odpowiedział na ping.');
        return ['message' => 'Sieci dodatkowe: brak odpowiadających hostów.', 'summary' => ['hosts' => 0]];
    }
    return discovery_run_for_target($ctx, ['sweep' => true, 'candidates' => $candidates, 'pings' => $hosts, 'ports' => $ports, 'label' => (string) $ctx['target']['name']]);
}

/* ====================== Panele ====================== */

/**
 * Kto skanuje ten host: cele skanu z tym adresem albo przypisane do jego elementu w ewidencji.
 * Pokazuje sondę (agenta relay albo portal) - przy agencie łańcucha to właśnie on zebrał dane.
 */
function discovery_scanners_html(PDO $pdo, array $host): string
{
    $sql = 'SELECT t.name, t.probe_id, t.host, t.last_scan_at, t.last_status, p.name AS probe_name, p.relay_agent_id
        FROM scan_targets t LEFT JOIN scan_probes p ON p.id = t.probe_id WHERE t.host = ?';
    $params = [$host['ip']];
    if (!empty($host['entity_type'])) {
        $sql .= ' OR (t.linked_type = ? AND t.linked_id = ?)';
        array_push($params, (string) $host['entity_type'], (int) $host['entity_id']);
    }
    $stmt = $pdo->prepare($sql . ' ORDER BY t.name');
    $stmt->execute($params);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $lines = [];
    foreach ($rows as $row) {
        if ((string) $row['host'] === (string) $host['ip'] && host_net_for_probe((int) $row['probe_id']) !== (string) $host['net']) {
            continue;   // ten sam adres w innej sieci
        }
        $probe = $row['relay_agent_id'] ? 'agent ' . $row['relay_agent_id'] : ($row['probe_name'] ?: 'portal SIEMDB');
        $lines[] = '<strong>' . e($probe) . '</strong> <span class="text-muted">· ' . te('skan celu') . ': ' . e((string) $row['name']) . ' · '
             . e((string) ($row['last_scan_at'] ?: t('jeszcze nie'))) . ' · ' . e((string) ($row['last_status'] ?: '-')) . '</span>';
    }
    // Wykrycie otoczenia: host widziany z agenta (ping, ARP) albo z urządzenia skanowanego przez portal.
    $obs = $pdo->prepare('SELECT source_label, seen_via, ping_ok, checked_at FROM discovered_host_observations WHERE discovered_host_id = ? ORDER BY checked_at DESC');
    $obs->execute([(int) $host['id']]);
    foreach ($obs->fetchAll(PDO::FETCH_ASSOC) as $o) {
        $label = (string) $o['source_label'];
        $who = str_starts_with($label, 'agent ') ? 'agent ' . substr($label, 6) : ($label === DISCOVERY_PORTAL_LABEL ? $label : t('portal SIEMDB (wykrycie z') . ' ' . $label . ')');
        $lines[] = '<strong>' . e($who) . '</strong> <span class="text-muted">· ' . te('wykrycie') . ': ' . e((string) $o['seen_via'])
             . ' · ' . ($o['ping_ok'] === null ? te('bez pingu') : ((int) $o['ping_ok'] === 1 ? te('odpowiada') : te('brak odpowiedzi na ping'))) . ' · ' . e((string) $o['checked_at']) . '</span>';
    }
    if (!$lines) {
        return '<span class="text-muted">' . te('żaden skan ani wykrycie nie obejmuje tego hosta') . '</span>';
    }
    return implode('<br>', $lines);
}

/**
 * Wykryty host o tym adresie. $nets: sieci w kolejności ważności (host_nets.php); null = sieć portalu, a gdy tam go nie ma - dowolna.
 * Znany MAC ma pierwszeństwo przed siecią.
 */
function discovery_host_for_ip(string $ip, ?array $nets = null, string $mac = ''): ?array
{
    static $cache = null;
    if ($cache === null) {
        $cache = [];
        $byId = [];
        foreach (db()->query('SELECT * FROM discovered_hosts ORDER BY net, id') as $row) {
            $cache[$row['ip']][$row['net']] = $row;
            $byId[(int) $row['id']] = $row;
        }
        // adresy dodatkowe scalonych hostów prowadzą do wpisu głównego
        foreach (hostmerge_alias_map() as $net => $aliases) {
            foreach ($aliases as $aliasIp => $mainId) {
                if (isset($byId[$mainId])) {
                    $cache[$aliasIp][$net] ??= $byId[$mainId];
                }
            }
        }
    }
    $rows = $cache[$ip] ?? [];
    if ($rows && discovery_mac_usable($mac)) {
        foreach ($rows as $row) {
            if (strcasecmp((string) $row['mac'], $mac) === 0) {
                return $row;
            }
        }
    }
    foreach ($nets ?? [''] as $net) {
        if (isset($rows[$net])) {
            return $rows[$net];
        }
    }
    return $nets === null && $rows ? reset($rows) : null;
}

function discovery_confidence_badge(array $host): string
{
    if (($host['os_guess'] ?? '') === '' && ($host['device_kind'] ?? '') === '') {
        return '';
    }
    if ($host['os_confidence'] === 'confirmed') {
        return '<span class="badge badge-success" title="' . e(td((string) $host['guess_reason'])) . '"><i class="fas fa-check mr-1"></i>' . te('potwierdzone') . '</span>';
    }
    return '<span class="badge badge-warning" title="' . e(td((string) $host['guess_reason'])) . '"><i class="fas fa-question mr-1"></i>' . te('przypuszczenie') . '</span>';
}

function discovery_ping_badge(?array $host): string
{
    if (!$host || $host['last_ping_ok'] === null) {
        return '';
    }
    return (int) $host['last_ping_ok'] === 1
        ? '<span class="badge badge-success" title="' . te('ostatnio') . ' ' . e((string) $host['last_ping_at']) . '"><i class="fas fa-check mr-1"></i>ping' . ($host['ttl'] ? ' · TTL ' . (int) $host['ttl'] : '') . '</span>'
        : '<span class="badge badge-secondary" title="' . te('ostatnio') . ' ' . e((string) $host['last_ping_at']) . '"><i class="fas fa-times mr-1"></i>' . te('brak odpowiedzi') . '</span>';
}

/** Proces przy porcie nasłuchującym: nazwa (gdy inna niż usługa), jednostka systemd, użytkownik, program i polecenie. */
function discovery_port_process_html(array $row, string $service): string
{
    $name = trim((string) ($row['process_name'] ?? ''));
    $unit = trim((string) ($row['process_unit'] ?? ''));
    $user = trim((string) ($row['process_user'] ?? ''));
    $path = trim((string) ($row['process_path'] ?? ''));
    $cmd = trim((string) ($row['process_cmd'] ?? ''));
    $parts = [];
    if ($name !== '' && $name !== $service) {
        $parts[] = '<strong>' . e($name) . '</strong>';
    }
    if ($unit !== '' && $unit !== $service . '.service') {
        $parts[] = '<span class="badge badge-light border font-weight-normal" title="' . te('jednostka systemd') . '"><i class="fas fa-cogs mr-1"></i>' . e($unit) . '</span>';
    }
    if ($user !== '') {
        $parts[] = '<span class="badge badge-light border font-weight-normal" title="' . te('użytkownik procesu') . '"><i class="fas fa-user mr-1"></i>' . e($user) . '</span>';
    }
    $html = $parts ? ($service !== '' ? '<br>' : '') . implode(' ', $parts) : '';
    if ($path !== '' || $cmd !== '') {
        $html .= '<br><code class="small"' . ($cmd !== '' ? ' title="' . e($cmd) . '"' : '') . '>' . e($path !== '' ? $path : mb_substr($cmd, 0, 80)) . '</code>';
    }
    return $html;
}

/**
 * Porty elementu z informacją, skąd są widoczne. Ten sam port z kilku punktów widzenia to jedna linia
 * z listą punktów; port nasłuchujący lokalnie (z agenta) jest oznaczony osobno.
 */
function render_discovered_ports_panel(string $type, int $id): string
{
    $column = ['virtual_machines' => 'virtual_machine_id', 'physical_servers' => 'physical_server_id', 'hypervisors' => 'hypervisor_id', 'network_devices' => 'network_device_id'][$type] ?? null;
    if (!$column) {
        return '';
    }
    $stmt = db()->prepare("SELECT p.* FROM discovered_ports p LEFT JOIN discovered_hosts h ON h.id = p.discovered_host_id WHERE p.{$column} = ? OR (h.entity_type = ? AND h.entity_id = ?) ORDER BY p.protocol, p.port, p.ip_address, p.source");
    $stmt->execute([$id, $type, $id]);
    $deep = function_exists('render_deepscan_entity_block') ? render_deepscan_entity_block($type, $id) : '';
    $groups = [];
    foreach ($stmt->fetchAll() as $row) {
        $groups[$row['protocol'] . '/' . $row['port']][(int) $row['id']] = $row;
    }
    if (!$groups) {
        return $deep . '<p class="text-muted mb-0">' . te('Brak wykrytych portów. Porty nasłuchujące zbiera agent w systemie, a porty widoczne z sieci - skan otoczenia (Ustawienia → Agenty → Agenty skanujące → „Użyj do skanowania otoczenia”).') . '</p>';
    }
    $sourceLabels = ['agent' => t('agent w systemie'), 'scan' => t('skan otoczenia'), 'manual' => t('ręcznie')];
    $containerPorts = function_exists('containers_port_map') ? containers_port_map($type, $id) : [];

    ob_start();
    echo $deep;
    ?>
    <div class="table-responsive" id="discovered-ports">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th><?= te('Port') ?></th><th><?= te('Usługa') ?></th><th><?= te('Adres') ?></th><th><?= te('Widziany z / stan') ?></th><th><?= te('Źródło') ?></th><th><?= te('Ostatnio') ?></th><th><?= te('Uwagi') ?></th></tr></thead>
            <tbody>
            <?php foreach ($groups as $key => $rows): ?>
                <?php
                $first = reset($rows);
                $service = '';
                $banner = '';
                $process = null;
                foreach ($rows as $row) {
                    $service = $service ?: (string) $row['service_name'];
                    $banner = $banner ?: (string) ($row['banner'] ?? '');
                    if (!$process && trim((string) ($row['process_name'] ?? '') . ($row['process_unit'] ?? '') . ($row['process_path'] ?? '') . ($row['process_user'] ?? '')) !== '') {
                        $process = $row;
                    }
                }
                if ($process && preg_match('/^(uid|ino):\d+$/', $service)) {
                    $service = '';     // stary zapis z ss bez nazwy procesu - zastępuje go opis procesu niżej
                }
                ?>
                <tr>
                    <td class="text-nowrap"><strong><?= (int) $first['port'] ?></strong><span class="text-muted">/<?= e($first['protocol']) ?></span></td>
                    <td class="text-wrap"><?= e($service) ?><?= $process ? discovery_port_process_html($process, $service) : '' ?><?= $banner !== '' ? '<br><span class="text-muted small">' . e($banner) . '</span>' : '' ?>
                        <?php if ($ct = $containerPorts[$key] ?? null): ?><div class="small"><a href="#tab-containers" class="badge badge-light border" data-toggle="tab-link"><i class="fab fa-docker mr-1"></i><?= te('kontener') ?> <?= e($ct['name']) ?></a><?= $ct['image'] ? ' <span class="text-muted">' . e(containers_image_short((string) $ct['image'])) . '</span>' : '' ?></div><?php endif; ?></td>
                    <td><?php foreach (array_unique(array_filter(array_column($rows, 'ip_address'))) as $ip): ?><div><?= ip_link($ip, false) ?></div><?php endforeach; ?></td>
                    <td>
                        <?php foreach ($rows as $row): ?>
                            <div class="text-nowrap">
                                <?php if ($row['source'] === 'agent'): ?>
                                    <span class="badge badge-info"><i class="fas fa-headphones mr-1"></i><?= te('nasłuchuje lokalnie') ?></span>
                                <?php elseif (($row['state'] ?? 'open') === 'closed'): ?>
                                    <span class="badge badge-secondary"><i class="fas fa-times mr-1"></i><?= te('zamknięty z:') ?> <?= e(td((string) ($row['seen_from'] ?: '?'))) ?></span>
                                <?php else: ?>
                                    <span class="badge badge-success"><i class="fas fa-door-open mr-1"></i><?= te('otwarty z:') ?> <?= e(td((string) ($row['seen_from'] ?: t('nie podano')))) ?></span>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </td>
                    <td class="small"><?= e(implode(', ', array_unique(array_map(fn ($r) => $sourceLabels[$r['source']] ?? $r['source'], $rows)))) ?></td>
                    <td class="small text-muted text-nowrap"><?= e((string) max(array_column($rows, 'last_seen_at'))) ?></td>
                    <td class="small text-muted text-wrap"><?php foreach ($rows as $row): ?><?php if ($row['source'] !== 'agent' && $row['notes']): ?><div><?= e(td((string) $row['notes'])) ?></div><?php endif; ?><?php endforeach; ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <p class="small text-muted mt-2 mb-0"><i class="fas fa-info-circle mr-1"></i><?= te('„') ?><?= te('Nasłuchuje lokalnie” to port otwarty w systemie (z agenta). „Otwarty z: …” oznacza, że z tego miejsca sieci dało się z nim połączyć - z innej strony ten sam port może być zablokowany.') ?></p>
    <?php
    return (string) ob_get_clean();
}
