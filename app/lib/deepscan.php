<?php

/**
 * Skan głęboki wykrytego hosta - dokładniejsze rozpoznanie niż zwykły skan otoczenia.
 *
 *  - włączany osobno dla każdego hosta (domyślnie wyłączony) albo jednorazowo przyciskiem "Skanuj głęboko teraz",
 *  - wykonują go osobne procesy (cli/deep-scan.php), kilka naraz - liczba w Ustawieniach,
 *  - zawsze działają sondy wbudowane (szeroka lista portów TCP z banerami, nagłówki i tytuły stron WWW,
 *    certyfikat TLS, pytanie o wersję do interfejsu VMware, SNMP),
 *  - jeśli w obrazie jest program nmap, dochodzi rozpoznanie wersji usług (-sV) i - gdy ma uprawnienia - systemu (-O).
 *
 * Wszystko wyłącznie do odczytu i tylko pod zwykłe adresy IPv4 hostów.
 */

const DEEPSCAN_SEEN_FROM = 'skan głęboki (portal SIEMDB)';
const DEEPSCAN_STALE_SECONDS = 1800;   // po tym czasie "w trakcie" uznajemy za przerwane (proces padł)

/* ====================== Schemat i ustawienia ====================== */

function migrate_deepscan(PDO $pdo): void
{
    static $checked = false;
    if ($checked) {
        return;
    }
    $checked = true;
    $have = [];
    foreach ($pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'discovered_hosts'") as $row) {
        $have[$row['COLUMN_NAME']] = true;
    }
    if (!$have) {
        return;
    }
    $add = [
        'deep_scan' => 'TINYINT(1) NOT NULL DEFAULT 0',
        'deep_override' => 'TINYINT(1) NOT NULL DEFAULT 0',
        'deep_requested_at' => 'DATETIME NULL',
        'deep_started_at' => 'DATETIME NULL',
        'deep_scanned_at' => 'DATETIME NULL',
        'deep_status' => 'VARCHAR(20) NULL',
        'deep_summary' => 'VARCHAR(255) NULL',
        'deep_os' => 'VARCHAR(120) NULL',
        'deep_kind' => 'VARCHAR(40) NULL',
        'deep_reason' => 'VARCHAR(255) NULL',
        'deep_json' => 'MEDIUMTEXT NULL',
    ];
    foreach ($add as $column => $definition) {
        if (!isset($have[$column])) {
            try {
                $pdo->exec("ALTER TABLE discovered_hosts ADD COLUMN {$column} {$definition}");
            } catch (Throwable $e) {
                // równoległe żądanie dodało kolumnę
            }
        }
    }
    if (!isset($have['deep_scan'])) {
        try {
            $pdo->exec('ALTER TABLE discovered_hosts ADD INDEX idx_discovered_hosts_deep (deep_scan, deep_scanned_at)');
        } catch (Throwable $e) {
            // indeks już jest
        }
    }
}

/** Ustawienia skanu głębokiego (z wartościami domyślnymi i w bezpiecznych granicach). */
function deepscan_config(): array
{
    $communities = preg_split('/[\s,;]+/', (string) setting_get('deep_scan_snmp_communities', 'public'), -1, PREG_SPLIT_NO_EMPTY) ?: [];
    return [
        'workers' => max(1, min(16, setting_int('deep_scan_workers', 3))),
        'interval_days' => max(0, min(365, setting_int('deep_scan_interval_days', 7))),
        'host_timeout' => max(30, min(900, setting_int('deep_scan_host_timeout', 180))),
        'use_nmap' => setting_get('deep_scan_use_nmap', '1') === '1',
        'os_detect' => setting_get('deep_scan_os_detect', '1') === '1',
        'communities' => array_slice($communities, 0, 5),
    ];
}

/** Ścieżka programu nmap w obrazie albo '' (wtedy działają tylko sondy wbudowane). */
function deepscan_nmap_path(): string
{
    static $path = null;
    if ($path === null) {
        $path = '';
        foreach (['/usr/bin/nmap', '/usr/local/bin/nmap', '/opt/homebrew/bin/nmap'] as $candidate) {
            if (@is_executable($candidate)) {
                $path = $candidate;
                break;
            }
        }
    }
    return $path;
}

/** Porty sprawdzane sondą wbudowaną: lista ze zwykłego skanu otoczenia + typowe porty zarządzania i usług. */
function deepscan_ports(): array
{
    return discovery_tcp_ports() + [
        20 => 'ftp-data', 37 => 'time', 49 => 'tacacs', 69 => 'tftp', 79 => 'finger', 81 => 'http-alt', 82 => 'http-alt', 88 => 'kerberos', 111 => 'rpcbind', 113 => 'ident',
        119 => 'nntp', 179 => 'bgp', 389 => 'ldap', 427 => 'svrloc', 444 => 'https-alt', 464 => 'kpasswd', 500 => 'isakmp', 512 => 'rexec', 513 => 'rlogin', 514 => 'rsh',
        541 => 'fortigate-fgfm', 548 => 'afp', 593 => 'rpc-http', 636 => 'ldaps', 646 => 'ldp', 873 => 'rsync', 990 => 'ftps', 992 => 'telnets', 1022 => 'ssh-alt', 1080 => 'socks',
        1099 => 'java-rmi', 1194 => 'openvpn', 1241 => 'nessus', 1311 => 'dell-openmanage', 1434 => 'mssql-monitor', 1494 => 'citrix-ica', 1701 => 'l2tp', 1720 => 'h323', 1723 => 'pptp',
        1900 => 'upnp', 2000 => 'cisco-sccp / bandwidth-test', 2049 => 'nfs', 2082 => 'cpanel', 2083 => 'cpanel-ssl', 2086 => 'whm', 2087 => 'whm-ssl', 2121 => 'ftp-alt', 2179 => 'hyper-v-vmrdp',
        2222 => 'ssh-alt', 2375 => 'docker', 2376 => 'docker-tls', 2379 => 'etcd', 2483 => 'oracle', 3000 => 'http-alt', 3128 => 'squid', 3260 => 'iscsi', 3268 => 'globalcatalog',
        3269 => 'globalcatalog-ssl', 3300 => 'ceph-mon', 3478 => 'stun', 3690 => 'svn', 4000 => 'http-alt', 4040 => 'http-alt', 4190 => 'sieve', 4369 => 'epmd', 4443 => 'https-alt',
        4444 => 'http-alt', 4505 => 'salt', 4506 => 'salt', 4848 => 'glassfish', 5001 => 'dsm-https / iperf', 5005 => 'http-alt', 5060 => 'sip', 5061 => 'sips', 5201 => 'iperf3',
        5222 => 'xmpp', 5269 => 'xmpp-server', 5353 => 'mdns', 5355 => 'llmnr', 5357 => 'wsdapi', 5405 => 'corosync', 5480 => 'vmware-vami', 5555 => 'adb', 5601 => 'kibana',
        5666 => 'nrpe', 5672 => 'amqp', 5800 => 'vnc-http', 5901 => 'vnc-1', 5938 => 'teamviewer', 5986 => 'winrm-https', 5989 => 'wbem-https', 6000 => 'x11', 6379 => 'redis',
        6443 => 'kubernetes-api', 6556 => 'checkmk', 6667 => 'irc', 6789 => 'ceph-mon', 7000 => 'http-alt', 7001 => 'weblogic', 7070 => 'http-alt', 7443 => 'https-alt', 7547 => 'tr-069',
        7777 => 'http-alt', 8000 => 'http-alt', 8008 => 'http-alt', 8009 => 'ajp', 8010 => 'http-alt', 8081 => 'http-alt', 8082 => 'http-alt', 8083 => 'http-alt', 8086 => 'influxdb',
        8088 => 'http-alt', 8089 => 'splunk', 8090 => 'http-alt', 8096 => 'jellyfin', 8123 => 'home-assistant', 8140 => 'puppet', 8200 => 'http-alt', 8300 => 'vmware-fdm / consul',
        8333 => 'http-alt', 8444 => 'https-alt', 8500 => 'consul', 8530 => 'wsus', 8531 => 'wsus-ssl', 8729 => 'routeros-api-ssl', 8800 => 'http-alt', 8834 => 'nessus', 8880 => 'http-alt',
        8888 => 'http-alt', 9000 => 'http-alt', 9001 => 'http-alt', 9042 => 'cassandra', 9080 => 'http-alt', 9090 => 'cockpit / prometheus', 9091 => 'http-alt', 9092 => 'kafka',
        9093 => 'alertmanager', 9200 => 'elasticsearch', 9300 => 'elasticsearch-transport', 9418 => 'git', 9443 => 'https-alt', 9993 => 'zerotier', 9999 => 'http-alt', 10050 => 'zabbix-agent',
        10051 => 'zabbix-server', 10250 => 'kubelet', 11211 => 'memcached', 15672 => 'rabbitmq-mgmt', 16992 => 'intel-amt', 16993 => 'intel-amt-tls', 17988 => 'hp-ilo-vm', 27017 => 'mongodb',
        32400 => 'plex', 37777 => 'dahua-dvr', 49152 => 'upnp', 50000 => 'http-alt', 51820 => 'wireguard', 62078 => 'iphone-sync',
    ];
}

/* ====================== Kolejka ====================== */

/** Skan głęboki wykonuje portal, więc tylko hosty z jego sieci: w innej pod tym samym adresem jest inna maszyna. */
function deepscan_possible(array $host): bool
{
    return discovery_scannable_ip((string) $host['ip']) && (string) ($host['net'] ?? '') === '';
}

/** Warunek SQL "ten host czeka na skan głęboki" + parametry. */
function deepscan_due_sql(array $config, string $now): array
{
    $sql = '(deep_requested_at IS NOT NULL';
    $params = [];
    if ($config['interval_days'] > 0) {
        $sql .= " OR (deep_scan = 1 AND status <> 'ignored' AND (deep_scanned_at IS NULL OR deep_scanned_at < ?))";
        $params[] = date('Y-m-d H:i:s', strtotime($now) - $config['interval_days'] * 86400);
    } else {
        $sql .= " OR (deep_scan = 1 AND status <> 'ignored' AND deep_scanned_at IS NULL)";
    }
    // Skanuje portal, a w innej sieci pod tym adresem jest inny host.
    $sql .= ") AND net = '' AND (deep_status IS NULL OR deep_status <> 'running' OR deep_started_at IS NULL OR deep_started_at < ?)";
    $params[] = date('Y-m-d H:i:s', strtotime($now) - DEEPSCAN_STALE_SECONDS);
    return [$sql, $params];
}

function deepscan_due_count(PDO $pdo, ?array $config = null): int
{
    [$sql, $params] = deepscan_due_sql($config ?? deepscan_config(), date('Y-m-d H:i:s'));
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM discovered_hosts WHERE ' . $sql);
    $stmt->execute($params);
    return (int) $stmt->fetchColumn();
}

/** Bierze z kolejki jeden host tak, żeby dwa procesy nie dostały tego samego. Zwraca wiersz hosta albo null. */
function deepscan_claim(PDO $pdo, ?array $config = null): ?array
{
    $config ??= deepscan_config();
    for ($attempt = 0; $attempt < 5; $attempt++) {
        $now = date('Y-m-d H:i:s');
        [$sql, $params] = deepscan_due_sql($config, $now);
        // Najpierw zlecone ręcznie, potem nigdy nie skanowane, potem najdawniej skanowane.
        $stmt = $pdo->prepare('SELECT id FROM discovered_hosts WHERE ' . $sql . ' ORDER BY (deep_requested_at IS NULL), deep_requested_at, (deep_scanned_at IS NOT NULL), deep_scanned_at, id LIMIT 8');
        $stmt->execute($params);
        $ids = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
        if (!$ids) {
            return null;
        }
        foreach ($ids as $id) {
            $claim = $pdo->prepare("UPDATE discovered_hosts SET deep_status = 'running', deep_started_at = ? WHERE id = ? AND " . $sql);
            $claim->execute(array_merge([$now, $id], $params));
            if ($claim->rowCount() === 1) {
                $row = $pdo->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
                $row->execute([$id]);
                return $row->fetch() ?: null;
            }
        }
    }
    return null;
}

/** Zleca jednorazowy skan głęboki hosta ("teraz") i budzi procesy skanujące. */
function deepscan_request(PDO $pdo, array $hostIds): int
{
    $hostIds = array_values(array_unique(array_filter(array_map('intval', $hostIds))));
    if (!$hostIds) {
        return 0;
    }
    $marks = implode(',', array_fill(0, count($hostIds), '?'));
    $stmt = $pdo->prepare("UPDATE discovered_hosts SET deep_requested_at = ?, deep_status = IF(deep_status = 'running', deep_status, 'queued') WHERE net = '' AND id IN ({$marks})");
    $stmt->execute(array_merge([date('Y-m-d H:i:s')], $hostIds));
    deepscan_kick();
    return count($hostIds);
}

/** Budzi procesy skanu głębokiego: przez harmonogram, a gdy ten nie działa - uruchamia je od razu w tle. */
function deepscan_kick(): void
{
    @touch(scan_storage_dir() . '/deep-scan.flag');
    if (function_exists('scan_scheduler_alive') && !scan_scheduler_alive() && function_exists('exec')) {
        @exec('php ' . escapeshellarg(dirname(__DIR__) . '/cli/deep-scan.php') . ' > /dev/null 2>&1 &');
    }
}

/** Wiersz wykrytego hosta dla adresu elementu z ewidencji - zakłada go, jeśli skan otoczenia jeszcze tego adresu nie widział. */
function deepscan_host_for_entity(PDO $pdo, string $type, int $id, string $ip): ?array
{
    if (!discovery_scannable_ip($ip)) {
        return null;
    }
    $find = $pdo->prepare("SELECT * FROM discovered_hosts WHERE net = '' AND ip = ?");
    $find->execute([$ip]);
    $row = $find->fetch();
    if (!$row && function_exists('hostmerge_main_for_ip') && ($main = hostmerge_main_for_ip($ip))) {
        return $main;   // adres dodatkowy scalonego hosta
    }
    if (!$row) {
        $now = date('Y-m-d H:i:s');
        $pdo->prepare("INSERT IGNORE INTO discovered_hosts (ip, entity_type, entity_id, status, first_source, first_seen_at, last_seen_at) VALUES (?, ?, ?, 'known', ?, ?, ?)")
            ->execute([$ip, $type, $id, 'adres elementu z ewidencji (skan głęboki)', $now, $now]);
        $find->execute([$ip]);
        $row = $find->fetch();
    }
    return $row ?: null;
}

/** Prywatne adresy IPv4 elementu ewidencji: znane ze skanów oraz z powiązanych wykrytych hostów. */
function deepscan_entity_ips(PDO $pdo, string $type, int $id): array
{
    $ips = [];
    $stmt = $pdo->prepare("SELECT ip FROM discovered_hosts WHERE net = '' AND entity_type = ? AND entity_id = ? ORDER BY INET_ATON(ip)");
    $stmt->execute([$type, $id]);
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $ip) {
        $ips[] = (string) $ip;
    }
    $nets = host_net_of_element($pdo, $type, $id);
    if (!$nets || in_array('', $nets, true)) {
        foreach (netdev_known_endpoints()['ips'] as $ip => $elements) {
            if (isset($elements[$type . ':' . $id])) {
                $ips[] = (string) $ip;
            }
        }
    }
    $aliases = hostmerge_alias_map()[''] ?? [];
    return array_slice(array_values(array_unique(array_filter($ips, fn ($ip) => discovery_scannable_ip($ip) && !isset($aliases[$ip])))), 0, 12);
}

/** Blok "Skan głęboki" w karcie elementu ewidencji (zakładka Porty): stan, przycisk "teraz", wynik. */
function render_deepscan_entity_block(string $type, int $id): string
{
    $pdo = db();
    $ips = deepscan_entity_ips($pdo, $type, $id);
    if (!$ips) {
        return '';
    }
    $marks = implode(',', array_fill(0, count($ips), '?'));
    $stmt = $pdo->prepare("SELECT * FROM discovered_hosts WHERE net = '' AND ip IN ({$marks})");
    $stmt->execute($ips);
    $rows = array_column($stmt->fetchAll(), null, 'ip');
    $canManage = function_exists('user_has') && user_has('manage_inventory');
    $csrf = $_SESSION['csrf'] ?? ($_SESSION['csrf'] = bin2hex(random_bytes(16)));
    ob_start();
    ?>
    <div class="border rounded p-3 mb-3" id="deep-scan">
        <h6 class="mb-2"><i class="fas fa-search-location mr-1"></i><?= te('Skan głęboki') ?>

            <small class="text-muted ml-2"><?= te('dokładne rozpoznanie usług i systemu z sieci (porty, wersje programów, strony WWW, SNMP)') ?></small></h6>
        <?php foreach ($ips as $ip): ?>
            <?php $row = $rows[$ip] ?? ['deep_scan' => 0]; ?>
            <div class="d-flex flex-wrap align-items-center mb-2">
                <strong class="mr-2"><?= e($ip) ?></strong>
                <span class="mr-3"><?= te('powtarzany:') ?> <?= !empty($row['deep_scan']) ? '<span class="badge badge-success">' . te('Tak') . '</span>' : '<span class="badge badge-light border">' . te('Nie') . '</span>' ?></span>
                <?php if ($canManage): ?>
                    <?php foreach ([['now', 'btn-primary', 'fas fa-search-location', t('Skanuj głęboko teraz')], !empty($row['deep_scan']) ? ['off', 'btn-default', 'fas fa-toggle-on', t('Wyłącz powtarzanie')] : ['on', 'btn-default', 'fas fa-toggle-off', t('Włącz na stałe')]] as [$mode, $class, $icon, $label]): ?>
                        <form method="post" action="index.php?page=discovery" class="mr-2">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="action" value="deep_entity">
                            <input type="hidden" name="mode" value="<?= e($mode) ?>">
                            <input type="hidden" name="entity_type" value="<?= e($type) ?>">
                            <input type="hidden" name="entity_id" value="<?= (int) $id ?>">
                            <input type="hidden" name="ip" value="<?= e($ip) ?>">
                            <button class="btn btn-sm <?= e($class) ?>"><i class="<?= e($icon) ?> mr-1"></i><?= e($label) ?></button>
                        </form>
                    <?php endforeach; ?>
                <?php endif; ?>
            </div>
            <?php if (isset($rows[$ip])): ?>
                <?= render_deepscan_details($rows[$ip]) ?>
            <?php else: ?>
                <p class="text-muted mb-2"><?= te('Ten adres nie był jeszcze skanowany głęboko.') ?></p>
            <?php endif; ?>
        <?php endforeach; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Sondy wbudowane ====================== */

/** Łączy się z portami TCP hosta; zwraca [port => baner powitalny ('' gdy usługa sama nic nie wysyła)]. */
function deepscan_tcp_probe(string $ip, array $ports, float $timeout = 1.5, ?float $deadline = null): array
{
    $open = [];
    foreach (array_chunk($ports, 120) as $chunk) {
        if ($deadline !== null && microtime(true) > $deadline) {
            break;
        }
        $socks = [];
        $meta = [];
        foreach ($chunk as $port) {
            $s = @stream_socket_client("tcp://{$ip}:{$port}", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
            if ($s) {
                stream_set_blocking($s, false);
                $socks[(int) $s] = $s;
                $meta[(int) $s] = (int) $port;
            }
        }
        $connected = [];
        $until = microtime(true) + $timeout;
        while ($socks && microtime(true) < $until) {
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
                unset($socks[$id]);
                if (@stream_socket_get_name($s, true) !== false) {
                    $open[$meta[$id]] = '';
                    $connected[$id] = $s;
                    continue;
                }
                fclose($s);
            }
        }
        foreach ($socks as $s) {
            fclose($s);
        }
        $until = microtime(true) + 1.2;   // usługi z powitaniem (SSH, FTP, SMTP, VMware...) odzywają się od razu
        while ($connected && microtime(true) < $until) {
            $read = array_values($connected);
            $write = null;
            $except = null;
            if (@stream_select($read, $write, $except, 0, 150000) === false) {
                break;
            }
            foreach ($read as $s) {
                $id = (int) $s;
                $data = @fread($s, 300);
                $open[$meta[$id]] = mb_substr(trim((string) preg_replace('/[^\x20-\x7E]+/', ' ', (string) $data)), 0, 200);
                fclose($s);
                unset($connected[$id]);
            }
        }
        foreach ($connected as $s) {
            fclose($s);
        }
    }
    ksort($open);
    return $open;
}

/** Pobiera stronę główną usługi WWW: kod, nagłówek Server, tytuł, przekierowanie i dane certyfikatu. Null, gdy to nie HTTP. */
function deepscan_http(string $ip, int $port, bool $tls, int $timeout = 5): ?array
{
    if (!function_exists('curl_init')) {
        return null;
    }
    $ch = curl_init(($tls ? 'https' : 'http') . "://{$ip}:{$port}/");
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_CERTINFO => true, CURLOPT_USERAGENT => 'SIEMDB', CURLOPT_RANGE => '0-65535',
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS, CURLOPT_NOSIGNAL => true,
    ]);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $certs = $tls ? (array) curl_getinfo($ch, CURLINFO_CERTINFO) : [];
    curl_close($ch);
    if (!is_string($raw) || $code === 0) {
        return null;
    }
    $head = substr($raw, 0, $headerSize);
    $body = substr($raw, $headerSize, 65536);
    $header = function (string $name) use ($head): string {
        return preg_match('/^' . preg_quote($name, '/') . ':\s*(.+)$/mi', $head, $m) ? mb_substr(trim($m[1]), 0, 200) : '';
    };
    $title = '';
    if (preg_match('/<title[^>]*>(.*?)<\/title>/is', $body, $m)) {
        $title = mb_substr(trim((string) preg_replace('/\s+/', ' ', html_entity_decode(strip_tags($m[1]), ENT_QUOTES | ENT_HTML5, 'UTF-8'))), 0, 160);
        if (!mb_check_encoding($title, 'UTF-8')) {
            $title = mb_convert_encoding($title, 'UTF-8', 'ISO-8859-1');
        }
    }
    $out = ['port' => $port, 'tls' => $tls, 'code' => $code, 'server' => $header('Server'), 'title' => $title, 'location' => $header('Location'), 'auth' => $header('WWW-Authenticate'), 'powered' => $header('X-Powered-By'), 'cert' => ''];
    if (!empty($certs[0])) {
        $subject = (string) ($certs[0]['Subject'] ?? '');
        $issuer = (string) ($certs[0]['Issuer'] ?? '');
        $out['cert'] = mb_substr(trim($subject . ($issuer !== '' && $issuer !== $subject ? ' | wystawca: ' . $issuer : '')), 0, 250);
    }
    // Wskazówki z treści strony logowania (tytuł bywa pusty, a nazwa produktu jest w skryptach / znacznikach).
    $hints = [];
    foreach (['VMware ESXi' => '/VMware ESXi|esxUiApp|ng-app="esxUiApp"/i', 'VMware vCenter' => '/vSphere Client|vCenter Server/i', 'Proxmox VE' => '/Proxmox Virtual Environment|pve-manager|PVE\.UserName/i',
        'Proxmox Backup Server' => '/Proxmox Backup Server/i', 'MikroTik RouterOS' => '/RouterOS|mikrotik|webfig/i', 'FortiAnalyzer' => '/FortiAnalyzer|FortiManager/i', 'FortiGate' => '/FortiGate|FortiOS/i', 'Synology DSM' => '/Synology|SYNO\.|DiskStation/i',
        'QNAP' => '/QNAP|QTS/', 'pfSense' => '/pfSense/i', 'OPNsense' => '/OPNsense/i', 'OpenWrt' => '/OpenWrt|LuCI/', 'UniFi' => '/UniFi/i', 'TrueNAS' => '/TrueNAS|FreeNAS/i', 'HPE iLO' => '/Integrated Lights-Out|iLO \d|HP iLO|HPE iLO/i',
        'Dell iDRAC' => '/iDRAC|Integrated Dell Remote Access/i', 'Supermicro IPMI' => '/Supermicro|ATEN International|American Megatrends.{0,40}(IPMI|BMC)/i', 'Hikvision' => '/Hikvision|doc\/page\/login\.asp/i', 'Dahua' => '/Dahua|DH_WEB/i',
        'Cisco' => '/Cisco Systems|Cisco IOS|cisco-IOS/i', 'Ubiquiti airOS' => '/airOS|ubnt/i', 'TP-Link' => '/TP-LINK|tplink/i', 'Zabbix' => '/Zabbix/', 'Grafana' => '/Grafana/', 'Home Assistant' => '/Home Assistant/i',
        'Windows IIS' => '/IIS Windows|Internet Information Services/i', 'Cockpit' => '/cockpit-ws|Cockpit/', 'Webmin' => '/Webmin/', 'Nextcloud' => '/Nextcloud/i', 'GitLab' => '/GitLab/', 'Jenkins' => '/Jenkins/'] as $label => $pattern) {
        if (preg_match($pattern, $title . "\n" . $out['server'] . "\n" . $out['auth'] . "\n" . substr($body, 0, 20000))) {
            $hints[] = $label;
        }
    }
    $out['hints'] = array_slice($hints, 0, 4);
    return $out;
}

/** Pyta interfejs VMware (ESXi / vCenter) o wersję - to jawna informacja dostępna bez logowania. Null, gdy to nie VMware. */
function deepscan_vmware(string $ip, int $port = 443, int $timeout = 5): ?array
{
    if (!function_exists('curl_init')) {
        return null;
    }
    $body = '<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>'
        . '<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent></soapenv:Body></soapenv:Envelope>';
    $ch = curl_init("https://{$ip}:{$port}/sdk");
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_USERAGENT => 'SIEMDB', CURLOPT_NOSIGNAL => true,
        CURLOPT_HTTPHEADER => ['Content-Type: text/xml; charset=utf-8', 'SOAPAction: "urn:vim25/6.0"'], CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
    ]);
    $raw = curl_exec($ch);
    curl_close($ch);
    if (!is_string($raw) || !str_contains($raw, '<fullName>')) {
        return null;
    }
    $tag = fn (string $name): string => preg_match('/<' . $name . '>([^<]*)<\/' . $name . '>/', $raw, $m) ? mb_substr(html_entity_decode(trim($m[1]), ENT_QUOTES | ENT_XML1, 'UTF-8'), 0, 160) : '';
    return ['full_name' => $tag('fullName'), 'name' => $tag('name'), 'version' => $tag('version'), 'build' => $tag('build'), 'api_type' => $tag('apiType'), 'product_line' => $tag('productLineId'), 'os_type' => $tag('osType')];
}

/* ====================== nmap ====================== */

/** Uruchamia program z limitem czasu. Zwraca [kod wyjścia albo null po przekroczeniu czasu, stdout, stderr]. */
function deepscan_exec(array $argv, int $timeout): array
{
    // Własny nmap nie ma być incydentem na hoście portalu z auditd (siem_scanners.php); na agencie relay tej funkcji nie ma.
    if (function_exists('siem_own_exec_note') && basename((string) ($argv[0] ?? '')) === 'nmap') {
        siem_own_exec_note($argv);
    }
    $proc = @proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        return [127, '', 'nie udało się uruchomić programu'];
    }
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);
    $out = '';
    $err = '';
    $deadline = microtime(true) + $timeout;
    $code = null;
    while (true) {
        $read = array_filter([$pipes[1], $pipes[2]], fn ($p) => !feof($p));
        if (!$read) {
            break;
        }
        if (microtime(true) > $deadline) {
            proc_terminate($proc, 9);
            break;
        }
        $write = null;
        $except = null;
        if (@stream_select($read, $write, $except, 0, 300000) === false) {
            break;
        }
        foreach ($read as $pipe) {
            $chunk = (string) fread($pipe, 65536);
            if ($pipe === $pipes[1]) {
                $out .= $chunk;
            } else {
                $err .= $chunk;
            }
        }
    }
    $timedOut = microtime(true) > $deadline;
    fclose($pipes[1]);
    fclose($pipes[2]);
    $exit = proc_close($proc);
    return [$timedOut ? null : $exit, $out, $err];
}

/** Rozbiera wynik nmap (-oX) dla jednego hosta. */
function deepscan_parse_nmap_xml(string $xml): array
{
    $result = ['ports' => [], 'os' => [], 'cpe' => [], 'service_info' => '', 'error' => ''];
    if (trim($xml) === '' || !function_exists('simplexml_load_string')) {
        $result['error'] = 'brak wyniku';
        return $result;
    }
    $previous = libxml_use_internal_errors(true);
    $doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
    libxml_clear_errors();
    libxml_use_internal_errors($previous);
    if (!$doc) {
        // Przerwany skan zostawia niedomknięty dokument - próbujemy go domknąć.
        $previous = libxml_use_internal_errors(true);
        $doc = simplexml_load_string(preg_replace('/<\/nmaprun>\s*$/', '', $xml) . (str_contains($xml, '</host>') ? '' : '</ports></host>') . '</nmaprun>', 'SimpleXMLElement', LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        if (!$doc) {
            $result['error'] = 'nieczytelny wynik nmap';
            return $result;
        }
    }
    $host = $doc->host[0] ?? null;
    if (!$host) {
        $result['error'] = 'host nie odpowiedział programowi nmap';
        return $result;
    }
    $clean = fn ($v) => mb_substr(trim((string) preg_replace('/\s+/', ' ', (string) $v)), 0, 160);
    $osFromServices = [];
    foreach ($host->ports->port ?? [] as $port) {
        if ((string) ($port->state['state'] ?? '') !== 'open' || (string) $port['protocol'] !== 'tcp') {
            continue;
        }
        $service = $port->service;
        $cpes = [];
        foreach ($service->cpe ?? [] as $cpe) {
            $cpes[] = $clean($cpe);
        }
        $result['ports'][(int) $port['portid']] = [
            'service' => $clean($service['name'] ?? ''),
            'product' => $clean($service['product'] ?? ''),
            'version' => $clean($service['version'] ?? ''),
            'extra' => $clean($service['extrainfo'] ?? ''),
            'tunnel' => $clean($service['tunnel'] ?? ''),
            'cpe' => $cpes,
        ];
        foreach ($cpes as $cpe) {
            $result['cpe'][] = $cpe;
        }
        if ((string) ($service['ostype'] ?? '') !== '') {
            $osFromServices[] = $clean($service['ostype']);
        }
    }
    foreach ($host->os->osmatch ?? [] as $match) {
        $class = $match->osclass[0] ?? null;
        $result['os'][] = [
            'name' => $clean($match['name'] ?? ''),
            'accuracy' => (int) ($match['accuracy'] ?? 0),
            'type' => $class ? $clean($class['type'] ?? '') : '',
            'vendor' => $class ? $clean($class['vendor'] ?? '') : '',
            'family' => $class ? $clean($class['osfamily'] ?? '') : '',
        ];
        foreach ($match->osclass ?? [] as $osclass) {
            foreach ($osclass->cpe ?? [] as $cpe) {
                $result['cpe_os'][] = $clean($cpe);
            }
        }
        if (count($result['os']) >= 5) {
            break;
        }
    }
    $result['cpe'] = array_values(array_unique($result['cpe']));
    $result['cpe_os'] = array_values(array_unique($result['cpe_os'] ?? []));
    $result['service_info'] = implode(', ', array_unique($osFromServices));
    ksort($result['ports']);
    return $result;
}

/** Skan jednego hosta programem nmap. Zwraca wynik deepscan_parse_nmap_xml + 'mode' ('privileged' | 'connect') albo null, gdy nmap nie jest dostępny. */
function deepscan_nmap(string $ip, int $timeout, bool $osDetect): ?array
{
    $nmap = deepscan_nmap_path();
    if ($nmap === '' || !discovery_scannable_ip($ip) || $timeout < 20) {
        return null;
    }
    $base = [$nmap, '-Pn', '-n', '-sV', '--version-intensity', '5', '--top-ports', '1000', '-T4', '--max-retries', '2', '--host-timeout', ($timeout - 5) . 's', '-oX', '-'];
    $modes = $osDetect ? ['privileged', 'connect'] : ['connect'];
    $started = microtime(true);
    foreach ($modes as $mode) {
        $left = (int) ($timeout - (microtime(true) - $started));
        if ($left < 20) {
            break;
        }
        $argv = $base;
        $argv[array_search('--host-timeout', $argv, true) + 1] = ($left - 5) . 's';
        if ($mode === 'privileged') {
            array_push($argv, '--privileged', '-sS', '-O', '--osscan-guess');
        } else {
            array_push($argv, '--unprivileged', '-sT');
        }
        $argv[] = $ip;
        [$code, $out, $err] = deepscan_exec($argv, $left);
        if ($mode === 'privileged' && !str_contains($out, '<host ') && preg_match('/requires root|not permitted|privileges|QUITTING|Couldn\'t open a raw socket/i', $err . $out)) {
            continue;   // brak uprawnień do surowych pakietów - zostaje zwykłe łączenie z portami, bez rozpoznania systemu (-O)
        }
        $parsed = deepscan_parse_nmap_xml($out);
        $parsed['mode'] = $mode;
        if ($code === null && $parsed['error'] === '') {
            $parsed['error'] = 'przekroczono limit czasu - wynik częściowy';
        } elseif ($parsed['error'] !== '' && trim($err) !== '') {
            $parsed['error'] .= ': ' . mb_substr(trim((string) preg_replace('/\s+/', ' ', $err)), 0, 160);
        }
        return $parsed;
    }
    return null;
}

/* ====================== Rozpoznanie ====================== */

/** Nazwa systemu i rodzaj urządzenia z identyfikatora CPE (cpe:/o:vmware:esxi:6.7.0) albo null. */
function deepscan_cpe_os(string $cpe): ?array
{
    if (!preg_match('~^cpe:/([aoh]):([^:]+):([^:]+)(?::([^:]*))?~i', $cpe, $m)) {
        return null;
    }
    [$part, $vendor, $product, $version] = [strtolower($m[1]), strtolower($m[2]), strtolower($m[3]), $m[4] ?? ''];
    $v = $version !== '' ? ' ' . $version : '';
    $key = $vendor . ':' . $product;
    $map = [
        'vmware:esxi' => ['VMware ESXi', 'hypervisor'], 'vmware:esx' => ['VMware ESX', 'hypervisor'], 'vmware:vcenter_server' => ['VMware vCenter Server', 'vm'],
        'proxmox:virtual_environment' => ['Proxmox VE', 'hypervisor'], 'proxmox:proxmox_ve' => ['Proxmox VE', 'hypervisor'], 'citrix:xenserver' => ['Citrix XenServer', 'hypervisor'],
        'mikrotik:routeros' => ['MikroTik RouterOS', 'router'], 'cisco:ios' => ['Cisco IOS', 'switch'], 'cisco:ios_xe' => ['Cisco IOS XE', 'switch'], 'cisco:nx-os' => ['Cisco NX-OS', 'switch'],
        'cisco:adaptive_security_appliance_software' => ['Cisco ASA', 'firewall'], 'cisco:pix_firewall_software' => ['Cisco PIX', 'firewall'], 'fortinet:fortios' => ['Fortinet FortiOS', 'firewall'],
        'juniper:junos' => ['Juniper Junos', 'router'], 'paloaltonetworks:pan-os' => ['Palo Alto PAN-OS', 'firewall'], 'pfsense:pfsense' => ['pfSense', 'firewall'], 'opnsense:opnsense' => ['OPNsense', 'firewall'],
        'sophos:sfos' => ['Sophos Firewall', 'firewall'], 'ubnt:edgeos' => ['Ubiquiti EdgeOS', 'router'], 'ubiquiti:airos' => ['Ubiquiti airOS', 'access_point'], 'openwrt:openwrt' => ['OpenWrt', 'router'],
        'synology:diskstation_manager' => ['Synology DSM', 'nas'], 'synology:dsm' => ['Synology DSM', 'nas'], 'qnap:qts' => ['QNAP QTS', 'nas'], 'ixsystems:truenas' => ['TrueNAS', 'nas'], 'freenas:freenas' => ['FreeNAS', 'nas'],
        'netapp:data_ontap' => ['NetApp ONTAP', 'nas'], 'hp:integrated_lights-out' => ['HPE iLO', 'other'], 'hp:procurve' => ['HP ProCurve', 'switch'], 'hp:comware' => ['HP Comware', 'switch'],
        'aruba:arubaos' => ['ArubaOS', 'switch'], 'dell:idrac' => ['Dell iDRAC', 'other'], 'apple:mac_os_x' => ['macOS', 'other'], 'apple:macos' => ['macOS', 'other'], 'apple:iphone_os' => ['iOS', 'phone'],
        'google:android' => ['Android', 'phone'], 'freebsd:freebsd' => ['FreeBSD', 'linux'], 'openbsd:openbsd' => ['OpenBSD', 'linux'], 'netbsd:netbsd' => ['NetBSD', 'linux'], 'sun:sunos' => ['Solaris', 'linux'],
        'oracle:solaris' => ['Solaris', 'linux'], 'linux:linux_kernel' => ['Linux', 'linux'], 'debian:debian_linux' => ['Debian', 'linux'], 'canonical:ubuntu_linux' => ['Ubuntu', 'linux'],
        'redhat:enterprise_linux' => ['Red Hat Enterprise Linux', 'linux'], 'centos:centos' => ['CentOS', 'linux'], 'rocky:rocky' => ['Rocky Linux', 'linux'], 'almalinux:almalinux' => ['AlmaLinux', 'linux'],
        'suse:linux_enterprise_server' => ['SUSE Linux Enterprise', 'linux'], 'alpinelinux:alpine_linux' => ['Alpine Linux', 'linux'], 'hikvision:ds' => ['Hikvision', 'camera'],
    ];
    if (isset($map[$key])) {
        return [$map[$key][0] . ($key === 'linux:linux_kernel' && $v !== '' ? ' (jądro' . $v . ')' : $v), $map[$key][1]];
    }
    if ($vendor === 'microsoft' && str_starts_with($product, 'windows')) {
        $name = ucwords(str_replace(['_', 'windows'], [' ', 'Windows'], $product));
        return [trim($name . ($version !== '' && $version !== '-' ? ' ' . strtoupper($version) : '')), 'windows'];
    }
    if ($part === 'h') {
        return null;   // sprzęt bez nazwy systemu - za mało
    }
    return null;
}

/** System i rodzaj urządzenia z opisu tekstowego (SNMP sysDescr, tytuł strony, baner, nazwa z nmap) albo null. */
function deepscan_text_os(string $text): ?array
{
    $text = trim($text);
    if ($text === '') {
        return null;
    }
    $version = fn (string $pattern): string => preg_match($pattern, $text, $m) ? ' ' . $m[1] : '';
    $rules = [
        ['/VMware ESXi?\b/i', fn () => 'VMware ESXi' . $version('/ESXi?\s+(?:Server\s+)?(\d+\.\d+(?:\.\d+)?)/i'), 'hypervisor'],
        ['/VMware vCenter|vSphere Client/i', fn () => 'VMware vCenter Server' . $version('/vCenter Server\s+(\d+\.\d+(?:\.\d+)?)/i'), 'vm'],
        ['/Proxmox Backup Server/i', fn () => 'Proxmox Backup Server', 'linux'],
        ['/Proxmox|pve-manager/i', fn () => 'Proxmox VE' . $version('/(?:pve-manager\/|Proxmox VE\s+)(\d+\.\d+(?:[.-]\d+)?)/i'), 'hypervisor'],
        ['/Hyper-V/i', fn () => 'Microsoft Hyper-V', 'hypervisor'],
        ['/RouterOS|MikroTik/i', fn () => 'MikroTik RouterOS' . $version('/RouterOS\s+v?(\d+\.\d+(?:\.\d+)?)/i'), 'router'],
        ['/Cisco NX-OS/i', fn () => 'Cisco NX-OS' . $version('/Version\s+([0-9][^,\s]*)/i'), 'switch'],
        ['/Cisco IOS[ -]XE|IOS-XE/i', fn () => 'Cisco IOS XE' . $version('/Version\s+([0-9][^,\s]*)/i'), 'switch'],
        ['/Cisco (?:Internetwork Operating System|IOS)/i', fn () => 'Cisco IOS' . $version('/Version\s+([0-9][^,\s]*)/i'), 'switch'],
        ['/Cisco Adaptive Security|Cisco ASA/i', fn () => 'Cisco ASA' . $version('/Version\s+([0-9][^,\s]*)/i'), 'firewall'],
        ['/FortiAnalyzer|\bFAZ-VM/i', fn () => 'FortiAnalyzer' . $version('/FortiAnalyzer[^\d]{0,12}(\d+\.\d+(?:\.\d+)?)/i'), 'other'],
        ['/FortiManager|\bFMG-VM/i', fn () => 'FortiManager' . $version('/FortiManager[^\d]{0,12}(\d+\.\d+(?:\.\d+)?)/i'), 'other'],
        ['/Forti(?:Gate|OS)/i', fn () => 'Fortinet FortiOS' . $version('/v(\d+\.\d+\.\d+)/i'), 'firewall'],
        ['/Fortinet/i', fn () => 'Fortinet', ''],
        ['/pfSense/i', fn () => 'pfSense', 'firewall'], ['/OPNsense/i', fn () => 'OPNsense', 'firewall'], ['/Sophos/i', fn () => 'Sophos', 'firewall'],
        ['/JUNOS|Juniper/i', fn () => 'Juniper Junos' . $version('/JUNOS\s+([0-9][^,\s\]]*)/i'), 'router'],
        ['/PAN-OS|Palo Alto/i', fn () => 'Palo Alto PAN-OS', 'firewall'],
        ['/EdgeOS|EdgeRouter/i', fn () => 'Ubiquiti EdgeOS', 'router'], ['/UniFi|airOS|\bUAP\b/i', fn () => 'Ubiquiti', 'access_point'],
        ['/OpenWrt|LuCI/i', fn () => 'OpenWrt', 'router'], ['/DD-WRT/i', fn () => 'DD-WRT', 'router'],
        ['/ProCurve|Aruba|ArubaOS|Comware|HP \w+ Switch|HPE? OfficeConnect/i', fn () => 'HPE / Aruba', 'switch'],
        ['/Dell (?:EMC )?Networking|PowerConnect|Dell.*Switch/i', fn () => 'Dell Networking', 'switch'],
        ['/TP-LINK.*(?:Switch|JetStream)|Netgear.*Switch|D-Link.*Switch|Zyxel.*Switch|\bswitch\b/i', fn () => '', 'switch'],
        ['/Synology|DiskStation|\bDSM\b/i', fn () => 'Synology DSM', 'nas'], ['/QNAP|\bQTS\b/i', fn () => 'QNAP QTS', 'nas'], ['/TrueNAS|FreeNAS/i', fn () => 'TrueNAS', 'nas'], ['/NetApp|ONTAP/i', fn () => 'NetApp ONTAP', 'nas'],
        ['/Integrated Lights-Out|\biLO\b/i', fn () => 'HPE iLO (kontroler zarządzania)', 'other'], ['/iDRAC/i', fn () => 'Dell iDRAC (kontroler zarządzania)', 'other'], ['/Supermicro.*(?:IPMI|BMC)|\bIPMI\b|\bBMC\b/i', fn () => 'kontroler zarządzania (IPMI / BMC)', 'other'],
        ['/JetDirect|LaserJet|OfficeJet|Printer|Brother|Kyocera|Lexmark|RICOH|Xerox|Canon.*(?:iR|MF|LBP)|EPSON|Konica|bizhub/i', fn () => '', 'printer'],
        ['/Hikvision|Dahua|AXIS.*(?:Camera|Network)|IP ?Camera|\bDVR\b|\bNVR\b/i', fn () => '', 'camera'],
        ['/Windows Server (\d{4}(?: R2)?)/i', fn () => 'Windows Server' . $version('/Windows Server (\d{4}(?: R2)?)/i'), 'windows'],
        ['/Microsoft Windows|Windows (?:NT|\d+|XP|Vista)|Microsoft-IIS|Microsoft HTTPAPI|Microsoft Terminal|ms-wbt-server/i', fn () => 'Windows' . $version('/Windows (\d+|XP|Vista|NT[ \d.]*)/i'), 'windows'],
        ['/Darwin|macOS|Mac OS X/i', fn () => 'macOS', 'other'],
        ['/FreeBSD/i', fn () => 'FreeBSD' . $version('/FreeBSD\s+(\d+\.\d+)/i'), 'linux'], ['/OpenBSD/i', fn () => 'OpenBSD', 'linux'], ['/SunOS|Solaris/i', fn () => 'Solaris', 'linux'],
        ['/Ubuntu/i', fn () => 'Ubuntu', 'linux'], ['/Debian/i', fn () => 'Debian', 'linux'], ['/CentOS/i', fn () => 'CentOS', 'linux'], ['/Red Hat|RHEL/i', fn () => 'Red Hat Enterprise Linux', 'linux'],
        ['/Rocky/i', fn () => 'Rocky Linux', 'linux'], ['/AlmaLinux/i', fn () => 'AlmaLinux', 'linux'], ['/SUSE/i', fn () => 'SUSE Linux', 'linux'], ['/Alpine/i', fn () => 'Alpine Linux', 'linux'],
        ['/Linux/i', fn () => 'Linux' . $version('/Linux\s+\S+\s+(\d+\.\d+\.\d+)/'), 'linux'],
    ];
    foreach ($rules as [$pattern, $name, $kind]) {
        if (preg_match($pattern, $text)) {
            return [trim($name()), $kind];
        }
    }
    return null;
}

/**
 * Składa zebrane dane w jedno rozpoznanie: [system, rodzaj, uzasadnienie].
 * Kolejność = wiarygodność: odpowiedź samego urządzenia (VMware, SNMP) > rozpoznane usługi > strony WWW > odcisk stosu TCP/IP (-O).
 * Odcisk stosu bywa mylący (ESXi wygląda jak FreeBSD, a przez NAT widać router), więc sam nie przebija usług.
 */
function deepscan_classify(array $facts, array $host): array
{
    $os = '';
    $kind = '';
    $why = [];
    $take = function (?array $found, string $reason) use (&$os, &$kind, &$why): void {
        if (!$found) {
            return;
        }
        $used = false;
        if ($os === '' && $found[0] !== '') {
            $os = $found[0];
            $used = true;
        }
        if ($kind === '' && $found[1] !== '') {
            $kind = $found[1];
            $used = true;
        }
        if ($used) {
            $why[] = $reason;
        }
    };

    if (!empty($facts['vmware']['full_name'])) {
        $vm = $facts['vmware'];
        $isHost = strcasecmp($vm['api_type'], 'HostAgent') === 0 || stripos($vm['full_name'], 'ESX') !== false;
        $take([$vm['full_name'], $isHost ? 'hypervisor' : 'vm'], 'interfejs VMware podał wersję');
    }
    if (!empty($facts['snmp']['sys_descr'])) {
        $take(deepscan_text_os($facts['snmp']['sys_descr']), 'opis z SNMP (sysDescr)');
    }
    // Certyfikat TLS często nazywa produkt wprost (np. OU = FortiAnalyzer) - to odpowiedź samego urządzenia.
    foreach ($facts['http'] ?? [] as $http) {
        if (!empty($http['cert'])) {
            $take(deepscan_text_os((string) $http['cert']), 'certyfikat TLS na porcie ' . $http['port'] . ' (' . mb_substr((string) $http['cert'], 0, 90) . ')');
        }
    }
    // Sam producent (bez nazwy produktu) to najsłabsza przesłanka - idzie na końcu.
    if (!empty($facts['snmp']['vendor'])) {
        $take(deepscan_text_os((string) $facts['snmp']['vendor']), 'producent z SNMP (' . $facts['snmp']['vendor'] . ')');
    }
    $nmap = $facts['nmap'] ?? null;
    if ($nmap) {
        foreach ($nmap['cpe'] as $cpe) {
            if (str_starts_with($cpe, 'cpe:/o:')) {
                $take(deepscan_cpe_os($cpe), 'usługa rozpoznana przez nmap (' . $cpe . ')');
            }
        }
        foreach ($nmap['ports'] as $port => $p) {
            $take(deepscan_text_os(trim($p['product'] . ' ' . $p['version'] . ' ' . $p['extra'])), 'usługa na porcie ' . $port . ': ' . trim($p['product'] . ' ' . $p['version']));
        }
    }
    foreach ($facts['http'] ?? [] as $http) {
        foreach ($http['hints'] ?? [] as $hint) {
            $take(deepscan_text_os($hint), 'strona WWW na porcie ' . $http['port'] . ' (' . $hint . ')');
        }
        $take(deepscan_text_os($http['server'] . ' ' . $http['auth']), 'serwer WWW na porcie ' . $http['port'] . ': ' . trim($http['server'] ?: $http['auth']));
    }
    $best = $nmap['os'][0] ?? null;
    $bestGuess = null;
    if ($best) {
        $bestGuess = deepscan_text_os($best['name']) ?? [$best['name'], ''];
        $typeKinds = ['router' => 'router', 'switch' => 'switch', 'firewall' => 'firewall', 'WAP' => 'access_point', 'printer' => 'printer', 'webcam' => 'camera', 'storage-misc' => 'nas', 'phone' => 'phone', 'media device' => 'tv'];
        if ($bestGuess[1] === '' && isset($typeKinds[$best['type']])) {
            $bestGuess[1] = $typeKinds[$best['type']];
        }
        if ($best['accuracy'] >= 96) {
            $take($bestGuess, 'odcisk systemu nmap: ' . $best['name'] . ' (' . $best['accuracy'] . '%)');
        }
    }
    // Zwykłe przesłanki skanu otoczenia (porty, banery, producent karty, nazwa) - na pełnej liście portów.
    $banners = array_values(array_filter(array_map('strval', $facts['banners'] ?? [])));
    $guess = discovery_guess($host['ttl'] !== null ? (int) $host['ttl'] : null, array_map('intval', array_keys($facts['ports'] ?? [])), $banners, (string) ($host['hostname'] ?? '') . ' ' . (string) ($host['description'] ?? ''), (string) ($host['mac'] ?? ''));
    if ($guess[0] !== '' || $guess[1] !== '') {
        $take([$guess[0], $guess[1]], $guess[2]);
    }
    if ($best && $best['accuracy'] < 96) {
        $take($bestGuess, 'odcisk systemu nmap: ' . $best['name'] . ' (' . $best['accuracy'] . '%, mało pewny)');
    }
    return [mb_substr($os, 0, 120), $kind, mb_substr(implode('; ', array_unique($why)), 0, 255)];
}

/** Producent urządzenia z tego, co odpowiedziało: SNMP (sysObjectID / opis), potem pole O= z certyfikatu TLS. '' gdy nie wiadomo. */
function deepscan_vendor_guess(array $facts): string
{
    $snmp = trim((string) ($facts['snmp']['vendor'] ?? ''));
    if ($snmp !== '') {
        return mb_substr($snmp, 0, 120);
    }
    foreach ($facts['http'] ?? [] as $http) {
        if (preg_match('/(?:^|,\s*)O\s*=\s*([^,|]+)/', (string) ($http['cert'] ?? ''), $m) && trim($m[1]) !== '') {
            return mb_substr(trim($m[1]), 0, 120);
        }
    }
    return '';
}

/* ====================== Przebieg dla hosta ====================== */

/**
 * Zbiera dane o hoście (bez zapisu do bazy). $log to funkcja przyjmująca wiersz dziennika.
 * Zwraca fakty: ports [port => [service, banner, product, version]], http, vmware, snmp, nmap, banners, tools, seconds.
 */
function deepscan_collect(array $host, array $config, ?callable $log = null): array
{
    $log ??= fn (string $line) => null;
    $ip = (string) $host['ip'];
    $started = microtime(true);
    $deadline = $started + $config['host_timeout'];
    $facts = ['ports' => [], 'http' => [], 'vmware' => null, 'snmp' => null, 'nmap' => null, 'banners' => [], 'tools' => ['sondy wbudowane'], 'notes' => []];
    if (!discovery_scannable_ip($ip)) {
        throw new RuntimeException('Skan głęboki działa tylko dla zwykłych adresów IPv4 hostów.');
    }

    // 1. Porty TCP z banerami (wbudowane).
    $names = deepscan_ports();
    $open = deepscan_tcp_probe($ip, array_keys($names), 1.5, $started + min(40, $config['host_timeout'] * 0.4));
    foreach ($open as $port => $banner) {
        $facts['ports'][$port] = ['service' => $names[$port] ?? '', 'banner' => $banner, 'product' => '', 'version' => ''];
    }
    $log('porty TCP (sonda wbudowana): ' . (count($open) ? implode(', ', array_keys($open)) : 'żaden nie odpowiada'));

    // 2. nmap - wersje usług i (jeśli się da) odcisk systemu. Dostaje większość czasu, reszta zostaje na WWW i SNMP.
    if ($config['use_nmap'] && deepscan_nmap_path() !== '') {
        $budget = (int) ($deadline - microtime(true) - 25);
        $nmap = deepscan_nmap($ip, $budget, $config['os_detect']);
        if ($nmap) {
            $facts['nmap'] = $nmap;
            $facts['tools'][] = 'nmap -sV' . ($nmap['mode'] === 'privileged' ? ' -O' : '');
            if ($nmap['error'] !== '') {
                $facts['notes'][] = 'nmap: ' . $nmap['error'];
            }
            foreach ($nmap['ports'] as $port => $p) {
                $facts['ports'][$port] = [
                    'service' => $p['service'] !== '' ? ($p['tunnel'] === 'ssl' && !str_contains($p['service'], 'ssl') && $p['service'] === 'http' ? 'https' : $p['service']) : ($facts['ports'][$port]['service'] ?? ''),
                    'banner' => $facts['ports'][$port]['banner'] ?? '',
                    'product' => $p['product'],
                    'version' => trim($p['version'] . ($p['extra'] !== '' ? ' (' . $p['extra'] . ')' : '')),
                    'tls' => $p['tunnel'] === 'ssl',
                ];
            }
            $log('nmap (' . $nmap['mode'] . '): porty ' . (count($nmap['ports']) ? implode(', ', array_keys($nmap['ports'])) : 'brak') . ($nmap['os'] ? '; system: ' . $nmap['os'][0]['name'] . ' ' . $nmap['os'][0]['accuracy'] . '%' : '') . ($nmap['error'] !== '' ? '; ' . $nmap['error'] : ''));
        }
    } elseif ($config['use_nmap']) {
        $facts['notes'][] = 'program nmap nie jest zainstalowany w obrazie - działały tylko sondy wbudowane';
    }
    ksort($facts['ports']);

    // 3. Strony WWW: nagłówki, tytuł, certyfikat (najwyżej 8 portów).
    $tlsPorts = [443, 444, 990, 992, 2083, 2087, 2376, 4443, 5001, 5480, 5986, 5989, 6443, 7443, 8006, 8007, 8443, 8444, 8531, 8729, 8834, 9443, 16993];
    $plainPorts = [80, 81, 82, 3000, 4000, 5000, 5601, 7000, 7070, 7777, 8000, 8008, 8010, 8080, 8081, 8082, 8083, 8086, 8088, 8090, 8096, 8123, 8200, 8800, 8880, 8888, 9000, 9001, 9080, 9090, 9091, 9200, 10000, 15672, 16992, 32400, 50000];
    $done = 0;
    foreach ($facts['ports'] as $port => $p) {
        if ($done >= 8 || microtime(true) > $deadline - 8) {
            break;
        }
        $service = strtolower($p['service']);
        $isTls = !empty($p['tls']) || in_array($port, $tlsPorts, true) || str_contains($service, 'https') || str_contains($service, 'ssl');
        $isHttp = $isTls || in_array($port, $plainPorts, true) || str_contains($service, 'http');
        if (!$isHttp || in_array($port, [990, 992, 8729], true)) {
            continue;
        }
        $done++;
        $http = deepscan_http($ip, $port, $isTls) ?? (!$isTls && $port === 10000 ? deepscan_http($ip, $port, true) : null) ?? ($isTls && !in_array($port, $tlsPorts, true) ? deepscan_http($ip, $port, false) : null);
        if ($http) {
            $facts['http'][] = $http;
            $log(sprintf('WWW %s:%d → %d, serwer „%s”, tytuł „%s”%s', $http['tls'] ? 'https' : 'http', $port, $http['code'], $http['server'], $http['title'], $http['hints'] ? ', rozpoznano: ' . implode(', ', $http['hints']) : ''));
        }
    }

    // 4. VMware: wersja i numer kompilacji wprost z urządzenia.
    if (isset($facts['ports'][443]) && (isset($facts['ports'][902]) || array_filter($facts['http'], fn ($h) => array_intersect($h['hints'] ?? [], ['VMware ESXi', 'VMware vCenter']))) && microtime(true) < $deadline - 6) {
        $facts['vmware'] = deepscan_vmware($ip);
        if ($facts['vmware']) {
            $log('VMware: ' . $facts['vmware']['full_name']);
        }
    }

    // 5. SNMP (UDP 161): wersje i opis urządzenia.
    if (function_exists('snmp_probe') && microtime(true) < $deadline - 4) {
        try {
            $facts['snmp'] = snmp_probe($ip, $config['communities'] ?: [], 161, 1.5);
        } catch (Throwable $e) {
            $facts['snmp'] = null;
        }
        if ($facts['snmp']) {
            unset($facts['snmp']['community_secret']);
            $log('SNMP: wersje ' . implode(', ', $facts['snmp']['versions']) . ($facts['snmp']['sys_descr'] !== '' ? ', opis „' . mb_substr($facts['snmp']['sys_descr'], 0, 120) . '”' : ''));
        }
    }

    foreach ($facts['ports'] as $p) {
        if (($p['banner'] ?? '') !== '') {
            $facts['banners'][] = $p['banner'];
        }
    }
    $facts['seconds'] = round(microtime(true) - $started, 1);
    return $facts;
}

/** Zapisuje porty ze skanu głębokiego (osobny punkt widzenia, żeby nie mieszać ze zwykłym skanem otoczenia). */
function deepscan_store_ports(PDO $pdo, array $host, array $ports, string $now): void
{
    $element = !empty($host['entity_type']) ? ['type' => $host['entity_type'], 'id' => (int) $host['entity_id']] : null;
    $cols = discovery_element_columns($element);
    $select = $pdo->prepare('SELECT id, port FROM discovered_ports WHERE ip_address = ? AND protocol = "tcp" AND source = "scan" AND seen_from = ?');
    $select->execute([$host['ip'], DEEPSCAN_SEEN_FROM]);
    $existing = array_column($select->fetchAll(), 'id', 'port');
    $note = 'Port otwarty - skan głęboki ' . substr($now, 0, 16);
    $insert = $pdo->prepare('INSERT INTO discovered_ports (virtual_machine_id, physical_server_id, hypervisor_id, network_device_id, ip_address, protocol, port, service_name, source, seen_from, scan_target_id, state, discovered_host_id, banner, last_seen_at, notes) VALUES (?, ?, ?, ?, ?, "tcp", ?, ?, "scan", ?, NULL, "open", ?, ?, ?, ?)');
    $update = $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = ?, physical_server_id = ?, hypervisor_id = ?, network_device_id = ?, service_name = COALESCE(?, service_name), state = "open", discovered_host_id = ?, banner = COALESCE(?, banner), last_seen_at = ?, notes = ? WHERE id = ?');
    foreach ($ports as $port => $p) {
        $banner = trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? ''));
        $banner = mb_substr($banner !== '' ? $banner : (string) ($p['banner'] ?? ''), 0, 255);
        $service = mb_substr((string) ($p['service'] ?? ''), 0, 60);
        if (isset($existing[$port])) {
            $update->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], $service !== '' ? $service : null, (int) $host['id'], $banner !== '' ? $banner : null, $now, $note, (int) $existing[$port]]);
        } else {
            $insert->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], $host['ip'], (int) $port, $service !== '' ? $service : null, DEEPSCAN_SEEN_FROM, (int) $host['id'], $banner !== '' ? $banner : null, $now, $note]);
        }
        unset($existing[$port]);
    }
    if ($existing) {
        $closed = $pdo->prepare('UPDATE discovered_ports SET state = "closed", notes = ? WHERE id = ?');
        foreach ($existing as $id) {
            $closed->execute(['Port nie odpowiada - skan głęboki ' . substr($now, 0, 16) . ' (wcześniej otwarty)', (int) $id]);
        }
    }
}

/** Pełny skan głęboki jednego hosta z zapisem wyniku. Zwraca krótkie podsumowanie. Błąd też trafia do wiersza hosta. */
function deepscan_run_host(PDO $pdo, array $host, ?array $config = null, ?callable $log = null): string
{
    $config ??= deepscan_config();
    $id = (int) $host['id'];
    try {
        $facts = deepscan_collect($host, $config, $log);
        [$os, $kind, $why] = deepscan_classify($facts, $host);
        $now = date('Y-m-d H:i:s');
        deepscan_store_ports($pdo, $host, $facts['ports'], $now);

        $parts = ['otwarte porty: ' . count($facts['ports'])];
        if ($os !== '') {
            $parts[] = $os;
        } elseif ($kind !== '') {
            $parts[] = i18n_stored_pl(fn () => discovery_kinds()[$kind] ?? $kind);
        }
        if ($facts['snmp']) {
            $parts[] = 'SNMP ' . implode('/', array_map(fn ($v) => 'v' . $v, $facts['snmp']['versions']));
        }
        $parts[] = implode(' + ', $facts['tools']) . ', ' . $facts['seconds'] . ' s';
        $summary = mb_substr(implode('; ', $parts), 0, 255);
        $json = json_encode($facts, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);

        $pdo->prepare("UPDATE discovered_hosts SET deep_status = 'ok', deep_scanned_at = ?, deep_requested_at = NULL, deep_summary = ?, deep_os = ?, deep_kind = ?, deep_reason = ?, deep_json = ? WHERE id = ?")
            ->execute([$now, $summary, $os !== '' ? $os : null, $kind !== '' ? $kind : null, $why !== '' ? $why : null, $json, $id]);
        // Rozpoznanie trafia do kolumny "system", chyba że użytkownik sam je potwierdził albo host jest znany z ewidencji.
        // Dane z ewidencji (skan agentem, skan urządzenia) są pewniejsze niż skan otoczenia; dane z samego wirtualizatora ustępują.
        $entityFacts = !empty($host['entity_type']) && function_exists('discovery_entity_facts') ? discovery_entity_facts((string) $host['entity_type'], (int) $host['entity_id']) : null;
        $weakEntity = $entityFacts !== null && !empty($entityFacts['weak']);
        $userConfirmed = ($host['os_confidence'] ?? 'guess') === 'confirmed' && !empty($host['confirmed_by']);
        // "Nadpisz danymi ze skanu" (deep_override) oddaje rozpoznanie skanowi, nawet gdy ewidencja jest pewniejsza.
        // deep_override: 0 = domyślnie (słabe dane wirtualizatora ustępują), 1 = skan wygrywa, 2 = ewidencja wygrywa.
        $override = (int) ($host['deep_override'] ?? 0);
        $writable = $override === 1 ? !$userConfirmed : (!$userConfirmed && $override !== 2 && ($entityFacts === null || $weakEntity));
        // Producent uzupełnia się sam, gdy wpisu jeszcze nie ma (nie nadpisuje istniejącego).
        $vendor = deepscan_vendor_guess($facts);
        if ($vendor !== '' && $writable) {
            $pdo->prepare("UPDATE discovered_hosts SET device_vendor = COALESCE(NULLIF(device_vendor, ''), ?) WHERE id = ?")->execute([$vendor, $id]);
        }
        if (($os !== '' || $kind !== '') && $writable) {
            $pdo->prepare("UPDATE discovered_hosts SET os_guess = COALESCE(?, os_guess), device_kind = COALESCE(?, device_kind), guess_reason = ?, os_confidence = 'guess', confirmed_by = NULL, confirmed_at = NULL WHERE id = ?")
                ->execute([$os !== '' ? $os : null, $kind !== '' ? $kind : null, mb_substr('skan głęboki: ' . $why, 0, 255), $id]);
        }
        if (!empty($facts['snmp']['sys_name']) && empty($host['hostname'])) {
            $pdo->prepare("UPDATE discovered_hosts SET hostname = ?, hostname_source = 'SNMP (sysName)' WHERE id = ? AND (hostname IS NULL OR hostname = '')")
                ->execute([mb_substr($facts['snmp']['sys_name'], 0, 190), $id]);
        }
        return $summary;
    } catch (Throwable $e) {
        $message = mb_substr($e->getMessage(), 0, 240);
        $pdo->prepare("UPDATE discovered_hosts SET deep_status = 'error', deep_scanned_at = ?, deep_requested_at = NULL, deep_summary = ? WHERE id = ?")
            ->execute([date('Y-m-d H:i:s'), 'błąd: ' . $message, $id]);
        return 'błąd: ' . $message;
    }
}

/* ====================== Widok ====================== */

/** Krótki znacznik stanu skanu głębokiego do tabeli hostów. */
function deepscan_badge(array $host): string
{
    $status = (string) ($host['deep_status'] ?? '');
    $stale = $status === 'running' && !empty($host['deep_started_at']) && strtotime((string) $host['deep_started_at']) < time() - DEEPSCAN_STALE_SECONDS;
    if ($status === 'running' && !$stale) {
        return '<span class="badge badge-info" title="' . te('Skan głęboki trwa od') . ' ' . e(substr((string) $host['deep_started_at'], 11, 5)) . '"><i class="fas fa-spinner fa-spin"></i> ' . te('trwa') . '</span>';
    }
    if (!empty($host['deep_requested_at'])) {
        return '<span class="badge badge-warning" title="' . tf('Zlecony {deep_requested_at} - czeka na wolny proces', ['deep_requested_at' => e(substr((string) $host['deep_requested_at'], 0, 16))]) . '">' . te('w kolejce') . '</span>';
    }
    $on = !empty($host['deep_scan']);
    if ($status === 'error') {
        return '<span class="badge badge-danger" title="' . e(td(((string) ($host['deep_summary'] ?? '')))) . '">' . te('błąd') . '</span>' . ($on ? ' <span class="badge badge-light border">' . te('Tak') . '</span>' : '');
    }
    if (!empty($host['deep_scanned_at'])) {
        return '<span class="badge badge-' . ($on ? 'success' : 'secondary') . '" title="' . e(t('Ostatni skan głęboki') . ': ' . substr((string) $host['deep_scanned_at'], 0, 16) . ' - ' . td((string) ($host['deep_summary'] ?? ''))) . '">' . ($on ? te('Tak') : te('Nie')) . ' · ' . e(substr((string) $host['deep_scanned_at'], 5, 5)) . '</span>';
    }
    return $on ? '<span class="badge badge-success" title="' . te('Włączony - czeka na pierwszy skan') . '">' . te('Tak') . '</span>' : '<span class="text-muted" title="' . te('Skan głęboki wyłączony dla tego hosta') . '">' . te('Nie') . '</span>';
}

/** Wynik ostatniego skanu głębokiego hosta - do karty hosta i szczegółów elementu. */
function render_deepscan_details(array $host): string
{
    if (empty($host['deep_scanned_at']) && empty($host['deep_requested_at']) && ($host['deep_status'] ?? '') !== 'running') {
        return '<p class="text-muted mb-0">' . te('Ten host nie był jeszcze skanowany głęboko.') . '</p>';
    }
    $facts = json_decode((string) ($host['deep_json'] ?? ''), true) ?: [];
    ob_start();
    ?>
    <div class="deepscan-details">
        <p class="mb-2">
            <?= deepscan_badge($host) ?>
            <?php if (!empty($host['deep_scanned_at'])): ?>
                <span class="text-muted"><?= te('ostatni skan:') ?> <?= e(substr((string) $host['deep_scanned_at'], 0, 16)) ?></span> – <?= e(td(((string) ($host['deep_summary'] ?? '')))) ?>
            <?php endif; ?>
        </p>
        <?php if (!empty($host['deep_os']) || !empty($host['deep_kind'])): ?>
            <p class="mb-2"><strong><?= e((string) ($host['deep_os'] ?: (discovery_kinds()[$host['deep_kind']] ?? ''))) ?></strong>
                <?php if (!empty($host['deep_os']) && !empty($host['deep_kind'])): ?><span class="badge badge-light border"><?= e(discovery_kinds()[$host['deep_kind']] ?? (string) $host['deep_kind']) ?></span><?php endif; ?>
                <?php if (!empty($host['deep_reason'])): ?><br><small class="text-muted"><?= te('Skąd wiadomo:') ?> <?= e(td((string) $host['deep_reason'])) ?></small><?php endif; ?>
            </p>
        <?php endif; ?>
        <?php if (!empty($facts['ports'])): ?>
            <div class="table-responsive"><table class="table table-sm mb-2">
                <thead><tr><th><?= te('Port') ?></th><th><?= te('Usługa') ?></th><th><?= te('Program i wersja / powitanie') ?></th></tr></thead>
                <tbody>
                <?php foreach ($facts['ports'] as $port => $p): ?>
                    <tr><td><?= (int) $port ?>/tcp</td><td><?= e((string) ($p['service'] ?? '')) ?></td>
                        <td><?= e(trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? '')) ?: (string) ($p['banner'] ?? '')) ?></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table></div>
        <?php endif; ?>
        <?php foreach ($facts['http'] ?? [] as $http): ?>
            <div class="small mb-1"><strong><?= $http['tls'] ? 'https' : 'http' ?>://…:<?= (int) $http['port'] ?></strong> – <?= te('kod') ?> <?= (int) $http['code'] ?>
                <?php if ($http['title'] !== ''): ?>, <?= te('tytuł') ?> <?= te('„') ?><?= e($http['title']) ?><?= te('”') ?><?php endif; ?>
                <?php if ($http['server'] !== ''): ?>, <?= te('serwer') ?> <?= te('„') ?><?= e($http['server']) ?><?= te('”') ?><?php endif; ?>
                <?php if (!empty($http['hints'])): ?>, <?= te('rozpoznano:') ?> <?= e(implode(', ', $http['hints'])) ?><?php endif; ?>
                <?php if (($http['cert'] ?? '') !== ''): ?><br><span class="text-muted"><?= te('certyfikat:') ?> <?= e($http['cert']) ?></span><?php endif; ?>
            </div>
        <?php endforeach; ?>
        <?php if (!empty($facts['vmware'])): ?>
            <div class="small mb-1"><strong><?= te('VMware:') ?></strong> <?= e((string) $facts['vmware']['full_name']) ?></div>
        <?php endif; ?>
        <?php if (!empty($facts['snmp'])): ?>
            <div class="small mb-1"><?= th('<strong>SNMP:</strong> odpowiada w wersji') ?> <?= e(implode(', ', array_map(fn ($v) => 'v' . $v, (array) $facts['snmp']['versions']))) ?>
                <?php if (!empty($facts['snmp']['community'])): ?> (<?= te('community') ?> <?= te('„') ?><?= e((string) $facts['snmp']['community']) ?><?= te('”') ?>)<?php endif; ?>
                <?php if (!empty($facts['snmp']['vendor'])): ?>, <?= te('producent:') ?> <?= e((string) $facts['snmp']['vendor']) ?><?php endif; ?>
                <?php if (!empty($facts['snmp']['sys_name'])): ?>, <?= te('nazwa:') ?> <?= e((string) $facts['snmp']['sys_name']) ?><?php endif; ?>
                <?php if (!empty($facts['snmp']['sys_descr'])): ?><br><span class="text-muted"><?= e((string) $facts['snmp']['sys_descr']) ?></span><?php endif; ?>
            </div>
        <?php endif; ?>
        <?php if (!empty($facts['nmap']['os'])): ?>
            <div class="small mb-1"><strong><?= te('Odcisk systemu (nmap -O):') ?></strong>
                <?= e(implode('; ', array_map(fn ($o) => $o['name'] . ' ' . $o['accuracy'] . '%', array_slice((array) $facts['nmap']['os'], 0, 3)))) ?>
                <span class="text-muted">– <?= te('to przypuszczenie ze sposobu odpowiadania na pakiety; rozpoznane usługi są pewniejsze.') ?></span></div>
        <?php endif; ?>
        <?php foreach ($facts['notes'] ?? [] as $note): ?>
            <div class="small text-muted"><i class="fas fa-info-circle"></i> <?= e((string) $note) ?></div>
        <?php endforeach; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Wykryte SNMP → propozycja dodania skanera ====================== */

/** Adresy, które mają już urządzenie w „Agenty skanujące” (dowolne połączenie) - tam SNMP nie jest proponowane. */
function deepscan_scanned_addresses(PDO $pdo, bool $reset = false): array
{
    static $cache = null;
    if ($cache === null || $reset) {
        $cache = array_fill_keys(array_map('strval', $pdo->query('SELECT host FROM scan_targets')->fetchAll(PDO::FETCH_COLUMN)), true);
    }
    return $cache;
}

/**
 * Skan głęboki znalazł działające community SNMP (v1 / v2c), a host nie jest jeszcze skanowany:
 * zwraca propozycję ['community', 'version', 'device_type', 'type_label', 'name', 'blocked' => powód albo null].
 * Samo wykrycie niczego nie dodaje - skaner powstaje dopiero po kliknięciu przez użytkownika.
 */
function deepscan_snmp_offer(PDO $pdo, array $host): ?array
{
    if (!deepscan_possible($host)) {
        return null;
    }
    if (empty($host['deep_json']) || !str_contains((string) $host['deep_json'], '"community"')) {
        return null;
    }
    $snmp = (json_decode((string) $host['deep_json'], true) ?: [])['snmp'] ?? null;
    $community = (string) ($snmp['community'] ?? '');
    $versions = array_map('strval', (array) ($snmp['versions'] ?? []));
    if ($community === '' || !array_intersect($versions, ['2c', '1'])) {
        return null;
    }
    $scanned = deepscan_scanned_addresses($pdo);
    $ips = [(string) $host['ip']];
    if (function_exists('hostmerge_aliases') && !empty($host['id'])) {
        foreach (hostmerge_aliases($pdo, (int) $host['id']) as $alias) {
            $ips[] = (string) $alias['ip'];
        }
    }
    foreach ($ips as $ip) {
        if (isset($scanned[$ip])) {
            return null;
        }
    }
    $text = strtolower(($snmp['sys_descr'] ?? '') . ' ' . ($snmp['vendor'] ?? ''));
    $deviceType = match (true) {
        str_contains($text, 'mikrotik') || str_contains($text, 'routeros') => 'mikrotik',
        str_contains($text, 'forti') => 'fortigate',
        str_contains($text, 'cisco') => 'cisco',
        default => 'snmp',
    };
    $types = scan_device_types();
    $entityType = (string) ($host['entity_type'] ?? '');
    $blocked = null;
    if ($entityType !== '' && $entityType !== 'network_devices') {
        $blocked = t('Skaner SNMP opisuje urządzenia sieciowe, a ten host jest w ewidencji innym elementem – dodanie utworzyłoby jego duplikat. Jeśli chcesz, dodaj go ręcznie w „Agenty skanujące”.');
    }
    return [
        'community' => $community,
        'version' => in_array('2c', $versions, true) ? '2c' : '1',
        'device_type' => $deviceType,
        'type_label' => (string) ($types[$deviceType]['label'] ?? $deviceType),
        'name' => (string) (($host['hostname'] ?? '') ?: (($snmp['sys_name'] ?? '') ?: $host['ip'])),
        'descr' => (string) ($snmp['sys_descr'] ?? ''),
        'blocked' => $blocked,
    ];
}

/** Dodaje hosta do „Agenty skanujące” z wykrytym community i zleca pierwszy skan. Zwraca id urządzenia skanowanego. */
function deepscan_snmp_add(PDO $pdo, array $host): int
{
    deepscan_scanned_addresses($pdo, true);
    $offer = deepscan_snmp_offer($pdo, $host);
    if (!$offer) {
        throw new RuntimeException(t('Ten host jest już skanowany albo ostatni skan głęboki nie znalazł działającego community SNMP.'));
    }
    if ($offer['blocked'] !== null) {
        throw new RuntimeException($offer['blocked']);
    }
    $id = agents_save_target([
        'name' => $offer['name'], 'device_type' => $offer['device_type'], 'connection_type' => 'snmp', 'host' => (string) $host['ip'], 'port' => 161,
        'snmp_version' => $offer['version'], 'password' => $offer['community'], 'discover_enabled' => 1,
        'notes' => 'Dodane ze skanu głębokiego: host odpowiadał na SNMP ' . 'v' . $offer['version'] . ' z domyślnym community.',
    ], scan_device_types());
    deepscan_scanned_addresses($pdo, true);
    scan_queue_request($id);
    return $id;
}

/** Pytanie w karcie hosta: „znaleziono działające SNMP - dodać do skanowania?”. */
function render_deepscan_snmp_offer(PDO $pdo, array $host, string $csrf, string $status, bool $canManage): string
{
    $offer = deepscan_snmp_offer($pdo, $host);
    if (!$offer) {
        return '';
    }
    ob_start();
    ?>
    <div class="alert alert-light border border-warning mb-3" id="snmp-offer">
        <p class="mb-2"><i class="fas fa-broadcast-tower text-warning mr-1"></i><strong><?= te('Ten host odpowiada na SNMP v') ?><?= e($offer['version']) ?> <?= te('z community') ?> <?= te('„') ?><?= e($offer['community']) ?><?= te('”') ?>.</strong>
            <?php if ($offer['descr'] !== ''): ?><br><span class="text-muted small"><?= e(mb_substr($offer['descr'], 0, 200)) ?></span><?php endif; ?></p>
        <?php if ($offer['blocked'] !== null): ?>
            <p class="mb-0 small text-muted"><?= e($offer['blocked']) ?></p>
        <?php elseif (!$canManage): ?>
            <p class="mb-0 small text-muted"><?= te('Dodać go do skanowania może osoba z uprawnieniem „Zarządza skanami”.') ?></p>
        <?php else: ?>
            <p class="mb-2 small"><?= te('Dodać go do „Agenty skanujące” jako') ?> <strong><?= e($offer['type_label']) ?></strong> (<?= te('SNMP, port 161, tylko odczyt)? Portal zacznie wtedy regularnie odczytywać z niego wersję, interfejsy, adresy i sąsiadów, a pierwszy skan ruszy od razu.') ?></p>
            <form method="post" class="mb-0">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                <input type="hidden" name="action" value="snmp_add">
                <button class="btn btn-sm btn-warning"><i class="fas fa-plus mr-1"></i><?= te('Tak, dodaj do skanowania przez SNMP') ?></button>
                <span class="small text-muted ml-2"><?= te('Jeśli nie chcesz – nic nie rób, bez kliknięcia nic się nie doda.') ?></span>
            </form>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}
