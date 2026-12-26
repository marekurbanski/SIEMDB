<?php

/**
 * Bezpieczeństwo routerów, przełączników i zapór (nic się na nich nie instaluje):
 *  - historia konfiguracji: każdy skan porównuje ją z poprzednią, zmiana daje incydent,
 *  - niebezpieczne ustawienia: ocena konfiguracji MikroTika, Cisco i FortiGate,
 *  - logi z urządzeń (rsyslog → Logstash → OpenSearch): logowania z nowych adresów i autor zmiany.
 * Rozpoznawanie logów jest w siem/logstash/pipeline/scripts/network.rb, reguły w siem.php (SIEM_NET_RULES).
 */

const NETSEC_KEEP_CONFIGS = 100;
const NETSEC_LEARN_DAYS = 7;

function migrate_netsec(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $fk = 'FOREIGN KEY (network_device_id) REFERENCES network_devices(id) ON DELETE CASCADE';
    $pdo->exec("CREATE TABLE IF NOT EXISTS netsec_configs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        network_device_id INT NOT NULL,
        content MEDIUMTEXT NOT NULL,
        os_version VARCHAR(120) NULL,
        level VARCHAR(10) NULL,
        added INT NOT NULL DEFAULT 0,
        removed INT NOT NULL DEFAULT 0,
        diff MEDIUMTEXT NULL,
        changed_by VARCHAR(500) NULL,
        created_at DATETIME NOT NULL,
        seen_at DATETIME NOT NULL,
        KEY idx_netsec_configs (network_device_id, id),
        {$fk}
    ) {$charset}");
    // Oryginalny zrzut (z zasłoniętymi hasłami) do podglądu i porównania wersji; content to postać spłaszczona do wykrywania zmian.
    if (!table_has_column($pdo, 'netsec_configs', 'raw')) {
        try {
            $pdo->exec('ALTER TABLE netsec_configs ADD COLUMN raw MEDIUMTEXT NULL AFTER content');
        } catch (Throwable $e) {
            // kolumna już jest
        }
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS netsec_risks (
        network_device_id INT NOT NULL,
        risk VARCHAR(40) NOT NULL,
        level VARCHAR(10) NOT NULL,
        detail VARCHAR(500) NULL,
        first_seen DATETIME NOT NULL,
        accepted_by VARCHAR(190) NULL,
        accepted_at DATETIME NULL,
        accepted_note VARCHAR(500) NULL,
        PRIMARY KEY (network_device_id, risk),
        {$fk}
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS netsec_logins (
        network_device_id INT NOT NULL,
        source_ip VARCHAR(45) NOT NULL,
        user_name VARCHAR(190) NULL,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        PRIMARY KEY (network_device_id, source_ip),
        {$fk}
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS netsec_state (
        network_device_id INT NOT NULL PRIMARY KEY,
        checked_at DATETIME NULL,
        log_at DATETIME NULL,
        {$fk}
    ) {$charset}");
}

/* ====================== Konfiguracja: wiersze, sekrety, porównanie ====================== */

function netsec_vendor(string $config): string
{
    return match (true) {
        (bool) preg_match('~^/[a-z][a-z0-9 \-]*\r?$~m', $config) && (bool) preg_match('~RouterOS|^(add|set) ~m', $config) => 'mikrotik',
        (bool) preg_match('/^config \S+.*\n(.*\n)*?\s*(set|edit) /m', mb_substr($config, 0, 5000)) => 'fortigate',
        (bool) preg_match('/^(version \d|hostname |interface \S+)/m', $config) => 'cisco',
        default => '',
    };
}

/**
 * Zasłania hasła i klucze. Cisco i MikroTik: obok zasłony zostaje skrót, dzięki któremu widać, że hasło się zmieniło.
 * FortiGate szyfruje tę samą wartość za każdym razem inaczej, więc skrót zgłaszałby zmianę przy każdym skanie.
 */
function netsec_redact(string $config, string $vendor): string
{
    $hide = fn (string $value): string => '<***:' . substr(hash_hmac('sha256', $value, 'netsec' . scan_secret_key()), 0, 6) . '>';
    if ($vendor === 'mikrotik') {
        $config = (string) preg_replace('/\\\\\r?\n[ \t]*/', '', $config);   // długie wpisy są łamane w środku wyrazu
        $config = (string) preg_replace_callback('/(?<![\w\-.])([\w\-.]*(?:password|passwd|secret|passphrase|psk|private-key|shared-key|auth-key|token|api-key)[\w\-]*)=(\\\\"(?:[^"\\\\]|\\\\[^"])*\\\\"|"(?:[^"\\\\]|\\\\.)*"|[^\s"\\\\;&]+)/i',
            fn ($m) => in_array(strtolower(trim($m[2], '"\\')), ['', 'yes', 'no', 'none'], true) || str_starts_with($m[2], '<***') ? $m[0] : $m[1] . '=' . $hide($m[2]), $config);
        // Hasła wpisane w skryptach: :local haslo "abc", https://login:haslo@serwer
        $config = (string) preg_replace_callback('/(:(?:local|global|set)\s+\w*(?:pass|haslo|secret|token|key)\w*\s+)(\\\\"(?:[^"\\\\]|\\\\[^"])+\\\\"|[^\s;"\\\\]+)/i', fn ($m) => $m[1] . $hide($m[2]), $config);
        $config = (string) preg_replace_callback('~(://[^\s/:@"]+:)([^\s/@"]+)(@)~', fn ($m) => $m[1] . $hide($m[2]) . $m[3], $config);
        // Nazwa community SNMP jest hasłem (poza znanymi wszystkim public / private).
        return (string) preg_replace_callback('~^(/snmp community\r?\n)((?:(?:add|set) .*(?:\n|$))+)~m', fn ($m) => $m[1] . preg_replace_callback('/(?<![\w\-])name=(?!public\b|private\b)("[^"]*"|\S+)/', fn ($n) => 'name=' . $hide($n[1]), $m[2]), $config);
    }
    if ($vendor === 'fortigate') {
        $config = (string) preg_replace('/"-----BEGIN[^"]*PRIVATE KEY-----[^"]*"/', '<***>', $config);
        $config = (string) preg_replace('/^(\s*set (?:\S*(?:passwd|password|passphrase|secret|psk|pwd|private-key|auth-key|token)\S*|key)\s+).+$/mi', '$1<***>', $config);
        return (string) preg_replace('/\bENC \S+/', '<***>', $config);
    }
    $config = (string) preg_replace_callback('/^(.*?\bsnmp-server community )(?!public\b|private\b)(\S+)/m', fn ($m) => $m[1] . $hide($m[2]), $config);
    $config = (string) preg_replace_callback('/^(\s*snmp-server host .*\bversion (?:1|2c) )(\S+)/m', fn ($m) => $m[1] . $hide($m[2]), $config);
    $config = (string) preg_replace_callback('/^(\s*crypto isakmp key (?:\d )?)(\S+)/m', fn ($m) => $m[1] . $hide($m[2]), $config);
    return (string) preg_replace_callback('/(?<![\w\-])((?:password|secret|key-string|key|pre-shared-key|wpa-psk (?:ascii|hex)|auth (?:md5|sha)|priv (?:des|3des|aes)(?: (?:128|192|256))?)\s+(?:\d{1,2}\s+|encrypted\s+)?)(?!<\*\*\*|chain\b|\d{1,3}\s*$|generate\b)(\S+)/m', fn ($m) => $m[1] . $hide($m[2]), $config);
}

/** Konfiguracja jako wiersze, z których każdy mówi, gdzie leży ("/ip service set telnet disabled=yes"). Daty i liczniki z nagłówka odpadają. */
function netsec_lines(string $config, string $vendor): array
{
    $config = str_replace("\r", '', $config);
    if ($vendor === 'mikrotik') {
        $config = (string) preg_replace('/\\\\\n[ \t]*/', '', $config);
    }
    $out = [];
    $path = [];
    foreach (explode("\n", $config) as $line) {
        $line = rtrim($line);
        $text = trim($line);
        if ($text === '') {
            continue;
        }
        if ($vendor === 'mikrotik') {
            if ($text[0] === '/') {
                $path = [$text];
            } elseif ($text[0] !== '#') {
                $out[] = ($path[0] ?? '') . ' ' . $text;
            }
        } elseif ($vendor === 'fortigate') {
            if ($text[0] === '#') {
                continue;
            }
            if (preg_match('/^(config|edit) /', $text)) {
                $path[] = $text;
                if (str_starts_with($text, 'edit ')) {
                    $out[] = implode(' › ', $path);
                }
            } elseif ($text === 'next' || $text === 'end') {
                array_pop($path);
            } else {
                $out[] = implode(' › ', [...$path, $text]);
            }
        } else {
            if ($text[0] === '!' || preg_match('/^(Building configuration|Current configuration|Using \d+ |ntp clock-period|end$)/', $text)) {
                continue;
            }
            $depth = strlen($line) - strlen(ltrim($line));
            $path = array_filter($path, fn ($d) => $d < $depth, ARRAY_FILTER_USE_KEY);
            $out[] = implode(' › ', [...array_values($path), $text]);
            $path[$depth] = $text;
        }
    }
    return $out;
}

/** Różnica dwóch list wierszy: ["+wiersz", "-wiersz", ...] w kolejności występowania. */
function netsec_diff(array $old, array $new): array
{
    $old = array_values($old);
    $new = array_values($new);
    $from = 0;
    while (isset($old[$from], $new[$from]) && $old[$from] === $new[$from]) {
        $from++;
    }
    $n = count($old);
    $m = count($new);
    while ($n > $from && $m > $from && $old[$n - 1] === $new[$m - 1]) {
        $n--;
        $m--;
    }
    $a = array_slice($old, $from, $n - $from);
    $b = array_slice($new, $from, $m - $from);
    $diff = [];
    if (count($a) * count($b) > 1_000_000) {
        // Za duże na dokładne dopasowanie: liczy się, czego ubyło i co doszło.
        $left = array_count_values($a);
        foreach ($b as $line) {
            if (($left[$line] ?? 0) > 0) {
                $left[$line]--;
            } else {
                $diff[] = '+' . $line;
            }
        }
        foreach ($left as $line => $count) {
            for (; $count > 0; $count--) {
                $diff[] = '-' . $line;
            }
        }
        return $diff;
    }
    $na = count($a);
    $nb = count($b);
    $len = array_fill(0, $na + 1, array_fill(0, $nb + 1, 0));
    for ($i = $na - 1; $i >= 0; $i--) {
        for ($j = $nb - 1; $j >= 0; $j--) {
            $len[$i][$j] = $a[$i] === $b[$j] ? $len[$i + 1][$j + 1] + 1 : max($len[$i + 1][$j], $len[$i][$j + 1]);
        }
    }
    for ($i = $j = 0; $i < $na || $j < $nb;) {
        if ($i < $na && $j < $nb && $a[$i] === $b[$j]) {
            $i++;
            $j++;
        } elseif ($j >= $nb || ($i < $na && $len[$i + 1][$j] >= $len[$i][$j + 1])) {
            $diff[] = '-' . $a[$i++];
        } else {
            $diff[] = '+' . $b[$j++];
        }
    }
    return $diff;
}

/**
 * Jak ważna jest zmiana: high - konta, zapora, usługi zarządzania, VPN, logi, skrypty; low - listy adresów, dzierżawy DHCP i statyczny DNS
 * (często dopisują je skrypty; lista, która wpuszcza przez zaporę, jest ważna); medium - reszta.
 */
function netsec_change_level(array $diff, string $vendor, array $lines): string
{
    $trusted = [];
    if ($vendor === 'mikrotik') {
        foreach ($lines as $line) {
            if (preg_match('~^/ip(v6)? firewall (filter|nat|raw) ~', $line) && preg_match('/action=(accept|dst-nat)/', $line) && preg_match('/src-address-list=("[^"]*"|\S+)/', $line, $m)) {
                $trusted[trim($m[1], '"!')] = true;
            }
        }
    }
    $level = 'low';
    foreach ($diff as $line) {
        $text = substr($line, 1);
        if ($vendor === 'mikrotik' && preg_match('~^/ip(v6)? firewall address-list ~', $text)) {
            $list = preg_match('/ list=("[^"]*"|\S+)/', $text, $m) ? trim($m[1], '"') : '';
            $one = isset($trusted[$list]) ? 'high' : 'low';
        } elseif ($vendor === 'mikrotik' && preg_match('~^/ip (dhcp-server lease|dns static) ~', $text)) {
            $one = 'low';
        } else {
            $high = match ($vendor) {
                'mikrotik' => '~^/(user|certificate|snmp|radius|system (logging|script|scheduler)|ip(v6)? (firewall|service|ssh|proxy|socks|ipsec)|ppp|interface (\S+-server|wireguard|ovpn|sstp|l2tp|pptp)|tool (mac-server|romon|netwatch))~',
                'fortigate' => '/^config (system (admin|accprofile|api-user|snmp|global|interface)|firewall (policy|local-in-policy|vip|address)|vpn|user|log)/',
                default => '/^(username|enable|aaa|snmp-server|line|ip (http|ssh|access-list|nat)|access-list|crypto|logging|tacacs|radius|event manager|no (aaa|logging))/',
            };
            $one = preg_match($high, $text) ? 'high' : 'medium';
        }
        $level = SIEM_LEVELS[$one] > SIEM_LEVELS[$level] ? $one : $level;
    }
    return $level;
}

/** Czy urządzenie oddało całą konfigurację. Urwany zrzut wyglądałby jak skasowanie reszty ustawień. */
function netsec_config_complete(string $config, string $vendor, ?bool $marker): bool
{
    return match ($vendor) {
        'mikrotik' => $marker === true && !preg_match('/^#\s*(error|interrupted|script error)/mi', $config),
        'fortigate' => (bool) preg_match('/\nend\s*(\n\S+ [#$]\s*)?$/', rtrim($config)),
        'cisco' => (bool) preg_match('/^end\s*$/m', $config),
        default => false,
    };
}

/* ====================== Skan ====================== */

/** Wywoływane po zapisaniu skanu urządzenia. Zwraca wiersz do dziennika skanu. */
function netsec_scan(PDO $pdo, int $deviceId, array $dev): string
{
    $config = (string) ($dev['config_dump'] ?? '');
    $vendor = $config !== '' ? netsec_vendor($config) : '';
    if ($vendor === '') {
        return '';
    }
    $complete = netsec_config_complete($config, $vendor, $dev['config_complete'] ?? null);
    if (!$complete) {
        return 'Bezpieczeństwo: urządzenie nie oddało całej konfiguracji, porównanie i ocena pominięte.';
    }
    $risks = netsec_risks_save($pdo, $deviceId, netsec_risks($dev, $config, $vendor));
    $change = netsec_config_save($pdo, $deviceId, netsec_redact($config, $vendor), $vendor);
    $pdo->prepare('INSERT INTO netsec_state (network_device_id, checked_at) VALUES (?, NOW()) ON DUPLICATE KEY UPDATE checked_at = NOW()')->execute([$deviceId]);
    if (!siem_configured()) {
        siem_notify();      // bez OpenSearch nie działa pętla siem-sync, która wysyła powiadomienia
    }
    return 'Bezpieczeństwo: niebezpieczne ustawienia ' . $risks . ($change === null ? ', konfiguracja bez zmian' : ', zmiana konfiguracji +' . $change[0] . ' / -' . $change[1]);
}

/** Zapisuje konfigurację, jeśli różni się od poprzedniej. Zwraca [dodane, usunięte] albo null. */
function netsec_config_save(PDO $pdo, int $deviceId, string $config, string $vendor): ?array
{
    $lines = netsec_lines($config, $vendor);
    $os = preg_match('/by RouterOS (\S+)|^version (\S+)|^#config-version=([^:\s]+)/m', $config, $m) ? (string) end($m) : null;
    $stmt = $pdo->prepare('SELECT id, content, os_version, seen_at, raw IS NULL AS no_raw FROM netsec_configs WHERE network_device_id = ? ORDER BY id DESC LIMIT 1');
    $stmt->execute([$deviceId]);
    $last = $stmt->fetch();
    $content = implode("\n", $lines);
    $raw = mb_convert_encoding($config, 'UTF-8', 'UTF-8');
    $insert = $pdo->prepare('INSERT INTO netsec_configs (network_device_id, content, raw, os_version, level, added, removed, diff, changed_by, created_at, seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())');
    if (!$last) {
        $insert->execute([$deviceId, $content, $raw, $os, null, 0, 0, null, null]);
        return null;
    }
    if ($last['content'] === $content) {
        // Wersje sprzed zapisu oryginału dostają go przy pierwszym skanie, który potwierdzi tę samą konfigurację.
        $pdo->prepare('UPDATE netsec_configs SET seen_at = NOW()' . ($last['no_raw'] ? ', raw = ?' : '') . ' WHERE id = ?')->execute($last['no_raw'] ? [$raw, (int) $last['id']] : [(int) $last['id']]);
        return null;
    }
    $diff = netsec_diff(explode("\n", (string) $last['content']), $lines);
    $added = count(array_filter($diff, fn ($l) => $l[0] === '+'));
    $removed = count($diff) - $added;
    $level = netsec_change_level($diff, $vendor, $lines);
    if ($os !== $last['os_version'] && $level === 'high') {
        $level = 'medium';      // nowa wersja systemu sama przestawia zapis wielu ustawień
    }
    $who = netsec_who($deviceId, (string) $last['seen_at']);
    $insert->execute([$deviceId, $content, $raw, $os, $level, $added, $removed, implode("\n", array_slice($diff, 0, 2000)), $who ?: null]);
    $pdo->prepare('DELETE FROM netsec_configs WHERE network_device_id = ? AND id <= (SELECT id FROM (SELECT id FROM netsec_configs WHERE network_device_id = ? ORDER BY id DESC LIMIT 1 OFFSET ' . NETSEC_KEEP_CONFIGS . ') old)')->execute([$deviceId, $deviceId]);
    netsec_incident($deviceId, 'config', 'SIEMDB: zmiana konfiguracji urządzenia sieciowego', $level, array_filter([
        'changed_by' => $who, 'added' => $added, 'removed' => $removed, 'os_version' => $os, 'previous_os_version' => $os !== $last['os_version'] ? $last['os_version'] : null, 'changes' => array_slice($diff, 0, 100),
    ], fn ($v) => $v !== null && $v !== ''));
    return [$added, $removed];
}

/** Kto zmieniał konfigurację od podanej chwili - z logów urządzenia. Pusty napis, gdy logi nie przychodzą. */
function netsec_who(int $deviceId, string $since): string
{
    if (!siem_configured()) {
        return '';
    }
    try {
        $found = siem_request('POST', 'siem-network/_search', ['size' => 200, '_source' => ['user', 'source'], 'query' => ['bool' => ['filter' => [
            netsec_uid_filter([$deviceId]), ['terms' => ['event_name' => ['net_config_change', 'net_user_change']]], ['range' => ['@timestamp' => ['gte' => gmdate('Y-m-d\TH:i:s\Z', strtotime($since))]]],
        ]]]], 5);
    } catch (Throwable) {
        return '';
    }
    $who = [];
    foreach ($found['hits']['hits'] ?? [] as $hit) {
        $user = (string) ($hit['_source']['user']['name'] ?? '');
        $ip = (string) ($hit['_source']['source']['ip'] ?? '');
        if ($user !== '') {
            $who[$user . ($ip !== '' ? ' (' . $ip . ')' : '')] = true;
        }
    }
    return mb_substr(implode(', ', array_keys($who)), 0, 500);
}

/** Incydent utworzony przez portal, bez udziału OpenSearch. Obowiązuje ten sam najniższy poziom co dla reguł. */
function netsec_incident(int $deviceId, string $key, string $title, string $level, array $details, ?string $sourceIp = null): void
{
    if (SIEM_LEVELS[$level] < (SIEM_LEVELS[(string) setting_get('siem_min_level', 'medium')] ?? 2)) {
        return;
    }
    $stmt = db()->prepare('SELECT COALESCE(NULLIF(hostname, ""), name) AS host, management_ip FROM network_devices WHERE id = ?');
    $stmt->execute([$deviceId]);
    $device = $stmt->fetch() ?: ['host' => '', 'management_ip' => ''];
    siem_incident_raise([
        'rule_id' => 'netsec-' . $key, 'rule_name' => $title, 'level' => $level, 'log_type' => 'network', 'host' => (string) $device['host'], 'ip' => (string) $device['management_ip'],
        'entity_type' => 'network_devices', 'entity_id' => $deviceId, 'source' => (string) $sourceIp, 'sample' => $details, 'at' => date('Y-m-d H:i:s'),
    ]);
}

/* ====================== Niebezpieczne ustawienia ====================== */

/** Kod => [co jest nie tak, co zrobić]. */
function netsec_risk_labels(): array
{
    return [
        'mgmt_exposed' => [t('Panel zarządzania dostępny z internetu'), t('Ogranicz dostęp do zaufanych adresów w zaporze albo w ustawieniach usługi.')],
        'dns_open' => [t('Serwer DNS odpowiada na pytania z internetu'), t('Zablokuj port 53 od strony internetu. Otwarty DNS służy do ataków na innych.')],
        'no_firewall' => [t('Brak zapory od strony internetu'), t('Dodaj reguły, które wpuszczają tylko potrzebny ruch, a resztę odrzucają.')],
        'port_forward' => [t('Przekierowanie z internetu na wrażliwy port w sieci'), t('Zamiast przekierowania użyj VPN albo ogranicz adresy źródłowe.')],
        'allow_any' => [t('Reguła zapory wpuszcza wszystko'), t('Zawęź regułę do potrzebnych adresów i usług.')],
        'plain_mgmt' => [t('Zarządzanie bez szyfrowania'), t('Wyłącz te usługi i używaj SSH albo HTTPS.')],
        'snmp_public' => [t('SNMP z domyślną nazwą community'), t('Wyłącz tę community albo użyj SNMP v3.')],
        'snmp_write' => [t('SNMP pozwala zmieniać ustawienia'), t('Ustaw dostęp tylko do odczytu.')],
        'default_admin' => [t('Działa domyślne konto admin'), t('Załóż konto z inną nazwą i wyłącz admin.')],
        'weak_password' => [t('Hasła zapisane w słabej postaci'), t('Użyj secret zamiast password.')],
        'no_login' => [t('Zdalny dostęp bez hasła'), t('Włącz logowanie na liniach vty.')],
        'proxy' => [t('Włączone proxy'), t('Wyłącz, jeśli nikt go nie używa. Włamywacze często je zostawiają.')],
        'upnp' => [t('UPnP pozwala urządzeniom otwierać porty'), t('Wyłącz UPnP, jeśli nie jest potrzebny.')],
        'pptp' => [t('Przestarzały VPN PPTP'), t('Przejdź na WireGuard, IPsec albo L2TP z IPsec.')],
        'l2tp_plain' => [t('VPN L2TP bez wymaganego IPsec'), t('Ustaw use-ipsec=required.')],
        'script_fetch' => [t('Skrypt pobiera plik z sieci i go uruchamia'), t('Sprawdź, czy to Twój skrypt. Tak działa wiele włamań na MikroTika.')],
        'bandwidth_test' => [t('Test przepustowości bez logowania'), t('Wyłącz serwer testu albo włącz uwierzytelnianie.')],
        'l2_mgmt' => [t('Zarządzanie po adresie MAC na wszystkich portach'), t('Ogranicz do portów sieci zarządzania.')],
        'ssh_weak' => [t('SSH dopuszcza słabe szyfrowanie'), t('Włącz silne szyfrowanie SSH.')],
        'no_remote_log' => [t('Logi nie wychodzą z urządzenia'), t('Włącz wysyłanie logów do SIEM poleceniami z tej strony.')],
    ];
}

/** Adres z internetu (publiczny), a nie sieć prywatna, CGNAT czy loopback. */
function netsec_public_ip(string $ip): bool
{
    $ip = explode('/', $ip)[0];
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false
        && !(filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && (ip2long($ip) & 0xFFC00000) === ip2long('100.64.0.0'));
}

/**
 * Interfejsy MikroTika wychodzące do internetu: [nazwa => adres]. Sam publiczny adres nie wystarcza, bo takie zakresy bywają używane
 * w sieciach wewnętrznych - musi być jeszcze ślad w konfiguracji (lista WAN, klient DHCP, NAT na wyjściu, brama domyślna), a nie własny serwer DHCP.
 */
function netsec_mikrotik_wan(array $dev, array $lines): array
{
    $hints = $lan = $gateways = [];
    foreach (netsec_mikrotik_menu($lines, '/interface list member') as $row) {
        if (preg_match('/wan|internet|isp/i', $row['list'] ?? '')) {
            $hints[$row['interface'] ?? ''] = true;
        }
    }
    foreach ([...netsec_mikrotik_menu($lines, '/ip dhcp-client'), ...netsec_mikrotik_menu($lines, '/interface pppoe-client')] as $row) {
        $hints[$row['interface'] ?? ''] = $hints[$row['name'] ?? ''] = true;
    }
    foreach (netsec_mikrotik_menu($lines, '/ip firewall nat') as $row) {
        if (($row['chain'] ?? '') === 'srcnat' && isset($row['out-interface']) && $row['out-interface'][0] !== '!') {
            $hints[$row['out-interface']] = true;
        }
    }
    foreach (netsec_mikrotik_menu($lines, '/ip dhcp-server') as $row) {
        $lan[$row['interface'] ?? ''] = true;
    }
    foreach (netsec_mikrotik_menu($lines, '/ip route') as $row) {
        if (in_array($row['dst-address'] ?? '0.0.0.0/0', ['', '0.0.0.0/0'], true)) {
            $gateways[] = explode('%', $row['gateway'] ?? '')[0];
        }
    }
    $out = [];
    foreach ($dev['interfaces'] ?? [] as $iface) {
        $name = (string) $iface['name'];
        if (isset($lan[$name]) || preg_match('/down|disabled/i', (string) ($iface['status'] ?? '')) || preg_match('/^<|l2tp|pptp|sstp|ovpn|eoip|gre|ipip|wireguard|^wg/i', $name)) {
            continue;
        }
        foreach ((array) ($iface['ips'] ?? []) as $ip) {
            $gateway = (bool) array_filter($gateways, fn ($g) => $g === $name || (filter_var($g, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && str_contains((string) $ip, '/') && netsec_in_network($g, (string) $ip)));
            if (netsec_public_ip((string) $ip) && (isset($hints[$name]) || $gateway)) {
                $out[$name] = explode('/', (string) $ip)[0];
            }
        }
    }
    return $out;
}

function netsec_in_network(string $ip, string $cidr): bool
{
    [$net, $bits] = explode('/', $cidr) + [1 => '32'];
    $mask = (int) $bits === 0 ? 0 : (~0 << (32 - (int) $bits)) & 0xFFFFFFFF;
    return filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && (ip2long($ip) & $mask) === (ip2long($net) & $mask);
}

/** Ocena konfiguracji: [kod => [poziom, szczegół]]. */
function netsec_risks(array $dev, string $config, string $vendor): array
{
    $risks = [];
    $add = function (string $code, string $level, string $detail = '') use (&$risks): void {
        $old = $risks[$code] ?? null;
        $risks[$code] = [$old && SIEM_LEVELS[$old[0]] > SIEM_LEVELS[$level] ? $old[0] : $level, mb_substr(implode('; ', array_unique(array_filter([$old[1] ?? '', $detail]))), 0, 500)];
    };
    $lines = netsec_lines($config, $vendor);
    match ($vendor) {
        'mikrotik' => netsec_risks_mikrotik($dev, $lines, $add),
        'cisco' => netsec_risks_cisco($lines, $add),
        'fortigate' => netsec_risks_fortigate($dev, $lines, $add),
    };
    return $risks;
}

/** Wiersze jednego menu MikroTika jako tablice ustawień; wyłączone wpisy odpadają. */
function netsec_mikrotik_menu(array $lines, string $menu): array
{
    $rows = [];
    foreach ($lines as $line) {
        if (preg_match('~^' . preg_quote($menu, '~') . ' (add|set) (.*)$~', $line, $m)) {
            $row = mikrotik_export_props($m[2]);
            if (($row['disabled'] ?? '') !== 'yes') {
                $rows[] = $row + ['_raw' => $m[2]];
            }
        }
    }
    return $rows;
}

/**
 * Interfejsy, przez które zapora MikroTika wpuszcza z internetu nowe połączenie na dany port samego routera.
 * Liczą się tylko reguły, które na pewno obejmują każdego nadawcę; reguły z warunkiem na nadawcę nie wystawiają portu wszystkim.
 */
function netsec_mikrotik_open(array $lines, array $wan, string $proto, int $port): array
{
    $lists = [];
    foreach (netsec_mikrotik_menu($lines, '/interface list member') as $row) {
        $lists[$row['list'] ?? ''][$row['interface'] ?? ''] = true;
    }
    $ports = function (string $spec) use ($port): bool {
        $not = str_starts_with($spec, '!');
        foreach (explode(',', ltrim($spec, '!')) as $part) {
            [$from, $to] = array_pad(explode('-', $part, 2), 2, $part);
            if ($port >= (int) $from && $port <= (int) $to) {
                return !$not;
            }
        }
        return $not;
    };
    // true - reguła obejmuje połączenie, false - nie obejmuje, null - tylko część nadawców
    $match = function (array $rule, string $iface) use ($lists, $ports, $proto): ?bool {
        $partial = false;
        foreach ($rule as $key => $value) {
            switch ($key) {
                case '_raw': case 'action': case 'chain': case 'comment': case 'disabled': case 'log': case 'log-prefix': case 'jump-target': case 'reject-with':
                    break;
                case 'protocol':
                    if ((ltrim($value, '!') === $proto) === str_starts_with($value, '!')) {
                        return false;
                    }
                    break;
                case 'dst-port': case 'port':
                    if (!$ports($value)) {
                        return false;
                    }
                    break;
                case 'connection-state':
                    if (in_array('new', explode(',', ltrim($value, '!')), true) === str_starts_with($value, '!')) {
                        return false;
                    }
                    break;
                case 'in-interface':
                    if ((ltrim($value, '!') === $iface) === str_starts_with($value, '!')) {
                        return false;
                    }
                    break;
                case 'in-interface-list':
                    $list = ltrim($value, '!');
                    if (($list === 'all' || isset($lists[$list][$iface])) === str_starts_with($value, '!')) {
                        return false;
                    }
                    break;
                default:
                    $partial = true;
            }
        }
        return $partial ? null : true;
    };
    $filter = netsec_mikrotik_menu($lines, '/ip firewall filter');
    $raw = netsec_mikrotik_menu($lines, '/ip firewall raw');
    $walk = function (array $rules, string $chain, string $iface, int $depth) use (&$walk, $match): ?string {
        foreach ($rules as $rule) {
            if (($rule['chain'] ?? '') !== $chain || $match($rule, $iface) !== true) {
                continue;
            }
            $action = $rule['action'] ?? 'accept';
            if (in_array($action, ['drop', 'reject', 'tarpit'], true)) {
                return 'drop';
            }
            if ($action === 'accept') {
                return 'accept';
            }
            if ($action === 'return') {
                return null;
            }
            if ($action === 'jump' && $depth < 10 && ($result = $walk($rules, (string) ($rule['jump-target'] ?? ''), $iface, $depth + 1)) !== null) {
                return $result;
            }
        }
        return null;
    };
    return array_values(array_filter(array_map('strval', array_keys($wan)), fn ($iface) => $walk($raw, 'prerouting', $iface, 0) !== 'drop' && $walk($filter, 'input', $iface, 0) !== 'drop'));
}

function netsec_risks_mikrotik(array $dev, array $lines, callable $add): void
{
    $menu = fn (string $name) => netsec_mikrotik_menu($lines, $name);
    $setting = function (string $name, string $key) use ($menu): string {
        $value = '';
        foreach ($menu($name) as $row) {
            $value = $row[$key] ?? $value;
        }
        return $value;
    };
    $wan = netsec_mikrotik_wan($dev, $lines);
    $open = fn (string $proto, int $port): array => netsec_mikrotik_open($lines, $wan, $proto, $port);
    $everyone = fn (array $service): bool => in_array(trim((string) ($service['allowed_from'] ?? '')), ['', '0.0.0.0/0', '::/0', '0.0.0.0/0,::/0'], true);

    $exposed = $plain = [];
    foreach ($dev['services'] ?? [] as $service) {
        $name = strtolower((string) $service['name']);
        if (empty($service['enabled'])) {
            continue;
        }
        if (in_array($name, ['telnet', 'ftp', 'www', 'api'], true)) {
            $plain[] = $name;
        }
        if (in_array($name, ['telnet', 'ftp', 'www', 'www-ssl', 'api', 'api-ssl', 'ssh', 'winbox'], true) && $everyone($service) && ($through = $open('tcp', (int) $service['port']))) {
            $exposed[] = $name . ' (' . (int) $service['port'] . ', ' . implode(' ', $through) . ')';
        }
    }
    if ($exposed) {
        $add('mgmt_exposed', 'high', implode(', ', $exposed));
    }
    if ($plain) {
        $add('plain_mgmt', array_intersect($plain, ['telnet', 'ftp']) ? 'medium' : 'low', implode(', ', $plain));
    }
    if ($wan && !array_filter($menu('/ip firewall filter'), fn ($r) => ($r['chain'] ?? '') === 'input' && in_array($r['action'] ?? 'accept', ['drop', 'reject', 'tarpit', 'jump'], true))) {
        $add('no_firewall', 'high', implode(', ', array_map(fn ($i, $ip) => $i . ' ' . $ip, array_keys($wan), $wan)));
    }
    if ($setting('/ip dns', 'allow-remote-requests') === 'yes' && ($through = $open('udp', 53) ?: $open('tcp', 53))) {
        $add('dns_open', 'high', implode(', ', $through));
    }
    if ($setting('/snmp', 'enabled') === 'yes') {
        // Community "public" istnieje fabrycznie, a zrzut pokazuje tylko to, co zmieniono.
        $default = 'public';
        foreach ($lines as $line) {
            if (preg_match('~^/snmp community set \[ find default=yes \] (.*)$~', $line, $m)) {
                $row = mikrotik_export_props($m[1]);
                $default = ($row['disabled'] ?? '') === 'yes' ? '' : ($row['name'] ?? $default);
                if ($default !== '' && !in_array($row['addresses'] ?? '', ['', '0.0.0.0/0', '::/0'], true)) {
                    $default = '';
                }
            }
        }
        foreach ([['name' => $default], ...$menu('/snmp community')] as $row) {
            if (in_array($row['name'] ?? '', ['public', 'private'], true)) {
                $add('snmp_public', $open('udp', 161) ? 'high' : 'medium', $row['name']);
            }
            if (($row['write-access'] ?? '') === 'yes') {
                $add('snmp_write', 'medium');
            }
        }
    }
    foreach ($dev['admin_users'] ?? [] as $user) {
        if (($user['name'] ?? '') === 'admin' && empty($user['disabled'])) {
            $add('default_admin', $exposed ? 'medium' : 'low');
        }
    }
    foreach (['/ip proxy' => [8080, 'proxy'], '/ip socks' => [1080, 'socks']] as $path => [$port, $name]) {
        if ($setting($path, 'enabled') === 'yes') {
            $add('proxy', $open('tcp', (int) ($setting($path, 'port') ?: $port)) ? 'high' : 'medium', $name);
        }
    }
    if ($setting('/ip upnp', 'enabled') === 'yes') {
        $add('upnp', 'medium');
    }
    if ($setting('/interface pptp-server server', 'enabled') === 'yes') {
        $add('pptp', 'medium');
    }
    if ($setting('/interface l2tp-server server', 'enabled') === 'yes' && $setting('/interface l2tp-server server', 'use-ipsec') !== 'required') {
        $add('l2tp_plain', 'low');
    }
    if ($setting('/tool bandwidth-server', 'authenticate') === 'no' && $setting('/tool bandwidth-server', 'enabled') !== 'no') {
        $add('bandwidth_test', 'medium');
    }
    if (in_array($setting('/tool mac-server mac-winbox', 'allowed-interface-list') ?: 'all', ['all'], true)) {
        $add('l2_mgmt', 'low');
    }
    if ($setting('/ip ssh', 'strong-crypto') !== 'yes') {
        $add('ssh_weak', 'low');
    }
    foreach ([...$menu('/system script'), ...$menu('/system scheduler')] as $row) {
        $source = (string) ($row['source'] ?? $row['on-event'] ?? '');
        if (preg_match('/fetch\b/i', $source) && preg_match('~(^|[\s/;{])import\b~i', $source)) {
            $add('script_fetch', 'high', (string) ($row['name'] ?? ''));
        }
    }
    foreach ($menu('/ip firewall filter') as $rule) {
        $conditions = array_diff_key($rule, array_flip(['_raw', 'action', 'chain', 'comment', 'disabled', 'log', 'log-prefix']));
        if (($rule['action'] ?? 'accept') === 'accept' && !$conditions && in_array($rule['chain'] ?? '', ['input', 'forward'], true)) {
            $add('allow_any', $wan ? 'medium' : 'low', $rule['chain'] . (($rule['comment'] ?? '') !== '' ? ' (' . $rule['comment'] . ')' : ''));
        }
    }
    $forward = [];
    foreach ($wan ? $menu('/ip firewall nat') : [] as $rule) {
        if (($rule['action'] ?? '') !== 'dst-nat' || isset($rule['src-address']) || isset($rule['src-address-list'])) {
            continue;
        }
        foreach ([$rule['dst-port'] ?? '', $rule['to-ports'] ?? ''] as $spec) {
            foreach (array_intersect(preg_split('/[,\-]/', $spec) ?: [], array_keys(NETSEC_SENSITIVE_PORTS)) as $port) {
                $forward[] = NETSEC_SENSITIVE_PORTS[$port] . ' (' . $port . ') → ' . ($rule['to-addresses'] ?? '?');
            }
        }
    }
    if ($forward) {
        $add('port_forward', 'high', implode(', ', array_unique($forward)));
    }
    $remote = ['remote' => true];
    foreach ($menu('/system logging action') as $row) {
        if (($row['target'] ?? '') === 'remote' && isset($row['name'])) {
            $remote[$row['name']] = true;
        }
    }
    if (!array_filter($menu('/system logging'), fn ($r) => isset($remote[$r['action'] ?? '']))) {
        $add('no_remote_log', 'low');
    }
}

/** Porty, których nie wystawia się do internetu. */
const NETSEC_SENSITIVE_PORTS = [21 => 'FTP', 22 => 'SSH', 23 => 'Telnet', 135 => 'RPC', 139 => 'NetBIOS', 445 => 'SMB', 1433 => 'MSSQL', 3306 => 'MySQL', 3389 => 'RDP', 5432 => 'PostgreSQL', 5900 => 'VNC', 5985 => 'WinRM', 6379 => 'Redis', 8291 => 'Winbox', 9200 => 'OpenSearch', 27017 => 'MongoDB'];

function netsec_risks_cisco(array $lines, callable $add): void
{
    $has = fn (string $regex): bool => (bool) preg_grep($regex, $lines);
    $plain = [];
    if ($has('/^line vty .* › transport input (.* )?(telnet|all)\b/')) {
        $plain[] = 'telnet';
    }
    if ($has('/^ip http server$/')) {
        $plain[] = 'http';
    }
    if ($plain) {
        $add('plain_mgmt', 'medium', implode(', ', $plain));
    }
    if ($has('/^line vty .* › no login$/')) {
        $add('no_login', 'high');
    }
    foreach (preg_grep('/^snmp-server community /', $lines) as $line) {
        if (preg_match('/^snmp-server community (public|private)\b/', $line, $m)) {
            $add('snmp_public', 'medium', $m[1]);
        }
        if (preg_match('/^snmp-server community \S+( view \S+)? RW\b/i', $line)) {
            $add('snmp_write', 'medium');
        }
    }
    $weak = [];
    foreach (preg_grep('/^(enable password |username \S+ .*\bpassword |username \S+ password )/', $lines) as $line) {
        $weak[] = preg_match('/^username (\S+)/', $line, $m) ? $m[1] : 'enable';
    }
    if ($weak) {
        $add('weak_password', 'medium', implode(', ', array_unique($weak)));
    }
    if ($has('/^ip ssh version 1$/')) {
        $add('ssh_weak', 'medium');
    }
    if ($has('/^username admin\b/')) {
        $add('default_admin', 'low');
    }
    if (!$has('/^logging (host )?\d/') && !$has('/^logging host /')) {
        $add('no_remote_log', 'low');
    }
}

function netsec_risks_fortigate(array $dev, array $lines, callable $add): void
{
    $tree = [];
    foreach ($lines as $line) {
        $parts = explode(' › ', $line);
        if (count($parts) === 3 && str_starts_with($parts[1], 'edit ') && preg_match('/^set (\S+) (.*)$/', $parts[2], $m)) {
            $tree[substr($parts[0], 7)][trim(substr($parts[1], 5), '"')][$m[1]] = $m[2];
        }
    }
    $wan = [];
    foreach ($tree['system interface'] ?? [] as $name => $iface) {
        $access = explode(' ', $iface['allowaccess'] ?? '');
        $isWan = ($iface['role'] ?? '') === 'wan' || netsec_public_ip(explode(' ', $iface['ip'] ?? '')[0]);
        if ($isWan) {
            $wan[$name] = true;
            if ($hit = array_intersect($access, ['https', 'http', 'ssh', 'telnet'])) {
                $add('mgmt_exposed', 'high', $name . ': ' . implode(', ', $hit));
            }
        }
        if ($hit = array_intersect($access, ['http', 'telnet'])) {
            $add('plain_mgmt', 'medium', $name . ': ' . implode(', ', $hit));
        }
    }
    if (isset($tree['system admin']['admin']) && !preg_grep('/^trusthost/', array_keys($tree['system admin']['admin']))) {
        $add('default_admin', 'medium');
    }
    foreach ($tree['system snmp community'] ?? [] as $row) {
        $name = trim($row['name'] ?? '', '"');
        if (in_array($name, ['public', 'private'], true) && ($row['status'] ?? '') !== 'disable') {
            $add('snmp_public', 'medium', $name);
        }
    }
    foreach ($tree['firewall policy'] ?? [] as $id => $rule) {
        if (($rule['action'] ?? '') === 'accept' && ($rule['status'] ?? '') !== 'disable' && ($rule['srcaddr'] ?? '') === '"all"' && ($rule['dstaddr'] ?? '') === '"all"' && ($rule['service'] ?? '') === '"ALL"') {
            $fromWan = isset($wan[trim($rule['srcintf'] ?? '', '"')]) || ($rule['srcintf'] ?? '') === '"any"';
            $add('allow_any', $fromWan ? 'high' : 'low', '#' . $id);
        }
    }
    if (!preg_grep('/^config log (syslogd\d?|fortianalyzer\d?) setting › set status enable$/', $lines)) {
        $add('no_remote_log', 'low');
    }
}

/** Zapisuje ocenę, nowe zagrożenia zgłasza jednym incydentem na urządzenie. Gdy nie zostało już żadne ważne, incydent sam się zamyka. Zwraca liczbę. */
function netsec_risks_save(PDO $pdo, int $deviceId, array $risks): int
{
    $stmt = $pdo->prepare('SELECT risk, level, detail, accepted_at FROM netsec_risks WHERE network_device_id = ?');
    $stmt->execute([$deviceId]);
    $old = array_column($stmt->fetchAll(), null, 'risk');
    $save = $pdo->prepare('INSERT INTO netsec_risks (network_device_id, risk, level, detail, first_seen) VALUES (?, ?, ?, ?, NOW()) ON DUPLICATE KEY UPDATE level = VALUES(level), detail = VALUES(detail)');
    $unaccept = $pdo->prepare('UPDATE netsec_risks SET accepted_at = NULL, accepted_by = NULL, accepted_note = NULL WHERE network_device_id = ? AND risk = ?');
    $new = [];
    $left = 0;
    $min = SIEM_LEVELS[(string) setting_get('siem_min_level', 'medium')] ?? 2;
    foreach ($risks as $code => [$level, $detail]) {
        $before = $old[$code] ?? null;
        $save->execute([$deviceId, $code, $level, $detail ?: null]);
        // Zgoda dotyczyła tego, co wtedy było widać; nowy zakres albo wyższy poziom trzeba ocenić jeszcze raz.
        $items = fn (string $text): array => array_filter(preg_split('/[;,] /', $text) ?: []);
        $worse = !$before || SIEM_LEVELS[$level] > SIEM_LEVELS[$before['level']] || array_diff($items($detail), $items((string) $before['detail']));
        if ($before && $before['accepted_at'] && $worse) {
            $unaccept->execute([$deviceId, $code]);
        }
        $open = !$before || !$before['accepted_at'] || $worse;
        if ($open && SIEM_LEVELS[$level] >= $min) {
            $left++;
            if ($worse) {
                $new[$code] = [$level, $detail];
            }
        }
    }
    foreach (array_diff_key($old, $risks) as $code => $row) {
        $pdo->prepare('DELETE FROM netsec_risks WHERE network_device_id = ? AND risk = ?')->execute([$deviceId, $code]);
    }
    if ($new) {
        uasort($new, fn ($a, $b) => SIEM_LEVELS[$b[0]] <=> SIEM_LEVELS[$a[0]]);
        $labels = netsec_risk_labels();
        netsec_incident($deviceId, 'risk', 'SIEMDB: niebezpieczne ustawienia urządzenia sieciowego', reset($new)[0],
            ['settings' => array_values(array_map(fn ($code, $r) => '[' . $r[0] . '] ' . $labels[$code][0] . ($r[1] !== '' ? ': ' . $r[1] : ''), array_keys($new), $new))]);
    } elseif ($left === 0 && $old) {
        netsec_risk_incident_close($pdo, $deviceId);
    }
    return count($risks);
}

/** Zamyka incydent o ustawieniach, gdy każde zostało poprawione albo zaakceptowane. */
function netsec_risk_incident_close(PDO $pdo, int $deviceId): void
{
    $pdo->prepare("UPDATE siem_incidents SET status = 'closed', closed_by = 'SIEMDB', closed_at = NOW() WHERE rule_id = 'netsec-risk' AND entity_type = 'network_devices' AND entity_id = ? AND status IN ('open', 'ack')")->execute([$deviceId]);
}

/* ====================== Logi z urządzeń ====================== */

/** Warunek zapytania: zdarzenia tych urządzeń (po numerze ze znacznika albo po numerze seryjnym). */
function netsec_uid_filter(array $ids): array
{
    $uids = array_map(fn ($id) => 'netdev:' . $id, $ids);
    $stmt = db()->prepare('SELECT serial_number FROM network_devices WHERE id = ?');
    foreach ($ids as $id) {
        $stmt->execute([$id]);
        if ($serial = trim((string) $stmt->fetchColumn())) {
            $uids[] = 'netserial:' . $serial;
        }
    }
    return ['terms' => ['host.uid' => $uids]];
}

/** Urządzenie sieciowe, od którego przyszedł log. */
function netsec_find_device(string $uid, string $host, string $ip): ?int
{
    static $cache = [], $since = 0;
    if (time() - $since >= 30) {      // zadanie w tle żyje godzinę - usunięte urządzenie nie może zostać w pamięci
        [$cache, $since] = [[], time()];
    }
    $key = $uid . '|' . $host . '|' . $ip;
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }
    $one = function (string $where, array $params): ?int {
        $stmt = db()->prepare("SELECT id FROM network_devices WHERE {$where} LIMIT 2");
        $stmt->execute($params);
        $ids = $stmt->fetchAll(PDO::FETCH_COLUMN);
        return count($ids) === 1 ? (int) $ids[0] : null;
    };
    if (preg_match('/^netdev:(\d{1,9})$/', $uid, $m)) {
        return $cache[$key] = $one('id = ?', [(int) $m[1]]);
    }
    if (str_starts_with($uid, 'netserial:')) {
        return $cache[$key] = $one('serial_number = ?', [substr($uid, 10)]);
    }
    return $cache[$key] = ($host !== '' ? $one('hostname = ? OR name = ?', [$host, $host]) : null) ?? ($ip !== '' ? $one('management_ip = ?', [$ip]) : null);
}

/** Co minutę: kiedy urządzenia ostatnio przysłały logi, logowania z nowych adresów i zmiany na urządzeniach, których konfiguracji portal nie pobiera. */
function netsec_log_sync(): void
{
    $pdo = db();
    $since = max(strtotime((string) setting_get('netsec_log_at', '')) ?: 0, time() - 7 * 86400);
    $started = time();
    $range = ['range' => ['@timestamp' => ['gte' => gmdate('Y-m-d\TH:i:s\Z', $since - 300)]]];
    $device = fn (array $host): ?int => netsec_find_device((string) ($host['uid'] ?? ''), (string) ($host['name'] ?? ''), (string) ($host['ip'] ?? ''));

    $last = siem_request('POST', 'siem-network/_search', ['size' => 0, 'query' => ['bool' => ['filter' => [$range, ['exists' => ['field' => 'event_tool']]]]], 'aggs' => ['d' => [
        'multi_terms' => ['size' => 1000, 'terms' => [['field' => 'host.uid', 'missing' => '-'], ['field' => 'host.name', 'missing' => '-']]], 'aggs' => ['at' => ['max' => ['field' => '@timestamp']]],
    ]]]);
    $mark = $pdo->prepare('INSERT INTO netsec_state (network_device_id, log_at) VALUES (?, ?) ON DUPLICATE KEY UPDATE log_at = GREATEST(COALESCE(log_at, VALUES(log_at)), VALUES(log_at))');
    foreach ($last['aggregations']['d']['buckets'] ?? [] as $bucket) {
        [$uid, $name] = array_map(fn ($v) => $v === '-' ? '' : (string) $v, $bucket['key']);
        if ($id = $device(['uid' => $uid, 'name' => $name])) {
            $mark->execute([$id, date('Y-m-d H:i:s', (int) ($bucket['at']['value'] / 1000))]);
        }
    }

    $seen = $pdo->prepare('INSERT IGNORE INTO siem_findings (finding_id) VALUES (?)');
    $after = null;
    for ($page = 0; $page < 20; $page++) {
        $hits = siem_request('POST', 'siem-network/_search', ['size' => 500, 'sort' => [['@timestamp' => 'asc'], ['_id' => 'asc']],
            'query' => ['bool' => ['filter' => [$range, ['terms' => ['event_name' => ['net_login', 'net_config_change']]]]]]] + ($after ? ['search_after' => $after] : []))['hits']['hits'] ?? [];
        foreach ($hits as $hit) {
            $after = $hit['sort'];
            $doc = $hit['_source'];
            $id = $device($doc['host'] ?? []);
            $seen->execute([mb_substr('net:' . $hit['_id'], 0, 80)]);
            if ($id && $seen->rowCount() > 0) {
                $doc['event_name'] === 'net_login' ? netsec_login($pdo, $id, $doc) : netsec_logged_change($pdo, $id, $doc);
            }
        }
        if (count($hits) < 500) {
            break;
        }
    }
    setting_set('netsec_log_at', date('Y-m-d H:i:s', $started));
}

/** Przez pierwszy tydzień portal uczy się, skąd loguje się administrator; adres z internetu zgłasza zawsze. */
function netsec_login(PDO $pdo, int $deviceId, array $doc): void
{
    $ip = (string) ($doc['source']['ip'] ?? '');
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return;
    }
    $user = mb_substr((string) ($doc['user']['name'] ?? ''), 0, 190);
    $at = date('Y-m-d H:i:s', strtotime((string) ($doc['@timestamp'] ?? '')) ?: time());
    $stmt = $pdo->prepare('SELECT MIN(first_seen) FROM netsec_logins WHERE network_device_id = ?');
    $stmt->execute([$deviceId]);
    $first = $stmt->fetchColumn() ?: null;
    $save = $pdo->prepare('INSERT INTO netsec_logins (network_device_id, source_ip, user_name, first_seen, last_seen) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE user_name = VALUES(user_name), last_seen = GREATEST(last_seen, VALUES(last_seen))');
    $save->execute([$deviceId, $ip, $user ?: null, $at, $at]);
    if ($save->rowCount() !== 1) {
        return;     // adres już znany
    }
    $public = netsec_public_ip($ip);
    $learning = $first === null || strtotime($first) > time() - NETSEC_LEARN_DAYS * 86400;
    if ($public || !$learning) {
        netsec_incident($deviceId, 'login', 'SIEMDB: logowanie na urządzenie sieciowe z nowego adresu', $public ? 'high' : 'medium', ['user' => $user, 'source_ip' => $ip, 'time' => $at, 'message' => (string) ($doc['message'] ?? '')], $ip);
    }
}

/** Zmiana znana tylko z logu. Gdy portal pobiera konfigurację, zgłosi ją skan - razem z listą zmian i autorem z logu. */
function netsec_logged_change(PDO $pdo, int $deviceId, array $doc): void
{
    $stmt = $pdo->prepare('SELECT 1 FROM netsec_configs WHERE network_device_id = ? AND seen_at > NOW() - INTERVAL 7 DAY LIMIT 1');
    $stmt->execute([$deviceId]);
    if (!$stmt->fetchColumn()) {
        netsec_incident($deviceId, 'config', 'SIEMDB: zmiana konfiguracji urządzenia sieciowego', 'medium', ['changed_by' => trim(($doc['user']['name'] ?? '') . ' ' . ($doc['source']['ip'] ?? '')), 'message' => (string) ($doc['message'] ?? '')]);
    }
}

/* ====================== Widok ====================== */

function netsec_device_row(int $deviceId): ?array
{
    $stmt = db()->prepare('SELECT d.id, d.name, d.vendor, d.os_name, d.model, d.firmware, d.management_ip, s.checked_at, s.log_at FROM network_devices d LEFT JOIN netsec_state s ON s.network_device_id = d.id WHERE d.id = ?');
    $stmt->execute([$deviceId]);
    $row = $stmt->fetch() ?: null;
    if ($row) {
        // Pusty producent przy urządzeniu rozpoznanym jako MikroTik itp. - polecenia i tak mają być gotowe.
        $row['vendor'] = vendor_effective('network_devices', $deviceId, $row);
    }
    return $row;
}

/** Zakładka "Bezpieczeństwo" urządzenia sieciowego. */
function netsec_render_tab(int $deviceId): string
{
    $pdo = db();
    $device = netsec_device_row($deviceId);
    if (!$device) {
        return '';
    }
    $canEdit = user_can('edit', 'network_devices', $deviceId);
    $stmt = $pdo->prepare("SELECT * FROM netsec_risks WHERE network_device_id = ? ORDER BY accepted_at IS NOT NULL, FIELD(level, 'critical', 'high', 'medium', 'low'), risk");
    $stmt->execute([$deviceId]);
    $risks = $stmt->fetchAll();
    $stmt = $pdo->prepare('SELECT id, level, added, removed, diff, changed_by, os_version, created_at FROM netsec_configs WHERE network_device_id = ? ORDER BY id DESC LIMIT 50');
    $stmt->execute([$deviceId]);
    $configs = $stmt->fetchAll();
    $changes = array_filter($configs, fn ($c) => $c['diff'] !== null);
    $labels = netsec_risk_labels();
    $incidents = [];
    if (menu_allowed('incidents')) {
        $stmt = $pdo->prepare('SELECT * FROM siem_incidents WHERE entity_type = "network_devices" AND entity_id = ? ORDER BY status = "closed", last_seen DESC LIMIT 20');
        $stmt->execute([$deviceId]);
        $incidents = $stmt->fetchAll();
    }
    ob_start();
    ?>
    <?= siem_render_incident_rows($incidents) ?>
    <h6><?= te('Niebezpieczne ustawienia') ?></h6>
    <?php if (!$device['checked_at']): ?>
        <p class="text-muted"><?= te('Portal nie ma jeszcze konfiguracji tego urządzenia. Ocena pojawi się po skanie, który ją pobierze.') ?></p>
    <?php elseif (!$risks): ?>
        <p class="text-success"><i class="fas fa-check mr-1"></i><?= te('Nie znaleziono.') ?> <small class="text-muted"><?= te('Sprawdzono') ?>: <?= e($device['checked_at']) ?></small></p>
    <?php else: ?>
        <div class="table-responsive"><table class="table table-sm mb-1"><tbody>
        <?php foreach ($risks as $risk): [$title, $advice] = $labels[$risk['risk']] ?? [$risk['risk'], '']; ?>
            <tr class="<?= $risk['accepted_at'] ? 'text-muted' : '' ?>">
                <td class="text-nowrap"><?= siem_level_badge($risk['level']) ?></td>
                <td class="text-wrap"><strong><?= e($title) ?></strong><?= $risk['detail'] ? ': ' . e($risk['detail']) : '' ?><div class="small text-muted"><?= e($advice) ?></div></td>
                <td class="text-wrap small" style="min-width: 230px">
                    <?php if ($risk['accepted_at']): ?><?= te('Zaakceptowane') ?>: <?= e($risk['accepted_by']) ?>, <?= e(substr($risk['accepted_at'], 0, 10)) ?><?= $risk['accepted_note'] ? '<br>' . e($risk['accepted_note']) : '' ?><?php endif; ?>
                    <?php if ($canEdit): ?>
                    <form method="post" action="index.php?page=netsec" class="input-group input-group-sm">
                        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="<?= $risk['accepted_at'] ? 'unaccept' : 'accept' ?>">
                        <input type="hidden" name="device" value="<?= $deviceId ?>"><input type="hidden" name="risk" value="<?= e($risk['risk']) ?>">
                        <?php if ($risk['accepted_at']): ?><button class="btn btn-xs btn-default"><?= te('Cofnij zgodę') ?></button>
                        <?php else: ?><input class="form-control" name="note" maxlength="500" placeholder="<?= te('dlaczego może tak zostać') ?>" aria-label="<?= te('dlaczego może tak zostać') ?>"><div class="input-group-append"><button class="btn btn-default"><?= te('Akceptuję') ?></button></div><?php endif; ?>
                    </form>
                    <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody></table></div>
        <p class="small text-muted"><?= te('Sprawdzono') ?>: <?= e($device['checked_at']) ?></p>
    <?php endif; ?>

    <h6 class="mt-4"><?= te('Zmiany konfiguracji') ?></h6>
    <?php if (!$configs): ?>
        <p class="text-muted"><?= te('Historia zacznie się od pierwszego skanu, który pobierze całą konfigurację.') ?></p>
    <?php elseif (!$changes): ?>
        <p class="text-muted"><?= te('Bez zmian od {date}.', ['date' => substr((string) end($configs)['created_at'], 0, 16)]) ?></p>
    <?php else: foreach (array_values($changes) as $i => $change): $diff = explode("\n", (string) $change['diff']); ?>
        <details class="border-bottom py-2"<?= $i === 0 ? ' open' : '' ?>>
            <summary><?= siem_level_badge((string) $change['level']) ?> <strong><?= e($change['created_at']) ?></strong> · <span class="text-success">+<?= (int) $change['added'] ?></span> <span class="text-danger">−<?= (int) $change['removed'] ?></span><?= $change['changed_by'] ? ' · ' . te('autor zmiany') . ': ' . e($change['changed_by']) : '' ?></summary>
            <pre class="code-box mt-2 mb-0" style="max-height: 400px; overflow: auto; white-space: pre-wrap; word-break: break-word; font-size: .8rem"><?php foreach (array_slice($diff, 0, 500) as $line): ?><span class="<?= ($line[0] ?? '') === '+' ? 'text-success' : 'text-danger' ?>"><?= e($line) ?></span>
<?php endforeach; ?></pre>
        </details>
    <?php endforeach; endif; ?>

    <h6 class="mt-4"><?= te('Logi z urządzenia') ?></h6>
    <p class="mb-2"><?= $device['log_at'] ? badge(t('przychodzą'), 'success') . ' ' . te('ostatni') . ': ' . e($device['log_at']) : badge(t('nie przychodzą'), 'secondary') . ' ' . te('Bez nich portal nie zobaczy prób logowania ani tego, kto zmienił ustawienia.') ?></p>
    <?= syslog_device_html($device, !$device['log_at']) ?>
    <?php
    return (string) ob_get_clean();
}
