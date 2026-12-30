<?php

/**
 * SIEM: połączenie z OpenSearch Security Analytics i incydenty.
 *
 * Droga danych: host (agent) → portal → rsyslog → Logstash → OpenSearch → detektory → portal (cli/siem-sync.php co minutę).
 * Portal nie trzyma logów. Z wykryć robi incydenty: to samo wykrycie na tym samym hoście zwiększa licznik otwartego incydentu.
 * Hasło do OpenSearch jest w bazie, zaszyfrowane kluczem z app/storage.
 */

const SIEM_LEVELS = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];

/** Indeksy z detekcją: nazwa aliasu => [rodzaj logu w Security Analytics, nazwa detektora]. */
const SIEM_DETECTORS = ['siem-linux' => ['linux', 'SIEMDB linux'], 'siem-tools' => ['others_application', 'SIEMDB tools'], 'siem-network' => ['network', 'SIEMDB network']];

/** Tyle godzin po zamknięciu drobny alarm bez adresu źródłowego nie zakłada nowego incydentu. */
const SIEM_LOW_QUIET_HOURS = 24;
/** Podnieść po zmianie reguł lub detektorów: portal sam uruchomi detekcję ponownie. */
const SIEM_DETECTION_VERSION = 7;

/** Własne reguły dla wyników narzędzi: klucz => [tytuł, poziom, warunki (pole => wartość)]. Zdarzenia opisuje siem_tools.php. */
const SIEM_TOOL_RULES = [
    'clamav' => ['SIEMDB: ClamAV znalazł złośliwy plik', 'critical', ['event_name' => 'malware_found']],
    'aide' => ['SIEMDB: AIDE wykrył zmianę pliku systemowego', 'high', ['event_name' => 'file_changed']],
    'aide_update' => ['SIEMDB: AIDE: zmiany plików po aktualizacji pakietów', 'low', ['event_name' => 'file_changed_update']],
    'bruteforce' => ['SIEMDB: wiele nieudanych logowań SSH', 'high', ['event_name' => 'ssh_bruteforce']],
    'bruteforce_ok' => ['SIEMDB: udane logowanie SSH po wielu nieudanych', 'critical', ['event_name' => 'ssh_bruteforce_success']],
    'service_bruteforce' => ['SIEMDB: wiele nieudanych logowań do usługi (poczta, FTP, centrala)', 'medium', ['event_name' => 'service_bruteforce']],
    'suricata_high' => ['SIEMDB: Suricata - groźny ruch w sieci', 'high', ['event_name' => 'ids_alert', 'tool_severity' => 'high']],
    'suricata_medium' => ['SIEMDB: Suricata - podejrzany ruch w sieci', 'medium', ['event_name' => 'ids_alert', 'tool_severity' => 'medium']],
    'falco_high' => ['SIEMDB: Falco - groźne zachowanie w kontenerze', 'high', ['event_name' => 'falco_alert', 'tool_severity' => 'high']],
    'falco_medium' => ['SIEMDB: Falco - podejrzane zachowanie w kontenerze', 'medium', ['event_name' => 'falco_alert', 'tool_severity' => 'medium']],
    'wazuh_high' => ['SIEMDB: alert Wazuh', 'high', ['event_name' => 'wazuh_alert', 'tool_severity' => 'high']],
    'usb' => ['SIEMDB: nieznane urządzenie USB', 'medium', ['event_name' => 'usb_unknown']],
    'mac' => ['SIEMDB: SELinux / AppArmor zgłosił naruszenie', 'low', ['event_name' => 'mac_denied']],
    'fail2ban_web' => ['SIEMDB: Fail2ban - adres atakuje serwer WWW', 'medium', ['event_name' => 'fail2ban_ban', 'tool_severity' => 'medium']],
];

/** Reguły dla logów z routerów, przełączników i zapór. Zdarzenia rozpoznaje siem/logstash/pipeline/scripts/network.rb. */
const SIEM_NET_RULES = [
    'net_bruteforce' => ['SIEMDB: wiele nieudanych logowań na urządzenie sieciowe', 'high', ['event_name' => 'net_bruteforce']],
    'net_bruteforce_ok' => ['SIEMDB: udane logowanie na urządzenie sieciowe po wielu nieudanych', 'critical', ['event_name' => 'net_bruteforce_success']],
    'net_user' => ['SIEMDB: zmiana kont na urządzeniu sieciowym', 'high', ['event_name' => 'net_user_change']],
    'net_reboot' => ['SIEMDB: restart urządzenia sieciowego', 'medium', ['event_name' => 'net_reboot']],
    'net_threat' => ['SIEMDB: zapora wykryła atak albo wirusa', 'high', ['event_name' => 'net_threat']],
    'net_portscan' => ['SIEMDB: skanowanie portów odrzucone przez zaporę urządzenia sieciowego', 'medium', ['event_name' => 'net_portscan']],
    'net_vpn_scan' => ['SIEMDB: sondowanie VPN na urządzeniu sieciowym', 'medium', ['event_name' => 'net_vpn_scan']],
];

/**
 * Pola, których szukają reguły. Muszą być w indeksie, zanim powstanie detektor: OpenSearch pomija reguły
 * z nieznanymi polami, a dla pustego indeksu w ogóle nie zakłada detektora.
 */
const SIEM_FIELDS = [
    'linux' => ['process.exe', 'process.command_line', 'process.working_directory', 'process.real_user.id', 'process.parent.executable', 'auditd.log.a0', 'auditd.log.exe', 'auditd.log.comm', 'auditd.log.uid',
        'type', 'key', 'syscall', 'cwd', 'nametype', 'unit', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7', 'user.name', 'user.filesystem.name', 'system.auth.user', 'rsa.web.remote_domain',
        'TargetFilename', 'DestinationIp', 'ParentCommandLine', 'event_name'],
    'tools' => ['event_name', 'event_tool', 'tool_severity', 'signature', 'file_path', 'url.domain', 'url.path'],
    'network' => ['event_name', 'event_tool', 'user.name', 'topics'],
];

/** Pola z kropkami jako zagnieżdżone mapowanie OpenSearch. */
function siem_field_mapping(string $kind): array
{
    $tree = [];
    foreach (SIEM_FIELDS[$kind] ?? [] as $field) {
        $at = &$tree;
        $parts = explode('.', $field);
        foreach ($parts as $i => $part) {
            if ($i === count($parts) - 1) {
                $at[$part] = ['type' => 'keyword', 'ignore_above' => 8191];
            } else {
                $at[$part]['properties'] ??= [];
                $at = &$at[$part]['properties'];
            }
        }
        unset($at);
    }
    return $tree;
}

function migrate_siem(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_incidents (
        id INT AUTO_INCREMENT PRIMARY KEY,
        dedup_key CHAR(64) NOT NULL,
        rule_id VARCHAR(80) NOT NULL,
        rule_name VARCHAR(255) NOT NULL,
        level VARCHAR(10) NOT NULL DEFAULT 'medium',
        log_type VARCHAR(60) NULL,
        tags VARCHAR(500) NULL,
        host_name VARCHAR(190) NULL,
        host_ip VARCHAR(80) NULL,
        entity_type VARCHAR(40) NULL,
        entity_id INT NULL,
        source_ip VARCHAR(80) NULL,
        hits INT NOT NULL DEFAULT 1,
        sample MEDIUMTEXT NULL,
        status ENUM('open', 'ack', 'closed') NOT NULL DEFAULT 'open',
        note TEXT NULL,
        task_id INT NULL,
        notified_at DATETIME NULL,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        closed_by VARCHAR(190) NULL,
        closed_at DATETIME NULL,
        KEY idx_siem_dedup (dedup_key, status),
        KEY idx_siem_status (status, last_seen),
        KEY idx_siem_entity (entity_type, entity_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_findings (
        finding_id VARCHAR(80) PRIMARY KEY,
        seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        KEY idx_siem_findings_time (seen_at)
    ) {$charset}");
    if (!$pdo->query("SHOW COLUMNS FROM siem_incidents LIKE 'level_peak'")->fetch()) {
        $pdo->exec('ALTER TABLE siem_incidents ADD COLUMN level_peak VARCHAR(10) NULL');
        // Automatyzacja zamykała incydenty bez daty, a potrzebuje jej SIEM_LOW_QUIET_HOURS.
        $pdo->exec("UPDATE siem_incidents SET closed_at = COALESCE(resolved_at, last_seen) WHERE closed_at IS NULL AND status IN ('closed', 'mitigated', 'accepted')");
    }
    migrate_siem_tools($pdo);
}

/* ====================== Konfiguracja i połączenie ====================== */

function siem_config(): array
{
    return [
        'url' => rtrim(trim((string) setting_get('siem_url', '')), '/'),
        'user' => (string) setting_get('siem_user', 'siemdb_portal'),
        'password' => scan_decrypt(setting_get('siem_password_enc')),
        'ca' => (string) setting_get('siem_ca', ''),
        'verify' => setting_int('siem_verify', 1) === 1,
    ];
}

function siem_configured(): bool
{
    return trim((string) setting_get('siem_url', '')) !== '' && (string) setting_get('siem_password_enc', '') !== '';
}

/** Wywołanie OpenSearch. Zwraca [kod HTTP, dane]. Brak połączenia = wyjątek z opisem dla administratora (bez hasła). */
function siem_call(string $method, string $path, ?array $body = null, ?array $cfg = null, int $timeout = 20): array
{
    $cfg ??= siem_config();
    if ($cfg['url'] === '') {
        throw new RuntimeException('OpenSearch nie jest skonfigurowany (Ustawienia → SIEM).');
    }
    $ch = curl_init($cfg['url'] . '/' . ltrim($path, '/'));
    $opts = [
        CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS, CURLOPT_HTTPHEADER => ['Content-Type: application/json'], CURLOPT_USERAGENT => 'SIEMDB',
        CURLOPT_SSL_VERIFYPEER => $cfg['verify'], CURLOPT_SSL_VERIFYHOST => $cfg['verify'] ? 2 : 0,
    ];
    if ($cfg['user'] !== '') {
        $opts[CURLOPT_USERPWD] = $cfg['user'] . ':' . $cfg['password'];
    }
    if ($cfg['verify'] && trim($cfg['ca']) !== '') {
        $opts[CURLOPT_CAINFO_BLOB] = $cfg['ca'];
    }
    if ($method === 'HEAD') {
        $opts[CURLOPT_NOBODY] = true;
    }
    if ($body !== null) {
        $opts[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }
    curl_setopt_array($ch, $opts);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = curl_error($ch);
    curl_close($ch);
    if ($raw === false) {
        throw new RuntimeException('Brak połączenia z OpenSearch: ' . $error);
    }
    if ($code === 401) {
        throw new RuntimeException('OpenSearch odrzucił login albo hasło.');
    }
    return [$code, json_decode((string) $raw, true) ?: []];
}

/** Jak siem_call, ale każdy kod błędu jest wyjątkiem. */
function siem_request(string $method, string $path, ?array $body = null, int $timeout = 20): array
{
    [$code, $data] = siem_call($method, $path, $body, null, $timeout);
    if ($code < 200 || $code >= 300) {
        $reason = $data['error']['root_cause'][0]['reason'] ?? $data['error']['reason'] ?? (is_string($data['error'] ?? null) ? $data['error'] : '');
        throw new RuntimeException('OpenSearch odpowiedział kodem ' . $code . ($reason !== '' ? ': ' . mb_substr((string) $reason, 0, 300) : '') . '.');
    }
    return $data;
}

/* ====================== Przygotowanie detekcji ====================== */

/** Szablony indeksów, kasowanie starych logów, reguły i detektory. Można wywoływać wielokrotnie: istniejące są aktualizowane. */
function siem_setup_detection(): array
{
    $days = max(1, setting_int('siem_retention_days', 30));
    foreach (['linux', 'tools', 'network', 'portal'] as $kind) {
        siem_request('PUT', '_index_template/siem-' . $kind, ['index_patterns' => ['siem-' . $kind . '-*'], 'priority' => 200, 'template' => [
            'aliases' => ['siem-' . $kind => (object) []],
            'settings' => ['number_of_shards' => 1, 'number_of_replicas' => 0, 'refresh_interval' => '5s', 'index.mapping.ignore_malformed' => true],
            'mappings' => [
                'dynamic_templates' => [['strings' => ['match_mapping_type' => 'string', 'mapping' => ['type' => 'keyword', 'ignore_above' => 8191]]]],
                'properties' => ['@timestamp' => ['type' => 'date'], 'message' => ['type' => 'text'],
                    'host' => ['properties' => ['name' => ['type' => 'keyword'], 'uid' => ['type' => 'keyword'], 'ip' => ['type' => 'ip']]],
                    'source' => ['properties' => ['ip' => ['type' => 'ip']]]] + siem_field_mapping($kind),
            ],
        ]]);
    }
    // Detektor wymaga istniejącego indeksu, a logów mogło jeszcze nie być.
    foreach (array_keys(SIEM_DETECTORS) as $alias) {
        if (siem_call('HEAD', $alias)[0] === 404) {
            siem_request('PUT', $alias . '-' . gmdate('Y.m.d'));
        } else {
            siem_request('PUT', $alias . '/_mapping', ['properties' => siem_field_mapping(substr($alias, 5))]);
        }
    }
    siem_detect_alias_sync(true);
    siem_retention_save($days);
    // Gotowe reguły mają razem więcej warunków, niż pozwala domyślny limit - bez tego detektor pada bez widocznego błędu.
    // Konto portalu może nie mieć tego prawa; wtedy limit musi być w opensearch.yml (nasz instalator go tam wpisuje).
    siem_call('PUT', '_cluster/settings', ['persistent' => ['indices.query.bool.max_clause_count' => 16384]]);

    $level = setting_get('siem_min_level', 'medium');
    $min = SIEM_LEVELS[$level] ?? 2;
    $levels = array_values(array_keys(array_filter(SIEM_LEVELS, fn ($n) => $n >= $min)));
    $found = siem_request('POST', '_plugins/_security_analytics/rules/_search?pre_packaged=true', ['size' => 1000,
        'query' => ['nested' => ['path' => 'rule', 'query' => ['bool' => ['must' => [['match' => ['rule.category' => 'linux']]]]]]]]);
    $linux = [];
    foreach ($found['hits']['hits'] ?? [] as $hit) {
        if (in_array($hit['_source']['level'] ?? '', $levels, true)) {
            $linux[] = ['id' => $hit['_id']];
        }
    }
    $tools = siem_tool_rules_sync($min, SIEM_TOOL_RULES, 'others_application');
    $network = siem_tool_rules_sync($min, SIEM_NET_RULES, 'network');
    $result = [];
    foreach (['siem-linux' => [$linux, []], 'siem-tools' => [[], $tools], 'siem-network' => [[], $network]] as $alias => [$ready, $custom]) {
        siem_detector_save($alias, $ready, $custom);
        $result[$alias] = count($ready) + count($custom);
    }
    setting_set('siem_detection_at', date('Y-m-d H:i:s'));
    setting_set('siem_detection_version', (string) SIEM_DETECTION_VERSION);
    return $result;
}

function siem_retention_save(int $days): void
{
    [$code, $old] = siem_call('GET', '_plugins/_ism/policies/siem-retention');
    $query = $code === 200 ? '?if_seq_no=' . (int) $old['_seq_no'] . '&if_primary_term=' . (int) $old['_primary_term'] : '';
    siem_request('PUT', '_plugins/_ism/policies/siem-retention' . $query, ['policy' => [
        'description' => 'SIEMDB', 'default_state' => 'keep',
        'states' => [
            ['name' => 'keep', 'actions' => [], 'transitions' => [['state_name' => 'delete', 'conditions' => ['min_index_age' => $days . 'd']]]],
            ['name' => 'delete', 'actions' => [['delete' => (object) []]], 'transitions' => []],
        ],
        'ism_template' => [['index_patterns' => ['siem-*'], 'priority' => 100]],
    ]]);
}

/** Reguła Sigma z tabeli SIEM_TOOL_RULES albo SIEM_NET_RULES. */
function siem_rule_yaml(string $key, array $rule): string
{
    [$title, $level, $fields] = $rule;
    $hash = md5('siemdb-' . $key);
    $id = substr($hash, 0, 8) . '-' . substr($hash, 8, 4) . '-4' . substr($hash, 13, 3) . '-a' . substr($hash, 17, 3) . '-' . substr($hash, 20, 12);
    $lines = '';
    foreach ($fields as $field => $value) {
        $lines .= "        {$field}: '{$value}'\n";
    }
    return "title: '{$title}'\nid: {$id}\nstatus: stable\ndescription: 'SIEMDB {$key}'\nauthor: SIEMDB\ndate: 2026/12/20\nlogsource:\n    product: siemdb\n"
        . "detection:\n    selection:\n{$lines}    condition: selection\nlevel: {$level}\n";
}

/** Zakłada brakujące własne reguły i oddaje identyfikatory tych, które mieszczą się w wybranym poziomie. */
function siem_tool_rules_sync(int $min, array $rules, string $category): array
{
    $have = [];
    $found = siem_request('POST', '_plugins/_security_analytics/rules/_search?pre_packaged=false', ['size' => 1000, 'query' => ['nested' => ['path' => 'rule', 'query' => ['match_all' => (object) []]]]]);
    foreach ($found['hits']['hits'] ?? [] as $hit) {
        $have[(string) ($hit['_source']['title'] ?? '')] = (string) $hit['_id'];
    }
    $ids = [];
    foreach ($rules as $key => $rule) {
        $id = $have[$rule[0]] ?? null;
        if ($id === null) {
            $id = siem_rule_create(siem_rule_yaml($key, $rule), $category);
        }
        if (SIEM_LEVELS[$rule[1]] >= $min) {
            $ids[] = ['id' => $id];
        }
    }
    return $ids;
}

/** Reguła jest wysyłana jako czysty tekst Sigma (YAML), choć nagłówek mówi JSON - tak wymaga API. */
function siem_rule_create(string $yaml, string $category): string
{
    $cfg = siem_config();
    $ch = curl_init($cfg['url'] . '/_plugins/_security_analytics/rules?category=' . rawurlencode($category));
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $yaml, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20, CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_USERPWD => $cfg['user'] . ':' . $cfg['password'], CURLOPT_SSL_VERIFYPEER => $cfg['verify'], CURLOPT_SSL_VERIFYHOST => $cfg['verify'] ? 2 : 0]
        + ($cfg['verify'] && trim($cfg['ca']) !== '' ? [CURLOPT_CAINFO_BLOB => $cfg['ca']] : []));
    $data = json_decode((string) curl_exec($ch), true) ?: [];
    curl_close($ch);
    if (empty($data['_id'])) {
        throw new RuntimeException('OpenSearch nie przyjął reguły: ' . mb_substr((string) ($data['error']['reason'] ?? ''), 0, 300));
    }
    return (string) $data['_id'];
}

function siem_detector_save(string $alias, array $ready, array $custom): void
{
    [$type, $name] = SIEM_DETECTORS[$alias];
    $found = siem_call('POST', '_plugins/_security_analytics/detectors/_search', ['size' => 100, 'query' => ['nested' => ['path' => 'detector', 'query' => ['match_all' => (object) []]]]]);
    $id = null;
    foreach ($found[1]['hits']['hits'] ?? [] as $hit) {
        if (($hit['_source']['name'] ?? '') === $name) {
            $id = (string) $hit['_id'];
        }
    }
    siem_request($id ? 'PUT' : 'POST', '_plugins/_security_analytics/detectors' . ($id ? '/' . rawurlencode($id) : ''), [
        'type' => 'detector', 'enabled' => true, 'name' => $name, 'detector_type' => $type, 'schedule' => ['period' => ['interval' => 1, 'unit' => 'MINUTES']],
        'inputs' => [['detector_input' => ['description' => 'SIEMDB', 'indices' => [siem_detect_alias($alias)], 'custom_rules' => $custom, 'pre_packaged_rules' => $ready]]],
        'triggers' => [],
    ], 60);
}

/**
 * Alias, na którym pracuje detektor: tylko najnowszy dzienny indeks. Monitor dokumentów w OpenSearch (3.x) nie dopasowuje
 * nowych wpisów, gdy alias obejmuje kilka dziennych indeksów - detektor na "siem-linux" działał bez błędów, ale nie dawał wyników.
 * Nowy indeks po zmianie aliasu monitor przegląda od początku, więc wpisy z pierwszych minut doby nie giną.
 * Nie są sprawdzane wpisy, które trafią do starszego indeksu po zmianie dnia (np. bardzo spóźnione).
 */
function siem_detect_alias(string $alias): string
{
    return 'siem-detect-' . substr($alias, 5);
}

/** Ustawia aliasy detektorów na najnowsze indeksy. Bez $force najwyżej raz na minutę (scheduler działa długo). */
function siem_detect_alias_sync(bool $force = false): void
{
    static $at = 0;
    if (!$force && $at > time() - 50) {
        return;
    }
    $at = time();
    foreach (array_keys(SIEM_DETECTORS) as $alias) {
        [$code, $rows] = siem_call('GET', '_cat/indices/' . $alias . '-*?format=json&h=index&expand_wildcards=open');
        $names = $code === 200 ? array_filter(array_column((array) $rows, 'index'), fn ($n) => preg_match('/^' . preg_quote($alias, '/') . '-\d{4}\.\d{2}\.\d{2}$/', (string) $n)) : [];
        if (!$names) {
            continue;
        }
        rsort($names);
        $newest = (string) $names[0];
        $detect = siem_detect_alias($alias);
        // Bez nazwy indeksu w ścieżce OpenSearch pyta o cały klaster, a do tego konto portalu nie ma prawa.
        [$code, $now] = siem_call('GET', $alias . '-*/_alias/' . $detect);
        $current = $code === 200 ? array_keys(array_filter((array) $now, fn ($row) => !empty($row['aliases']))) : [];
        if ($current === [$newest]) {
            continue;
        }
        $actions = [['add' => ['index' => $newest, 'alias' => $detect]]];
        foreach ($current as $index) {
            if ($index !== $newest) {
                array_unshift($actions, ['remove' => ['index' => $index, 'alias' => $detect]]);
            }
        }
        siem_request('POST', '_aliases', ['actions' => $actions]);
    }
}

/* ====================== Pobieranie wykryć ====================== */

/** Pobiera nowe wykrycia i robi z nich incydenty. Zwraca liczbę nowych wykryć. */
function siem_sync(): int
{
    if (setting_int('siem_detection_version', 1) < SIEM_DETECTION_VERSION) {
        siem_setup_detection();
    } else {
        siem_detect_alias_sync();
    }
    // Każdy etap osobno: błąd jednego detektora albo jednego wykrycia nie może zatrzymać pozostałych (np. ataków z logów WWW).
    $new = 0;
    $errors = [];
    $stage = function (string $name, callable $do) use (&$errors): void {
        try {
            $do();
        } catch (Throwable $e) {
            if (db()->inTransaction()) {
                db()->rollBack();
            }
            $errors[$name] = $e->getMessage();
        }
    };
    $stage('web', fn () => siem_web_log_sync());
    foreach (SIEM_DETECTORS as [$type]) {
        $stage($type, function () use ($type, &$new, $stage): void {
            $new += siem_findings_sync($type, $stage);
        });
    }
    $stage('netsec', fn () => netsec_log_sync());
    $stage('hosts', fn () => siem_host_log_sync());
    setting_set('siem_sync_at', date('Y-m-d H:i:s'));
    if ($errors) {
        throw new RuntimeException(implode(' | ', array_map(fn ($k, $v) => $k . ': ' . $v, array_keys($errors), $errors)));
    }
    setting_set('siem_sync_error', null);
    return $new;
}

/** Nowe wykrycia jednego detektora → incydenty. */
function siem_findings_sync(string $type, callable $stage): int
{
    $pdo = db();
    $seen = $pdo->prepare('INSERT IGNORE INTO siem_findings (finding_id) VALUES (?)');
    $known = $pdo->prepare('SELECT 1 FROM siem_findings WHERE finding_id = ?');
    $items = [];
    // Od najnowszych wstecz, aż do strony, na której wszystko już znamy.
    for ($start = 0; $start < 2000; $start += 100) {
        $page = siem_request('GET', '_plugins/_security_analytics/findings/_search?' . http_build_query(['detectorType' => $type, 'size' => 100, 'startIndex' => $start, 'sortString' => 'timestamp', 'sortOrder' => 'desc']))['findings'] ?? [];
        $fresh = 0;
        foreach ($page as $finding) {
            $known->execute([(string) $finding['id']]);
            if (!$known->fetchColumn()) {
                $items[] = $finding;
                $fresh++;
            }
        }
        if (count($page) < 100 || $fresh === 0) {
            break;
        }
    }
    $new = 0;
    foreach (array_reverse($items) as $finding) {
        $stage($type . ' ' . $finding['id'], function () use ($pdo, $seen, $type, $finding, &$new): void {
            $pdo->beginTransaction();
            $seen->execute([mb_substr((string) $finding['id'], 0, 80)]);
            $fresh = $seen->rowCount() > 0;
            if ($fresh) {
                siem_store_finding($type, $finding);
            }
            $pdo->commit();
            $new += $fresh ? 1 : 0;
        });
    }
    return $new;
}

/** Poziom reguły jest w jej tagach. Gdy trafiło kilka reguł naraz, incydent opisuje najgroźniejsza. */
function siem_query_level(array $query): string
{
    foreach ((array) ($query['tags'] ?? []) as $tag) {
        if (isset(SIEM_LEVELS[$tag])) {
            return $tag;
        }
    }
    return 'medium';
}

function siem_store_finding(string $type, array $finding): void
{
    $queries = (array) ($finding['queries'] ?? []);
    usort($queries, fn ($a, $b) => SIEM_LEVELS[siem_query_level($b)] <=> SIEM_LEVELS[siem_query_level($a)]);
    if (!$queries) {
        return;
    }
    $rule = $queries[0];
    $doc = json_decode((string) ($finding['document_list'][0]['document'] ?? ''), true) ?: [];
    $host = mb_substr((string) ($doc['host']['name'] ?? ''), 0, 190);
    $ip = mb_substr((string) ($doc['host']['ip'] ?? ''), 0, 80);
    [$entityType, $entityId] = siem_find_element((string) ($doc['host']['uid'] ?? ''), $host, $ip, $type === 'network');
    // Udane logowanie samego portalu albo agenta (skan) to nie incydent - siem_scanners.php.
    if (siem_scanner_login($doc, $ip, $entityType, $entityId ? (int) $entityId : null)) {
        return;
    }
    // Tak samo własny skan sieci widziany przez auditd na hoście portalu (nmap) - siem_scanners.php.
    if (siem_own_exec($doc) || siem_own_noise($doc, siem_query_level($rule))) {
        return;
    }
    $at = date('Y-m-d H:i:s', isset($doc['@timestamp']) ? (strtotime((string) $doc['@timestamp']) ?: time()) : (int) (($finding['timestamp'] ?? time() * 1000) / 1000));
    $source = mb_substr((string) ($doc['source']['ip'] ?? ''), 0, 80);
    siem_incident_raise(['rule_id' => (string) $rule['id'], 'rule_name' => (string) $rule['name'], 'level' => siem_query_level($rule), 'log_type' => $type,
        'tags' => implode(' ', array_filter((array) ($rule['tags'] ?? []), fn ($t) => str_starts_with((string) $t, 'attack.'))),
        'host' => $host, 'ip' => $ip, 'entity_type' => $entityType, 'entity_id' => $entityId, 'source' => $source, 'sample' => $doc, 'at' => $at]);
}

/** Zdarzenia z adresem atakującego: każdy adres ma własny incydent, żeby żaden nie został pominięty przy blokowaniu. */
const SIEM_PER_SOURCE_EVENTS = ['web_attack', 'web_exploit', 'web_download', 'web_probe', 'web_login', 'web_notfound', 'web_crawl', 'net_bruteforce', 'net_bruteforce_success', 'ssh_bruteforce', 'ssh_bruteforce_success',
    'service_bruteforce', 'ids_alert', 'fail2ban_ban', 'wazuh_alert', 'net_threat', 'net_portscan', 'net_vpn_scan'];

/** Nowy incydent albo kolejne trafienie w otwartym (ta sama reguła i to samo urządzenie, a dla ataków także ten sam adres źródłowy). */
function siem_incident_raise(array $new): void
{
    ['host' => $host, 'ip' => $ip, 'entity_type' => $entityType, 'entity_id' => $entityId, 'source' => $source, 'at' => $at] = $new;
    $key = hash('sha256', $new['rule_id'] . '|' . ($entityId ? $entityType . ':' . $entityId : $host . '@' . $ip));
    if ($source !== '' && in_array((string) ($new['sample']['event_name'] ?? ''), SIEM_PER_SOURCE_EVENTS, true)) {
        $key = hash('sha256', $key . '|' . $source);
    }
    $sample = json_encode($new['sample'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_PARTIAL_OUTPUT_ON_ERROR);
    $sample = mb_substr((string) $sample, 0, 60000);

    $pdo = db();
    $stmt = $pdo->prepare("SELECT id, level, level_peak FROM siem_incidents WHERE dedup_key = ? AND status NOT IN ('closed', 'mitigated', 'accepted') ORDER BY id DESC LIMIT 1");
    $stmt->execute([$key]);
    if ($open = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $id = (int) $open['id'];
        $pdo->prepare('UPDATE siem_incidents SET hits = hits + 1, last_seen = GREATEST(last_seen, ?), sample = ?, source_ip = COALESCE(?, source_ip), level = IF(FIELD(?, "low", "medium", "high", "critical") > FIELD(level, "low", "medium", "high", "critical"), ?, level) WHERE id = ?')->execute([$at, $sample, $source ?: null, $new['level'], $new['level'], $id]);
        siem_escalated($id, (string) $open['level'], (string) ($open['level_peak'] ?? $open['level']), (string) $new['level']);
        return;
    }
    // Drobny alarm bez adresu atakującego, zamknięty w ciągu ostatniej doby, nie wraca jako nowy incydent: dolicza się do tamtego.
    // Inaczej lista i AI co kilka minut dostają to samo. Wyższy poziom i alarmy z adresem źródłowym zawsze zakładają nowy.
    if ($new['level'] === 'low' && $source === '') {
        $stmt = $pdo->prepare("SELECT id FROM siem_incidents WHERE dedup_key = ? AND status IN ('closed', 'mitigated', 'accepted') AND closed_at > NOW() - INTERVAL ? HOUR ORDER BY id DESC LIMIT 1");
        $stmt->execute([$key, SIEM_LOW_QUIET_HOURS]);
        if ($quiet = (int) $stmt->fetchColumn()) {
            $pdo->prepare('UPDATE siem_incidents SET hits = hits + 1, last_seen = GREATEST(last_seen, ?), sample = ? WHERE id = ?')->execute([$at, $sample, $quiet]);
            return;
        }
    }
    $pdo->prepare('INSERT INTO siem_incidents (dedup_key, rule_id, rule_name, level, log_type, tags, host_name, host_ip, entity_type, entity_id, source_ip, sample, first_seen, last_seen, hits, level_peak) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        ->execute([$key, mb_substr($new['rule_id'], 0, 80), mb_substr($new['rule_name'], 0, 255), $new['level'], $new['log_type'], mb_substr($new['tags'] ?? '', 0, 500) ?: null,
            $host ?: null, $ip ?: null, $entityType, $entityId, $source ?: null, $sample, $at, $at, max(1, (int) ($new['hits'] ?? 1)), $new['level']]);
    siem_react((int) $pdo->lastInsertId());
}

/** Element ewidencji, którego dotyczy zdarzenie: najpierw po identyfikatorze agenta, potem po jednoznacznej nazwie albo adresie. */
function siem_find_element(string $uid, string $host, string $ip, bool $network = false): array
{
    if ($network) {
        $id = netsec_find_device($uid, $host, $ip);
        return $id ? ['network_devices', $id] : [null, null];
    }
    $pdo = db();
    $pick = function (array $rows): ?array {
        $found = [];
        foreach ($rows as $row) {
            if ($row['virtual_machine_id']) {
                $found['virtual_machines:' . $row['virtual_machine_id']] = ['virtual_machines', (int) $row['virtual_machine_id']];
            } elseif ($row['physical_server_id']) {
                $found['physical_servers:' . $row['physical_server_id']] = ['physical_servers', (int) $row['physical_server_id']];
            }
        }
        return count($found) === 1 ? reset($found) : null;
    };
    $uid = agent_clean_uid($uid);
    if ($uid !== '') {
        $stmt = $pdo->prepare('SELECT virtual_machine_id, physical_server_id FROM agent_hosts WHERE agent_uid = ?');
        $stmt->execute([$uid]);
        if ($hit = $pick($stmt->fetchAll())) {
            return $hit;
        }
    }
    foreach (['hostname' => agent_generic_hostname($host) ? '' : $host, 'ip_address' => $ip] as $column => $value) {
        if ($value !== '') {
            $stmt = $pdo->prepare("SELECT virtual_machine_id, physical_server_id FROM agent_hosts WHERE {$column} = ? LIMIT 20");
            $stmt->execute([$value]);
            if ($hit = $pick($stmt->fetchAll())) {
                return $hit;
            }
        }
    }
    return [null, null];
}

/* ====================== Reakcja: zadanie i powiadomienie ====================== */

function siem_react(int $id): void
{
    $incident = siem_incident($id);
    automation_emit('incident.created', automation_incident_out($incident), (string) $incident['level']);
    $level = SIEM_LEVELS[$incident['level']] ?? 2;
    $projectId = setting_int('siem_task_project', 0);
    $taskFrom = SIEM_LEVELS[(string) setting_get('siem_task_level', '')] ?? 0;
    if ($taskFrom > 0 && $level >= $taskFrom && $projectId > 0) {
        siem_create_task($incident, $projectId);
    }
}

/**
 * Otwarty incydent stał się groźniejszy (np. skanowanie przeszło w próbę włamania). Automatyzacje i powiadomienia z progiem
 * ważności pominęły go, gdy powstawał, więc teraz dostają go tak jak nowy. Każdy poziom raz ($peak = najwyższy dotąd):
 * incydent obniżony ręcznie albo przez automatyzację nie uruchamia jej od nowa przy następnym trafieniu.
 */
function siem_escalated(int $id, string $from, string $peak, string $to): void
{
    $old = max(SIEM_LEVELS[$from] ?? 2, SIEM_LEVELS[$peak] ?? 2);
    $now = SIEM_LEVELS[$to] ?? 2;
    if ($now <= $old) {
        return;
    }
    db()->prepare('UPDATE siem_incidents SET level_peak = ? WHERE id = ?')->execute([$to, $id]);
    $notify = SIEM_LEVELS[(string) setting_get('siem_notify_level', 'high')] ?? 3;
    if ($old < $notify && $now >= $notify) {
        db()->prepare('UPDATE siem_incidents SET notified_at = NULL WHERE id = ?')->execute([$id]);
    }
    $incident = siem_incident($id);
    automation_emit('incident.escalated', automation_incident_out($incident) + ['previous_level' => array_search($old, SIEM_LEVELS, true)], $to);
}

/** Zadanie z incydentu: z przypisanym urządzeniem, bez przypisanej osoby. Zwraca id zadania. */
function siem_create_task(array $incident, int $projectId): int
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT id FROM projects WHERE id = ?');
    $stmt->execute([$projectId]);
    if (!$stmt->fetchColumn()) {
        throw new RuntimeException('Wybrany projekt nie istnieje.');
    }
    $host = $incident['entity_id'] ? entity_display_name((string) $incident['entity_type'], (int) $incident['entity_id']) : (string) $incident['host_name'];
    $link = portal_url() !== '' ? "\n" . portal_url() . '/index.php?page=incidents&id=' . (int) $incident['id'] : '';
    $pdo->prepare("INSERT INTO tasks (project_id, title, description, status, priority, start_date) VALUES (?, ?, ?, 'planned', ?, CURDATE())")->execute([
        $projectId,
        mb_substr('[SIEM #' . (int) $incident['id'] . '] ' . siem_rule_label($incident) . ($host !== '' ? ' – ' . $host : ''), 0, 190),
        t('Incydent bezpieczeństwa nr {id}', ['id' => (int) $incident['id']]) . "\n" . t('Reguła') . ': ' . siem_rule_label($incident) . "\n" . t('Poziom') . ': ' . siem_level_label($incident['level'])
            . "\nHost: " . ($host ?: '–') . ($incident['host_ip'] ? ' (' . $incident['host_ip'] . ')' : '') . "\n" . t('Pierwszy raz') . ': ' . $incident['first_seen'] . $link,
        (SIEM_LEVELS[$incident['level']] ?? 2) >= 3 ? 'high' : 'normal',
    ]);
    $taskId = (int) $pdo->lastInsertId();
    if ($incident['entity_id']) {
        $pdo->prepare('INSERT IGNORE INTO task_links (task_id, entity_type, entity_id) VALUES (?, ?, ?)')->execute([$taskId, $incident['entity_type'], (int) $incident['entity_id']]);
    }
    task_order_normalize($pdo);
    $pdo->prepare('UPDATE siem_incidents SET task_id = ? WHERE id = ?')->execute([$taskId, (int) $incident['id']]);
    log_event('data', 'siem_task', 'Utworzono zadanie #' . $taskId . ' z incydentu #' . (int) $incident['id']);
    return $taskId;
}

/** Powiadomienia wybrane w SIEM dla nowych incydentów (id => wiersz). Ustawienie trzyma listę id po przecinku. */
function siem_notifications(): array
{
    $all = notifications_all(true);
    $out = [];
    foreach (explode(',', (string) setting_get('siem_notification', '')) as $id) {
        if (isset($all[(int) $id])) {
            $out[(int) $id] = $all[(int) $id];
        }
    }
    return $out;
}

/** Pola szablonu powiadomienia dla incydentu - te same w SIEM i w automatyzacjach. */
function siem_notify_values(array $row): array
{
    return [
        'element' => $row['entity_id'] ? entity_display_name((string) $row['entity_type'], (int) $row['entity_id']) : (string) ($row['host_name'] ?: $row['host_ip'] ?: '–'),
        'type' => $row['entity_type'] ? (power_entity_types()[$row['entity_type']][1] ?? (string) $row['entity_type']) : 'host', 'param' => t('Incydent bezpieczeństwa nr {id}', ['id' => (int) $row['id']]),
        'value' => siem_rule_label($row), 'condition' => t('Poziom') . ': ' . siem_level_label($row['level']), 'reference' => '', 'state' => t('ALARM'), 'time' => substr((string) $row['first_seen'], 0, 16),
        'ip' => (string) $row['host_ip'], 'link' => portal_url() !== '' ? portal_url() . '/index.php?page=incidents&id=' . (int) $row['id'] : '',
    ];
}

/**
 * Wysyła nowe incydenty przez wszystkie wybrane powiadomienia (np. e-mail i SMS). Każde ma swój harmonogram:
 * gdy żadne nie jest teraz w godzinach, incydenty czekają; gdy choć jedno jest, wychodzą przez te, które są.
 */
function siem_notify(): int
{
    $from = SIEM_LEVELS[(string) setting_get('siem_notify_level', 'high')] ?? 3;
    $open = array_filter(siem_notifications(), fn ($n) => $n['active'] && schedule_open($n['schedule_id'] !== null ? (int) $n['schedule_id'] : null));
    if (!$open) {
        return 0;
    }
    $sent = 0;
    $mark = db()->prepare('UPDATE siem_incidents SET notified_at = NOW() WHERE id = ?');
    foreach (db()->query("SELECT * FROM siem_incidents WHERE status = 'open' AND notified_at IS NULL AND first_seen > NOW() - INTERVAL 7 DAY ORDER BY id LIMIT 50")->fetchAll() as $row) {
        if ((SIEM_LEVELS[$row['level']] ?? 2) >= $from) {
            foreach ($open as $notification) {
                $sent += count(i18n_with((string) $notification['lang'], fn () => notification_queue($notification, siem_notify_values($row))));
            }
        }
        $mark->execute([(int) $row['id']]);
    }
    return $sent;
}

/* ====================== Odczyt i opisy ====================== */

function siem_incident(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM siem_incidents WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}

/** Incydent widzi ten, kto widzi urządzenie. Bez dopasowanego urządzenia - tylko konta bez ograniczonego zakresu. */
function siem_can_view(array $incident): bool
{
    return $incident['entity_id'] ? user_can('view', (string) $incident['entity_type'], (int) $incident['entity_id']) : !user_is_restricted();
}

function siem_can_edit(array $incident): bool
{
    return user_is_admin_role() || ($incident['entity_id'] && user_can('edit', (string) $incident['entity_type'], (int) $incident['entity_id']));
}

function siem_level_label(string $level): string
{
    return ['low' => t('niski'), 'medium' => t('średni'), 'high' => t('wysoki'), 'critical' => t('krytyczny')][$level] ?? $level;
}

function siem_level_badge(string $level): string
{
    return badge(siem_level_label($level), ['low' => 'info', 'medium' => 'warning', 'high' => 'danger', 'critical' => 'danger'][$level] ?? 'secondary');
}

function siem_status_badge(string $status): string
{
    return badge(...(['open' => [t('nowy'), 'danger'], 'ack' => [t('w toku'), 'warning'], 'mitigated' => [t('zmitygowany'), 'success'], 'accepted' => [t('ryzyko zaakceptowane'), 'info'], 'closed' => [t('zamknięty'), 'secondary']][$status] ?? [$status, 'secondary']));
}

/** Własne reguły są tłumaczone, gotowe reguły Sigma mają nazwy po angielsku. */
function siem_rule_label(array $incident): string
{
    $name = (string) $incident['rule_name'];
    $name = str_starts_with($name, 'SIEMDB: ') ? td(substr($name, 8)) : $name;
    return mb_strtoupper(mb_substr($name, 0, 1)) . mb_substr($name, 1);
}

/** Incydenty jednego urządzenia (w zakładce "Bezpieczeństwo"). */
function siem_render_incident_rows(array $incidents): string
{
    if (!$incidents) {
        return '';
    }
    ob_start(); ?>
    <h6><?= te('Incydenty') ?></h6>
    <div class="table-responsive mb-4"><table class="table table-sm mb-0"><tbody>
    <?php foreach ($incidents as $incident): ?>
        <tr><td class="text-nowrap"><?= siem_level_badge($incident['level']) ?> <?= siem_status_badge($incident['status']) ?></td>
            <td class="text-wrap"><a href="index.php?page=incidents&amp;id=<?= (int) $incident['id'] ?>"><?= e(siem_rule_label($incident)) ?></a></td>
            <td class="text-nowrap"><?= (int) $incident['hits'] ?>×</td><td class="text-nowrap"><?= e($incident['last_seen']) ?></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
    <?php
    return (string) ob_get_clean();
}

/** Liczba nowych incydentów widocznych dla użytkownika (znaczek na górnym pasku). */
function siem_open_count(): int
{
    static $count = null;
    if ($count === null) {
        $rows = db()->query("SELECT entity_type, entity_id FROM siem_incidents WHERE status = 'open' ORDER BY id DESC LIMIT 500")->fetchAll();
        $count = count(array_filter($rows, 'siem_can_view'));
    }
    return $count;
}

function siem_purge(): void
{
    db()->exec('DELETE FROM siem_findings WHERE seen_at < NOW() - INTERVAL ' . (max(1, setting_int('siem_retention_days', 30)) + 7) . ' DAY');
}
