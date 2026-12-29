<?php

/**
 * Szybkie sprawdzanie urządzeń (jak w Nagiosie): co kilka minut lekki test, czy urządzenie żyje, osobno od pełnego skanu.
 *  - ping wszystkich adresów jednym przebiegiem nmap (-sn -PE: ICMP echo, w sieci lokalnej ARP),
 *  - połączenie TCP z portem zarządzania (SSH, WinRM, API, Telnet) - setki naraz, bez logowania,
 *  - SNMP: odczyt czasu działania (sysUpTime), także wykrycie ponownego uruchomienia.
 * Odpowiedź na ping albo port (otwarty lub zamknięty - zamknięty też znaczy, że host żyje) = działa.
 *
 * Portal sprawdza urządzenia, które skanuje sam (bez sondy, agenta relay i hopa); agent relay 2.1.9+ robi to samo
 * u siebie i odsyła wyniki paczką (rekord "health" w /v1/relay/ingest). Wynik trafia do historii dostępności
 * powiązanego elementu (Monitor, powiadomienia) i do kolumn health_* urządzenia skanowanego.
 */

const HEALTH_INTERVAL_DEFAULT = 5;     // minuty; 0 = wyłączone
const HEALTH_INTERVAL_MAX = 60;
const HEALTH_TCP_TIMEOUT = 3.0;        // sekundy na połączenie
const HEALTH_TCP_BATCH = 900;          // połączeń otwartych naraz (stream_select: najwyżej 1024 deskryptory)
const HEALTH_SNMP_BUDGET = 90.0;       // sekundy na wszystkie odczyty SNMP w jednym przebiegu
const HEALTH_SOURCE = 'szybkie sprawdzenie';

function migrate_health(PDO $pdo): void
{
    foreach ([
        'scan_targets' => ['health_at' => 'DATETIME NULL', 'health_state' => 'VARCHAR(8) NULL', 'health_ms' => 'INT NULL',
            'health_detail' => 'VARCHAR(190) NULL', 'health_uptime' => 'BIGINT NULL'],
        'relay_agents' => ['health_interval_set' => 'INT NULL'],
    ] as $table => $columns) {
        $has = $pdo->query("SHOW COLUMNS FROM {$table}")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($columns as $col => $type) {
            if (in_array($col, $has, true)) {
                continue;
            }
            try {
                $pdo->exec("ALTER TABLE {$table} ADD COLUMN {$col} {$type}");
            } catch (PDOException $e) {
                if (($e->errorInfo[1] ?? 0) !== 1060) {
                    throw $e;
                }
            }
        }
    }
}

/** Co ile minut portal sprawdza swoje urządzenia (0 = wyłączone). */
function health_portal_interval(): int
{
    return max(0, min(HEALTH_INTERVAL_MAX, setting_int('health_interval_minutes', HEALTH_INTERVAL_DEFAULT)));
}

/** Domyślnie dla agentów relay (0 = wyłączone); nadpisanie: relay_agents.health_interval_set. */
function relay_default_health_interval(): int
{
    return max(0, min(HEALTH_INTERVAL_MAX, setting_int('relay_health_interval_minutes', HEALTH_INTERVAL_DEFAULT)));
}

/** Tekst zapisywany w bazie (td() tłumaczy go przy wyświetlaniu - szablon w i18n_stored.php). */
function health_text(string $template, array $params = []): string
{
    $map = [];
    foreach ($params as $k => $v) {
        $map['{' . $k . '}'] = (string) $v;
    }
    return strtr($template, $map);
}

/* ---------- Pomiar ---------- */

/** Ping wielu adresów IPv4 jednym przebiegiem nmap. [ip => czas w ms] tylko dla odpowiadających; null, gdy nmap niedostępny. */
function health_ping_many(array $ips): ?array
{
    return health_ping_finish(health_ping_start($ips));
}

/**
 * Start pingu w tle (nmap działa, a w tym czasie portal sprawdza porty). Uchwyt dla health_ping_finish():
 * null = nmap niedostępny, [] = nic do pingowania.
 */
function health_ping_start(array $ips): ?array
{
    $ips = array_values(array_unique(array_filter($ips, fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4))));
    if (!$ips) {
        return [];
    }
    $nmap = trim((string) @shell_exec('command -v nmap 2>/dev/null'));
    if ($nmap === '') {
        return null;
    }
    $list = tempnam(sys_get_temp_dir(), 'health');
    file_put_contents($list, implode("\n", $ips) . "\n");
    $out = tempnam(sys_get_temp_dir(), 'health');
    // --privileged: www-data ma cap_net_raw na nmap (obraz portalu); bez niego nmap pyta tylko TCP connect.
    // -PE: tylko ICMP echo (w sieci lokalnej ARP). Bez tego nmap dokłada sondy TCP 80/443, a te przez NAT Dockera
    // (np. Docker Desktop) "odpowiadają" za nieistniejące adresy. Port zarządzania i tak sprawdzamy osobno.
    $argv = [$nmap, '-sn', '-PE', '-n', '--privileged', '-T4', '--max-retries', '1', '--host-timeout', '5s', '--min-rate', '500', '-oX', $out, '-iL', $list];
    $cmd = implode(' ', array_map('escapeshellarg', $argv));
    if (function_exists('siem_own_exec_note')) {
        siem_own_exec_note($argv);      // własny nmap nie ma być incydentem na hoście portalu z auditd
    }
    $proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    if (!is_resource($proc)) {
        @unlink($list);
        @unlink($out);
        return null;
    }
    return ['proc' => $proc, 'list' => $list, 'out' => $out];
}

function health_ping_finish(?array $handle): ?array
{
    if ($handle === null || $handle === []) {
        return $handle;
    }
    proc_close($handle['proc']);      // czeka na koniec nmap
    $xml = (string) @file_get_contents($handle['out']);
    @unlink($handle['list']);
    @unlink($handle['out']);
    if (!str_contains($xml, '<nmaprun')) {
        return null;
    }
    $out = [];
    if (preg_match_all('~<host>(.*?)</host>~s', $xml, $hosts)) {
        foreach ($hosts[1] as $h) {
            if (!preg_match('~<status state="up"~', $h) || !preg_match('~<address addr="([^"]+)" addrtype="ipv4"~', $h, $a)) {
                continue;
            }
            $out[$a[1]] = preg_match('~<times srtt="(\d+)"~', $h, $t) ? round((int) $t[1] / 1000, 1) : 0.0;
        }
    }
    return $out;
}

/**
 * Połączenia TCP z wieloma [klucz => [ip, port]] naraz (nieblokująco). Wynik: [klucz => [stan, ms]], stan:
 * open (przyjmuje), refused (odrzuca - host żyje), unreachable (brak trasy), timeout (cisza), error.
 */
function health_tcp_many(array $pairs, float $timeout = HEALTH_TCP_TIMEOUT): array
{
    $out = [];
    foreach (array_chunk($pairs, HEALTH_TCP_BATCH, true) as $chunk) {
        $socks = [];
        $start = microtime(true);
        foreach ($chunk as $key => [$ip, $port]) {
            $addr = 'tcp://' . (str_contains((string) $ip, ':') ? '[' . $ip . ']' : $ip) . ':' . (int) $port;
            $s = @stream_socket_client($addr, $errno, $errstr, 0, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
            if (!$s) {
                $out[$key] = [health_tcp_error((int) $errno, (string) $errstr), null];
                continue;
            }
            $socks[$key] = $s;
        }
        while ($socks && ($left = $timeout - (microtime(true) - $start)) > 0) {
            $w = $socks;
            $r = $e = null;
            if (!@stream_select($r, $w, $e, (int) $left, (int) (($left - (int) $left) * 1e6))) {
                continue;
            }
            foreach ($w as $s) {
                $key = array_search($s, $socks, true);
                $ms = (int) round((microtime(true) - $start) * 1000);
                if (@stream_socket_get_name($s, true) !== false) {
                    $out[$key] = ['open', $ms];
                } else {
                    // Wynik nieudanego połączenia widać dopiero przy zapisie (errno w komunikacie).
                    error_clear_last();
                    @fwrite($s, "\r\n");
                    $msg = (string) (error_get_last()['message'] ?? '');
                    $out[$key] = [health_tcp_error(preg_match('/errno=(\d+)/', $msg, $m) ? (int) $m[1] : 0, $msg), $ms];
                }
                fclose($s);
                unset($socks[$key]);
            }
        }
        foreach ($socks as $key => $s) {
            $out[$key] = ['timeout', null];
            fclose($s);
        }
    }
    return $out;
}

function health_tcp_error(int $errno, string $message): string
{
    if ($errno === 111 || stripos($message, 'refused') !== false) {
        return 'refused';
    }
    if (in_array($errno, [101, 113], true) || stripos($message, 'unreachable') !== false || stripos($message, 'No route') !== false) {
        return 'unreachable';
    }
    if ($errno === 110 || stripos($message, 'timed out') !== false) {
        return 'timeout';
    }
    return 'error';
}

/**
 * Stan i opis z pomiarów jednego urządzenia. $ping: ms albo null; $tcp: [stan, ms] albo null (brak portu TCP);
 * $snmp: czas działania w setnych sekundy, false (brak odpowiedzi) albo null (nie dotyczy).
 * Zwraca [up|down, opis, ms].
 */
function health_classify(?float $ping, ?array $tcp, int $port, int|false|null $snmp = null, bool $pingAvailable = true): array
{
    $tcpState = $tcp[0] ?? null;
    $ms = $ping !== null ? (int) round($ping) : (isset($tcp[1]) && in_array($tcpState, ['open', 'refused'], true) ? (int) $tcp[1] : null);
    if (is_int($snmp)) {
        return ['up', health_text(tm('SNMP odpowiada, czas działania {uptime}'), ['uptime' => snmp_uptime_text($snmp)]), $ms];
    }
    $p = ['ping' => $ping !== null ? (string) round($ping, 1) : '', 'port' => $port, 'ms' => (string) ($tcp[1] ?? '')];
    if ($ping !== null) {
        return match ($tcpState) {
            'open' => ['up', health_text(tm('ping {ping} ms, port {port} otwarty'), $p), $ms],
            'refused' => ['up', health_text(tm('ping {ping} ms, port {port} zamknięty'), $p), $ms],
            null => ['up', health_text(tm('ping {ping} ms'), $p), $ms],
            default => ['up', health_text(tm('ping {ping} ms, port {port} bez odpowiedzi'), $p), $ms],
        };
    }
    if ($tcpState === 'open') {
        return ['up', $pingAvailable ? health_text(tm('port {port} otwarty ({ms} ms), bez odpowiedzi na ping'), $p) : health_text(tm('port {port} otwarty ({ms} ms)'), $p), $ms];
    }
    if ($tcpState === 'refused') {
        return ['up', $pingAvailable ? health_text(tm('port {port} zamknięty, bez odpowiedzi na ping'), $p) : health_text(tm('port {port} zamknięty'), $p), $ms];
    }
    if ($snmp === false && $tcpState === null) {
        return ['down', $pingAvailable ? tm('brak odpowiedzi na ping i SNMP') : tm('brak odpowiedzi SNMP'), null];
    }
    if ($tcpState === 'unreachable') {
        return ['down', tm('brak trasy do hosta'), null];
    }
    if ($tcpState === null) {
        return ['down', tm('brak odpowiedzi na ping'), null];
    }
    return ['down', $pingAvailable ? health_text(tm('brak odpowiedzi na ping i na porcie {port}'), $p) : health_text(tm('brak odpowiedzi na porcie {port}'), $p), null];
}

/* ---------- Przebieg portalu ---------- */

/** Urządzenia, które portal sprawdza sam: włączone, bez sondy / agenta relay i bez hopa. */
function health_portal_targets(): array
{
    return db()->query("SELECT id, name, host, port, connection_type, device_type, snmp_version, snmp_auth_proto, snmp_priv_proto, snmp_priv_enc,
            username, secret_enc, linked_type, linked_id, health_uptime, health_state
        FROM scan_targets WHERE enabled = 1 AND probe_id IS NULL AND via_target_id IS NULL AND host <> '' ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
}

/** Adres IP z nazwy (pamięć w obrębie przebiegu). Null, gdy nazwy nie da się ustalić. */
function health_resolve(string $host): ?string
{
    static $cache = [];
    $host = trim($host, '[] ');
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return $host;
    }
    if (!array_key_exists($host, $cache)) {
        $ip = gethostbyname($host);
        $cache[$host] = $ip !== $host && filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null;
    }
    return $cache[$host];
}

/** Jeden przebieg portalu. Zwraca podsumowanie (zapisywane też w ustawieniu health_last). */
function health_run_portal(?callable $log = null): array
{
    $started = microtime(true);
    $targets = health_portal_targets();
    $ips = $pairs = [];
    $results = [];
    foreach ($targets as $t) {
        $id = (int) $t['id'];
        $ip = health_resolve((string) $t['host']);
        if ($ip === null) {
            $results[$id] = ['down', health_text(tm('nie można ustalić adresu {host}'), ['host' => (string) $t['host']]), null, null];
            continue;
        }
        $ips[$id] = $ip;
        if ($t['connection_type'] !== 'snmp' && (int) $t['port'] > 0) {
            $pairs[$id] = [$ip, (int) $t['port']];
        }
    }
    $ping = health_ping_start(array_values($ips));      // nmap w tle, w tym czasie porty
    $tcp = health_tcp_many($pairs);

    $pings = health_ping_finish($ping);
    $pingAvailable = $pings !== null;

    // SNMP: odczyt czasu działania (po kolei, z limitem czasu na cały przebieg).
    $snmp = [];
    $snmpUntil = microtime(true) + HEALTH_SNMP_BUDGET;
    foreach ($targets as $t) {
        $id = (int) $t['id'];
        if ($t['connection_type'] !== 'snmp' || !isset($ips[$id]) || microtime(true) > $snmpUntil) {
            continue;
        }
        $snmp[$id] = health_snmp_uptime($t, $ips[$id]);
    }

    foreach ($targets as $t) {
        $id = (int) $t['id'];
        if (isset($results[$id])) {
            continue;
        }
        $ping = $pingAvailable ? ($pings[$ips[$id]] ?? null) : null;
        $results[$id] = array_merge(
            health_classify($ping, $tcp[$id] ?? null, (int) $t['port'], array_key_exists($id, $snmp) ? $snmp[$id] : null, $pingAvailable),
            [is_int($snmp[$id] ?? null) ? $snmp[$id] : null]
        );
    }
    health_store($targets, $results);

    $up = count(array_filter($results, fn ($r) => $r[0] === 'up'));
    $summary = ['at' => date('Y-m-d H:i:s'), 'devices' => count($results), 'up' => $up, 'down' => count($results) - $up,
        'seconds' => round(microtime(true) - $started, 1), 'ping' => $pingAvailable];
    setting_set('health_last', json_encode($summary));
    if ($log) {
        $log(sprintf('szybkie sprawdzenie: %d urządzeń, odpowiada %d, nie odpowiada %d, %.1f s%s', $summary['devices'], $up, $summary['down'], $summary['seconds'],
            $pingAvailable ? '' : ' (bez pingu: brak nmap)'));
    }
    return $summary;
}

/** sysUpTime przez SNMP (v1/v2c/v3 z ustawień urządzenia). Setne sekundy albo false, gdy brak odpowiedzi. */
function health_snmp_uptime(array $target, string $ip): int|false
{
    try {
        $secret = scan_decrypt((string) ($target['secret_enc'] ?? ''));
        $options = snmp_options_for_target($target, $secret) + ['timeout' => 1.0, 'retries' => 1];
        $session = snmp_open($ip, (int) $target['port'] ?: 161, $options);
        try {
            $values = snmp_get($session, ['1.3.6.1.2.1.1.3.0']);
        } finally {
            snmp_close($session);
        }
        $ticks = $values['1.3.6.1.2.1.1.3.0'] ?? null;
        return is_numeric($ticks) ? (int) $ticks : false;
    } catch (Throwable) {
        return false;
    }
}

/**
 * Zapis wyników: kolumny health_* urządzenia skanowanego i historia dostępności powiązanego elementu
 * (wirtualizator także jego serwera fizycznego). $results: [targetId => [stan, opis, ms, czas działania SNMP]].
 * Historia samego dostępu skanującego (scan_targets) zostaje przy pełnym skanie - mówi, czy skan się udaje.
 */
function health_store(array $targets, array $results): void
{
    if (!$results) {
        return;
    }
    $pdo = db();
    $at = (string) $pdo->query('SELECT NOW()')->fetchColumn();
    $byId = array_column($targets, null, 'id');
    $entity = [];
    $changes = [];
    $pdo->beginTransaction();
    try {
        $upd = $pdo->prepare('UPDATE scan_targets SET health_at = ?, health_state = ?, health_ms = ?, health_detail = ?, health_uptime = COALESCE(?, health_uptime) WHERE id = ?');
        foreach ($results as $id => [$state, $detail, $ms, $uptime]) {
            $t = $byId[$id] ?? [];
            // Czas działania mniejszy niż przy poprzednim sprawdzeniu = urządzenie uruchomiło się ponownie.
            if (is_int($uptime) && isset($t['health_uptime']) && $t['health_uptime'] !== null && $uptime < (int) $t['health_uptime']) {
                $detail = health_text(tm('uruchomione ponownie, czas działania {uptime}'), ['uptime' => snmp_uptime_text($uptime)]);
            }
            $upd->execute([$at, $state, $ms, mb_substr((string) $detail, 0, 190), $uptime, (int) $id]);
            if (!empty($t['health_state']) && $t['health_state'] !== $state) {
                $changes[] = ['target_id' => (int) $id, 'name' => (string) ($t['name'] ?? ''), 'host' => (string) ($t['host'] ?? ''), 'state' => $state,
                    'previous' => (string) $t['health_state'], 'detail' => (string) $detail, 'ms' => $ms, 'element_type' => ($t['linked_type'] ?? null) ?: null,
                    'element_id' => (int) ($t['linked_id'] ?? 0) ?: null];
            }
            $type = (string) ($t['linked_type'] ?? '');
            $lid = (int) ($t['linked_id'] ?? 0);
            if ($lid > 0 && availability_tracked($type)) {
                // Dwa dostępy do jednego elementu: wystarczy, że jeden odpowiada.
                if (!isset($entity[$type][$lid]) || $state === 'up') {
                    $entity[$type][$lid] = [$state, $detail];
                }
            }
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    if (!empty($entity['hypervisors'])) {
        $ids = array_keys($entity['hypervisors']);
        $stmt = $pdo->prepare('SELECT id, physical_server_id FROM hypervisors WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') AND physical_server_id IS NOT NULL');
        $stmt->execute($ids);
        foreach ($stmt->fetchAll(PDO::FETCH_KEY_PAIR) as $hid => $psid) {
            if (!isset($entity['physical_servers'][(int) $psid]) || $entity['hypervisors'][$hid][0] === 'up') {
                $entity['physical_servers'][(int) $psid] = $entity['hypervisors'][$hid];
            }
        }
    }
    foreach ($entity as $type => $states) {
        availability_record_many($pdo, $type, $states, HEALTH_SOURCE, $at);
    }
    // Automatyzacja: wyzwalacz "Dostępność urządzenia".
    foreach ($changes as $change) {
        if ($change['element_type'] && $change['element_id']) {
            $change['element'] = entity_display_name((string) $change['element_type'], (int) $change['element_id']);
        }
        automation_emit('health.changed', $change);
    }
}

/* ---------- Wyniki od agenta relay ---------- */

/**
 * Rekord "health" od agenta relay: {"checks": [{"host", "port", "ping": ms|null, "tcp": "open|refused|unreachable|timeout|error"|null,
 * "tcp_ms": ms|null, "resolve": false?}]}. Urządzenia dopasowujemy po adresie i porcie wśród celów tego agenta.
 */
function health_store_relay(string $origin, array $record): int
{
    $checks = is_array($record['checks'] ?? null) ? $record['checks'] : [];
    if (!$checks) {
        return 0;
    }
    $probe = relay_agent_probe($origin);
    $stmt = db()->prepare('SELECT id, name, host, port, connection_type, linked_type, linked_id, health_uptime, health_state FROM scan_targets WHERE probe_id = ? AND enabled = 1');
    $stmt->execute([(int) $probe['id']]);
    $targets = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $index = [];
    foreach ($targets as $t) {
        $index[$t['host'] . '|' . (int) $t['port']] ??= (int) $t['id'];
    }
    $pingAvailable = !isset($record['ping_available']) || !empty($record['ping_available']);
    $results = [];
    foreach ($checks as $c) {
        if (!is_array($c)) {
            continue;
        }
        $id = $index[trim((string) ($c['host'] ?? '')) . '|' . (int) ($c['port'] ?? 0)] ?? null;
        if (!$id) {
            continue;
        }
        if (isset($c['resolve']) && $c['resolve'] === false) {
            $results[$id] = ['down', health_text(tm('nie można ustalić adresu {host}'), ['host' => (string) $c['host']]), null, null];
            continue;
        }
        $ping = is_numeric($c['ping'] ?? null) ? (float) $c['ping'] : null;
        $tcp = in_array($c['tcp'] ?? null, ['open', 'refused', 'unreachable', 'timeout', 'error'], true)
            ? [(string) $c['tcp'], is_numeric($c['tcp_ms'] ?? null) ? (int) $c['tcp_ms'] : null] : null;
        $results[$id] = array_merge(health_classify($ping, $tcp, (int) $c['port'], null, $pingAvailable), [null]);
    }
    health_store($targets, $results);
    return count($results);
}

/* ---------- Widok ---------- */

/** Mała etykieta przy urządzeniu skanowanym: wynik ostatniego szybkiego sprawdzenia. */
function render_health_badge(array $target): string
{
    if (empty($target['health_at'])) {
        return '';
    }
    $up = ($target['health_state'] ?? '') === 'up';
    $old = strtotime((string) $target['health_at']) < time() - 3 * 3600;
    $title = t('Szybkie sprawdzenie') . ' ' . substr((string) $target['health_at'], 0, 16) . ': ' . td((string) ($target['health_detail'] ?? ''));
    $text = ($up ? t('odpowiada') : t('nie odpowiada')) . ($up && $target['health_ms'] !== null ? ' · ' . (int) $target['health_ms'] . ' ms' : '') . ' · ' . substr((string) $target['health_at'], 11, 5);
    return '<small class="' . ($old ? 'text-muted' : ($up ? 'text-success' : 'text-danger')) . '" data-toggle="tooltip" title="' . e($title) . '">'
        . '<i class="fas fa-heartbeat mr-1"></i>' . e($text) . '</small>';
}
