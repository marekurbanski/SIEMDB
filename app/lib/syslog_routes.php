<?php

/**
 * Dokąd urządzenia mają wysyłać logi (syslog).
 *
 * Urządzenie widoczne wprost z portalu wysyła na adres portalu (rsyslog). Urządzenie za agentem relay wysyła do agenta, a ten
 * oddaje logi portalowi przez tunel SSH (POST /v1/relay/ingest z polem „syslog”). Portal przekazuje je do tego samego rsysloga
 * i dopisuje na końcu linii, od kogo naprawdę pochodzą - tę końcówkę odczytuje i usuwa Logstash (siem/logstash/pipeline/siem.conf).
 */

function migrate_syslog_routes(PDO $pdo): void
{
    $has = array_column($pdo->query('SHOW COLUMNS FROM relay_agents')->fetchAll(PDO::FETCH_ASSOC), 'Field');
    foreach (['syslog_host' => 'VARCHAR(190) NULL', 'syslog_info' => 'TEXT NULL'] as $column => $type) {
        if (!in_array($column, $has, true)) {
            $pdo->exec("ALTER TABLE relay_agents ADD COLUMN {$column} {$type}");
        }
    }
}

/* ====================== Agent relay ====================== */

/** Co agent mówi o swoim odbiorze logów: port, adresy, błąd, liczniki. */
function relay_syslog_note(string $agentId, ?array $info): void
{
    if ($info === null) {
        return;
    }
    $addrs = array_values(array_filter(array_map('strval', (array) ($info['addrs'] ?? [])), fn ($a) => (bool) preg_match('~^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$~', $a)));
    $clean = [
        'port' => max(0, min(65535, (int) ($info['port'] ?? 0))),
        'net' => in_array($info['net'] ?? '', ['host', 'bridge'], true) ? $info['net'] : '',
        'addrs' => array_slice($addrs, 0, 20),
        'error' => mb_substr(trim((string) ($info['error'] ?? '')), 0, 200),
        'queue' => max(0, (int) ($info['queue'] ?? 0)),
        'received' => max(0, (int) ($info['received'] ?? 0)),
        'dropped' => max(0, (int) ($info['dropped'] ?? 0)),
        'last' => max(0, (int) ($info['last'] ?? 0)),
    ];
    db()->prepare('UPDATE relay_agents SET syslog_info = ? WHERE agent_id = ?')->execute([json_encode($clean, JSON_UNESCAPED_UNICODE), $agentId]);
}

/**
 * Przekazuje logi od agenta do rsysloga. Wiersz: [czas odebrania u agenta, adres nadawcy, linia].
 * Gdy rsyslog nie odpowiada, agent dostaje błąd i trzyma logi u siebie.
 */
function relay_syslog_forward(string $agentId, array $rows, int $sentAt): int
{
    $cfg = logs_syslog_config();
    if ($cfg === null) {
        throw new ApiError(503, 'syslog_off', 'Portal nie ma ustawionego rsysloga (Ustawienia → Ogólne) - logi czekają u agenta.');
    }
    $devices = relay_syslog_devices($agentId);
    $socket = @stream_socket_client($cfg['proto'] . '://' . $cfg['host'] . ':' . $cfg['port'], $errno, $error, 5.0);
    if ($socket === false) {
        throw new ApiError(503, 'syslog_down', 'rsyslog nie odpowiada - logi czekają u agenta.');
    }
    stream_set_timeout($socket, 30);
    $now = time();
    $count = 0;
    foreach ($rows as $row) {
        $line = is_array($row) ? trim(preg_replace('/[\x00-\x1f\x7f]+/', ' ', mb_scrub((string) ($row[2] ?? '')))) : '';
        if ($line === '') {
            continue;
        }
        $ip = filter_var($row[1] ?? '', FILTER_VALIDATE_IP) ? (string) $row[1] : '';
        // Wiek liczony z dwóch czasów agenta, więc jego źle ustawiony zegar nie przesuwa zdarzeń.
        $age = $sentAt > 0 ? max(0, min(30 * 86400, $sentAt - (int) ($row[0] ?? 0))) : 0;
        preg_match('/^(?:<(\d{1,3})>)?(.*)$/s', $line, $part);
        // Bez nagłówka z nazwą (MikroTik, Cisco) rsyslog wpisałby jako nadawcę portal. Nagłówek z adresem dopisuje się tak, jak każe RFC 3164.
        $head = preg_match('/^(?:1 \S+ \S+ |[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d [A-Za-z0-9._-]+ )/', $part[2]) || $ip === '' ? '' : date('M ', $now - $age) . sprintf('%2d', date('j', $now - $age)) . date(' H:i:s ', $now - $age) . $ip . ' ';
        $packet = '<' . ($part[1] !== '' ? $part[1] : '13') . '>' . $head . mb_strcut($part[2], 0, 32000)
            . ' [siemdb-relay agent=' . $agentId . ' ip=' . $ip . ' at=' . date('c', $now - $age) . ' dev=' . ($devices[$ip] ?? '') . ']';
        $packet .= $cfg['proto'] === 'tcp' ? "\n" : '';
        for ($sent = 0, $size = strlen($packet); $sent < $size; $sent += $written) {
            $written = @fwrite($socket, substr($packet, $sent));
            if (!$written) {
                fclose($socket);
                throw new ApiError(503, 'syslog_down', 'rsyslog przerwał połączenie - logi czekają u agenta.');
            }
        }
        $count++;
    }
    fclose($socket);
    return $count;
}

/** Urządzenia sieciowe skanowane przez agenta: [adres => numer]. Adres wspólny dla dwóch urządzeń niczego nie dowodzi. */
function relay_syslog_devices(string $agentId): array
{
    $stmt = db()->prepare('SELECT DISTINCT t.linked_id AS id, d.management_ip, t.host, i.ip_address
        FROM scan_probes p JOIN scan_targets t ON t.probe_id = p.id AND t.linked_type = "network_devices"
        JOIN network_devices d ON d.id = t.linked_id LEFT JOIN network_device_interfaces i ON i.network_device_id = d.id
        WHERE p.relay_agent_id = ?');
    $stmt->execute([$agentId]);
    $out = [];
    foreach ($stmt->fetchAll() as $row) {
        foreach ([$row['management_ip'], $row['host'], $row['ip_address']] as $ip) {
            $ip = explode('/', trim((string) $ip))[0];
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                $out[$ip][(int) $row['id']] = true;
            }
        }
    }
    return array_map(fn ($ids) => (int) array_key_first($ids), array_filter($out, fn ($ids) => count($ids) === 1));
}

/* ====================== Adresy ====================== */

/** Adres, pod którym urządzenia widzą rsyslog portalu; '' gdy portal go nie zna. */
function syslog_portal_host(): string
{
    $host = trim((string) setting_get('siem_device_syslog', ''));
    if ($host !== '') {
        return $host;
    }
    // Nazwy widoczne tylko wewnątrz Dockera i localhost urządzeniom nic nie dadzą.
    foreach ([(string) setting_get('syslog_host', ''), preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? ''))] as $host) {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && !str_starts_with($host, '127.')) {
            return $host;
        }
    }
    return '';
}

function syslog_portal_port(): int
{
    $port = setting_int('siem_device_syslog_port', 514);
    return $port > 0 && $port <= 65535 ? $port : 514;
}

/**
 * Miejsce odbioru logów u agenta: ['agent', 'host', 'port', 'ready', 'note', 'queue', 'last'].
 * $deviceIp: spośród adresów agenta wybieramy ten z sieci urządzenia.
 */
function syslog_agent_endpoint(array $agent, string $deviceIp = ''): array
{
    $info = json_decode((string) ($agent['syslog_info'] ?? ''), true);
    $host = trim((string) ($agent['syslog_host'] ?? ''));
    $addrs = is_array($info) ? (array) ($info['addrs'] ?? []) : [];
    if ($host === '' && $agent['mode'] === 'listen' && !empty($agent['address'])) {
        $host = (string) (relay_parse_address((string) $agent['address'])[0] ?? '');
    }
    if (empty($agent['syslog_host']) && $addrs) {
        $near = array_filter($addrs, fn ($a) => filter_var($deviceIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && netsec_in_network($deviceIp, (string) $a));
        // Docker Desktop w starszych paczkach: widać tylko wewnętrzny adres kontenera.
        $usable = array_filter($addrs, fn ($a) => ($info['net'] ?? '') === 'host' || !netsec_in_network(explode('/', (string) $a)[0], '172.16.0.0/12'));
        $host = explode('/', (string) (reset($near) ?: ($host !== '' ? $host : (reset($usable) ?: ''))))[0];
    }
    [$ready, $note] = match (true) {
        !relay_agent_is_ssh($agent) => [false, t('stary agent – pobierz nową paczkę')],
        empty($agent['active']) => [false, t('odcięty')],
        !is_array($info) => [false, t('agent jeszcze nie potwierdził odbioru logów')],
        $info['port'] === 0 => [false, t('odbiór logów jest wyłączony w paczce agenta')],
        $info['error'] !== '' => [false, t('agent nie odbiera logów') . ': ' . $info['error']],
        $info['net'] === '' => [true, t('paczka sprzed tej wersji: w Docker Desktop port logów jest zamknięty, pobierz nową')],
        default => [true, ''],
    };
    return ['agent' => (string) $agent['agent_id'], 'host' => $host, 'port' => (int) ($info['port'] ?? 0) ?: 514, 'ready' => $ready, 'note' => $note,
        'queue' => (int) ($info['queue'] ?? 0), 'last' => (int) ($info['last'] ?? 0), 'dropped' => (int) ($info['dropped'] ?? 0)];
}

function syslog_portal_endpoint(): array
{
    $cfg = logs_syslog_config();
    return ['agent' => null, 'host' => syslog_portal_host(), 'port' => syslog_portal_port(), 'ready' => $cfg !== null,
        'note' => $cfg === null ? t('portal nie ma ustawionego rsysloga (Ustawienia → Ogólne)') : '', 'queue' => 0, 'last' => 0, 'dropped' => 0];
}

/** Agent, za którym stoi urządzenie, albo null, gdy portal widzi je wprost. */
function syslog_agent_for_device(int $deviceId, string $ip): ?string
{
    $saved = device_route_get($ip, 'network_devices:' . $deviceId);
    if ($saved && $saved['source'] === 'manual') {
        return $saved['agent'];
    }
    $stmt = db()->prepare('SELECT p.relay_agent_id FROM scan_targets t LEFT JOIN scan_probes p ON p.id = t.probe_id WHERE t.linked_type = "network_devices" AND t.linked_id = ? ORDER BY t.enabled DESC');
    $stmt->execute([$deviceId]);
    $agents = $stmt->fetchAll(PDO::FETCH_COLUMN);
    if ($agents) {
        return in_array(null, $agents, true) ? null : (string) $agents[0];
    }
    $nets = host_net_of_element(db(), 'network_devices', $deviceId);
    $behind = array_values(array_filter($nets, fn ($net) => str_starts_with($net, 'agent:')));
    return $behind && !in_array('', $nets, true) ? substr($behind[0], 6) : null;
}

/** Miejsce, na które to urządzenie ma wysyłać logi. */
function syslog_endpoint_for_device(array $device): array
{
    $ip = explode('/', trim((string) ($device['management_ip'] ?? '')))[0];
    $agentId = syslog_agent_for_device((int) $device['id'], $ip);
    $agent = $agentId !== null ? relay_agent_row($agentId) : null;
    return $agent ? syslog_agent_endpoint($agent, $ip) : syslog_portal_endpoint();
}

/** Polecenia włączające wysyłkę logów - do wklejenia w całości, także ponownie po zmianie adresu. Pusty tekst: nieznany producent. */
function syslog_device_commands(array $device, array $endpoint): string
{
    $host = $endpoint['host'] !== '' ? $endpoint['host'] : 'ADRES';
    $port = $endpoint['port'];
    $tag = 'siemdb-' . (int) $device['id'];
    $vendor = strtolower((string) $device['vendor']);
    if (str_contains($vendor, 'mikrotik')) {
        $out = ":if ([:len [/system logging action find name=siemdb]] = 0) do={ /system logging action add name=siemdb target=remote remote={$host} remote-port={$port} }"
            . " else={ /system logging action set [find name=siemdb] remote={$host} remote-port={$port} }\n"
            . "/system logging remove [find action=siemdb]\n";
        foreach (['system', 'critical,!system', 'error,!system,!critical', 'warning,!system', 'l2tp,info,!system', 'firewall,info'] as $topics) {
            $out .= "/system logging add action=siemdb topics={$topics} prefix={$tag}\n";
        }
        // Zapora loguje tylko reguły z log=yes; którą oznaczyć, wybiera administrator - dlatego to komentarz, a nie polecenie.
        $out .= '# ' . t('Skan portów: włącz logowanie w regule, która odrzuca ruch z internetu (numer pokaże /ip firewall filter print):') . "\n"
            . "# /ip firewall filter set NUMER log=yes log-prefix=siemdb-drop\n";
        return $out;
    }
    if (str_contains($vendor, 'cisco')) {
        return "configure terminal\nlogging origin-id string {$tag}\nlogging host {$host}" . ($port !== 514 ? " transport udp port {$port}" : '')
            . "\nlogging trap notifications\nlogin on-failure log\nlogin on-success log\narchive\n log config\n  logging enable\n  notify syslog contenttype plaintext\n  hidekeys\nend\nwrite memory\n";
    }
    if (str_contains($vendor, 'forti')) {
        return "config log syslogd setting\n    set status enable\n    set server \"{$host}\"\n    set mode udp\n    set port {$port}\nend\n";
    }
    return '';
}

/* ====================== Widok ====================== */

/** „wprost do portalu, 192.168.0.36:514” albo „przez agenta biuro, 10.0.0.5:514”. */
function syslog_endpoint_text(array $endpoint): string
{
    return ($endpoint['agent'] === null ? t('wprost do portalu') : t('przez agenta') . ' ' . $endpoint['agent'])
        . ', ' . ($endpoint['host'] !== '' ? $endpoint['host'] . ':' . $endpoint['port'] : t('adres nieustawiony'));
}

/** Część „Logi z urządzenia”: dokąd wysyłać i gotowe polecenia. */
function syslog_device_html(array $device, bool $open): string
{
    $endpoint = syslog_endpoint_for_device($device);
    $commands = syslog_device_commands($device, $endpoint);
    $siem = user_is_admin_role() ? ' <a href="index.php?page=siem#endpoints">' . te('Ustawienia → SIEM') . '</a>' : '';
    $html = '<p class="mb-2">' . te('Urządzenie ma wysyłać logi') . ': <strong>' . e(syslog_endpoint_text($endpoint)) . '</strong> (UDP)</p>';
    if ($endpoint['host'] === '') {
        $html .= '<p class="text-warning mb-2">' . ($endpoint['agent'] === null ? te('Portal nie zna swojego adresu w sieci. Administrator wpisuje go w ustawieniach.') : te('Portal nie zna adresu agenta w jego sieci. Administrator wpisuje go w ustawieniach.')) . $siem . '</p>';
    }
    if ($endpoint['note'] !== '') {
        $html .= '<p class="text-warning mb-2">' . e($endpoint['note']) . '</p>';
    }
    if ($commands === '') {
        return $html . '<p class="small text-muted mb-0">' . te('Portal nie zna producenta tego urządzenia, więc nie poda gotowych poleceń. Ustaw w nim serwer syslog na podany adres, a w nazwie lub znaczniku logów wpisz {tag}.', ['tag' => 'siemdb-' . (int) $device['id']]) . '</p>';
    }
    return $html . '<details' . ($open ? ' open' : '') . '><summary>' . te('Polecenia do wklejenia w terminalu urządzenia') . '</summary>'
        . '<pre class="code-box js-copy mt-2 mb-1" title="' . te('Kliknij, aby skopiować') . '">' . e($commands) . '</pre>'
        . '<p class="small text-muted mb-0">' . ($endpoint['agent'] === null
            ? te('Logi idą bez szyfrowania (UDP), więc wysyłaj je tylko siecią wewnętrzną albo przez VPN.')
            : te('Do agenta logi idą bez szyfrowania (UDP) w jego sieci, a dalej tunelem SSH do portalu.')) . '</p></details>';
}

/** Kolumna „Logi” w tabeli agentów relay. */
function relay_syslog_html(array $agent): string
{
    $endpoint = syslog_agent_endpoint($agent);
    $html = $endpoint['ready'] ? badge(t('odbiera'), 'success') . ' ' . e(($endpoint['host'] !== '' ? $endpoint['host'] : '?') . ':' . $endpoint['port']) : '<span class="text-muted">' . te('nie') . '</span>';
    if ($endpoint['note'] !== '' && relay_agent_is_ssh($agent)) {
        $html .= '<div class="text-muted">' . e($endpoint['note']) . '</div>';
    }
    return $html . ($endpoint['last'] ? '<div class="text-muted">' . te('ostatni') . ': ' . e(date('Y-m-d H:i', $endpoint['last'])) . '</div>' : '')
        . ($endpoint['queue'] > 100 ? '<div class="text-warning">' . te('czeka') . ': ' . $endpoint['queue'] . '</div>' : '')
        . ($endpoint['dropped'] ? '<div class="text-danger">' . te('utracone') . ': ' . $endpoint['dropped'] . '</div>' : '');
}

/** Adresy IPv4 komputera agenta (wszystkie interfejsy poza Dockerem), tak jak agent je zgłasza. Pierwszy to interfejs z bramą domyślną. */
function relay_addresses_html(array $agent): string
{
    $info = json_decode((string) ($agent['syslog_info'] ?? ''), true);
    if (!is_array($info)) {
        return '<span class="text-muted">' . te('jeszcze nie zgłosił') . '</span>';
    }
    if (($info['net'] ?? '') === 'bridge') {
        return '<span class="text-muted" title="' . te('Agent działa w sieci Dockera i nie widzi adresów swojego komputera') . '">' . te('niewidoczne (sieć Dockera)') . '</span>';
    }
    $addrs = array_values(array_filter(array_map('strval', (array) ($info['addrs'] ?? []))));
    if (!$addrs) {
        return '<span class="text-muted">' . te('brak') . '</span>';
    }
    $out = [];
    foreach ($addrs as $i => $addr) {
        $out[] = '<span class="text-nowrap">' . e($addr) . ($i === 0 && count($addrs) > 1 ? ' <i class="fas fa-route text-muted" title="' . te('interfejs z bramą domyślną') . '"></i>' : '') . '</span>';
    }
    return implode('<br>', $out);
}

/** Wszystkie miejsca odbioru logów: portal i agenty. */
function syslog_endpoints(): array
{
    $out = [syslog_portal_endpoint()];
    foreach (db()->query('SELECT * FROM relay_agents WHERE secret_enc IS NOT NULL ORDER BY agent_id')->fetchAll(PDO::FETCH_ASSOC) as $agent) {
        $out[] = syslog_agent_endpoint($agent) + ['manual' => (string) $agent['syslog_host']];
    }
    return $out;
}
