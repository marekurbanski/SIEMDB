<?php

/**
 * Konsola SSH/Telnet (diagTerm). Przeglądarka rozmawia tylko z portalem (public/term.php), a portal z usługą
 * sysmon_term (term/sysmon_term.py) przez sieć Dockera, z kluczem SYSMON_TERM_KEY.
 *
 * Zasady:
 *  - tylko użytkownicy z uprawnieniem manage_inventory, z tokenem CSRF przy każdej akcji,
 *  - tylko urządzenia z ewidencji skanów: port otwarty w skanie portalu (discovered_ports, seen_from = „portal SIEMDB”)
 *    albo cel skanu portalu z tym portem - połączenie bezpośrednie; port widziany przez agenta relay albo urządzenie
 *    z danymi dostępowymi tego agenta - połączenie przez agenta (relay_tunnel.php). Dowolnego adresu nie da się wpisać.
 *  - hasło wpisuje użytkownik w terminalu (prompt ssh/telnet); nic nie jest zapisywane, poza wpisem w dzienniku
 *    (kto, dokąd, kiedy - bez treści sesji).
 */

const TERM_PROTOCOLS = ['ssh' => 22, 'telnet' => 23];

function migrate_term(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS term_sessions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        term_id VARCHAR(64) NOT NULL,
        username VARCHAR(190) NOT NULL DEFAULT '',
        ip VARCHAR(45) NOT NULL,
        port INT NOT NULL,
        proto VARCHAR(8) NOT NULL,
        login VARCHAR(64) NOT NULL DEFAULT '',
        opened_at DATETIME NULL,
        closed_at DATETIME NULL,
        INDEX idx_term_sessions_term (term_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if (!$pdo->query("SHOW COLUMNS FROM term_sessions LIKE 'via_agent'")->fetch()) {
        $pdo->exec('ALTER TABLE term_sessions ADD COLUMN via_agent VARCHAR(64) NULL');
    }
}

function term_enabled(): bool
{
    return trim((string) getenv('SYSMON_TERM_KEY')) !== '';
}

function term_error_message(string $error, int $code = 0): string
{
    return [
        'too_many_sessions' => t('Za dużo otwartych sesji konsoli - zamknij którąś.'),
        'bad_request' => t('Nieprawidłowe dane połączenia.'),
        'bad_port' => t('Nieprawidłowy port.'),
        'term_disabled' => t('Konsola nie ma klucza SYSMON_TERM_KEY.'),
        'no_session' => t('Sesja konsoli wygasła.'),
        'agent_offline' => t('Agent nie jest teraz połączony z portalem - zobacz powód w „Agent relay”.'),
        'agent_timeout' => t('Agent nie odpowiedział na czas.'),
        'unknown_agent' => t('Tunel nie zna tego agenta - jest odcięty albo nie ma wpisanego adresu.'),
    ][$error] ?? t('Konsola zwróciła błąd') . ' (' . ($error !== '' ? $error : $code) . ').';
}

/** Wywołanie usługi sysmon_term. Rzuca wyjątek z czytelnym komunikatem, gdy usługi nie ma albo odmawia. */
function term_call(string $method, string $path, ?array $body = null, int $waitSeconds = 0, ?string $service = null): array
{
    $url = rtrim($service ?? (string) (getenv('SYSMON_TERM_URL') ?: 'http://sysmon_term:7681'), '/') . $path;
    $headers = ['X-Term-Key: ' . (string) getenv('SYSMON_TERM_KEY'), 'Accept: application/json'];
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_TIMEOUT => 8 + $waitSeconds,
    ]);
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    }
    curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($raw === false) {
        throw new RuntimeException($service === null
            ? t('Usługa konsoli (sysmon_term) nie odpowiada. Sprawdź kontener sysmon_term.')
            : t('Usługa tunelu (sysmon_tunnel) nie odpowiada. Uruchom ./run.sh i sprawdź kontener sysmon_tunnel.'));
    }
    $data = json_decode((string) $raw, true);
    if ($code >= 400 || !is_array($data)) {
        throw new RuntimeException(term_error_message((string) ($data['error'] ?? ''), $code));
    }
    return $data;
}

/**
 * Drogi konsoli do adresu: lista ['proto', 'port', 'agent' (null = wprost z portalu), 'reachable'].
 * Droga nieosiągalna (port widziany tylko z urządzenia albo przez starego agenta) zostaje na liście tylko wtedy,
 * gdy do tego portu nie ma żadnej innej - przycisk jest wtedy nieaktywny i mówi dlaczego.
 */
function term_console_options(string $ip, ?string $element = null): array
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return [];
    }
    $pdo = db();
    $agents = relay_term_agents();
    $options = [];
    $add = function (string $proto, int $port, ?string $agent, bool $reachable, ?array $jump = null) use (&$options, $ip, $element): void {
        // Drogi do innego urządzenia o takim samym adresie (w innej sieci) pomijamy.
        if (($jump !== null || host_net_allows($ip, $element, $agent)) && isset(TERM_PROTOCOLS[$proto]) && $port >= 1 && $port <= 65535) {
            $key = $proto . '|' . $port . '|' . ($reachable ? (string) $agent : '?') . '|' . ($jump['id'] ?? '');
            $options[$key] = ['proto' => $proto, 'port' => $port, 'agent' => $agent, 'reachable' => $reachable,
                'via' => $jump !== null ? (int) $jump['id'] : null, 'via_name' => $jump['name'] ?? null];
        }
    };
    // Hop: konsola przez urządzenie pośredniczące (Linux / Proxmox), z portalu albo przez agenta relay, który je skanuje.
    $jumps = term_hop_jumps();
    $viaJump = function (int $jumpId, string $proto, int $port) use ($add, $jumps, $agents): void {
        $jump = $jumps[$jumpId] ?? null;
        if ($jump) {
            $reachable = $jump['agent'] !== null ? in_array($jump['agent'], $agents, true) : empty($jump['probe_id']);
            $add($proto, $port, $jump['agent'], $reachable, $jump);
        }
    };
    $viaAgent = fn (string $agent, string $proto, int $port) => $add($proto, $port, $agent, in_array($agent, $agents, true));

    $stmt = $pdo->prepare('SELECT DISTINCT port, seen_from FROM discovered_ports WHERE ip_address = ? AND state = "open" AND protocol = "tcp" AND port IN (22, 23)');
    $stmt->execute([$ip]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $proto = (string) array_search((int) $row['port'], TERM_PROTOCOLS, true);
        $from = (string) $row['seen_from'];
        if (str_starts_with($from, 'agent ')) {
            $viaAgent(substr($from, 6), $proto, (int) $row['port']);
        } else {
            $add($proto, (int) $row['port'], null, $from === DISCOVERY_PORTAL_LABEL);
        }
    }
    $stmt = $pdo->prepare('SELECT t.connection_type, t.port, t.probe_id, p.relay_agent_id FROM scan_targets t LEFT JOIN scan_probes p ON p.id = t.probe_id
        WHERE t.host = ? AND t.enabled = 1 AND t.connection_type IN ("ssh", "telnet") AND t.via_target_id IS NULL');
    $stmt->execute([$ip]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if (!empty($row['relay_agent_id'])) {
            $viaAgent((string) $row['relay_agent_id'], (string) $row['connection_type'], (int) $row['port']);
        } else {
            $add((string) $row['connection_type'], (int) $row['port'], null, $row['probe_id'] === null);
        }
    }
    $stmt = $pdo->prepare('SELECT agent_id, port FROM relay_credentials WHERE ip = ? AND connection_type = "ssh"');
    $stmt->execute([$ip]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $viaAgent((string) $row['agent_id'], 'ssh', (int) $row['port']);
    }
    $stmt = $pdo->prepare('SELECT connection_type, port, via_target_id FROM scan_targets WHERE host = ? AND enabled = 1 AND connection_type IN ("ssh", "telnet") AND via_target_id IS NOT NULL');
    $stmt->execute([$ip]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $viaJump((int) $row['via_target_id'], (string) $row['connection_type'], (int) $row['port']);
    }
    // Hosty z sieci dodatkowych: port widziany z Linuksa („urządzenie NAZWA”) - konsola przez ten Linux.
    $stmt = $pdo->prepare('SELECT DISTINCT port, seen_from FROM discovered_ports WHERE ip_address = ? AND state = "open" AND protocol = "tcp" AND port IN (22, 23) AND seen_from LIKE "urządzenie %"');
    $stmt->execute([$ip]);
    $byName = array_column($jumps, 'id', 'name');
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $jumpId = $byName[substr((string) $row['seen_from'], strlen('urządzenie '))] ?? null;
        if ($jumpId !== null) {
            $viaJump((int) $jumpId, (string) array_search((int) $row['port'], TERM_PROTOCOLS, true), (int) $row['port']);
        }
    }

    $open = [];
    foreach ($options as $o) {
        if ($o['reachable']) {
            $open[$o['proto'] . $o['port']] = true;
        }
    }
    $options = array_values(array_filter($options, fn ($o) => $o['reachable'] || !isset($open[$o['proto'] . $o['port']])));
    // Najpierw połączenie wprost, potem przez agentów, na końcu przez urządzenia pośredniczące.
    usort($options, fn ($a, $b) => [$a['proto'], $a['port'], $a['via'] !== null, (string) $a['agent']] <=> [$b['proto'], $b['port'], $b['via'] !== null, (string) $b['agent']]);
    return $options;
}

/** Urządzenia, przez które może iść konsola (hop): [id => ['id', 'name', 'host', 'port', 'probe_id', 'agent' (relay albo null)]]. */
function term_hop_jumps(): array
{
    static $jumps = null;
    if ($jumps === null) {
        $jumps = [];
        $rows = db()->query("SELECT t.id, t.name, t.host, t.port, t.probe_id, p.relay_agent_id FROM scan_targets t LEFT JOIN scan_probes p ON p.id = t.probe_id
            WHERE t.device_type IN ('linux', 'proxmox') AND t.connection_type = 'ssh' AND t.via_target_id IS NULL ORDER BY t.id")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $r) {
            $jumps[(int) $r['id']] = ['id' => (int) $r['id'], 'name' => (string) ($r['name'] ?: $r['host']), 'host' => (string) $r['host'], 'port' => (int) $r['port'],
                'probe_id' => $r['probe_id'] !== null ? (int) $r['probe_id'] : null, 'agent' => $r['relay_agent_id'] !== null ? (string) $r['relay_agent_id'] : null];
        }
    }
    return $jumps;
}

/** Dane logowania urządzenia pośredniczącego dla usługi konsoli (hasło z portalu albo z danych agenta relay). */
function term_hop_payload(int $jumpId): ?array
{
    $jump = term_hop_jumps()[$jumpId] ?? null;
    $row = $jump ? scan_target_load($jumpId) : null;
    if (!$row) {
        return null;
    }
    $secret = '';
    if ($jump['agent'] !== null) {
        $pw = db()->prepare('SELECT password_enc FROM relay_credentials WHERE agent_id = ? AND ip = ? LIMIT 1');
        $pw->execute([$jump['agent'], $jump['host']]);
        $enc = $pw->fetchColumn();
        $secret = $enc ? scan_decrypt((string) $enc) : '';
    } elseif (empty($row['secret_on_probe'])) {
        $secret = scan_decrypt((string) $row['secret_enc']);
    }
    if ($secret === '') {
        return null;
    }
    return ['host' => $jump['host'], 'port' => $jump['port'], 'user' => (string) $row['username'], 'password' => $secret, 'name' => $jump['name']];
}

/** Agenci, przez których da się otworzyć konsolę: aktywni, z tunelem SSH, w trybie serwer z wpisanym adresem. */
function relay_term_agents(): array
{
    static $agents = null;
    return $agents ??= db()->query("SELECT agent_id FROM relay_agents WHERE active = 1 AND host_key IS NOT NULL AND tunnel_port IS NOT NULL
        AND (mode = 'uplink' OR (address IS NOT NULL AND address <> ''))")->fetchAll(PDO::FETCH_COLUMN);
}

/** Czy ta droga (wprost albo przez wskazanego agenta) jest dozwolona dla adresu i portu. */
function term_reachable(string $ip, string $proto, int $port, ?string $agent = null, ?string $element = null, ?int $via = null): bool
{
    foreach (term_console_options($ip, $element) as $o) {
        if ($o['reachable'] && $o['proto'] === $proto && $o['port'] === $port && $o['agent'] === $agent && $o['via'] === $via) {
            return true;
        }
    }
    return false;
}

function term_log_open(string $termId, string $ip, string $proto, int $port, string $login, ?string $agent = null, ?string $viaName = null): void
{
    $user = (string) (current_user()['name'] ?? '');
    db()->prepare('INSERT INTO term_sessions (term_id, username, ip, port, proto, login, via_agent, opened_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())')
        ->execute([$termId, mb_substr($user, 0, 190), $ip, $port, $proto, mb_substr($login, 0, 64), $agent]);
    log_event('relay', 'console', 'Konsola ' . $proto . ' ' . $ip . ':' . $port . ($viaName !== null ? ' przez urządzenie „' . $viaName . '”' : '') . ($agent !== null ? ' przez agenta „' . $agent . '”' : ''));
}

function term_log_close(string $termId): void
{
    db()->prepare('UPDATE term_sessions SET closed_at = NOW() WHERE term_id = ? AND closed_at IS NULL')->execute([$termId]);
}

/**
 * Ikony konsoli dla hosta (karta hosta / lista): osobny przycisk na każdą drogę (wprost, przez agenta).
 * $onlyAgent zawęża do jednego agenta (lista hostów agenta). $element („typ:id”) to urządzenie, którego trasę zapamiętujemy.
 */
function term_console_html(string $ip, string $csrf, string $handler = 'sysmonTermOpen', ?string $onlyAgent = null, ?string $element = null): string
{
    if (!user_has('manage_inventory')) {
        return '';
    }
    $options = term_console_options($ip, $element);
    if ($onlyAgent !== null) {
        $options = array_filter($options, fn ($o) => $o['agent'] === $onlyAgent);
    }
    if (!$options) {
        return '<span class="text-muted small">' . te('brak otwartego SSH ani Telnet') . '</span>';
    }
    if (!term_enabled()) {
        return '<span class="text-muted small">' . te('konsola wyłączona (brak SYSMON_TERM_KEY w .env)') . '</span>';
    }
    // Zapamiętana trasa na początku i wyróżniona; przy stałej (wybranej przez użytkownika) pozostałe się nie pokazują.
    $saved = $onlyAgent === null ? device_route_get($ip, $element) : null;
    $agents = array_values(array_unique(array_column(array_filter($options, fn ($o) => $o['reachable']), 'agent'), SORT_REGULAR));
    $select = $onlyAgent === null ? device_route_select_html($agents, $ip, $element, $csrf) : '';
    if ($saved) {
        $mine = array_filter($options, fn ($o) => $o['agent'] === $saved['agent']);
        $options = $saved['source'] === 'manual' ? $mine : array_merge($mine, array_filter($options, fn ($o) => $o['agent'] !== $saved['agent']));
        if (!$options) {
            return '<span class="small text-danger">' . tf('Wybrana trasa ({agent}) nie prowadzi teraz do SSH ani Telnetu tego urządzenia.', ['agent' => e(device_route_label($saved['agent']))]) . '</span>' . $select;
        }
    }
    $buttons = [];
    foreach ($options as $opt) {
        $proto = $opt['proto'];
        $agent = (string) $opt['agent'];
        $label = strtoupper($proto) . ' ' . $opt['port'] . ($opt['via'] !== null ? ' · ' . t('przez') . ' ' . $opt['via_name']
            : ($agent !== '' && $onlyAgent === null ? ' · ' . (relay_agent_names()[$agent] ?? $agent) : ''));
        $viaAttr = $opt['via'] !== null ? ' data-term-via="' . (int) $opt['via'] . '" data-term-via-name="' . e((string) $opt['via_name']) . '"' : '';
        if ($opt['reachable']) {
            $buttons[] = '<button type="button" class="btn btn-sm ' . ($saved && $saved['agent'] === $opt['agent'] ? 'btn-dark' : 'btn-outline-dark') . ' mr-1 mb-1" onclick="' . e($handler) . '(this)"'
                 . ' data-term-proto="' . e($proto) . '" data-term-ip="' . e($ip) . '" data-term-port="' . (int) $opt['port'] . '"'
                 . ' data-term-agent="' . e($agent) . '" data-term-element="' . e((string) $element) . '"' . $viaAttr
                 . ' data-term-csrf="' . e($csrf) . '" title="' . te('Otwórz konsolę w przeglądarce') . ($opt['via'] !== null ? ' - ' . te('połączenie przez urządzenie') . ' ' . e((string) $opt['via_name']) : '') . ($agent !== '' ? ' - ' . te('połączy się agent') . ' ' . e(relay_agent_label($agent)) : ' - ' . te('połączy się portal')) . '">'
                 . '<i class="fas fa-terminal mr-1"></i>' . e($label) . '</button>';
        } else {
            $buttons[] = '<button type="button" class="btn btn-sm btn-outline-secondary mr-1 mb-1" disabled'
                . ' title="' . e($opt['via'] !== null && $agent === '' ? t('Urządzenie pośredniczące skanuje sonda – konsola przez sondę nie działa') : ($agent !== '' ? t('Agent {agent} jest odcięty, nie ma adresu albo jest starego typu - pobierz jego nową paczkę', ['agent' => $agent]) : t('Port widać tylko z innego urządzenia - ani portal, ani agent relay nie łączy się z tym hostem'))) . '">'
                . '<i class="fas fa-terminal mr-1"></i>' . e($label) . '</button>';
        }
    }
    return implode('', $buttons) . $select;
}

/** Zakładka „Konsola” urządzenia sieciowego (zgodność wsteczna). */
function render_network_device_console(int $id): string
{
    return render_device_console('network_devices', $id);
}

/**
 * Adresy, pod którymi można szukać konsoli urządzenia: adres zarządzający / adres VM, adresy interfejsów VM,
 * adresy z portami 22/23 przypisanymi do urządzenia i hosty ze skanu powiązane z urządzeniem. Pierwszy jest główny.
 */
function device_console_ips(string $type, int $id): array
{
    $pdo = db();
    $raw = [];
    $own = ['network_devices' => 'management_ip', 'physical_servers' => 'management_ip', 'hypervisors' => 'management_ip', 'virtual_machines' => 'ip_address'][$type] ?? null;
    if ($own === null) {
        return [];
    }
    $stmt = $pdo->prepare("SELECT {$own} FROM {$type} WHERE id = ?");
    $stmt->execute([$id]);
    $raw[] = (string) $stmt->fetchColumn();
    if ($type === 'virtual_machines') {
        $stmt = $pdo->prepare('SELECT ip_address FROM virtual_machine_networks WHERE virtual_machine_id = ? AND ip_address IS NOT NULL');
        $stmt->execute([$id]);
        $raw = array_merge($raw, $stmt->fetchAll(PDO::FETCH_COLUMN));
    }
    $fk = ['network_devices' => 'network_device_id', 'physical_servers' => 'physical_server_id', 'hypervisors' => 'hypervisor_id', 'virtual_machines' => 'virtual_machine_id'][$type];
    $stmt = $pdo->prepare("SELECT DISTINCT ip_address FROM discovered_ports WHERE {$fk} = ? AND state = 'open' AND port IN (22, 23)");
    $stmt->execute([$id]);
    $raw = array_merge($raw, $stmt->fetchAll(PDO::FETCH_COLUMN));
    $stmt = $pdo->prepare('SELECT DISTINCT ip FROM discovered_hosts WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    $raw = array_merge($raw, $stmt->fetchAll(PDO::FETCH_COLUMN));
    $ips = [];
    foreach ($raw as $value) {
        foreach (preg_split('/[\s,;]+/', (string) $value) as $ip) {
            $ip = preg_replace('~/\d+$~', '', trim($ip));
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) && !str_starts_with($ip, '127.') && $ip !== '::1') {
                $ips[$ip] = true;
            }
        }
    }
    return array_keys($ips);
}

/** Zakładka „Konsola” urządzenia, serwera, hypervisora albo maszyny wirtualnej: przyciski połączeń dla każdego adresu z SSH/Telnetem. */
function render_device_console(string $type, int $id): string
{
    if (!user_has('manage_inventory')) {
        return '';
    }
    $ips = device_console_ips($type, $id);
    $head = '<div class="card"><div class="card-header font-weight-bold"><i class="fas fa-terminal mr-1"></i>' . te('Konsola urządzenia') . '</div><div class="card-body sysmon-term-inline">';
    if (!$ips) {
        $text = $type === 'virtual_machines' ? te('Maszyna nie ma znanego adresu IP - konsola nie wie, dokąd się połączyć.') : te('Brak adresu zarządzającego (management_ip) - konsola nie wie, dokąd się połączyć.');
        return '<div class="p-3 text-muted">' . $text . '</div>';
    }
    layout_add_style('assets/vendor/xterm/xterm.css');
    layout_add_script('assets/vendor/xterm/xterm.js');
    layout_add_script('assets/term.js?v=20261221-hop');
    $element = $type . ':' . $id;
    $csrf = sysmon_csrf();
    $rows = [];
    foreach ($ips as $ip) {
        if (term_console_options($ip, $element)) {
            $rows[] = '<div class="mb-1"><code class="mr-2">' . e($ip) . '</code>' . term_console_html($ip, $csrf, 'sysmonTermInline', null, $element) . '</div>';
        }
    }
    if (!$rows) {
        // Żaden adres nie ma SSH ani Telnetu: pokazujemy główny adres z wyjaśnieniem.
        $rows[] = '<div class="mb-1"><code class="mr-2">' . e($ips[0]) . '</code>' . term_console_html($ips[0], $csrf, 'sysmonTermInline', null, $element) . '</div>';
    }
    // Terminal rysuje się w tym samym miejscu (pod przyciskami); sesja żyje, dopóki strona jest otwarta.
    return $head . '<p class="small text-muted mb-2">' . te('Połączy się portal albo agent relay, który widzi to urządzenie - zależnie od przycisku. Hasło wpisujesz w terminalu.') . '</p>'
         . implode('', $rows) . '</div></div>';
}
