<?php

/**
 * RCE - skrypty uruchamiane na urządzeniach z ewidencji (i hostach z wykrywania).
 *
 *  - skrypt: nazwa, opis, rodzaj urządzenia (cisco, linux, mikrotik...), opcjonalny wzorzec wersji
 *    (np. "7.*" albo "15.2(*"; puste = każda wersja), połączenie (ssh, telnet, api) i treść,
 *  - zlecenie (rce_runs): kopia skryptu, element, droga wykonania i wynik - historia przy skrypcie i przy urządzeniu,
 *  - droga bezpośrednia: portal łączy się sam (cel skanu bez sondy, dane z celu) - wykonuje cli/rce-worker.php w tle,
 *  - droga przez agenta: element za agentem relay (dane z relay_credentials) - agent pobiera zlecenie
 *    (GET /v1/relay/jobs), wykonuje cli/relay_rce.php i odsyła wynik jako rekord „rce_result”.
 *
 * Dopasowanie: rodzaj musi się zgadzać; wersja - tylko gdy skrypt ją podaje (wzorzec glob).
 */

const RCE_KINDS = [
    'linux' => 'Linux', 'esxi' => 'ESXi', 'proxmox' => 'Proxmox', 'windows' => 'Windows',
    'cisco' => 'Cisco IOS', 'mikrotik' => 'MikroTik', 'fortigate' => 'FortiGate',
];
const RCE_CONNECTIONS = ['ssh' => 'SSH', 'telnet' => 'Telnet', 'api' => 'API (HTTPS)'];
const RCE_OUTPUT_LIMIT = 200000;
const RCE_ELEMENT_TYPES = ['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines', 'discovered_hosts'];

function migrate_rce(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS rce_scripts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        description VARCHAR(500) NULL,
        device_kind VARCHAR(40) NOT NULL,
        version_pattern VARCHAR(120) NULL,
        connection VARCHAR(10) NOT NULL DEFAULT 'ssh',
        body MEDIUMTEXT NOT NULL,
        enabled TINYINT(1) NOT NULL DEFAULT 1,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NULL,
        updated_by VARCHAR(190) NULL,
        updated_at DATETIME NULL,
        INDEX idx_rce_scripts_kind (device_kind)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS rce_runs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        script_id INT NULL,
        script_name VARCHAR(190) NOT NULL,
        script_body MEDIUMTEXT NOT NULL,
        script_connection VARCHAR(10) NOT NULL,
        device_kind VARCHAR(40) NOT NULL,
        element_type VARCHAR(40) NOT NULL,
        element_id INT NOT NULL,
        element_name VARCHAR(190) NULL,
        ip VARCHAR(45) NULL,
        device_version VARCHAR(120) NULL,
        route VARCHAR(10) NOT NULL,
        via_agent VARCHAR(64) NULL,
        target_id INT NULL,
        port INT NULL,
        status VARCHAR(12) NOT NULL DEFAULT 'queued',
        message VARCHAR(500) NULL,
        output MEDIUMTEXT NULL,
        requested_by VARCHAR(190) NULL,
        requested_at DATETIME NULL,
        sent_at DATETIME NULL,
        started_at DATETIME NULL,
        finished_at DATETIME NULL,
        batch VARCHAR(40) NULL,
        INDEX idx_rce_runs_status (status, route),
        INDEX idx_rce_runs_element (element_type, element_id),
        INDEX idx_rce_runs_script (script_id),
        INDEX idx_rce_runs_agent (via_agent, status)
    ) {$charset}");
    // Zestawy danych logowania (RCE → Credentials): wybrane przy uruchomieniu zastępują dane przypisane do urządzenia.
    $pdo->exec("CREATE TABLE IF NOT EXISTS rce_credentials (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        description VARCHAR(500) NULL,
        username VARCHAR(190) NOT NULL,
        secret_enc TEXT NULL,
        port INT NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NULL,
        updated_by VARCHAR(190) NULL,
        updated_at DATETIME NULL
    ) {$charset}");
    if (!$pdo->query("SHOW COLUMNS FROM rce_runs LIKE 'credential_id'")->fetch()) {
        try { $pdo->exec('ALTER TABLE rce_runs ADD COLUMN credential_id INT NULL'); }
        catch (PDOException $e) { if ((int) ($e->errorInfo[1] ?? 0) !== 1060) { throw $e; } }
    }
}

/* ====================== Zestawy danych logowania ====================== */

const RCE_DEFAULT_PORTS = ['ssh' => 22, 'telnet' => 23, 'api' => 443];
const RCE_AGENT_CREDENTIALS_VERSION = '2.1.7';   // agent relay od tej wersji przyjmuje dane logowania w zleceniu

function rce_credentials(): array
{
    return db()->query('SELECT c.*, (SELECT COUNT(*) FROM rce_runs r WHERE r.credential_id = c.id) AS runs FROM rce_credentials c ORDER BY c.name, c.id')->fetchAll(PDO::FETCH_ASSOC);
}

function rce_credential(int $id): ?array
{
    if ($id <= 0) {
        return null;
    }
    $stmt = db()->prepare('SELECT * FROM rce_credentials WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Cel połączenia z nadpisanymi danymi logowania (login, hasło, port, jeśli zestaw go podaje). */
function rce_apply_credential(array $target, ?string &$secret, array $cred): array
{
    $target['username'] = (string) $cred['username'];
    $secret = scan_decrypt($cred['secret_enc'] ?? null);
    if ((int) ($cred['port'] ?? 0) > 0) {
        $target['port'] = (int) $cred['port'];
    }
    return $target;
}

/* ====================== Rodzaj, wersja, adres elementu ====================== */

/** Wiersz elementu z kolumnami potrzebnymi do RCE (adres, wersja, nazwa). Null, gdy element nie istnieje. */
function rce_element_row(string $type, int $id): ?array
{
    $sql = match ($type) {
        'network_devices' => 'SELECT id, name, management_ip AS ip, vendor, type AS kind_hint, os_name, os_version, firmware_version, model, serial_number AS serial FROM network_devices WHERE id = ?',
        'physical_servers' => 'SELECT id, hostname AS name, management_ip AS ip, vendor, os_name, os_version, firmware_version, model, serial_number AS serial FROM physical_servers WHERE id = ?',
        'hypervisors' => 'SELECT id, name, management_ip AS ip, type AS kind_hint, version AS os_version FROM hypervisors WHERE id = ?',
        'virtual_machines' => 'SELECT id, name, ip_address AS ip, os_type AS kind_hint, os_name, os_version FROM virtual_machines WHERE id = ?',
        'discovered_hosts' => 'SELECT id, COALESCE(NULLIF(hostname, ""), ip) AS name, ip, NULL AS kind_hint, os_guess AS os_name, NULL AS os_version FROM discovered_hosts WHERE id = ?',
        default => null,
    };
    if ($sql === null) {
        return null;
    }
    $stmt = db()->prepare($sql);
    $stmt->execute([$id]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Rodzaj urządzenia: z celu skanu albo danych dostępowych agenta, a dopiero potem z producenta / systemu. */
function rce_kind(string $type, array $row): string
{
    $pdo = db();
    $ip = (string) ($row['ip'] ?? '');
    $stmt = $pdo->prepare('SELECT device_type FROM scan_targets WHERE linked_type = ? AND linked_id = ? AND device_type <> "" ORDER BY id DESC LIMIT 1');
    $stmt->execute([$type, (int) $row['id']]);
    if ($kind = (string) $stmt->fetchColumn()) {
        return $kind;
    }
    if ($ip !== '') {
        $stmt = $pdo->prepare('SELECT device_type FROM scan_targets WHERE host = ? AND device_type <> "" ORDER BY probe_id IS NULL DESC, id DESC LIMIT 1');
        $stmt->execute([$ip]);
        if ($kind = (string) $stmt->fetchColumn()) {
            return $kind;
        }
        $stmt = $pdo->prepare('SELECT device_type FROM relay_credentials WHERE ip = ? ORDER BY updated_at DESC LIMIT 1');
        $stmt->execute([$ip]);
        if ($kind = (string) $stmt->fetchColumn()) {
            return $kind;
        }
    }
    $hint = strtolower((string) ($row['kind_hint'] ?? ''));
    $os = strtolower((string) ($row['os_name'] ?? '') . ' ' . (string) ($row['os_guess'] ?? ''));
    $vendor = strtolower((string) ($row['vendor'] ?? ''));
    if (in_array($hint, ['esxi', 'proxmox'], true)) {
        return $hint;
    }
    if (str_contains($vendor, 'mikrotik')) {
        return 'mikrotik';
    }
    if (str_contains($vendor, 'cisco')) {
        return 'cisco';
    }
    if (str_contains($vendor, 'forti')) {
        return 'fortigate';
    }
    if (str_contains($os, 'windows')) {
        return 'windows';
    }
    if (str_contains($os, 'linux') || str_contains($os, 'debian') || str_contains($os, 'ubuntu') || str_contains($os, 'centos') || str_contains($os, 'rhel')) {
        return 'linux';
    }
    return '';
}

/** Wersja, do której dopasowuje się wzorzec: firmware sprzętu sieciowego, a dla reszty system. */
function rce_version(string $type, array $row): string
{
    if ($type === 'network_devices' && trim((string) ($row['firmware_version'] ?? '')) !== '') {
        return trim((string) $row['firmware_version']);
    }
    return trim((string) ($row['os_version'] ?? ''));
}

/** Dopasowanie wersji: pusty wzorzec = każda wersja; inaczej glob (7.*), bez rozróżniania wielkości liter. */
function rce_version_matches(?string $pattern, string $version): bool
{
    $pattern = trim((string) $pattern);
    if ($pattern === '') {
        return true;
    }
    return $version !== '' && fnmatch($pattern, $version, FNM_CASEFOLD);
}

/**
 * Droga do urządzenia dla skryptu: wprost (cel skanu portalu) albo przez agenta, który ma do niego dane dostępowe.
 * Wybór zapamiętany jest wspólny z konsolą (device_routes.php). Zwraca drogę albo tekst z powodem, dlaczego jej nie ma.
 */
function rce_route(string $ip, string $connection, ?string $element = null): array|string
{
    $pdo = db();
    $options = [];
    $stmt = $pdo->prepare('SELECT id, port FROM scan_targets WHERE host = ? AND probe_id IS NULL AND enabled = 1 AND connection_type = ? ORDER BY id LIMIT 1');
    $stmt->execute([$ip, $connection]);
    $target = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$target && $element !== null) {
        $target = rce_linked_target($element, $connection);
    }
    if ($target) {
        $options[] = ['route' => 'direct', 'target_id' => (int) $target['id'], 'port' => (int) $target['port'], 'via_agent' => null, 'agent' => null];
    }
    $stmt = $pdo->prepare('SELECT c.agent_id, c.port FROM relay_credentials c JOIN relay_agents a ON a.agent_id = c.agent_id AND a.active = 1
        WHERE c.ip = ? AND c.connection_type = ? ORDER BY c.updated_at DESC');
    $stmt->execute([$ip, $connection]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $cred) {
        $options[] = ['route' => 'agent', 'target_id' => null, 'port' => (int) $cred['port'], 'via_agent' => (string) $cred['agent_id'], 'agent' => (string) $cred['agent_id']];
    }
    // Bez dróg do innego urządzenia o takim samym adresie w innej sieci.
    $options = array_values(array_filter($options, fn ($o) => host_net_allows($ip, $element, $o['agent'])));
    return device_route_pick($options, $ip, $element);
}

/**
 * Cel skanu tego samego urządzenia pod innym adresem (np. serwer skanowany po adresie publicznym, a w bazie z adresem
 * wewnętrznym maszyny): cel powiązany z elementem przy skanie albo przez hosta agenta. Element w postaci "typ:id".
 */
function rce_linked_target(string $element, string $connection): ?array
{
    [$type, $id] = array_pad(explode(':', $element, 2), 2, '0');
    $id = (int) $id;
    if ($id <= 0) {
        return null;
    }
    $pdo = db();
    $stmt = $pdo->prepare('SELECT id, port FROM scan_targets WHERE linked_type = ? AND linked_id = ? AND probe_id IS NULL AND enabled = 1 AND connection_type = ? ORDER BY id LIMIT 1');
    $stmt->execute([$type, $id, $connection]);
    if ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
        return $row;
    }
    $column = ['virtual_machines' => 'virtual_machine_id', 'physical_servers' => 'physical_server_id'][$type] ?? null;
    if (!$column) {
        return null;
    }
    $stmt = $pdo->prepare("SELECT t.id, t.port FROM agent_hosts a JOIN scan_targets t ON t.id = a.scan_target_id
        WHERE a.{$column} = ? AND t.probe_id IS NULL AND t.enabled = 1 AND t.connection_type = ? ORDER BY t.id LIMIT 1");
    $stmt->execute([$id, $connection]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/**
 * Droga z wybranym zestawem danych logowania: zwykła droga urządzenia (cel skanu albo agent), a gdy jej nie ma -
 * połączenie wprost z portalu. Agent relay musi znać dane logowania w zleceniu (wersja RCE_AGENT_CREDENTIALS_VERSION).
 */
function rce_route_with_credential(string $ip, string $connection, ?string $element, ?array $cred): array|string
{
    $route = rce_route($ip, $connection, $element);
    if (!$cred) {
        return $route;
    }
    if (is_string($route)) {
        $route = ['route' => 'direct', 'target_id' => null, 'port' => RCE_DEFAULT_PORTS[$connection] ?? 22, 'via_agent' => null, 'agent' => null];
    }
    if ($route['route'] === 'agent') {
        $version = (string) (relay_agent_row((string) $route['via_agent'])['version'] ?? '');
        if ($version === '' || version_compare($version, RCE_AGENT_CREDENTIALS_VERSION, '<')) {
            return t('agent „{agent}” ma wersję {version} – własne dane logowania przyjmuje od {need}', ['agent' => $route['via_agent'], 'version' => $version ?: '?', 'need' => RCE_AGENT_CREDENTIALS_VERSION]);
        }
    }
    if ((int) ($cred['port'] ?? 0) > 0) {
        $route['port'] = (int) $cred['port'];
    }
    return $route;
}

/* ====================== Kolejkowanie ====================== */

/**
 * Ustawia w kolejce skrypty na wybranych elementach. Zwraca liczby i powody pominięć (do komunikatu dla użytkownika).
 * $elements: lista [type, id]. Niepasujące (rodzaj, wersja, brak drogi) są pomijane z powodem.
 */
function rce_queue(array $scriptIds, array $elements, string $user, int $credentialId = 0, array $flowVars = []): array
{
    $pdo = db();
    $cred = rce_credential($credentialId);
    if ($credentialId > 0 && !$cred) {
        throw new RuntimeException(t('Wybrany zestaw danych logowania nie istnieje.'));
    }
    $batch = bin2hex(random_bytes(8));
    $summary = ['queued' => 0, 'skipped' => [], 'queued_by_route' => ['direct' => 0, 'agent' => 0]];
    $scripts = [];
    foreach ($scriptIds as $sid) {
        $stmt = $pdo->prepare('SELECT * FROM rce_scripts WHERE id = ? AND enabled = 1');
        $stmt->execute([(int) $sid]);
        if ($script = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $scripts[] = $script;
        }
    }
    if (!$scripts) {
        throw new RuntimeException(t('Nie wybrano żadnego włączonego skryptu.'));
    }
    $insert = $pdo->prepare('INSERT INTO rce_runs (script_id, script_name, script_body, script_connection, device_kind, element_type, element_id, element_name, ip, device_version, route, via_agent, target_id, port, variables_row_id, credential_id, status, requested_by, requested_at, batch)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "queued", ?, NOW(), ?)');
    // Duplikat = ten sam skrypt z tą samą treścią po podstawieniu zmiennych. Inne zmienne z automatyzacji (np. inny adres do zablokowania) to osobne zlecenie.
    $dupe = $pdo->prepare('SELECT 1 FROM rce_runs WHERE script_id = ? AND element_type = ? AND element_id = ? AND script_body = ? AND status IN ("queued", "sent", "running") LIMIT 1');
    foreach ($elements as [$type, $id]) {
        $type = (string) $type;
        $id = (int) $id;
        $row = in_array($type, RCE_ELEMENT_TYPES, true) ? rce_element_row($type, $id) : null;
        $label = $type . '#' . $id;
        if (!$row) {
            $summary['skipped'][] = [$label, t('element nie istnieje')];
            continue;
        }
        $label = (string) ($row['name'] ?: $label);
        $ip = trim((string) ($row['ip'] ?? ''));
        if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            $summary['skipped'][] = [$label, t('brak adresu IP do połączenia')];
            continue;
        }
        $kind = rce_kind($type, $row);
        $version = rce_version($type, $row);
        foreach ($scripts as $script) {
            if ($kind === '' || $kind !== $script['device_kind']) {
                $summary['skipped'][] = [$label, t('inny rodzaj urządzenia ({kind}, skrypt', ['kind' => ($kind ?: t('nieznany'))]) . ': ' . $script['device_kind'] . ')'];
                continue;
            }
            if (!rce_version_matches($script['version_pattern'], $version)) {
                $summary['skipped'][] = [$label, t('wersja „{version}” nie pasuje do „{version_pattern}”', ['version' => ($version ?: t('nieznana')), 'version_pattern' => $script['version_pattern']])];
                continue;
            }
            $route = rce_route_with_credential($ip, (string) $script['connection'], $type . ':' . $id, $cred);
            if (is_string($route)) {
                $summary['skipped'][] = [$label, RCE_CONNECTIONS[$script['connection']] . ': ' . $route];
                continue;
            }
            $vars = rce_var_resolve($script, rce_var_device_fields($ip, (string) ($row['serial'] ?? ''), (string) ($row['model'] ?? ''), $version));
            if (isset($vars['reason'])) {
                $summary['skipped'][] = [$label, $vars['reason']];
                continue;
            }
            // Zmienne z automatyzacji: [FLOW:nazwa] w treści skryptu (wartości sprawdzone wzorcem w bloku automatyzacji).
            $body = (string) $script['body'];
            if (preg_match_all('/\[FLOW:([A-Za-z0-9_]{1,40})\]/', $body, $fm)) {
                $missing = array_values(array_diff(array_unique($fm[1]), array_keys($flowVars)));
                if ($missing) {
                    $summary['skipped'][] = [$label, t('skrypt wymaga zmiennych z automatyzacji: {names}', ['names' => implode(', ', $missing)])];
                    continue;
                }
                $body = preg_replace_callback('/\[FLOW:([A-Za-z0-9_]{1,40})\]/', fn ($x) => (string) $flowVars[$x[1]], $body);
            }
            $dupe->execute([(int) $script['id'], $type, $id, $body]);
            if ($dupe->fetchColumn()) {
                $summary['skipped'][] = [$label, t('ten skrypt już czeka w kolejce albo działa')];
                continue;
            }
            $insert->execute([(int) $script['id'], $script['name'], $body, $script['connection'], $kind, $type, $id, $label, $ip, $version ?: null,
                $route['route'], $route['via_agent'], $route['target_id'], $route['port'], $vars['row'], $cred ? (int) $cred['id'] : null, $user, $batch]);
            $summary['queued']++;
            $summary['queued_by_route'][$route['route']]++;
        }
    }
    return $summary;
}

/* ====================== Wykonanie ====================== */

/**
 * Wykonuje treść skryptu na urządzeniu przez kontekst skanu (ssh/telnet/api - te same funkcje co skany).
 * Zwraca ['status' => ok|error, 'output' => ..., 'message' => ...]. Hasło nie trafia do wyniku.
 */
function rce_execute(array &$ctx, string $connection, string $kind, string $body): array
{
    $lines = [];
    foreach (preg_split('/\r?\n/', $body) as $line) {
        $trim = trim($line);
        if ($trim !== '' && !str_starts_with($trim, '#')) {
            $lines[] = $trim;
        }
    }
    if (!$lines) {
        return ['status' => 'error', 'output' => '', 'message' => 'Skrypt nie zawiera poleceń.'];
    }
    $out = '';
    if ($connection === 'api') {
        $t = $ctx['target'];
        foreach ($lines as $line) {
            if (!preg_match('~^(GET|POST|PUT|PATCH|DELETE)\s+(/\S*)(?:\s+(\{.*\}))?$~i', $line, $m)) {
                return ['status' => 'error', 'output' => $out, 'message' => 'Linia API musi mieć postać: METODA /ścieżka [json]. Błędna: ' . $line];
            }
            $method = strtoupper($m[1]);
            $res = scan_http($ctx, $method, $m[2], ['Content-Type: application/json', 'Accept: application/json'], $m[3] ?? null,
                ['userpwd' => (string) $t['username'] . ':' . (string) $ctx['secret'], 'allow_fail' => true, 'timeout' => 60, 'scheme' => 'https']);
            $out .= '> ' . $method . ' ' . $m[2] . "\nHTTP " . $res['status'] . "\n" . $res['body'] . "\n";
            if ($res['status'] < 200 || $res['status'] >= 300) {
                return ['status' => 'error', 'output' => $out, 'message' => 'HTTP ' . $res['status'] . ' przy ' . $method . ' ' . $m[2]];
            }
        }
        return ['status' => 'ok', 'output' => $out, 'message' => ''];
    }
    if ($connection === 'ssh' && in_array($kind, ['linux', 'esxi', 'proxmox'], true)) {
        // Systemy z powłoką: cały skrypt naraz na stdin (zmienne i pętle działają jak w pliku).
        $res = scan_ssh_exec($ctx, 'sh -s', $body . "\n", 300);
        $out = (string) $res['stdout'] . (string) $res['stderr'];
        return $res['code'] === 0
            ? ['status' => 'ok', 'output' => $out, 'message' => '']
            : ['status' => 'error', 'output' => $out, 'message' => 'Kod wyjścia ' . $res['code']];
    }
    // Urządzenia sieciowe (CLI): polecenia po kolei, zatrzymanie na pierwszym błędzie.
    foreach ($lines as $line) {
        $res = scan_ssh_exec($ctx, $line, null, 120);
        $out .= '$ ' . $line . "\n" . (string) $res['stdout'] . (string) $res['stderr'];
        if ((int) $res['code'] !== 0) {
            return ['status' => 'error', 'output' => $out, 'message' => 'Polecenie zwróciło kod ' . $res['code'] . ': ' . $line];
        }
    }
    return ['status' => 'ok', 'output' => $out, 'message' => ''];
}

function rce_clip(string $text): string
{
    return mb_strlen($text) > RCE_OUTPUT_LIMIT ? mb_substr($text, 0, RCE_OUTPUT_LIMIT) . "\n... (obcięto)" : $text;
}

function rce_finish(int $runId, string $status, string $output, string $message): void
{
    db()->prepare('UPDATE rce_runs SET status = ?, output = ?, message = ?, finished_at = NOW() WHERE id = ?')
        ->execute([$status, rce_clip($output), mb_substr($message, 0, 500), $runId]);
    log_event('rce', 'finish', 'Wykonanie RCE #' . $runId . ': ' . $status . ' – ' . mb_substr($message, 0, 300), $status === 'error' ? 'error' : 'info', ['run_id' => $runId]);
    rce_emit_finished($runId, $output);
}

/** Zdarzenie "koniec skryptu RCE" dla Automatyzacji. */
function rce_emit_finished(int $runId, string $output): void
{
    $stmt = db()->prepare('SELECT id, script_id, script_name, element_type, element_id, element_name, ip, status, message, requested_by, finished_at FROM rce_runs WHERE id = ?');
    $stmt->execute([$runId]);
    if ($run = $stmt->fetch(PDO::FETCH_ASSOC)) {
        automation_emit('rce.finished', $run + ['output' => rce_clip($output)]);
    }
}

/** Wykonuje zlecenie drogą bezpośrednią (portal łączy się sam). Używa celu skanu, z którego wzięto drogę. */
function rce_run_direct(array $run): void
{
    $pdo = db();
    $pdo->prepare('UPDATE rce_runs SET status = "running", started_at = NOW() WHERE id = ?')->execute([(int) $run['id']]);
    $cred = !empty($run['credential_id']) ? rce_credential((int) $run['credential_id']) : null;
    if (!empty($run['credential_id']) && !$cred) {
        rce_finish((int) $run['id'], 'error', '', 'Zestaw danych logowania wybrany przy zleceniu został usunięty.');
        return;
    }
    $target = null;
    if (!empty($run['target_id'])) {
        $stmt = $pdo->prepare('SELECT * FROM scan_targets WHERE id = ?');
        $stmt->execute([(int) $run['target_id']]);
        $target = $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
    }
    if (!$target && !$cred) {
        rce_finish((int) $run['id'], 'error', '', 'Cel skanu, z którego wzięto dane dostępowe, został usunięty.');
        return;
    }
    // Bez celu skanu (tylko zestaw danych logowania): połączenie wprost z portalu na adres elementu.
    $target ??= ['id' => 0, 'host' => (string) $run['ip'], 'port' => (int) $run['port'], 'connection_type' => (string) $run['script_connection'],
        'device_type' => (string) $run['device_kind'], 'username' => '', 'verify_tls' => 0, 'via_target_id' => null];
    $secret = scan_decrypt($target['secret_enc'] ?? null);
    if ($cred) {
        $target = rce_apply_credential($target, $secret, $cred);
    }
    $ctx = ['target' => $target, 'secret' => $secret, 'log' => [], 'warnings' => []];
    try {
        $rowId = (int) ($run['variables_row_id'] ?? 0) ?: null;
        $body = rce_var_render((string) $run['script_body'], $rowId);
        $res = rce_execute($ctx, (string) $run['script_connection'], (string) $run['device_kind'], $body);
        $res['output'] = rce_var_mask_output($res['output'], $rowId);
        rce_finish((int) $run['id'], $res['status'], $res['output'], $res['message']);
    } catch (Throwable $e) {
        rce_finish((int) $run['id'], 'error', '', 'Wyjątek: ' . $e->getMessage());
    }
}

/* ====================== Historia ====================== */

/** Zlecenia dla elementu (historia na karcie urządzenia). */
function rce_history_for(string $type, int $id, int $limit = 100): array
{
    $stmt = db()->prepare('SELECT * FROM rce_runs WHERE element_type = ? AND element_id = ? ORDER BY id DESC LIMIT ' . (int) $limit);
    $stmt->execute([$type, $id]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

function rce_status_badge(string $status): string
{
    return match ($status) {
        'ok' => '<span class="badge badge-success">ok</span>',
        'error' => '<span class="badge badge-danger">' . te('błąd') . '</span>',
        'running' => '<span class="badge badge-info">' . te('w toku') . '</span>',
        'sent' => '<span class="badge badge-info">' . te('wysłane do agenta') . '</span>',
        default => '<span class="badge badge-secondary">' . te('w kolejce') . '</span>',
    };
}

function rce_route_label(array $run): string
{
    return $run['route'] === 'agent' ? t('przez agenta „{via_agent}”', ['via_agent' => e((string) $run['via_agent'])]) : t('bezpośrednio z portalu');
}

/* ====================== Wyniki z agentów ====================== */

/** Zlecenia dla agentów czekające na wynik (queued). Agent dostaje całą listę i wybiera swoje. */
function rce_jobs_for_agents(string $agentId = ''): array
{
    $pdo = db();
    // Bez oznaczania „wysłane”: pośredni agent pobiera listę także dla swoich potomków, więc zlecenie zostaje
    // w kolejce, aż wróci wynik. Agent sam pamięta, które zlecenia już wykonał.
    $sql = 'SELECT id, via_agent, ip, port, script_connection, device_kind, script_body, variables_row_id, credential_id FROM rce_runs
        WHERE route = "agent" AND status = "queued"' . ($agentId !== '' ? ' AND via_agent = ?' : '') . ' ORDER BY id LIMIT 200';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($agentId !== '' ? [$agentId] : []);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $jobs = [];
    foreach ($rows as $r) {
        try {
            // Zmienne podstawiane dopiero tu (nie w bazie zleceń). Brak wartości = zlecenie od razu błędne.
            $body = rce_var_render((string) $r['script_body'], (int) ($r['variables_row_id'] ?? 0) ?: null);
        } catch (RuntimeException $e) {
            $pdo->prepare('UPDATE rce_runs SET status = "error", message = ?, finished_at = NOW() WHERE id = ?')
                ->execute([mb_substr($e->getMessage(), 0, 500), (int) $r['id']]);
            continue;
        }
        $job = [
            'id' => (int) $r['id'],
            'agent' => (string) $r['via_agent'],
            'ip' => (string) $r['ip'],
            'port' => (int) $r['port'],
            'connection' => (string) $r['script_connection'],
            'device_kind' => (string) $r['device_kind'],
            'body' => $body,
        ];
        if (!empty($r['credential_id'])) {
            // Zestaw danych logowania: hasło zaszyfrowane kluczem agenta, który wykona zlecenie.
            $cred = rce_credential((int) $r['credential_id']);
            $agentSecret = relay_agent_secret(relay_agent_row((string) $r['via_agent']));
            if (!$cred || $agentSecret === null) {
                $pdo->prepare('UPDATE rce_runs SET status = "error", message = ?, finished_at = NOW() WHERE id = ?')
                    ->execute([$cred ? 'Brak klucza agenta do zaszyfrowania hasła.' : 'Zestaw danych logowania wybrany przy zleceniu został usunięty.', (int) $r['id']]);
                continue;
            }
            $plain = scan_decrypt($cred['secret_enc'] ?? null);
            $job['username'] = (string) $cred['username'];
            $job['password_enc'] = $plain === '' ? '' : relay_pack_secret($plain, $agentSecret);
        }
        $jobs[] = $job;
    }
    return $jobs;
}

/** Wynik zlecenia odesłany przez agenta. Przyjmujemy tylko wynik zlecenia tego agenta. */
function rce_store_agent_result(string $origin, array $record): void
{
    $runId = (int) ($record['run_id'] ?? 0);
    $status = ($record['status'] ?? '') === 'ok' ? 'ok' : 'error';
    $stmt = db()->prepare('UPDATE rce_runs SET status = ?, output = ?, message = ?, finished_at = NOW() WHERE id = ? AND route = "agent" AND via_agent = ?');
    $vr = db()->prepare('SELECT variables_row_id FROM rce_runs WHERE id = ? AND via_agent = ?');
    $vr->execute([$runId, $origin]);
    $rowId = (int) ($vr->fetchColumn() ?: 0) ?: null;
    $output = rce_var_mask_output((string) ($record['output'] ?? ''), $rowId);
    $stmt->execute([$status, rce_clip($output), mb_substr((string) ($record['message'] ?? ''), 0, 500), $runId, $origin]);
    if ($stmt->rowCount() === 0) {
        throw new RuntimeException('Brak zlecenia #' . $runId . ' dla agenta „' . $origin . '”.');
    }
    rce_emit_finished($runId, $output);
}
