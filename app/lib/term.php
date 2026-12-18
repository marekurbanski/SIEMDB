<?php

/**
 * Konsola SSH/Telnet (diagTerm). Przeglądarka rozmawia tylko z portalem (public/term.php), a portal z usługą
 * sysmon_term (term/sysmon_term.py) przez sieć Dockera, z kluczem SYSMON_TERM_KEY.
 *
 * Zasady:
 *  - tylko użytkownicy z uprawnieniem manage_inventory, z tokenem CSRF przy każdej akcji,
 *  - tylko urządzenia, do których PORTAL ma bezpośrednie połączenie: port otwarty w skanie portalu
 *    (discovered_ports, seen_from = „portal SysMon”) albo cel skanu portalu (bez sondy) z tym portem.
 *    Hosty widziane tylko przez agenta łańcucha są poza zasięgiem portalu - konsola ich nie otworzy.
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
}

function term_enabled(): bool
{
    return trim((string) getenv('SYSMON_TERM_KEY')) !== '';
}

/** Wywołanie usługi sysmon_term. Rzuca wyjątek z czytelnym komunikatem, gdy usługi nie ma albo odmawia. */
function term_call(string $method, string $path, ?array $body = null, int $waitSeconds = 0): array
{
    $url = rtrim((string) (getenv('SYSMON_TERM_URL') ?: 'http://sysmon_term:7681'), '/') . $path;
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
        throw new RuntimeException('Usługa konsoli (sysmon_term) nie odpowiada. Sprawdź kontener sysmon_term.');
    }
    $data = json_decode((string) $raw, true);
    if ($code >= 400 || !is_array($data)) {
        $messages = [
            'too_many_sessions' => 'Za dużo otwartych sesji konsoli - zamknij którąś.',
            'bad_request' => 'Nieprawidłowe dane połączenia.',
            'term_disabled' => 'Konsola nie ma klucza SYSMON_TERM_KEY.',
            'no_session' => 'Sesja konsoli wygasła.',
        ];
        $error = (string) ($data['error'] ?? '');
        throw new RuntimeException($messages[$error] ?? 'Konsola zwróciła błąd (' . $code . ').');
    }
    return $data;
}

/** Porty SSH/Telnet widziane jako otwarte (z dowolnego źródła) - na ich podstawie pokazujemy ikonę konsoli. */
function term_open_ports(string $ip): array
{
    $stmt = db()->prepare('SELECT DISTINCT port FROM discovered_ports WHERE ip_address = ? AND state = "open" AND port IN (22, 23)');
    $stmt->execute([$ip]);
    return array_map('intval', array_column($stmt->fetchAll(PDO::FETCH_ASSOC), 'port'));
}

/** Czy portal łączy się z tym adresem na tym porcie (sam skan portalu - bez agenta). */
function term_reachable(string $ip, string $proto, int $port): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP) || !isset(TERM_PROTOCOLS[$proto])) {
        return false;
    }
    $pdo = db();
    $stmt = $pdo->prepare('SELECT 1 FROM discovered_ports WHERE ip_address = ? AND port = ? AND state = "open" AND seen_from = ? LIMIT 1');
    $stmt->execute([$ip, $port, DISCOVERY_PORTAL_LABEL]);
    if ($stmt->fetchColumn()) {
        return true;
    }
    $stmt = $pdo->prepare('SELECT 1 FROM scan_targets WHERE host = ? AND probe_id IS NULL AND connection_type = ? AND port = ? AND enabled = 1 LIMIT 1');
    $stmt->execute([$ip, $proto, $port]);
    return (bool) $stmt->fetchColumn();
}

/**
 * Opisy połączeń konsoli dla adresu: [proto => ['port' => n, 'reachable' => bool]].
 * Źródła: otwarte porty SSH/Telnet z wykrywania oraz cele skanu z tym adresem (ssh/telnet, włączone).
 * Cel skanu bez sondy = portal łączy się sam; cel przypisany do agenta = poza zasięgiem portalu.
 */
function term_console_options(string $ip): array
{
    $options = [];
    foreach (term_open_ports($ip) as $port) {
        foreach (TERM_PROTOCOLS as $proto => $defaultPort) {
            if ($port === $defaultPort) {
                $options[$proto] = ['port' => $port, 'reachable' => term_reachable($ip, $proto, $port)];
            }
        }
    }
    $stmt = db()->prepare('SELECT connection_type, port FROM scan_targets WHERE host = ? AND enabled = 1 AND connection_type IN ("ssh", "telnet") ORDER BY probe_id IS NULL DESC, id');
    $stmt->execute([$ip]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $target) {
        $proto = (string) $target['connection_type'];
        $port = (int) $target['port'];
        $reachable = term_reachable($ip, $proto, $port);
        $current = $options[$proto] ?? null;
        if ($current === null || (!$current['reachable'] && $reachable)) {
            $options[$proto] = ['port' => $port, 'reachable' => $reachable];
        }
    }
    return $options;
}

function term_log_open(string $termId, string $ip, string $proto, int $port, string $login): void
{
    $user = (string) (current_user()['name'] ?? '');
    db()->prepare('INSERT INTO term_sessions (term_id, username, ip, port, proto, login, opened_at) VALUES (?, ?, ?, ?, ?, ?, NOW())')
        ->execute([$termId, mb_substr($user, 0, 190), $ip, $port, $proto, mb_substr($login, 0, 64)]);
}

function term_log_close(string $termId): void
{
    db()->prepare('UPDATE term_sessions SET closed_at = NOW() WHERE term_id = ? AND closed_at IS NULL')->execute([$termId]);
}

/**
 * Ikony konsoli dla hosta (karta hosta / lista). Pokazuje tylko protokoły z wykrytym portem; dla hostów,
 * do których portal nie ma połączenia, przycisk jest wyłączony z wyjaśnieniem.
 */
function term_console_html(string $ip, string $csrf, string $handler = 'sysmonTermOpen'): string
{
    if (!user_has('manage_inventory')) {
        return '';
    }
    $options = term_console_options($ip);
    if (!$options) {
        return '<span class="text-muted small">brak otwartego SSH ani Telnet</span>';
    }
    if (!term_enabled()) {
        return '<span class="text-muted small">konsola wyłączona (brak SYSMON_TERM_KEY w .env)</span>';
    }
    $buttons = [];
    foreach ($options as $proto => $opt) {
        $label = strtoupper($proto) . ' ' . $opt['port'];
        if ($opt['reachable']) {
            $buttons[] = '<button type="button" class="btn btn-sm btn-outline-dark mr-1 mb-1" onclick="' . e($handler) . '(this)"'
                . ' data-term-proto="' . e($proto) . '" data-term-ip="' . e($ip) . '" data-term-port="' . (int) $opt['port'] . '"'
                . ' data-term-csrf="' . e($csrf) . '" title="Otwórz konsolę ' . e($label) . ' w przeglądarce">'
                . '<i class="fas fa-terminal mr-1"></i>' . e($label) . '</button>';
        } else {
            $buttons[] = '<button type="button" class="btn btn-sm btn-outline-secondary mr-1 mb-1" disabled'
                . ' title="Portal nie ma bezpośredniego połączenia z tym hostem (widziany tylko przez agenta)">'
                . '<i class="fas fa-terminal mr-1"></i>' . e($label) . '</button>';
        }
    }
    return implode('', $buttons);
}

/** Zakładka „Konsola” urządzenia sieciowego: przycisk połączenia z adresu zarządzającego. */
function render_network_device_console(int $id): string
{
    if (!user_has('manage_inventory')) {
        return '';
    }
    $stmt = db()->prepare('SELECT management_ip FROM network_devices WHERE id = ?');
    $stmt->execute([$id]);
    $ip = trim((string) $stmt->fetchColumn());
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return '<div class="p-3 text-muted">Brak adresu zarządzającego (management_ip) - konsola nie wie, dokąd się połączyć.</div>';
    }
    layout_add_style('assets/vendor/xterm/xterm.css');
    layout_add_script('assets/vendor/xterm/xterm.js');
    layout_add_script('assets/term.js');
    $buttons = term_console_html($ip, sysmon_csrf(), 'sysmonTermInline');
    // Terminal rysuje się w tym samym miejscu (pod przyciskami); sesja żyje, dopóki strona jest otwarta.
    return '<div class="card"><div class="card-header font-weight-bold"><i class="fas fa-terminal mr-1"></i>Konsola urządzenia</div>'
        . '<div class="card-body sysmon-term-inline"><p class="small text-muted mb-2">Adres zarządzający: <code>' . e($ip) . '</code>. Konsola działa, gdy portal sam łączy się z urządzeniem (cel skanu z portalu albo port widziany z portalu). Hasło wpisujesz w terminalu.</p>'
        . $buttons . '</div></div>';
}
