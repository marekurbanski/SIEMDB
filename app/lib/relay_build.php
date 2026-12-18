<?php

/**
 * Agent relay do pobrania: walidacja formularza, zapis agenta w relay_agents i paczka ZIP
 * (docker-compose, .env z sekretem, config, start.sh / stop.sh, kod silnika i agenta).
 */

const RELAY_AGENT_ID_RE = '/^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$/';

/** Adres portalu dla agenta w trybie uplink: tylko schemat, host i port (bez ścieżki). */
function relay_normalize_upstream(string $raw): string
{
    $raw = trim($raw);
    $parts = parse_url($raw);
    if (!$parts || !in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true) || empty($parts['host'])) {
        throw new InvalidArgumentException('Adres portalu musi mieć postać http://adres:port albo https://adres:port.');
    }
    if (!empty($parts['query']) || !empty($parts['fragment']) || (!empty($parts['path']) && $parts['path'] !== '/')) {
        throw new InvalidArgumentException('Adres portalu nie może zawierać ścieżki - wpisz tylko schemat, adres i port.');
    }
    return strtolower($parts['scheme']) . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
}

/** Waliduje formularz pobierania i zapisuje agenta w relay_agents. Zwraca dane do paczki. */
function relay_prepare_agent(array $in, string $user): array
{
    $agentId = trim((string) ($in['agent_id'] ?? ''));
    if (!preg_match(RELAY_AGENT_ID_RE, $agentId) || $agentId === 'portal') {
        throw new InvalidArgumentException('Nazwa agenta: litery, cyfry, kropka, _ i - (2-63 znaki), nie „portal”.');
    }
    $mode = (string) ($in['mode'] ?? '');
    if (!in_array($mode, ['listen', 'uplink'], true)) {
        throw new InvalidArgumentException('Wybierz tryb: serwer (portal pobiera) albo klient (agent wysyła do portalu).');
    }
    // Każdy agent dostaje własny, losowy klucz. Portal zapisuje go zaszyfrowany; paczka zawiera go w .env.
    $secret = bin2hex(random_bytes(32));
    $data = ['agent_id' => $agentId, 'mode' => $mode, 'port' => null, 'upstream' => null, 'secret' => $secret];
    if ($mode === 'listen') {
        $port = filter_var($in['port'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]);
        if ($port === false) {
            throw new InvalidArgumentException('Port nasłuchu: liczba 1-65535.');
        }
        $data['port'] = (int) $port;
    } else {
        $data['upstream'] = relay_normalize_upstream((string) ($in['upstream'] ?? ''));
    }

    $pdo = db();
    // Ponowne pobranie tego samego agenta wymienia klucz: stara paczka przestaje działać.
    $pdo->prepare('INSERT INTO relay_agents (agent_id, mode, secret_enc, active, route, networks, gateway, created_at)
        VALUES (?, ?, ?, 1, \'\', \'\', \'\', NOW())
        ON DUPLICATE KEY UPDATE mode = VALUES(mode), secret_enc = VALUES(secret_enc), active = 1,
            address = IF(VALUES(mode) = \'listen\', address, NULL)')
        ->execute([$agentId, $mode, scan_encrypt($secret)]);
    $_SESSION['relay_last_download'] = $agentId . ' (' . ($mode === 'listen' ? 'serwer, port ' . $data['port'] : 'klient → ' . $data['upstream']) . ') przez ' . $user;
    unset($user);
    return $data;
}

/** Zawartość pliku zip budowana z kopii w projekcie (kod silnika zawsze z tej samej wersji co portal). */
function relay_build_zip(array $agent): string
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('Brak rozszerzenia PHP zip w obrazie portalu - przebuduj kontener app.');
    }
    $root = dirname(__DIR__, 2);
    $kit = $root . '/sysmon-relay';
    foreach ([$kit . '/Dockerfile', $kit . '/sysmon_relay.py', $root . '/app/probe_bootstrap.php', $root . '/agent/sysmon-agent.sh', $root . '/app/help/05b-relay.md'] as $req) {
        if (!is_file($req)) {
            throw new RuntimeException('Brak pliku w paczce: ' . basename($req));
        }
    }
    $tmp = tempnam(sys_get_temp_dir(), 'relay');
    $zip = new ZipArchive();
    if ($zip->open($tmp, ZipArchive::OVERWRITE) !== true) {
        throw new RuntimeException('Nie udało się utworzyć paczki zip.');
    }
    $zip->addFile($kit . '/Dockerfile', 'Dockerfile');
    $zip->addFile($kit . '/sysmon_relay.py', 'sysmon_relay.py');
    $zip->addFile($root . '/app/probe_bootstrap.php', 'app/probe_bootstrap.php');
    $zip->addFile($root . '/app/cli/relay_scan.php', 'app/cli/relay_scan.php');
    $zip->addFile($root . '/app/cli/relay_rce.php', 'app/cli/relay_rce.php');
    foreach (glob($root . '/app/lib/*.php') ?: [] as $file) {
        $zip->addFile($file, 'app/lib/' . basename($file));
    }
    foreach (glob($root . '/app/config/*.php') ?: [] as $file) {
        $zip->addFile($file, 'app/config/' . basename($file));
    }
    $zip->addFile($root . '/agent/sysmon-agent.sh', 'agent/sysmon-agent.sh');
    $zip->addFile($root . '/app/help/05b-relay.md', 'README.md');

    $compose = "services:\n  relay:\n    build: .\n    image: sysmon-relay\n    container_name: sysmon-relay\n    restart: unless-stopped\n"
        . "    # Linux: sieć hosta (agent widzi Twoją sieć LAN). Docker Desktop (Windows/macOS): patrz README.\n"
        . "    network_mode: host\n    env_file:\n      - path: .env\n        required: false\n    volumes:\n      - ./config:/config\n      - ./data:/data\n";
    $zip->addFromString('docker-compose.yml', $compose);

    $env = "# Wygenerowane przez portal SysMon. Zawiera sekret łańcucha - nie udostępniaj tego pliku.\n"
        . 'SYSMON_AGENT_ID=' . $agent['agent_id'] . "\n"
        . 'SYSMON_RELAY_SECRET=' . $agent['secret'] . "\n" // klucz TEGO agenta (nie wspólny dla wszystkich)
        . 'SYSMON_MODE=' . $agent['mode'] . "\n";
    if ($agent['mode'] === 'listen') {
        $env .= 'RELAY_PORT=' . $agent['port'] . "\n";
    } else {
        $env .= 'SYSMON_UPSTREAM_URL=' . $agent['upstream'] . "\n";
        if (str_starts_with($agent['upstream'], 'https://')) {
            $env .= "SYSMON_INSECURE_TLS=1\n"; // portal z certyfikatem samopodpisanym
        }
    }
    $zip->addFromString('.env', $env);

    $cfg = ['mode' => $agent['mode'], 'listen' => ['host' => '0.0.0.0', 'port' => $agent['port'] ?? 8443, 'cert' => '/config/tls/cert.pem', 'key' => '/config/tls/key.pem'],
        'upstream' => ['url' => $agent['upstream'] ?? '', 'insecure_tls' => str_starts_with((string) $agent['upstream'], 'https://')],
        'scan' => ['interval_seconds' => 900, 'timeout_seconds' => 1800], 'forward' => ['interval_seconds' => 60], 'queue_file' => '/data/queue.json'];
    $zip->addFromString('config/agent.json', json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
    $zip->addEmptyDir('data');

    $start = "#!/bin/sh\n# Uruchamia agenta relay (Docker + Docker Compose). Pierwsze uruchomienie buduje obraz (kilka minut).\nset -e\ncd \"$(dirname \"$0\")\"\nmkdir -p config data\ndocker compose up -d --build\necho 'Agent uruchomiony. Logi: docker compose logs -f'\n";
    $stop = "#!/bin/sh\n# Zatrzymuje agenta relay (kontener zostaje do ponownego startu).\nset -e\ncd \"$(dirname \"$0\")\"\ndocker compose down\n";
    $zip->addFromString('start.sh', $start);
    $zip->addFromString('stop.sh', $stop);
    $zip->setExternalAttributesName('start.sh', ZipArchive::OPSYS_UNIX, 0100755 << 16);
    $zip->setExternalAttributesName('stop.sh', ZipArchive::OPSYS_UNIX, 0100755 << 16);
    $zip->close();
    return $tmp;
}
