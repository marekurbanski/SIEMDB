<?php

/**
 * Paczka agenta relay (ZIP): walidacja formularza, klucze, zapis agenta i pliki do uruchomienia jednym poleceniem.
 *
 * Każde pobranie tworzy agentowi nowe klucze: klucz API, klucz serwera SSH i (tryb klient) klucz, którym loguje się do portalu.
 * Portal zostawia u siebie klucz API zaszyfrowany i tylko publiczne części kluczy SSH.
 */

const RELAY_AGENT_ID_RE = '/^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$/';

/** Nowa para kluczy ed25519: [prywatny (tekst pliku), publiczny „ssh-ed25519 AAAA…”]. */
function relay_new_ssh_key(): array
{
    $dir = sys_get_temp_dir() . '/relaykey' . bin2hex(random_bytes(8));
    if (!mkdir($dir, 0700)) {
        throw new RuntimeException('Nie udało się utworzyć katalogu na klucze.');
    }
    try {
        exec('ssh-keygen -q -t ed25519 -N "" -C sysmon-relay -f ' . escapeshellarg($dir . '/key') . ' 2>&1', $out, $code);
        if ($code !== 0) {
            throw new RuntimeException('Nie udało się utworzyć klucza SSH: ' . implode(' ', $out));
        }
        $public = implode(' ', array_slice(explode(' ', trim((string) file_get_contents($dir . '/key.pub'))), 0, 2));
        return [(string) file_get_contents($dir . '/key'), $public];
    } finally {
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }
}

/** Waliduje formularz, tworzy klucze i zapisuje agenta. Zwraca dane do paczki. */
function relay_prepare_agent(array $in, string $user): array
{
    $agentId = trim((string) ($in['agent_id'] ?? ''));
    if (!preg_match(RELAY_AGENT_ID_RE, $agentId) || $agentId === 'portal') {
        throw new InvalidArgumentException(t('Nazwa agenta: litery, cyfry, kropka, _ i - (2-63 znaki), nie „portal”.'));
    }
    $mode = (string) ($in['mode'] ?? '');
    if (!in_array($mode, ['listen', 'uplink'], true)) {
        throw new InvalidArgumentException(t('Wybierz tryb: serwer (portal łączy się z agentem) albo klient (agent łączy się z portalem).'));
    }
    $nets = [];
    foreach (preg_split('/[\s,;]+/', (string) ($in['allow_nets'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) as $net) {
        [$ip, $bits] = explode('/', $net . '/32', 3);
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !ctype_digit($bits) || (int) $bits > 32) {
            throw new InvalidArgumentException(t('Dozwolone sieci: zapis jak 192.168.1.0/24, kilka po przecinku.'));
        }
        $nets[] = $ip . '/' . (int) $bits;
    }
    $data = ['agent_id' => $agentId, 'mode' => $mode, 'allow_nets' => implode(',', $nets), 'secret' => bin2hex(random_bytes(32))];
    $syslogPort = filter_var($in['syslog_port'] ?? 514, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 65535]]);
    if ($syslogPort === false) {
        throw new InvalidArgumentException(t('Port logów: liczba 0-65535 (0 = agent nie odbiera logów).'));
    }
    $data['syslog_port'] = $syslogPort;
    $address = null;
    if ($mode === 'listen') {
        $port = filter_var($in['port'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]);
        if ($port === false) {
            throw new InvalidArgumentException('Port agenta: liczba 1-65535.');
        }
        if ($port === $syslogPort) {
            throw new InvalidArgumentException(t('Port SSH agenta i port logów muszą być różne.'));
        }
        $data['port'] = $port;
        $host = trim((string) ($in['host'] ?? ''));
        if ($host !== '') {
            $address = $host . ':' . $port;
            if (relay_parse_address($address) === null) {
                throw new InvalidArgumentException(t('Adres agenta: sam adres IP albo nazwa, bez http:// i bez portu.'));
            }
        }
    } else {
        $portal = relay_parse_address(trim((string) ($in['portal_host'] ?? '')) . ':' . (int) ($in['portal_port'] ?? 0));
        if ($portal === null) {
            throw new InvalidArgumentException(t('Adres portalu: adres IP albo nazwa (bez http://) i port tunelu.'));
        }
        [$data['portal_host'], $data['portal_port']] = $portal;
    }

    // Najpierw klucze portalu: bez działającego kontenera tunelu paczka byłaby bezużyteczna.
    $keys = relay_tunnel_call('GET', '/keys', null, 5);
    $data['portal_pub'] = (string) $keys['portal'];
    $data['server_pub'] = (string) $keys['server'];
    $data['gate_port'] = (int) $keys['gate_port'];
    [$data['host_private'], $hostPublic] = relay_new_ssh_key();
    $clientPublic = null;
    if ($mode === 'uplink') {
        [$data['client_private'], $clientPublic] = relay_new_ssh_key();
    }

    $pdo = db();
    $old = relay_agent_row($agentId);
    $data['tunnel_port'] = (int) ($old['tunnel_port'] ?? 0)
        ?: max(RELAY_TUNNEL_PORT_BASE, 1 + (int) $pdo->query('SELECT MAX(tunnel_port) FROM relay_agents')->fetchColumn());
    // Ponowne pobranie tego samego agenta wymienia klucze: stara paczka przestaje działać.
    $pdo->prepare('INSERT INTO relay_agents (agent_id, mode, secret_enc, host_key, client_key, tunnel_port, address, active, route, networks, gateway, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, \'\', \'\', \'\', NOW())
        ON DUPLICATE KEY UPDATE secret_enc = VALUES(secret_enc), host_key = VALUES(host_key), client_key = VALUES(client_key), tunnel_port = VALUES(tunnel_port),
            address = IF(VALUES(mode) = \'uplink\', NULL, IFNULL(VALUES(address), IF(address LIKE \'http%\', NULL, address))), mode = VALUES(mode), active = 1,
            build = NULL, version = NULL, image = NULL, failed_build = NULL, update_error = NULL, update_sent_at = NULL, update_build = NULL, update_requested = 0')
        ->execute([$agentId, $mode, scan_encrypt($data['secret']), $hostPublic, $clientPublic, $data['tunnel_port'], $address]);
    relay_tunnel_push_soft();
    $_SESSION['relay_last_download'] = $agentId . ' (' . ($mode === 'listen' ? t('serwer, port') . ' ' . $data['port'] : 'klient → ' . $data['portal_host'] . ':' . $data['portal_port']) . ') ' . t('przez') . ' ' . $user;
    return $data;
}

/** Buduje ZIP z plików projektu (agent zawsze pasuje do tej wersji portalu). Zwraca ścieżkę pliku tymczasowego. */
function relay_build_zip(array $agent): string
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('Brak rozszerzenia PHP zip w obrazie portalu - przebuduj kontener app.');
    }
    $root = dirname(__DIR__, 2);
    $tmp = tempnam(sys_get_temp_dir(), 'relay');
    $zip = new ZipArchive();
    if ($zip->open($tmp, ZipArchive::OVERWRITE) !== true) {
        throw new RuntimeException('Nie udało się utworzyć paczki zip.');
    }
    $files = ['Dockerfile' => $root . '/sysmon-relay/Dockerfile', 'launcher.py' => $root . '/sysmon-relay/launcher.py', 'gate.py' => $root . '/sysmon-relay/gate.py',
        'README.md' => $root . '/app/help/05b-relay.md'] + relay_package_files();
    foreach ($files as $name => $path) {
        if (!is_file($path)) {
            throw new RuntimeException('Brak pliku do paczki: ' . $name);
        }
        $zip->addFile($path, $name);
    }
    $zip->addFromString('package.json', json_encode(relay_package_info()));

    $listen = $agent['mode'] === 'listen';
    $name = 'sysmon-relay-' . strtolower($agent['agent_id']);
    $ports = $listen ? ["{$agent['port']}:{$agent['port']}"] : [];
    if ($agent['syslog_port'] > 0) {
        array_push($ports, "{$agent['syslog_port']}:{$agent['syslog_port']}/udp", "{$agent['syslog_port']}:{$agent['syslog_port']}/tcp");
    }
    $compose = fn (string $network) => "name: " . preg_replace('/[^a-z0-9_-]/', '-', $name) . "\n\nservices:\n  relay:\n    build: .\n    image: sysmon-relay\n    container_name: {$name}\n    restart: unless-stopped\n"
        . $network . "    env_file: .env\n    volumes:\n      - ./config:/config:ro\n      - ./data:/data\n    logging:\n      options:\n        max-size: 10m\n        max-file: \"3\"\n";
    $zip->addFromString('docker-compose.yml', "# Linux: agent w sieci hosta - widzi sieć lokalną razem z adresami MAC.\n" . $compose("    network_mode: host\n    environment:\n      SYSMON_NET: host\n"));
    $zip->addFromString('docker-compose.desktop.yml', "# Docker Desktop (Windows, macOS): bez sieci hosta, więc port trzeba wystawić.\n"
        . $compose("    environment:\n      SYSMON_NET: bridge\n" . ($ports ? "    ports:\n" . implode('', array_map(fn ($p) => "      - \"{$p}\"\n", $ports)) : '')));

    $env = ['SYSMON_AGENT_ID' => $agent['agent_id'], 'SYSMON_RELAY_SECRET' => $agent['secret'], 'SYSMON_MODE' => $agent['mode']];
    $env += $listen ? ['SYSMON_SSH_PORT' => $agent['port']] : ['SYSMON_PORTAL_HOST' => $agent['portal_host'], 'SYSMON_PORTAL_PORT' => $agent['portal_port'],
        'SYSMON_TUNNEL_PORT' => $agent['tunnel_port'], 'SYSMON_GATE_PORT' => $agent['gate_port']];
    $env += ['SYSMON_ALLOW_NETS' => $agent['allow_nets'], 'SCAN_INTERVAL_SECONDS' => 900, 'SYSMON_SCAN_WORKERS' => 10, 'SYSMON_SYSLOG_PORT' => $agent['syslog_port'], 'TZ' => date_default_timezone_get()];
    $text = "# Wygenerowane przez portal SIEMDB. Zawiera klucz agenta - nie udostępniaj tego pliku ani katalogu config.\n"
        . "# SYSMON_ALLOW_NETS: sieci, do których portal może przez tego agenta otwierać konsolę (puste = wszystkie, które agent widzi).\n"
        . "# SYSMON_SCAN_WORKERS: ile urządzeń agent skanuje naraz.\n"
        . "# SYSMON_SYSLOG_PORT: port, na którym agent odbiera logi urządzeń (UDP i TCP); 0 = nie odbiera. W Docker Desktop zmień go też w docker-compose.desktop.yml.\n";
    foreach ($env as $key => $value) {
        $text .= $key . '=' . $value . "\n";
    }
    $secrets = ['.env' => $text, 'config/ssh/host_key' => $agent['host_private'], 'config/ssh/portal.pub' => $agent['portal_pub'] . "\n"];
    if (!$listen) {
        $secrets += ['config/ssh/client_key' => $agent['client_private'], 'config/ssh/portal_host.pub' => $agent['server_pub'] . "\n"];
    }
    foreach ($secrets as $file => $content) {
        $zip->addFromString($file, $content);
        $zip->setExternalAttributesName($file, ZipArchive::OPSYS_UNIX, 0100600 << 16);
    }
    $zip->addEmptyDir('data');

    $head = "#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\nfile=docker-compose.yml\n# Docker Desktop nie ma prawdziwej sieci hosta.\n"
        . "case \"$(docker info --format '{{.OperatingSystem}}')\" in *\"Docker Desktop\"*) file=docker-compose.desktop.yml ;; esac\n";
    $scripts = [
        'start.sh' => $head . "mkdir -p data\ndocker compose -f \$file up -d --build\necho \"Agent uruchomiony. Logi: docker logs -f {$name}\"\n",
        'stop.sh' => $head . "docker compose -f \$file down\n",
    ];
    foreach ($scripts as $file => $content) {
        $zip->addFromString($file, $content);
        $zip->setExternalAttributesName($file, ZipArchive::OPSYS_UNIX, 0100755 << 16);
    }
    $zip->addFromString('start.bat', "@echo off\r\ncd /d \"%~dp0\"\r\nif not exist data mkdir data\r\ndocker compose -f docker-compose.desktop.yml up -d --build\r\necho Logi: docker logs -f {$name}\r\npause\r\n");
    $zip->addFromString('stop.bat', "@echo off\r\ncd /d \"%~dp0\"\r\ndocker compose -f docker-compose.desktop.yml down\r\npause\r\n");
    $zip->close();
    return $tmp;
}
