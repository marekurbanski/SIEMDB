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
    $data = ['agent_id' => $agentId, 'mode' => $mode, 'allow_nets' => implode(',', $nets), 'secret' => bin2hex(random_bytes(32)), 'display_name' => relay_clean_display_name($in['display_name'] ?? '')];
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
    if ($data['display_name'] !== null) {
        $pdo->prepare('UPDATE relay_agents SET display_name = ? WHERE agent_id = ?')->execute([$data['display_name'], $agentId]);
    }
    relay_tunnel_push_soft();
    $_SESSION['relay_last_download'] = $agentId . ' (' . ($mode === 'listen' ? t('serwer, port') . ' ' . $data['port'] : 'klient → ' . $data['portal_host'] . ':' . $data['portal_port']) . ') ' . t('przez') . ' ' . $user;
    return $data;
}

/**
 * Pliki paczki agenta: [nazwa => [treść albo null, ścieżka pliku albo null, prawa]]. Te same dla ZIP i tar.gz.
 * Agent zawsze pasuje do tej wersji portalu, bo pliki biorą się z projektu.
 */
function relay_kit_entries(array $agent): array
{
    $root = dirname(__DIR__, 2);
    $entries = [];
    $files = ['Dockerfile' => $root . '/sysmon-relay/Dockerfile', 'launcher.py' => $root . '/sysmon-relay/launcher.py', 'gate.py' => $root . '/sysmon-relay/gate.py',
        'README.md' => $root . '/app/help/05b-relay.md'] + relay_package_files();
    foreach ($files as $name => $path) {
        if (!is_file($path)) {
            throw new RuntimeException('Brak pliku do paczki: ' . $name);
        }
        $entries[$name] = [null, $path, 0644];
    }
    $entries['package.json'] = [json_encode(relay_package_info()), null, 0644];

    $listen = $agent['mode'] === 'listen';
    $name = relay_kit_name($agent);
    $ports = $listen ? ["{$agent['port']}:{$agent['port']}"] : [];
    if ($agent['syslog_port'] > 0) {
        array_push($ports, "{$agent['syslog_port']}:{$agent['syslog_port']}/udp", "{$agent['syslog_port']}:{$agent['syslog_port']}/tcp");
    }
    // Linux: obraz budowany w sieci hosta - działa także tam, gdzie Docker nie ma sieci "bridge" ("network bridge not found").
    $compose = fn (string $network, string $build = "    build: .\n") => "name: " . preg_replace('/[^a-z0-9_-]/', '-', $name) . "\n\nservices:\n  relay:\n" . $build . "    image: sysmon-relay\n    container_name: {$name}\n    restart: unless-stopped\n"
        . $network . "    env_file: .env\n    volumes:\n      - ./config:/config:ro\n      - ./data:/data\n    logging:\n      options:\n        max-size: 10m\n        max-file: \"3\"\n";
    $entries['docker-compose.yml'] = ["# Linux: agent w sieci hosta - widzi sieć lokalną razem z adresami MAC.\n" . $compose("    network_mode: host\n    environment:\n      SYSMON_NET: host\n", "    build:\n      context: .\n      network: host\n"), null, 0644];
    $entries['docker-compose.desktop.yml'] = ["# Docker Desktop (Windows, macOS): bez sieci hosta, więc port trzeba wystawić.\n"
        . $compose("    environment:\n      SYSMON_NET: bridge\n" . ($ports ? "    ports:\n" . implode('', array_map(fn ($p) => "      - \"{$p}\"\n", $ports)) : '')), null, 0644];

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
        $entries[$file] = [$content, null, 0600];
    }

    // Docker Compose v2 ("docker compose") albo starszy "docker-compose".
    $head = "#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\nfile=docker-compose.yml\n# Docker Desktop nie ma prawdziwej sieci hosta.\n"
        . "case \"$(docker info --format '{{.OperatingSystem}}')\" in *\"Docker Desktop\"*) file=docker-compose.desktop.yml ;; esac\n"
        . "if docker compose version >/dev/null 2>&1; then dc=\"docker compose\"; else dc=docker-compose; fi\n";
    $entries['start.sh'] = [$head . "mkdir -p data\n\$dc -f \$file up -d --build\necho \"Agent uruchomiony. Logi: docker logs -f {$name}\"\n", null, 0755];
    $entries['stop.sh'] = [$head . "\$dc -f \$file down\n", null, 0755];
    $entries['install.sh'] = [relay_install_script(), null, 0755];
    $entries['start.bat'] = ["@echo off\r\ncd /d \"%~dp0\"\r\nif not exist data mkdir data\r\ndocker compose -f docker-compose.desktop.yml up -d --build\r\necho Logi: docker logs -f {$name}\r\npause\r\n", null, 0644];
    $entries['stop.bat'] = ["@echo off\r\ncd /d \"%~dp0\"\r\ndocker compose -f docker-compose.desktop.yml down\r\npause\r\n", null, 0644];
    return $entries;
}

function relay_kit_name(array $agent): string
{
    return 'sysmon-relay-' . strtolower($agent['agent_id']);
}

/**
 * install.sh w paczce: sprawdza Dockera i Docker Compose, w razie braku instaluje je (Linux, jako root - sam przechodzi na sudo),
 * uruchamia usługę Dockera i startuje agenta. Docker ze skryptu producenta (get.docker.com), a gdy się nie da - z pakietów systemu.
 */
function relay_install_script(): string
{
    return <<<'SH'
#!/bin/sh
# Instalacja agenta relay SIEMDB: Docker (jeśli go nie ma), potem start agenta.
# Bez "set -e": każdy krok ma własne sprawdzenie i zapasową drogę (dash przerywał skrypt mimo "||").
cd "$(dirname "$0")" || exit 1
have() { command -v "$1" >/dev/null 2>&1; }

if [ "$(id -u)" != "0" ]; then
  if have sudo; then echo "Potrzebne uprawnienia root - uruchamiam przez sudo."; exec sudo sh "$0" "$@"; fi
  echo "Uruchom jako root albo zainstaluj sudo." >&2; exit 1
fi
if [ "$(uname -s)" != "Linux" ]; then
  echo "Ten skrypt jest dla Linuksa. W Windows i macOS zainstaluj Docker Desktop i uruchom start.bat / start.sh." >&2; exit 1
fi

compose_ok() { docker compose version >/dev/null 2>&1 || have docker-compose; }

wait_docker() {
  i=0; while [ $i -lt 30 ] && ! docker info >/dev/null 2>&1; do sleep 1; i=$((i + 1)); done
  docker info >/dev/null 2>&1
}

start_docker() {
  if have systemctl && [ -d /run/systemd/system ]; then systemctl enable --now docker >/dev/null 2>&1 || systemctl start docker || true
  elif have rc-service; then rc-update add docker default >/dev/null 2>&1 || true; rc-service docker start || true
  elif have service; then service docker start || true
  fi
  wait_docker && return 0
  # System bez działającej usługi (np. WSL bez systemd, kontener): dockerd w tle. Po restarcie hosta trzeba go uruchomić ponownie.
  if have dockerd; then
    echo "Usługa Dockera nie wstała - uruchamiam dockerd w tle (log: /var/log/siemdb-dockerd.log)."
    echo "Uwaga: tak uruchomiony Docker nie wstanie sam po restarcie hosta."
    nohup dockerd >/var/log/siemdb-dockerd.log 2>&1 &
    wait_docker
  fi
}

install_from_packages() {
  if have apt-get; then
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker-compose-v2 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker-compose-plugin || DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker-compose
  elif have dnf; then dnf install -y docker docker-compose || dnf install -y moby-engine docker-compose
  elif have yum; then yum install -y docker docker-compose
  elif have zypper; then zypper --non-interactive install docker docker-compose
  elif have pacman; then pacman -Sy --noconfirm docker docker-compose
  else return 1
  fi
}

install_docker() {
  if [ -r /etc/alpine-release ]; then apk add --no-cache docker docker-cli-compose; return; fi
  # Najpierw oficjalny skrypt Dockera (Debian, Ubuntu, RHEL, CentOS, Fedora, Raspbian) - daje aktualny Docker i Compose v2.
  get=/tmp/siemdb-get-docker.sh
  if { have curl && curl -fsSL https://get.docker.com -o "$get"; } || { have wget && wget -qO "$get" https://get.docker.com; }; then
    if sh "$get"; then rm -f "$get"; return 0; fi
    echo "Skrypt get.docker.com nie zadziałał - próbuję pakietów systemu."
  fi
  rm -f "$get"
  install_from_packages
}

if ! have docker; then
  echo "Brak Dockera - instaluję."
  install_docker
  have docker || { echo "Nie udało się zainstalować Dockera. Zainstaluj go ręcznie i uruchom ponownie: sh install.sh" >&2; exit 1; }
fi
docker info >/dev/null 2>&1 || start_docker
docker info >/dev/null 2>&1 || { echo "Docker jest zainstalowany, ale nie działa (docker info). Uruchom usługę docker i spróbuj ponownie." >&2; exit 1; }
if ! compose_ok; then
  echo "Brak Docker Compose - instaluję."
  if [ -r /etc/alpine-release ]; then apk add --no-cache docker-cli-compose; else install_from_packages || true; fi
  compose_ok || { echo "Nie udało się zainstalować Docker Compose. Zainstaluj go ręcznie i uruchom: sh start.sh" >&2; exit 1; }
fi
echo "Docker: $(docker --version)"
exec sh ./start.sh
SH;
}

/** Buduje ZIP z plików paczki. Zwraca ścieżkę pliku tymczasowego. */
function relay_build_zip(array $agent): string
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('Brak rozszerzenia PHP zip w obrazie portalu - przebuduj kontener app.');
    }
    $tmp = tempnam(sys_get_temp_dir(), 'relay');
    $zip = new ZipArchive();
    if ($zip->open($tmp, ZipArchive::OVERWRITE) !== true) {
        throw new RuntimeException('Nie udało się utworzyć paczki zip.');
    }
    foreach (relay_kit_entries($agent) as $name => [$content, $path, $mode]) {
        $content === null ? $zip->addFile($path, $name) : $zip->addFromString($name, $content);
        if ($mode !== 0644) {
            $zip->setExternalAttributesName($name, ZipArchive::OPSYS_UNIX, (0100000 | $mode) << 16);
        }
    }
    $zip->addEmptyDir('data');
    $zip->close();
    return $tmp;
}

/**
 * Ta sama paczka jako tar.gz z katalogiem sysmon-relay-NAZWA (do „curl … | tar xz” - tar jest na każdym Linuksie, unzip nie).
 * Zwraca ścieżkę pliku tymczasowego.
 */
function relay_build_tgz(array $agent): string
{
    $stage = sys_get_temp_dir() . '/relaytgz' . bin2hex(random_bytes(8));
    $top = relay_kit_name($agent);
    $tmp = tempnam(sys_get_temp_dir(), 'relaytgz');
    try {
        if (!mkdir($stage . '/' . $top . '/data', 0755, true)) {
            throw new RuntimeException('Nie udało się utworzyć katalogu paczki.');
        }
        foreach (relay_kit_entries($agent) as $name => [$content, $path, $mode]) {
            $file = $stage . '/' . $top . '/' . $name;
            if (!is_dir(dirname($file))) {
                mkdir(dirname($file), 0755, true);
            }
            file_put_contents($file, $content ?? (string) file_get_contents($path));
            chmod($file, $mode);
        }
        chmod($stage . '/' . $top . '/data', 0755);
        exec('tar -czf ' . escapeshellarg($tmp) . ' --owner=0 --group=0 -C ' . escapeshellarg($stage) . ' ' . escapeshellarg($top) . ' 2>&1', $out, $code);
        if ($code !== 0) {
            throw new RuntimeException('Nie udało się utworzyć paczki tar.gz: ' . implode(' ', $out));
        }
        return $tmp;
    } finally {
        exec('rm -rf ' . escapeshellarg($stage));
    }
}

/* ---------- Jednorazowy link do instalacji z sieci ---------- */

const RELAY_LINK_TTL = 3600;

function relay_link_dir(): string
{
    $dir = scan_storage_dir() . '/relay-links';
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    return $dir;
}

/** Usuwa przeterminowane linki (pliki paczek z kluczami nie mogą leżeć dłużej, niż trzeba). */
function relay_link_cleanup(): void
{
    foreach (glob(relay_link_dir() . '/*.json') ?: [] as $meta) {
        $info = json_decode((string) @file_get_contents($meta), true);
        if (!is_array($info) || (int) ($info['expires'] ?? 0) < time()) {
            relay_link_remove(basename($meta, '.json'));
        }
    }
}

function relay_link_remove(string $id): void
{
    foreach (['json', 'zip', 'tgz'] as $ext) {
        @unlink(relay_link_dir() . '/' . $id . '.' . $ext);
    }
}

/**
 * Zapisuje paczkę pod jednorazowym, losowym tokenem (ważnym godzinę). Na dysku jest tylko skrót tokenu, więc z listy
 * plików nie da się odtworzyć linku. Zwraca token.
 */
function relay_link_create(array $agent, string $user): array
{
    relay_link_cleanup();
    $token = bin2hex(random_bytes(24));
    $id = hash('sha256', $token);
    $dir = relay_link_dir();
    $zip = relay_build_zip($agent);
    $tgz = relay_build_tgz($agent);
    rename($zip, $dir . '/' . $id . '.zip');
    rename($tgz, $dir . '/' . $id . '.tgz');
    chmod($dir . '/' . $id . '.zip', 0600);
    chmod($dir . '/' . $id . '.tgz', 0600);
    $expires = time() + RELAY_LINK_TTL;
    file_put_contents($dir . '/' . $id . '.json', json_encode(['agent_id' => $agent['agent_id'], 'name' => relay_kit_name($agent), 'expires' => $expires, 'by' => $user,
        'mode' => $agent['mode'], 'port' => (int) ($agent['port'] ?? 0)]));
    log_event('relay', 'link', 'Link do instalacji agenta ' . $agent['agent_id'] . ' (jednorazowy, ważny do ' . date('H:i', $expires) . ')');
    return ['token' => $token, 'expires' => $expires, 'dir' => relay_kit_name($agent)];
}

/**
 * Tryb serwer bez wpisanego adresu: przyjmujemy adres hosta, który pobrał paczkę z linku (polecenie uruchamia się na
 * hoście agenta). Wpisany ręcznie adres zostaje. Zwraca zapisany adres albo null.
 */
function relay_link_guess_address(array $info, string $ip): ?string
{
    if (($info['mode'] ?? '') !== 'listen' || (int) ($info['port'] ?? 0) < 1 || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return null;
    }
    $address = (str_contains($ip, ':') ? '[' . $ip . ']' : $ip) . ':' . (int) $info['port'];
    $stmt = db()->prepare("UPDATE relay_agents SET address = ? WHERE agent_id = ? AND mode = 'listen' AND (address IS NULL OR address = '')");
    $stmt->execute([$address, (string) $info['agent_id']]);
    if ($stmt->rowCount() < 1) {
        return null;
    }
    relay_tunnel_push_soft();
    return $address;
}

/** Zwraca [ścieżka pliku, metadane] i od razu unieważnia link (jedno pobranie). Null, gdy link nie istnieje albo wygasł. */
function relay_link_take(string $token, string $format): ?array
{
    if (!preg_match('/^[0-9a-f]{48}$/', $token) || !in_array($format, ['zip', 'tgz'], true)) {
        return null;
    }
    relay_link_cleanup();
    $id = hash('sha256', $token);
    $dir = relay_link_dir();
    $info = json_decode((string) @file_get_contents($dir . '/' . $id . '.json'), true);
    if (!is_array($info) || !is_file($dir . '/' . $id . '.' . $format)) {
        return null;
    }
    $tmp = tempnam(sys_get_temp_dir(), 'relayget');
    rename($dir . '/' . $id . '.' . $format, $tmp);   // kto pierwszy, ten ma plik - drugie pobranie już go nie znajdzie
    relay_link_remove($id);
    return [$tmp, $info];
}
