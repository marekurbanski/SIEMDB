<?php

/**
 * Hop: skan urządzenia przez inne urządzenie (Linux / Proxmox skanowany przez SSH), które ma do niego trasę - np. sieć
 * za routerem, do której ani portal, ani agent relay nie dochodzą.
 *   - SSH idzie przez ProxyCommand (ssh -W) na urządzeniu pośredniczącym,
 *   - Telnet przez lokalne przekierowanie portu (ssh -L),
 *   - SNMP przez mały przekaźnik UDP w Pythonie, uruchamiany na urządzeniu pośredniczącym na czas skanu.
 * Hasło urządzenia pośredniczącego trafia tylko do zmiennej środowiskowej klienta SSH - nie na dysk i nie do argumentów.
 * Działa tak samo na portalu, w sondzie i w agencie relay (cel skanuje ten sam skaner, co urządzenie pośredniczące).
 */

const SCAN_HOP_JUMP_TYPES = ['linux', 'proxmox'];
const SCAN_HOP_CONNECTIONS = ['ssh', 'telnet', 'snmp'];

/** Czy cel skanu może być urządzeniem pośredniczącym (hopem). */
function scan_hop_can_jump(array $t): bool
{
    return in_array((string) ($t['device_type'] ?? ''), SCAN_HOP_JUMP_TYPES, true) && (string) ($t['connection_type'] ?? '') === 'ssh'
        && empty($t['via_target_id']);
}

/** Dane hopa dla celu z bazy portalu: ['id', 'name', 'host', 'port', 'username', 'secret' (null = hasło tylko na sondzie)] albo null. */
function scan_hop_for_target(array $target): ?array
{
    $viaId = (int) ($target['via_target_id'] ?? 0);
    if ($viaId <= 0 || !function_exists('db')) {
        return null;
    }
    $stmt = db()->prepare('SELECT * FROM scan_targets WHERE id = ?');
    $stmt->execute([$viaId]);
    $jump = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$jump || !scan_hop_can_jump($jump)) {
        return null;
    }
    return [
        'id' => (int) $jump['id'],
        'name' => (string) ($jump['name'] ?: $jump['host']),
        'host' => (string) $jump['host'],
        'port' => (int) $jump['port'],
        'username' => (string) $jump['username'],
        'secret' => !empty($jump['secret_on_probe']) ? null : scan_decrypt((string) $jump['secret_enc']),
    ];
}

/** Dane hopa z konfiguracji (sonda, agent relay) - sprawdzone; hasło podaje wywołujący. */
function scan_hop_from_config(mixed $cfg, ?string $secret): ?array
{
    if (!is_array($cfg) || $secret === null || $secret === '') {
        return null;
    }
    $host = trim((string) ($cfg['host'] ?? ''));
    $port = (int) ($cfg['port'] ?? 22);
    $user = (string) ($cfg['username'] ?? '');
    $hostOk = filter_var($host, FILTER_VALIDATE_IP) || preg_match('/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/', $host);
    if (!$hostOk || $port < 1 || $port > 65535 || !preg_match('/^[A-Za-z0-9._@\\\\-]{1,64}$/', $user)) {
        return null;
    }
    return ['id' => (int) ($cfg['id'] ?? 0), 'name' => mb_substr((string) ($cfg['name'] ?? $host), 0, 120), 'host' => $host, 'port' => $port, 'username' => $user, 'secret' => $secret];
}

/** Podpina hopa do kontekstu skanu. */
function scan_hop_attach(array &$ctx, ?array $hop): void
{
    if (!$hop) {
        return;
    }
    $ctx['hop'] = $hop;
    scan_log($ctx, 'Połączenie przez urządzenie ' . $hop['name'] . ' (' . $hop['host'] . ':' . $hop['port'] . ').');
}

/** Portal: cel z „Połączenie przez urządzenie” dostaje hopa; brak albo zły hop przerywa skan z wyjaśnieniem. */
function scan_hop_require(array &$ctx): void
{
    $target = $ctx['target'];
    if (empty($target['via_target_id'])) {
        return;
    }
    $hop = scan_hop_for_target($target);
    if (!$hop) {
        throw new RuntimeException('Urządzenie pośredniczące (hop) nie istnieje albo nie jest już Linuksem / Proxmoxem skanowanym przez SSH - popraw pole „Połączenie przez urządzenie”.');
    }
    if ($hop['secret'] === null || $hop['secret'] === '') {
        throw new RuntimeException('Urządzenie pośredniczące ' . $hop['name'] . ' nie ma hasła zapisanego w portalu.');
    }
    scan_hop_attach($ctx, $hop);
}

/** Zmienne środowiskowe procesu ssh: hasło hopa dla ProxyCommand (sshpass w środku czyta je ze zmiennej). */
function scan_hop_env(array $ctx): array
{
    return empty($ctx['hop']) ? [] : ['SIEMDB_HOP_PASS' => (string) $ctx['hop']['secret']];
}

/** Polecenie ssh do urządzenia pośredniczącego (bez sshpass), z dodatkowymi argumentami przed adresem. */
function scan_hop_jump_args(array $hop, array $extra = []): array
{
    return ['ssh', ...scan_ssh_common_options(), ...$extra, '-p', (string) (int) $hop['port'], '-l', (string) $hop['username'], '--', (string) $hop['host']];
}

/** ProxyCommand dla ssh do celu: ssh -W przez urządzenie pośredniczące; hasło ze zmiennej SIEMDB_HOP_PASS. */
function scan_hop_proxy_command(array $hop): string
{
    $parts = [];
    foreach (scan_hop_jump_args($hop) as $arg) {
        $parts[] = str_replace('%', '%%', escapeshellarg($arg));
    }
    // ssh wykonuje ProxyCommand przez „sh -c exec …”: env ustawia hasło dla sshpass, %h:%p to adres i port celu.
    array_splice($parts, 1, 0, ['-W', '%h:%p']);
    return 'env SSHPASS="$SIEMDB_HOP_PASS" sshpass -e ' . implode(' ', $parts);
}

/** Uruchamia ssh do urządzenia pośredniczącego z poleceniem albo opcjami; hasło przez SSHPASS. */
function scan_hop_spawn(array $hop, array $extra, ?string $command, array &$pipes, array $descriptors)
{
    $args = ['sshpass', '-e', ...scan_hop_jump_args($hop, $extra)];
    if ($command !== null) {
        $args[] = $command;
    }
    $env = [
        'SSHPASS' => (string) $hop['secret'],
        'PATH' => getenv('PATH') ?: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'HOME' => sys_get_temp_dir(),
        'LANG' => 'C.UTF-8',
    ];
    $process = @proc_open($args, $descriptors, $pipes, null, $env);
    if (!is_resource($process)) {
        throw new RuntimeException('Nie mogę uruchomić klienta SSH (brak sshpass/ssh w kontenerze?).');
    }
    return $process;
}

/**
 * Lokalny port przekierowany przez urządzenie pośredniczące do host:port (Telnet i inne połączenia TCP).
 * Zwraca [127.0.0.1, port lokalny]; przekierowanie żyje do końca skanu (scan_hop_close).
 */
function scan_hop_forward(array &$ctx, string $host, int $port): array
{
    $key = $host . ':' . $port;
    if (isset($ctx['hop_forwards'][$key])) {
        return ['127.0.0.1', $ctx['hop_forwards'][$key]['port']];
    }
    $probe = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$probe) {
        throw new RuntimeException('Hop: nie mogę zająć lokalnego portu (' . $errstr . ').');
    }
    $local = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
    fclose($probe);
    $pipes = [];
    $process = scan_hop_spawn($ctx['hop'], ['-N', '-o', 'ExitOnForwardFailure=yes', '-L', '127.0.0.1:' . $local . ':' . $host . ':' . $port], null, $pipes,
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['pipe', 'w']]);
    stream_set_blocking($pipes[2], false);
    $deadline = microtime(true) + 20;
    $err = '';
    while (microtime(true) < $deadline) {
        $sock = @stream_socket_client('tcp://127.0.0.1:' . $local, $errno, $errstr, 1);
        if ($sock) {
            fclose($sock);
            $ctx['hop_forwards'][$key] = ['port' => $local, 'process' => $process, 'stderr' => $pipes[2]];
            scan_log($ctx, 'Hop: przekierowanie przez ' . $ctx['hop']['name'] . ' do ' . $key . ' gotowe.');
            return ['127.0.0.1', $local];
        }
        $err .= (string) @fread($pipes[2], 4096);
        if (!proc_get_status($process)['running']) {
            break;
        }
        usleep(200000);
    }
    $err .= (string) @fread($pipes[2], 4096);
    @proc_terminate($process);
    @fclose($pipes[2]);
    @proc_close($process);
    throw new RuntimeException('Hop: nie udało się połączyć przez ' . $ctx['hop']['name'] . ' (' . $ctx['hop']['host'] . ')'
        . (trim($err) !== '' ? ': ' . mb_substr(trim((string) preg_replace('/\s+/', ' ', $err)), 0, 200) : '.'));
}

/** Kończy przekierowania hopa (koniec skanu). */
function scan_hop_close(array &$ctx): void
{
    foreach ($ctx['hop_forwards'] ?? [] as $fw) {
        if (is_resource($fw['process'])) {
            @proc_terminate($fw['process']);
            @fclose($fw['stderr']);
            @proc_close($fw['process']);
        }
    }
    $ctx['hop_forwards'] = [];
}

/**
 * Przekaźnik UDP na urządzeniu pośredniczącym (Python 3 albo 2): z wejścia bierze datagramy poprzedzone długością
 * (2 bajty), wysyła je do celu i odsyła odpowiedzi w tej samej postaci. Kończy się z końcem wejścia albo po 5 min ciszy.
 */
function scan_hop_udp_relay_code(): string
{
    return <<<'PY'
import os, socket, select, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((sys.argv[1], int(sys.argv[2])))
i = sys.stdin.fileno()
buf = b''
while True:
    r = select.select([i, s], [], [], 300)[0]
    if not r:
        break
    if i in r:
        d = os.read(i, 65536)
        if not d:
            break
        buf += d
        while len(buf) >= 2:
            n = struct.unpack('>H', buf[:2])[0]
            if len(buf) < 2 + n:
                break
            try:
                s.send(buf[2:2 + n])
            except socket.error:
                pass
            buf = buf[2 + n:]
    if s in r:
        try:
            d = s.recv(65535)
        except socket.error:
            continue
        os.write(1, struct.pack('>H', len(d)) + d)
PY;
}

/** Otwiera przekaźnik UDP do host:port przez urządzenie pośredniczące. Zwraca ['process', 'in', 'out', 'buf']. */
function scan_hop_udp_open(array $hop, string $host, int $port): array
{
    $code = base64_encode(scan_hop_udp_relay_code());
    $py = "import base64;exec(base64.b64decode('{$code}'))";
    $args = escapeshellarg($py) . ' ' . escapeshellarg($host) . ' ' . (int) $port;
    $command = 'if command -v python3 >/dev/null 2>&1; then exec python3 -c ' . $args . '; elif command -v python >/dev/null 2>&1; then exec python -c ' . $args
        . '; else echo "SIEMDB-NO-PYTHON" >&2; exit 127; fi';
    $pipes = [];
    $process = scan_hop_spawn($hop, [], $command, $pipes, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']]);
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);
    return ['process' => $process, 'in' => $pipes[0], 'out' => $pipes[1], 'err' => $pipes[2], 'buf' => '', 'hop' => $hop];
}

/** Wysyła datagram przez przekaźnik. */
function scan_hop_udp_send(array &$relay, string $packet): bool
{
    return @fwrite($relay['in'], pack('n', strlen($packet)) . $packet) !== false;
}

/** Czeka na datagram z przekaźnika (do $timeout s). Zwraca dane, '' po upływie czasu albo null, gdy przekaźnik padł. */
function scan_hop_udp_receive(array &$relay, float $timeout): ?string
{
    $deadline = microtime(true) + $timeout;
    while (true) {
        if (strlen($relay['buf']) >= 2) {
            $n = unpack('n', substr($relay['buf'], 0, 2))[1];
            if (strlen($relay['buf']) >= 2 + $n) {
                $data = substr($relay['buf'], 2, $n);
                $relay['buf'] = (string) substr($relay['buf'], 2 + $n);
                return $data;
            }
        }
        $left = $deadline - microtime(true);
        if ($left <= 0) {
            return '';
        }
        $read = [$relay['out']];
        $write = null;
        $except = null;
        if (!@stream_select($read, $write, $except, (int) floor($left), (int) (($left - floor($left)) * 1000000))) {
            continue;
        }
        $chunk = @fread($relay['out'], 65536);
        if ($chunk === false || ($chunk === '' && feof($relay['out']))) {
            return null;
        }
        $relay['buf'] .= $chunk;
    }
}

/** Powód, dla którego przekaźnik się zakończył (stderr ssh / brak Pythona). */
function scan_hop_udp_error(array $relay): string
{
    $err = trim((string) @stream_get_contents($relay['err']));
    if (str_contains($err, 'SIEMDB-NO-PYTHON')) {
        return 'na urządzeniu ' . $relay['hop']['name'] . ' nie ma Pythona - SNMP przez hop go wymaga';
    }
    return $err !== '' ? mb_substr((string) preg_replace('/\s+/', ' ', $err), 0, 200) : 'połączenie z ' . $relay['hop']['name'] . ' zakończone';
}

function scan_hop_udp_close(array &$relay): void
{
    foreach (['in', 'out', 'err'] as $p) {
        if (is_resource($relay[$p] ?? null)) {
            @fclose($relay[$p]);
        }
    }
    if (is_resource($relay['process'] ?? null)) {
        @proc_terminate($relay['process']);
        @proc_close($relay['process']);
    }
    $relay['process'] = null;
}
