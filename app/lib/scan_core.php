<?php

/**
 * Zdalne skanowanie urządzeń dodanych ręcznie w "Agenty skanujące".
 * Rdzeń: definicje typów, szyfrowanie haseł, SSH (sshpass + ssh), HTTP API, uruchomienie skanu.
 */

function scan_device_types(): array
{
    // connections: typ połączenia => domyślny port (pierwszy = domyślny)
    return [
        'esxi' => ['label' => 'VMware ESXi', 'icon' => 'fas fa-layer-group', 'connections' => ['ssh' => 22]],
        'proxmox' => ['label' => 'Proxmox VE', 'icon' => 'fas fa-layer-group', 'connections' => ['api' => 8006, 'ssh' => 22]],
        'linux' => ['label' => 'Linux', 'icon' => 'fab fa-linux', 'connections' => ['ssh' => 22, 'telnet' => 23]],
        'windows' => ['label' => 'Windows', 'icon' => 'fab fa-windows', 'connections' => ['ssh' => 22, 'winrm' => 5985]],
        'cisco' => ['label' => 'Cisco IOS / IOS-XE', 'icon' => 'fas fa-network-wired', 'connections' => ['ssh' => 22, 'telnet' => 23, 'snmp' => 161]],
        'mikrotik' => ['label' => 'MikroTik RouterOS', 'icon' => 'fas fa-route', 'connections' => ['ssh' => 22, 'api' => 443, 'telnet' => 23, 'snmp' => 161]],
        'fortigate' => ['label' => 'FortiGate', 'icon' => 'fas fa-shield-alt', 'connections' => ['api' => 443, 'ssh' => 22, 'telnet' => 23, 'snmp' => 161]],
        'snmp' => ['label' => t('Inne urządzenie sieciowe (SNMP)'), 'icon' => 'fas fa-broadcast-tower', 'connections' => ['snmp' => 161]],
    ];
}

function scan_connection_hint(string $deviceType, string $connection): string
{
    return match ("{$deviceType}/{$connection}") {
        'esxi/ssh' => t('Włącz SSH na ESXi (Host → Actions → Services → Enable SSH). Login zwykle root.'),
        'proxmox/api' => t('Login w formacie root@pam. Dla tokenu API: user@pam!nazwa-tokenu, a w haśle sekret tokenu.'),
        'proxmox/ssh' => t('Login root (albo użytkownik z sudo bez hasła).'),
        'linux/ssh' => t('Najlepiej root albo użytkownik z sudo bez hasła (pełniejsze dane: porty z procesami, firewall).'),
        'windows/ssh' => t('Wymaga OpenSSH Server w Windows i konta administratora. Hyper-V wykrywany automatycznie.'),
        'windows/winrm' => t('WinRM (zdalny PowerShell): port 5985 (HTTP, treść szyfrowana kluczem sesji) albo 5986 (HTTPS). Konto administratora; domenowe wpisz jako DOMENA\\login. Zbiera to samo co skan przez SSH, bez instalowania czegokolwiek w Windows.'),
        'cisco/ssh' => t('Najlepiej konto z privilege 15 (show running-config).'),
        'mikrotik/ssh' => t('Konto z grupą read wystarcza.'),
        'mikrotik/api' => t('REST API RouterOS 7 (www-ssl). Konto z grupą read wystarcza.'),
        'fortigate/api' => t('W polu hasła wpisz token REST API (System → Administrators → REST API Admin). Login opcjonalny.'),
        'fortigate/ssh' => t('Konto administratora (read-only wystarczy).'),
        'linux/telnet' => t('Telnet nie szyfruje – login i hasło idą przez sieć jawnym tekstem; używaj tylko tam, gdzie nie ma SSH. Zbiera to samo co skan przez SSH.'),
        'cisco/telnet' => t('Telnet nie szyfruje – hasło idzie jawnym tekstem. Jeśli konto nie ma privilege 15, skan próbuje „enable” tym samym hasłem.'),
        'mikrotik/telnet', 'fortigate/telnet' => t('Telnet nie szyfruje – hasło idzie jawnym tekstem; używaj tylko tam, gdzie nie ma SSH ani API.'),
        'cisco/snmp', 'mikrotik/snmp', 'fortigate/snmp', 'snmp/snmp' => t('v1 / v2c: w polu hasła wpisz community (login zostaje pusty). v3: login = użytkownik, hasło = hasło uwierzytelniania. SNMP daje mniej niż SSH / API: system, interfejsy, adresy, VLAN-y, ARP i sąsiadów LLDP – bez konfiguracji, tras i reguł.'),
        default => '',
    };
}

/* ---------- Szyfrowanie haseł ---------- */

function scan_secret_key(): string
{
    static $key = null;
    if ($key !== null) {
        return $key;
    }

    $env = getenv('SYSMON_SECRET_KEY');
    if ($env) {
        return $key = sodium_crypto_generichash($env, '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }

    $dir = dirname(__DIR__) . '/storage';
    $file = $dir . '/scan_secret.key';
    if (!is_file($file)) {
        if (!is_dir($dir) && !@mkdir($dir, 0770, true) && !is_dir($dir)) {
            throw new RuntimeException('Nie mogę utworzyć katalogu ' . $dir . ' na klucz szyfrujący.');
        }
        $handle = @fopen($file, 'x');
        if ($handle) {
            fwrite($handle, base64_encode(random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES)) . "\n");
            fclose($handle);
            @chmod($file, 0600);
        }
    }

    $raw = base64_decode(trim((string) @file_get_contents($file)), true);
    if (!$raw || strlen($raw) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        throw new RuntimeException('Nieprawidłowy klucz szyfrujący w ' . $file);
    }
    return $key = $raw;
}

function scan_encrypt(string $plain): string
{
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return 'v1:' . base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, scan_secret_key()));
}

function scan_decrypt(?string $encoded): string
{
    if (!$encoded) {
        return '';
    }
    if (!str_starts_with($encoded, 'v1:')) {
        throw new RuntimeException('Nieznany format zapisanego hasła.');
    }
    $raw = base64_decode(substr($encoded, 3), true);
    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
        throw new RuntimeException('Uszkodzone zapisane hasło.');
    }
    $plain = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), scan_secret_key());
    if ($plain === false) {
        throw new RuntimeException('Nie mogę odszyfrować hasła (zmieniony klucz w app/storage/scan_secret.key?). Wpisz hasło ponownie.');
    }
    return $plain;
}

/* ---------- Walidacja ---------- */

function scan_valid_host(string $host): bool
{
    return (bool) preg_match('/^(?=.{1,190}$)[A-Za-z0-9](?:[A-Za-z0-9.\-:]*[A-Za-z0-9])?$/', $host);
}

/* ---------- Log skanu ---------- */

function scan_log(array &$ctx, string $line): void
{
    $ctx['log'][] = '[' . date('H:i:s') . '] ' . $line;
}

/* ---------- SSH ---------- */

function scan_ssh_args(array $ctx): array
{
    $t = $ctx['target'];
    // Wspólne połączenie na cały skan (jedno logowanie): kolejne komendy idą tym samym, już zalogowanym połączeniem.
    $mux = empty($ctx['ssh_mux']) ? [] : ['-o', 'ControlMaster=auto', '-o', 'ControlPath=' . $ctx['ssh_mux'], '-o', 'ControlPersist=30'];
    // Hop: połączenie przez urządzenie pośredniczące (app/lib/scan_hop.php).
    $proxy = empty($ctx['hop']) ? [] : ['-o', 'ProxyCommand=' . scan_hop_proxy_command($ctx['hop'])];
    return [
        'sshpass', '-e',
        'ssh',
        ...$mux,
        ...$proxy,
        ...scan_ssh_common_options(),
        '-p', (string) (int) $t['port'],
        '-l', (string) $t['username'],
        '--', (string) $t['host'],
    ];
}

/** Opcje klienta SSH wspólne dla skanu i połączenia przez urządzenie pośredniczące. */
function scan_ssh_common_options(): array
{
    return [
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'LogLevel=ERROR',
        '-o', 'ConnectTimeout=12',
        '-o', 'ServerAliveInterval=15',
        '-o', 'ServerAliveCountMax=4',
        '-o', 'PubkeyAuthentication=no',
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'NumberOfPasswordPrompts=1',
        // Starsze switche/routery (Cisco IOS 12/15, stare FortiOS) używają przestarzałych algorytmów.
        '-o', 'KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1',
        '-o', 'HostKeyAlgorithms=+ssh-rsa',
        '-o', 'PubkeyAcceptedAlgorithms=+ssh-rsa',
        '-o', 'Ciphers=+aes128-cbc,aes256-cbc,3des-cbc',
    ];
}

/**
 * Wykonuje komendę przez SSH. Zwraca ['code' => int, 'stdout' => string, 'stderr' => string].
 * Hasło trafia do sshpass przez zmienną środowiskową, nie przez argumenty procesu.
 */
function scan_ssh_exec(array &$ctx, string $command, ?string $stdin = null, int $timeout = 120): array
{
    // Połączenie Telnet: te same komendy, inny transport (app/lib/telnet.php).
    if (($ctx['target']['connection_type'] ?? '') === 'telnet') {
        return scan_telnet_exec($ctx, $command, $stdin, $timeout);
    }
    // Połączenie WinRM (Windows, port 5985 / 5986): app/lib/winrm.php.
    if (($ctx['target']['connection_type'] ?? '') === 'winrm') {
        return scan_winrm_exec($ctx, $command, $stdin, $timeout);
    }
    $args = scan_ssh_args($ctx);
    if ($command !== '') {
        $args[] = $command;
    }

    $env = [
        'SSHPASS' => $ctx['secret'],
        'PATH' => getenv('PATH') ?: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'HOME' => sys_get_temp_dir(),
        'LANG' => 'C.UTF-8',
    ] + scan_hop_env($ctx);
    $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $process = proc_open($args, $descriptors, $pipes, null, $env);
    if (!is_resource($process)) {
        throw new RuntimeException('Nie mogę uruchomić klienta SSH (brak sshpass/ssh w kontenerze?).');
    }

    stream_set_blocking($pipes[0], false);
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);

    $stdout = '';
    $stderr = '';
    $toWrite = (string) $stdin;
    if ($toWrite === '') {
        fclose($pipes[0]);
        $pipes[0] = null;
    }
    $deadline = microtime(true) + $timeout;
    $timedOut = false;

    while (true) {
        $read = array_filter([$pipes[1], $pipes[2]], fn ($p) => is_resource($p) && !feof($p));
        $write = ($pipes[0] && $toWrite !== '') ? [$pipes[0]] : [];
        if (!$read && !$write) {
            break;
        }
        $except = null;
        $left = $deadline - microtime(true);
        if ($left <= 0) {
            $timedOut = true;
            break;
        }
        $ready = @stream_select($read, $write, $except, (int) min(1, ceil($left)), 0);
        if ($ready === false) {
            break;
        }
        foreach ($write as $w) {
            // Po odrzuconym logowaniu ssh kończy się przed wczytaniem skryptu - powód podaje kod wyjścia, nie ten zapis.
            $written = @fwrite($w, $toWrite, 65536);
            if ($written === false) {
                $toWrite = '';
            } else {
                $toWrite = (string) substr($toWrite, $written);
            }
            if ($toWrite === '') {
                fclose($pipes[0]);
                $pipes[0] = null;
            }
        }
        foreach ($read as $r) {
            $chunk = fread($r, 65536);
            if ($chunk === false || $chunk === '') {
                continue;
            }
            if ($r === $pipes[1]) {
                $stdout .= $chunk;
            } else {
                $stderr .= $chunk;
            }
            if (strlen($stdout) > 64 * 1024 * 1024) {
                $timedOut = true;
                break 2;
            }
        }
    }

    if ($timedOut) {
        proc_terminate($process, 9);
    }
    foreach ($pipes as $pipe) {
        if (is_resource($pipe)) {
            fclose($pipe);
        }
    }
    $code = proc_close($process);
    if ($timedOut) {
        throw new RuntimeException("Przekroczono czas {$timeout}s dla komendy SSH.");
    }

    $res = ['code' => $code, 'stdout' => $stdout, 'stderr' => $stderr];
    // Urządzenie nie obsługuje kilku komend na jednym połączeniu → ta i następne komendy osobnymi połączeniami, jak dawniej.
    if (!empty($ctx['ssh_mux']) && $code === 255 && trim($stdout) === '' && preg_match('/mux_client|ControlSocket|control socket|multiplex|Session open refused|open failed|administratively prohibited/i', $stderr)) {
        scan_log($ctx, 'Wspólne połączenie SSH nie zadziałało (' . mb_substr(trim(preg_replace('/\s+/', ' ', $stderr)), 0, 200) . ') - dalej osobne połączenia.');
        scan_ssh_mux_close($ctx);
        return scan_ssh_exec($ctx, $command, $stdin, $timeout);
    }
    // Połączenie albo logowanie nieudane: pełna odpowiedź urządzenia i diagnoza trafiają do logu skanu (raz na skan).
    if (in_array($code, [5, 6, 255], true) && trim($stdout) === '' && empty($ctx['ssh_diag_done']) && empty($ctx['no_ssh_diag'])) {
        $ctx['ssh_diag_done'] = true;
        try {
            scan_ssh_diagnose($ctx, $res);
        } catch (Throwable $e) {
            scan_log($ctx, 'Diagnoza SSH pominięta: ' . mb_substr($e->getMessage(), 0, 160));
        }
    }
    return $res;
}

/* ---------- Jedno połączenie SSH na cały skan ---------- */

/**
 * Włącza wspólne połączenie: pierwsza komenda loguje się i zostawia połączenie otwarte, kolejne z niego korzystają.
 * Routery (MikroTik) potrafią odrzucać kolejne logowania w krótkim czasie, a skan to kilka sesji pod rząd.
 * Gdy urządzenie zamyka połączenie po każdej komendzie, następna po prostu loguje się od nowa - nic się nie psuje.
 */
function scan_ssh_mux_open(array &$ctx): void
{
    $ctx['ssh_mux'] = sys_get_temp_dir() . '/sysmon-ssh-' . getmypid() . '-' . bin2hex(random_bytes(4));
}

/** Zamyka wspólne połączenie (koniec skanu albo urządzenie go nie obsługuje). */
function scan_ssh_mux_close(array &$ctx): void
{
    scan_telnet_close($ctx);
    if (function_exists('scan_winrm_close')) {
        scan_winrm_close($ctx);
    }
    if (function_exists('scan_hop_close')) {
        scan_hop_close($ctx);
    }
    if (empty($ctx['ssh_mux'])) {
        return;
    }
    $path = (string) $ctx['ssh_mux'];
    unset($ctx['ssh_mux']);
    if (file_exists($path)) {
        $t = $ctx['target'];
        $process = @proc_open(['timeout', '10', 'ssh', '-O', 'exit', '-o', 'ControlPath=' . $path, '-o', 'LogLevel=QUIET', '-p', (string) (int) $t['port'], '-l', (string) $t['username'], '--', (string) $t['host']],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if (is_resource($process)) {
            proc_close($process);
        }
        @unlink($path);
    }
}

/* ---------- Diagnoza nieudanego połączenia SSH: pełna odpowiedź urządzenia w logu skanu ---------- */

/**
 * Rozmowa z serwerem SSH bez próby logowania (metoda "none"): wersja serwera, klucz hosta, oferowane metody
 * logowania, baner. Nie wysyła hasła, więc nie dokłada kolejnej nieudanej próby do licznika urządzenia.
 */
function scan_ssh_probe(array $ctx): string
{
    // Bez sshpass; opcje podane jako pierwsze wygrywają z tymi ze scan_ssh_args (ssh bierze pierwsze wystąpienie).
    unset($ctx['ssh_mux']);     // sonda ma pokazać świeże zestawienie połączenia, nie korzystać z już otwartego
    $clean = array_slice(scan_ssh_args($ctx), 2);
    array_splice($clean, 1, 0, ['-o', 'LogLevel=DEBUG1', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'PreferredAuthentications=none']);
    array_unshift($clean, 'timeout', '25');
    $env = ['PATH' => getenv('PATH') ?: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME' => sys_get_temp_dir(), 'LANG' => 'C.UTF-8'] + scan_hop_env($ctx);
    $process = @proc_open($clean, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
    if (!is_resource($process)) {
        return '';
    }
    fclose($pipes[0]);
    stream_get_contents($pipes[1]);
    $err = (string) stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($process);
    return $err;
}

/** Opis zapisanego hasła bez ujawniania go: długość i cechy, przez które logowanie najczęściej się nie udaje. */
function scan_secret_fingerprint(string $secret): string
{
    $parts = [mb_strlen($secret) . ' znaków'];
    $parts[] = $secret !== trim($secret) ? 'UWAGA: spacja albo znak nowej linii na początku lub końcu' : 'bez spacji na początku i końcu';
    $parts[] = preg_match('/[^\x20-\x7e]/', $secret) ? 'UWAGA: zawiera znaki spoza ASCII (np. polskie litery) – część urządzeń ich nie przyjmuje' : 'tylko znaki ASCII';
    return implode(', ', $parts);
}

/** Dopisuje do logu skanu pełną odpowiedź z nieudanego połączenia, rozmowę z serwerem SSH i wniosek. Raz na skan. */
function scan_ssh_diagnose(array &$ctx, array $res): void
{
    $t = $ctx['target'];
    $stderr = trim(scan_clean_output((string) $res['stderr']));
    scan_log($ctx, '--- Diagnoza SSH: połączenie ' . $t['username'] . '@' . $t['host'] . ':' . $t['port'] . ' nieudane (kod ' . $res['code'] . ') ---');
    scan_log($ctx, 'Pełna odpowiedź klienta SSH / urządzenia:');
    foreach ($stderr === '' ? ['(pusta - urządzenie nic nie odpowiedziało)'] : explode("\n", mb_substr($stderr, 0, 6000)) as $line) {
        scan_log($ctx, '    ' . rtrim($line));
    }

    // Host w ogóle nie odpowiada - nie ma z kim rozmawiać, druga próba tylko wydłużyłaby skan.
    if (preg_match('/timed out|Connection refused|No route to host|unreachable|Could not resolve|Name or service not known/i', $stderr)) {
        scan_log($ctx, 'Wniosek: nie doszło do logowania - port SSH jest zamknięty, filtrowany albo adres jest nieosiągalny ze skanera (kontener wychodzi do sieci adresem tego komputera).');
        return;
    }

    $probe = scan_clean_output(scan_ssh_probe($ctx));
    $methods = null;
    if ($probe !== '') {
        scan_log($ctx, 'Rozmowa z serwerem SSH (bez wysyłania hasła):');
        foreach (explode("\n", trim($probe)) as $line) {
            if ($line === '' || preg_match('~^debug1: (Reading configuration|/etc/ssh/|identity file|Will attempt key|No more authentication methods|fd \d+ clearing)|^Warning: Permanently added|Permission denied \(~', $line)) {
                continue;
            }
            scan_log($ctx, '    ' . mb_substr(rtrim($line), 0, 300));
        }
        if (preg_match('/Authentications that can continue: (\S+)/', $probe, $m)) {
            $methods = explode(',', $m[1]);
        }
    }

    $methodsText = $methods ? implode(', ', $methods) : 'nieznane';
    if (stripos($stderr, 'Permission denied') !== false || (int) $res['code'] === 5) {
        if ($methods && !array_intersect($methods, ['password', 'keyboard-interactive'])) {
            scan_log($ctx, 'Wniosek: urządzenie nie oferuje logowania hasłem (dostępne metody: ' . $methodsText . '), a skaner loguje się hasłem. Włącz logowanie hasłem dla tego konta albo użyj konta, które je ma.');
        } else {
            scan_log($ctx, 'Wniosek: połączenie i szyfrowanie działają, urządzenie oferuje metody: ' . $methodsText . ', ale ODRZUCIŁO hasło użytkownika „' . $t['username'] . '”.');
            scan_log($ctx, 'Zapisane hasło: ' . scan_secret_fingerprint((string) $ctx['secret']) . '. Jest przechowywane i wysyłane bez zmian - znaki specjalne (! $ " \\ spacja) nie są modyfikowane.');
            if (($t['device_type'] ?? '') === 'mikrotik') {
                scan_log($ctx, 'MikroTik - najczęstsze powody odrzucenia poprawnego hasła:');
                scan_log($ctx, '    1. Konto ma wgrany klucz SSH (/user ssh-keys print). RouterOS domyślnie (/ip ssh, password-authentication=yes-if-no-key) nie przyjmuje wtedy hasła przez SSH - logowanie kluczem z własnego komputera działa, hasłem nie.');
                scan_log($ctx, '       Rozwiązanie: osobne konto dla skanera bez klucza albo /ip ssh set password-authentication=yes (starszy RouterOS: always-allow-password-login=yes).');
                scan_log($ctx, '    2. Konto ma ograniczenie adresów (/user print detail, pole address) i adres skanera się w nim nie mieści.');
                scan_log($ctx, '    3. Grupa konta nie ma uprawnienia ssh (/user group print).');
                scan_log($ctx, '    Dokładny powód zapisuje router: /log print where message~"login failure"');
            } else {
                scan_log($ctx, 'Sprawdź, czy z własnego komputera logujesz się hasłem, a nie kluczem: ssh -o PubkeyAuthentication=no ' . $t['username'] . '@' . $t['host']);
            }
        }
    } elseif (preg_match('/no matching (key exchange|host key|cipher|MAC)/i', $stderr)) {
        scan_log($ctx, 'Wniosek: urządzenie i skaner nie mają wspólnego algorytmu szyfrowania (bardzo stare albo nietypowo skonfigurowane SSH) - do logowania nie doszło.');
    } elseif (preg_match('/closed by remote host|Connection reset|kex_exchange_identification/i', $stderr)) {
        scan_log($ctx, 'Wniosek: urządzenie zerwało połączenie przed logowaniem - zwykle limit nowych połączeń SSH, reguła firewalla albo lista dozwolonych adresów usługi SSH (MikroTik: /ip service print, pole address).');
    } else {
        scan_log($ctx, 'Wniosek: błąd nie pasuje do typowych przyczyn - powyżej jest pełna odpowiedź urządzenia.');
    }
    scan_log($ctx, '--- koniec diagnozy SSH ---');
}

function scan_ssh_error(array $res): string
{
    if (str_starts_with(trim((string) $res['stderr']), 'Brak połączenia Telnet') || str_contains((string) $res['stderr'], 'Telnet') || str_contains((string) $res['stderr'], 'WinRM')) {
        return trim((string) $res['stderr']);
    }
    // Kody wyjścia sshpass
    $known = [
        5 => 'Błędny login lub hasło.',
        6 => 'Problem z kluczem hosta.',
        255 => 'Błąd połączenia SSH',
    ];
    $stderr = trim(preg_replace('/\s+/', ' ', $res['stderr']));
    if (stripos($stderr, 'Permission denied') !== false) {
        return 'Urządzenie odrzuciło logowanie hasłem (błędny login lub hasło albo logowanie hasłem wyłączone dla tego konta). Odpowiedź urządzenia: ' . mb_substr($stderr, 0, 300) . ' – pełna diagnoza w logu skanu.';
    }
    if (stripos($stderr, 'timed out') !== false || stripos($stderr, 'No route to host') !== false) {
        return 'Brak połączenia z ' . $stderr;
    }
    $base = $known[$res['code']] ?? ('Komenda SSH zakończona kodem ' . $res['code']);
    return $base . ($stderr !== '' ? ': ' . mb_substr($stderr, 0, 300) : '');
}

/** Wykonuje komendę i zwraca stdout, rzucając wyjątek przy błędzie połączenia/logowania. */
function scan_ssh_run(array &$ctx, string $command, bool $allowFail = false, int $timeout = 90): string
{
    $res = scan_ssh_exec($ctx, $command, null, $timeout);
    $out = scan_clean_output($res['stdout']);
    scan_log($ctx, '$ ' . $command . ' → kod ' . $res['code'] . ', ' . strlen($out) . ' B');
    if (in_array($res['code'], [5, 6, 255], true) || ($res['code'] !== 0 && !$allowFail && $out === '')) {
        throw new RuntimeException(scan_ssh_error($res));
    }
    return $out;
}

function scan_clean_output(string $out): string
{
    $out = preg_replace('/\e\[[0-9;?]*[A-Za-z]/', '', $out);   // kody ANSI
    $out = preg_replace('/--More--\s*\x08*/', '', $out);          // pager FortiGate/Cisco
    return str_replace(["\r\n", "\r"], "\n", (string) $out);
}

/* ---------- HTTP API ---------- */

function scan_http(array &$ctx, string $method, string $path, array $headers = [], ?string $body = null, array $opts = []): array
{
    $t = $ctx['target'];
    $scheme = $opts['scheme'] ?? 'https';
    $host = str_contains($t['host'], ':') && !str_starts_with($t['host'], '[') ? '[' . $t['host'] . ']' : $t['host'];
    $url = $scheme . '://' . $host . ':' . (int) $t['port'] . $path;

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => false,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => $opts['timeout'] ?? 60,
        CURLOPT_SSL_VERIFYPEER => (bool) $t['verify_tls'],
        CURLOPT_SSL_VERIFYHOST => $t['verify_tls'] ? 2 : 0,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_FOLLOWLOCATION => false,
    ]);
    if (isset($opts['userpwd'])) {
        curl_setopt($ch, CURLOPT_USERPWD, $opts['userpwd']);
        curl_setopt($ch, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
    }
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }
    $response = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = curl_error($ch);
    curl_close($ch);

    scan_log($ctx, $method . ' ' . $path . ' → HTTP ' . $status . ($error ? ' (' . $error . ')' : ''));
    if ($response === false) {
        throw new RuntimeException('Brak połączenia z API ' . $url . ': ' . $error);
    }
    if (in_array($status, [401, 403], true) && empty($opts['allow_fail'])) {
        throw new RuntimeException('API odrzuciło logowanie (HTTP ' . $status . '). Sprawdź login/hasło/token i uprawnienia.');
    }
    if ($status >= 400 && empty($opts['allow_fail'])) {
        throw new RuntimeException('API zwróciło HTTP ' . $status . ' dla ' . $path . ': ' . mb_substr(trim(strip_tags((string) $response)), 0, 200));
    }

    $json = json_decode((string) $response, true);
    return ['status' => $status, 'body' => (string) $response, 'json' => is_array($json) ? $json : null];
}

/* ---------- Uruchomienie skanu ---------- */

function scan_target_load(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM scan_targets WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}

/**
 * Skanuje jedno urządzenie i zapisuje wynik w bazie. Zwraca ['status', 'message', 'summary'].
 * Używane przez guzik "Aktualizuj", docelowo także przez crona.
 */
/** Sprawdza, czy port hosta odpowiada w krótkim czasie. Rzuca wyjątek z tym samym sensem co błąd połączenia. */
function scan_tcp_precheck(array &$ctx, string $host, int $port, string $label, float $timeout = 4.0): void
{
    $errno = 0;
    $errstr = '';
    $fp = @stream_socket_client('tcp://' . $host . ':' . $port, $errno, $errstr, $timeout);
    if ($fp === false) {
        $reason = trim($errstr) !== '' ? $errstr : 'brak odpowiedzi';
        scan_log($ctx, 'Szybki test portu ' . $port . ': ' . $reason . ' (' . $host . ').');
        throw new RuntimeException('Brak połączenia z ' . $label . ': ' . $host . ':' . $port . ' - ' . $reason . '.');
    }
    fclose($fp);
}

/**
 * Zamyka przebiegi, które zostały "running" po przerwanym skanie (np. restart kontenera w trakcie).
 * Wywoływać tylko wtedy, gdy nic innego nie skanuje (scan-all trzyma blokadę), inaczej ubije działający skan.
 */
/** Najdłuższy odstęp między skanami jednego urządzenia, jaki można ustawić (minuty). */
const SCAN_MIN_INTERVAL_MAX = 1440;

/** Minimalny odstęp (minuty) między automatycznymi skanami jednego urządzenia; 0 = bez ograniczenia. Ręczne „Aktualizuj” go pomija. */
function scan_min_interval_minutes(): int
{
    return max(0, min(SCAN_MIN_INTERVAL_MAX, setting_int('scan_min_interval_minutes', 10)));
}


/** Najwięcej skanów naraz, jakie można ustawić (na razie). */
const SCAN_PARALLEL_MAX = 500;

/** Ile urządzeń skanuje portal naraz (Ustawienia → Skanowanie urządzeń); każde w osobnym procesie. */
function scan_parallel_workers(): int
{
    return max(1, min(SCAN_PARALLEL_MAX, setting_int('scan_parallel_workers', 4)));
}

/**
 * Czy jest pamięć na kolejny proces skanu: MemAvailable co najmniej 10% pamięci serwera i nie mniej niż 512 MB.
 * Sprawdzane najwyżej raz na sekundę; bez /proc/meminfo zawsze tak.
 */
function scan_memory_allows_worker(): bool
{
    static $checked = 0.0, $ok = true;
    if (microtime(true) - $checked < 1.0) {
        return $ok;
    }
    $checked = microtime(true);
    $mem = [];
    foreach (@file('/proc/meminfo', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (preg_match('/^(MemTotal|MemAvailable):\s+(\d+)/', $line, $m)) {
            $mem[$m[1]] = (int) $m[2];
        }
    }
    if (empty($mem['MemTotal']) || !isset($mem['MemAvailable'])) {
        return $ok = true;
    }
    return $ok = $mem['MemAvailable'] >= max(512 * 1024, intdiv($mem['MemTotal'], 10));
}

/**
 * Ile procesów skanu naraz udźwignie baza: każdy ma własne połączenie, a 40 zostaje na panel, harmonogram i skan głęboki.
 * Ustawienie „Skanów naraz” nie ma górnej granicy, ale więcej procesów niż to i tak nie ruszy (zamiast błędów „Too many connections”).
 */
function scan_parallel_db_cap(): int
{
    static $cap = null;
    if ($cap === null) {
        try {
            $max = (int) (db()->query('SELECT @@max_connections')->fetchColumn() ?: 151);
        } catch (Throwable) {
            $max = 151;
        }
        $cap = max(1, $max - 40);
    }
    return $cap;
}

function scan_close_stale_runs(int $olderThanMinutes = 5): int
{
    $pdo = db();
    $stmt = $pdo->prepare("UPDATE scan_runs SET finished_at = NOW(), status = 'error', message = 'Przerwany - skan nie został dokończony (restart)' WHERE status = 'running' AND started_at < NOW() - INTERVAL ? MINUTE");
    $stmt->execute([$olderThanMinutes]);
    $closed = $stmt->rowCount();
    // Urządzenia, które nadal mają status "running" bez aktywnego przebiegu, dostają błąd zamiast wiecznego "w toku".
    $pdo->exec("UPDATE scan_targets t SET t.last_status = 'error', t.last_message = 'Przerwany - skan nie został dokończony (restart)' WHERE t.last_status = 'running' AND NOT EXISTS (SELECT 1 FROM scan_runs r WHERE r.scan_target_id = t.id AND r.status = 'running')");
    return $closed;
}

function scan_run_target(int $id): array
{
    @set_time_limit(900);
    ignore_user_abort(true);

    $pdo = db();
    $target = scan_target_load($id);
    if (!$target) {
        throw new RuntimeException('Nie znaleziono urządzenia #' . $id);
    }
    log_event('scan', 'start', 'Skan: ' . ($target['name'] ?? ('#' . $id)) . ' (' . ($target['host'] ?? '-') . ')', 'info', ['target_id' => $id]);
    if (!empty($target['probe_id'])) {
        // Urządzenie w sieci, której portal nie widzi: skan wykonuje sonda - zlecenie trafia do jej kolejki.
        scan_queue_request($id);
        return ['status' => 'ok', 'message' => 'Skan zlecony sondzie – wykona go przy najbliższym połączeniu z portalem (zwykle w ciągu minuty).', 'summary' => [], 'queued_for_probe' => true];
    }

    $pdo->prepare('UPDATE scan_targets SET last_status = "running", last_message = "Skan w toku..." WHERE id = ?')->execute([$id]);
    $pdo->prepare('INSERT INTO scan_runs (scan_target_id, started_at, status) VALUES (?, NOW(), "running")')->execute([$id]);
    $runId = (int) $pdo->lastInsertId();

    $ctx = ['target' => $target, 'secret' => '', 'log' => [], 'warnings' => []];
    $started = microtime(true);
    $result = ['status' => 'error', 'message' => '', 'summary' => [], 'linked_type' => null, 'linked_id' => null];

    try {
        $ctx['secret'] = scan_decrypt($target['secret_enc']);
        scan_log($ctx, 'Start: ' . $target['device_type'] . ' / ' . $target['connection_type'] . ' → ' . $target['host'] . ':' . $target['port']);
        scan_hop_require($ctx);
        if (!empty($ctx['hop'])) {
            // Hop: portal łączy się tylko z urządzeniem pośredniczącym - to jego port sprawdzamy.
            scan_tcp_precheck($ctx, (string) $ctx['hop']['host'], (int) $ctx['hop']['port'], 'SSH (' . $ctx['hop']['name'] . ')');
        } elseif ($target['connection_type'] === 'ssh') {
            // Szybki test portu: host, który nie odpowiada, kosztuje kilka sekund zamiast pełnego ConnectTimeout SSH.
            scan_tcp_precheck($ctx, (string) $target['host'], (int) $target['port'], 'SSH');
        }

        $handler = scan_handler_for($target);

        if ($target['connection_type'] === 'ssh' && ($target['device_type'] === 'mikrotik' || !empty($ctx['hop']))) {
            scan_ssh_mux_open($ctx);      // jedno logowanie na cały skan zamiast kilku pod rząd
        }
        $out = $handler($ctx);
        $result = array_merge($result, $out);

        // Skan otoczenia (opcja "Użyj tego urządzenia do skanowania otoczenia"): nigdy nie psuje wyniku skanu.
        if (!empty($target['discover_enabled']) && function_exists('discovery_run_for_target')) {
            try {
                $ctx['target']['linked_type'] = $result['linked_type'] ?? ($target['linked_type'] ?? null);
                $ctx['target']['linked_id'] = $result['linked_id'] ?? ($target['linked_id'] ?? null);
                $discovery = discovery_run_for_target($ctx);
                if ($discovery) {
                    $result['message'] .= ' ' . $discovery['message'];
                    $result['summary']['discovery'] = $discovery['summary'];
                }
            } catch (Throwable $e) {
                scan_log($ctx, 'Skan otoczenia przerwany: ' . $e->getMessage());
                $ctx['warnings'][] = 'Skan otoczenia nie powiódł się: ' . mb_substr($e->getMessage(), 0, 200);
            }
        }

        // Sieci dodatkowe: urządzenie samo przeszukuje sieci, do których ma trasę (np. za routerem z NAT).
        if (function_exists('discovery_sweep_collect') && discovery_sweep_networks($target) && !sweep_due($target)) {
            scan_log($ctx, 'Sieci dodatkowe: pominięte – ostatnie przeszukanie ' . $target['sweep_last_at'] . ', odstęp ' . sweep_effective($target)[1] . ' min.');
        } elseif (function_exists('discovery_sweep_collect') && discovery_sweep_networks($target)) {
            $ctx['target']['sweep_workers_run'] = sweep_effective($target)[0];
            try {
                $ctx['target']['linked_type'] = $result['linked_type'] ?? ($target['linked_type'] ?? null);
                $ctx['target']['linked_id'] = $result['linked_id'] ?? ($target['linked_id'] ?? null);
                $sweep = discovery_sweep_store($ctx, discovery_sweep_collect($ctx) ?? []);
                if ($sweep) {
                    $result['message'] .= ' ' . $sweep['message'];
                    $result['summary']['extra_networks'] = $sweep['summary'];
                }
            } catch (Throwable $e) {
                scan_log($ctx, 'Sieci dodatkowe przerwane: ' . $e->getMessage());
                $ctx['warnings'][] = 'Sieci dodatkowe nie powiodły się: ' . mb_substr($e->getMessage(), 0, 200);
            }
        }

        scan_apply_assign($pdo, $ctx, $target, $result);

        $result['status'] = $ctx['warnings'] ? 'warning' : 'ok';
        if ($ctx['warnings']) {
            $result['message'] .= ' Uwagi: ' . implode(' ', array_unique($ctx['warnings']));
        }
    } catch (Throwable $e) {
        $result['status'] = 'error';
        $result['message'] = $e->getMessage();
        scan_log($ctx, 'BŁĄD: ' . $e->getMessage());
    }
    scan_ssh_mux_close($ctx);

    $duration = (int) round((microtime(true) - $started) * 1000);
    scan_log($ctx, 'Koniec: ' . $result['status'] . ' w ' . round($duration / 1000, 1) . ' s');
    scan_finish_run($pdo, $target, $runId, $ctx, $result, $duration);

    return $result;
}

/** Funkcja skanująca dla typu urządzenia i połączenia (ta sama na portalu i na sondzie). */
function scan_handler_for(array $target): string
{
    return match ($target['device_type'] . '/' . $target['connection_type']) {
        'linux/ssh' => 'scan_host_linux_ssh',
        'esxi/ssh' => 'scan_host_esxi_ssh',
        'proxmox/ssh' => 'scan_host_proxmox_ssh',
        'proxmox/api' => 'scan_host_proxmox_api',
        'windows/ssh' => 'scan_host_windows_ssh',
        'cisco/ssh' => 'scan_net_cisco_ssh',
        'mikrotik/ssh' => 'scan_net_mikrotik_ssh',
        'mikrotik/api' => 'scan_net_mikrotik_api',
        'fortigate/ssh' => 'scan_net_fortigate_ssh',
        'fortigate/api' => 'scan_net_fortigate_api',
        'linux/telnet' => 'scan_host_linux_ssh',
        'windows/winrm' => 'scan_host_windows_ssh',
        'cisco/telnet' => 'scan_net_cisco_ssh',
        'mikrotik/telnet' => 'scan_net_mikrotik_ssh',
        'fortigate/telnet' => 'scan_net_fortigate_ssh',
        'cisco/snmp', 'mikrotik/snmp', 'fortigate/snmp', 'snmp/snmp' => 'scan_net_snmp',
        default => throw new RuntimeException('Połączenie ' . $target['connection_type'] . ' nie jest obsługiwane dla ' . $target['device_type'] . '.'),
    };
}

/** Przypisanie ustawione na urządzeniu (firma / projekt / system / tagi): dostaje je to, co skan znalazł, a czego jeszcze nie oznaczył. */
function scan_apply_assign(PDO $pdo, array &$ctx, array $target, array &$result): void
{
    if (!function_exists('scan_assign_apply')) {
        return;
    }
    try {
        $assigned = scan_assign_apply($pdo, $target, $result['linked_type'] ?? ($target['linked_type'] ?? null), ((int) ($result['linked_id'] ?? ($target['linked_id'] ?? 0))) ?: null);
        if ($assigned > 0) {
            $result['message'] .= ' Przypisanie urządzenia (firma / projekt / system / tagi) nadano nowo znalezionym: ' . $assigned . '.';
            $result['summary']['assigned'] = $assigned;
            scan_log($ctx, 'Przypisanie urządzenia nadano nowo znalezionym elementom: ' . $assigned);
        }
    } catch (Throwable $e) {
        scan_log($ctx, 'Przypisanie pominięte: ' . mb_substr($e->getMessage(), 0, 160));
    }
}

/** Zamknięcie przebiegu skanu: stan urządzenia, wpis w historii skanów, historia dostępności, przycięcie starych przebiegów. */
function scan_finish_run(PDO $pdo, array $target, int $runId, array &$ctx, array $result, int $duration): void
{
    $id = (int) $target['id'];
    log_event('scan', 'finish', 'Skan zakończony: ' . ($target['name'] ?? ('#' . $id)) . ' – ' . ($result['status'] ?? '?') . ' – ' . mb_substr((string) ($result['message'] ?? ''), 0, 300),
        ($result['status'] ?? '') === 'error' ? 'error' : 'info', ['target_id' => $id, 'duration_ms' => $duration]);
    $pdo->prepare('UPDATE scan_targets SET last_scan_at = NOW(), last_status = ?, last_message = ?, last_duration_ms = ?, linked_type = COALESCE(?, linked_type), linked_id = COALESCE(?, linked_id) WHERE id = ?')
        ->execute([$result['status'], mb_substr($result['message'], 0, 2000), $duration, $result['linked_type'], $result['linked_id'], $id]);
    $pdo->prepare('UPDATE scan_runs SET finished_at = NOW(), status = ?, message = ?, summary_json = ?, log_text = ? WHERE id = ?')
        ->execute([$result['status'], mb_substr($result['message'], 0, 2000), json_encode($result['summary'], JSON_UNESCAPED_UNICODE), implode("\n", $ctx['log']), $runId]);

    // Host z listy "Wykryte hosty" od razu wskazuje element, który powstał z tego skanu.
    if ($result['status'] !== 'error' && function_exists('discovery_link_scanned')) {
        try {
            discovery_link_scanned($pdo);
            if (function_exists('discovery_sync_known')) {
                discovery_sync_known($pdo);   // element właśnie zeskanowany: jego wykryte hosty dostają pewne dane
            }
        } catch (Throwable $e) {
            // powiązanie z otoczeniem nigdy nie psuje wyniku skanu
        }
    }

    // Historia dostępności: czy urządzenie w chwili skanu odpowiadało (pasek w polu "Stan", zakładka "Dostępność").
    if (function_exists('availability_after_scan')) {
        try {
            availability_after_scan($pdo, $target, $result);
        } catch (Throwable $e) {
            // historia dostępności nigdy nie psuje wyniku skanu
        }
    }

    // Automatyzacja: wyzwalacz "Wynik skanowania".
    if (function_exists('automation_emit')) {
        $linkedType = (string) ($result['linked_type'] ?? $target['linked_type'] ?? '');
        $linkedId = (int) ($result['linked_id'] ?? $target['linked_id'] ?? 0);
        automation_emit('scan.finished', ['target_id' => $id, 'name' => (string) ($target['name'] ?? ''), 'host' => (string) ($target['host'] ?? ''),
            'type' => (string) ($target['device_type'] ?? ''), 'status' => (string) ($result['status'] ?? ''), 'message' => mb_substr((string) ($result['message'] ?? ''), 0, 2000),
            'summary' => $result['summary'] ?? [], 'duration_ms' => $duration, 'element_type' => $linkedType ?: null, 'element_id' => $linkedId ?: null,
            'element' => $linkedType && $linkedId ? entity_display_name($linkedType, $linkedId) : null]);
    }

    // Historia: zostaje tyle ostatnich przebiegów na urządzenie, ile ustawiono w "Ustawienia" (domyślnie 20).
    $keepRuns = max(5, min(1000, function_exists('setting_int') ? setting_int('scan_runs_keep', 20) : 20));
    $pdo->prepare('DELETE FROM scan_runs WHERE scan_target_id = ? AND id < (SELECT min_id FROM (SELECT MIN(id) AS min_id FROM (SELECT id FROM scan_runs WHERE scan_target_id = ? ORDER BY id DESC LIMIT ' . $keepRuns . ') last_runs) x)')
        ->execute([$id, $id]);
}

function scan_summary_text(array $summary): string
{
    $labels = [
        'vms' => 'VM', 'interfaces' => 'interfejsy', 'vlans' => 'VLANy', 'ports' => 'porty', 'partitions' => 'partycje',
        'services' => 'usługi', 'packages' => 'pakiety', 'local_users' => 'konta', 'networks' => 'sieci', 'nodes' => 'węzły',
        'neighbors' => 'sąsiedzi',
    ];
    $parts = [];
    foreach ($labels as $key => $label) {
        if (isset($summary[$key])) {
            $parts[] = $label . ': ' . (int) $summary[$key];
        }
    }
    return implode(', ', $parts);
}

/** Ujednolicenie: lista z JSON (PowerShell potrafi zwrócić obiekt zamiast 1-elementowej tablicy). */
function scan_list(mixed $value): array
{
    if (!is_array($value)) {
        return $value === null || $value === '' ? [] : [$value];
    }
    return array_is_list($value) ? $value : [$value];
}


/* ====================== Kolejka skanów wykonywanych w tle ====================== */

/** Połączenia Telnet i SNMP oraz typ "inne urządzenie (SNMP)": rozszerzenie list wyboru i pola ustawień SNMP. */
function migrate_scan_connections(PDO $pdo): void
{
    $columns = [];
    foreach ($pdo->query('SHOW COLUMNS FROM scan_targets') as $row) {
        $columns[$row['Field']] = (string) $row['Type'];
    }
    $changes = [];
    if (!str_contains($columns['connection_type'] ?? '', "'winrm'")) {
        $changes[] = "MODIFY connection_type ENUM('ssh', 'api', 'telnet', 'snmp', 'winrm') NOT NULL DEFAULT 'ssh'";
    }
    if (!str_contains($columns['device_type'] ?? '', "'snmp'")) {
        $changes[] = "MODIFY device_type ENUM('esxi', 'proxmox', 'linux', 'windows', 'cisco', 'mikrotik', 'fortigate', 'snmp') NOT NULL";
    }
    foreach (['snmp_version' => 'VARCHAR(4) NULL', 'snmp_auth_proto' => 'VARCHAR(12) NULL', 'snmp_priv_proto' => 'VARCHAR(12) NULL', 'snmp_priv_enc' => 'TEXT NULL', 'extra_networks' => 'TEXT NULL', 'discovery_plan' => 'MEDIUMTEXT NULL', 'via_target_id' => 'INT NULL'] as $column => $definition) {
        if (!isset($columns[$column])) {
            $changes[] = "ADD COLUMN {$column} {$definition}";
        }
    }
    if ($changes) {
        try {
            $pdo->exec('ALTER TABLE scan_targets ' . implode(', ', $changes));
        } catch (Throwable $e) {
            // równoległe żądanie zrobiło to samo
        }
    }
}

function migrate_scan_queue(PDO $pdo): void
{
    try {
        $pdo->exec('ALTER TABLE scan_targets ADD COLUMN scan_requested_at DATETIME NULL');
    } catch (Throwable $e) {
        // kolumna już istnieje albo tabela powstanie w migracji bazowej
    }
}

function scan_storage_dir(): string
{
    $dir = dirname(__DIR__) . '/storage';
    if (!is_dir($dir)) {
        @mkdir($dir, 0770, true);
    }
    return $dir;
}

/** Czy proces harmonogramu działa (odświeża znacznik co kilka sekund) - tylko wtedy zlecenie w tle ma kto wykonać. */
function scan_scheduler_alive(): bool
{
    clearstatcache(true, scan_storage_dir() . '/scheduler-tick');
    $tick = @filemtime(scan_storage_dir() . '/scheduler-tick');
    return $tick !== false && time() - $tick < 60;
}

/** Zleca skan urządzenia: harmonogram wykona go w tle w ciągu kilku sekund. Zwraca false, gdy nie udało się zapisać zlecenia. */
function scan_queue_request(int $targetId): bool
{
    $stmt = db()->prepare('UPDATE scan_targets SET scan_requested_at = NOW() WHERE id = ?');
    $stmt->execute([$targetId]);
    return @touch(scan_storage_dir() . '/scan-queue.flag');
}

/** Stan skanów do odświeżania strony: [id => ['queued' => bool, 'status' => ..., 'at' => ...]]. */
function scan_queue_state(): array
{
    $out = [];
    foreach (db()->query('SELECT id, last_status, last_scan_at, scan_requested_at FROM scan_targets') as $row) {
        $out[(int) $row['id']] = ['queued' => $row['scan_requested_at'] !== null, 'status' => (string) $row['last_status'], 'at' => (string) $row['last_scan_at']];
    }
    return $out;
}


/* ====================== Urządzenia skanowane: zapis i opis typów dla formularzy ====================== */

/** Zapis urządzenia skanowanego zdalnie (dodanie albo edycja). */
/** Wybór „Kto skanuje” = agent relay: jego ID albo null. Nieistniejący agent to błąd. */
function scan_relay_choice(array $post): ?string
{
    $raw = (string) ($post['probe_id'] ?? '');
    if (!str_starts_with($raw, 'relay:')) {
        return null;
    }
    $agent = relay_clean_id(substr($raw, 6));
    $stmt = db()->prepare('SELECT 1 FROM relay_agents WHERE agent_id = ?');
    $stmt->execute([$agent]);
    if (!$stmt->fetchColumn()) {
        throw new RuntimeException(t('Wybrany agent relay nie istnieje.'));
    }
    return $agent;
}

/** Wpis sondy agenta relay (bez zmiany „ostatniego kontaktu” - tworzy go też pierwsza paczka od agenta). */
function scan_relay_probe_id(string $agent): int
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT id FROM scan_probes WHERE relay_agent_id = ?');
    $stmt->execute([$agent]);
    $id = $stmt->fetchColumn();
    if (!$id) {
        $pdo->prepare('INSERT INTO scan_probes (name, relay_agent_id, notes, created_at) VALUES (?, ?, ?, NOW())')->execute(['Agent ' . $agent, $agent, 'Agent relay']);
        $id = $pdo->lastInsertId();
    }
    return (int) $id;
}

/** Agent relay, który skanuje ten cel (jego sonda), albo null. */
function scan_target_relay_agent(array $target): ?string
{
    if (empty($target['probe_id'])) {
        return null;
    }
    $stmt = db()->prepare('SELECT relay_agent_id FROM scan_probes WHERE id = ?');
    $stmt->execute([(int) $target['probe_id']]);
    $agent = $stmt->fetchColumn();
    return $agent ? (string) $agent : null;
}

/**
 * Pole „Połączenie przez urządzenie”: urządzenie pośredniczące (Linux / Proxmox przez SSH) albo null. Sprawdza też,
 * czy ten cel sam nie pośredniczy (bez łańcuchów) i czy skaner pośredniczącego obsłuży to połączenie.
 */
function scan_target_hop_choice(array $post, int $id, string $connection, ?string $snmpVersion): ?array
{
    $viaId = (int) ($post['via_target_id'] ?? 0);
    if ($viaId <= 0) {
        return null;
    }
    if (!in_array($connection, SCAN_HOP_CONNECTIONS, true)) {
        throw new RuntimeException(t('Połączenie przez urządzenie działa dla SSH, Telnetu i SNMP.'));
    }
    if ($viaId === $id) {
        throw new RuntimeException(t('Urządzenie nie może łączyć się przez samo siebie.'));
    }
    $via = scan_target_load($viaId);
    if (!$via || !scan_hop_can_jump($via)) {
        throw new RuntimeException(t('Urządzenie pośredniczące musi być Linuksem albo Proxmoxem skanowanym przez SSH, który sam nie łączy się przez inne urządzenie.'));
    }
    if ($id > 0) {
        $children = db()->prepare('SELECT COUNT(*) FROM scan_targets WHERE via_target_id = ?');
        $children->execute([$id]);
        if ((int) $children->fetchColumn() > 0) {
            throw new RuntimeException(t('Przez to urządzenie łączą się inne - ono samo nie może iść przez kolejne urządzenie.'));
        }
    }
    if (scan_target_relay_agent($via) !== null && $connection === 'snmp' && $snmpVersion === '3') {
        throw new RuntimeException(t('SNMP v3 przez urządzenie skanowane przez agenta relay nie jest obsługiwane – użyj SNMP v2c albo SSH.'));
    }
    return $via;
}

/** Urządzenie pośredniczące może zmienić typ, połączenie albo skaner tylko wtedy, gdy nikt przez nie nie łączy się. */
function scan_target_hop_guard(int $id, array $fields): void
{
    if ($id <= 0) {
        return;
    }
    $children = db()->prepare('SELECT name FROM scan_targets WHERE via_target_id = ? ORDER BY name');
    $children->execute([$id]);
    $names = $children->fetchAll(PDO::FETCH_COLUMN);
    $before = scan_target_load($id);
    if (!$names || !$before) {
        return;
    }
    $changed = !scan_hop_can_jump($fields + $before) || (int) ($before['probe_id'] ?? 0) !== (int) ($fields['probe_id'] ?? 0);
    if ($changed) {
        throw new RuntimeException(t('Przez to urządzenie łączą się: {names}. Najpierw zmień im pole „Połączenie przez urządzenie” – dopiero potem typ, połączenie albo „Kto skanuje” tego urządzenia.', ['names' => implode(', ', array_slice($names, 0, 8))]));
    }
}

function agents_save_target(array $post, array $types): int
{
    $id = (int) ($post['target_id'] ?? 0);
    $deviceType = (string) ($post['device_type'] ?? '');
    $connection = (string) ($post['connection_type'] ?? '');
    $host = trim((string) ($post['host'] ?? ''));
    $port = (int) ($post['port'] ?? 0);
    $username = trim((string) ($post['username'] ?? ''));
    $password = (string) ($post['password'] ?? '');
    $name = trim((string) ($post['name'] ?? '')) ?: $host;

    if (!isset($types[$deviceType])) {
        throw new RuntimeException(t('Wybierz typ urządzenia.'));
    }
    if (!isset($types[$deviceType]['connections'][$connection])) {
        throw new RuntimeException(t('Typ połączenia {connection} nie jest obsługiwany dla', ['connection' => strtoupper($connection)]) . ' ' . $types[$deviceType]['label'] . '.');
    }
    if (!scan_valid_host($host)) {
        throw new RuntimeException(t('Nieprawidłowy adres IP / hostname.'));
    }
    if ($port < 1 || $port > 65535) {
        $port = $types[$deviceType]['connections'][$connection];
    }
    // SNMP: wersja i protokoły v3. Dla v1 / v2c login nie istnieje (hasłem jest community), v3 bez uwierzytelniania nie ma hasła.
    $snmp = ['snmp_version' => null, 'snmp_auth_proto' => null, 'snmp_priv_proto' => null];
    if ($connection === 'snmp') {
        $snmp['snmp_version'] = in_array((string) ($post['snmp_version'] ?? ''), ['1', '2c', '3'], true) ? (string) $post['snmp_version'] : '2c';
        if ($snmp['snmp_version'] === '3') {
            $auth = strtoupper((string) ($post['snmp_auth_proto'] ?? ''));
            $priv = strtoupper((string) ($post['snmp_priv_proto'] ?? ''));
            $snmp['snmp_auth_proto'] = isset(snmp_auth_protocols()[$auth]) ? $auth : null;
            $snmp['snmp_priv_proto'] = $snmp['snmp_auth_proto'] !== null && isset(snmp_priv_protocols()[$priv]) ? $priv : null;
            if ($snmp['snmp_auth_proto'] !== null && $password !== '' && strlen($password) < 8) {
                throw new RuntimeException(t('SNMP v3: hasło uwierzytelniania musi mieć co najmniej 8 znaków.'));
            }
        }
    }
    $noLogin = ($deviceType === 'fortigate' && $connection === 'api') || ($connection === 'snmp' && $snmp['snmp_version'] !== '3');
    $noSecret = $connection === 'snmp' && $snmp['snmp_version'] === '3' && $snmp['snmp_auth_proto'] === null;
    if ($username === '' && !$noLogin) {
        throw new RuntimeException($connection === 'snmp' ? t('Podaj nazwę użytkownika SNMP v3.') : t('Podaj login.'));
    }
    // Połączenie przez urządzenie (hop): skanuje ten sam skaner, co urządzenie pośredniczące (portal, sonda albo agent relay).
    $via = scan_target_hop_choice($post, $id, $connection, $snmp['snmp_version']);
    if ($via !== null) {
        $viaRelay = scan_target_relay_agent($via);
        $post['probe_id'] = $viaRelay !== null ? 'relay:' . $viaRelay : (string) (int) ($via['probe_id'] ?? 0);
        if ($viaRelay !== null) {
            $post['secret_on_probe'] = '';
        }
    }
    // Kto skanuje: portal (0), sonda stojąca w sieci urządzenia albo agent relay („relay:ID”). Hasło może zostać tylko na sondzie - wtedy portal go nie przechowuje.
    $relayAgent = scan_relay_choice($post);
    if ($relayAgent !== null && $via !== null) {
        if (!filter_var($host, FILTER_VALIDATE_IP)) {
            throw new RuntimeException(t('Urządzenie skanowane przez agenta relay musi mieć adres IP.'));
        }
        $probeId = scan_relay_probe_id($relayAgent);
        $hasCred = db()->prepare('SELECT password_enc FROM relay_credentials WHERE agent_id = ? AND ip = ?');
        $hasCred->execute([$relayAgent, $host]);
        if ($password === '' && !$noSecret && !$hasCred->fetchColumn()) {
            throw new RuntimeException(t('Podaj hasło (albo token API).'));
        }
    } elseif ($relayAgent !== null) {
        if (!in_array($deviceType, RELAY_DEVICE_TYPES, true) || !in_array($connection, ['ssh', 'api'], true)) {
            throw new RuntimeException(t('Agent relay skanuje tylko ESXi, Proxmox, Linux, Windows, Cisco, MikroTik i FortiGate przez SSH albo API.'));
        }
        if (!filter_var($host, FILTER_VALIDATE_IP)) {
            throw new RuntimeException(t('Urządzenie skanowane przez agenta relay musi mieć adres IP.'));
        }
        $probeId = scan_relay_probe_id($relayAgent);
        $hasCred = db()->prepare('SELECT password_enc FROM relay_credentials WHERE agent_id = ? AND ip = ?');
        $hasCred->execute([$relayAgent, $host]);
        if ($password === '' && !$hasCred->fetchColumn()) {
            throw new RuntimeException(t('Podaj hasło (albo token API).'));
        }
        $post['secret_on_probe'] = '';
    } else {
        $probeId = (int) ($post['probe_id'] ?? 0);
    }
    if ($probeId > 0 && $relayAgent === null) {
        $probeExists = db()->prepare('SELECT 1 FROM scan_probes WHERE id = ?');
        $probeExists->execute([$probeId]);
        if (!$probeExists->fetchColumn()) {
            throw new RuntimeException(t('Wybrana sonda nie istnieje.'));
        }
    }
    $secretOnProbe = $probeId > 0 && !empty($post['secret_on_probe']);
    if ($id === 0 && $password === '' && !$secretOnProbe && !$noSecret && $relayAgent === null) {
        throw new RuntimeException($connection === 'snmp' ? t('Podaj community (v1 / v2c) albo hasło uwierzytelniania (v3).') : t('Podaj hasło (albo token API).'));
    }

    $pdo = db();
    $fields = [
        'name' => mb_substr($name, 0, 190),
        'device_type' => $deviceType,
        'host' => $host,
        'port' => $port,
        'connection_type' => $connection,
        'username' => mb_substr($username, 0, 190),
        'verify_tls' => !empty($post['verify_tls']) ? 1 : 0,
        'discover_enabled' => !empty($post['discover_enabled']) ? 1 : 0,
        'extra_networks' => scan_target_extra_networks($post, $deviceType, $connection),
        'sweep_workers' => scan_limit_post($post, 'sweep_workers', 1, SWEEP_WORKERS_MAX),
        'sweep_interval_minutes' => scan_limit_post($post, 'sweep_interval_minutes', 0, INTERVAL_MAX_MINUTES),
        'via_target_id' => $via !== null ? (int) $via['id'] : null,
        'notes' => trim((string) ($post['notes'] ?? '')) ?: null,
        'probe_id' => $probeId > 0 ? $probeId : null,
        'secret_on_probe' => $secretOnProbe ? 1 : 0,
    ] + $snmp;
    scan_target_hop_guard($id, $fields);
    $privPassword = (string) ($post['snmp_priv_password'] ?? '');
    if ($snmp['snmp_priv_proto'] === null || !empty($post['snmp_priv_clear'])) {
        $fields['snmp_priv_enc'] = null;
    } elseif ($privPassword !== '') {
        $fields['snmp_priv_enc'] = scan_encrypt($privPassword);
    }
    // Cel przeniesiony z agenta relay (inny agent, adres albo port): stare dane logowania znikają z tamtego agenta.
    if ($id > 0 && ($before = scan_target_load($id)) && ($oldRelay = scan_target_relay_agent($before)) !== null
        && ($oldRelay !== $relayAgent || (string) $before['host'] !== $host || (int) $before['port'] !== $port)) {
        db()->prepare('DELETE FROM relay_credentials WHERE agent_id = ? AND ip = ? AND port = ?')->execute([$oldRelay, (string) $before['host'], (int) $before['port']]);
    }
    if ($relayAgent !== null) {
        // Hasło agenta relay leży w jego danych dostępowych (relay_credentials) - tam, skąd agent je pobiera.
        relay_save_credential(['agent_id' => $relayAgent, 'ip' => $host, 'port' => $port, 'device_type' => $deviceType, 'connection_type' => $connection,
            'username' => $username, 'password' => $password, 'verify_tls' => !empty($post['verify_tls']), 'hop' => $via !== null]);
        $fields['secret_enc'] = '';
    } elseif ($secretOnProbe) {
        $fields['secret_enc'] = '';     // hasło zna tylko sonda - z portalu znika także wcześniej zapisane
    } elseif ($password !== '') {
        $fields['secret_enc'] = scan_encrypt($password);
    } elseif ($id > 0) {
        $before = scan_target_load($id);
        if ($before && !empty($before['secret_on_probe'])) {
            throw new RuntimeException(t('Hasło było trzymane tylko na sondzie – podaj je, żeby zapisać w portalu.'));
        }
    }
    // Firma → projekt / system / tagi: nadawane wszystkiemu, co ten skan znajdzie.
    $assign = scan_assign_from_post($post);
    $fields += $assign;
    // Aktywny: z formularza. Bez pola w formularzu (np. skan z ofert SNMP) nowe urządzenie jest aktywne, a edycja zostawia stan bez zmian.
    if (!empty($post['enabled_form'])) {
        $fields['enabled'] = !empty($post['enabled']) ? 1 : 0;
    } elseif ($id === 0) {
        $fields['enabled'] = 1;
    }

    if ($id > 0) {
        $old = scan_target_load($id);
        if ($old && scan_assign_values($old) != scan_assign_values($assign)) {
            scan_assign_forget($pdo, $id);     // zmienione przypisanie: przy najbliższym skanie dostanie je wszystko od nowa
        }
        $sets = implode(', ', array_map(fn ($f) => "{$f} = :{$f}", array_keys($fields)));
        $fields['id'] = $id;
        $pdo->prepare("UPDATE scan_targets SET {$sets} WHERE id = :id")->execute($fields);
        return $id;
    }

    $cols = array_keys($fields);
    $pdo->prepare('INSERT INTO scan_targets (' . implode(', ', $cols) . ') VALUES (:' . implode(', :', $cols) . ')')->execute($fields);
    return (int) $pdo->lastInsertId();
}

/** Sieci dodatkowe z formularza celu skanu: sprawdzone i znormalizowane, jedna w wierszu (null = brak). */
function scan_target_extra_networks(array $post, string $deviceType, string $connection): ?string
{
    $list = discovery_sweep_parse((string) ($post['extra_networks'] ?? ''));
    if ($list && (!in_array($deviceType, DISCOVERY_SWEEP_TYPES, true) || $connection !== 'ssh')) {
        throw new RuntimeException(t('Sieci dodatkowe przeszukuje tylko Linux i Proxmox skanowany przez SSH.'));
    }
    return $list ? implode("\n", $list) : null;
}

/** Typy urządzeń dla skryptu formularza (połączenia z domyślnymi portami i podpowiedzi) - window.SYSMON_SCAN_TYPES. */
function scan_types_for_js(): array
{
    $out = [];
    foreach (scan_device_types() as $key => $type) {
        $names = array_keys($type['connections']);
        $out[$key] = ['connections' => $type['connections'], 'hints' => array_map(fn ($c) => scan_connection_hint($key, $c), array_combine($names, $names))];
    }
    return $out;
}
