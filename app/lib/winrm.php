<?php

/**
 * WinRM (zdalne zarządzanie Windows, port 5985 / 5986) - własny klient w PHP, bez dodatkowych programów.
 *
 *  - logowanie NTLMv2 (nagłówek Negotiate), konto lokalne albo domenowe (DOMENA\login, login@domena),
 *  - port 5985 (HTTP): treść każdej wiadomości jest szyfrowana kluczem sesji NTLM, tak jak wymaga tego Windows
 *    w ustawieniach domyślnych (AllowUnencrypted = false); hasło nigdy nie idzie przez sieć,
 *  - port 5986 (HTTPS): szyfruje TLS, wiadomości idą zwykłym SOAP-em,
 *  - powłoka WinRS: uruchomienie polecenia, wejście (stdin), odbiór stdout / stderr i kodu wyjścia.
 *
 * Używane przez skan Windows tak samo jak SSH: scan_ssh_exec() kieruje tu połączenia typu "winrm".
 */

const WINRM_SHELL_URI = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd';
const WINRM_NS_SHELL = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell';

/* ====================== RC4 ze stanem (NTLM szyfruje kolejne wiadomości jednym strumieniem) ====================== */

function winrm_rc4_init(string $key): array
{
    $s = range(0, 255);
    $j = 0;
    $len = strlen($key);
    for ($i = 0; $i < 256; $i++) {
        $j = ($j + $s[$i] + ord($key[$i % $len])) & 255;
        [$s[$i], $s[$j]] = [$s[$j], $s[$i]];
    }
    return ['s' => $s, 'i' => 0, 'j' => 0];
}

function winrm_rc4(array &$state, string $data): string
{
    $s = $state['s'];
    $i = $state['i'];
    $j = $state['j'];
    $out = '';
    $len = strlen($data);
    for ($offset = 0; $offset < $len; $offset += 4096) {
        $chunk = substr($data, $offset, 4096);
        $n = strlen($chunk);
        $stream = '';
        for ($k = 0; $k < $n; $k++) {
            $i = ($i + 1) & 255;
            $a = $s[$i];
            $j = ($j + $a) & 255;
            $b = $s[$j];
            $s[$i] = $b;
            $s[$j] = $a;
            $stream .= chr($s[($a + $b) & 255]);
        }
        $out .= $chunk ^ $stream;
    }
    $state = ['s' => $s, 'i' => $i, 'j' => $j];
    return $out;
}

/* ====================== NTLMv2 ====================== */

const NTLM_FLAG_UNICODE = 0x00000001;
const NTLM_FLAG_REQUEST_TARGET = 0x00000004;
const NTLM_FLAG_SIGN = 0x00000010;
const NTLM_FLAG_SEAL = 0x00000020;
const NTLM_FLAG_NTLM = 0x00000200;
const NTLM_FLAG_ALWAYS_SIGN = 0x00008000;
const NTLM_FLAG_EXTENDED_SECURITY = 0x00080000;
const NTLM_FLAG_TARGET_INFO = 0x00800000;
const NTLM_FLAG_128 = 0x20000000;
const NTLM_FLAG_KEY_EXCH = 0x40000000;
const NTLM_FLAG_56 = 0x80000000;

function winrm_utf16(string $text): string
{
    return mb_convert_encoding($text, 'UTF-16LE', 'UTF-8');
}

/** Rozdziela login na [użytkownik, domena]: DOMENA\login, login@domena (UPN zostaje w całości jako użytkownik) albo sam login. */
function winrm_split_user(string $login): array
{
    $login = trim($login);
    if (str_contains($login, '\\')) {
        [$domain, $user] = explode('\\', $login, 2);
        return [$user, $domain === '.' ? '' : $domain];
    }
    return [$login, ''];
}

function ntlm_negotiate_message(): string
{
    $flags = NTLM_FLAG_UNICODE | NTLM_FLAG_REQUEST_TARGET | NTLM_FLAG_SIGN | NTLM_FLAG_SEAL | NTLM_FLAG_NTLM | NTLM_FLAG_ALWAYS_SIGN
        | NTLM_FLAG_EXTENDED_SECURITY | NTLM_FLAG_TARGET_INFO | NTLM_FLAG_128 | NTLM_FLAG_KEY_EXCH | NTLM_FLAG_56;
    return "NTLMSSP\0" . pack('V', 1) . pack('V', $flags) . pack('vvV', 0, 0, 32) . pack('vvV', 0, 0, 32);
}

/** Rozbiera wiadomość CHALLENGE serwera: ['flags', 'challenge', 'target_info' (surowe), 'timestamp' (8 bajtów albo null), 'target_name']. */
function ntlm_parse_challenge(string $message): array
{
    if (strlen($message) < 48 || !str_starts_with($message, "NTLMSSP\0") || unpack('V', substr($message, 8, 4))[1] !== 2) {
        throw new RuntimeException('Serwer przysłał nieprawidłową odpowiedź NTLM.');
    }
    $flags = unpack('V', substr($message, 20, 4))[1];
    $field = function (int $offset) use ($message): string {
        $f = unpack('vlen/vmax/Voffset', substr($message, $offset, 8));
        return $f['len'] > 0 ? (string) substr($message, $f['offset'], $f['len']) : '';
    };
    $info = $field(40);
    $timestamp = null;
    for ($pos = 0; $pos + 4 <= strlen($info);) {
        $av = unpack('vid/vlen', substr($info, $pos, 4));
        if ($av['id'] === 0) {
            break;
        }
        if ($av['id'] === 7 && $av['len'] === 8) {
            $timestamp = substr($info, $pos + 4, 8);
        }
        $pos += 4 + $av['len'];
    }
    return ['flags' => $flags, 'challenge' => substr($message, 24, 8), 'target_info' => $info, 'timestamp' => $timestamp,
        'target_name' => mb_convert_encoding($field(12), 'UTF-8', 'UTF-16LE')];
}

/** NTOWFv2: klucz odpowiedzi z hasła, użytkownika i domeny. */
function ntlm_ntowf_v2(string $user, string $domain, string $password): string
{
    return hash_hmac('md5', winrm_utf16(mb_strtoupper($user, 'UTF-8') . $domain), hash('md4', winrm_utf16($password), true), true);
}

/** Dopisuje do pól serwera znacznik "wiadomość ma podpis MIC" (MsvAvFlags, bit 0x2). */
function ntlm_target_info_with_mic(string $info): string
{
    $out = '';
    $done = false;
    for ($pos = 0; $pos + 4 <= strlen($info);) {
        $av = unpack('vid/vlen', substr($info, $pos, 4));
        if ($av['id'] === 0) {
            break;
        }
        $value = substr($info, $pos + 4, $av['len']);
        if ($av['id'] === 6 && $av['len'] === 4) {
            $value = pack('V', unpack('V', $value)[1] | 0x2);
            $done = true;
        }
        $out .= pack('vv', $av['id'], strlen($value)) . $value;
        $pos += 4 + $av['len'];
    }
    if (!$done) {
        $out .= pack('vv', 6, 4) . pack('V', 0x2);
    }
    return $out . pack('vv', 0, 0);
}

/**
 * Buduje wiadomość AUTHENTICATE (NTLMv2). Zwraca ['message', 'session_key' (do podpisywania i szyfrowania), 'flags'].
 * $fixed = ['client_challenge', 'session_key', 'timestamp'] pozwala podać wartości z góry (testy na wektorach ze specyfikacji).
 */
function ntlm_authenticate_message(string $negotiate, string $challengeMessage, string $user, string $domain, string $password, string $workstation = '', array $fixed = []): array
{
    $challenge = ntlm_parse_challenge($challengeMessage);
    $flags = $challenge['flags'];
    $clientChallenge = $fixed['client_challenge'] ?? random_bytes(8);
    $withMic = $challenge['timestamp'] !== null && empty($fixed['no_mic']);
    $timestamp = $fixed['timestamp'] ?? $challenge['timestamp'];
    if ($timestamp === null) {
        // FILETIME: setki nanosekund od 1601-01-01
        $timestamp = pack('P', (int) ((microtime(true) + 11644473600) * 10000000));
    }
    $targetInfo = $withMic ? ntlm_target_info_with_mic($challenge['target_info']) : $challenge['target_info'];

    $responseKey = ntlm_ntowf_v2($user, $domain, $password);
    $temp = "\x01\x01" . str_repeat("\0", 6) . $timestamp . $clientChallenge . str_repeat("\0", 4) . $targetInfo . str_repeat("\0", 4);
    $proof = hash_hmac('md5', $challenge['challenge'] . $temp, $responseKey, true);
    $ntResponse = $proof . $temp;
    // Gdy serwer podał czas, odpowiedź LM jest pusta (same zera) - tak robi Windows.
    $lmResponse = $challenge['timestamp'] !== null && empty($fixed['lm'])
        ? str_repeat("\0", 24)
        : hash_hmac('md5', $challenge['challenge'] . $clientChallenge, $responseKey, true) . $clientChallenge;
    $sessionBaseKey = hash_hmac('md5', $proof, $responseKey, true);

    if ($flags & NTLM_FLAG_KEY_EXCH) {
        $sessionKey = $fixed['session_key'] ?? random_bytes(16);
        $rc4 = winrm_rc4_init($sessionBaseKey);
        $encryptedKey = winrm_rc4($rc4, $sessionKey);
    } else {
        $sessionKey = $sessionBaseKey;
        $encryptedKey = '';
    }

    $domainBytes = winrm_utf16($domain);
    $userBytes = winrm_utf16($user);
    $workstationBytes = winrm_utf16($workstation);
    $offset = 88;   // nagłówek z polem wersji (8) i podpisem MIC (16)
    $fields = '';
    $payload = '';
    foreach ([$lmResponse, $ntResponse, $domainBytes, $userBytes, $workstationBytes, $encryptedKey] as $part) {
        $fields .= pack('vvV', strlen($part), strlen($part), $offset + strlen($payload));
        $payload .= $part;
    }
    $head = "NTLMSSP\0" . pack('V', 3) . $fields . pack('V', $flags) . str_repeat("\0", 8);
    $message = $head . str_repeat("\0", 16) . $payload;
    if ($withMic) {
        $mic = hash_hmac('md5', $negotiate . $challengeMessage . $message, $sessionKey, true);
        $message = $head . $mic . $payload;
    }
    return ['message' => $message, 'session_key' => $sessionKey, 'flags' => $flags, 'proof' => $proof, 'session_base_key' => $sessionBaseKey];
}

/** Klucze podpisu i szyfrowania sesji (rozszerzone zabezpieczenia sesji NTLM2) dla obu kierunków. */
function ntlm_session_keys(string $sessionKey, int $flags): array
{
    $sealBase = ($flags & NTLM_FLAG_128) ? $sessionKey : (($flags & NTLM_FLAG_56) ? substr($sessionKey, 0, 7) : substr($sessionKey, 0, 5));
    return [
        'client_sign' => md5($sessionKey . "session key to client-to-server signing key magic constant\0", true),
        'server_sign' => md5($sessionKey . "session key to server-to-client signing key magic constant\0", true),
        'client_seal' => md5($sealBase . "session key to client-to-server sealing key magic constant\0", true),
        'server_seal' => md5($sealBase . "session key to server-to-client sealing key magic constant\0", true),
    ];
}

/** Kontekst szyfrowania po zalogowaniu. $asServer = true daje stronę serwera (symulator w testach). */
function ntlm_security_context(string $sessionKey, int $flags, bool $asServer = false): array
{
    $keys = ntlm_session_keys($sessionKey, $flags);
    [$out, $in] = $asServer ? ['server', 'client'] : ['client', 'server'];
    return [
        'sign_out' => $keys[$out . '_sign'], 'sign_in' => $keys[$in . '_sign'],
        'rc4_out' => winrm_rc4_init($keys[$out . '_seal']), 'rc4_in' => winrm_rc4_init($keys[$in . '_seal']),
        'seq_out' => 0, 'seq_in' => 0, 'key_exch' => (bool) ($flags & NTLM_FLAG_KEY_EXCH),
    ];
}

/** Szyfruje i podpisuje wiadomość: [podpis (16 bajtów), zaszyfrowana treść]. */
function ntlm_seal(array &$context, string $plain): array
{
    $sealed = winrm_rc4($context['rc4_out'], $plain);
    $seq = pack('V', $context['seq_out']++);
    $checksum = substr(hash_hmac('md5', $seq . $plain, $context['sign_out'], true), 0, 8);
    if ($context['key_exch']) {
        $checksum = winrm_rc4($context['rc4_out'], $checksum);
    }
    return [pack('V', 1) . $checksum . $seq, $sealed];
}

/** Odszyfrowuje wiadomość drugiej strony i sprawdza podpis. Rzuca wyjątek, gdy podpis się nie zgadza. */
function ntlm_unseal(array &$context, string $signature, string $sealed): string
{
    $plain = winrm_rc4($context['rc4_in'], $sealed);
    $seq = pack('V', $context['seq_in']++);
    $expected = substr(hash_hmac('md5', $seq . $plain, $context['sign_in'], true), 0, 8);
    $received = substr($signature, 4, 8);
    if ($context['key_exch']) {
        $received = winrm_rc4($context['rc4_in'], $received);
    }
    if (strlen($signature) !== 16 || !hash_equals($expected, $received)) {
        throw new RuntimeException('Podpis odpowiedzi WinRM się nie zgadza (uszkodzona albo podmieniona wiadomość).');
    }
    return $plain;
}

/* ====================== HTTP na jednym połączeniu (NTLM uwierzytelnia połączenie, nie żądanie) ====================== */

function winrm_http_open(string $host, int $port, bool $tls, float $timeout = 10): mixed
{
    $address = (str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . $port;
    $context = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]]);
    $socket = @stream_socket_client(($tls ? 'ssl://' : 'tcp://') . $address, $errno, $error, $timeout, STREAM_CLIENT_CONNECT, $context);
    if (!$socket) {
        throw new RuntimeException('Brak połączenia z WinRM ' . $host . ':' . $port . ' - ' . ($error ?: 'port nie odpowiada'), 255);
    }
    return $socket;
}

/** Wysyła żądanie POST i czyta odpowiedź: ['status', 'headers' => [nazwa małymi literami => [wartości]], 'body']. */
function winrm_http_post(mixed $socket, string $host, int $port, array $headers, string $body, float $timeout): array
{
    $request = "POST /wsman HTTP/1.1\r\nHost: {$host}:{$port}\r\nUser-Agent: SysMon-CMDB\r\nConnection: Keep-Alive\r\nContent-Length: " . strlen($body) . "\r\n";
    foreach ($headers as $name => $value) {
        $request .= $name . ': ' . $value . "\r\n";
    }
    $request .= "\r\n" . $body;
    $deadline = microtime(true) + $timeout;
    for ($sent = 0; $sent < strlen($request);) {
        $n = @fwrite($socket, substr($request, $sent, 65536));
        if ($n === false || $n === 0) {
            throw new RuntimeException('Połączenie WinRM zostało zerwane przy wysyłaniu.', 255);
        }
        $sent += $n;
    }
    $readLine = function () use ($socket, $deadline): string {
        stream_set_timeout($socket, max(1, (int) ceil($deadline - microtime(true))));
        $line = fgets($socket, 65536);
        if ($line === false) {
            throw new RuntimeException(microtime(true) >= $deadline ? 'WinRM nie odpowiedział w wyznaczonym czasie.' : 'Połączenie WinRM zostało zamknięte przez serwer.', 255);
        }
        return $line;
    };
    $readBytes = function (int $count) use ($socket, $deadline): string {
        $data = '';
        while (strlen($data) < $count) {
            stream_set_timeout($socket, max(1, (int) ceil($deadline - microtime(true))));
            $chunk = fread($socket, min(65536, $count - strlen($data)));
            if ($chunk === false || $chunk === '') {
                if (feof($socket) || microtime(true) >= $deadline) {
                    throw new RuntimeException('Odpowiedź WinRM urwała się w połowie.', 255);
                }
                continue;
            }
            $data .= $chunk;
        }
        return $data;
    };
    do {
        $statusLine = $readLine();
        if (!preg_match('~^HTTP/1\.[01] (\d{3})~', $statusLine, $m)) {
            throw new RuntimeException('Pod tym portem nie odpowiada WinRM (to nie jest odpowiedź HTTP).', 255);
        }
        $status = (int) $m[1];
        $responseHeaders = [];
        while (($line = rtrim($readLine(), "\r\n")) !== '') {
            if (str_contains($line, ':')) {
                [$name, $value] = explode(':', $line, 2);
                $responseHeaders[strtolower(trim($name))][] = trim($value);
            }
        }
    } while ($status === 100);
    $responseBody = '';
    if (stripos(implode(',', $responseHeaders['transfer-encoding'] ?? []), 'chunked') !== false) {
        while (true) {
            $size = hexdec(trim(explode(';', $readLine())[0]));
            if ($size === 0) {
                while (rtrim($readLine(), "\r\n") !== '') {
                    // nagłówki końcowe
                }
                break;
            }
            $responseBody .= $readBytes((int) $size);
            $readLine();
        }
    } elseif (isset($responseHeaders['content-length'])) {
        $responseBody = $readBytes((int) $responseHeaders['content-length'][0]);
    }
    return ['status' => $status, 'headers' => $responseHeaders, 'body' => $responseBody,
        'close' => stripos(implode(',', $responseHeaders['connection'] ?? []), 'close') !== false];
}

/* ====================== Sesja WinRM ====================== */

/**
 * Łączy się i loguje. $options: host, port, username, password, tls (domyślnie port 5986), timeout.
 * Zwraca sesję (tablica). Błąd logowania: RuntimeException z kodem 5, brak połączenia: 255.
 */
function winrm_open(array $options, ?callable $log = null): array
{
    $host = (string) $options['host'];
    $port = (int) ($options['port'] ?? 5985);
    $tls = (bool) ($options['tls'] ?? ($port === 5986 || $port === 443));
    [$user, $domain] = winrm_split_user((string) ($options['username'] ?? ''));
    $socket = winrm_http_open($host, $port, $tls, (float) ($options['timeout'] ?? 10));
    $session = ['socket' => $socket, 'host' => $host, 'port' => $port, 'tls' => $tls, 'security' => null, 'shell_id' => null,
        'endpoint' => ($tls ? 'https' : 'http') . '://' . $host . ':' . $port . '/wsman'];

    $negotiate = ntlm_negotiate_message();
    $first = winrm_http_post($socket, $host, $port, ['Authorization' => 'Negotiate ' . base64_encode($negotiate), 'Content-Type' => 'application/soap+xml;charset=UTF-8'], '', 20);
    $token = null;
    $offered = [];
    foreach ($first['headers']['www-authenticate'] ?? [] as $value) {
        $offered[] = explode(' ', $value)[0];
        if (preg_match('/^(Negotiate|NTLM)\s+([A-Za-z0-9+\/=]+)/i', $value, $m)) {
            $token = base64_decode($m[2], true) ?: null;
        }
    }
    if ($first['status'] !== 401 || $token === null) {
        fclose($socket);
        if ($first['status'] === 401) {
            throw new RuntimeException('WinRM nie przyjmuje logowania NTLM (serwer oferuje: ' . (implode(', ', array_unique($offered)) ?: 'nic') . '). Włącz uwierzytelnianie Negotiate w usłudze WinRM.', 5);
        }
        throw new RuntimeException('Pod adresem ' . $session['endpoint'] . ' nie odpowiada usługa WinRM (HTTP ' . $first['status'] . ').', 255);
    }
    if ($first['close']) {
        fclose($socket);
        throw new RuntimeException('Serwer zamyka połączenie w trakcie logowania NTLM - między portalem a hostem jest pośrednik HTTP, przez który NTLM nie przejdzie.', 255);
    }
    $auth = ntlm_authenticate_message($negotiate, $token, $user, $domain, (string) ($options['password'] ?? ''), (string) ($options['workstation'] ?? 'SYSMON'));
    $second = winrm_http_post($socket, $host, $port, ['Authorization' => 'Negotiate ' . base64_encode($auth['message']), 'Content-Type' => 'application/soap+xml;charset=UTF-8'], '', 20);
    if ($second['status'] === 401) {
        fclose($socket);
        throw new RuntimeException('WinRM odrzucił login lub hasło' . ($domain === '' ? ' (konto lokalne: jeśli hasło jest dobre, sprawdź, czy konto należy do Administratorów i czy nie blokuje go zdalny UAC - LocalAccountTokenFilterPolicy)' : '') . '.', 5);
    }
    if (!$tls) {
        if (!($auth['flags'] & NTLM_FLAG_SEAL) || !($auth['flags'] & NTLM_FLAG_EXTENDED_SECURITY)) {
            fclose($socket);
            throw new RuntimeException('Serwer nie zgodził się na szyfrowanie wiadomości NTLM - połączenie przez port 5985 nie byłoby chronione. Użyj portu 5986 (HTTPS).', 255);
        }
        $session['security'] = ntlm_security_context($auth['session_key'], $auth['flags']);
    }
    if ($log) {
        $log('WinRM: zalogowano do ' . $host . ':' . $port . ' jako ' . ($domain !== '' ? $domain . '\\' : '') . $user . ($tls ? ' (HTTPS)' : ' (HTTP, wiadomości szyfrowane kluczem sesji NTLM)'));
    }
    return $session;
}

/** Opakowuje wiadomość SOAP w zaszyfrowaną kopertę (HTTP-SPNEGO-session-encrypted). */
function winrm_encrypt_body(array &$security, string $soap): string
{
    [$signature, $sealed] = ntlm_seal($security, $soap);
    return "--Encrypted Boundary\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=" . strlen($soap) . "\r\n"
        . "--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n" . pack('V', strlen($signature)) . $signature . $sealed . "--Encrypted Boundary--\r\n";
}

/** Odwrotność winrm_encrypt_body. */
function winrm_decrypt_body(array &$security, string $body): string
{
    $out = '';
    $pos = 0;
    while (preg_match('/Length=(\d+)\r\n--Encrypted Boundary\r\n\tContent-Type: application\/octet-stream\r\n/', $body, $m, PREG_OFFSET_CAPTURE, $pos)) {
        $length = (int) $m[1][0];
        $start = $m[0][1] + strlen($m[0][0]);
        $signatureLength = unpack('V', substr($body, $start, 4))[1];
        if ($signatureLength < 16 || $signatureLength > 64 || strlen($body) < $start + 4 + $signatureLength + $length) {
            throw new RuntimeException('Nieczytelna zaszyfrowana odpowiedź WinRM.');
        }
        $out .= ntlm_unseal($security, substr($body, $start + 4, $signatureLength), substr($body, $start + 4 + $signatureLength, $length));
        $pos = $start + 4 + $signatureLength + $length;
    }
    if ($pos === 0) {
        throw new RuntimeException('Serwer WinRM odpowiedział bez szyfrowania, choć było wymagane.');
    }
    return $out;
}

/** Wysyła wiadomość SOAP i zwraca [status HTTP, treść odpowiedzi (odszyfrowaną)]. */
function winrm_send(array &$session, string $soap, float $timeout = 60): array
{
    if ($session['security'] !== null) {
        $body = winrm_encrypt_body($session['security'], $soap);
        $headers = ['Content-Type' => 'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"'];
    } else {
        $body = $soap;
        $headers = ['Content-Type' => 'application/soap+xml;charset=UTF-8'];
    }
    $response = winrm_http_post($session['socket'], $session['host'], $session['port'], $headers, $body, $timeout);
    if ($response['status'] === 401) {
        throw new RuntimeException('WinRM odmówił wykonania (HTTP 401) - konto nie ma prawa do zdalnego zarządzania.', 5);
    }
    $text = $response['body'];
    if ($session['security'] !== null && $text !== '' && str_contains((string) ($response['headers']['content-type'][0] ?? ''), 'multipart/encrypted')) {
        $text = winrm_decrypt_body($session['security'], $text);
    }
    return [$response['status'], $text];
}

function winrm_xml(string $text): string
{
    return htmlspecialchars($text, ENT_XML1 | ENT_QUOTES, 'UTF-8');
}

/** Buduje kopertę SOAP WS-Management. */
function winrm_envelope(array $session, string $action, string $body, ?string $shellId = null, array $options = [], int $operationTimeout = 20): string
{
    $id = strtoupper(bin2hex(random_bytes(16)));
    $uuid = substr($id, 0, 8) . '-' . substr($id, 8, 4) . '-' . substr($id, 12, 4) . '-' . substr($id, 16, 4) . '-' . substr($id, 20);
    $xml = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"'
        . ' xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:rsp="' . WINRM_NS_SHELL . '"><s:Header>'
        . '<a:To>' . winrm_xml($session['endpoint']) . '</a:To>'
        . '<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>'
        . '<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>'
        . '<a:MessageID>uuid:' . $uuid . '</a:MessageID>'
        . '<w:Locale xml:lang="en-US" s:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>'
        . '<w:OperationTimeout>PT' . $operationTimeout . 'S</w:OperationTimeout>'
        . '<w:ResourceURI s:mustUnderstand="true">' . WINRM_SHELL_URI . '</w:ResourceURI>'
        . '<a:Action s:mustUnderstand="true">' . winrm_xml($action) . '</a:Action>';
    if ($shellId !== null) {
        $xml .= '<w:SelectorSet><w:Selector Name="ShellId">' . winrm_xml($shellId) . '</w:Selector></w:SelectorSet>';
    }
    if ($options) {
        $xml .= '<w:OptionSet>';
        foreach ($options as $name => $value) {
            $xml .= '<w:Option Name="' . winrm_xml($name) . '">' . winrm_xml($value) . '</w:Option>';
        }
        $xml .= '</w:OptionSet>';
    }
    return $xml . '</s:Header><s:Body>' . $body . '</s:Body></s:Envelope>';
}

/** Treść błędu SOAP w czytelnej postaci (albo '' gdy to nie błąd). */
function winrm_fault_text(string $xml): string
{
    if (!preg_match('/<[^>]*:Fault[\s>]/', $xml)) {
        return '';
    }
    $parts = [];
    if (preg_match('/<[^>]*:?Message[^>]*>(.*?)<\/[^>]*:?Message>/s', $xml, $m)) {
        $parts[] = trim(html_entity_decode(strip_tags($m[1]), ENT_QUOTES | ENT_XML1, 'UTF-8'));
    }
    if (preg_match('/<[^>]*:Text[^>]*>(.*?)<\/[^>]*:Text>/s', $xml, $m)) {
        $parts[] = trim(html_entity_decode(strip_tags($m[1]), ENT_QUOTES | ENT_XML1, 'UTF-8'));
    }
    if (preg_match('/WSManFault[^>]*Code="(\d+)"/', $xml, $m)) {
        $parts[] = 'kod ' . $m[1];
    }
    return mb_substr(implode(' ', array_unique(array_filter($parts))) ?: 'błąd WinRM bez opisu', 0, 400);
}

/** Wysyła operację i zwraca odpowiedź XML. Błąd SOAP → wyjątek (chyba że to zwykłe "nic nowego w wyznaczonym czasie"). */
function winrm_call(array &$session, string $action, string $body, ?string $shellId = null, array $options = [], int $operationTimeout = 20): ?string
{
    [$status, $xml] = winrm_send($session, winrm_envelope($session, $action, $body, $shellId, $options, $operationTimeout), $operationTimeout + 40);
    if ($status >= 400 || winrm_fault_text($xml) !== '') {
        if (str_contains($xml, '2150858793') || str_contains($xml, 'TimedOut')) {
            return null;   // upłynął czas operacji - nie błąd, pytamy dalej
        }
        $fault = winrm_fault_text($xml);
        $hint = str_contains($xml, 'AccessDenied') || str_contains($fault, 'Access is denied')
            ? ' Konto musi należeć do grupy Administratorzy (albo „Remote Management Users”), a przy koncie lokalnym zdalny UAC nie może odbierać uprawnień.' : '';
        throw new RuntimeException('WinRM: ' . ($fault !== '' ? $fault : 'HTTP ' . $status) . $hint, str_contains($xml, 'AccessDenied') ? 5 : 1);
    }
    return $xml;
}

/** Otwiera powłokę (cmd) na hoście; id powłoki zostaje w sesji. */
function winrm_shell_open(array &$session): string
{
    $xml = winrm_call($session, 'http://schemas.xmlsoap.org/ws/2004/09/transfer/Create',
        '<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>',
        null, ['WINRS_NOPROFILE' => 'TRUE', 'WINRS_CODEPAGE' => '65001'], 30);
    if ($xml === null || !preg_match('/<[^>]*:?ShellId>([^<]+)</', $xml, $m)) {
        throw new RuntimeException('WinRM nie utworzył powłoki na hoście.', 1);
    }
    return $session['shell_id'] = trim($m[1]);
}

/**
 * Wykonuje polecenie w powłoce: ['code' => kod wyjścia, 'stdout', 'stderr'].
 * $stdin trafia na wejście polecenia (potokiem). Po $timeout sekundach polecenie jest przerywane (kod 124).
 */
function winrm_exec(array &$session, string $command, ?string $stdin = null, int $timeout = 120): array
{
    if (empty($session['shell_id'])) {
        winrm_shell_open($session);
    }
    $shell = $session['shell_id'];
    $command = trim($command);
    $space = strpos($command, ' ');
    $program = $space === false ? $command : substr($command, 0, $space);
    $arguments = $space === false ? '' : substr($command, $space + 1);
    $xml = winrm_call($session, WINRM_NS_SHELL . '/Command',
        '<rsp:CommandLine><rsp:Command>' . winrm_xml($program) . '</rsp:Command>' . ($arguments !== '' ? '<rsp:Arguments>' . winrm_xml($arguments) . '</rsp:Arguments>' : '') . '</rsp:CommandLine>',
        $shell, ['WINRS_CONSOLEMODE_STDIN' => $stdin === null ? 'TRUE' : 'FALSE', 'WINRS_SKIP_CMD_SHELL' => 'FALSE'], 30);
    if ($xml === null || !preg_match('/<[^>]*:?CommandId>([^<]+)</', $xml, $m)) {
        throw new RuntimeException('WinRM nie uruchomił polecenia.', 1);
    }
    $commandId = trim($m[1]);

    if ($stdin !== null) {
        $chunks = $stdin === '' ? [''] : str_split($stdin, 48000);
        foreach ($chunks as $index => $chunk) {
            $end = $index === count($chunks) - 1 ? ' End="true"' : '';
            winrm_call($session, WINRM_NS_SHELL . '/Send',
                '<rsp:Send><rsp:Stream Name="stdin" CommandId="' . winrm_xml($commandId) . '"' . $end . '>' . base64_encode($chunk) . '</rsp:Stream></rsp:Send>', $shell, [], 30);
        }
    }

    $out = ['stdout' => '', 'stderr' => ''];
    $code = null;
    $deadline = microtime(true) + $timeout;
    while ($code === null) {
        if (microtime(true) >= $deadline) {
            winrm_signal($session, $commandId);
            return ['code' => 124, 'stdout' => $out['stdout'], 'stderr' => trim($out['stderr'] . "\nPrzekroczono czas {$timeout} s - polecenie przerwane.")];
        }
        $wait = (int) max(2, min(20, $deadline - microtime(true)));
        $xml = winrm_call($session, WINRM_NS_SHELL . '/Receive',
            '<rsp:Receive><rsp:DesiredStream CommandId="' . winrm_xml($commandId) . '">stdout stderr</rsp:DesiredStream></rsp:Receive>', $shell, [], $wait);
        if ($xml === null) {
            continue;
        }
        if (preg_match_all('/<[^>]*:?Stream\b([^>]*)>([^<]*)<\//', $xml, $streams, PREG_SET_ORDER)) {
            foreach ($streams as $stream) {
                if (preg_match('/Name="(stdout|stderr)"/', $stream[1], $name) && $stream[2] !== '') {
                    $out[$name[1]] .= (string) base64_decode($stream[2]);
                }
            }
        }
        if (preg_match('/CommandState[^>]*State="[^"]*\/Done"/', $xml)) {
            $code = preg_match('/<[^>]*:?ExitCode>(-?\d+)</', $xml, $exit) ? (int) $exit[1] : 0;
        }
    }
    winrm_signal($session, $commandId);
    return ['code' => $code, 'stdout' => $out['stdout'], 'stderr' => $out['stderr']];
}

/** Kończy polecenie po stronie hosta (zwalnia je także po normalnym zakończeniu). */
function winrm_signal(array &$session, string $commandId): void
{
    try {
        winrm_call($session, WINRM_NS_SHELL . '/Signal',
            '<rsp:Signal CommandId="' . winrm_xml($commandId) . '"><rsp:Code>' . WINRM_NS_SHELL . '/signal/terminate</rsp:Code></rsp:Signal>', $session['shell_id'], [], 10);
    } catch (Throwable $e) {
        // polecenie już nie istnieje
    }
}

/** Zamyka powłokę i połączenie. */
function winrm_close(array &$session): void
{
    try {
        if (!empty($session['shell_id'])) {
            winrm_call($session, 'http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete', '', $session['shell_id'], [], 10);
        }
    } catch (Throwable $e) {
        // host sam posprząta bezczynną powłokę
    }
    if (is_resource($session['socket'] ?? null)) {
        @fclose($session['socket']);
    }
    $session['socket'] = null;
    $session['shell_id'] = null;
}

/* ====================== Wpięcie w skaner ====================== */

/** Odpowiednik scan_ssh_exec dla połączenia WinRM: ta sama postać wyniku i te same kody błędów (5 = logowanie, 255 = brak połączenia). */
function scan_winrm_exec(array &$ctx, string $command, ?string $stdin = null, int $timeout = 120): array
{
    for ($attempt = 0; $attempt < 2; $attempt++) {
        try {
            if (empty($ctx['winrm']) || !is_resource($ctx['winrm']['socket'] ?? null)) {
                $target = $ctx['target'];
                $ctx['winrm'] = winrm_open(['host' => $target['host'], 'port' => (int) $target['port'], 'username' => (string) $target['username'], 'password' => (string) $ctx['secret']],
                    function (string $line) use (&$ctx) {
                        scan_log($ctx, $line);
                    });
            }
            return winrm_exec($ctx['winrm'], $command, $stdin, $timeout);
        } catch (RuntimeException $e) {
            $broken = $e->getCode() === 255 && !empty($ctx['winrm']) && $attempt === 0;
            if (!empty($ctx['winrm']) && is_resource($ctx['winrm']['socket'] ?? null)) {
                @fclose($ctx['winrm']['socket']);
            }
            $hadSession = !empty($ctx['winrm']);
            unset($ctx['winrm']);
            if ($broken && $hadSession) {
                continue;   // host zamknął bezczynne połączenie - logujemy się raz jeszcze
            }
            scan_log($ctx, $e->getMessage());
            return ['code' => in_array($e->getCode(), [5, 255], true) ? $e->getCode() : 1, 'stdout' => '', 'stderr' => $e->getMessage()];
        }
    }
    return ['code' => 255, 'stdout' => '', 'stderr' => 'Brak połączenia z WinRM.'];
}

function scan_winrm_close(array &$ctx): void
{
    if (!empty($ctx['winrm'])) {
        winrm_close($ctx['winrm']);
        unset($ctx['winrm']);
    }
}
