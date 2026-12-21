<?php

/**
 * SNMP v1 / v2c / v3 w czystym PHP (UDP przez strumienie, bez rozszerzeń i programów zewnętrznych).
 *
 *  - snmp_open() / snmp_get() / snmp_walk()  - klient: v1 i v2c (community), v3 z uwierzytelnieniem i szyfrowaniem (USM);
 *  - snmp_probe()                            - krótkie rozpoznanie hosta: czy odpowiada na SNMP i czym jest;
 *  - scan_net_snmp()                         - skan urządzenia sieciowego (system, interfejsy, adresy, ARP, VLAN-y, LLDP).
 *
 * v3: uwierzytelnienie MD5, SHA, SHA-224/256/384/512; szyfrowanie DES, AES-128 oraz AES-192/256 w obu spotykanych
 * odmianach wydłużania klucza (standardowa "Blumenthal" i używana przez Cisco).
 * Wyłącznie odczyt: klient nie wysyła żadnych zapytań SET.
 */

function snmp_auth_protocols(): array
{
    // nazwa => [algorytm skrótu, długość podpisu w wiadomości]
    return ['MD5' => ['md5', 12], 'SHA' => ['sha1', 12], 'SHA-224' => ['sha224', 16], 'SHA-256' => ['sha256', 24], 'SHA-384' => ['sha384', 32], 'SHA-512' => ['sha512', 48]];
}

function snmp_priv_protocols(): array
{
    // nazwa => [szyfr, długość klucza, odmiana wydłużania klucza]
    return [
        'DES' => ['des', 16, ''], 'AES' => ['aes-128-cfb', 16, ''],
        'AES-192' => ['aes-192-cfb', 24, 'blumenthal'], 'AES-256' => ['aes-256-cfb', 32, 'blumenthal'],
        'AES-192-C' => ['aes-192-cfb', 24, 'cisco'], 'AES-256-C' => ['aes-256-cfb', 32, 'cisco'],
    ];
}

/* ====================== BER ====================== */

function snmp_ber(int $tag, string $content): string
{
    $length = strlen($content);
    if ($length < 128) {
        return chr($tag) . chr($length) . $content;
    }
    $bytes = ltrim(pack('N', $length), "\x00");
    return chr($tag) . chr(0x80 | strlen($bytes)) . $bytes . $content;
}

function snmp_ber_int(int $value, int $tag = 0x02): string
{
    $bytes = '';
    do {
        $bytes = chr($value & 0xFF) . $bytes;
        $value >>= 8;
    } while (!(($value === 0 && (ord($bytes[0]) & 0x80) === 0) || ($value === -1 && (ord($bytes[0]) & 0x80) !== 0)));
    return snmp_ber($tag, $bytes);
}

function snmp_ber_oid(string $oid): string
{
    $parts = array_map('intval', explode('.', trim($oid, '.')));
    if (count($parts) < 2) {
        $parts = [1, 3];
    }
    $out = chr($parts[0] * 40 + $parts[1]);
    foreach (array_slice($parts, 2) as $part) {
        $chunk = chr($part & 0x7F);
        $part >>= 7;
        while ($part > 0) {
            $chunk = chr(0x80 | ($part & 0x7F)) . $chunk;
            $part >>= 7;
        }
        $out .= $chunk;
    }
    return snmp_ber(0x06, $out);
}

/** Czyta jeden element: [tag, wartość, pozycja początku treści, długość treści]; typy złożone zwracają listę elementów. */
function snmp_ber_read(string $data, int &$pos): array
{
    $total = strlen($data);
    if ($pos + 2 > $total) {
        throw new RuntimeException('SNMP: ucięta odpowiedź.');
    }
    $tag = ord($data[$pos++]);
    $length = ord($data[$pos++]);
    if ($length & 0x80) {
        $count = $length & 0x7F;
        if ($count < 1 || $count > 4 || $pos + $count > $total) {
            throw new RuntimeException('SNMP: błędna długość pola.');
        }
        $length = 0;
        for ($i = 0; $i < $count; $i++) {
            $length = ($length << 8) | ord($data[$pos++]);
        }
    }
    if ($pos + $length > $total) {
        throw new RuntimeException('SNMP: ucięta odpowiedź.');
    }
    $start = $pos;
    $content = substr($data, $pos, $length);
    $pos += $length;

    if ($tag === 0x30 || ($tag >= 0xA0 && $tag <= 0xA8)) {
        $items = [];
        $inner = 0;
        while ($inner < $length) {
            $items[] = snmp_ber_read($content, $inner);
        }
        return [$tag, $items, $start, $length];
    }
    switch ($tag) {
        case 0x02:      // INTEGER (ze znakiem)
            $value = $length > 0 && (ord($content[0]) & 0x80) ? -1 : 0;
            for ($i = 0; $i < $length; $i++) {
                $value = ($value << 8) | ord($content[$i]);
            }
            return [$tag, $value, $start, $length];
        case 0x41: case 0x42: case 0x43: case 0x46: case 0x47:      // Counter32, Gauge32, TimeTicks, Counter64, Unsigned32
            $value = 0;
            for ($i = 0; $i < $length; $i++) {
                $value = $value * 256 + ord($content[$i]);
            }
            return [$tag, $value, $start, $length];
        case 0x06:      // OID
            if ($length === 0) {
                return [$tag, '0.0', $start, $length];
            }
            $first = ord($content[0]);
            $parts = [min(2, intdiv($first, 40)), $first - 40 * min(2, intdiv($first, 40))];
            $value = 0;
            for ($i = 1; $i < $length; $i++) {
                $byte = ord($content[$i]);
                $value = ($value << 7) | ($byte & 0x7F);
                if (!($byte & 0x80)) {
                    $parts[] = $value;
                    $value = 0;
                }
            }
            return [$tag, implode('.', $parts), $start, $length];
        case 0x40:      // IpAddress
            return [$tag, $length === 4 ? implode('.', array_map('ord', str_split($content))) : bin2hex($content), $start, $length];
        case 0x05: case 0x80: case 0x81: case 0x82:      // NULL, noSuchObject, noSuchInstance, endOfMibView
            return [$tag, null, $start, $length];
        default:        // OCTET STRING, Opaque i inne - surowe bajty
            return [$tag, $content, $start, $length];
    }
}

/* ====================== Klucze v3 ====================== */

/** Hasło → klucz związany z urządzeniem (RFC 3414, A.2): skrót z 1 MB powtarzanego hasła, potem skrót z kluczem i engineID. */
function snmp_localized_key(string $algo, string $password, string $engineId): string
{
    if ($password === '') {
        return '';
    }
    $buffer = substr(str_repeat($password, (int) ceil(1048576 / strlen($password))), 0, 1048576);
    $ku = hash($algo, $buffer, true);
    return hash($algo, $ku . $engineId . $ku, true);
}

/** Klucz szyfrowania o potrzebnej długości (dla AES-192/256 krótki klucz jest wydłużany jedną z dwóch metod). */
function snmp_priv_key(string $algo, string $password, string $engineId, int $need, string $variant): string
{
    $key = snmp_localized_key($algo, $password, $engineId);
    while (strlen($key) < $need && $key !== '') {
        $key .= $variant === 'cisco'
            ? snmp_localized_key($algo, substr($key, -strlen(hash($algo, '', true))), $engineId)
            : hash($algo, $key, true);
    }
    return substr($key, 0, $need);
}

/* ====================== Sesja ====================== */

/**
 * $options: version '1' | '2c' | '3', community, user, auth_proto, auth_pass, priv_proto, priv_pass, timeout (s), retries.
 * Dla v3 od razu wykonuje rozpoznanie urządzenia (engineID, licznik czasu) i wylicza klucze.
 */
function snmp_open(string $host, int $port, array $options): array
{
    $version = (string) ($options['version'] ?? '2c');
    $relay = null;
    if (!empty($options['hop'])) {
        // Hop: datagramy idą przez przekaźnik UDP na urządzeniu pośredniczącym (app/lib/scan_hop.php).
        $relay = scan_hop_udp_open($options['hop'], $host, $port);
        $sock = $relay['out'];
    } else {
        $sock = @stream_socket_client('udp://' . (str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . $port, $errno, $errstr, 5);
        if (!$sock) {
            throw new RuntimeException('SNMP: nie mogę otworzyć gniazda UDP do ' . $host . ':' . $port . ($errstr !== '' ? ' (' . $errstr . ')' : '') . '.');
        }
        stream_set_blocking($sock, false);
    }
    $session = [
        'sock' => $sock, 'relay' => $relay, 'host' => $host, 'version' => $version, 'community' => (string) ($options['community'] ?? 'public'),
        'timeout' => (float) ($options['timeout'] ?? 2.0), 'retries' => (int) ($options['retries'] ?? 2),
        'request_id' => random_int(1, 0x3FFFFFFF), 'requests' => 0,
        'user' => (string) ($options['user'] ?? ''), 'engine_id' => '', 'boots' => 0, 'time' => 0, 'time_at' => time(),
        'auth' => null, 'auth_key' => '', 'priv' => null, 'priv_key' => '', 'salt' => random_int(1, 0x3FFFFFFF), 'salt_high' => random_int(1, 0x7FFFFFFF), 'last_msg_id' => 0,
    ];
    if ($version !== '3') {
        return $session;
    }

    $authName = strtoupper((string) ($options['auth_proto'] ?? ''));
    $privName = strtoupper((string) ($options['priv_proto'] ?? ''));
    $authPass = (string) ($options['auth_pass'] ?? '');
    $privPass = (string) ($options['priv_pass'] ?? '');
    if ($authName !== '' && $authPass !== '') {
        $session['auth'] = snmp_auth_protocols()[$authName] ?? throw new RuntimeException('SNMP: nieznany protokół uwierzytelniania ' . $authName . '.');
        if (strlen($authPass) < 8) {
            throw new RuntimeException('SNMP v3: hasło uwierzytelniania musi mieć co najmniej 8 znaków.');
        }
    }
    if ($privName !== '' && $session['auth']) {
        $session['priv'] = snmp_priv_protocols()[$privName] ?? throw new RuntimeException('SNMP: nieznany protokół szyfrowania ' . $privName . '.');
    }

    snmp_v3_discover($session);
    if ($session['auth']) {
        $session['auth_key'] = snmp_localized_key($session['auth'][0], $authPass, $session['engine_id']);
    }
    if ($session['priv']) {
        $session['priv_key'] = snmp_priv_key($session['auth'][0], $privPass !== '' ? $privPass : $authPass, $session['engine_id'], $session['priv'][1], $session['priv'][2]);
    }
    return $session;
}

function snmp_close(array &$session): void
{
    if (!empty($session['relay'])) {
        scan_hop_udp_close($session['relay']);
        $session['relay'] = null;
        $session['sock'] = null;
        return;
    }
    if (is_resource($session['sock'] ?? null)) {
        fclose($session['sock']);
    }
    $session['sock'] = null;
}

/** Wysyła datagram i czeka na odpowiedź pasującą do $accept (z powtórzeniami). Zwraca odpowiedź albo null. */
function snmp_exchange(array &$session, string $packet, callable $accept): mixed
{
    if (!empty($session['relay'])) {
        return snmp_exchange_relay($session, $packet, $accept);
    }
    for ($try = 0; $try <= $session['retries']; $try++) {
        if (@fwrite($session['sock'], $packet) === false) {
            return null;
        }
        $deadline = microtime(true) + $session['timeout'];
        while (($left = $deadline - microtime(true)) > 0) {
            $read = [$session['sock']];
            $write = null;
            $except = null;
            if (!@stream_select($read, $write, $except, (int) floor($left), (int) (($left - floor($left)) * 1000000))) {
                continue;
            }
            $data = @fread($session['sock'], 65535);
            if ($data === false || $data === '') {
                // ICMP "port nieosiągalny" kończy czekanie w tej próbie
                break;
            }
            try {
                $result = $accept($data);
            } catch (RuntimeException $e) {
                if ($e->getCode() === 77) {
                    throw $e;       // błąd rozstrzygający (złe hasło itp.) - powtarzanie nic nie da
                }
                $result = null;     // śmieci albo cudza odpowiedź: czekamy dalej
            }
            if ($result !== null) {
                return $result;
            }
        }
    }
    return null;
}

/** snmp_exchange przez przekaźnik UDP hopa: te same powtórzenia i ta sama obsługa odpowiedzi. */
function snmp_exchange_relay(array &$session, string $packet, callable $accept): mixed
{
    // Pierwsza odpowiedź czeka też na zalogowanie się do urządzenia pośredniczącego.
    $extra = empty($session['relay_ready']) ? 15.0 : 0.0;
    for ($try = 0; $try <= $session['retries']; $try++) {
        if (!scan_hop_udp_send($session['relay'], $packet)) {
            throw new RuntimeException('SNMP przez hop: ' . scan_hop_udp_error($session['relay']) . '.');
        }
        $deadline = microtime(true) + $session['timeout'] + $extra;
        while (($left = $deadline - microtime(true)) > 0) {
            $data = scan_hop_udp_receive($session['relay'], $left);
            if ($data === null) {
                throw new RuntimeException('SNMP przez hop: ' . scan_hop_udp_error($session['relay']) . '.');
            }
            if ($data === '') {
                break;
            }
            $session['relay_ready'] = true;
            try {
                $result = $accept($data);
            } catch (RuntimeException $e) {
                if ($e->getCode() === 77) {
                    throw $e;
                }
                $result = null;
            }
            if ($result !== null) {
                return $result;
            }
        }
        $extra = 0.0;
    }
    return null;
}

/* ====================== v3: wiadomość ====================== */

function snmp_v3_discover(array &$session): void
{
    $pdu = snmp_ber(0xA0, snmp_ber_int($session['request_id']++) . snmp_ber_int(0) . snmp_ber_int(0) . snmp_ber(0x30, ''));
    $packet = snmp_v3_build($session, $pdu, true);
    $msgId = $session['last_msg_id'];
    $report = snmp_exchange($session, $packet, function (string $data) use (&$session, $msgId) {
        $message = snmp_v3_parse($session, $data, true);
        return $message !== null && $message['msg_id'] === $msgId ? $message : null;
    });
    if ($report === null || $report['engine_id'] === '') {
        throw new RuntimeException('Urządzenie nie odpowiada na SNMP v3 (brak odpowiedzi na rozpoznanie – sprawdź, czy SNMP v3 jest włączone i czy port UDP ' . 'jest osiągalny).');
    }
    $session['engine_id'] = $report['engine_id'];
    $session['boots'] = $report['boots'];
    $session['time'] = $report['time'];
    $session['time_at'] = time();
}

/** Składa wiadomość v3 z gotowym PDU. $discovery = bez użytkownika i zabezpieczeń (pierwszy krok rozmowy). */
function snmp_v3_build(array &$session, string $pdu, bool $discovery = false): string
{
    $auth = !$discovery && $session['auth'];
    $priv = $auth && $session['priv'];
    $msgId = $session['last_msg_id'] = random_int(1, 0x7FFFFFFF);
    $time = $session['time'] + (time() - $session['time_at']);
    $scoped = snmp_ber(0x30, snmp_ber(0x04, $session['engine_id']) . snmp_ber(0x04, '') . $pdu);
    $privParams = '';
    if ($priv) {
        $salt = ++$session['salt'];
        if ($session['priv'][0] === 'des') {
            $privParams = pack('N', $session['boots']) . pack('N', $salt);
            $iv = substr($session['priv_key'], 8, 8) ^ $privParams;
            $key = substr($session['priv_key'], 0, 8);
            $padded = $scoped . str_repeat("\x00", (8 - strlen($scoped) % 8) % 8);
            // Pojedynczy DES = 3DES z trzema jednakowymi kluczami (sam DES nie jest dostępny w nowym OpenSSL).
            $encrypted = openssl_encrypt($padded, 'des-ede3-cbc', $key . $key . $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
        } else {
            $privParams = pack('N', $session['salt_high']) . pack('N', $salt);
            $iv = pack('N', $session['boots']) . pack('N', $time) . $privParams;
            $encrypted = openssl_encrypt($scoped, $session['priv'][0], $session['priv_key'], OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
        }
        if ($encrypted === false) {
            throw new RuntimeException('SNMP v3: szyfrowanie nie powiodło się (' . $session['priv'][0] . ').');
        }
        $scoped = snmp_ber(0x04, $encrypted);
    }
    $authLength = $auth ? $session['auth'][1] : 0;
    $security = snmp_ber(0x30,
        snmp_ber(0x04, $session['engine_id']) . snmp_ber_int($discovery ? 0 : $session['boots']) . snmp_ber_int($discovery ? 0 : $time)
        . snmp_ber(0x04, $discovery ? '' : $session['user']) . snmp_ber(0x04, str_repeat("\x00", $authLength)) . snmp_ber(0x04, $privParams));
    $flags = chr(0x04 | ($auth ? 0x01 : 0) | ($priv ? 0x02 : 0));
    $header = snmp_ber(0x30, snmp_ber_int($msgId) . snmp_ber_int(65000) . snmp_ber(0x04, $flags) . snmp_ber_int(3));
    $message = snmp_ber(0x30, snmp_ber_int(3) . $header . snmp_ber(0x04, $security) . $scoped);
    if ($auth) {
        $digest = substr(hash_hmac($session['auth'][0], $message, $session['auth_key'], true), 0, $authLength);
        // Podpis wchodzi w miejsce zer zostawionych w polu authParams (jedyny taki ciąg w nagłówku zabezpieczeń).
        $at = strpos($message, chr(0x04) . chr($authLength) . str_repeat("\x00", $authLength));
        $message = substr_replace($message, $digest, $at + 2, $authLength);
    }
    return $message;
}

/**
 * Rozbiera wiadomość v3: nagłówek, parametry zabezpieczeń, odszyfrowanie, PDU.
 * Zwraca ['msg_id', 'engine_id', 'boots', 'time', 'pdu_tag', 'request_id', 'error', 'varbinds'] albo null, gdy to nie v3.
 */
function snmp_v3_parse(array &$session, string $data, bool $discovery = false): ?array
{
    $pos = 0;
    [, $top] = snmp_ber_read($data, $pos);
    if (!is_array($top) || count($top) < 4 || $top[0][1] !== 3) {
        return null;
    }
    $header = $top[1][1];
    $flags = ord((string) $header[2][1]);
    $securityPos = 0;
    [, $security] = snmp_ber_read((string) $top[2][1], $securityPos);
    $out = ['msg_id' => (int) $header[0][1], 'engine_id' => (string) $security[0][1], 'boots' => (int) $security[1][1], 'time' => (int) $security[2][1]];

    if (($flags & 0x01) && !$discovery && $session['auth']) {
        $authParams = (string) $security[4][1];
        $length = $session['auth'][1];
        // Pozycja podpisu w całej wiadomości: zerujemy go i liczymy skrót ponownie.
        $at = strpos($data, $authParams, $top[2][2]);
        if (strlen($authParams) !== $length || $at === false) {
            throw new RuntimeException('SNMP v3: odpowiedź z nieprawidłowym podpisem.');
        }
        $zeroed = substr_replace($data, str_repeat("\x00", $length), $at, $length);
        if (!hash_equals(substr(hash_hmac($session['auth'][0], $zeroed, $session['auth_key'], true), 0, $length), $authParams)) {
            throw new RuntimeException('SNMP v3: podpis odpowiedzi się nie zgadza (inne hasło uwierzytelniania?).');
        }
    }
    $scoped = $top[3];
    if ($flags & 0x02) {
        if (!$session['priv'] || $scoped[0] !== 0x04) {
            throw new RuntimeException('SNMP v3: zaszyfrowana odpowiedź, a szyfrowanie nie jest ustawione.');
        }
        $privParams = (string) $security[5][1];
        if ($session['priv'][0] === 'des') {
            $key = substr($session['priv_key'], 0, 8);
            $plain = openssl_decrypt((string) $scoped[1], 'des-ede3-cbc', $key . $key . $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, substr($session['priv_key'], 8, 8) ^ $privParams);
        } else {
            $plain = openssl_decrypt((string) $scoped[1], $session['priv'][0], $session['priv_key'], OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, pack('N', $out['boots']) . pack('N', $out['time']) . $privParams);
        }
        if ($plain === false || $plain === '' || ord($plain[0]) !== 0x30) {
            throw new RuntimeException('SNMP v3: nie udało się odszyfrować odpowiedzi – sprawdź hasło i protokół szyfrowania.', 77);
        }
        $plainPos = 0;
        $scoped = snmp_ber_read($plain, $plainPos);
    }
    $pdu = $scoped[1][2] ?? null;
    if (!is_array($pdu)) {
        return null;
    }
    return $out + snmp_pdu_fields($pdu);
}

function snmp_pdu_fields(array $pdu): array
{
    $varbinds = [];
    foreach ($pdu[1][3][1] ?? [] as $item) {
        $varbinds[] = [(string) $item[1][0][1], (int) $item[1][1][0], $item[1][1][1]];
    }
    return ['pdu_tag' => (int) $pdu[0], 'request_id' => (int) $pdu[1][0][1], 'error' => (int) $pdu[1][1][1], 'varbinds' => $varbinds];
}

/** Raport v3 → zrozumiały błąd. */
function snmp_v3_report_error(array $varbinds): string
{
    $oid = (string) ($varbinds[0][0] ?? '');
    return match (true) {
        str_starts_with($oid, '1.3.6.1.6.3.15.1.1.1.') => 'urządzenie nie przyjmuje tego poziomu zabezpieczeń (np. wymaga szyfrowania albo konto go nie ma)',
        str_starts_with($oid, '1.3.6.1.6.3.15.1.1.3.') => 'urządzenie nie zna tego użytkownika SNMP v3',
        str_starts_with($oid, '1.3.6.1.6.3.15.1.1.5.') => 'złe hasło albo protokół uwierzytelniania (podpis odrzucony)',
        str_starts_with($oid, '1.3.6.1.6.3.15.1.1.6.') => 'złe hasło albo protokół szyfrowania (urządzenie nie odszyfrowało zapytania)',
        default => 'urządzenie odrzuciło zapytanie (raport ' . $oid . ')',
    };
}

/* ====================== Zapytania ====================== */

/**
 * Jedno zapytanie. $type: 0xA0 GET, 0xA1 GETNEXT, 0xA5 GETBULK ($maxRepetitions).
 * Zwraca ['error' => kod, 'varbinds' => [[oid, tag, wartość], ...]] albo null, gdy urządzenie nie odpowiedziało.
 */
function snmp_request(array &$session, int $type, array $oids, int $maxRepetitions = 0): ?array
{
    $session['requests']++;
    $requestId = $session['request_id'] = ($session['request_id'] % 0x3FFFFFFF) + 1;
    $binds = '';
    foreach ($oids as $oid) {
        $binds .= snmp_ber(0x30, snmp_ber_oid($oid) . snmp_ber(0x05, ''));
    }
    $pdu = snmp_ber($type, snmp_ber_int($requestId) . snmp_ber_int(0) . snmp_ber_int($type === 0xA5 ? $maxRepetitions : 0) . snmp_ber(0x30, $binds));

    if ($session['version'] !== '3') {
        $packet = snmp_ber(0x30, snmp_ber_int($session['version'] === '1' ? 0 : 1) . snmp_ber(0x04, $session['community']) . $pdu);
        return snmp_exchange($session, $packet, function (string $data) use ($requestId) {
            $pos = 0;
            [, $top] = snmp_ber_read($data, $pos);
            if (!is_array($top) || count($top) < 3 || !is_array($top[2][1])) {
                return null;
            }
            $fields = snmp_pdu_fields($top[2]);
            return $fields['request_id'] === $requestId ? $fields : null;
        });
    }

    for ($attempt = 0; $attempt < 2; $attempt++) {
        $packet = snmp_v3_build($session, $pdu);
        $msgId = $session['last_msg_id'];
        $message = snmp_exchange($session, $packet, function (string $data) use (&$session, $msgId) {
            $parsed = snmp_v3_parse($session, $data);
            return $parsed !== null && $parsed['msg_id'] === $msgId ? $parsed : null;
        });
        if ($message === null) {
            return null;
        }
        if ($message['pdu_tag'] !== 0xA8) {
            return $message;
        }
        // Raport: rozjechany licznik czasu poprawiamy i pytamy jeszcze raz, pozostałe to błąd ustawień.
        if (str_starts_with((string) ($message['varbinds'][0][0] ?? ''), '1.3.6.1.6.3.15.1.1.2.') && $attempt === 0) {
            $session['boots'] = $message['boots'];
            $session['time'] = $message['time'];
            $session['time_at'] = time();
            continue;
        }
        throw new RuntimeException('SNMP v3: ' . snmp_v3_report_error($message['varbinds']) . '.', 77);
    }
    return null;
}

/** Odczyt kilku wartości: [oid => wartość] (brakujące pominięte). Null, gdy urządzenie nie odpowiada. */
function snmp_get(array &$session, array $oids): ?array
{
    $out = [];
    // v1 odrzuca całe zapytanie, gdy brakuje jednej wartości - pytamy pojedynczo.
    foreach ($session['version'] === '1' ? array_chunk($oids, 1) : array_chunk($oids, 20) as $chunk) {
        $response = snmp_request($session, 0xA0, $chunk);
        if ($response === null) {
            return $out ?: null;
        }
        if ($response['error'] !== 0) {
            continue;
        }
        foreach ($response['varbinds'] as [$oid, $tag, $value]) {
            if (!in_array($tag, [0x80, 0x81, 0x82], true)) {
                $out[$oid] = $value;
            }
        }
    }
    return $out;
}

/** Przejście po gałęzi: [reszta OID po $base => wartość]. Ograniczone liczbą wierszy i czasem. */
function snmp_walk(array &$session, string $base, int $maxRows = 4000, float $budget = 60.0): array
{
    $base = trim($base, '.');
    $out = [];
    $current = $base;
    $started = microtime(true);
    $bulk = $session['version'] !== '1';
    while (count($out) < $maxRows && microtime(true) - $started < $budget) {
        $response = $bulk ? snmp_request($session, 0xA5, [$current], 25) : snmp_request($session, 0xA1, [$current]);
        if ($response === null || $response['error'] !== 0 || !$response['varbinds']) {
            break;
        }
        $progress = false;
        foreach ($response['varbinds'] as [$oid, $tag, $value]) {
            if ($tag === 0x82 || !str_starts_with($oid, $base . '.') || !snmp_oid_after($oid, $current)) {
                break 2;
            }
            if ($tag !== 0x80 && $tag !== 0x81) {
                $out[substr($oid, strlen($base) + 1)] = $value;
            }
            $current = $oid;
            $progress = true;
        }
        if (!$progress) {
            break;
        }
    }
    return $out;
}

/** Czy $a leży w drzewie za $b (ochrona przed urządzeniem, które kręci się w kółko). */
function snmp_oid_after(string $a, string $b): bool
{
    $x = explode('.', $a);
    $y = explode('.', $b);
    foreach ($x as $i => $part) {
        if (!isset($y[$i])) {
            return true;
        }
        if ((int) $part !== (int) $y[$i]) {
            return (int) $part > (int) $y[$i];
        }
    }
    return false;
}

function snmp_mac(mixed $raw): string
{
    return is_string($raw) && strlen($raw) === 6 ? implode(':', str_split(bin2hex($raw), 2)) : '';
}

/** Tekst z pola SNMP: bez znaków sterujących, a wartości binarne zapisane szesnastkowo. */
function snmp_text(mixed $raw): string
{
    if (!is_string($raw)) {
        return $raw === null ? '' : (string) $raw;
    }
    $raw = rtrim($raw, "\x00");
    if ($raw !== '' && preg_match('/[\x00-\x08\x0E-\x1F]/', $raw)) {
        return implode(':', str_split(bin2hex($raw), 2));
    }
    return trim((string) (mb_check_encoding($raw, 'UTF-8') ? $raw : mb_convert_encoding($raw, 'UTF-8', 'ISO-8859-1')));
}

/** Producent z numeru przedsiębiorstwa (sysObjectID albo engineID): [nazwa, domyślny rodzaj urządzenia]. */
function snmp_enterprise(int $number): array
{
    return [
        9 => ['Cisco', 'switch'], 11 => ['HP', 'switch'], 43 => ['3Com', 'switch'], 171 => ['D-Link', 'switch'], 207 => ['Allied Telesis', 'switch'], 311 => ['Microsoft', 'server'],
        318 => ['APC', 'other'], 674 => ['Dell', 'switch'], 890 => ['Zyxel', 'switch'], 1588 => ['Brocade', 'switch'], 1916 => ['Extreme Networks', 'switch'], 1991 => ['Brocade', 'switch'],
        2011 => ['Huawei', 'switch'], 2021 => ['net-snmp', 'server'], 2636 => ['Juniper', 'router'], 3224 => ['Juniper NetScreen', 'firewall'], 4413 => ['Ubiquiti', 'switch'], 4526 => ['Netgear', 'switch'],
        5624 => ['Enterasys', 'switch'], 6027 => ['Dell Force10', 'switch'], 6486 => ['Alcatel-Lucent', 'switch'], 6527 => ['Nokia', 'router'], 6574 => ['Synology', 'other'], 6876 => ['VMware', 'server'],
        8072 => ['net-snmp', 'server'], 8741 => ['SonicWall', 'firewall'], 10002 => ['Ubiquiti', 'access_point'], 11863 => ['TP-Link', 'switch'], 12325 => ['pfSense / FreeBSD', 'firewall'], 12356 => ['Fortinet', 'firewall'],
        14179 => ['Cisco (Airespace)', 'access_point'], 14823 => ['Aruba', 'access_point'], 14988 => ['MikroTik', 'router'], 24681 => ['QNAP', 'other'], 25053 => ['Ruckus', 'access_point'], 25461 => ['Palo Alto Networks', 'firewall'],
        25506 => ['H3C / HPE', 'switch'], 30065 => ['Arista', 'switch'], 41112 => ['Ubiquiti', 'switch'], 47196 => ['HPE Aruba', 'switch'],
    ][$number] ?? ['', ''];
}

/* ====================== Rozpoznanie hosta ====================== */

/**
 * Sprawdza, czy host odpowiada na SNMP: v3 (rozpoznanie nie wymaga hasła i zdradza producenta w engineID)
 * oraz v2c / v1 z podanymi community. Zwraca null, gdy nic nie odpowiada, inaczej
 * ['versions' => ['3', '2c'], 'community' => 'public'|null, 'vendor', 'sys_descr', 'sys_name', 'sys_object_id', 'engine_id'].
 */
function snmp_probe(string $ip, array $communities = ['public'], int $port = 161, float $timeout = 1.5): ?array
{
    $found = ['versions' => [], 'community' => null, 'vendor' => '', 'sys_descr' => '', 'sys_name' => '', 'sys_object_id' => '', 'engine_id' => ''];
    try {
        $v3 = snmp_open($ip, $port, ['version' => '3', 'timeout' => $timeout, 'retries' => 1]);
        $found['versions'][] = '3';
        $found['engine_id'] = bin2hex($v3['engine_id']);
        if (strlen($v3['engine_id']) >= 4) {
            $found['vendor'] = snmp_enterprise(unpack('N', substr($v3['engine_id'], 0, 4))[1] & 0x7FFFFFFF)[0];
        }
        snmp_close($v3);
    } catch (Throwable $e) {
        // brak v3
    }
    foreach (array_slice(array_values(array_unique(array_filter($communities, fn ($c) => $c !== ''))), 0, 5) as $community) {
        foreach (['2c', '1'] as $version) {
            try {
                $session = snmp_open($ip, $port, ['version' => $version, 'community' => $community, 'timeout' => $timeout, 'retries' => 0]);
                $sys = snmp_get($session, ['1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.2.0', '1.3.6.1.2.1.1.5.0']);
                snmp_close($session);
            } catch (Throwable $e) {
                $sys = null;
            }
            if ($sys) {
                $found['versions'][] = $version;
                $found['community'] ??= $community;
                $found['sys_descr'] = $found['sys_descr'] ?: snmp_text($sys['1.3.6.1.2.1.1.1.0'] ?? '');
                $found['sys_name'] = $found['sys_name'] ?: snmp_text($sys['1.3.6.1.2.1.1.5.0'] ?? '');
                $found['sys_object_id'] = $found['sys_object_id'] ?: (string) ($sys['1.3.6.1.2.1.1.2.0'] ?? '');
                if (preg_match('/^1\.3\.6\.1\.4\.1\.(\d+)/', $found['sys_object_id'], $m) && !in_array((int) $m[1], [8072, 2021], true)) {
                    $found['vendor'] = snmp_enterprise((int) $m[1])[0] ?: $found['vendor'];
                }
            }
        }
        if ($found['community'] !== null) {
            break;
        }
    }
    $found['versions'] = array_values(array_unique($found['versions']));
    return $found['versions'] ? $found : null;
}

/* ====================== Skan urządzenia ====================== */

/** Ustawienia SNMP zapisane przy urządzeniu skanowanym → opcje snmp_open(). */
function snmp_options_for_target(array $target, string $secret): array
{
    $version = in_array((string) ($target['snmp_version'] ?? ''), ['1', '2c', '3'], true) ? (string) $target['snmp_version'] : '2c';
    if ($version !== '3') {
        return ['version' => $version, 'community' => $secret];
    }
    $priv = '';
    if (!empty($target['snmp_priv_enc'])) {
        try {
            $priv = scan_decrypt((string) $target['snmp_priv_enc']);
        } catch (Throwable $e) {
            $priv = '';     // np. sonda bez klucza portalu: zostaje hasło uwierzytelniania
        }
    }
    return [
        'version' => '3', 'user' => (string) $target['username'],
        'auth_proto' => (string) ($target['snmp_auth_proto'] ?? ''), 'auth_pass' => $secret,
        'priv_proto' => (string) ($target['snmp_priv_proto'] ?? ''), 'priv_pass' => $priv,
    ];
}

function snmp_uptime_text(int $ticks): string
{
    $seconds = intdiv($ticks, 100);
    $days = intdiv($seconds, 86400);
    return ($days > 0 ? $days . ' d ' : '') . sprintf('%02d:%02d:%02d', intdiv($seconds % 86400, 3600), intdiv($seconds % 3600, 60), $seconds % 60);
}

/** Zbiera dane urządzenia przez SNMP do wspólnej struktury $dev (jak skanery SSH / API). */
function snmp_collect(array &$session, string $deviceType, ?callable $log = null): array
{
    $say = $log ?? fn (string $line) => null;
    $sys = snmp_get($session, ['1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.2.0', '1.3.6.1.2.1.1.3.0', '1.3.6.1.2.1.1.4.0', '1.3.6.1.2.1.1.5.0', '1.3.6.1.2.1.1.6.0', '1.3.6.1.2.1.1.7.0']);
    if (!$sys) {
        throw new RuntimeException($session['version'] === '3'
            ? 'Urządzenie przyjęło logowanie SNMP v3, ale nie zwróciło danych systemu (konto bez prawa odczytu?).'
            : 'Urządzenie nie odpowiada na SNMP v' . $session['version'] . ' – sprawdź community, wersję i to, czy adres serwera SIEMDB ma prawo odczytu.');
    }
    $descr = snmp_text($sys['1.3.6.1.2.1.1.1.0'] ?? '');
    $objectId = (string) ($sys['1.3.6.1.2.1.1.2.0'] ?? '');
    $enterprise = preg_match('/^1\.3\.6\.1\.4\.1\.(\d+)/', $objectId, $m) ? (int) $m[1] : 0;
    [$vendor, $kind] = snmp_enterprise($enterprise);
    $services = (int) ($sys['1.3.6.1.2.1.1.7.0'] ?? 0);
    $type = match (true) {
        $deviceType === 'fortigate' || $kind === 'firewall' => 'firewall',
        $deviceType === 'mikrotik' => 'router',
        $kind === 'access_point' => 'access_point',
        ($services & 4) && !($services & 2) => 'router',
        $kind === 'router' => 'router',
        default => 'switch',
    };
    $vendor = match ($deviceType) { 'cisco' => 'Cisco', 'mikrotik' => 'MikroTik', 'fortigate' => 'Fortinet', default => $vendor };
    $dev = net_dev_template($vendor, $type);
    $dev['hostname'] = snmp_text($sys['1.3.6.1.2.1.1.5.0'] ?? '');
    $dev['uptime'] = isset($sys['1.3.6.1.2.1.1.3.0']) ? snmp_uptime_text((int) $sys['1.3.6.1.2.1.1.3.0']) : '';
    $dev['extra'] = array_filter([
        'opis systemu (SNMP)' => mb_substr($descr, 0, 400),
        'lokalizacja (SNMP)' => snmp_text($sys['1.3.6.1.2.1.1.6.0'] ?? ''),
        'kontakt (SNMP)' => snmp_text($sys['1.3.6.1.2.1.1.4.0'] ?? ''),
        'sysObjectID' => $objectId,
    ], fn ($v) => $v !== '');
    $say('SNMP: ' . ($dev['hostname'] ?: '(bez nazwy)') . ' – ' . mb_substr($descr, 0, 160));

    // Model, numer seryjny, wersja: tablica elementów fizycznych (pierwsza obudowa albo pierwszy wpis z numerem seryjnym).
    $physical = [];
    foreach ([2 => 'descr', 5 => 'class', 10 => 'software', 11 => 'serial', 12 => 'maker', 13 => 'model'] as $column => $key) {
        foreach (snmp_walk($session, '1.3.6.1.2.1.47.1.1.1.1.' . $column, 300, 15) as $index => $value) {
            $physical[$index][$key] = is_int($value) ? $value : snmp_text($value);
        }
        if (!$physical) {
            break;      // urządzenie nie ma tej tablicy - nie pytamy o pozostałe kolumny
        }
    }
    $chassis = null;
    foreach ($physical as $entry) {
        if (($entry['serial'] ?? '') !== '' && ($chassis === null || (($entry['class'] ?? 0) === 3 && ($chassis['class'] ?? 0) !== 3))) {
            $chassis = $entry;
        }
    }
    if ($chassis) {
        $dev['serial'] = (string) $chassis['serial'];
        $dev['model'] = (string) (($chassis['model'] ?? '') ?: ($chassis['descr'] ?? ''));
        $dev['firmware'] = (string) ($chassis['software'] ?? '');
        if ($dev['vendor'] === '' && ($chassis['maker'] ?? '') !== '') {
            $dev['vendor'] = (string) $chassis['maker'];
        }
    }
    // Uzupełnienia producentów i wersja z opisu systemu.
    if ($enterprise === 14988 || $deviceType === 'mikrotik') {
        $mt = snmp_get($session, ['1.3.6.1.4.1.14988.1.1.4.4.0', '1.3.6.1.4.1.14988.1.1.7.3.0', '1.3.6.1.4.1.14988.1.1.7.8.0']) ?: [];
        $dev['firmware'] = snmp_text($mt['1.3.6.1.4.1.14988.1.1.4.4.0'] ?? '') ?: $dev['firmware'];
        $dev['serial'] = snmp_text($mt['1.3.6.1.4.1.14988.1.1.7.3.0'] ?? '') ?: $dev['serial'];
        $dev['model'] = snmp_text($mt['1.3.6.1.4.1.14988.1.1.7.8.0'] ?? '') ?: ($dev['model'] ?: trim(str_ireplace('RouterOS', '', $descr)));
        $dev['firmware'] = $dev['firmware'] !== '' && !str_contains($dev['firmware'], 'RouterOS') ? 'RouterOS ' . $dev['firmware'] : $dev['firmware'];
    } elseif ($enterprise === 12356 || $deviceType === 'fortigate') {
        $fg = snmp_get($session, ['1.3.6.1.4.1.12356.100.1.1.1.0', '1.3.6.1.4.1.12356.101.4.1.1.0']) ?: [];
        $dev['serial'] = snmp_text($fg['1.3.6.1.4.1.12356.100.1.1.1.0'] ?? '') ?: $dev['serial'];
        $version = snmp_text($fg['1.3.6.1.4.1.12356.101.4.1.1.0'] ?? '');
        $dev['firmware'] = $version !== '' ? 'FortiOS ' . ltrim($version, 'v') : $dev['firmware'];
    }
    if ($dev['firmware'] === '' && preg_match('/(?:Version|Software Release|RouterOS|JUNOS|FortiOS)\s+v?([\w.()\-]+)/i', $descr, $m)) {
        $dev['firmware'] = (preg_match('/Cisco IOS|IOS-XE|NX-OS|JUNOS|RouterOS|FortiOS/i', $descr, $os) ? $os[0] . ' ' : '') . rtrim($m[1], ',');
    }
    if ($dev['vendor'] === 'Cisco' && preg_match('/Version\s+([^\s,]+)/', $descr, $m)) {
        // Ta sama postać co w skanie przez SSH ("IOS 15.0(2)SE11") - po niej dopasowywane są wersje i podatności.
        $dev['firmware'] = match (true) {
            (bool) preg_match('/IOS[ -]XE/i', $descr) => 'IOS XE ',
            str_contains($descr, 'NX-OS') => 'NX-OS ',
            (bool) preg_match('/Adaptive Security/i', $descr) => 'ASA ',
            default => 'IOS ',
        } . $m[1];
    }
    if ($dev['model'] === '') {
        $dev['model'] = mb_substr(trim((string) preg_replace('/\s+/', ' ', explode("\n", $descr)[0])), 0, 120);
    }

    // Interfejsy
    $columns = [];
    foreach (['2.2.1.2' => 'descr', '2.2.1.3' => 'type', '2.2.1.6' => 'mac', '2.2.1.7' => 'admin', '2.2.1.8' => 'oper', '31.1.1.1.1' => 'name', '31.1.1.1.15' => 'speed', '31.1.1.1.18' => 'alias'] as $oid => $key) {
        foreach (snmp_walk($session, '1.3.6.1.2.1.' . $oid, 1500, 30) as $index => $value) {
            $columns[(int) $index][$key] = $value;
        }
    }
    $ifaces = [];
    $nameOf = [];
    foreach ($columns as $index => $c) {
        $name = snmp_text($c['name'] ?? '') ?: snmp_text($c['descr'] ?? '') ?: 'if' . $index;
        $name = mb_substr($name, 0, 120);
        if (isset($ifaces[$name])) {
            $name .= ' #' . $index;
        }
        $nameOf[$index] = $name;
        $ifType = (int) ($c['type'] ?? 0);
        $descr2 = snmp_text($c['descr'] ?? '');
        $ifaces[$name] = net_iface($name, [
            'description' => snmp_text($c['alias'] ?? '') ?: ($descr2 !== $name ? $descr2 : ''),
            'mac' => snmp_mac($c['mac'] ?? null),
            'status' => (int) ($c['admin'] ?? 1) === 2 ? 'disabled' : ((int) ($c['oper'] ?? 2) === 1 ? 'up' : 'down'),
            'mode' => match ($ifType) { 24 => 'loopback', 209 => 'bridge', 135, 136 => 'vlan', default => 'routed' },
            'speed' => (int) ($c['speed'] ?? 0) > 0 ? (int) $c['speed'] . ' Mb/s' : '',
            'type' => (string) $ifType,
        ]);
    }

    // Adresy IP: indeks = adres, wartości = numer interfejsu i maska
    $ipIf = snmp_walk($session, '1.3.6.1.2.1.4.20.1.2', 2000, 20);
    $ipMask = snmp_walk($session, '1.3.6.1.2.1.4.20.1.3', 2000, 20);
    foreach ($ipIf as $ip => $ifIndex) {
        $name = $nameOf[(int) $ifIndex] ?? null;
        if ($name === null || $ip === '0.0.0.0' || str_starts_with((string) $ip, '127.')) {
            continue;
        }
        $ifaces[$name]['ips'][] = isset($ipMask[$ip]) ? net_mask_to_cidr((string) $ip, (string) $ipMask[$ip]) : (string) $ip;
    }

    // VLAN-y (Q-BRIDGE): nazwy, VLAN portu (PVID) i przynależność portów z map bitowych
    $basePort = [];
    foreach (snmp_walk($session, '1.3.6.1.2.1.17.1.4.1.2', 2000, 20) as $port => $ifIndex) {
        $basePort[(int) $port] = (int) $ifIndex;
    }
    foreach (snmp_walk($session, '1.3.6.1.2.1.17.7.1.4.3.1.1', 4094, 30) as $vlan => $name) {
        if (vlan_valid_tag($vlan)) {
            $dev['vlans'][(int) $vlan] = snmp_text($name);
        }
    }
    if ($basePort) {
        foreach (snmp_walk($session, '1.3.6.1.2.1.17.7.1.4.5.1.1', 2000, 20) as $port => $pvid) {
            $name = $nameOf[$basePort[(int) $port] ?? -1] ?? null;
            if ($name !== null && vlan_valid_tag($pvid) && empty($ifaces[$name]['ips'])) {
                $ifaces[$name]['access_vlan'] = (int) $pvid;
                $ifaces[$name]['mode'] = 'access';
            }
        }
        $egress = snmp_walk($session, '1.3.6.1.2.1.17.7.1.4.3.1.2', 4094, 30);
        $untagged = snmp_walk($session, '1.3.6.1.2.1.17.7.1.4.3.1.4', 4094, 30);
        $ports = function (mixed $bitmap) use ($basePort, $nameOf): array {
            $out = [];
            foreach (is_string($bitmap) ? str_split($bitmap) : [] as $i => $byte) {
                $byte = ord($byte);
                for ($bit = 0; $bit < 8 && $byte; $bit++) {
                    if ($byte & (0x80 >> $bit)) {
                        $name = $nameOf[$basePort[$i * 8 + $bit + 1] ?? -1] ?? null;
                        if ($name !== null) {
                            $out[] = $name;
                        }
                    }
                }
            }
            return $out;
        };
        foreach ($egress as $vlan => $bitmap) {
            if (!vlan_valid_tag($vlan)) {
                continue;
            }
            $plain = array_flip($ports($untagged[$vlan] ?? ''));
            foreach ($ports($bitmap) as $name) {
                if (isset($plain[$name])) {
                    $ifaces[$name]['untagged'][] = (int) $vlan;
                } else {
                    $ifaces[$name]['tagged'][] = (int) $vlan;
                }
            }
        }
        foreach ($ifaces as $name => $iface) {
            if ($iface['tagged']) {
                $ifaces[$name]['mode'] = 'trunk';
                $ifaces[$name]['native_vlan'] = $iface['access_vlan'];
                $ifaces[$name]['access_vlan'] = null;
                $ifaces[$name]['allowed_text'] = implode(',', $iface['tagged']);
            }
        }
    }
    $dev['interfaces'] = array_values($ifaces);

    // Sąsiedzi: tablica ARP (indeks = numer interfejsu + adres IP)
    foreach (snmp_walk($session, '1.3.6.1.2.1.4.22.1.2', 3000, 40) as $index => $mac) {
        if (preg_match('/^(\d+)\.(\d+\.\d+\.\d+\.\d+)$/', (string) $index, $m) && snmp_mac($mac) !== '') {
            $dev['neighbors'][] = ['ip' => $m[2], 'mac' => snmp_mac($mac), 'interface' => $nameOf[(int) $m[1]] ?? '', 'source' => 'arp'];
        }
    }
    // Sąsiedzi LLDP (indeks: znacznik czasu, port lokalny, numer sąsiada)
    $lldp = [];
    foreach ([5 => 'chassis', 7 => 'port', 8 => 'port_descr', 9 => 'name', 10 => 'descr'] as $column => $key) {
        foreach (snmp_walk($session, '1.0.8802.1.1.2.1.4.1.1.' . $column, 500, 15) as $index => $value) {
            $lldp[(string) $index][$key] = $value;
        }
        if (!$lldp) {
            break;
        }
    }
    if ($lldp) {
        $localPorts = [];
        foreach (snmp_walk($session, '1.0.8802.1.1.2.1.3.7.1.3', 1500, 15) as $port => $value) {
            $localPorts[(int) $port] = snmp_text($value);
        }
        $addresses = [];
        foreach (array_keys(snmp_walk($session, '1.0.8802.1.1.2.1.4.2.1.4', 500, 15)) as $index) {
            // ...port.sąsiad.rodzina(1 = IPv4).długość.a.b.c.d
            if (preg_match('/^\d+\.(\d+)\.(\d+)\.1\.4\.(\d+\.\d+\.\d+\.\d+)$/', (string) $index, $m)) {
                $addresses[$m[1] . '.' . $m[2]] ??= $m[3];
            }
        }
        foreach ($lldp as $index => $n) {
            $parts = explode('.', $index);
            $localPort = (int) ($parts[1] ?? 0);
            $key = $localPort . '.' . ($parts[2] ?? '');
            $portName = $localPorts[$localPort] ?? '';
            $dev['neighbors'][] = [
                'ip' => $addresses[$key] ?? '', 'mac' => snmp_mac($n['chassis'] ?? null),
                'interface' => isset($ifaces[$portName]) ? $portName : ($nameOf[$localPort] ?? $portName),
                'device' => snmp_text($n['name'] ?? ''), 'platform' => mb_substr(snmp_text($n['descr'] ?? ''), 0, 120),
                'remote_port' => snmp_text($n['port_descr'] ?? '') ?: snmp_text($n['port'] ?? ''), 'source' => 'lldp',
            ];
        }
    }
    $say('SNMP: interfejsów ' . count($dev['interfaces']) . ', VLAN-ów ' . count($dev['vlans']) . ', sąsiadów ' . count($dev['neighbors']) . ', zapytań ' . $session['requests'] . '.');
    return $dev;
}

/** Skan urządzenia sieciowego przez SNMP (typ połączenia "snmp"). */
function scan_net_snmp(array &$ctx): array
{
    $target = $ctx['target'];
    $options = snmp_options_for_target($target, (string) $ctx['secret']);
    if (!empty($ctx['hop'])) {
        $options['hop'] = $ctx['hop'];
    }
    scan_log($ctx, 'SNMP v' . $options['version'] . ($options['version'] === '3'
        ? ', użytkownik ' . $options['user'] . ', uwierzytelnianie ' . ($options['auth_proto'] ?: 'brak') . ', szyfrowanie ' . ($options['auth_proto'] && $options['priv_proto'] ? $options['priv_proto'] : 'brak')
        : ''));
    $session = snmp_open((string) $target['host'], (int) $target['port'], $options);
    try {
        $dev = snmp_collect($session, (string) $target['device_type'], function (string $line) use (&$ctx) {
            scan_log($ctx, $line);
        });
    } finally {
        snmp_close($session);
    }
    return import_network_device_scan($ctx, $dev);
}
