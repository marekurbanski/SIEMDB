<?php

/**
 * Wysyłka wiadomości: e-mail (SMTP), SMS (SMSAPI) i wywołania HTTP (POST / GET).
 *
 * Konfiguracja (Ustawienia → E-mail i SMS) leży w bazie, a hasło SMTP i token SMSAPI są zaszyfrowane kluczem z app/storage.
 * W plikach programu nie ma żadnych adresów, loginów ani tokenów (wyjątek: adres autora w feedback.php).
 *
 * outbox_add() odkłada wiadomość do kolejki, a wysyła ją cli/notify.php co kilka sekund (3 próby).
 * Kody logowania idą od razu (sms_send), bo użytkownik na nie czeka.
 */

const OUTBOX_MAX_TRIES = 3;
const MAIL_SECURITY = ['starttls' => 'STARTTLS', 'tls' => 'SSL/TLS', 'none' => ''];
const SMS_HOSTS = ['https://api.smsapi.pl', 'https://api2.smsapi.pl'];       // drugi: zapasowy adres z dokumentacji SMSAPI

function migrate_messaging(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS outbox (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        kind VARCHAR(20) NOT NULL DEFAULT 'alert',
        channel VARCHAR(10) NOT NULL,
        recipient VARCHAR(255) NOT NULL,
        subject VARCHAR(255) NULL,
        payload_enc MEDIUMTEXT NULL,
        status VARCHAR(10) NOT NULL DEFAULT 'queued',
        tries INT NOT NULL DEFAULT 0,
        next_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        error VARCHAR(500) NULL,
        notification_id INT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        sent_at DATETIME NULL,
        INDEX idx_outbox_queue (status, next_at),
        INDEX idx_outbox_time (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/* ====================== Konfiguracja ====================== */

function mail_config(): array
{
    $security = (string) setting_get('smtp_security', 'starttls');
    return [
        'host' => trim((string) setting_get('smtp_host', '')),
        'port' => setting_int('smtp_port', 587),
        'security' => isset(MAIL_SECURITY[$security]) ? $security : 'starttls',
        'verify' => setting_int('smtp_verify', 1) === 1,
        'user' => (string) setting_get('smtp_user', ''),
        'password' => scan_decrypt(setting_get('smtp_password_enc')),
        'from' => trim((string) setting_get('smtp_from', '')),
        'from_name' => trim((string) setting_get('smtp_from_name', '')) ?: app_name(),
    ];
}

function mail_configured(): bool
{
    return trim((string) setting_get('smtp_host', '')) !== '' && trim((string) setting_get('smtp_from', '')) !== '';
}

function sms_configured(): bool
{
    return (string) setting_get('sms_token_enc', '') !== '';
}

/** Numer w zapisie SMSAPI (48xxxxxxxxx) albo null. Polski numer może być bez kierunkowego. */
function phone_normalize(string $phone): ?string
{
    $digits = (string) preg_replace('/[\s().\-]+/', '', trim($phone));
    $digits = (string) preg_replace('/^(\+|00)/', '', $digits);
    if (!preg_match('/^\d{9,15}$/', $digits)) {
        return null;
    }
    return strlen($digits) === 9 ? '48' . $digits : $digits;
}

/** Numer do pokazania na ekranie logowania: tylko trzy ostatnie cyfry. */
function phone_mask(string $phone): string
{
    return '••• ••• ' . substr($phone, -3);
}

/* ====================== E-mail (SMTP) ====================== */

function mail_header_text(string $text): string
{
    $text = trim((string) preg_replace('/[\r\n\t]+/', ' ', $text));
    if (preg_match('/^[\x20-\x7E]*$/', $text)) {
        return $text;
    }
    // Całość w jednym kodowaniu (RFC 2047): po 10 znaków, żeby żaden fragment nie przekroczył 75 bajtów.
    return implode("\r\n ", array_map(fn ($part) => '=?UTF-8?B?' . base64_encode($part) . '?=', mb_str_split($text, 10)));
}

/** Treść HTML z tekstu: akapity i klikalne linki. */
function mail_html(string $body): string
{
    $html = nl2br(htmlspecialchars($body, ENT_QUOTES, 'UTF-8'));
    $html = (string) preg_replace('~https?://[^\s<]+~', '<a href="$0">$0</a>', $html);
    return '<!doctype html><html><head><meta charset="utf-8"></head><body style="font-family:Arial,sans-serif;font-size:14px;color:#212529;line-height:1.5">' . $html . '</body></html>';
}

/** Części MIME z załącznikami (koniec wiadomości multipart/mixed). */
function mail_attachment_parts(array $attachments, string $boundary): array
{
    if (!$attachments) {
        return [];
    }
    $parts = [];
    foreach ($attachments as $file) {
        $raw = trim((string) preg_replace('/[\r\n"\\\\]+/', '_', (string) ($file['name'] ?? ''))) ?: 'plik';
        $ascii = (string) preg_replace('/[^A-Za-z0-9._-]+/', '_', (string) (@iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $raw) ?: 'plik'));
        // RFC 2231 (pełna nazwa w UTF-8) + nazwa ASCII dla starszych programów pocztowych
        $param = '"' . $ascii . '"' . ($ascii !== $raw ? "; filename*=UTF-8''" . rawurlencode($raw) : '');
        $mime = preg_match('~^[a-z0-9.+-]+/[a-z0-9.+-]+$~i', (string) ($file['mime'] ?? '')) ? (string) $file['mime'] : 'application/octet-stream';
        array_push($parts, '--' . $boundary, 'Content-Type: ' . $mime . '; name="' . $ascii . '"', 'Content-Disposition: attachment; filename=' . $param,
            'Content-Transfer-Encoding: base64', '', trim(chunk_split((string) ($file['data'] ?? ''), 76, "\r\n")));
    }
    $parts[] = '--' . $boundary . '--';
    return $parts;
}

/** Wysyła jedną wiadomość. Błąd = wyjątek z opisem dla administratora (bez hasła). */
/** @param array $attachments [['name', 'mime', 'data' => base64], ...] */
function mail_send(string $to, string $subject, string $body, ?array $cfg = null, string $replyTo = '', array $attachments = []): void
{
    $cfg ??= mail_config();
    if ($cfg['host'] === '' || $cfg['from'] === '') {
        throw new RuntimeException('Poczta nie jest skonfigurowana (Ustawienia → E-mail i SMS).');
    }
    if (!filter_var($to, FILTER_VALIDATE_EMAIL) || !filter_var($cfg['from'], FILTER_VALIDATE_EMAIL)) {
        throw new RuntimeException('Niepoprawny adres e-mail.');
    }
    $ssl = ['verify_peer' => $cfg['verify'], 'verify_peer_name' => $cfg['verify'], 'allow_self_signed' => !$cfg['verify'], 'peer_name' => $cfg['host'], 'SNI_enabled' => true];
    $socket = @stream_socket_client(($cfg['security'] === 'tls' ? 'ssl' : 'tcp') . '://' . $cfg['host'] . ':' . $cfg['port'], $errno, $errstr, 15, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $ssl]));
    if (!$socket) {
        throw new RuntimeException('Brak połączenia z serwerem poczty ' . $cfg['host'] . ':' . $cfg['port'] . ($errstr !== '' ? ' – ' . $errstr : '') . '.');
    }
    stream_set_timeout($socket, 20);
    $read = function () use ($socket): array {
        $text = '';
        do {
            $line = fgets($socket, 2048);
            if ($line === false) {
                throw new RuntimeException('Serwer poczty przerwał połączenie.');
            }
            $text .= $line;
        } while (isset($line[3]) && $line[3] === '-');
        return [(int) substr($text, 0, 3), trim($text)];
    };
    $cmd = function (?string $line, array $expect, string $step) use ($socket, $read): string {
        if ($line !== null) {
            fwrite($socket, $line . "\r\n");
        }
        [$code, $text] = $read();
        if (!in_array($code, $expect, true)) {
            throw new RuntimeException('Serwer poczty odmówił (' . $step . '): ' . mb_substr(mb_scrub($text), 0, 300));
        }
        return $text;
    };
    try {
        $hello = 'EHLO ' . (preg_match('/^[A-Za-z0-9.-]+$/', (string) gethostname()) ? gethostname() : 'sysmon');
        $cmd(null, [220], 'HELO');
        $features = $cmd($hello, [250], 'EHLO');
        if ($cfg['security'] === 'starttls') {
            $cmd('STARTTLS', [220], 'STARTTLS');
            if (@stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT) !== true) {
                throw new RuntimeException('Nie udało się zaszyfrować połączenia z serwerem poczty (certyfikat albo wersja TLS).');
            }
            $features = $cmd($hello, [250], 'EHLO');
        }
        if ($cfg['user'] !== '') {
            if (preg_match('/^250[ -]AUTH[ =].*\bPLAIN\b/mi', $features)) {
                $cmd('AUTH PLAIN ' . base64_encode("\0" . $cfg['user'] . "\0" . $cfg['password']), [235], 'AUTH');
            } else {
                $cmd('AUTH LOGIN', [334], 'AUTH');
                $cmd(base64_encode($cfg['user']), [334], 'AUTH');
                $cmd(base64_encode($cfg['password']), [235], 'AUTH');
            }
        }
        $cmd('MAIL FROM:<' . $cfg['from'] . '>', [250], 'MAIL FROM');
        $cmd('RCPT TO:<' . $to . '>', [250, 251], 'RCPT TO');
        $cmd('DATA', [354], 'DATA');
        $boundary = 'sm' . bin2hex(random_bytes(12));
        $mixed = 'sx' . bin2hex(random_bytes(12));
        $name = mail_header_text($cfg['from_name']);
        $message = ($replyTo !== '' && filter_var($replyTo, FILTER_VALIDATE_EMAIL) ? 'Reply-To: <' . $replyTo . ">\r\n" : '') . implode("\r\n", [
            'Date: ' . date('r'),
            'From: ' . (str_starts_with($name, '=?') ? $name : '"' . addcslashes($name, '"\\') . '"') . ' <' . $cfg['from'] . '>',
            'To: <' . $to . '>',
            'Subject: ' . mail_header_text($subject),
            'Message-ID: <' . bin2hex(random_bytes(16)) . '@' . substr((string) strrchr($cfg['from'], '@'), 1) . '>',
            'Auto-Submitted: auto-generated',
            'MIME-Version: 1.0',
            ...($attachments ? ['Content-Type: multipart/mixed; boundary="' . $mixed . '"', '', '--' . $mixed] : []),
            'Content-Type: multipart/alternative; boundary="' . $boundary . '"',
            '',
            '--' . $boundary,
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: base64',
            '',
            trim(chunk_split(base64_encode($body), 76, "\r\n")),
            '--' . $boundary,
            'Content-Type: text/html; charset=UTF-8',
            'Content-Transfer-Encoding: base64',
            '',
            trim(chunk_split(base64_encode(mail_html($body)), 76, "\r\n")),
            '--' . $boundary . '--',
            ...mail_attachment_parts($attachments, $mixed),
        ]);
        $cmd($message . "\r\n.", [250], 'DATA');       // base64 i nagłówki nigdy nie zaczynają linii od kropki
        @fwrite($socket, "QUIT\r\n");
    } finally {
        fclose($socket);
    }
}

/* ====================== HTTP ====================== */

/** Zwraca [kod, treść, błąd]. Bez przekierowań, żeby dane nie poszły pod inny adres niż wpisany. */
function http_call(string $method, string $url, ?string $body = null, array $headers = [], int $timeout = 15): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS, CURLOPT_HTTPHEADER => $headers, CURLOPT_USERAGENT => 'SIEMDB', CURLOPT_CUSTOMREQUEST => $method,
    ]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }
    $response = curl_exec($ch);
    $result = [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), is_string($response) ? $response : '', curl_error($ch)];
    curl_close($ch);
    return $result;
}

/* ====================== SMS (SMSAPI) ====================== */

function sms_api(string $method, string $path, ?array $fields, ?string $token = null): array
{
    $token ??= scan_decrypt(setting_get('sms_token_enc'));
    if ($token === '') {
        throw new RuntimeException('SMS nie jest skonfigurowany (Ustawienia → E-mail i SMS).');
    }
    $lastError = '';
    foreach (SMS_HOSTS as $host) {
        [$code, $response, $error] = http_call($method, $host . $path, $fields !== null ? http_build_query($fields) : null, ['Authorization: Bearer ' . $token]);
        if ($code !== 0) {       // odpowiedź jest - na zapasowy adres przechodzimy tylko przy braku połączenia, inaczej SMS mógłby pójść dwa razy
            $data = json_decode($response, true);
            if (!is_array($data)) {
                throw new RuntimeException('SMSAPI: niezrozumiała odpowiedź (HTTP ' . $code . ').');
            }
            return $data;
        }
        $lastError = $error;
        if (!preg_match('/resolve|connect/i', $error)) {
            break;       // limit czasu po nawiązaniu połączenia: nie wiadomo, czy SMS już nie wyszedł
        }
    }
    throw new RuntimeException('Brak połączenia z SMSAPI: ' . $lastError);
}

function sms_error_text(array $data): string
{
    $code = (string) ($data['error'] ?? '');
    $known = [
        '11' => 'treść jest za długa albo pusta', '13' => 'niepoprawny numer telefonu', '14' => 'nazwa nadawcy nie jest aktywna w SMSAPI',
        '101' => 'błędny albo brakujący token', '102' => 'błędny login lub hasło', '103' => 'brak punktów na koncie SMSAPI', '105' => 'ten adres IP jest zablokowany w filtrze SMSAPI',
        '110' => 'usługa SMS jest niedostępna na tym koncie', '401' => 'token nie ma uprawnienia do wysyłania SMS', 'authorization_failed' => 'błędny albo brakujący token',
    ];
    return 'SMSAPI: ' . ($known[$code] ?? mb_substr((string) ($data['message'] ?? 'nieznany błąd'), 0, 200)) . ' (' . ($code !== '' ? $code : '?') . ').';
}

/** Wysyła SMS. $test = SMSAPI sprawdza wszystko, ale nic nie wysyła i nie pobiera punktów. */
function sms_send(string $phone, string $text, bool $test = false): void
{
    $number = phone_normalize($phone);
    if ($number === null) {
        throw new RuntimeException('Niepoprawny numer telefonu.');
    }
    $fields = ['to' => $number, 'message' => mb_substr($text, 0, 600), 'format' => 'json', 'encoding' => 'utf-8'];
    if (($from = trim((string) setting_get('sms_from', ''))) !== '') {
        $fields['from'] = $from;
    }
    if (setting_int('sms_normalize', 1) === 1) {
        $fields['normalize'] = 1;       // bez polskich znaków SMS mieści 160 zamiast 70 znaków
    }
    if ($test) {
        $fields['test'] = 1;
    }
    $data = sms_api('POST', '/sms.do', $fields);
    if (isset($data['error']) || empty($data['list'])) {
        throw new RuntimeException(sms_error_text($data));
    }
    if (!empty($data['list'][0]['error'])) {
        throw new RuntimeException(sms_error_text(['error' => $data['list'][0]['error']]));
    }
}

/** Stan konta SMSAPI: ['name', 'points']. */
function sms_account(): array
{
    $data = sms_api('GET', '/profile', null);
    if (!isset($data['points'])) {
        throw new RuntimeException(sms_error_text($data));
    }
    return ['name' => (string) ($data['username'] ?? $data['name'] ?? ''), 'points' => (float) $data['points']];
}

/* ====================== Kolejka ====================== */

/**
 * @param string $channel email | sms | post | get
 * @param array  $opts kind, notification_id, secret (treść znika po wysłaniu, np. link resetu), http => ['url', 'headers' => [], 'body']
 */
function outbox_add(string $channel, string $recipient, string $subject, string $body, array $opts = []): int
{
    $payload = ['body' => $body, 'secret' => !empty($opts['secret'])] + (isset($opts['http']) ? ['http' => $opts['http']] : [])
        + (!empty($opts['attachments']) && $channel === 'email' ? ['attachments' => $opts['attachments']] : []);
    db()->prepare('INSERT INTO outbox (kind, channel, recipient, subject, payload_enc, notification_id) VALUES (?, ?, ?, ?, ?, ?)')->execute([
        (string) ($opts['kind'] ?? 'alert'), $channel, mb_substr($recipient, 0, 255), mb_substr($subject, 0, 255),
        scan_encrypt(json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)), $opts['notification_id'] ?? null,
    ]);
    return (int) db()->lastInsertId();
}

function outbox_deliver(array $row): void
{
    $payload = json_decode(scan_decrypt($row['payload_enc']), true) ?: [];
    if ($row['channel'] === 'email') {
        mail_send((string) $row['recipient'], (string) $row['subject'], (string) ($payload['body'] ?? ''), null, '', (array) ($payload['attachments'] ?? []));
    } elseif ($row['channel'] === 'sms') {
        sms_send((string) $row['recipient'], (string) ($payload['body'] ?? ''));
    } else {
        $http = $payload['http'] ?? [];
        [$code, , $error] = http_call(strtoupper((string) $row['channel']), (string) ($http['url'] ?? ''), $http['body'] ?? null, (array) ($http['headers'] ?? []));
        if ($code < 200 || $code >= 300) {
            throw new RuntimeException($code === 0 ? 'Brak połączenia: ' . $error : 'Serwer odpowiedział HTTP ' . $code . '.');
        }
    }
}

/** Wysyła jedną pozycję i zapisuje wynik. Zwraca '' albo treść błędu. */
function outbox_process(array $row): string
{
    $pdo = db();
    // Próbę liczymy przed wysłaniem: gdyby proces padł w trakcie, wiadomość nie pójdzie w nieskończoność.
    $claim = $pdo->prepare("UPDATE outbox SET tries = tries + 1, next_at = NOW() + INTERVAL ? MINUTE WHERE id = ? AND status = 'queued' AND tries = ?");
    $claim->execute([[1, 5, 15][min(2, (int) $row['tries'])], (int) $row['id'], (int) $row['tries']]);
    if ($claim->rowCount() === 0) {
        return '';
    }
    try {
        outbox_deliver($row);
        $pdo->prepare("UPDATE outbox SET status = 'sent', sent_at = NOW(), error = NULL WHERE id = ?")->execute([(int) $row['id']]);
        $error = '';
    } catch (Throwable $e) {
        $error = mb_substr(mb_scrub($e->getMessage()), 0, 500);
        $failed = (int) $row['tries'] + 1 >= OUTBOX_MAX_TRIES;
        $pdo->prepare('UPDATE outbox SET error = ?, status = ? WHERE id = ?')->execute([$error, $failed ? 'failed' : 'queued', (int) $row['id']]);
        log_event('system', 'outbox_error', 'Nie wysłano wiadomości (' . $row['channel'] . '): ' . $error, $failed ? 'error' : 'warning', ['outbox' => (int) $row['id'], 'kind' => $row['kind']]);
    }
    if ($row['kind'] === 'reset') {
        $pdo->prepare("UPDATE outbox SET payload_enc = NULL WHERE id = ? AND status <> 'queued'")->execute([(int) $row['id']]);       // w treści był link z tokenem
    }
    return $error;
}

function outbox_run(int $limit = 50): int
{
    $rows = db()->query("SELECT * FROM outbox WHERE status = 'queued' AND next_at <= NOW() ORDER BY id LIMIT " . $limit)->fetchAll();
    foreach ($rows as $row) {
        outbox_process($row);
    }
    return count($rows);
}

function outbox_channel_label(string $channel): string
{
    return ['email' => t('E-mail'), 'sms' => 'SMS', 'post' => 'HTTP POST', 'get' => 'HTTP GET'][$channel] ?? $channel;
}
