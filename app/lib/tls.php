<?php

/**
 * HTTPS portalu: certyfikat własny (self-signed), prośba o certyfikat (CSR) i wgrywanie certyfikatu dla domeny.
 *
 * Certyfikat i klucz są w bazie (klucz zaszyfrowany). Skrypt docker/siemdb-web.sh w kontenerze portalu pobiera je przez cli/tls.php
 * i podaje Apache; znacznik storage/tls.flag mówi mu, że coś się zmieniło.
 */

const TLS_DEFAULT_DAYS = 825;       // dłuższych certyfikatów Apple nie przyjmuje, nawet dodanych ręcznie do zaufanych
const TLS_RENEW_DAYS = 30;

/** Port HTTPS widziany z zewnątrz. */
function tls_port(): int
{
    return (int) (getenv('SYSMON_HTTPS_PORT') ?: 8443);
}

/** Host z paska adresu, bez portu ('' gdy zapis jest niepoprawny). */
function tls_request_host(): string
{
    $host = strtolower((string) preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? '')));
    return preg_match('/^[a-z0-9.-]{1,253}$/', $host) ? $host : '';
}

function tls_url(string $host): string
{
    return 'https://' . $host . (tls_port() === 443 ? '' : ':' . tls_port());
}

/** Nazwy i adresy IP z pola formularza. */
function tls_parse_names(string $text): array
{
    $names = [];
    foreach (preg_split('/[\s,;]+/', strtolower($text), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $name) {
        $label = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?';
        if (!filter_var($name, FILTER_VALIDATE_IP) && (strlen($name) > 253 || !preg_match('/^(\*\.)?' . $label . '(\.' . $label . ')*$/', $name) || preg_match('/^[\d.]+$/', $name))) {
            throw new RuntimeException(t('Niepoprawna nazwa lub adres: {name}.', ['name' => $name]));
        }
        $names[$name] = true;
    }
    if (!$names || count($names) > 20) {
        throw new RuntimeException(t('Podaj od 1 do 20 nazw lub adresów.'));
    }
    return array_map('strval', array_keys($names));
}

/** Plik konfiguracji OpenSSL z nazwami certyfikatu; PHP nie umie podać ich inaczej. */
function tls_with_config(array $names, callable $run): mixed
{
    $alt = implode(',', array_map(fn ($n) => (filter_var($n, FILTER_VALIDATE_IP) ? 'IP:' : 'DNS:') . $n, $names));
    $file = tempnam(sys_get_temp_dir(), 'tls');
    file_put_contents($file, "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={$alt}\n");
    try {
        return $run(['config' => $file, 'digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    } finally {
        @unlink($file);
    }
}

function tls_subject(array $names): array
{
    return ['commonName' => substr($names[0], 0, 64)];
}

/** Certyfikat podpisany własnym kluczem. Zwraca [certyfikat PEM, klucz PEM]. */
function tls_self_signed(array $names, int $days = TLS_DEFAULT_DAYS): array
{
    return tls_with_config($names, function (array $options) use ($names, $days): array {
        $key = openssl_pkey_new($options);
        $csr = $key ? openssl_csr_new(tls_subject($names), $key, $options) : false;
        $cert = $csr ? openssl_csr_sign($csr, null, $key, $days, $options + ['x509_extensions' => 'ext'], random_int(1, PHP_INT_MAX)) : false;
        if (!$cert || !openssl_x509_export($cert, $certPem) || !openssl_pkey_export($key, $keyPem, null, $options)) {
            throw new RuntimeException(t('Nie udało się utworzyć certyfikatu.'));
        }
        return [$certPem, $keyPem];
    });
}

/** Nowy klucz i prośba o certyfikat (CSR) dla urzędu. Klucz czeka w bazie na podpisany certyfikat. */
function tls_create_csr(array $names): void
{
    [$csrPem, $keyPem] = tls_with_config($names, function (array $options) use ($names): array {
        $key = openssl_pkey_new($options);
        $csr = $key ? openssl_csr_new(tls_subject($names), $key, $options + ['req_extensions' => 'ext']) : false;
        if (!$csr || !openssl_csr_export($csr, $csrPem) || !openssl_pkey_export($key, $keyPem, null, $options)) {
            throw new RuntimeException(t('Nie udało się utworzyć certyfikatu.'));
        }
        return [$csrPem, $keyPem];
    });
    setting_set('https_csr', $csrPem);
    setting_set('https_csr_key_enc', scan_encrypt($keyPem));
}

/**
 * Sprawdza wgrane pliki: certyfikat musi pasować do klucza i być ważny. Zwraca łańcuch PEM z certyfikatem portalu na początku.
 */
function tls_check_pair(string $certText, string $keyPem): string
{
    preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', str_replace("\r", '', $certText), $m);
    if (!$m[0]) {
        throw new RuntimeException(t('W pliku nie ma certyfikatu w formacie PEM (-----BEGIN CERTIFICATE-----).'));
    }
    $leaf = null;
    $rest = [];
    foreach (array_unique($m[0]) as $pem) {
        $cert = @openssl_x509_read($pem);
        if (!$cert) {
            throw new RuntimeException(t('Nie da się odczytać certyfikatu.'));
        }
        openssl_x509_export($cert, $clean);
        if ($leaf === null && openssl_x509_check_private_key($cert, $keyPem)) {
            $leaf = $clean;
        } else {
            $rest[] = $clean;
        }
    }
    if ($leaf === null) {
        throw new RuntimeException(t('Certyfikat nie pasuje do klucza.'));
    }
    $info = tls_cert_info($leaf);
    if ($info['to'] < time()) {
        throw new RuntimeException(t('Certyfikat wygasł {date}.', ['date' => date('Y-m-d', $info['to'])]));
    }
    return $leaf . implode('', $rest);
}

/** Klucz prywatny z pliku (także zaszyfrowany hasłem) w zwykłym zapisie PEM. */
function tls_read_key(string $text, string $password): string
{
    $key = @openssl_pkey_get_private($text, $password);
    if (!$key) {
        throw new RuntimeException(t('Nie da się odczytać klucza prywatnego. Sprawdź plik i hasło klucza.'));
    }
    return tls_with_config(['localhost'], function (array $options) use ($key): string {
        openssl_pkey_export($key, $pem, null, ['config' => $options['config']]);
        return (string) $pem;
    });
}

function tls_store(string $certPem, string $keyPem, string $source): void
{
    $pdo = db();
    $pdo->beginTransaction();
    setting_set('https_cert', $certPem);
    setting_set('https_key_enc', scan_encrypt($keyPem));
    setting_set('https_source', $source);
    $pdo->commit();
    tls_touch();
}

/** Daje znać serwerowi WWW, że ma wczytać certyfikat. */
function tls_touch(): void
{
    @file_put_contents(scan_storage_dir() . '/tls.flag', (string) microtime(true));
}

/** Dane certyfikatu: names, issuer, from, to, days (do końca), self, fingerprint; null, gdy go nie ma. */
function tls_cert_info(?string $pem): ?array
{
    $cert = $pem ? @openssl_x509_read($pem) : false;
    $data = $cert ? openssl_x509_parse($cert) : false;
    if (!$data) {
        return null;
    }
    $names = [];
    foreach (explode(',', (string) ($data['extensions']['subjectAltName'] ?? '')) as $part) {
        $names[] = trim((string) preg_replace('/^\s*(DNS|IP Address):/', '', $part));
    }
    $names = array_values(array_filter($names)) ?: array_filter([(string) (is_array($data['subject']['CN'] ?? '') ? end($data['subject']['CN']) : ($data['subject']['CN'] ?? ''))]);
    $issuer = $data['issuer']['O'] ?? $data['issuer']['CN'] ?? '';
    return ['names' => $names, 'issuer' => (string) (is_array($issuer) ? end($issuer) : $issuer), 'from' => (int) $data['validFrom_time_t'], 'to' => (int) $data['validTo_time_t'],
        'days' => (int) floor(((int) $data['validTo_time_t'] - time()) / 86400), 'self' => $data['subject'] == $data['issuer'], 'fingerprint' => (string) openssl_x509_fingerprint($cert, 'sha256')];
}

function tls_current(): ?array
{
    return tls_cert_info(setting_get('https_cert'));
}

/** Stan serwera WWW: ['fingerprint' => certyfikat w użyciu, 'error' => '' | 'port' | 'config', 'at']. Pusta tablica = stary obraz kontenera. */
function tls_server_state(): array
{
    clearstatcache(true, $file = scan_storage_dir() . '/tls-status.json');
    return json_decode((string) @file_get_contents($file), true) ?: [];
}

function tls_active(): bool
{
    $state = tls_server_state();
    return $state && ($state['error'] ?? '') !== 'port' && ($state['fingerprint'] ?? '') !== '';
}

/** Czeka, aż serwer WWW wczyta bieżący certyfikat. */
function tls_wait_applied(int $seconds = 12): bool
{
    $want = tls_current()['fingerprint'] ?? '';
    for ($i = 0; $i < $seconds * 2; $i++) {
        if ((tls_server_state()['fingerprint'] ?? '') === $want) {
            return true;
        }
        usleep(500000);
    }
    return false;
}

/** Certyfikat dla serwera WWW; przy pierwszym uruchomieniu powstaje własny. */
function tls_ensure(): void
{
    if (!tls_current()) {
        [$cert, $key] = tls_self_signed(tls_default_names());
        tls_store($cert, $key, 'self');
        log_event('settings', 'https_auto', 'Utworzono własny certyfikat HTTPS');
    }
}

/** Nazwy na start: localhost, adres portalu z ustawień i nazwa z paska adresu. */
function tls_default_names(): array
{
    $names = ['localhost', '127.0.0.1'];
    foreach ([(string) parse_url(portal_url(), PHP_URL_HOST), tls_request_host()] as $host) {
        if ($host !== '' && !in_array($host, $names, true)) {
            array_unshift($names, $host);
        }
    }
    foreach (portal_scan_interfaces() as $ip => $_) {
        $names[] = $ip;
    }
    return array_slice(array_values(array_unique($names)), 0, 20);
}

/** Własny certyfikat odnawia się sam przed końcem ważności, z tymi samymi nazwami. Wgranych portal nie rusza. */
function tls_renew_if_due(): bool
{
    $info = tls_current();
    if (!$info || setting_get('https_source') !== 'self' || $info['days'] > TLS_RENEW_DAYS) {
        return false;
    }
    [$cert, $key] = tls_self_signed($info['names']);
    tls_store($cert, $key, 'self');
    log_event('settings', 'https_renew', 'Odnowiono własny certyfikat HTTPS');
    return true;
}

/**
 * Przekierowanie stron z HTTP na HTTPS. Agenty i API mają własne adresy (agent.php, api.php) i dalej mogą używać HTTP.
 * Gdy serwer WWW nie obsługuje HTTPS (np. zajęty port), przekierowania nie ma, żeby nie odciąć dostępu.
 */
function tls_redirect_if_needed(): void
{
    if (request_is_https() || isset($_GET['health']) || !in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)
        || setting_get('https_redirect') !== '1' || ($host = tls_request_host()) === '' || !tls_active()) {
        return;
    }
    $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
    header('Location: ' . tls_url($host) . (str_starts_with($uri, '/') ? $uri : '/'), true, 302);
    exit;
}
