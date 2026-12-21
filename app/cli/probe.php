<?php

/**
 * Sonda SIEMDB: skanuje urządzenia w sieci, której portal nie widzi, i odsyła wyniki przez API.
 *
 *   SYSMON_URL="https://adres-portalu" SYSMON_PROBE_TOKEN="smk_..." php app/cli/probe.php [--once]
 *
 * Co kilkadziesiąt sekund pyta portal o urządzenia do skanu (zlecone z panelu albo z harmonogramu), skanuje je
 * tym samym kodem co portal (SSH / API urządzeń) i odsyła zebrane dane. Połączenia są tylko wychodzące: sonda → portal.
 *
 * Zmienne:
 *   SYSMON_URL                 adres portalu (bez /api.php)
 *   SYSMON_PROBE_TOKEN         token sondy (z „Ustawienia → Agenty → Agenty skanujące → Sondy”) albo SYSMON_PROBE_TOKEN_FILE = plik z tokenem
 *   SYSMON_PROBE_SECRETS       plik JSON z hasłami trzymanymi tylko na sondzie: {"nazwa albo adres": {"username": "...", "password": "..."}}
 *   SYSMON_INSECURE_TLS=1      nie sprawdzaj certyfikatu portalu (tylko dla certyfikatów samopodpisanych)
 *   --once                     jeden obieg i koniec (np. z crona)
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../probe_bootstrap.php';

const PROBE_VERSION = '1.0';

$probeUrl = rtrim((string) getenv('SYSMON_URL'), '/');
$probeToken = trim((string) getenv('SYSMON_PROBE_TOKEN'));
if ($probeToken === '' && getenv('SYSMON_PROBE_TOKEN_FILE') && is_readable((string) getenv('SYSMON_PROBE_TOKEN_FILE'))) {
    $probeToken = trim((string) file_get_contents((string) getenv('SYSMON_PROBE_TOKEN_FILE')));
}
$probeOnce = in_array('--once', $argv, true);

function probe_say(string $line): void
{
    printf("[%s] %s\n", date('Y-m-d H:i:s'), $line);
}

if ($probeUrl === '' || $probeToken === '') {
    fwrite(STDERR, "Ustaw SYSMON_URL (adres portalu) i SYSMON_PROBE_TOKEN (token sondy z panelu: Ustawienia → Agenty → Agenty skanujące → Sondy).\n");
    exit(2);
}
if (!function_exists('curl_init')) {
    fwrite(STDERR, "Sonda wymaga rozszerzenia PHP curl.\n");
    exit(2);
}

/** Żądanie do API portalu. Zwraca ['status' => kod HTTP (0 = brak połączenia), 'json' => tablica|null, 'error' => opis]. */
function probe_call(string $method, string $path, ?array $body = null): array
{
    global $probeUrl, $probeToken;
    $ch = curl_init($probeUrl . '/api.php/v1' . $path);
    $headers = ['Authorization: Bearer ' . $probeToken, 'Accept: application/json'];
    $options = [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 15,
        CURLOPT_TIMEOUT => 600,
        CURLOPT_FOLLOWLOCATION => false,
    ];
    if (getenv('SYSMON_INSECURE_TLS') === '1') {
        $options[CURLOPT_SSL_VERIFYPEER] = false;
        $options[CURLOPT_SSL_VERIFYHOST] = 0;
    }
    if ($body !== null) {
        $json = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        // Wyniki skanów bywają duże (konfiguracja, setki sąsiadów) - idą spakowane.
        $options[CURLOPT_POSTFIELDS] = gzencode((string) $json, 6);
        $headers[] = 'Content-Type: application/json';
        $headers[] = 'X-Sysmon-Encoding: gzip';
    }
    $options[CURLOPT_HTTPHEADER] = $headers;
    curl_setopt_array($ch, $options);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = $raw === false ? curl_error($ch) : '';
    curl_close($ch);
    $decoded = is_string($raw) ? json_decode($raw, true) : null;
    if ($error === '' && ($status >= 400 || !is_array($decoded))) {
        $error = is_array($decoded) ? (string) ($decoded['message'] ?? ($decoded['error'] ?? 'błąd')) : 'odpowiedź nie jest JSON-em (kod ' . $status . ')';
    }
    return ['status' => $status, 'json' => is_array($decoded) ? $decoded : null, 'error' => $error];
}

/** Hasła trzymane tylko na sondzie: plik JSON wskazany w SYSMON_PROBE_SECRETS. */
function probe_local_secrets(): array
{
    $file = (string) getenv('SYSMON_PROBE_SECRETS');
    if ($file === '' || !is_readable($file)) {
        return [];
    }
    $data = json_decode((string) file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

/** Dane logowania do urządzenia: wpis z pliku sondy (po nazwie albo adresie) ma pierwszeństwo przed hasłem z portalu. */
function probe_credentials(array $job): array
{
    $target = $job['target'];
    $local = probe_local_secrets();
    foreach ([(string) $target['name'], (string) $target['host']] as $key) {
        if (isset($local[$key]) && is_array($local[$key]) && isset($local[$key]['password'])) {
            return [(string) ($local[$key]['username'] ?? $target['username']), (string) $local[$key]['password']];
        }
    }
    if (!empty($job['secret_on_probe']) || !isset($job['secret'])) {
        throw new RuntimeException('Brak hasła: to urządzenie ma hasło trzymane na sondzie, a plik haseł sondy (SYSMON_PROBE_SECRETS) nie ma wpisu „' . $target['name'] . '” ani „' . $target['host'] . '”.');
    }
    return [(string) $target['username'], (string) $job['secret']];
}

function probe_run_job(array $job): void
{
    $target = (array) $job['target'];
    $ctx = ['target' => $target, 'secret' => '', 'log' => [], 'warnings' => [], 'collect_only' => true, 'collected' => []];
    $started = microtime(true);
    $status = 'ok';
    $message = '';
    try {
        [$ctx['target']['username'], $ctx['secret']] = probe_credentials($job);
        if (is_array($job['hop'] ?? null)) {
            // Hop: urządzenie za innym urządzeniem; hasło pośredniczącego z portalu albo z pliku haseł sondy.
            $hopCfg = $job['hop'];
            try {
                [$hopCfg['username'], $hopSecret] = probe_credentials(['target' => ['name' => (string) $hopCfg['name'], 'host' => (string) $hopCfg['host'], 'username' => (string) $hopCfg['username']],
                    'secret' => $hopCfg['secret'] ?? null, 'secret_on_probe' => !isset($hopCfg['secret'])]);
            } catch (RuntimeException $e) {
                throw new RuntimeException('Urządzenie pośredniczące: ' . $e->getMessage());
            }
            $hop = scan_hop_from_config($hopCfg, $hopSecret) ?? throw new RuntimeException('Nieprawidłowe dane urządzenia pośredniczącego (hop).');
            scan_hop_attach($ctx, $hop);
        }
        scan_log($ctx, 'Start (sonda ' . gethostname() . '): ' . $target['device_type'] . ' / ' . $target['connection_type'] . ' → ' . $target['host'] . ':' . $target['port']);
        $handler = scan_handler_for($target);
        if ($target['connection_type'] === 'ssh' && ($target['device_type'] === 'mikrotik' || !empty($ctx['hop']))) {
            scan_ssh_mux_open($ctx);      // jedno logowanie na cały skan
        }
        $handler($ctx);
        if (!$ctx['collected']) {
            throw new RuntimeException('Skan nie zwrócił danych.');
        }
        // Sieci dodatkowe: urządzenie samo przeszukuje sieci, do których ma trasę - wynik jedzie do portalu jako „netsweep”.
        if (function_exists('discovery_sweep_collect') && discovery_sweep_networks($target)) {
            try {
                $sweep = discovery_sweep_collect($ctx);
                if ($sweep) {
                    $ctx['collected'][] = $sweep;
                }
            } catch (Throwable $e) {
                scan_log($ctx, 'Sieci dodatkowe przerwane: ' . $e->getMessage());
                $ctx['warnings'][] = 'Sieci dodatkowe nie powiodły się: ' . mb_substr($e->getMessage(), 0, 200);
            }
        }
        $status = $ctx['warnings'] ? 'warning' : 'ok';
    } catch (Throwable $e) {
        $status = 'error';
        $message = $e->getMessage();
        scan_log($ctx, 'BŁĄD: ' . $message);
    }
    $duration = (int) round((microtime(true) - $started) * 1000);

    $sent = probe_call('POST', '/probe/results', [
        'target_id' => (int) $target['id'],
        'status' => $status,
        'message' => $message,
        'warnings' => array_values($ctx['warnings']),
        'log' => $ctx['log'],
        'collected' => $status === 'error' ? [] : $ctx['collected'],
        'duration_ms' => $duration,
    ]);
    $reply = $sent['json'] ?? [];
    $final = $sent['error'] !== '' ? 'nie odesłano wyniku: ' . $sent['error'] : (string) ($reply['message'] ?? '');

    // Skan otoczenia, krok drugi: portal wskazał hosty widziane przez urządzenie - ping z urządzenia, porty z sondy.
    $plan = $reply['discovery'] ?? null;
    if ($sent['error'] === '' && is_array($plan) && !empty($plan['ips'])) {
        $logFrom = count($ctx['log']);
        $pings = null;
        try {
            $pings = discovery_ping_from_target($ctx, array_map('strval', (array) $plan['ips']));
        } catch (Throwable $e) {
            scan_log($ctx, 'Skan otoczenia: ping z urządzenia nie powiódł się - ' . $e->getMessage());
        }
        scan_log($ctx, $pings === null ? 'Skan otoczenia: ping z tego typu urządzenia nie jest obsługiwany - tylko porty z sondy.'
            : 'Skan otoczenia: ping z urządzenia - sprawdzono ' . count($pings) . ', odpowiada ' . count(array_filter($pings, fn ($p) => $p['ok'])) . '.');
        // Porty: najpierw hosty odpowiadające na ping, najwyżej tyle, ile portal pozwala na jeden przebieg.
        $portIps = array_map('strval', (array) ($plan['port_ips'] ?? []));
        usort($portIps, fn ($a, $b) => (int) empty($pings[$a]['ok']) <=> (int) empty($pings[$b]['ok']));
        $portIps = array_slice($portIps, 0, max(0, (int) ($plan['port_limit'] ?? 40)));
        $ports = $portIps ? discovery_probe_ports($portIps) : [];
        $done = probe_call('POST', '/probe/discovery', ['target_id' => (int) $target['id'], 'pings' => $pings, 'ports' => (object) $ports, 'log' => array_slice($ctx['log'], $logFrom)]);
        $final .= $done['error'] !== '' ? ' (skan otoczenia nie odesłany: ' . $done['error'] . ')' : ' ' . (string) ($done['json']['message'] ?? '');
    }
    scan_ssh_mux_close($ctx);
    probe_say(sprintf('%-28s %-8s %5.1fs  %s', mb_substr((string) $target['name'], 0, 28), $sent['error'] !== '' ? 'błąd' : (string) ($reply['status'] ?? $status), $duration / 1000, mb_substr(trim($final), 0, 300)));
}

probe_say('sonda SIEMDB ' . PROBE_VERSION . ' → ' . $probeUrl . ($probeOnce ? ' (jeden obieg)' : ''));
$failures = 0;
while (true) {
    $poll = probe_call('GET', '/probe/jobs?' . http_build_query(['version' => PROBE_VERSION, 'hostname' => (string) gethostname()]));
    $sleep = 60;
    if ($poll['error'] !== '') {
        $failures++;
        // Ten sam błąd co minutę nie zalewa logu: pierwszy raz, potem co 15 prób.
        if ($failures === 1 || $failures % 15 === 0) {
            probe_say('portal niedostępny albo odrzucił token (' . ($poll['status'] ?: 'brak połączenia') . '): ' . $poll['error']);
        }
        if ($probeOnce) {
            exit(1);
        }
    } else {
        if ($failures > 0) {
            probe_say('połączenie z portalem przywrócone');
        }
        $failures = 0;
        foreach ((array) ($poll['json']['jobs'] ?? []) as $job) {
            if (is_array($job) && is_array($job['target'] ?? null)) {
                probe_run_job($job);
            }
        }
        $sleep = max(10, min(300, (int) ($poll['json']['poll_seconds'] ?? 30)));
    }
    if ($probeOnce) {
        exit(0);
    }
    sleep($sleep);
}
