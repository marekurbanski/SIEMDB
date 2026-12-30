<?php

/**
 * Kraj adresu IP do mapy ataków w raporcie incydentów.
 *
 * Źródło: publiczny rejestr przydziałów adresów prowadzony przez rejestry regionalne (RIPE, ARIN, APNIC, LACNIC, AFRINIC),
 * jeden plik ze wszystkimi. Portal pobiera go sam raz w tygodniu i trzyma u siebie - przy raporcie żaden adres
 * atakującego nie wychodzi na zewnątrz. Kraj oznacza kraj, w którym zarejestrowano przydział, więc serwer w chmurze
 * może fizycznie stać gdzie indziej.
 */

const IPGEO_URL = 'https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats';
const IPGEO_DAYS = 7;

function migrate_ipgeo(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS ip_country (
        ip_from VARBINARY(16) NOT NULL PRIMARY KEY,
        ip_to VARBINARY(16) NOT NULL,
        cc CHAR(2) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
}

/** Kiedy ostatnio pobrano rejestr (pusty tekst = jeszcze nigdy). */
function ipgeo_synced_at(): string
{
    return (string) setting_get('ipgeo_synced_at', '');
}

/** Adresy z rejestru jako 16 bajtów: IPv4 dopełnione zerami z przodu, żeby porównywać je razem z IPv6 w jednym indeksie. */
function ipgeo_bin(string $ip): ?string
{
    $bin = @inet_pton($ip);
    if ($bin === false) {
        return null;
    }
    return strlen($bin) === 4 ? str_repeat("\0", 12) . $bin : $bin;
}

/** Kraje podanych adresów: [ip => kod kraju]. Adres spoza rejestru (prywatny, nieprzydzielony) jest pomijany. */
function ipgeo_countries(array $ips): array
{
    $out = [];
    if (ipgeo_synced_at() === '') {
        return $out;
    }
    $stmt = db()->prepare('SELECT ip_to, cc FROM ip_country WHERE ip_from <= ? ORDER BY ip_from DESC LIMIT 1');
    foreach (array_unique(array_map('strval', $ips)) as $ip) {
        $bin = ipgeo_bin($ip);
        if ($bin === null) {
            continue;
        }
        $stmt->execute([$bin]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($row && strcmp((string) $row['ip_to'], $bin) >= 0) {
            $out[$ip] = (string) $row['cc'];
        }
    }
    return $out;
}

/** Lista krajów: kod => [szerokość, długość, nazwa w języku interfejsu]. */
function ipgeo_country_list(): array
{
    static $cache = [];
    $lang = i18n_lang();
    if (!isset($cache[$lang])) {
        $col = ['pl' => 2, 'en' => 3, 'de' => 4, 'es' => 5, 'fr' => 6][$lang] ?? 3;
        $cache[$lang] = array_map(fn ($c) => [(float) $c[0], (float) $c[1], (string) $c[$col]], require __DIR__ . '/../config/countries.php');
    }
    return $cache[$lang];
}

/** Jedna linia rejestru → [początek, koniec, kraj] albo null (nagłówek, podsumowanie, numer AS, pula wolna). */
function ipgeo_parse_line(string $line): ?array
{
    $p = explode('|', trim($line));
    if (count($p) < 7 || !in_array($p[2], ['ipv4', 'ipv6'], true) || !preg_match('/^[A-Z]{2}$/', $p[1]) || $p[1] === 'ZZ' || !in_array($p[6], ['allocated', 'assigned'], true)) {
        return null;
    }
    $start = @inet_pton($p[3]);
    $value = (int) $p[4];
    if ($start === false || $value < 1) {
        return null;
    }
    if ($p[2] === 'ipv4') {
        // Wartość to liczba adresów (nie zawsze potęga dwójki).
        $first = unpack('N', $start)[1];
        $last = $first + $value - 1;
        if (strlen($start) !== 4 || $last > 0xFFFFFFFF) {
            return null;
        }
        return [str_repeat("\0", 12) . $start, str_repeat("\0", 12) . pack('N', $last), $p[1]];
    }
    // IPv6: wartość to długość prefiksu.
    if (strlen($start) !== 16 || $value > 128) {
        return null;
    }
    $end = $start;
    for ($bit = $value; $bit < 128; $bit++) {
        $end[intdiv($bit, 8)] = chr(ord($end[intdiv($bit, 8)]) | (0x80 >> ($bit % 8)));
    }
    return [$start, $end, $p[1]];
}

/** Wczytuje plik rejestru do bazy: nowa tabela obok, potem zamiana, więc raport nigdy nie widzi połowy danych. Zwraca liczbę zakresów. */
function ipgeo_load_file(string $file): int
{
    $in = fopen($file, 'r');
    if (!$in) {
        throw new RuntimeException('Nie można odczytać pobranego rejestru adresów.');
    }
    $pdo = db();
    $pdo->exec('DROP TABLE IF EXISTS ip_country_new');
    $pdo->exec('CREATE TABLE ip_country_new LIKE ip_country');
    $count = 0;
    $batch = [];
    $flush = function () use (&$batch, $pdo) {
        if ($batch) {
            $pdo->prepare('INSERT IGNORE INTO ip_country_new (ip_from, ip_to, cc) VALUES ' . implode(',', array_fill(0, count($batch) / 3, '(?,?,?)')))->execute($batch);
            $batch = [];
        }
    };
    while (($line = fgets($in)) !== false) {
        $row = ipgeo_parse_line($line);
        if ($row) {
            array_push($batch, ...$row);
            $count++;
            if (count($batch) >= 3000) {
                $flush();
            }
        }
    }
    fclose($in);
    $flush();
    // Uszkodzony albo ucięty plik nie może zastąpić dobrych danych.
    if ($count < 50000) {
        $pdo->exec('DROP TABLE ip_country_new');
        throw new RuntimeException("Rejestr adresów jest niepełny ({$count} zakresów) - zostają poprzednie dane.");
    }
    $pdo->exec('DROP TABLE IF EXISTS ip_country_old');
    $pdo->exec('RENAME TABLE ip_country TO ip_country_old, ip_country_new TO ip_country');
    $pdo->exec('DROP TABLE ip_country_old');
    setting_set('ipgeo_synced_at', date('Y-m-d H:i:s'));
    return $count;
}

/** Pobiera rejestr i wczytuje go. Do rejestru nie idą żadne dane portalu - to zwykłe pobranie publicznego pliku. */
function ipgeo_sync(): int
{
    $file = scan_storage_dir() . '/ipgeo-' . bin2hex(random_bytes(4)) . '.tmp';
    $out = fopen($file, 'w');
    if (!$out) {
        throw new RuntimeException('Nie można zapisać pobieranego rejestru adresów.');
    }
    try {
        $ch = curl_init(getenv('SIEMDB_IPGEO_URL') ?: IPGEO_URL);
        curl_setopt_array($ch, [CURLOPT_FILE => $out, CURLOPT_CONNECTTIMEOUT => 20, CURLOPT_TIMEOUT => 600, CURLOPT_FOLLOWLOCATION => false, CURLOPT_USERAGENT => 'SIEMDB', CURLOPT_FAILONERROR => true]);
        $ok = curl_exec($ch);
        $error = curl_error($ch);
        curl_close($ch);
        fclose($out);
        if (!$ok) {
            throw new RuntimeException('Nie udało się pobrać rejestru adresów: ' . $error);
        }
        return ipgeo_load_file($file);
    } finally {
        is_resource($out) && fclose($out);
        @unlink($file);
    }
}

/**
 * Sekcja raportu „Mapa ataków”: $sources to [ip => ['n' => incydenty, 'hits' => trafienia]] z raportu incydentów.
 * Zwraca tabelę krajów (trafia też do PDF, CSV i tekstu) oraz punkty mapy dla widoku w przeglądarce.
 */
function ipgeo_report_section(array $sources, int $limit): array
{
    if (ipgeo_synced_at() === '') {
        return ['total' => 0, 'empty' => t('Rejestr krajów adresów IP jeszcze się nie pobrał. Portal pobiera go sam w ciągu godziny od aktualizacji, potem raz w tygodniu.')];
    }
    $public = array_filter(array_keys($sources), fn ($ip) => (bool) filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE));
    $cc = ipgeo_countries($public);
    $list = ipgeo_country_list();
    $by = [];
    foreach ($sources as $ip => $a) {
        $code = $cc[$ip] ?? '';
        if ($code === '') {
            continue;
        }
        $by[$code] ??= ['cc' => $code, 'name' => $list[$code][2] ?? $code, 'ips' => 0, 'n' => 0, 'hits' => 0];
        $by[$code]['ips']++;
        $by[$code]['n'] += (int) $a['n'];
        $by[$code]['hits'] += (int) $a['hits'];
    }
    uasort($by, fn ($a, $b) => [$b['n'], $b['hits']] <=> [$a['n'], $a['hits']]);
    $all = max(1, array_sum(array_column($by, 'n')));
    $section = report_table([[t('Kraj'), 40], [t('Adresy'), 15, 'r'], [t('Incydenty'), 15, 'r'], [t('Udział'), 15, 'r'], [t('Trafienia'), 15, 'r']],
        array_map(fn ($c) => [$c['name'], $c['ips'], $c['n'], round(100 * $c['n'] / $all) . '%', report_num($c['hits'])], $by),
        $limit, t('W tym okresie żaden incydent nie miał publicznego adresu atakującego.'));
    $points = [];
    foreach ($by as $code => $c) {
        if (isset($list[$code])) {
            $points[] = ['cc' => $code, 'lat' => $list[$code][0], 'lng' => $list[$code][1], 'name' => $c['name'], 'n' => $c['n'], 'ips' => $c['ips'], 'hits' => $c['hits']];
        }
    }
    $unknown = count($public) - count($cc);
    return $section + ['map' => $points, 'intro' => t('Kraj to miejsce rejestracji przydziału adresu - serwer w chmurze może stać gdzie indziej.')
        . ($unknown > 0 ? ' ' . t('Adresy bez kraju w rejestrze: {n}.', ['n' => $unknown]) : '')];
}
