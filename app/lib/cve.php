<?php

/**
 * Podatności (CVE): status Alert / Warning / OK dla urządzeń i hostów.
 *
 * Źródło: baza NVD (NIST), pobierana per produkt - tylko dla produktów, które są w ewidencji
 * (np. "o:mikrotik:routeros"). Do NVD wysyłana jest wyłącznie nazwa produktu; wersje urządzeń
 * nie opuszczają systemu - dopasowanie wersji odbywa się lokalnie.
 *
 *  - cve_feeds     produkty, dla których pobieramy bazę (stan i czas ostatniego pobrania),
 *  - cve_records   opis podatności: ważność, wektor CVSS, znacznik KEV (aktywnie wykorzystywana), odsyłacze,
 *  - cve_criteria  których wersji produktu dotyczy podatność (zakresy i wersje wymienione wprost),
 *  - cve_hits      wynik dopasowania: (produkt, wersja) → podatność, pewne albo do weryfikacji,
 *  - cve_checks    które (produkt, wersja) zostały już ocenione - dzięki temu "zero trafień" znaczy OK, a nie "nie sprawdzono",
 *  - cve_reviews   decyzje człowieka: nie dotyczy / zabezpieczone inaczej / ryzyko zaakceptowane.
 */

const CVE_NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

function migrate_cve(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_feeds (
        id INT AUTO_INCREMENT PRIMARY KEY,
        cpe VARCHAR(120) NOT NULL,
        label VARCHAR(120) NOT NULL,
        synced_at DATETIME NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'new',
        message VARCHAR(255) NULL,
        cve_count INT NOT NULL DEFAULT 0,
        requested TINYINT(1) NOT NULL DEFAULT 0,
        UNIQUE KEY uq_cve_feed (cpe)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_records (
        cve_id VARCHAR(24) NOT NULL PRIMARY KEY,
        published DATE NULL,
        modified DATETIME NULL,
        vuln_status VARCHAR(40) NULL,
        severity VARCHAR(12) NULL,
        score DECIMAL(3,1) NULL,
        vector VARCHAR(190) NULL,
        kev_added DATE NULL,
        kev_name VARCHAR(255) NULL,
        kev_action TEXT NULL,
        description TEXT NULL,
        cwe VARCHAR(190) NULL,
        refs MEDIUMTEXT NULL,
        fetched_at DATETIME NOT NULL
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_criteria (
        id INT AUTO_INCREMENT PRIMARY KEY,
        feed_id INT NOT NULL,
        cve_id VARCHAR(24) NOT NULL,
        rules MEDIUMTEXT NOT NULL,
        UNIQUE KEY uq_cve_criteria (feed_id, cve_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_hits (
        id INT AUTO_INCREMENT PRIMARY KEY,
        feed_id INT NOT NULL,
        version_key VARCHAR(160) NOT NULL,
        cve_id VARCHAR(24) NOT NULL,
        certainty VARCHAR(12) NOT NULL,
        fix_version VARCHAR(120) NULL,
        note VARCHAR(255) NULL,
        platforms TEXT NULL,
        UNIQUE KEY uq_cve_hit (feed_id, version_key, cve_id),
        KEY idx_cve_hit_cve (cve_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_checks (
        feed_id INT NOT NULL,
        version_key VARCHAR(160) NOT NULL,
        evaluated_at DATETIME NOT NULL,
        hits INT NOT NULL DEFAULT 0,
        PRIMARY KEY (feed_id, version_key)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_reviews (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        cve_id VARCHAR(24) NOT NULL,
        state VARCHAR(20) NOT NULL,
        note VARCHAR(255) NULL,
        reviewed_by VARCHAR(190) NULL,
        reviewed_at DATETIME NOT NULL,
        UNIQUE KEY uq_cve_review (entity_type, entity_id, cve_id)
    ) {$charset}");
}

/* ====================== Ustawienia ====================== */

function cve_enabled(): bool
{
    return setting_get('cve_enabled', '1') !== '0';
}

function cve_interval_hours(): int
{
    return max(6, min(720, setting_int('cve_interval_hours', 24)));
}

/** Klucz API NVD (opcjonalny - bez niego NVD pozwala na 5 zapytań na 30 sekund, z nim na 50). */
function cve_nvd_key(): string
{
    $enc = (string) setting_get('cve_nvd_key_enc', '');
    return $enc !== '' ? scan_decrypt($enc) : '';
}

/* ====================== Mapa: co w ewidencji → produkt w NVD ====================== */

/**
 * Oprogramowanie wykrywane przez skany → produkty NVD (część CPE "rodzaj:producent:produkt").
 * Kilka wpisów = produkt występuje w NVD pod kilkoma nazwami (zmiana właściciela, stara nazwa).
 * Każdy identyfikator sprawdzony w NVD 2026-12-02 (ma przypisane podatności); błędny identyfikator dałby fałszywe "OK".
 */
function cve_software_map(): array
{
    return [
        'Apache HTTP Server' => ['a:apache:http_server'],
        'nginx' => ['a:f5:nginx'],
        'PHP' => ['a:php:php'],
        'MySQL' => ['a:oracle:mysql'],
        'MariaDB' => ['a:mariadb:mariadb'],
        'PostgreSQL' => ['a:postgresql:postgresql'],
        'Redis' => ['a:redis:redis'],
        'MongoDB' => ['a:mongodb:mongodb'],
        'Docker' => ['a:docker:docker', 'a:mobyproject:moby'],
        'Node.js' => ['a:nodejs:node.js'],
        'OpenSSL' => ['a:openssl:openssl'],
        'OpenSSH' => ['a:openbsd:openssh'],
        'HAProxy' => ['a:haproxy:haproxy'],
        'BIND' => ['a:isc:bind'],
        'Samba' => ['a:samba:samba'],
        'Squid' => ['a:squid-cache:squid'],
        'Postfix' => ['a:postfix:postfix'],
        'Python' => ['a:python:python'],
        'VMware Tools' => ['a:vmware:tools'],
    ];
}

/** Programy Windows: wzorzec nazwy z "Programy i funkcje" → produkty NVD. */
function cve_windows_map(): array
{
    return [
        '/^7-Zip\b/i' => ['a:7-zip:7-zip'],
        '/^Mozilla Firefox\b/i' => ['a:mozilla:firefox'],
        '/^Google Chrome\b/i' => ['a:google:chrome'],
        '/^PuTTY\b/i' => ['a:putty:putty'],
        '/^Apache HTTP Server\b/i' => ['a:apache:http_server'],
        '/^PHP\b/i' => ['a:php:php'],
        '/^MySQL Server\b/i' => ['a:oracle:mysql'],
        '/^MariaDB\b/i' => ['a:mariadb:mariadb'],
        '/^PostgreSQL\b/i' => ['a:postgresql:postgresql'],
        '/^Node\.js\b/i' => ['a:nodejs:node.js'],
        '/^OpenSSL\b/i' => ['a:openssl:openssl'],
        '/^VMware Tools\b/i' => ['a:vmware:tools'],
    ];
}

/** System urządzenia → produkt NVD: [cpe, etykieta, tryb dopasowania]. Tryb "line" = znamy tylko linię wersji (np. ESXi 6.7), nie poziom poprawek. */
function cve_os_product(string $type, string $osName, array $row): ?array
{
    $name = mb_strtolower($osName);
    if ($type === 'hypervisors' || $type === 'physical_servers') {
        if (str_contains($name, 'esxi')) {
            // Numery kompilacji wydań podstawowych (GA) - dla nich wiadomo, że nie ma żadnych poprawek.
            // Dla innych kompilacji znamy tylko linię wersji: NVD opisuje poprawki ESXi nazwami biuletynów, nie numerami kompilacji.
            $gaBuilds = ['2494585' => '6.0', '4564106' => '6.5', '8169922' => '6.7', '15843807' => '7.0', '20513097' => '8.0'];
            $build = preg_match('/build[\s-]*(\d+)/i', (string) ($row['version'] ?? ($row['os_version'] ?? '')), $m) ? $m[1] : '';
            return [['o:vmware:esxi'], 'VMware ESXi', isset($gaBuilds[$build]) ? 'base' : 'line'];
        }
        if (str_contains($name, 'proxmox')) {
            return [['a:proxmox:virtual_environment'], 'Proxmox VE', 'exact'];
        }
    }
    foreach ([
        'routeros' => [['o:mikrotik:routeros'], 'MikroTik RouterOS'],
        'ios xe' => [['o:cisco:ios_xe'], 'Cisco IOS XE'],
        'ios-xe' => [['o:cisco:ios_xe'], 'Cisco IOS XE'],
        'nx-os' => [['o:cisco:nx-os'], 'Cisco NX-OS'],
        // ASA występuje w NVD jako system ("o") i - w starszych wpisach - jako aplikacja ("a")
        'cisco asa' => [['o:cisco:adaptive_security_appliance_software', 'a:cisco:adaptive_security_appliance_software'], 'Cisco ASA'],
        'cisco ios' => [['o:cisco:ios'], 'Cisco IOS'],
        'fortios' => [['o:fortinet:fortios'], 'Fortinet FortiOS'],
        'fortimanager' => [['a:fortinet:fortimanager'], 'Fortinet FortiManager'],
        'fortianalyzer' => [['a:fortinet:fortianalyzer'], 'Fortinet FortiAnalyzer'],
        'junos' => [['o:juniper:junos'], 'Juniper Junos'],
    ] as $needle => [$cpes, $label]) {
        if (str_contains($name, $needle)) {
            return [$cpes, $label, 'exact'];
        }
    }
    return null;
}

/* ====================== Wersje ====================== */

/** Wersja do porównań: pierwszy człon opisu ("7.24.5 (stable)" → "7.24.5", "6.7.0 build 8169922" → "6.7.0", "7.2.5 build1517" → "7.2.5"). */
function cve_clean_version(string $version): string
{
    $version = trim($version);
    $version = (string) preg_replace('/^v(?=\d)/i', '', $version);
    // Proxmox: "pve 9.3.1" albo "pve-manager/9.3.1/skrót" - liczy się sam numer.
    $version = (string) preg_replace('~^pve(?:-manager)?[ /-]+(\d[0-9.\-]*).*$~i', '$1', $version);
    return strtolower((string) (preg_split('/[\s,;]+/', $version)[0] ?? ''));
}

/** Rozbija wersję na człony liczbowe i literowe; końcowe zera są pomijane ("6.7.0" = "6.7"). */
function cve_version_tokens(string $version): array
{
    $version = strtolower(str_replace('\\', '', $version));
    preg_match_all('/\d+|[a-z]+/', $version, $m);
    $tokens = $m[0];
    while ($tokens && preg_match('/^0+$/', (string) end($tokens))) {
        array_pop($tokens);
    }
    return $tokens;
}

/** Porównanie wersji: -1, 0, 1. Dopiski alpha / beta / rc / pre oznaczają wydanie wcześniejsze niż wersja bez dopisku. */
function cve_vercmp(string $a, string $b): int
{
    $pre = ['alpha' => 1, 'a' => 1, 'beta' => 2, 'b' => 2, 'pre' => 3, 'preview' => 3, 'rc' => 4];
    $ta = cve_version_tokens($a);
    $tb = cve_version_tokens($b);
    $count = max(count($ta), count($tb));
    for ($i = 0; $i < $count; $i++) {
        $x = $ta[$i] ?? null;
        $y = $tb[$i] ?? null;
        if ($x === $y) {
            continue;
        }
        if ($x === null || $y === null) {
            // Jedna wersja jest dłuższa: "7.20beta2" < "7.20", ale "7.24.5" > "7.24" i "9.2p1" > "9.2".
            $rest = $x ?? $y;
            $longerIsLess = !ctype_digit($rest) && isset($pre[$rest]);
            return ($x === null) === $longerIsLess ? 1 : -1;
        }
        $xn = ctype_digit($x);
        $yn = ctype_digit($y);
        if ($xn && $yn) {
            return (int) $x <=> (int) $y;
        }
        if ($xn !== $yn) {
            // liczba kontra litery: dopisek przedpremierowy jest mniejszy od liczby, zwykła litera (np. "p") - traktowana jak mniejsza od liczby
            return $xn ? 1 : -1;
        }
        $px = $pre[$x] ?? 9;
        $py = $pre[$y] ?? 9;
        return $px !== $py ? $px <=> $py : strcmp($x, $y) <=> 0;
    }
    return 0;
}

/** Pola nazwy CPE 2.3 (dwukropek poprzedzony ukośnikiem należy do wartości). */
function cve_cpe_fields(string $criteria): array
{
    $parts = preg_split('/(?<!\\\\):/', $criteria) ?: [];
    return array_map(fn ($part) => str_replace('\\', '', (string) $part), array_pad($parts, 13, '*'));
}

/* ====================== NVD ====================== */

/** Jedna strona wyników NVD dla produktu. */
function cve_nvd_page(string $cpe, int $startIndex, int $perPage): array
{
    return cve_nvd_request(['virtualMatchString' => 'cpe:2.3:' . $cpe, 'resultsPerPage' => $perPage, 'startIndex' => $startIndex], '&noRejected');
}

/** Zapytanie do API NVD z ponawianiem przy limicie zapytań. Rzuca RuntimeException z opisem, gdy się nie uda. */
function cve_nvd_request(array $query, string $suffix = ''): array
{
    $url = CVE_NVD_URL . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) . $suffix;
    $key = cve_nvd_key();
    $last = '';
    for ($attempt = 1; $attempt <= 4; $attempt++) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 20,
            CURLOPT_TIMEOUT => 180,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_USERAGENT => 'SIEMDB',     // bez danych kontaktowych i nazwy instalacji
            CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $key !== '' ? ['apiKey: ' . $key] : []),
        ]);
        $raw = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = $raw === false ? curl_error($ch) : '';
        curl_close($ch);
        if ($code === 200 && is_string($raw)) {
            $data = json_decode($raw, true);
            if (is_array($data) && isset($data['vulnerabilities'])) {
                return $data;
            }
            $last = 'odpowiedź NVD nie jest poprawnym JSON-em';
        } else {
            $last = $error !== '' ? $error : 'HTTP ' . $code;
        }
        // 403 / 429 / 503 = limit zapytań albo chwilowe przeciążenie NVD: odczekaj i spróbuj ponownie.
        sleep($attempt * 10);
    }
    throw new RuntimeException('NVD nie odpowiedziało poprawnie (' . $last . ').');
}

/** Najważniejsza ocena CVSS z rekordu NVD: [ważność, wynik, wektor]. */
function cve_pick_metric(array $metrics): array
{
    foreach (['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'] as $key) {
        $list = $metrics[$key] ?? [];
        if (!$list) {
            continue;
        }
        usort($list, fn ($a, $b) => (($b['type'] ?? '') === 'Primary') <=> (($a['type'] ?? '') === 'Primary'));
        $data = $list[0]['cvssData'] ?? [];
        $severity = strtoupper((string) ($data['baseSeverity'] ?? ($list[0]['baseSeverity'] ?? '')));
        return [$severity, isset($data['baseScore']) ? (float) $data['baseScore'] : null, (string) ($data['vectorString'] ?? '')];
    }
    return ['', null, ''];
}

/**
 * Z konfiguracji rekordu NVD wybiera reguły dotyczące jednego produktu.
 * Reguła: ['v' => wersja | '*', 'u' => aktualizacja, 'si'/'se'/'ei'/'ee' => granice zakresu, 't' => docelowe środowisko,
 *          'p' => [inne składniki wymagane w konfiguracji (sprzęt, system), gdy podatność jest warunkowa]].
 */
function cve_rules_for(array $cve, string $cpe): array
{
    $needle = 'cpe:2.3:' . $cpe . ':';
    $rules = [];
    foreach ($cve['configurations'] ?? [] as $config) {
        $nodes = $config['nodes'] ?? [];
        $conditional = strtoupper((string) ($config['operator'] ?? '')) === 'AND' && count($nodes) > 1;
        foreach ($nodes as $index => $node) {
            $nodeRules = [];
            foreach ($node['cpeMatch'] ?? [] as $match) {
                $criteria = (string) ($match['criteria'] ?? '');
                if (empty($match['vulnerable']) || !str_starts_with(strtolower($criteria), $needle)) {
                    continue;
                }
                $fields = cve_cpe_fields($criteria);
                $nodeRules[] = array_filter([
                    'v' => strtolower((string) $fields[5]),
                    'u' => in_array($fields[6], ['*', ''], true) ? null : strtolower((string) $fields[6]),     // "-" = wydanie podstawowe, bez aktualizacji
                    't' => in_array($fields[10], ['*', '-', ''], true) ? null : strtolower((string) $fields[10]),
                    'si' => $match['versionStartIncluding'] ?? null,
                    'se' => $match['versionStartExcluding'] ?? null,
                    'ei' => $match['versionEndIncluding'] ?? null,
                    'ee' => $match['versionEndExcluding'] ?? null,
                ], fn ($value) => $value !== null);
            }
            if (!$nodeRules) {
                continue;
            }
            $platforms = [];
            if ($conditional) {
                // Pozostałe węzły tej konfiguracji: na czym produkt musi działać, żeby podatność wystąpiła.
                foreach ($nodes as $otherIndex => $other) {
                    if ($otherIndex === $index) {
                        continue;
                    }
                    foreach ($other['cpeMatch'] ?? [] as $match) {
                        $fields = cve_cpe_fields((string) ($match['criteria'] ?? ''));
                        $platforms[trim(str_replace('_', ' ', $fields[3] . ' ' . $fields[4]))] = true;
                    }
                }
            }
            foreach ($nodeRules as $rule) {
                $rules[] = $platforms ? $rule + ['p' => array_slice(array_keys($platforms), 0, 60)] : $rule;
            }
        }
    }
    return $rules;
}

/** Zapis jednego rekordu NVD (opis podatności) i reguł dla produktu. Zwraca true, gdy rekord dotyczy produktu. */
function cve_store_record(PDO $pdo, int $feedId, string $cpe, array $cve): bool
{
    $id = (string) ($cve['id'] ?? '');
    $rules = cve_rules_for($cve, $cpe);
    if ($id === '' || !$rules) {
        return false;
    }
    cve_save_record($pdo, $cve);
    $pdo->prepare('INSERT INTO cve_criteria (feed_id, cve_id, rules) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE rules = VALUES(rules)')
        ->execute([$feedId, $id, json_encode($rules, JSON_UNESCAPED_SLASHES)]);
    return true;
}

/** Zapisuje opis podatności z rekordu NVD (ocena, opis, rodzaj błędu, odsyłacze, wpis KEV). */
function cve_save_record(PDO $pdo, array $cve): void
{
    $id = (string) ($cve['id'] ?? '');
    if ($id === '') {
        return;
    }
    [$severity, $score, $vector] = cve_pick_metric((array) ($cve['metrics'] ?? []));
    $description = '';
    foreach ($cve['descriptions'] ?? [] as $text) {
        if (($text['lang'] ?? '') === 'en') {
            $description = trim((string) $text['value']);
            break;
        }
    }
    $cwes = [];
    foreach ($cve['weaknesses'] ?? [] as $weakness) {
        foreach ($weakness['description'] ?? [] as $text) {
            if (preg_match('/^CWE-\d+$/', (string) ($text['value'] ?? ''))) {
                $cwes[(string) $text['value']] = true;
            }
        }
    }
    // Odsyłacze przydatne przy usuwaniu podatności: biuletyn producenta, poprawka, obejście, opis wydania.
    $refs = [];
    $rank = ['Vendor Advisory' => 0, 'Patch' => 1, 'Mitigation' => 2, 'Release Notes' => 3, 'Third Party Advisory' => 4];
    foreach ($cve['references'] ?? [] as $ref) {
        $tags = array_values(array_intersect((array) ($ref['tags'] ?? []), array_keys($rank)));
        $url = (string) ($ref['url'] ?? '');
        if ($tags && preg_match('/^https?:\/\//', $url)) {
            $refs[] = ['url' => mb_substr($url, 0, 400), 'tags' => $tags, 'rank' => min(array_map(fn ($tag) => $rank[$tag], $tags))];
        }
    }
    usort($refs, fn ($a, $b) => $a['rank'] <=> $b['rank']);
    $refs = array_map(fn ($ref) => ['url' => $ref['url'], 'tags' => $ref['tags']], array_slice($refs, 0, 8));

    $date = fn (?string $value) => $value ? substr($value, 0, 10) : null;
    $pdo->prepare('INSERT INTO cve_records (cve_id, published, modified, vuln_status, severity, score, vector, kev_added, kev_name, kev_action, description, cwe, refs, fetched_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
        ON DUPLICATE KEY UPDATE published = VALUES(published), modified = VALUES(modified), vuln_status = VALUES(vuln_status), severity = VALUES(severity), score = VALUES(score), vector = VALUES(vector),
            kev_added = VALUES(kev_added), kev_name = VALUES(kev_name), kev_action = VALUES(kev_action), description = VALUES(description), cwe = VALUES(cwe), refs = VALUES(refs), fetched_at = NOW()')
        ->execute([
            $id, $date($cve['published'] ?? null), isset($cve['lastModified']) ? str_replace('T', ' ', substr((string) $cve['lastModified'], 0, 19)) : null,
            mb_substr((string) ($cve['vulnStatus'] ?? ''), 0, 40), $severity !== '' ? $severity : null, $score, mb_substr($vector, 0, 190),
            $date($cve['cisaExploitAdd'] ?? null), isset($cve['cisaVulnerabilityName']) ? mb_substr((string) $cve['cisaVulnerabilityName'], 0, 255) : null, $cve['cisaRequiredAction'] ?? null,
            mb_substr($description, 0, 6000), mb_substr(implode(',', array_keys($cwes)), 0, 190), json_encode($refs, JSON_UNESCAPED_SLASHES),
        ]);
}

/**
 * Pobiera bazę dla jednego produktu (wszystkie strony) i zapisuje ją. Stare oceny wersji są kasowane -
 * zostaną policzone od nowa przy najbliższym wyświetleniu. Zwraca liczbę podatności produktu.
 */
function cve_sync_feed(PDO $pdo, array $feed, ?callable $log = null): int
{
    if (cve_feed_is_distro((string) $feed['cpe'])) {
        return cve_distro_sync_feed($pdo, $feed, $log);     // baza poprawek dystrybucji, nie produkt NVD
    }
    $feedId = (int) $feed['id'];
    $perPage = 500;
    $pause = cve_nvd_key() !== '' ? 1 : 7;     // limit NVD: 5 zapytań / 30 s bez klucza
    $start = 0;
    $kept = [];
    try {
        do {
            $page = cve_nvd_page((string) $feed['cpe'], $start, $perPage);
            $total = (int) ($page['totalResults'] ?? 0);
            foreach ($page['vulnerabilities'] as $item) {
                if (is_array($item['cve'] ?? null) && cve_store_record($pdo, $feedId, (string) $feed['cpe'], $item['cve'])) {
                    $kept[(string) $item['cve']['id']] = true;
                }
            }
            $start += $perPage;
            if ($log) {
                $log(sprintf('  %s: %d / %d', $feed['cpe'], min($start, $total), $total));
            }
            if ($start < $total) {
                sleep($pause);
            }
        } while ($start < $total);
    } catch (Throwable $e) {
        $pdo->prepare("UPDATE cve_feeds SET status = 'error', message = ?, requested = 0 WHERE id = ?")->execute([mb_substr($e->getMessage(), 0, 255), $feedId]);
        throw $e;
    }
    // Podatności, które zniknęły z listy produktu (np. NVD poprawiło przypisanie), przestają go dotyczyć.
    $existing = $pdo->prepare('SELECT cve_id FROM cve_criteria WHERE feed_id = ?');
    $existing->execute([$feedId]);
    $delete = $pdo->prepare('DELETE FROM cve_criteria WHERE feed_id = ? AND cve_id = ?');
    foreach ($existing->fetchAll(PDO::FETCH_COLUMN) as $cveId) {
        if (!isset($kept[$cveId])) {
            $delete->execute([$feedId, $cveId]);
        }
    }
    $pdo->prepare('DELETE FROM cve_hits WHERE feed_id = ?')->execute([$feedId]);
    $pdo->prepare('DELETE FROM cve_checks WHERE feed_id = ?')->execute([$feedId]);
    $count = count($kept);
    $pdo->prepare("UPDATE cve_feeds SET synced_at = NOW(), status = ?, message = ?, cve_count = ?, requested = 0 WHERE id = ?")
        ->execute([$count > 0 ? 'ok' : 'empty', $count > 0 ? null : 'NVD nie ma żadnej podatności przypisanej do tego produktu – brak danych, nie potwierdzenie bezpieczeństwa.', $count, $feedId]);
    return $count;
}

/* ====================== Dopasowanie wersji ====================== */

/** Czy "wersja" w NVD jest w rzeczywistości datą (np. "2021-01-04") - zdarza się w starszych wpisach. */
function cve_is_date_version(?string $value): bool
{
    return $value !== null && (bool) preg_match('/^(19|20)\d\d[-.]?(0[1-9]|1[0-2])[-.]?([0-2]\d|3[01])$/', $value);
}

/**
 * Czy reguła obejmuje wersję. Zwraca null (nie) albo ['certainty' => 'confirmed'|'uncertain', 'fix' => ?string, 'note' => ?string].
 * $mode: "exact" - znamy dokładną wersję; "line" - znamy tylko linię (np. ESXi 6.7), nie poziom poprawek;
 *        "base" - wiemy, że to wydanie podstawowe linii, bez żadnych poprawek.
 * $published: data publikacji podatności - stary wpis "wszystkie wersje" bez wersji naprawionej jest tylko do weryfikacji.
 */
function cve_rule_match(array $rule, string $version, string $mode, ?string $published = null): ?array
{
    $ruleVersion = (string) ($rule['v'] ?? '*');
    $update = $rule['u'] ?? null;
    $hasRange = isset($rule['si']) || isset($rule['se']) || isset($rule['ei']) || isset($rule['ee']);
    $result = ['certainty' => 'confirmed', 'fix' => null, 'note' => null];
    $line = (string) preg_replace('/^(\d+\.\d+).*$/', '$1', $version);
    $uncertain = function (string $note) use (&$result): void {
        $result['certainty'] = 'uncertain';
        $result['note'] = trim(($result['note'] ?? '') . ' ' . $note);
    };

    if ($ruleVersion === '*' || $ruleVersion === '-' || $ruleVersion === '') {
        if ($hasRange) {
            $dateBound = null;
            foreach (['si', 'se', 'ei', 'ee'] as $key) {
                if (cve_is_date_version($rule[$key] ?? null)) {
                    $dateBound = (string) $rule[$key];
                }
            }
            if ($dateBound !== null && (int) (cve_version_tokens($version)[0] ?? 0) < 1990) {
                // Granica jest datą, a nasza wersja numerem - nie da się ich porównać.
                $uncertain('NVD podaje datę (' . $dateBound . ') zamiast numeru wersji – sprawdź w opisie, czy dotyczy tej wersji');
                return $result;
            }
            if ((isset($rule['si']) && cve_vercmp($version, (string) $rule['si']) < 0) || (isset($rule['se']) && cve_vercmp($version, (string) $rule['se']) <= 0)
                || (isset($rule['ei']) && cve_vercmp($version, (string) $rule['ei']) > 0) || (isset($rule['ee']) && cve_vercmp($version, (string) $rule['ee']) >= 0)) {
                return null;
            }
            $result['fix'] = isset($rule['ee']) ? 'do wersji ' . $rule['ee'] . ' lub nowszej' : (isset($rule['ei']) ? 'do wersji nowszej niż ' . $rule['ei'] : null);
            if ($mode !== 'exact' && isset($rule['ee']) && cve_vercmp($line, (string) preg_replace('/^(\d+\.\d+).*$/', '$1', (string) $rule['ee'])) === 0 && $mode === 'line') {
                // Granica zakresu leży w tej samej linii wersji, a nie znamy poziomu poprawek.
                $uncertain('zależy od poziomu poprawek w linii ' . $line);
            }
        } elseif ($ruleVersion === '-') {
            $uncertain('NVD nie podaje, których wersji dotyczy');
        } elseif ($published !== null && strtotime($published) < time() - 730 * 86400) {
            // "Wszystkie wersje" w wpisie sprzed lat zwykle znaczy, że NVD nie uzupełniło wersji naprawionej.
            $uncertain('NVD oznacza wszystkie wersje jako podatne i nie podaje wersji naprawionej (wpis z ' . substr($published, 0, 4) . ' r.) – sprawdź w opisie, czy dotyczy tej wersji');
        }
    } else {
        if ($update !== null && $update !== '-' && cve_vercmp($ruleVersion . $update, $version) === 0) {
            // nasza wersja zawiera dopisek wydania, np. "7.20beta2" = wersja "7.20" + aktualizacja "beta2"
        } elseif ($mode === 'exact' && cve_vercmp($ruleVersion, $version) === 0) {
            if ($update !== null && $update !== '-') {
                // Numer zgodny, ale reguła dotyczy konkretnej aktualizacji / wydania próbnego, którego nie znamy.
                $uncertain('dotyczy wydania ' . $ruleVersion . ' ' . $update . ' – zależy od zainstalowanych poprawek');
            }
        } elseif ($mode !== 'exact' && cve_vercmp($line, $ruleVersion) === 0) {
            if ($update === null) {
                // cała linia, niezależnie od poprawek
            } elseif ($update === '-') {
                if ($mode !== 'base') {
                    $uncertain('dotyczy wydania podstawowego linii ' . $ruleVersion . ' (bez poprawek) – zależy od zainstalowanych poprawek');
                }
            } else {
                $uncertain('dotyczy linii ' . $ruleVersion . ' z poziomem poprawek ' . $update . ' – zależy od zainstalowanych poprawek');
            }
        } else {
            return null;
        }
    }
    if (isset($rule['t'])) {
        $uncertain('tylko w środowisku: ' . $rule['t']);
    }
    return $result;
}

/** Ocenia jedną (produkt, wersja) względem pobranej bazy i zapisuje trafienia. Zwraca liczbę trafień. */
function cve_evaluate(PDO $pdo, int $feedId, string $versionKey, string $mode): int
{
    $stmt = $pdo->prepare('SELECT c.cve_id, c.rules, r.published FROM cve_criteria c LEFT JOIN cve_records r ON r.cve_id = c.cve_id WHERE c.feed_id = ?');
    $stmt->execute([$feedId]);
    $pdo->prepare('DELETE FROM cve_hits WHERE feed_id = ? AND version_key = ?')->execute([$feedId, $mode . ':' . $versionKey]);
    $insert = $pdo->prepare('INSERT INTO cve_hits (feed_id, version_key, cve_id, certainty, fix_version, note, platforms) VALUES (?, ?, ?, ?, ?, ?, ?)');
    $hits = 0;
    foreach ($stmt as $row) {
        $best = null;
        $platforms = [];
        $unconditional = false;
        foreach (json_decode((string) $row['rules'], true) ?: [] as $rule) {
            $match = cve_rule_match($rule, $versionKey, $mode, $row['published'] !== null ? (string) $row['published'] : null);
            if ($match === null) {
                continue;
            }
            if (isset($rule['p'])) {
                $platforms = array_merge($platforms, $rule['p']);
            } else {
                $unconditional = true;
            }
            // Jedno pewne trafienie wystarcza; zalecana wersja naprawiona pochodzi z reguły, która ją podaje.
            if ($best === null || ($match['certainty'] === 'confirmed' && $best['certainty'] !== 'confirmed') || ($best['fix'] === null && $match['fix'] !== null && $match['certainty'] === $best['certainty'])) {
                $best = $match;
            }
        }
        if ($best === null) {
            continue;
        }
        $insert->execute([$feedId, $mode . ':' . $versionKey, $row['cve_id'], $best['certainty'], $best['fix'], $best['note'] !== null ? mb_substr($best['note'], 0, 255) : null,
            $unconditional || !$platforms ? null : json_encode(array_values(array_unique($platforms)), JSON_UNESCAPED_UNICODE)]);
        $hits++;
    }
    $pdo->prepare('INSERT INTO cve_checks (feed_id, version_key, evaluated_at, hits) VALUES (?, ?, NOW(), ?) ON DUPLICATE KEY UPDATE evaluated_at = NOW(), hits = VALUES(hits)')
        ->execute([$feedId, $mode . ':' . $versionKey, $hits]);
    return $hits;
}

/* ====================== Składniki urządzenia ====================== */

/**
 * Co w urządzeniu da się sprawdzić: system oraz oprogramowanie z wiarygodną wersją.
 * Zwraca [[składniki], [pominięte z powodem]]. Składnik: ['label', 'version', 'cpes' => [...], 'mode', 'kind'].
 */
function cve_components(string $type, array $row, array $software): array
{
    [$osName, $osVersion, $source] = versions_os_of($type, $row);
    $components = [];
    $skipped = [];
    $product = $osName !== '' ? cve_os_product($type, $osName, $row) : null;
    $version = cve_clean_version($osVersion);
    if ($product && $version !== '' && !in_array($source, ['wirtualizator', 'typ'], true)) {
        // Serwer pod wirtualizatorem ma ten sam system - sprawdzany jest raz, przy wirtualizatorze.
        if ($type === 'physical_servers' && !empty($row['_has_hypervisor'])) {
            $skipped[] = [$product[1] . ' ' . $version, 'sprawdzane przy wirtualizatorze na tym serwerze'];
        } else {
            $components[] = ['label' => $product[1] . ' ' . $version, 'product' => $product[1], 'version' => $version, 'cpes' => $product[0], 'mode' => $product[2], 'kind' => 'system'];
        }
    } elseif ($osName !== '') {
        if (in_array($source, ['wirtualizator', 'typ'], true) || $version === '') {
            $skipped[] = [$osName, 'wersja systemu nie jest znana – potrzebny skan tego hosta'];
        } elseif (stripos($osName, 'windows') !== false) {
            $skipped[] = [$osName . ' ' . $osVersion, 'system Windows: ocena wymaga poziomu zainstalowanych poprawek, którego skan nie zbiera'];
        } elseif (cve_distro_of($row) === null && ($type !== 'physical_servers' || empty($row['_has_hypervisor']))) {
            $skipped[] = [$osName . ' ' . $osVersion, 'pakiety tej dystrybucji nie są jeszcze sprawdzane (obsługiwane: Debian, Ubuntu, RHEL, CentOS, AlmaLinux i Rocky Linux)'];
        }
    }

    $windows = stripos($osName, 'windows') !== false;
    $map = cve_software_map();
    $packagesSkipped = 0;
    $fromDistro = 0;
    // Na Debianie i Ubuntu program z pakietu bywa wykryty drugi raz - po wersji, którą sam podaje (np. pakiet openssh 10.0p1,
    // a "ssh -V" mówi 10.0p2). To wciąż program dystrybucji: ocenia go składnik "pakiety systemu", nie NVD.
    $distroHost = !$windows && cve_distro_of($row) !== null;
    $line = fn (string $value): string => implode('.', array_slice(explode('.', (string) preg_replace('/[^0-9.].*$/', '', $value)), 0, 2));
    $packaged = [];
    foreach ($software as $item) {
        if ($item['source'] === 'pakiet') {
            $packaged[(string) $item['product']][$line(cve_clean_version((string) $item['version']))] = true;
        }
    }
    foreach ($software as $item) {
        $version = cve_clean_version((string) $item['version']);
        $cpes = null;
        if ($windows) {
            foreach (cve_windows_map() as $pattern => $list) {
                if (preg_match($pattern, (string) $item['product'])) {
                    $cpes = $list;
                    break;
                }
            }
        } else {
            $cpes = $map[(string) $item['product']] ?? null;
        }
        if ($cpes === null || $version === '') {
            continue;
        }
        // Proxmox to Debian: programy (np. OpenSSH) pochodzą z jego pakietów i są łatane bez zmiany numeru wersji.
        // Gdy serwer pod spodem przysłał listę pakietów, ocenia je tam baza poprawek Debiana, nie porównanie z NVD.
        if ($type === 'hypervisors' && !empty($row['_host_packages']) && stripos((string) ($row['type'] ?? ''), 'proxmox') !== false && $item['product'] !== 'Proxmox VE') {
            $fromDistro++;
            continue;
        }
        if ($distroHost && $item['source'] === 'program' && isset($packaged[(string) $item['product']][$line($version)])) {
            continue;
        }
        if (!$windows && $item['source'] === 'pakiet') {
            // Pakiet dystrybucji: dystrybucje łatają błędy bez zmiany numeru wersji programu, więc porównanie z NVD dawałoby fałszywe alarmy.
            $packagesSkipped++;
            continue;
        }
        $components[] = ['label' => $item['product'] . ' ' . $version, 'product' => (string) $item['product'], 'version' => $version, 'cpes' => $cpes, 'mode' => 'exact', 'kind' => 'program'];
    }
    if ($fromDistro > 0) {
        $skipped[] = ['programy z pakietów Debiana: ' . $fromDistro, 'sprawdzane przy serwerze fizycznym razem z pakietami systemu'];
    }
    // Programy z pakietów Debiana i Ubuntu ocenia osobny składnik "pakiety systemu" (baza poprawek dystrybucji).
    if ($packagesSkipped > 0 && cve_distro_of($row) === null) {
        $skipped[] = ['programy z pakietów dystrybucji: ' . $packagesSkipped, 'dystrybucja łata je bez zmiany numeru wersji, a jej baza poprawek nie jest jeszcze obsługiwana'];
    }
    return [$components, $skipped];
}

/** Produkty NVD potrzebne dla całej ewidencji: zakłada brakujące wpisy w cve_feeds. Zwraca [cpe => wiersz]. */
function cve_feeds(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        foreach (db()->query('SELECT * FROM cve_feeds ORDER BY label') as $row) {
            $cache[$row['cpe']] = $row;
        }
    }
    return $cache;
}

/** Produkty, o które zapytano w tym przebiegu - po przejściu całej ewidencji wiadomo, które bazy są jeszcze potrzebne. */
function cve_feeds_seen(?string $cpe = null): array
{
    static $seen = [];
    if ($cpe !== null) {
        $seen[$cpe] = true;
    }
    return $seen;
}

function cve_feed_ensure(string $cpe, string $label): array
{
    cve_feeds_seen($cpe);
    $feeds = cve_feeds();
    if (!isset($feeds[$cpe])) {
        db()->prepare('INSERT IGNORE INTO cve_feeds (cpe, label) VALUES (?, ?)')->execute([$cpe, mb_substr($label, 0, 120)]);
        $feeds = cve_feeds(true);
        if (cve_enabled()) {
            @touch(scan_storage_dir() . '/cve-sync.flag');     // nowy produkt: harmonogram pobierze jego bazę przy najbliższym obiegu, bez czekania godziny
        }
    }
    return $feeds[$cpe];
}

/** Trafienia dla (produkt, wersja) - z pamięci podręcznej w bazie; pierwsze zapytanie o nową wersję liczy ją od razu. null = baza produktu jeszcze nie pobrana. */
function cve_hits_for(array $feed, string $version, string $mode): ?array
{
    static $memo = [];
    $key = $feed['id'] . '|' . $mode . ':' . $version;
    if (array_key_exists($key, $memo)) {
        return $memo[$key];
    }
    if ($feed['synced_at'] === null || $feed['status'] === 'empty') {
        return $memo[$key] = null;
    }
    $pdo = db();
    $check = $pdo->prepare('SELECT 1 FROM cve_checks WHERE feed_id = ? AND version_key = ?');
    $check->execute([(int) $feed['id'], $mode . ':' . $version]);
    if (!$check->fetchColumn()) {
        cve_evaluate($pdo, (int) $feed['id'], $version, $mode);
    }
    $stmt = $pdo->prepare('SELECT h.cve_id, h.certainty, h.fix_version, h.note, h.platforms, r.severity, r.score, r.kev_added FROM cve_hits h JOIN cve_records r ON r.cve_id = h.cve_id WHERE h.feed_id = ? AND h.version_key = ?');
    $stmt->execute([(int) $feed['id'], $mode . ':' . $version]);
    return $memo[$key] = $stmt->fetchAll();
}

/**
 * Czy urządzenie spełnia warunek z NVD "podatne, gdy działa na ...": model sprzętu albo system hosta
 * występuje na liście (porównanie bez znaków specjalnych, w obie strony - "linux" pasuje do "linux kernel").
 */
function cve_platform_matches(array $platforms, array $hints): bool
{
    $norm = fn (string $text) => (string) preg_replace('/[^a-z0-9]/', '', strtolower($text));
    $hints = array_values(array_filter(array_map($norm, $hints), fn ($hint) => strlen($hint) >= 4));
    foreach ($platforms as $platform) {
        $words = explode(' ', (string) $platform, 2);
        $product = $norm($words[1] ?? $words[0]);
        if (strlen($product) < 4) {
            continue;
        }
        foreach ($hints as $hint) {
            if (str_contains($hint, $product) || str_contains($product, $hint)) {
                return true;
            }
        }
    }
    return false;
}

/** Poziom pojedynczego trafienia: alert (pewne i groźne), warning (pewne mniej groźne albo do weryfikacji). */
function cve_hit_level(string $certainty, ?string $severity, bool $kev): string
{
    return $certainty === 'confirmed' && ($kev || in_array($severity, ['CRITICAL', 'HIGH'], true)) ? 'alert' : 'warning';
}

/**
 * Zwraca [decyzja zamykająca, postęp]. "W trakcie naprawy" nie zdejmuje podatności z urządzenia. "Naprawione ręcznie"
 * obowiązuje do następnego skanu: jeśli nowszy skan nadal ją wykrywa ($scanAt po decyzji), wraca jako nieobsłużona.
 */
function cve_review_split(?array $review, string $scanAt = ''): array
{
    if ($review === null) {
        return [null, null];
    }
    $open = $review['state'] === 'in_progress' || ($review['state'] === 'fixed' && $scanAt > (string) $review['reviewed_at']);
    return $open ? [null, $review] : [$review, null];
}

/**
 * Pełna ocena urządzenia.
 * Zwraca ['level' => alert|warning|ok|pending|none, 'alerts', 'warnings', 'reviewed', 'components' => [...z trafieniami], 'skipped' => [...]].
 */
function cve_entity_report(string $type, array $row, array $software, array $reviews): array
{
    [$components, $skipped] = cve_components($type, $row, $software);
    $report = ['level' => 'none', 'alerts' => 0, 'warnings' => 0, 'reviewed' => 0, 'components' => [], 'skipped' => $skipped, 'pending' => 0, 'eol' => null];
    // Ostatni skan, który odczytał wersje i pakiety urządzenia.
    $scanAt = (string) ($row['last_agent_scan_at'] ?? $row['last_scan_at'] ?? '');
    // Po czym poznać, czy warunek "działa na ..." jest spełniony: model sprzętu oraz system hosta.
    $osType = (string) ($row['os_type'] ?? '');
    $hints = [(string) ($row['model'] ?? ''), (string) ($row['os_name'] ?? ''), (string) ($row['guest_os'] ?? ''), in_array($osType, ['linux', 'windows'], true) ? $osType : ''];
    $checked = 0;
    foreach ($components as $component) {
        $component['hits'] = [];
        $component['state'] = 'checked';
        $seen = [];
        $any = false;
        foreach ($component['cpes'] as $cpe) {
            $feed = cve_feed_ensure($cpe, $component['product']);
            $hits = cve_hits_for($feed, $component['version'], $component['mode']);
            if ($hits === null) {
                continue;
            }
            $any = true;
            foreach ($hits as $hit) {
                if (isset($seen[$hit['cve_id']])) {
                    continue;
                }
                $seen[$hit['cve_id']] = true;
                $certainty = (string) $hit['certainty'];
                $note = (string) $hit['note'];
                if ($hit['platforms'] !== null) {
                    $platforms = json_decode((string) $hit['platforms'], true) ?: [];
                    if (!cve_platform_matches($platforms, $hints)) {
                        $certainty = 'uncertain';
                        $note = trim('dotyczy tylko wybranych modeli / konfiguracji: ' . implode(', ', array_slice($platforms, 0, 6)) . (count($platforms) > 6 ? '…' : '') . ($note !== '' ? '; ' . $note : ''));
                    }
                }
                [$review, $progress] = cve_review_split($reviews[$hit['cve_id']] ?? null, $scanAt);
                $level = cve_hit_level($certainty, $hit['severity'], $hit['kev_added'] !== null);
                $component['hits'][] = ['cve_id' => $hit['cve_id'], 'certainty' => $certainty, 'fix' => $hit['fix_version'], 'note' => $note, 'level' => $level, 'review' => $review, 'progress' => $progress,
                    'severity' => $hit['severity'], 'score' => $hit['score'], 'kev' => $hit['kev_added'] !== null];
                if ($review) {
                    $report['reviewed']++;
                } elseif ($level === 'alert') {
                    $report['alerts']++;
                } else {
                    $report['warnings']++;
                }
            }
        }
        if (!$any) {
            $component['state'] = 'pending';
            $report['pending']++;
        } else {
            $checked++;
        }
        $report['components'][] = $component;
    }
    // Pakiety systemu (Debian, Ubuntu, RHEL / CentOS, AlmaLinux, Rocky Linux): porównanie z bazą poprawek dystrybucji.
    [$packages, $notes] = cve_distro_component($type, $row, $reviews);
    $report['skipped'] = array_merge($report['skipped'], $notes);
    if ($packages !== null) {
        if ($packages['state'] === 'pending') {
            $report['pending']++;
        } else {
            $checked++;
            foreach ($packages['hits'] as $i => $hit) {
                [$hit['review'], $hit['progress']] = cve_review_split($hit['review'], $scanAt);
                $packages['hits'][$i] = $hit;
                if ($hit['review']) {
                    $report['reviewed']++;
                } elseif ($hit['level'] === 'alert') {
                    $report['alerts']++;
                } else {
                    $report['warnings']++;
                }
            }
        }
        $report['components'][] = $packages;
    }
    // System bez poprawek producenta jest zagrożeniem sam w sobie - liczy się jako jedno ostrzeżenie, dopóki człowiek go nie rozpatrzy.
    $eol = cve_eol_of($type, $row);
    if ($eol !== null) {
        $review = $reviews['EOL'] ?? null;
        [$eol['review'], $eol['progress']] = cve_review_split($review !== null && empty($review['global']) ? $review : null);
        $report['eol'] = $eol;
        if ($eol['state'] === 'ended') {
            if ($eol['review']) {
                $report['reviewed']++;
            } else {
                $report['warnings']++;
            }
        }
    }
    if ($report['alerts'] > 0) {
        $report['level'] = 'alert';
    } elseif ($report['warnings'] > 0) {
        $report['level'] = 'warning';
    } elseif ($checked > 0) {
        $report['level'] = 'ok';
    } elseif ($report['pending'] > 0) {
        $report['level'] = 'pending';
    }
    return $report;
}

/** Wiersze urządzeń danego typu z kolumnami potrzebnymi do oceny. */
function cve_entity_rows(string $type, ?int $onlyId = null): array
{
    $sql = [
        'network_devices' => 'SELECT id, name, vendor, model, firmware, os_name, os_version, last_scan_at FROM network_devices',
        'physical_servers' => 'SELECT p.id, p.hostname AS name, p.vendor, p.model, p.os_name, p.os_version, p.os_codename, p.last_agent_scan_at, REGEXP_SUBSTR(p.installed_packages, "base-files [0-9]+") AS _base_files, p.installed_packages REGEXP "[+~.]esm[0-9]" AS _has_esm, (SELECT COUNT(*) FROM hypervisors h WHERE h.physical_server_id = p.id) AS _has_hypervisor FROM physical_servers p',
        'hypervisors' => 'SELECT h.id, h.name, h.type, h.version, h.last_agent_scan_at, p.model, p.installed_packages REGEXP "base-files [0-9]+" AS _host_packages FROM hypervisors h LEFT JOIN physical_servers p ON p.id = h.physical_server_id',
        'virtual_machines' => 'SELECT id, name, os_type, os_name, os_version, os_codename, guest_os, last_agent_scan_at, installed_packages REGEXP "[+~.]esm[0-9]" AS _has_esm FROM virtual_machines',
    ][$type] ?? null;
    if ($sql === null) {
        return [];
    }
    $alias = in_array($type, ['physical_servers'], true) ? 'p.' : ($type === 'hypervisors' ? 'h.' : '');
    $stmt = db()->prepare($sql . ($onlyId !== null ? " WHERE {$alias}id = ?" : ''));
    $stmt->execute($onlyId !== null ? [$onlyId] : []);
    $rows = [];
    foreach ($stmt as $row) {
        $rows[(int) $row['id']] = $row;
    }
    return $rows;
}

/** Oceny wszystkich urządzeń typu: [id => raport]. Jedno zapytanie o oprogramowanie i decyzje na cały typ. */
function cve_reports(string $type, ?int $onlyId = null): array
{
    static $cache = [];
    $cacheKey = $type . ':' . ($onlyId ?? 'all');
    if (isset($cache[$cacheKey])) {
        return $cache[$cacheKey];
    }
    if (!isset(versions_types()[$type])) {
        return [];
    }
    $pdo = db();
    $rows = cve_entity_rows($type, $onlyId);
    $software = [];
    $stmt = $pdo->prepare('SELECT entity_id, product, version, source FROM detected_software WHERE entity_type = ?' . ($onlyId !== null ? ' AND entity_id = ?' : ''));
    $stmt->execute($onlyId !== null ? [$type, $onlyId] : [$type]);
    foreach ($stmt as $item) {
        $software[(int) $item['entity_id']][] = $item;
    }
    $reviews = [];
    $stmt = $pdo->prepare('SELECT * FROM cve_reviews WHERE entity_type = ?' . ($onlyId !== null ? ' AND entity_id = ?' : ''));
    $stmt->execute($onlyId !== null ? [$type, $onlyId] : [$type]);
    foreach ($stmt as $review) {
        $reviews[(int) $review['entity_id']][$review['cve_id']] = $review;
    }
    // Decyzje "dla wszystkich urządzeń" (typ "*"): obowiązują, gdy urządzenie nie ma własnej decyzji w tej sprawie.
    $global = [];
    foreach ($pdo->query("SELECT * FROM cve_reviews WHERE entity_type = '*'") as $review) {
        $global[$review['cve_id']] = $review + ['global' => true];
    }
    $out = [];
    foreach ($rows as $id => $row) {
        $out[$id] = cve_entity_report($type, $row, $software[$id] ?? [], ($reviews[$id] ?? []) + $global);
    }
    return $cache[$cacheKey] = $out;
}

/* ====================== Pobieranie w tle ====================== */

/** Wszystkie produkty występujące w ewidencji mają wpis w cve_feeds (wywoływane przed pobieraniem). */
function cve_feeds_discover(): void
{
    foreach (array_keys(versions_types()) as $type) {
        cve_reports($type);     // przejście po urządzeniach zakłada brakujące produkty
    }
    cve_feeds(true);
}

/** Usuwa bazy produktów, których nie ma już w ewidencji (po cve_feeds_discover), i opisy podatności, do których nic się nie odwołuje. */
function cve_feeds_prune(PDO $pdo): int
{
    $seen = cve_feeds_seen();
    $removed = 0;
    foreach ($pdo->query('SELECT id, cpe FROM cve_feeds')->fetchAll() as $feed) {
        if (isset($seen[$feed['cpe']])) {
            continue;
        }
        foreach (['cve_criteria', 'cve_hits', 'cve_checks', 'cve_distro_fixes', 'cve_host_cache'] as $table) {
            $pdo->prepare("DELETE FROM {$table} WHERE feed_id = ?")->execute([(int) $feed['id']]);
        }
        $pdo->prepare('DELETE FROM cve_feeds WHERE id = ?')->execute([(int) $feed['id']]);
        $removed++;
    }
    if ($removed > 0) {
        $pdo->exec('DELETE r FROM cve_records r WHERE NOT EXISTS (SELECT 1 FROM cve_criteria c WHERE c.cve_id = r.cve_id) AND NOT EXISTS (SELECT 1 FROM cve_distro_fixes f WHERE f.cve_id = r.cve_id)');
        $pdo->exec('DELETE t FROM cve_distro_text t WHERE NOT EXISTS (SELECT 1 FROM cve_distro_fixes f WHERE f.cve_id = t.cve_id)');
        cve_feeds(true);
    }
    return $removed;
}

/** Zleca pobranie bazy przy najbliższym obiegu harmonogramu (wszystkich produktów albo jednego). */
function cve_request_sync(?int $feedId = null): void
{
    cve_feeds_discover();
    if ($feedId !== null) {
        db()->prepare('UPDATE cve_feeds SET requested = 1 WHERE id = ?')->execute([$feedId]);
    } else {
        db()->exec('UPDATE cve_feeds SET requested = 1');
    }
    @touch(scan_storage_dir() . '/cve-sync.flag');
}

/**
 * Pobiera bazy produktów, na które przyszła pora (zlecone, nigdy niepobrane albo starsze niż ustawiony odstęp).
 * Wywoływane z harmonogramu (app/cli/cve-sync.php). Zwraca opis przebiegu.
 */
function cve_sync_due(?callable $log = null): array
{
    $pdo = db();
    $done = ['synced' => 0, 'failed' => 0, 'skipped' => 0];
    if (!cve_enabled()) {
        return $done + ['note' => 'pobieranie bazy CVE jest wyłączone'];
    }
    cve_feeds_discover();
    cve_feeds_prune($pdo);
    $hours = cve_interval_hours();
    $feeds = $pdo->query("SELECT * FROM cve_feeds WHERE requested = 1 OR synced_at IS NULL OR synced_at < NOW() - INTERVAL {$hours} HOUR ORDER BY requested DESC, synced_at")->fetchAll();
    $pause = cve_nvd_key() !== '' ? 1 : 7;
    foreach ($feeds as $index => $feed) {
        // Błąd przy jednym produkcie nie zatrzymuje reszty (ponowna próba przy następnym obiegu).
        try {
            $count = cve_sync_feed($pdo, $feed, $log);
            $done['synced']++;
            if ($log) {
                $log(sprintf('%s (%s): %d podatności', $feed['label'], $feed['cpe'], $count));
            }
        } catch (Throwable $e) {
            $done['failed']++;
            if ($log) {
                $log(sprintf('%s (%s): BŁĄD %s', $feed['label'], $feed['cpe'], $e->getMessage()));
            }
        }
        // Przerwa wynika z limitu zapytań NVD - bazy dystrybucji to pojedyncze pliki z innych serwerów.
        if ($index < count($feeds) - 1 && !cve_feed_is_distro((string) $feed['cpe'])) {
            sleep($pause);
        }
    }
    try {
        $hosts = cve_distro_refresh_hosts();
        if ($log && $hosts > 0) {
            $log(sprintf('pakiety systemów: oceniono hosty (%d)', $hosts));
        }
        cve_distro_enrich($pdo, $log);
        cve_download_cleanup();
    } catch (Throwable $e) {
        if ($log) {
            $log('pakiety systemów: BŁĄD ' . $e->getMessage());
        }
    }
    setting_set('cve_last_run', date('Y-m-d H:i:s'));
    return $done;
}
