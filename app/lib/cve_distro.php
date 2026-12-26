<?php

/**
 * Podatności w pakietach dystrybucji Linuksa (Debian, Ubuntu).
 *
 * Dystrybucje łatają błędy bez zmiany numeru wersji programu, więc nie porównujemy wersji z NVD, tylko
 * z bazą poprawek samej dystrybucji: "podatność X naprawiono w pakiecie Y w wersji Z". Host, który ma
 * starszą wersję pakietu, jest podatny i ma gotową poprawkę do zainstalowania.
 *
 *  - Debian: https://security-tracker.debian.org/tracker/data/json  (jeden plik, dopasowanie po pakiecie źródłowym),
 *  - Ubuntu: https://security-metadata.canonical.com/oval/com.ubuntu.<wydanie>.pkg.oval.xml.bz2  (po pakiecie binarnym),
 *  - RHEL / CentOS: https://security.access.redhat.com/data/oval/v2/RHEL<n>/rhel-<n>[-els].oval.xml.bz2  (biuletyny RHSA, po pakiecie binarnym),
 *  - CISA KEV: lista podatności wykorzystywanych w prawdziwych atakach.
 * Pliki są pobierane w całości i dopasowywane lokalnie - lista pakietów hosta nie jest nigdzie wysyłana.
 *
 * Zakres: podatności, na które dystrybucja wydała poprawkę. Podatności jeszcze bez poprawki oraz jądro Ubuntu
 * (osobny sposób opisu w OVAL) nie są oceniane.
 */

const CVE_DEBIAN_URL = 'https://security-tracker.debian.org/tracker/data/json';
const CVE_UBUNTU_URL = 'https://security-metadata.canonical.com/oval/com.ubuntu.%s.pkg.oval.xml.bz2';
const CVE_REDHAT_URL = 'https://security.access.redhat.com/data/oval/v2/RHEL%1$d/rhel-%1$d%2$s.oval.xml.bz2';
const CVE_ALMA_URL = 'https://security.almalinux.org/oval/org.almalinux.alsa-%d.xml.bz2';
const CVE_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const CVE_KEV_MIRROR = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';

function migrate_cve_distro(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_distro_fixes (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        feed_id INT NOT NULL,
        package VARCHAR(160) NOT NULL,
        cve_id VARCHAR(24) NOT NULL,
        fixed_version VARCHAR(120) NOT NULL,
        severity VARCHAR(12) NULL,
        score DECIMAL(3,1) NULL,
        vector VARCHAR(190) NULL,
        note VARCHAR(160) NULL,
        KEY idx_distro_fix (feed_id, package),
        KEY idx_distro_cve (cve_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_distro_text (
        cve_id VARCHAR(24) NOT NULL PRIMARY KEY,
        description TEXT NULL
    ) {$charset}");
    if (!$pdo->query("SHOW COLUMNS FROM cve_distro_fixes LIKE 'stream'")->fetch()) {
        try {
            $pdo->exec("ALTER TABLE cve_distro_fixes ADD COLUMN stream VARCHAR(80) NULL AFTER note");
            $pdo->exec("ALTER TABLE cve_distro_text ADD COLUMN source VARCHAR(12) NOT NULL DEFAULT 'debian' AFTER cve_id");
        } catch (Throwable $e) {
            // kolumny już istnieją
        }
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_host_cache (
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        feed_id INT NOT NULL,
        evaluated_at DATETIME NOT NULL,
        packages INT NOT NULL DEFAULT 0,
        with_source TINYINT(1) NOT NULL DEFAULT 0,
        hits MEDIUMTEXT NOT NULL,
        PRIMARY KEY (entity_type, entity_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS cve_kev (
        cve_id VARCHAR(24) NOT NULL PRIMARY KEY,
        added DATE NULL,
        name VARCHAR(255) NULL,
        action TEXT NULL
    ) {$charset}");
    if (!$pdo->query("SHOW COLUMNS FROM virtual_machines LIKE 'os_codename'")->fetch()) {
        foreach (['virtual_machines', 'physical_servers'] as $table) {
            try {
                $pdo->exec("ALTER TABLE {$table} ADD COLUMN os_codename VARCHAR(40) NULL AFTER os_version");
            } catch (Throwable $e) {
                // kolumna już istnieje
            }
        }
    }
}

/* ====================== Wersje pakietów Debiana ====================== */

/** Waga znaku w porównaniu dpkg: "~" przed wszystkim (także przed końcem), litery przed pozostałymi znakami. */
function cve_dpkg_order(string $char): int
{
    if ($char === '') {
        return 0;
    }
    if ($char === '~') {
        return -1;
    }
    if (ctype_digit($char)) {
        return 0;
    }
    return ctype_alpha($char) ? ord($char) : ord($char) + 256;
}

/** Porównanie jednego członu wersji (części głównej albo rewizji) algorytmem dpkg. */
function cve_dpkg_part_cmp(string $a, string $b): int
{
    $i = 0;
    $j = 0;
    $la = strlen($a);
    $lb = strlen($b);
    while ($i < $la || $j < $lb) {
        // fragment nieliczbowy
        while (($i < $la && !ctype_digit($a[$i])) || ($j < $lb && !ctype_digit($b[$j]))) {
            $oa = cve_dpkg_order($i < $la ? $a[$i] : '');
            $ob = cve_dpkg_order($j < $lb ? $b[$j] : '');
            if ($oa !== $ob) {
                return $oa <=> $ob;
            }
            $i++;
            $j++;
        }
        // fragment liczbowy
        while ($i < $la && $a[$i] === '0') {
            $i++;
        }
        while ($j < $lb && $b[$j] === '0') {
            $j++;
        }
        $diff = 0;
        while ($i < $la && $j < $lb && ctype_digit($a[$i]) && ctype_digit($b[$j])) {
            if ($diff === 0) {
                $diff = ord($a[$i]) <=> ord($b[$j]);
            }
            $i++;
            $j++;
        }
        if ($i < $la && ctype_digit($a[$i])) {
            return 1;
        }
        if ($j < $lb && ctype_digit($b[$j])) {
            return -1;
        }
        if ($diff !== 0) {
            return $diff;
        }
    }
    return 0;
}

/** Porównanie wersji pakietów Debiana / Ubuntu ("epoka:wersja-rewizja"): -1, 0, 1. */
function cve_dpkg_vercmp(string $a, string $b): int
{
    $split = function (string $version): array {
        $version = trim($version);
        $epoch = 0;
        if (preg_match('/^(\d+):(.*)$/', $version, $m)) {
            $epoch = (int) $m[1];
            $version = $m[2];
        }
        $dash = strrpos($version, '-');
        return $dash === false ? [$epoch, $version, ''] : [$epoch, substr($version, 0, $dash), substr($version, $dash + 1)];
    };
    [$ea, $ua, $ra] = $split($a);
    [$eb, $ub, $rb] = $split($b);
    if ($ea !== $eb) {
        return $ea <=> $eb;
    }
    $main = cve_dpkg_part_cmp($ua, $ub);
    return $main !== 0 ? $main : cve_dpkg_part_cmp($ra, $rb);
}

/* ====================== Wersje pakietów RPM ====================== */

/** Porównanie jednego członu wersji RPM (wersji albo wydania) - algorytm rpmvercmp z programu rpm: -1, 0, 1. */
function cve_rpm_part_cmp(string $a, string $b): int
{
    if ($a === $b) {
        return 0;
    }
    $i = 0;
    $j = 0;
    $la = strlen($a);
    $lb = strlen($b);
    while ($i < $la || $j < $lb) {
        while ($i < $la && !ctype_alnum($a[$i]) && $a[$i] !== '~' && $a[$i] !== '^') {
            $i++;
        }
        while ($j < $lb && !ctype_alnum($b[$j]) && $b[$j] !== '~' && $b[$j] !== '^') {
            $j++;
        }
        $ca = $i < $la ? $a[$i] : '';
        $cb = $j < $lb ? $b[$j] : '';
        // "~" (wydanie wstępne) jest starsze od wszystkiego, także od końca napisu
        if ($ca === '~' || $cb === '~') {
            if ($ca !== '~') {
                return 1;
            }
            if ($cb !== '~') {
                return -1;
            }
            $i++;
            $j++;
            continue;
        }
        // "^" (migawka po wydaniu) jest nowsze od wersji bazowej, ale starsze od następnego członu
        if ($ca === '^' || $cb === '^') {
            if ($ca === '') {
                return -1;
            }
            if ($cb === '') {
                return 1;
            }
            if ($ca !== '^') {
                return 1;
            }
            if ($cb !== '^') {
                return -1;
            }
            $i++;
            $j++;
            continue;
        }
        if ($ca === '' || $cb === '') {
            break;
        }
        $si = $i;
        $sj = $j;
        $numeric = ctype_digit($ca);
        if ($numeric) {
            while ($i < $la && ctype_digit($a[$i])) {
                $i++;
            }
            while ($j < $lb && ctype_digit($b[$j])) {
                $j++;
            }
        } else {
            while ($i < $la && ctype_alpha($a[$i])) {
                $i++;
            }
            while ($j < $lb && ctype_alpha($b[$j])) {
                $j++;
            }
        }
        $one = substr($a, $si, $i - $si);
        $two = substr($b, $sj, $j - $sj);
        if ($two === '') {
            return $numeric ? 1 : -1;     // człony różnego rodzaju: liczbowy jest nowszy od literowego
        }
        if ($numeric) {
            $one = ltrim($one, '0');
            $two = ltrim($two, '0');
            if (strlen($one) !== strlen($two)) {
                return strlen($one) <=> strlen($two);
            }
        }
        $cmp = strcmp($one, $two);
        if ($cmp !== 0) {
            return $cmp < 0 ? -1 : 1;
        }
    }
    if ($i >= $la && $j >= $lb) {
        return 0;
    }
    return $i < $la ? 1 : -1;
}

/** Rozbija "epoka:wersja-wydanie" na [epoka|null, wersja, wydanie]. */
function cve_rpm_split(string $evr): array
{
    $evr = trim($evr);
    $epoch = null;
    if (preg_match('/^(\d+):(.*)$/', $evr, $m)) {
        $epoch = (int) $m[1];
        $evr = $m[2];
    }
    $dash = strrpos($evr, '-');
    return $dash === false ? [$epoch, $evr, ''] : [$epoch, substr($evr, 0, $dash), substr($evr, $dash + 1)];
}

/**
 * Porównanie wersji pakietów RPM. Epokę porównujemy tylko wtedy, gdy podają ją obie strony: lista pakietów
 * ze starszego agenta jej nie zawiera, a w obrębie jednego wydania systemu epoka pakietu praktycznie się nie zmienia.
 */
function cve_rpm_vercmp(string $a, string $b): int
{
    [$ea, $va, $ra] = cve_rpm_split($a);
    [$eb, $vb, $rb] = cve_rpm_split($b);
    if ($ea !== null && $eb !== null && $ea !== $eb) {
        return $ea <=> $eb;
    }
    $cmp = cve_rpm_part_cmp($va, $vb);
    if ($cmp !== 0 || $ra === '' || $rb === '') {
        return $cmp;
    }
    return cve_rpm_part_cmp($ra, $rb);
}

/**
 * CentOS przebudowuje część pakietów z własnym dopiskiem w numerze wydania: "83.el7.centos.2" to odpowiednik "83.el7_9.2" z RHEL.
 * Zwykłe porównanie uznałoby taki pakiet za starszy od każdej poprawki RHEL, więc dopisek zastępujemy znacznikiem wydania
 * z wersji naprawionej. Zwraca [wersja do porównania, czy porównanie jest pewne] - pewne, gdy część przed znacznikiem jest taka sama
 * (wtedy o wyniku decyduje tylko końcowy numer poprawki, który CentOS zachowuje).
 */
function cve_rpm_centos_align(string $installed, string $fixed): array
{
    if (!preg_match('/^(.*)\.el(\d+)\.centos(.*)$/', $installed, $own)) {
        return [$installed, true];
    }
    $tag = preg_match('/^(.*?)\.(el' . $own[2] . '(?:_\d+)?)(?:\.|$)/', $fixed, $theirs) ? $theirs[2] : 'el' . $own[2];
    $strip = fn (string $value): string => (string) preg_replace('/^\d+:/', '', $value);
    return [$own[1] . '.' . $tag . $own[3], isset($theirs[1]) && $strip($own[1]) === $strip($theirs[1])];
}

/**
 * Pakiety z modułów mają w numerze wydania numer budowania i skrót ("…module+el9.4.0+21088+1b6f0ef9"), które w dystrybucji
 * przebudowanej (Rocky, CentOS) są inne niż w RHEL. Do porównania zostaje część wspólna: "…module+el9.4.0".
 */
function cve_rpm_module_base(string $evr): string
{
    return (string) preg_replace('/(\.module[+_]el\d+(?:\.\d+)*)\+\d+\+[0-9a-f]+/', '$1', $evr, 1);
}

/* ====================== Jaka dystrybucja ====================== */

/**
 * Dystrybucja hosta z obsługiwaną bazą poprawek: ['distro', 'release', 'feed' => klucz w cve_feeds, 'label'] albo null.
 * Wydanie bierzemy z nazwy kodowej podanej przez agenta; dla starszych raportów - z numeru wydania.
 */
function cve_distro_of(array $row): ?array
{
    $name = strtolower((string) ($row['os_name'] ?? ''));
    $version = (string) ($row['os_version'] ?? '');
    $codename = strtolower(trim((string) ($row['os_codename'] ?? '')));
    if (str_contains($name, 'debian')) {
        // Proxmox podaje zamiast wydania Debiana własny numer ("pve 9.2.2") - wydanie mówi wtedy pakiet base-files.
        $major = (int) $version ?: (preg_match('/^base-files (\d+)/', (string) ($row['_base_files'] ?? ''), $m) ? (int) $m[1] : 0);
        $release = $codename !== '' ? $codename : (['10' => 'buster', '11' => 'bullseye', '12' => 'bookworm', '13' => 'trixie', '14' => 'forky'][(string) $major] ?? '');
        return $release === '' ? null : ['distro' => 'debian', 'release' => $release, 'feed' => 'distro:debian:' . $release, 'label' => 'Debian ' . ($major ?: '') . ' (' . $release . ')'];
    }
    // CentOS (bez Stream) i Rocky Linux to przebudowany RHEL o tych samych wersjach pakietów - obowiązuje je baza biuletynów Red Hata.
    // (Własna baza Rocky jest niepełna: na tej samej liście pakietów znajduje ok. 70% tego, co baza Red Hata.)
    if (!str_contains($name, 'stream') && preg_match('/centos|red hat|rhel|rocky/', $name)) {
        $major = (int) $version;
        $rocky = str_contains($name, 'rocky');
        if ($major < ($rocky ? 8 : 5) || $major > 15) {
            return null;
        }
        $centos = str_contains($name, 'centos');
        $label = ($rocky ? 'Rocky Linux ' : ($centos ? 'CentOS ' : 'RHEL ')) . $major;
        return ['distro' => 'rhel', 'release' => (string) $major, 'feed' => 'distro:rhel:' . $major, 'label' => $label, 'feed_label' => 'RHEL ' . $major . ' i zgodne (CentOS, Rocky Linux)',
            'centos' => $centos, 'rebuild' => $rocky || $centos ? $label : null];
    }
    // AlmaLinux ma własne biuletyny (ALSA) i własne numery wydań pakietów.
    if (preg_match('/alma\s*linux/', $name)) {
        $major = (int) $version;
        if ($major < 8 || $major > 15) {
            return null;
        }
        return ['distro' => 'alma', 'release' => (string) $major, 'feed' => 'distro:alma:' . $major, 'label' => 'AlmaLinux ' . $major];
    }
    if (str_contains($name, 'ubuntu')) {
        $short = preg_match('/^(\d+\.\d+)/', $version, $m) ? $m[1] : '';
        $release = $codename !== '' ? $codename : (['18.04' => 'bionic', '20.04' => 'focal', '22.04' => 'jammy', '24.04' => 'noble', '24.10' => 'oracular', '25.04' => 'plucky', '25.10' => 'questing'][$short] ?? '');
        return $release === '' ? null : ['distro' => 'ubuntu', 'release' => $release, 'feed' => 'distro:ubuntu:' . $release, 'label' => 'Ubuntu ' . $short . ' (' . $release . ')'];
    }
    return null;
}

/** Czy dla znalezionych podatności pakietów dociągać z NVD pełny opis i ocenę CVSS (do NVD trafia wtedy sam numer CVE). Domyślnie wyłączone. */
function cve_nvd_details(): bool
{
    return setting_get('cve_nvd_details', '0') === '1';
}

/** Czy pokazywać podatności, na które poprawka jest tylko w płatnym wsparciu (Ubuntu Pro, ELS). Domyślnie tak. */
function cve_paid_fixes(): bool
{
    return setting_get('cve_paid_fixes', '1') === '1';
}

/** Czy zwykła aktualizacja nie usunie tej podatności: wszystkie poprawki są w Ubuntu Pro (ESM) albo w ELS. */
function cve_distro_paid_only(array $hit): bool
{
    if (!empty($hit['els'])) {
        return true;
    }
    $fixed = array_column($hit['packages'] ?? [], 2);
    return $fixed !== [] && count(preg_grep('/[+~.]esm\d/', $fixed)) === count($fixed);
}

/** Pakiety hosta z zapisanej listy: [[pakiet, wersja, pakiet źródłowy, wersja źródłowa], ...]; źródło puste, gdy raport pochodzi ze starszego agenta. */
function cve_distro_packages(string $installed): array
{
    $out = [];
    foreach (explode("\n", $installed) as $line) {
        $parsed = versions_parse_package($line);
        if ($parsed) {
            $out[] = [$parsed[0], $parsed[1], $parsed[2] ?? '', $parsed[3] ?? ''];
        }
    }
    return $out;
}

/* ====================== Pobieranie plików ====================== */

function cve_tmp_dir(): string
{
    $dir = scan_storage_dir() . '/cve-tmp';
    if (!is_dir($dir) && !@mkdir($dir, 0770, true) && !is_dir($dir)) {
        throw new RuntimeException('Nie mogę utworzyć katalogu roboczego ' . $dir);
    }
    return $dir;
}

/** Pobiera plik do katalogu roboczego (strumieniowo, z kompresją transferu). Zwraca ścieżkę; rzuca RuntimeException. */
function cve_download(string $url, string $name): string
{
    $path = cve_tmp_dir() . '/' . $name;
    // Ten sam plik pobrany przed chwilą (jeden plik Debiana dla kilku wydań) nie jest pobierany drugi raz.
    if (is_file($path) && filesize($path) > 0 && filemtime($path) > time() - 1800) {
        return $path;
    }
    $fh = fopen($path . '.part', 'wb');
    if (!$fh) {
        throw new RuntimeException('Nie mogę zapisać pliku ' . $path);
    }
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_FILE => $fh,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 3,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_CONNECTTIMEOUT => 30,
        CURLOPT_TIMEOUT => 900,
        CURLOPT_ENCODING => '',
        CURLOPT_USERAGENT => 'SIEMDB',     // bez danych kontaktowych i nazwy instalacji
        CURLOPT_FAILONERROR => true,
    ]);
    $done = curl_exec($ch);
    $error = curl_error($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    fclose($fh);
    clearstatcache(true, $path . '.part');
    if (!$done || $code !== 200 || filesize($path . '.part') === 0) {
        @unlink($path . '.part');
        throw new RuntimeException('Pobranie z ' . parse_url($url, PHP_URL_HOST) . ' nie powiodło się (' . ($code === 404 ? 'HTTP 404 – nie ma takiego pliku' : ($error !== '' ? $error : 'HTTP ' . $code)) . ').');
    }
    rename($path . '.part', $path);
    return $path;
}

/** Sprząta katalog roboczy z plików starszych niż godzina (bazy są po wczytaniu niepotrzebne). */
function cve_download_cleanup(): void
{
    foreach (glob(scan_storage_dir() . '/cve-tmp/*') ?: [] as $file) {
        if (is_file($file) && filemtime($file) < time() - 3600) {
            @unlink($file);
        }
    }
}

/**
 * Czyta wielki plik JSON postaci {"A": {"x": {...}, "y": {...}}, "B": {...}} bez wczytywania go w całości:
 * dla każdej pary (klucz zewnętrzny, klucz wewnętrzny) woła $handle(A, x, surowy JSON wartości).
 * Plik Debiana ma ok. 100 MB, a sam pakiet "linux" 40 MB - json_decode całości wymagałby ponad 1 GB pamięci.
 */
function cve_json_pairs(string $file, callable $handle): void
{
    $fh = fopen($file, 'rb');
    if (!$fh) {
        throw new RuntimeException('Nie mogę otworzyć ' . $file);
    }
    $buf = '';
    $pos = 0;
    $broken = fn () => new RuntimeException('Plik JSON jest uszkodzony albo urwany.');
    $fill = function () use (&$buf, $fh): bool {
        $chunk = feof($fh) ? '' : fread($fh, 1048576);
        if ($chunk === false || $chunk === '') {
            return false;
        }
        $buf .= $chunk;
        return true;
    };
    // Pierwszy znaczący znak od bieżącej pozycji (pomija odstępy, przecinki i dwukropki); '' na końcu pliku.
    $peek = function () use (&$buf, &$pos, $fill): string {
        while (true) {
            $pos += strspn($buf, " \t\r\n,:", $pos);
            if ($pos < strlen($buf)) {
                return $buf[$pos];
            }
            if (!$fill()) {
                return '';
            }
        }
    };
    // Pozycja cudzysłowu zamykającego napis, który zaczyna się w $from.
    $stringEnd = function (int $from) use (&$buf, $fill, $broken): int {
        $p = $from + 1;
        while (true) {
            if ($p >= strlen($buf)) {
                if (!$fill()) {
                    throw $broken();
                }
                continue;
            }
            $p += strcspn($buf, "\"\\", $p);
            if ($p >= strlen($buf)) {
                continue;
            }
            if ($buf[$p] === '\\') {
                $p += 2;
                continue;
            }
            return $p;
        }
    };
    $string = function () use (&$buf, &$pos, $stringEnd): string {
        $end = $stringEnd($pos);
        $text = (string) json_decode(substr($buf, $pos, $end - $pos + 1));
        $pos = $end + 1;
        return $text;
    };
    // Surowy tekst wartości zaczynającej się w bieżącej pozycji (obiekt, tablica, napis albo liczba / true / false / null).
    $value = function () use (&$buf, &$pos, $fill, $stringEnd, $broken): string {
        $start = $pos;
        $char = $buf[$pos];
        $p = $pos;
        if ($char === '"') {
            $p = $stringEnd($pos) + 1;
        } elseif ($char !== '{' && $char !== '[') {
            while (true) {
                $p += strcspn($buf, ",}] \t\r\n", $p);
                if ($p < strlen($buf) || !$fill()) {
                    break;
                }
            }
        } else {
            $depth = 0;
            while (true) {
                if ($p >= strlen($buf)) {
                    if (!$fill()) {
                        throw $broken();
                    }
                    continue;
                }
                $p += strcspn($buf, "\"{}[]", $p);
                if ($p >= strlen($buf)) {
                    continue;
                }
                if ($buf[$p] === '"') {
                    $p = $stringEnd($p) + 1;
                    continue;
                }
                $depth += ($buf[$p] === '{' || $buf[$p] === '[') ? 1 : -1;
                $p++;
                if ($depth === 0) {
                    break;
                }
            }
        }
        $pos = $p;
        return substr($buf, $start, $p - $start);
    };
    try {
        if ($peek() !== '{') {
            throw new RuntimeException('Plik nie jest obiektem JSON.');
        }
        $pos++;
        while (true) {
            $char = $peek();
            if ($char === '' || $char === '}') {
                break;
            }
            if ($char !== '"') {
                throw $broken();
            }
            $outer = $string();
            if ($peek() !== '{') {
                $value();
                continue;
            }
            $pos++;
            while (true) {
                $char = $peek();
                if ($char === '}') {
                    $pos++;
                    break;
                }
                if ($char !== '"') {
                    throw $broken();
                }
                $inner = $string();
                if ($peek() === '') {
                    throw $broken();
                }
                $handle($outer, $inner, $value());
                // Przeczytaną część odrzucamy dopiero tutaj - żadna zapamiętana pozycja nie wskazuje już w głąb bufora.
                if ($pos > 4194304) {
                    $buf = substr($buf, $pos);
                    $pos = 0;
                }
            }
        }
    } finally {
        fclose($fh);
    }
}

/** Wstawia wiersze paczkami (jedno zapytanie na 400 wierszy). $columns = liczba kolumn w wierszu. */
function cve_bulk_insert(PDO $pdo, string $prefix, string $suffix, array &$rows, int $columns, bool $force = false): void
{
    if (!$rows || (!$force && count($rows) < 400)) {
        return;
    }
    $one = '(' . implode(',', array_fill(0, $columns, '?')) . ')';
    $params = [];
    foreach ($rows as $row) {
        foreach ($row as $cell) {
            $params[] = $cell;
        }
    }
    $pdo->prepare($prefix . implode(',', array_fill(0, count($rows), $one)) . $suffix)->execute($params);
    $rows = [];
}

/* ====================== Debian ====================== */

/**
 * Wczytuje poprawki jednego wydania Debiana z pliku Security Trackera. Zwraca liczbę podatności z poprawką.
 * Bierzemy wpisy "resolved" z podaną wersją naprawioną; "0" oznacza, że pakiet w tym wydaniu nigdy nie był podatny.
 */
function cve_distro_sync_debian(PDO $pdo, int $feedId, string $release, ?callable $log = null): int
{
    $file = cve_download(CVE_DEBIAN_URL, 'debian-tracker.json');
    $urgency = ['high' => 'HIGH', 'medium' => 'MEDIUM', 'low' => 'LOW', 'unimportant' => 'LOW'];
    $needle = '"' . $release . '"';
    $rows = [];
    $texts = [];
    $cves = [];
    $insert = 'INSERT INTO cve_distro_fixes (feed_id, package, cve_id, fixed_version, severity, note) VALUES ';
    $insertText = 'INSERT INTO cve_distro_text (cve_id, description) VALUES ';
    $updateText = " ON DUPLICATE KEY UPDATE description = VALUES(description), source = 'debian'";
    $pdo->beginTransaction();
    try {
        $pdo->prepare('DELETE FROM cve_distro_fixes WHERE feed_id = ?')->execute([$feedId]);
        cve_json_pairs($file, function (string $package, string $cveId, string $raw) use ($pdo, $feedId, $release, $needle, $urgency, $insert, $insertText, $updateText, &$rows, &$texts, &$cves): void {
            if (!str_contains($raw, $needle) || !preg_match('/^CVE-\d{4}-\d+$/', $cveId) || strlen($package) > 160) {
                return;
            }
            $info = json_decode($raw, true);
            $state = $info['releases'][$release] ?? null;
            if (!is_array($state) || ($state['status'] ?? '') !== 'resolved') {
                return;
            }
            $fixed = (string) ($state['fixed_version'] ?? '');
            if ($fixed === '' || $fixed === '0' || strlen($fixed) > 120) {
                return;
            }
            $rows[] = [$feedId, $package, $cveId, $fixed, $urgency[(string) ($state['urgency'] ?? '')] ?? null, null];
            if (!isset($cves[$cveId])) {
                $cves[$cveId] = true;
                $description = trim((string) ($info['description'] ?? ''));
                if ($description !== '') {
                    $texts[] = [$cveId, mb_substr($description, 0, 2000)];
                }
            }
            cve_bulk_insert($pdo, $insert, '', $rows, 6);
            cve_bulk_insert($pdo, $insertText, $updateText, $texts, 2);
        });
        cve_bulk_insert($pdo, $insert, '', $rows, 6, true);
        cve_bulk_insert($pdo, $insertText, $updateText, $texts, 2, true);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    return count($cves);
}

/* ====================== Ubuntu ====================== */

/**
 * Czyta plik OVAL Ubuntu (com.ubuntu.<wydanie>.pkg.oval.xml) i zwraca poprawki:
 * [[pakiet binarny, CVE, wersja naprawiona, ważność, wynik CVSS, wektor, uwaga], ...].
 * W pliku definicja (pakiet źródłowy) wskazuje dla każdego CVE test; test łączy obiekt (lista pakietów binarnych)
 * ze stanem ("wersja mniejsza niż X"). Definicje jąder mają inną budowę (test działającego jądra) i są pomijane.
 */
function cve_oval_parse(string $file): array
{
    $reader = new XMLReader();
    if (!$reader->open($file, null, LIBXML_NONET | LIBXML_COMPACT | LIBXML_PARSEHUGE)) {
        throw new RuntimeException('Nie mogę otworzyć pliku OVAL.');
    }
    $attribute = fn (string $xml, string $name): string => preg_match('/\s' . $name . '="([^"]*)"/', $xml, $m) ? html_entity_decode($m[1], ENT_QUOTES | ENT_XML1, 'UTF-8') : '';
    $pending = [];
    $tests = [];
    $objects = [];
    $states = [];
    $variables = [];
    $kernels = 0;
    $more = $reader->read();
    while ($more) {
        if ($reader->nodeType !== XMLReader::ELEMENT) {
            $more = $reader->read();
            continue;
        }
        $id = (string) $reader->getAttribute('id');
        switch ($reader->localName) {
            case 'definition':
                if ($reader->getAttribute('class') === 'vulnerability') {
                    $xml = $reader->readOuterXml();
                    if (str_contains($xml, 'Is kernel ')) {
                        $kernels++;
                    } elseif (preg_match_all('/<cve(\s[^>]*)>\s*(CVE-\d{4}-\d+)\s*<\/cve>/', $xml, $found, PREG_SET_ORDER)) {
                        foreach ($found as $item) {
                            $pending[] = [$attribute($item[1], 'test_ref'), $item[2], $attribute($item[1], 'cvss_severity'), $attribute($item[1], 'cvss_score'),
                                $attribute($item[1], 'cvss_vector'), $attribute($item[1], 'priority'), $attribute($item[1], 'usns')];
                        }
                    }
                }
                $more = $reader->next();
                continue 2;
            case 'dpkginfo_test':
                $xml = $reader->readOuterXml();
                $tests[$id] = [$attribute($xml, 'object_ref'), $attribute($xml, 'state_ref')];
                $more = $reader->next();
                continue 2;
            case 'dpkginfo_object':
                $xml = $reader->readOuterXml();
                $ref = $attribute($xml, 'var_ref');
                // Nazwa pakietu wprost w obiekcie albo przez zmienną z listą pakietów binarnych.
                $objects[$id] = $ref !== '' ? ['var', $ref] : ['name', preg_match('/<[\w-]+:name[^>]*>([^<]+)</', $xml, $m) ? trim($m[1]) : ''];
                $more = $reader->next();
                continue 2;
            case 'dpkginfo_state':
                $xml = $reader->readOuterXml();
                if (preg_match('/<[\w-]+:evr\b[^>]*operation="less than"[^>]*>([^<]+)</', $xml, $m)) {
                    $states[$id] = trim(html_entity_decode($m[1], ENT_QUOTES | ENT_XML1, 'UTF-8'));
                }
                $more = $reader->next();
                continue 2;
            case 'constant_variable':
                $xml = $reader->readOuterXml();
                preg_match_all('/<value>([^<]+)<\/value>/', $xml, $m);
                $variables[$id] = array_map('trim', $m[1]);
                $more = $reader->next();
                continue 2;
        }
        $more = $reader->read();
    }
    $reader->close();

    $priority = ['critical' => 'CRITICAL', 'high' => 'HIGH', 'medium' => 'MEDIUM', 'low' => 'LOW', 'negligible' => 'LOW'];
    $fixes = [];
    foreach ($pending as [$testRef, $cveId, $severity, $score, $vector, $prio, $usns]) {
        [$objectRef, $stateRef] = $tests[$testRef] ?? ['', ''];
        $fixed = $states[$stateRef] ?? '';
        $object = $objects[$objectRef] ?? null;
        if ($fixed === '' || $object === null || strlen($fixed) > 120) {
            continue;
        }
        $names = $object[0] === 'var' ? ($variables[$object[1]] ?? []) : [$object[1]];
        $severity = strtoupper($severity);
        if (!in_array($severity, ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], true)) {
            $severity = $priority[strtolower($prio)] ?? null;     // bez CVSS: własna ocena Ubuntu
        }
        $notes = [];
        if (str_contains($fixed, 'esm')) {
            $notes[] = 'poprawka w Ubuntu Pro (ESM)';
        }
        if ($usns !== '') {
            $notes[] = 'USN-' . str_replace(',', ', USN-', $usns);
        }
        foreach ($names as $name) {
            if ($name !== '' && strlen($name) <= 160) {
                $fixes[] = [$name, $cveId, $fixed, $severity, is_numeric($score) ? (float) $score : null, $vector !== '' ? mb_substr($vector, 0, 190) : null, $notes ? mb_substr(implode('; ', $notes), 0, 160) : null];
            }
        }
    }
    return ['fixes' => $fixes, 'kernels' => $kernels];
}

/** Rozpakowuje plik .bz2 obok oryginału i zwraca ścieżkę rozpakowanego pliku. */
function cve_bunzip2(string $packed): string
{
    $plain = substr($packed, 0, -4);
    $output = [];
    $code = 1;
    @exec('bunzip2 -kf ' . escapeshellarg($packed) . ' 2>&1', $output, $code);
    if ($code !== 0 || !is_file($plain)) {
        throw new RuntimeException('Nie udało się rozpakować pobranej bazy (bunzip2: ' . mb_substr(trim(implode(' ', $output)) ?: 'brak programu', 0, 120) . ').');
    }
    return $plain;
}

function cve_distro_sync_ubuntu(PDO $pdo, int $feedId, string $release, ?callable $log = null): int
{
    $packed = cve_download(sprintf(CVE_UBUNTU_URL, rawurlencode($release)), 'ubuntu-' . $release . '.oval.xml.bz2');
    $xml = cve_bunzip2($packed);
    try {
        $parsed = cve_oval_parse($xml);
    } finally {
        @unlink($xml);
    }
    $cves = [];
    $rows = [];
    $insert = 'INSERT INTO cve_distro_fixes (feed_id, package, cve_id, fixed_version, severity, score, vector, note) VALUES ';
    $pdo->beginTransaction();
    try {
        $pdo->prepare('DELETE FROM cve_distro_fixes WHERE feed_id = ?')->execute([$feedId]);
        foreach ($parsed['fixes'] as $fix) {
            $cves[$fix[1]] = true;
            $rows[] = array_merge([$feedId], $fix);
            cve_bulk_insert($pdo, $insert, '', $rows, 8);
        }
        cve_bulk_insert($pdo, $insert, '', $rows, 8, true);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    return count($cves);
}

/* ====================== RHEL / CentOS ====================== */

/**
 * Opis biuletynu (RHSA, ALSA, RLSA) wymienia podatności akapitami zakończonymi "(CVE-…)".
 * Zwraca [numer CVE => akapit, który o nim mówi] dla podanych numerów.
 */
function cve_advisory_texts(string $description, array $cveIds): array
{
    $known = array_flip($cveIds);
    $texts = [];
    // Akapity oddziela pusta linia; część biuletynów (AlmaLinux) wymienia punkty "* …" jeden pod drugim.
    foreach (preg_split('/\n\s*\n|\n\s*(?=\*\s)/', $description) ?: [] as $paragraph) {
        if (!preg_match_all('/CVE-\d{4}-\d+/', $paragraph, $ids)) {
            continue;
        }
        $clean = trim((string) preg_replace('/\s+/', ' ', (string) preg_replace('/^\s*\*\s*/', '', $paragraph)));
        // Sam numer w nawiasie albo wpis automatu ("From CVEorg collector") niczego nie opisuje.
        $body = trim((string) preg_replace('/\s*\((?:CVE-\d{4}-\d+[,\s?]*)+\)\s*$/', '', $clean));
        if (mb_strlen($body) < 15 || str_contains($body, 'CVEorg collector') || str_starts_with($clean, 'Red Hat would like to thank') || str_starts_with($clean, 'Upstream acknowledges')) {
            continue;
        }
        foreach (array_unique($ids[0]) as $id) {
            if (isset($known[$id]) && !isset($texts[$id])) {
                $texts[$id] = mb_substr($clean, 0, 2000);
            }
        }
    }
    return $texts;
}

/**
 * Czyta plik OVAL Red Hata (rhel-<n>.oval.xml) albo AlmaLinux (org.almalinux.alsa-<n>.xml - ten sam układ): każda definicja to biuletyn (RHSA) z listą CVE i listą pakietów
 * "pakiet is earlier than wersja". Dla każdego biuletynu woła $emit(biuletyn, data wydania, cve, pakiety, opisy):
 *   cve     = [[numer, ważność, wynik, wektor], ...]
 *   pakiety = [[nazwa, wersja naprawiona, strumień modułu|null], ...]   (pakiety modułów obowiązują tylko przy włączonym strumieniu)
 *   opisy   = [numer CVE => akapit biuletynu, który o nim mówi]
 * Zwraca liczbę przeczytanych biuletynów.
 */
function cve_redhat_parse(string $file, callable $emit): int
{
    $reader = new XMLReader();
    if (!$reader->open($file, null, LIBXML_NONET | LIBXML_COMPACT | LIBXML_PARSEHUGE)) {
        throw new RuntimeException('Nie mogę otworzyć pliku OVAL.');
    }
    $decode = fn (string $text): string => html_entity_decode($text, ENT_QUOTES | ENT_XML1, 'UTF-8');
    $attribute = fn (string $xml, string $name): string => preg_match('/\s' . $name . '="([^"]*)"/', $xml, $m) ? $decode($m[1]) : '';
    $impact = ['critical' => 'CRITICAL', 'important' => 'HIGH', 'moderate' => 'MEDIUM', 'low' => 'LOW'];
    $count = 0;
    $more = $reader->read();
    while ($more) {
        if ($reader->nodeType !== XMLReader::ELEMENT || $reader->localName !== 'definition') {
            $more = $reader->read();
            continue;
        }
        $xml = $reader->readOuterXml();
        $more = $reader->next();
        if (!preg_match('/<title>\s*((?:RH|AL)[A-Z]{2}-\d{4}:\d+)/', $xml, $m)) {
            continue;
        }
        $advisory = $m[1];
        $issued = preg_match('/<issued date="(\d{4}-\d\d-\d\d)"/', $xml, $m) ? $m[1] : '';
        $cves = [];
        if (preg_match_all('/<cve(\s[^>]*)>\s*(CVE-\d{4}-\d+)\s*<\/cve>/', $xml, $found, PREG_SET_ORDER)) {
            foreach ($found as $item) {
                $score = null;
                $vector = null;
                $severity = $impact[strtolower($attribute($item[1], 'impact'))] ?? null;
                if (preg_match('/^([\d.]+)\/(CVSS:3[^\s]*)$/', $attribute($item[1], 'cvss3'), $cvss)) {
                    $score = (float) $cvss[1];
                    $vector = mb_substr($cvss[2], 0, 190);
                    $severity = $score >= 9 ? 'CRITICAL' : ($score >= 7 ? 'HIGH' : ($score >= 4 ? 'MEDIUM' : ($score > 0 ? 'LOW' : $severity)));
                } elseif (preg_match('/^CVSS:3[^\s]*$/', $attribute($item[1], 'cvss3'), $cvss)) {
                    $vector = mb_substr($cvss[0], 0, 190);      // AlmaLinux: sam wektor, ważność według oceny biuletynu
                } elseif (preg_match('/^([\d.]+)\//', $attribute($item[1], 'cvss2'), $cvss)) {
                    $score = (float) $cvss[1];     // starsze biuletyny: tylko CVSS 2, ważność według oceny Red Hata
                }
                $cves[$item[2]] = [$item[2], $severity, $score, $vector];
            }
        }
        // Kryteria: drzewo warunków. "Module nazwa:strumień is enabled" obejmuje pakiety w tej samej gałęzi.
        $packages = [];
        $stack = [null];
        if (preg_match_all('/<criteria\b|<\/criteria>|<criterion\b[^>]*\scomment="([^"]*)"/', $xml, $tokens, PREG_SET_ORDER)) {
            foreach ($tokens as $token) {
                if ($token[0] === '</criteria>') {
                    if (count($stack) > 1) {
                        array_pop($stack);
                    }
                } elseif (!isset($token[1])) {
                    $stack[] = end($stack);
                } else {
                    $comment = $decode($token[1]);
                    if (preg_match('/^Module (\S+) is enabled$/', $comment, $m)) {
                        $stack[count($stack) - 1] = $m[1];
                    } elseif (preg_match('/^(\S+) is earlier than (\S+)$/', $comment, $m) && strlen($m[1]) <= 160 && strlen($m[2]) <= 120) {
                        $packages[$m[1] . '|' . end($stack)] = [$m[1], $m[2], end($stack)];
                    }
                }
            }
        }
        if (!$cves || !$packages) {
            continue;
        }
        $texts = preg_match('/<description>(.*?)<\/description>/s', $xml, $m) ? cve_advisory_texts($decode($m[1]), array_keys($cves)) : [];
        $emit($advisory, $issued, array_values($cves), array_values($packages), $texts);
        $count++;
    }
    $reader->close();
    return $count;
}

/**
 * Wczytuje biuletyny Red Hata dla jednego wydania RHEL (obowiązują też CentOS tego wydania).
 * Dla wydania po końcu wsparcia pobierany jest plik z dodatkiem ELS: zawiera wszystkie wcześniejsze biuletyny oraz poprawki
 * wydawane już tylko w płatnym wsparciu - dzięki temu widać także podatności, których bez niego nie da się załatać.
 */
function cve_distro_sync_rhel(PDO $pdo, int $feedId, int $major, ?callable $log = null): int
{
    $eol = cve_eol_date('rhel', (string) $major);
    $ended = $eol !== null && $eol < date('Y-m-d');
    $packed = null;
    $error = null;
    foreach ($ended ? ['-els', ''] : [''] as $suffix) {
        try {
            $packed = cve_download(sprintf(CVE_REDHAT_URL, $major, $suffix), 'rhel-' . $major . $suffix . '.oval.xml.bz2');
            break;
        } catch (Throwable $e) {
            $error = $e;
        }
    }
    if ($packed === null) {
        throw $error ?? new RuntimeException('Nie udało się pobrać bazy Red Hata.');
    }
    $xml = cve_bunzip2($packed);
    try {
        // Biuletyn wydany po końcu wsparcia = poprawka dostępna tylko w płatnym ELS.
        return cve_distro_store_rpm($pdo, $feedId, fn (callable $emit) => cve_redhat_parse($xml, $emit), 'redhat', $ended ? $eol : null);
    } finally {
        @unlink($xml);
    }
}

/** AlmaLinux: biuletyny ALSA w formacie OVAL, układ taki sam jak u Red Hata. */
function cve_distro_sync_alma(PDO $pdo, int $feedId, int $major, ?callable $log = null): int
{
    $xml = cve_bunzip2(cve_download(sprintf(CVE_ALMA_URL, $major), 'alma-' . $major . '.oval.xml.bz2'));
    try {
        return cve_distro_store_rpm($pdo, $feedId, fn (callable $emit) => cve_redhat_parse($xml, $emit), 'alma');
    } finally {
        @unlink($xml);
    }
}

/**
 * Zapisuje biuletyny dystrybucji z rodziny RHEL do bazy poprawek. $parse(emit) czyta źródło i dla każdego biuletynu woła
 * emit(biuletyn, data wydania, cve, pakiety, opisy) - patrz cve_redhat_parse(). $paidAfter: biuletyny wydane po tej dacie
 * dostają dopisek " ELS" (poprawka tylko w płatnym wsparciu). Zwraca liczbę podatności.
 */
function cve_distro_store_rpm(PDO $pdo, int $feedId, callable $parse, string $textSource, ?string $paidAfter = null): int
{
    $cves = [];
    $rows = [];
    $texts = [];
    $insert = 'INSERT INTO cve_distro_fixes (feed_id, package, cve_id, fixed_version, severity, score, vector, note, stream) VALUES ';
    $insertText = 'INSERT INTO cve_distro_text (cve_id, source, description) VALUES ';
    $keepText = ' ON DUPLICATE KEY UPDATE description = description';     // pełniejszy opis z innego źródła zostaje
    $pdo->beginTransaction();
    try {
        $pdo->prepare('DELETE FROM cve_distro_fixes WHERE feed_id = ?')->execute([$feedId]);
        $parse(function (string $advisory, string $issued, array $list, array $packages, array $descriptions) use ($pdo, $feedId, $paidAfter, $textSource, $insert, $insertText, $keepText, &$cves, &$rows, &$texts): void {
            $note = $advisory . ($paidAfter !== null && $issued > $paidAfter ? ' ELS' : '');
            foreach ($list as [$cveId, $severity, $score, $vector]) {
                if (!isset($cves[$cveId])) {
                    $cves[$cveId] = true;
                    if (isset($descriptions[$cveId])) {
                        $texts[] = [$cveId, $textSource, $descriptions[$cveId]];
                    }
                }
                foreach ($packages as [$package, $fixed, $stream]) {
                    $rows[] = [$feedId, $package, $cveId, $fixed, $severity, $score, $vector, $note, $stream !== null ? mb_substr($stream, 0, 80) : null];
                }
                cve_bulk_insert($pdo, $insert, '', $rows, 9);
            }
            cve_bulk_insert($pdo, $insertText, $keepText, $texts, 3);
        });
        cve_bulk_insert($pdo, $insert, '', $rows, 9, true);
        cve_bulk_insert($pdo, $insertText, $keepText, $texts, 3, true);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    return count($cves);
}

/* ====================== CISA KEV ====================== */

/** Lista podatności wykorzystywanych w prawdziwych atakach (CISA KEV) - jeden mały plik, pobierany raz na dobę. */
function cve_kev_sync(PDO $pdo, bool $force = false): int
{
    $last = (string) setting_get('cve_kev_synced', '');
    if (!$force && $last !== '' && strtotime($last) > time() - 20 * 3600) {
        return 0;
    }
    try {
        $file = cve_download(CVE_KEV_URL, 'cisa-kev.json');
    } catch (Throwable $e) {
        $file = cve_download(CVE_KEV_MIRROR, 'cisa-kev.json');     // oficjalna kopia CISA w serwisie GitHub
    }
    $data = json_decode((string) file_get_contents($file), true);
    if (!is_array($data) || !is_array($data['vulnerabilities'] ?? null) || count($data['vulnerabilities']) < 100) {
        throw new RuntimeException('Lista CISA KEV ma nieoczekiwaną postać.');
    }
    $rows = [];
    $insert = 'INSERT INTO cve_kev (cve_id, added, name, action) VALUES ';
    $pdo->beginTransaction();
    try {
        $pdo->exec('DELETE FROM cve_kev');
        foreach ($data['vulnerabilities'] as $item) {
            $cveId = (string) ($item['cveID'] ?? '');
            if (!preg_match('/^CVE-\d{4}-\d+$/', $cveId)) {
                continue;
            }
            $added = (string) ($item['dateAdded'] ?? '');
            $rows[] = [$cveId, preg_match('/^\d{4}-\d\d-\d\d$/', $added) ? $added : null, mb_substr((string) ($item['vulnerabilityName'] ?? ''), 0, 255), mb_substr((string) ($item['requiredAction'] ?? ''), 0, 2000)];
            cve_bulk_insert($pdo, $insert, ' ON DUPLICATE KEY UPDATE added = VALUES(added)', $rows, 4);
        }
        cve_bulk_insert($pdo, $insert, ' ON DUPLICATE KEY UPDATE added = VALUES(added)', $rows, 4, true);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    setting_set('cve_kev_synced', date('Y-m-d H:i:s'));
    return (int) $pdo->query('SELECT COUNT(*) FROM cve_kev')->fetchColumn();
}

/* ====================== Pobranie bazy jednego wydania ====================== */

/** Czy wpis w cve_feeds jest bazą dystrybucji (a nie produktem NVD). */
function cve_feed_is_distro(string $key): bool
{
    return str_starts_with($key, 'distro:');
}

/** Pobiera i wczytuje bazę poprawek jednego wydania ("distro:debian:trixie"). Zwraca liczbę podatności z poprawką. */
function cve_distro_sync_feed(PDO $pdo, array $feed, ?callable $log = null): int
{
    $feedId = (int) $feed['id'];
    try {
        if (!preg_match('/^distro:(debian|ubuntu|rhel|alma):([a-z0-9]{1,20})$/', (string) $feed['cpe'], $m)) {
            throw new RuntimeException('Nieznana baza dystrybucji: ' . $feed['cpe']);
        }
        @ini_set('memory_limit', '768M');
        $count = match ($m[1]) {
            'debian' => cve_distro_sync_debian($pdo, $feedId, $m[2], $log),
            'ubuntu' => cve_distro_sync_ubuntu($pdo, $feedId, $m[2], $log),
            'alma' => cve_distro_sync_alma($pdo, $feedId, (int) $m[2], $log),
            default => cve_distro_sync_rhel($pdo, $feedId, (int) $m[2], $log),
        };
        try {
            cve_kev_sync($pdo);
        } catch (Throwable $e) {
            if ($log) {
                $log('  lista CISA KEV: BŁĄD ' . $e->getMessage());
            }
        }
    } catch (Throwable $e) {
        $pdo->prepare("UPDATE cve_feeds SET status = 'error', message = ?, requested = 0 WHERE id = ?")->execute([mb_substr($e->getMessage(), 0, 255), $feedId]);
        throw $e;
    }
    $pdo->prepare('UPDATE cve_feeds SET synced_at = NOW(), status = ?, message = ?, cve_count = ?, requested = 0 WHERE id = ?')
        ->execute([$count > 0 ? 'ok' : 'empty', $count > 0 ? null : 'Baza dystrybucji nie zawiera poprawek dla tego wydania (wydanie nieobsługiwane albo zbyt nowe).', $count, $feedId]);
    return $count;
}

/* ====================== Ocena hosta ====================== */

/**
 * Porównuje pakiety hosta z bazą poprawek wydania. Zwraca ['hits' => [...], 'packages' => liczba, 'with_source' => bool].
 * Trafienie = pakiet zainstalowany w wersji starszej niż naprawiona:
 *   ['cve_id', 'packages' => [[nazwa, zainstalowana, naprawiona, [pakiety binarne]], ...], 'severity', 'score', 'vector', 'note'].
 */
function cve_distro_evaluate(PDO $pdo, int $feedId, string $distro, string $installed, bool $rebuild = false): array
{
    $packages = cve_distro_packages($installed);
    $withSource = false;
    $have = [];
    $rhel = cve_distro_is_rpm($distro);
    $compare = $rhel ? 'cve_rpm_vercmp' : 'cve_dpkg_vercmp';
    $modules = [];      // RHEL: pakiet => etykieta modułu ('' = poza modułem, null = lista ze starszego agenta, bez tej informacji)
    foreach ($packages as [$binary, $version, $source, $sourceVersion]) {
        if ($source !== '') {
            $withSource = true;
        }
        if ($rhel) {
            // rpm: trzecie pole to pakiet źródłowy, czwarte - moduł. "gpg-pubkey" to klucze repozytoriów, nie program.
            if ($binary === 'gpg-pubkey') {
                continue;
            }
            $key = $binary;
            $current = $version;
            if (!isset($have[$key]) || cve_rpm_vercmp($current, $have[$key][0]) > 0) {
                $modules[$key] = $source === '' ? null : ($sourceVersion === '-' ? '' : $sourceVersion);
            }
        } elseif ($distro === 'debian') {
            // Debian opisuje poprawki pakietem źródłowym. Bez tej informacji (raport starszego agenta) zostaje nazwa pakietu binarnego.
            $key = $source !== '' ? $source : $binary;
            $current = $sourceVersion !== '' ? $sourceVersion : $version;
            if (str_starts_with($key, 'linux-signed-')) {
                // Podpisane jądro: pakiet "linux-signed-amd64 6.12.48+1" odpowiada źródłu "linux 6.12.48-1".
                $key = 'linux';
                $current = (string) preg_replace('/\+/', '-', $current, 1);
            }
            // O wersji jądra świadczy pakiet z obrazem jądra. Nagłówki i biblioteki z tego samego źródła (np. linux-libc-dev
            // w kontenerze, który własnego jądra nie ma) bywają w innej wersji i nie mówią nic o podatności systemu.
            if ($key === 'linux' && !str_starts_with($binary, 'linux-image-')) {
                continue;
            }
        } else {
            $key = $binary;
            $current = $version;
        }
        // Kilka wersji naraz (np. stare jądra): liczy się najnowsza zainstalowana.
        if (!isset($have[$key]) || $compare($current, $have[$key][0]) > 0) {
            $have[$key] = [$current, $have[$key][1] ?? []];
        }
        if (count($have[$key][1]) < 6 && !in_array($binary, $have[$key][1], true)) {
            $have[$key][1][] = $binary;
        }
    }
    $rank = ['LOW' => 1, 'MEDIUM' => 2, 'HIGH' => 3, 'CRITICAL' => 4];
    $hits = [];
    $found = [];        // cve => pakiet => [wersja naprawiona, uwaga]; ta sama podatność bywa w kilku biuletynach - liczy się najwyższa wersja
    foreach (array_chunk(array_keys($have), 400) as $chunk) {
        $stmt = $pdo->prepare('SELECT package, cve_id, fixed_version, severity, score, vector, note, stream FROM cve_distro_fixes WHERE feed_id = ? AND package IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')');
        $stmt->execute(array_merge([$feedId], array_map('strval', $chunk)));
        foreach ($stmt as $fix) {
            $package = (string) $fix['package'];
            [$current, $binaries] = $have[$package] ?? [null, []];
            // Pakiet przebudowany przez CentOS ("….el7.centos.2") ma inną numerację wydania niż RHEL - porównujemy po jej wyrównaniu.
            [$effective, $sure] = $rhel && $current !== null ? cve_rpm_centos_align($current, (string) $fix['fixed_version']) : [$current, true];
            // Host z dystrybucji przebudowanej (Rocky, CentOS): numery budowania modułów różnią się od RHEL i nie biorą udziału w porównaniu.
            $target = (string) $fix['fixed_version'];
            if ($rebuild && $current !== null && str_contains($target, '.module')) {
                [$effective, $target] = [cve_rpm_module_base((string) $effective), cve_rpm_module_base($target)];
            }
            if ($current === null || $compare($effective, $target) >= 0) {
                continue;
            }
            if ($rhel) {
                // Nagłówki i narzędzia budowane razem z jądrem nie świadczą o podatności systemu (kontener nie ma własnego jądra).
                if (cve_rhel_kernel_extra($package)) {
                    continue;
                }
                // Jądro RHEL ma przez całe wydanie tę samą wersję bazową (el7: 3.10.0). Biuletyn z inną wersją dotyczy
                // osobnego jądra dla innych architektur (kernel-alt 4.x dla ARM / POWER), nie tego hosta.
                if (cve_distro_is_kernel($package) && cve_rpm_split((string) $effective)[1] !== cve_rpm_split((string) $fix['fixed_version'])[1]) {
                    continue;
                }
                // Poprawka dla strumienia modułu obowiązuje tylko pakiet z tego strumienia, a poprawka zwykłego pakietu - tylko pakiet spoza modułów.
                $stream = (string) ($fix['stream'] ?? '');
                $module = $modules[$package] ?? null;
                // Biuletyn może wymienić kilka strumieni ("a:1|b:1"); "*" = nie podaje żadnego i wystarczy, że pakiet hosta pochodzi z modułu.
                if ($stream === '') {
                    $applies = (string) $module === '';
                } elseif ($stream === '*') {
                    $applies = (string) $module !== '';
                } else {
                    $applies = false;
                    foreach (explode('|', $stream) as $one) {
                        $applies = $applies || str_starts_with((string) $module, $one . ':');
                    }
                }
                if (!$applies) {
                    continue;
                }
            }
            $id = (string) $fix['cve_id'];
            $hits[$id] ??= ['cve_id' => $id, 'packages' => [], 'severity' => null, 'score' => null, 'vector' => null, 'note' => null];
            if (!isset($found[$id][$package]) || $compare((string) $fix['fixed_version'], $found[$id][$package][0]) > 0) {
                $found[$id][$package] = [(string) $fix['fixed_version'], (string) ($fix['note'] ?? ''), $sure];
            }
            if (($rank[$fix['severity']] ?? 0) > ($rank[$hits[$id]['severity']] ?? 0)) {
                $hits[$id]['severity'] = $fix['severity'];
            }
            if ($fix['score'] !== null && (float) $fix['score'] > (float) $hits[$id]['score']) {
                $hits[$id]['score'] = (float) $fix['score'];
                $hits[$id]['vector'] = $fix['vector'];
            }
        }
    }
    foreach ($found as $id => $byPackage) {
        ksort($byPackage);
        // Trafienie oparte wyłącznie na pakietach o niepewnym porównaniu wymaga sprawdzenia przez człowieka.
        if ($rhel && !in_array(true, array_column($byPackage, 2), true)) {
            $hits[$id]['rebuilt'] = true;
        }
        foreach ($byPackage as $package => [$fixed, $note]) {
            if (count($hits[$id]['packages']) < 8) {
                $hits[$id]['packages'][] = [(string) $package, $have[$package][0], $fixed, $distro === 'debian' ? $have[$package][1] : []];
            }
            if ($rhel) {
                // Uwaga w bazie: numer biuletynu, z dopiskiem " ELS", gdy poprawka wyszła już tylko w płatnym wsparciu.
                $els = str_ends_with($note, ' ELS');
                $hits[$id]['advisory'] ??= $els ? substr($note, 0, -4) : $note;
                $hits[$id]['els'] = ($hits[$id]['els'] ?? false) || $els;
            } elseif ($note !== '') {
                $hits[$id]['note'] ??= $note;
            }
        }
    }
    ksort($hits);
    return ['hits' => array_values($hits), 'packages' => count($have), 'with_source' => $withSource];
}

/** Bazy z pakietami RPM i biuletynami w układzie Red Hata: RHEL (także dla CentOS i Rocky Linux) oraz AlmaLinux. */
function cve_distro_is_rpm(string $distro): bool
{
    return in_array($distro, ['rhel', 'alma'], true);
}

/** Jądro systemu: pakiet źródłowy "linux" (Debian) albo pakiety "kernel…" (RHEL / CentOS). */
function cve_distro_is_kernel(string $package): bool
{
    return $package === 'linux' || $package === 'kernel' || str_starts_with($package, 'kernel-');
}

/** RHEL: pakiety budowane razem z jądrem, które same go nie zawierają (nagłówki, narzędzia, dokumentacja). */
function cve_rhel_kernel_extra(string $package): bool
{
    return (bool) preg_match('/^(kernel-(headers|devel|doc|tools|tools-libs|tools-libs-devel|abi-whitelists|abi-stablelists|cross-headers|debug-devel|rt-devel|rt-debug-devel|zfcpdump-devel)|perf|python-perf|python3-perf|bpftool|libperf|rtla|rv)$/', $package);
}

/**
 * Trafienia hosta z pamięci podręcznej; liczone od nowa, gdy host został ponownie zeskanowany albo baza się odświeżyła.
 * null = baza wydania jeszcze nie pobrana; ['hits' => null] = host nie ma listy pakietów.
 */
function cve_distro_host(string $type, array $row, array $feed): ?array
{
    if ($feed['synced_at'] === null || $feed['status'] === 'empty') {
        return null;
    }
    $pdo = db();
    $id = (int) $row['id'];
    $stmt = $pdo->prepare('SELECT feed_id, evaluated_at, packages, with_source, hits FROM cve_host_cache WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    $cache = $stmt->fetch();
    $scanned = (string) ($row['last_agent_scan_at'] ?? '');
    if ($cache && (int) $cache['feed_id'] === (int) $feed['id'] && $cache['evaluated_at'] >= $feed['synced_at'] && ($scanned === '' || $cache['evaluated_at'] >= $scanned)) {
        return ['hits' => (int) $cache['packages'] > 0 ? (json_decode((string) $cache['hits'], true) ?: []) : null, 'packages' => (int) $cache['packages'], 'with_source' => (bool) $cache['with_source']];
    }
    $load = $pdo->prepare("SELECT installed_packages FROM {$type} WHERE id = ?");
    $load->execute([$id]);
    preg_match('/^distro:([a-z]+):/', (string) $feed['cpe'], $m);
    $result = cve_distro_evaluate($pdo, (int) $feed['id'], $m[1] ?? 'debian', (string) $load->fetchColumn(), !empty(cve_distro_of($row)['rebuild']));
    $pdo->prepare('REPLACE INTO cve_host_cache (entity_type, entity_id, feed_id, evaluated_at, packages, with_source, hits) VALUES (?, ?, ?, NOW(), ?, ?, ?)')
        ->execute([$type, $id, (int) $feed['id'], $result['packages'], $result['with_source'] ? 1 : 0, json_encode($result['hits'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
    if ($result['packages'] === 0) {
        $result['hits'] = null;
    }
    return $result;
}

/** Ocena z NVD i lista KEV dla podanych CVE: [cve => ['severity', 'score', 'kev' => data|null]] (jedno zapytanie na paczkę, z pamięcią na czas żądania). */
function cve_distro_meta(array $ids): array
{
    static $memo = [];
    $missing = array_values(array_filter($ids, fn ($id) => !array_key_exists($id, $memo)));
    if ($missing) {
        $pdo = db();
        foreach ($missing as $id) {
            $memo[$id] = ['severity' => null, 'score' => null, 'kev' => null];
        }
        foreach (array_chunk($missing, 400) as $chunk) {
            $in = implode(',', array_map([$pdo, 'quote'], $chunk));
            foreach ($pdo->query("SELECT cve_id, severity, score, kev_added FROM cve_records WHERE cve_id IN ({$in})") as $record) {
                $memo[$record['cve_id']] = ['severity' => $record['severity'], 'score' => $record['score'], 'kev' => $record['kev_added']];
            }
            foreach ($pdo->query("SELECT cve_id, added FROM cve_kev WHERE cve_id IN ({$in})") as $kev) {
                $memo[$kev['cve_id']]['kev'] ??= (string) ($kev['added'] ?? '') !== '' ? $kev['added'] : '1970-01-01';
            }
        }
    }
    return array_intersect_key($memo, array_flip($ids));
}

/** Opisy podatności z baz dystrybucji (dla CVE, których nie ma w pobranych rekordach NVD): [cve => [opis, źródło: debian | redhat]]. */
function cve_distro_texts(array $ids): array
{
    $out = [];
    $pdo = db();
    foreach (array_chunk(array_values(array_unique($ids)), 400) as $chunk) {
        foreach ($pdo->query('SELECT cve_id, description, source FROM cve_distro_text WHERE cve_id IN (' . implode(',', array_map([$pdo, 'quote'], $chunk)) . ')') as $row) {
            $out[$row['cve_id']] = [(string) $row['description'], (string) $row['source']];
        }
    }
    return $out;
}

/** Wpisy KEV dla podanych CVE: [cve => ['added', 'name', 'action']]. */
function cve_kev_entries(array $ids): array
{
    $out = [];
    $pdo = db();
    foreach (array_chunk(array_values(array_unique($ids)), 400) as $chunk) {
        foreach ($pdo->query('SELECT * FROM cve_kev WHERE cve_id IN (' . implode(',', array_map([$pdo, 'quote'], $chunk)) . ')') as $row) {
            $out[$row['cve_id']] = $row;
        }
    }
    return $out;
}

/**
 * Składnik raportu "pakiety systemu" dla hosta z obsługiwaną dystrybucją.
 * Zwraca [składnik|null, pominięte]: składnik ma te same pola co składniki z NVD oraz 'distro', 'packages', 'incomplete'.
 */
function cve_distro_component(string $type, array $row, array $reviews): array
{
    if (!in_array($type, ['virtual_machines', 'physical_servers'], true)) {
        return [null, []];
    }
    $distro = cve_distro_of($row);
    if ($distro === null) {
        return [null, []];
    }
    $label = 'Pakiety systemu ' . $distro['label'];
    $feed = cve_feed_ensure($distro['feed'], 'Pakiety ' . ($distro['feed_label'] ?? $distro['label']));
    $component = ['label' => $label, 'product' => 'pakiety ' . $distro['label'], 'version' => '', 'cpes' => [], 'mode' => 'exact', 'kind' => 'packages',
        'distro' => $distro['distro'], 'rpm' => cve_distro_is_rpm($distro['distro']), 'centos' => !empty($distro['centos']), 'rebuild' => (string) ($distro['rebuild'] ?? ''), 'release' => $distro['release'], 'state' => 'checked', 'hits' => [], 'packages' => 0, 'incomplete' => false];
    if ($feed['status'] === 'empty') {
        return [null, [[$label, 'baza poprawek dystrybucji nie obejmuje tego wydania (zbyt stare albo jeszcze nieopublikowane)']]];
    }
    $result = cve_distro_host($type, $row, $feed);
    if ($result === null) {
        $component['state'] = 'pending';
        return [$component, []];
    }
    if ($result['hits'] === null) {
        return [null, [[$label, 'host nie przysłał listy pakietów – potrzebny skan agentem albo przez SSH']]];
    }
    $component['packages'] = $result['packages'];
    // Starszy agent: Debian bez pakietów źródłowych, RHEL 8+ bez informacji o modułach - wynik może być niepełny.
    $component['incomplete'] = !$result['with_source'] && ($distro['distro'] === 'debian' || (cve_distro_is_rpm($distro['distro']) && (int) $distro['release'] >= 8));
    $meta = cve_distro_meta(array_column($result['hits'], 'cve_id'));
    // Kolejność przy tej samej ważności: najpierw programy i biblioteki, potem jądro (potrafi mieć tysiące pozycji), od najnowszych.
    $order = function (array $hit): array {
        preg_match('/^CVE-(\d+)-(\d+)$/', (string) $hit['cve_id'], $m);
        return [cve_distro_is_kernel((string) ($hit['packages'][0][0] ?? '')) ? 1 : 0, -(int) ($m[1] ?? 0), -(int) ($m[2] ?? 0)];
    };
    usort($result['hits'], fn ($a, $b) => $order($a) <=> $order($b));
    // Poprawki z płatnego wsparcia można ukryć w ustawieniach; host, który już je dostaje (ma pakiety ESM), pokazuje je zawsze.
    $hidePaid = !cve_paid_fixes() && empty($row['_has_esm']);
    $component['paid_hidden'] = 0;
    foreach ($result['hits'] as $hit) {
        if ($hidePaid && cve_distro_paid_only($hit)) {
            $component['paid_hidden']++;
            continue;
        }
        $known = $meta[$hit['cve_id']] ?? ['severity' => null, 'score' => null, 'kev' => null];
        // Ocena z NVD (jeśli pobrana) ma pierwszeństwo przed oceną dystrybucji.
        $severity = $known['severity'] ?? $hit['severity'];
        $score = $known['score'] ?? $hit['score'];
        $kev = $known['kev'] !== null;
        $first = $hit['packages'][0];
        $els = !empty($hit['els']);
        $note = (string) ($hit['note'] ?? '');
        if ($els) {
            $note = !empty($distro['rebuild'])
                ? 'Red Hat naprawił tę podatność dopiero po zakończeniu wsparcia wydania, w płatnym dodatku ELS. ' . $distro['label'] . ' tej poprawki nie dostał – zwykła aktualizacja jej nie usunie; pozostaje migracja systemu albo płatne poprawki'
                : 'Poprawka jest dostępna tylko w płatnym dodatku Extended Life Cycle Support (ELS)';
        }
        $certainty = 'confirmed';
        if (!empty($hit['rebuilt'])) {
            $certainty = 'uncertain';
            $note = 'pakiet przebudowany przez CentOS ma inną numerację wydań niż RHEL, więc porównanie wersji jest przybliżone' . ($note !== '' ? '. ' . $note : '');
        }
        $component['hits'][] = [
            'cve_id' => $hit['cve_id'], 'certainty' => $certainty, 'note' => $note, 'level' => cve_hit_level($certainty, $severity, $kev),
            'advisory' => (string) ($hit['advisory'] ?? ''), 'els' => $els,
            'fix' => 'pakietu ' . $first[0] . ' do wersji ' . $first[2] . ' lub nowszej' . (count($hit['packages']) > 1 ? ' (i ' . (count($hit['packages']) - 1) . ' kolejnych)' : '')
                . ($els ? ' – poprawka tylko w płatnym wsparciu ELS' . (!empty($distro['rebuild']) ? ', niedostępna dla ' . $distro['label'] : '') : ''),
            'review' => $reviews[$hit['cve_id']] ?? null, 'severity' => $severity, 'score' => $score, 'kev' => $kev,
            'packages' => $hit['packages'], 'vector' => $hit['vector'], 'origin' => $distro['distro'],
        ];
    }
    return [$component, []];
}

/* ====================== Praca w tle ====================== */

/** Po pobraniu baz: przelicza hosty, żeby pierwsze otwarcie listy nie musiało tego robić. Zwraca liczbę hostów. */
function cve_distro_refresh_hosts(): int
{
    $count = 0;
    $feeds = cve_feeds(true);
    foreach (['virtual_machines', 'physical_servers'] as $type) {
        foreach (cve_entity_rows($type) as $row) {
            $distro = cve_distro_of($row);
            if ($distro !== null && isset($feeds[$distro['feed']]) && cve_distro_host($type, $row, $feeds[$distro['feed']]) !== null) {
                $count++;
            }
        }
    }
    return $count;
}

/**
 * Dociąga z NVD pełny rekord (opis, CVSS, odsyłacze) dla podatności znalezionych w pakietach hostów.
 * Działa tylko po włączeniu w ustawieniach: do NVD trafia wtedy numer CVE (bez nazw hostów, pakietów i wersji).
 * Jedno zapytanie na podatność, z limitem na przebieg - reszta przy następnych obiegach.
 */
function cve_distro_enrich(PDO $pdo, ?callable $log = null, ?int $limit = null): int
{
    if (!cve_nvd_details()) {
        return 0;
    }
    // Kolejność: najpierw programy i biblioteki, potem jądro (zaniedbane jądro to tysiące pozycji), w obu grupach od najnowszych.
    $ids = [];
    foreach ($pdo->query('SELECT hits FROM cve_host_cache') as $row) {
        foreach (json_decode((string) $row['hits'], true) ?: [] as $hit) {
            $kernel = cve_distro_is_kernel((string) ($hit['packages'][0][0] ?? '')) ? 1 : 0;
            $ids[(string) $hit['cve_id']] = min($ids[(string) $hit['cve_id']] ?? 1, $kernel);
        }
    }
    if (!$ids) {
        return 0;
    }
    uksort($ids, fn ($a, $b) => [$ids[$a], $b] <=> [$ids[$b], $a]);
    // Pomijamy rekordy już pobrane; te bez oceny (NVD jeszcze nie przeanalizowało) sprawdzamy ponownie po tygodniu.
    foreach (array_chunk(array_keys($ids), 400) as $chunk) {
        $in = implode(',', array_map([$pdo, 'quote'], $chunk));
        foreach ($pdo->query("SELECT cve_id FROM cve_records WHERE cve_id IN ({$in}) AND (severity IS NOT NULL OR fetched_at > NOW() - INTERVAL 7 DAY)") as $row) {
            unset($ids[$row['cve_id']]);
        }
    }
    $hasKey = cve_nvd_key() !== '';
    $todo = array_slice(array_keys($ids), 0, $limit ?? ($hasKey ? 300 : 60));
    $done = 0;
    foreach ($todo as $index => $cveId) {
        try {
            $page = cve_nvd_request(['cveId' => $cveId]);
            $cve = $page['vulnerabilities'][0]['cve'] ?? null;
            if (is_array($cve) && ($cve['id'] ?? '') === $cveId) {
                cve_save_record($pdo, $cve);
            } else {
                // NVD nie zna tego numeru (zastrzeżony albo odrzucony): zapamiętujemy, żeby nie pytać przy każdym obiegu.
                $pdo->prepare("INSERT INTO cve_records (cve_id, vuln_status, fetched_at) VALUES (?, 'brak w NVD', NOW()) ON DUPLICATE KEY UPDATE fetched_at = NOW()")->execute([$cveId]);
            }
            $done++;
        } catch (Throwable $e) {
            if ($log) {
                $log('  szczegóły z NVD: BŁĄD ' . $e->getMessage());
            }
            break;
        }
        if ($index < count($todo) - 1) {
            sleep($hasKey ? 1 : 7);
        }
    }
    if ($log && $todo) {
        $log(sprintf('  szczegóły z NVD: pobrano %d z %d brakujących', $done, count($ids)));
    }
    return $done;
}
