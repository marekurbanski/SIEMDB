<?php

/**
 * Rozpoznanie urządzenia po tym, co samo podaje na portach WWW: certyfikat TLS (443 / 8443) i nagłówki HTTP (80 / 8080).
 * Wykonuje to portal albo sonda / agent relay razem ze sprawdzaniem portów w skanie otoczenia (discovery_probe_ports).
 * Wynik trafia do banera portu jako krótki tekst „TLS: CN=…; O=…” albo „HTTP: Server=…; title=…”, a rozpoznanie
 * (producent, system, rodzaj, nazwa hosta z CN) składa z niego discovery_guess() na portalu.
 */

const FINGERPRINT_TLS_PORTS = [443, 8443];
const FINGERPRINT_HTTP_PORTS = [80, 8080];
const FINGERPRINT_BUDGET_SECONDS = 25;

/** Certyfikat TLS z portu (bez sprawdzania zaufania - tylko odczyt pól). '' gdy brak TLS albo nie da się odczytać. */
function fingerprint_tls(string $ip, int $port, float $timeout = 3.0): string
{
    if (!function_exists('openssl_x509_parse')) {
        return '';
    }
    $context = stream_context_create(['ssl' => [
        'capture_peer_cert' => true, 'verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true,
        'SNI_enabled' => false, 'security_level' => 0, 'ciphers' => 'DEFAULT:@SECLEVEL=0',
    ]]);
    $sock = @stream_socket_client("ssl://{$ip}:{$port}", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
    if (!$sock) {
        return '';
    }
    $params = stream_context_get_params($sock);
    fclose($sock);
    $cert = $params['options']['ssl']['peer_certificate'] ?? null;
    return $cert ? fingerprint_tls_text($cert) : '';
}

/** Tekst „TLS: CN=…; O=…; OU=…; issuer=…” z certyfikatu (zasób OpenSSL albo PEM, np. odczytany na urządzeniu). */
function fingerprint_tls_text(mixed $cert): string
{
    if (!function_exists('openssl_x509_parse')) {
        return '';
    }
    $info = @openssl_x509_parse($cert);
    if (!is_array($info)) {
        return '';
    }
    $field = function (array $dn, string $key): string {
        $value = $dn[$key] ?? '';
        $value = is_array($value) ? implode(' / ', $value) : (string) $value;
        return trim((string) preg_replace('/[^\P{C}]+|[;|]/u', ' ', $value));
    };
    $parts = [];
    foreach (['CN', 'O', 'OU'] as $key) {
        $value = $field((array) ($info['subject'] ?? []), $key);
        if ($value !== '') {
            $parts[] = $key . '=' . mb_substr($value, 0, 70);
        }
    }
    $issuer = $field((array) ($info['issuer'] ?? []), 'O') ?: $field((array) ($info['issuer'] ?? []), 'CN');
    if ($issuer !== '' && !in_array('O=' . mb_substr($issuer, 0, 70), $parts, true)) {
        $parts[] = 'issuer=' . mb_substr($issuer, 0, 60);
    }
    return $parts ? mb_substr('TLS: ' . implode('; ', $parts), 0, 250) : '';
}

/** Nagłówek Server, nazwa z WWW-Authenticate i tytuł strony głównej. '' gdy nic nie odpowiada. */
function fingerprint_http(string $ip, int $port, bool $tls = false, float $timeout = 3.0): string
{
    $context = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true, 'SNI_enabled' => false, 'security_level' => 0, 'ciphers' => 'DEFAULT:@SECLEVEL=0']]);
    $sock = @stream_socket_client(($tls ? 'ssl' : 'tcp') . "://{$ip}:{$port}", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
    if (!$sock) {
        return '';
    }
    stream_set_timeout($sock, (int) ceil($timeout));
    @fwrite($sock, "GET / HTTP/1.0\r\nHost: {$ip}\r\nUser-Agent: SIEMDB\r\nAccept: text/html\r\nConnection: close\r\n\r\n");
    $raw = '';
    $deadline = microtime(true) + $timeout;
    while (!feof($sock) && strlen($raw) < 32768 && microtime(true) < $deadline) {
        $chunk = @fread($sock, 8192);
        if ($chunk === false || ($chunk === '' && stream_get_meta_data($sock)['timed_out'])) {
            break;
        }
        $raw .= $chunk;
    }
    fclose($sock);
    return fingerprint_http_text($raw, $tls);
}

/** Tekst „HTTP(S): Server=…; realm=…; title=…; page=…” z surowej odpowiedzi HTTP (nagłówki + początek strony). */
function fingerprint_http_text(string $raw, bool $tls = false): string
{
    $raw = str_replace("\r\n", "\n", $raw);
    // curl po przekierowaniu albo „100 Continue” zwraca kilka bloków nagłówków - liczy się ostatni.
    while (preg_match('/^HTTP\/[\d.]+ (?:1\d\d|30[12378])\b[^\n]*\n.*?\n\n(?=HTTP\/)/s', $raw, $m)) {
        $raw = substr($raw, strlen($m[0]));
    }
    if (!str_starts_with($raw, 'HTTP/')) {
        return '';
    }
    [$head, $body] = array_pad(explode("\n\n", $raw, 2), 2, '');
    $header = fn (string $name): string => preg_match('/^' . preg_quote($name, '/') . ':\s*(.+)$/mi', $head, $m) ? trim($m[1]) : '';
    $parts = [];
    if (($server = $header('Server')) !== '') {
        $parts[] = 'Server=' . $server;
    }
    if (preg_match('/realm="([^"]+)"/i', $header('WWW-Authenticate'), $m)) {
        $parts[] = 'realm=' . $m[1];
    }
    if (preg_match('/<title[^>]*>(.*?)<\/title>/is', $body, $m)) {
        $title = trim((string) preg_replace('/\s+/', ' ', html_entity_decode(strip_tags($m[1]), ENT_QUOTES | ENT_HTML5, 'UTF-8')));
        if (!mb_check_encoding($title, 'UTF-8')) {
            $title = mb_convert_encoding($title, 'UTF-8', 'ISO-8859-1');
        }
        if ($title !== '') {
            $parts[] = 'title=' . $title;
        }
    }
    // Nazwa produktu bywa tylko w treści strony logowania (skrypty, znaczniki).
    foreach (['FortiGate' => '/fortinet|ftnt-|fortigate/i', 'MikroTik' => '/RouterOS|mikrotik|webfig/i', 'VMware ESXi' => '/esxUiApp|VMware ESXi/i', 'Proxmox VE' => '/pve-manager|Proxmox Virtual Environment/i',
        'Palo Alto' => '/PAN_FORM|Palo Alto Networks|GlobalProtect/i', 'Aruba' => '/ArubaOS|Aruba Networks|arubanetworks/i', 'Huawei' => '/Huawei|HUAWEI/', 'Juniper' => '/Juniper|J-Web|jweb/i',
        'Cisco' => '/Cisco Systems|cisco\.com/i', 'TP-Link' => '/TP-LINK|tplink|tp-link/i', 'Digi' => '/Digi International|digi\.com/i', 'Ubiquiti' => '/UniFi|ubnt|airOS/i'] as $label => $pattern) {
        if (preg_match($pattern, substr($body, 0, 20000))) {
            $parts[] = 'page=' . $label;
            break;
        }
    }
    $text = implode('; ', array_map(fn ($p) => mb_substr(str_replace(['|', ';'], ' ', $p), 0, 80), $parts));
    return $text !== '' ? mb_substr('HTTP' . ($tls ? 'S' : '') . ': ' . $text, 0, 250) : '';
}

/**
 * Uzupełnia wynik discovery_probe_ports o baner z certyfikatu i strony WWW. Najpierw 443 / 8443 (certyfikat, a gdy nic
 * nie mówi - strona po HTTPS), potem 80 / 8080. Łączny limit czasu, żeby skan otoczenia się nie wydłużał.
 */
function fingerprint_ports(array $open): array
{
    $deadline = microtime(true) + FINGERPRINT_BUDGET_SECONDS;
    foreach ($open as $ip => $ports) {
        foreach (FINGERPRINT_TLS_PORTS as $port) {
            if (microtime(true) > $deadline) {
                return $open;
            }
            if (array_key_exists($port, $ports) && (string) $ports[$port] === '') {
                $banner = fingerprint_tls((string) $ip, $port);
                if ($banner === '' || !fingerprint_identify($banner)) {
                    $http = fingerprint_http((string) $ip, $port, true);
                    $banner = $banner === '' ? $http : ($http === '' ? $banner : mb_substr($banner . ' | ' . substr($http, 7), 0, 250));
                }
                $open[$ip][$port] = $banner;
            }
        }
        foreach (FINGERPRINT_HTTP_PORTS as $port) {
            if (microtime(true) > $deadline) {
                return $open;
            }
            if (array_key_exists($port, $ports) && (string) $ports[$port] === '') {
                $open[$ip][$port] = fingerprint_http((string) $ip, $port);
            }
        }
    }
    return $open;
}

/**
 * Producent, system i rodzaj z tekstu certyfikatu / strony WWW: ['vendor' => …, 'os' => …, 'kind' => …, 'why' => …] albo null.
 * Najpierw prefiksy nazw w CN (numer seryjny urządzenia: FGT…, FAZ…), potem organizacja z certyfikatu, potem treść strony.
 */
function fingerprint_identify(string $text): ?array
{
    if (!preg_match('/^HTTPS?: |^TLS: /', $text) && !str_contains($text, 'TLS: ') && !str_contains($text, 'HTTP')) {
        return null;
    }
    $cn = preg_match('/\bCN=([^;|]+)/', $text, $m) ? trim($m[1]) : '';
    $org = preg_match('/\bO=([^;|]+)/', $text, $m) ? trim($m[1]) : '';
    $unit = preg_match('/\bOU=([^;|]+)/', $text, $m) ? trim($m[1]) : '';
    // Numery seryjne / nazwy domyślne w CN - najpewniejsze, bo mówią też, który to produkt.
    $cnRules = [
        '/^FGT|^FG\d|^FWF|^FortiGate/i' => ['Fortinet', 'Fortinet FortiOS', 'firewall', 'FortiGate'],
        '/^FAZ|^FortiAnalyzer/i' => ['Fortinet', 'FortiAnalyzer', 'other', 'FortiAnalyzer'],
        '/^FMG|^FortiManager/i' => ['Fortinet', 'FortiManager', 'other', 'FortiManager'],
        '/^FAP|^FP\d{3}|^FortiAP/i' => ['Fortinet', 'Fortinet FortiAP', 'access_point', 'FortiAP'],
        '/^S\d{3}[A-Z]|^FS\d|^FortiSwitch/i' => ['Fortinet', 'Fortinet FortiSwitch', 'switch', 'FortiSwitch'],
        '/^FAC|^FortiAuthenticator/i' => ['Fortinet', 'FortiAuthenticator', 'other', 'FortiAuthenticator'],
        '/^FWB|^FortiWeb/i' => ['Fortinet', 'FortiWeb', 'firewall', 'FortiWeb'],
        '/^PA-\d|^PA-VM/i' => ['Palo Alto Networks', 'Palo Alto PAN-OS', 'firewall', 'Palo Alto'],
    ];
    if ($cn !== '' && ($org === '' || stripos($org, 'forti') !== false || stripos($org, 'palo alto') !== false)) {
        foreach ($cnRules as $pattern => [$vendor, $os, $kind, $product]) {
            if (preg_match($pattern, $cn) && ($product !== 'FortiSwitch' || stripos($org, 'forti') !== false)) {
                return ['vendor' => $vendor, 'os' => $os, 'kind' => $kind, 'why' => 'certyfikat TLS: CN=' . $cn . ' (' . $product . ')'];
            }
        }
    }
    // Organizacja i jednostka z certyfikatu, nagłówek Server, tytuł strony.
    $haystack = $org . ' | ' . $unit . ' | ' . $cn . ' | ' . $text;
    $rules = [
        ['/Forti(?:Gate|OS)/i', 'Fortinet', 'Fortinet FortiOS', 'firewall'], ['/FortiAnalyzer/i', 'Fortinet', 'FortiAnalyzer', 'other'], ['/FortiManager/i', 'Fortinet', 'FortiManager', 'other'],
        ['/Fortinet/i', 'Fortinet', 'Fortinet', 'firewall'],
        ['/MikroTik|RouterOS|webfig/i', 'MikroTik', 'MikroTik RouterOS', 'router'],
        ['/Cisco Meraki|Meraki/i', 'Cisco Meraki', 'Cisco Meraki', 'access_point'],
        ['/Cisco.*(?:ASA|Adaptive Security)|ASDM/i', 'Cisco', 'Cisco ASA', 'firewall'], ['/cisco-IOS|Cisco IOS|IOS-Self-Signed/i', 'Cisco', 'Cisco IOS', 'switch'], ['/Cisco/i', 'Cisco', 'Cisco', 'switch'],
        ['/Aruba|ArubaOS|arubanetworks|Instant On/i', 'HPE / Aruba', 'Aruba', 'access_point'], ['/ProCurve|Hewlett[- ]Packard.*Switch|HPE OfficeConnect/i', 'HPE / Aruba', 'HPE / Aruba', 'switch'],
        ['/Huawei/i', 'Huawei', 'Huawei VRP', 'router'],
        ['/Digi International|Digi TransPort|DAL OS|\bDigi\b/i', 'Digi', 'Digi', 'router'],
        ['/Palo Alto|PAN-OS|GlobalProtect/i', 'Palo Alto Networks', 'Palo Alto PAN-OS', 'firewall'],
        ['/TP-?LINK|Omada/i', 'TP-Link', 'TP-Link', 'router'],
        ['/VMware.*ESX|esxUiApp|VMware ESXi/i', 'VMware', 'VMware ESXi', 'hypervisor'], ['/vCenter|vSphere/i', 'VMware', 'VMware vCenter Server', 'vm'], ['/VMware/i', 'VMware', 'VMware', 'hypervisor'],
        ['/Proxmox Backup/i', 'Proxmox', 'Proxmox Backup Server', 'linux'], ['/Proxmox|pve-manager|\bPVE\b/i', 'Proxmox', 'Proxmox VE', 'hypervisor'],
        ['/Juniper|JUNOS|J-Web/i', 'Juniper Networks', 'Juniper Junos', 'router'],
        ['/Ubiquiti|UniFi|airOS|\bubnt\b/i', 'Ubiquiti', 'Ubiquiti', 'access_point'],
        ['/Sophos/i', 'Sophos', 'Sophos', 'firewall'], ['/SonicWall|SonicOS/i', 'SonicWall', 'SonicOS', 'firewall'], ['/WatchGuard/i', 'WatchGuard', 'WatchGuard Fireware', 'firewall'],
        ['/Check Point|Gaia/i', 'Check Point', 'Check Point Gaia', 'firewall'], ['/pfSense/i', 'Netgate', 'pfSense', 'firewall'], ['/OPNsense/i', 'Deciso', 'OPNsense', 'firewall'],
        ['/Zyxel/i', 'Zyxel', 'Zyxel', 'router'], ['/Teltonika|RutOS/i', 'Teltonika', 'Teltonika RutOS', 'router'], ['/Synology|DiskStation/i', 'Synology', 'Synology DSM', 'nas'], ['/QNAP/i', 'QNAP', 'QNAP QTS', 'nas'],
        ['/iDRAC/i', 'Dell', 'Dell iDRAC (kontroler zarządzania)', 'other'], ['/Integrated Lights-Out|\biLO\b/i', 'HPE', 'HPE iLO (kontroler zarządzania)', 'other'],
        ['/Hikvision/i', 'Hikvision', '', 'camera'], ['/Dahua/i', 'Dahua', '', 'camera'],
    ];
    foreach ($rules as [$pattern, $vendor, $os, $kind]) {
        if (preg_match($pattern, $haystack)) {
            // Skąd wniosek: część z certyfikatu (przed „|”) albo odpowiedź strony WWW.
            [$tlsPart, $httpPart] = str_starts_with($text, 'TLS: ') ? array_pad(explode(' | ', $text, 2), 2, '') : ['', $text];
            $short = fn (string $t): string => mb_substr(str_replace('; ', ' / ', $t), 0, 90);    // bez „; ” - to separator uzasadnień
            $source = $tlsPart !== '' && preg_match($pattern, $tlsPart) ? 'certyfikat TLS (' . $short(substr($tlsPart, 5)) . ')' : 'strona WWW (' . $short((string) preg_replace('/^HTTPS?: /', '', $httpPart)) . ')';
            return ['vendor' => $vendor, 'os' => $os, 'kind' => $kind, 'why' => mb_substr($source, 0, 120)];
        }
    }
    return null;
}

/**
 * Nazwa hosta z CN certyfikatu: tylko gdy wygląda na nazwę urządzenia (nie adres IP, nie wildcard, nie nazwa domyślna).
 * Numer seryjny (np. FGT60F…) też się nadaje - to jedyna nazwa, jaką urządzenie podaje bez logowania.
 */
function fingerprint_hostname(string $text): string
{
    if (!preg_match('/\bTLS: CN=([^;|]+)/', $text, $m)) {
        return '';
    }
    $cn = trim($m[1]);
    if ($cn === '' || mb_strlen($cn) > 63 || filter_var($cn, FILTER_VALIDATE_IP) || str_contains($cn, '*') || str_contains($cn, ' ') || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]*$/', $cn)) {
        return '';
    }
    if (preg_match('/self-?signed|certificate|default|^IOS-|^PA-VM$|(^|\.)(tplinkwifi|tplinklogin|routerlogin|tplinkmodem|tendawifi|miwifi)\.(net|com)$/i', $cn) || preg_match('/^(localhost|localhost\.localdomain|default|router|gateway|device|server|fortigate|fortinet|mikrotik|cisco|ubnt|unifi|webadmin|admin|www|ssl|self-signed|selfsigned|esxi?|pve|proxmox|vmware|tp-link|tplink|huawei|juniper|aruba|digi|paloalto)$/i', $cn)) {
        return '';
    }
    return $cn;
}
