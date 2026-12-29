<?php

/**
 * Logowania samego SIEMDB na urządzenia (skany portalu, agenci relay, skrypty RCE). Udane logowanie z zaufanego adresu
 * użytkownikiem, którego portal używa do tego urządzenia, nie jest incydentem, a AI wie, że to zwykły skan.
 * Adresy: wpisane w ustawieniach SIEM oraz poznane same (udane logowanie użytkownikiem skanu chwilę po skanie portalu).
 * Nieudane logowania i logowania innymi użytkownikami zgłaszane są dalej - to może być już ktoś obcy.
 */

// Logowanie skanu wypada w trakcie skanu: do 5 minut przed jego końcem (last_scan_at), z minutą zapasu na zegary.
const SIEM_SCANNER_BEFORE_SCAN = 300;
const SIEM_SCANNER_AFTER_SCAN = 60;

/** Zaufane adresy: [ip lub sieć CIDR => opis]. */
function siem_scanner_ips(): array
{
    $out = [];
    foreach (preg_split('/\R/', (string) setting_get('siem_scanner_ips', '')) as $line) {
        $parts = preg_split('/\s+/', trim($line), 2);
        if (($parts[0] ?? '') !== '' && siem_scanner_valid((string) $parts[0])) {
            $out[$parts[0]] = trim((string) ($parts[1] ?? '')) ?: t('wpisany ręcznie');
        }
    }
    foreach (siem_scanner_learned() as $ip => $info) {
        $out[$ip] ??= t('poznany sam: logowanie {user} na {host}, ostatnio {time}', ['user' => $info['user'], 'host' => $info['host'], 'time' => $info['at']]);
    }
    return $out;
}

function siem_scanner_valid(string $entry): bool
{
    [$ip, $bits] = explode('/', $entry, 2) + [1 => null];
    return filter_var($ip, FILTER_VALIDATE_IP) && ($bits === null || (ctype_digit($bits) && (int) $bits <= (str_contains($ip, ':') ? 128 : 32)));
}

/** Adresy poznane same: [ip => [user, host, at]]. */
function siem_scanner_learned(): array
{
    $data = json_decode((string) setting_get('siem_scanner_learned', ''), true);
    return is_array($data) ? $data : [];
}

function siem_scanner_ip_trusted(string $ip): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }
    foreach (array_keys(siem_scanner_ips()) as $entry) {
        if ($entry === $ip || (str_contains((string) $entry, '/') && !str_contains($ip, ':') && siem_scanner_in_net($ip, (string) $entry))) {
            return true;
        }
    }
    return false;
}

function siem_scanner_in_net(string $ip, string $cidr): bool
{
    [$net, $bits] = explode('/', $cidr) + [1 => '32'];
    if (!filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return false;
    }
    $mask = (int) $bits === 0 ? 0 : (~0 << (32 - (int) $bits)) & 0xFFFFFFFF;
    return (ip2long($ip) & $mask) === (ip2long($net) & $mask);
}

/** Użytkownicy, którymi portal i agenci logują się na urządzenie o tym adresie: [nazwa => czy skan portalu trwał w chwili $at]. */
function siem_scanner_users(string $deviceIp, ?string $entityType = null, ?int $entityId = null, ?int $at = null): array
{
    $pdo = db();
    $users = [];
    $stmt = $pdo->prepare('SELECT username, last_scan_at FROM scan_targets WHERE enabled = 1 AND username <> "" AND (host = ? OR (linked_type = ? AND linked_id = ?))');
    $stmt->execute([$deviceIp, (string) $entityType, (int) $entityId]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $end = $row['last_scan_at'] ? (int) strtotime((string) $row['last_scan_at']) : 0;
        $recent = $at !== null && $end > 0 && $at >= $end - SIEM_SCANNER_BEFORE_SCAN && $at <= $end + SIEM_SCANNER_AFTER_SCAN;
        $users[(string) $row['username']] = ($users[(string) $row['username']] ?? false) || $recent;
    }
    if ($deviceIp !== '') {
        $stmt = $pdo->prepare('SELECT DISTINCT username FROM relay_credentials WHERE ip = ? AND username <> ""');
        $stmt->execute([$deviceIp]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $user) {
            $users[(string) $user] ??= false;
        }
    }
    return $users;
}

/** Udane logowanie z dokumentu SIEM: [user, ip] albo null. */
function siem_scanner_login_of(array $doc): ?array
{
    if (($doc['event_name'] ?? '') === 'ssh_login') {
        return !empty($doc['user']['name']) && !empty($doc['source']['ip']) ? [(string) $doc['user']['name'], (string) $doc['source']['ip']] : null;
    }
    // Treść linii tylko z pełnym sprawdzeniem budowy: „Accepted … from …” wpisane przez atakującego jako nazwa użytkownika to nie logowanie.
    $ssh = siem_ssh_line((string) ($doc['message'] ?? ''));
    if ($ssh && $ssh['kind'] === 'ok') {
        return [$ssh['user'], $ssh['ip']];
    }
    return null;
}

/**
 * Czy to logowanie samego portalu albo agenta. Przy okazji uczy się adresu: udane logowanie użytkownikiem skanu
 * w trakcie skanu portalu na to urządzenie wskazuje adres, spod którego portal wychodzi.
 */
function siem_scanner_login(array $doc, string $deviceIp, ?string $entityType = null, ?int $entityId = null): bool
{
    $login = siem_scanner_login_of($doc);
    if (!$login) {
        return false;
    }
    [$user, $ip] = $login;
    $at = isset($doc['@timestamp']) ? (strtotime((string) $doc['@timestamp']) ?: null) : null;
    $users = siem_scanner_users($deviceIp, $entityType, $entityId, $at);
    if (!array_key_exists($user, $users)) {
        return false;
    }
    if (siem_scanner_ip_trusted($ip)) {
        return true;
    }
    if ($users[$user] && filter_var($ip, FILTER_VALIDATE_IP)) {
        $learned = siem_scanner_learned();
        $learned[$ip] = ['user' => mb_substr($user, 0, 60), 'host' => mb_substr($deviceIp, 0, 60), 'at' => date('Y-m-d H:i')];
        setting_set('siem_scanner_learned', json_encode(array_slice($learned, -50, null, true), JSON_UNESCAPED_UNICODE));
        return true;
    }
    return false;
}

/** Opis dla AI: adresy i użytkownicy, którymi SIEMDB sam loguje się na urządzenia. */
function siem_scanners_ai_text(): string
{
    $ips = siem_scanner_ips();
    // Dwa zapytania zamiast UNION: tabele mają różne porównania napisów.
    $users = array_values(array_unique(array_merge(
        db()->query('SELECT DISTINCT username FROM scan_targets WHERE enabled = 1 AND username <> ""')->fetchAll(PDO::FETCH_COLUMN),
        db()->query('SELECT DISTINCT username FROM relay_credentials WHERE username <> ""')->fetchAll(PDO::FETCH_COLUMN))));
    if (!$ips && !$users) {
        return '';
    }
    $lines = ['## SIEMDB itself logging in to devices (scans, relay agents, RCE scripts)',
        'Successful logins (for example "Accepted password for <user> from <ip>") from these addresses with these user names are the portal\'s own scheduled scans: expected, frequent and not a threat. Do not report them as findings. Failed logins from these addresses, logins with other user names, or logins at unusual targets are still worth attention.'];
    foreach ($ips as $ip => $label) {
        $lines[] = '- address ' . $ip . ' (' . $label . ')';
    }
    if ($users) {
        $lines[] = '- scan user names: ' . implode(', ', array_slice(array_map('strval', $users), 0, 30));
    }
    return implode("\n", $lines);
}

/* ====================== Własne programy skanujące ====================== */

// Wpis auditd i zapamiętane uruchomienie pochodzą z tego samego zegara (ten sam host), zapas jest na dłuższe uruchamianie.
const SIEM_OWN_EXEC_WINDOW = 120;

/**
 * Zapamiętuje program skanujący uruchomiony przez sam portal (nmap przy skanie sieci, skanie głębokim i sprawdzaniu
 * dostępności). Gdy host portalu ma auditd, każde takie uruchomienie wraca w logach i gotowa reguła zgłasza je jako
 * „HackTool Execution” - po tym wpisie rozpoznajemy, że to własny skan. Liczy się dokładnie ten sam wiersz poleceń
 * w tej samej chwili; każde inne uruchomienie takiego programu zgłaszane jest dalej.
 */
function siem_own_exec_note(array $argv): void
{
    if (!function_exists('db') || !function_exists('siem_mask')) {
        return;     // skrypty uruchamiane poza portalem (agent relay) nie mają bazy
    }
    try {
        $pdo = db();
        $pdo->prepare('INSERT INTO siem_own_exec (cmd_hash, started_at) VALUES (?, ?)')->execute([siem_own_exec_hash(implode(' ', array_map('strval', $argv))), time()]);
        if (random_int(1, 50) === 1) {
            $pdo->prepare('DELETE FROM siem_own_exec WHERE started_at < ?')->execute([time() - 3 * 86400]);
        }
    } catch (Throwable $e) {
        // Brak tabeli tuż przed migracją albo baza chwilowo niedostępna: skan ważniejszy niż ten wpis.
    }
}

function siem_own_exec_hash(string $commandLine): string
{
    return sha1(siem_mask(mb_substr(trim($commandLine), 0, 8000)));
}

/** Czy zdarzenie auditd to program, który portal sam uruchomił w tej chwili. */
function siem_own_exec(array $doc): bool
{
    $line = (string) ($doc['process']['command_line'] ?? '');
    $at = isset($doc['@timestamp']) ? (int) strtotime((string) $doc['@timestamp']) : 0;
    if ($line === '' || $at <= 0 || ($doc['event_tool'] ?? '') !== 'auditd') {
        return false;
    }
    try {
        $stmt = db()->prepare('SELECT 1 FROM siem_own_exec WHERE cmd_hash = ? AND started_at BETWEEN ? AND ? LIMIT 1');
        $stmt->execute([siem_own_exec_hash($line), $at - SIEM_OWN_EXEC_WINDOW, $at + SIEM_OWN_EXEC_WINDOW]);
        return (bool) $stmt->fetchColumn();
    } catch (Throwable $e) {
        return false;
    }
}

/**
 * Drobny alarm z polecenia, które wykonał sam skan SIEMDB (id, uname, chmod z Lynisa...). Znacznik dopisuje agent według numeru
 * sesji logowania, której atakujący z innego połączenia nie ma. Alarmy średnie i wyższe zostają także ze skanu: gdyby ktoś
 * podrzucił kod do plików startowych konta skanu, musi to być widać.
 */
function siem_own_noise(array $doc, string $level): bool
{
    return ($doc['siemdb_own'] ?? '') === 'yes' && $level === 'low';
}
