<?php

/**
 * Tunel SSH do agentów relay - strona portalu. Samo połączenie utrzymuje kontener sysmon_tunnel (term/sysmon_tunnel.py);
 * tu jest lista agentów, stan tuneli i wysyłka skryptów.
 *
 * Klucze: portal i serwer tunelu mają swoje w kontenerze sysmon_tunnel. Klucze agenta tworzy portal przy pobieraniu paczki
 * (relay_build.php) i zapisuje tylko części publiczne - dzięki temu obie strony od początku wiedzą, z kim rozmawiają.
 */

const RELAY_TUNNEL_PORT_BASE = 20001;      // port agenta wewnątrz kontenera tunelu (osobny dla każdego, nie jest wystawiony na zewnątrz)

function migrate_relay_tunnel(PDO $pdo): void
{
    $has = array_column($pdo->query('SHOW COLUMNS FROM relay_agents')->fetchAll(PDO::FETCH_ASSOC), 'Field');
    foreach ([
        'host_key' => 'VARCHAR(120) NULL',
        'client_key' => 'VARCHAR(120) NULL',
        'tunnel_port' => 'INT NULL',
        'queue_size' => 'INT NULL',
    ] as $column => $type) {
        if (!in_array($column, $has, true)) {
            $pdo->exec("ALTER TABLE relay_agents ADD COLUMN {$column} {$type}" . ($column === 'tunnel_port' ? ', ADD UNIQUE KEY uq_relay_tunnel_port (tunnel_port)' : ''));
        }
    }
}

/** Wywołanie usługi tunelu (to samo API i klucz co konsola). */
function relay_tunnel_call(string $method, string $path, ?array $body = null, int $waitSeconds = 0): array
{
    return term_call($method, $path, $body, $waitSeconds, (string) (getenv('SYSMON_TUNNEL_URL') ?: 'http://tunnel:7681'));
}

/** Czy agent jest zbudowany na tunelu SSH (starsze paczki nie mają kluczy SSH i trzeba je pobrać ponownie). */
function relay_agent_is_ssh(array $row): bool
{
    return !empty($row['host_key']) && !empty($row['tunnel_port']);
}

/** Wysyła usłudze tunelu pełną listę aktywnych agentów. Odcięte i usunięte tracą połączenie od razu. */
function relay_tunnel_push(): void
{
    $agents = [];
    foreach (db()->query('SELECT * FROM relay_agents WHERE active = 1 AND host_key IS NOT NULL AND tunnel_port IS NOT NULL')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $agent = ['id' => $row['agent_id'], 'mode' => $row['mode'], 'tunnel_port' => (int) $row['tunnel_port'], 'host_key' => $row['host_key'], 'client_key' => (string) $row['client_key']];
        if ($row['mode'] === 'listen') {
            $address = relay_parse_address((string) $row['address']);
            if ($address === null) {
                continue;
            }
            [$agent['host'], $agent['port']] = $address;
        }
        $agents[] = $agent;
    }
    relay_tunnel_call('PUT', '/agents', ['agents' => $agents], 10);
}

/** Jak wyżej, ale po zmianie w panelu: gdy kontener tunelu nie działa, zmiana wejdzie w najbliższej minucie. Zwraca ostrzeżenie albo ''. */
function relay_tunnel_push_soft(): string
{
    try {
        relay_tunnel_push();
        return '';
    } catch (RuntimeException $e) {
        return ' ' . t('Kontener tunelu nie odpowiada, więc zmiana zadziała dopiero, gdy wstanie') . ': ' . td($e->getMessage());
    }
}

/** „IP:port” albo „nazwa:port” → [host, port]; null przy złym zapisie. */
function relay_parse_address(string $address): ?array
{
    $address = trim($address);
    if (!preg_match('/^(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9.-]{1,253})):(\d{1,5})$/', $address, $m) || (int) $m[3] < 1 || (int) $m[3] > 65535) {
        return null;
    }
    return [$m[1] !== '' ? $m[1] : $m[2], (int) $m[3]];
}

/** Stan tuneli: [agent => ['connected', 'since', 'error']]. Gdy usługa nie działa - null. */
function relay_tunnel_status(): ?array
{
    static $status = false;
    if ($status === false) {
        try {
            $status = (array) (relay_tunnel_call('GET', '/agents')['agents'] ?? []);
        } catch (RuntimeException $e) {
            $status = null;
        }
    }
    return $status;
}

/** Wysyła agentowi skrypty tej wersji portalu. Agent uruchomi je, gdy skończy skany i zlecenia. */
function relay_tunnel_send_scripts(array $row): void
{
    $info = relay_package_info();
    $zip = relay_scripts_zip();
    $reply = relay_tunnel_call('POST', '/agents/' . rawurlencode((string) $row['agent_id']) . '/exec',
        ['command' => 'put ' . $info['build'] . ' ' . hash('sha256', $zip), 'stdin' => base64_encode($zip), 'timeout' => 180], 190);
    if ((int) ($reply['code'] ?? 1) !== 0) {
        throw new RuntimeException('agent nie przyjął skryptów: ' . (trim((string) ($reply['stderr'] ?? '')) ?: 'kod ' . (int) ($reply['code'] ?? 1)));
    }
}

/** Co minutę: odświeża listę tuneli i wysyła skrypty agentom, które mają inną wersję niż portal. Nieudane - ponawia. */
function relay_tunnel_cron(): array
{
    relay_tunnel_push();
    $status = (array) (relay_tunnel_call('GET', '/agents')['agents'] ?? []);
    $log = [];
    $save = db()->prepare('UPDATE relay_agents SET update_sent_at = IF(?, NOW(), update_sent_at), update_build = IF(?, ?, update_build), update_requested = IF(?, 0, update_requested), update_error = ? WHERE agent_id = ?');
    foreach (db()->query('SELECT * FROM relay_agents WHERE active = 1 AND host_key IS NOT NULL ORDER BY agent_id')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if (empty($status[$row['agent_id']]['connected']) || !relay_update_due($row)) {
            continue;
        }
        $info = relay_package_info();
        try {
            relay_tunnel_send_scripts($row);
            $save->execute([1, 1, $info['build'], 1, null, $row['agent_id']]);
            $text = 'wysłano skrypty w wersji ' . $info['version'] . ' (' . $info['build'] . ')';
            log_event('relay', 'version', 'Agent „' . $row['agent_id'] . '”: ' . $text);
        } catch (RuntimeException $e) {
            $text = 'nie wysłano skryptów ' . $info['build'] . ': ' . $e->getMessage();
            $save->execute([0, 0, null, 0, mb_substr($e->getMessage(), 0, 500), $row['agent_id']]);
            if ((string) $row['update_error'] !== mb_substr($e->getMessage(), 0, 500)) {
                log_event('relay', 'version', 'Agent „' . $row['agent_id'] . '”: ' . $text . '. Portal będzie ponawiał.', 'warning');
            }
        }
        $log[] = 'agent ' . $row['agent_id'] . ': ' . $text;
    }
    return $log;
}

/** Kolumna „Tunel” w tabeli agentów. */
function relay_tunnel_html(array $row): string
{
    if (!relay_agent_is_ssh($row)) {
        return '<span class="badge badge-warning">' . te('stary agent – pobierz nową paczkę') . '</span>';
    }
    if (empty($row['active'])) {
        return '<span class="badge badge-secondary">' . te('odcięty') . '</span>';
    }
    if ($row['mode'] === 'listen' && empty($row['address'])) {
        return '<span class="badge badge-warning">' . te('wpisz adres agenta') . '</span>';
    }
    $status = relay_tunnel_status();
    if ($status === null) {
        return '<span class="badge badge-danger">' . te('kontener tunelu nie działa') . '</span>';
    }
    $one = $status[$row['agent_id']] ?? null;
    if (!empty($one['connected'])) {
        return '<span class="badge badge-success">' . te('połączony') . '</span><div class="small text-muted">' . te('od') . ' ' . e(date('Y-m-d H:i', (int) $one['since'])) . '</div>';
    }
    return '<span class="badge badge-danger">' . te('brak połączenia') . '</span>' . (!empty($one['error']) ? '<div class="small text-danger">' . e(td((string) $one['error'])) . '</div>' : '');
}
