<?php

/**
 * Zapamiętana trasa do urządzenia: wprost z portalu albo z przesiadką (hop) przez konkretnego agenta relay.
 *
 * Wspólna dla konsoli SSH/Telnet i skryptów RCE. Potrzebna, bo ten sam adres (np. 192.168.1.1) może istnieć w kilku sieciach,
 * a wtedy sam adres nie mówi, o które urządzenie chodzi. Klucz to element ewidencji („network_devices:5”), wykryty host
 * spoza ewidencji („discovered_hosts:7”) albo - gdy nic więcej nie wiadomo - adres („ip:192.168.1.1”).
 *
 *  - 'manual': wybrana przez użytkownika - obowiązuje zawsze, niczego innego nie próbujemy,
 *  - 'used': ostatnio użyta w konsoli - podpowiadana jako pierwsza.
 */

function migrate_device_routes(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS device_routes (
        route_key VARCHAR(80) NOT NULL PRIMARY KEY,
        agent_id VARCHAR(64) NULL COMMENT 'NULL = wprost z portalu',
        source ENUM('manual', 'used') NOT NULL DEFAULT 'used',
        updated_by VARCHAR(190) NULL,
        updated_at DATETIME NOT NULL,
        INDEX idx_device_routes_agent (agent_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Element z ewidencji zapisany jako „typ:id” (np. z przycisku konsoli) albo null. */
function device_route_element(?string $element): ?string
{
    return $element !== null && preg_match('/^[a-z_]{3,40}:[1-9]\d{0,9}$/', $element) ? $element : null;
}

/** Zapamiętana trasa: ['agent' => ?string, 'source' => 'manual'|'used'] albo null. */
function device_route_get(string $ip, ?string $element = null): ?array
{
    // Trasa adresu bez urządzenia nie dotyczy konkretnego urządzenia: pod tym adresem może być inne, w innej sieci.
    $keys = [device_route_element($element) ?? 'ip:' . $ip];
    $stmt = db()->prepare('SELECT route_key, agent_id, source FROM device_routes WHERE route_key IN (' . implode(',', array_fill(0, count($keys), '?')) . ')');
    $stmt->execute($keys);
    $rows = array_column($stmt->fetchAll(PDO::FETCH_ASSOC), null, 'route_key');
    foreach ($keys as $key) {
        if (isset($rows[$key])) {
            return ['agent' => $rows[$key]['agent_id'], 'source' => $rows[$key]['source']];
        }
    }
    return null;
}

/** Zapisuje trasę. 'used' nigdy nie nadpisuje wyboru użytkownika. */
function device_route_save(string $ip, ?string $element, ?string $agent, string $source): void
{
    db()->prepare('INSERT INTO device_routes (route_key, agent_id, source, updated_by, updated_at) VALUES (?, ?, ?, ?, NOW())
            ON DUPLICATE KEY UPDATE agent_id = IF(source = "manual" AND VALUES(source) = "used", agent_id, VALUES(agent_id)),
                updated_by = IF(source = "manual" AND VALUES(source) = "used", updated_by, VALUES(updated_by)),
                updated_at = IF(source = "manual" AND VALUES(source) = "used", updated_at, NOW()),
                source = IF(source = "manual" AND VALUES(source) = "used", source, VALUES(source))')
        ->execute([device_route_element($element) ?? 'ip:' . $ip, $agent, $source, mb_substr((string) (current_user()['name'] ?? ''), 0, 190)]);
}

/** Wraca do wyboru automatycznego. */
function device_route_forget(string $ip, ?string $element = null): void
{
    db()->prepare('DELETE FROM device_routes WHERE route_key = ?')->execute([device_route_element($element) ?? 'ip:' . $ip]);
}

/**
 * Wybiera trasę z listy możliwych (pozycje z kluczem 'agent'). Zwraca pozycję albo tekst z powodem, gdy wybrać nie wolno:
 * skrypt wykonany na urządzeniu o tym samym adresie w innej sieci byłby gorszy niż niewykonany.
 */
function device_route_pick(array $options, string $ip, ?string $element = null): array|string
{
    if (!$options) {
        return t('brak drogi do urządzenia (brak celu skanu ani danych dostępowych agenta dla tego połączenia)');
    }
    $saved = device_route_get($ip, $element);
    foreach ($saved ? $options : [] as $option) {
        if ($option['agent'] === $saved['agent']) {
            return $option;
        }
    }
    if ($saved && $saved['source'] === 'manual') {
        return t('wybrana trasa ({agent}) nie ma danych dostępowych do tego urządzenia', ['agent' => device_route_label($saved['agent'])]);
    }
    if (count(array_unique(array_map(fn ($o) => (string) $o['agent'], $options))) > 1) {
        return t('do tego adresu prowadzi kilka tras ({options}) - wybierz właściwą: „Wykryte hosty”, szczegóły adresu, pole „Trasa”', ['options' => implode(', ', array_unique(array_map(fn ($o) => device_route_label($o['agent']), $options)))]);
    }
    return $options[0];
}

function device_route_label(?string $agent): string
{
    return $agent === null ? t('wprost z portalu') : t('przez agenta') . ' ' . relay_agent_label($agent);
}

/** Wybór stałej trasy pod przyciskami konsoli. Pokazuje się, gdy jest z czego wybierać albo trasa jest już ustawiona. */
function device_route_select_html(array $agents, string $ip, ?string $element, string $csrf): string
{
    // Także agenci, którzy znają hasło do urządzenia, ale nie widzą SSH ani Telnetu (skrypty idą wtedy przez API).
    $stmt = db()->prepare('SELECT c.agent_id FROM relay_credentials c JOIN relay_agents a ON a.agent_id = c.agent_id AND a.active = 1 WHERE c.ip = ?');
    $stmt->execute([$ip]);
    $known = array_filter($stmt->fetchAll(PDO::FETCH_COLUMN), fn ($agent) => host_net_allows($ip, $element, (string) $agent));
    $agents = array_values(array_unique(array_merge($agents, $known), SORT_REGULAR));
    $saved = device_route_get($ip, $element);
    $manual = $saved && $saved['source'] === 'manual';
    if ($manual && !in_array($saved['agent'], $agents, true)) {
        $agents[] = $saved['agent'];
    }
    if (count($agents) < 2 && !$manual) {
        return '';
    }
    $html = '<option value="">' . te('automatycznie (ostatnio użyta)') . '</option>';
    foreach ($agents as $agent) {
        $value = $agent === null ? '-' : $agent;
        $html .= '<option value="' . e($value) . '"' . ($manual && $saved['agent'] === $agent ? ' selected' : '') . '>' . te('zawsze') . ' ' . e(device_route_label($agent)) . '</option>';
    }
    return '<div class="mt-1"><label class="small text-muted mb-0">' . te('Trasa') . ': <select class="custom-select custom-select-sm d-inline-block w-auto" onchange="sysmonTermRoute(this)"'
         . ' data-term-ip="' . e($ip) . '" data-term-element="' . e((string) $element) . '" data-term-csrf="' . e($csrf) . '">' . $html . '</select></label>'
         . ' <span class="small js-term-route-msg"></span></div>';
}
