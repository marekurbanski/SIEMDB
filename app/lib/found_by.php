<?php

declare(strict_types=1);

/*
 * „Wykryte przez”: kto dostarczył dane o elemencie – portal (skan z portalu), sonda, agent relay albo agent
 * zainstalowany na hoście. Źródła liczone z tego, co już jest w bazie:
 *  - hosty wykryte: obserwacje (cel skanu albo etykieta „agent <ID>” z agenta relay),
 *  - urządzenia, serwery, wirtualizatory, VM: cele skanu powiązane z elementem, agent na hoście, hosty wykryte
 *    przypięte do elementu, a dla VM także skan jej wirtualizatora,
 *  - sieci: hosty wykryte w tej sieci, agenty relay, które ją zgłosiły, i agenty hostów z adresem w tej sieci.
 */

const FOUND_BY_TYPES = ['discovered_hosts', 'network_devices', 'physical_servers', 'hypervisors', 'virtual_machines', 'networks'];

/** Źródło z celu skanu: kto go skanuje (portal, sonda, agent relay). */
function found_by_target(int $targetId): ?array
{
    static $targets = null;
    if ($targets === null) {
        $targets = [];
        $rows = db()->query('SELECT st.id, st.name, st.host, st.probe_id, p.name AS probe_name, p.relay_agent_id
            FROM scan_targets st LEFT JOIN scan_probes p ON p.id = st.probe_id')->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $row) {
            $via = trim((string) ($row['name'] ?: $row['host']));
            if (!empty($row['relay_agent_id'])) {
                $targets[(int) $row['id']] = ['kind' => 'relay', 'name' => (string) $row['relay_agent_id'], 'via' => $via];
            } elseif (!empty($row['probe_id'])) {
                $targets[(int) $row['id']] = ['kind' => 'probe', 'name' => (string) ($row['probe_name'] ?: '#' . $row['probe_id']), 'via' => $via];
            } else {
                $targets[(int) $row['id']] = ['kind' => 'portal', 'name' => '', 'via' => $via];
            }
        }
    }
    return $targets[$targetId] ?? null;
}

/** Źródło z obserwacji hosta (albo z pola „pierwszy raz przez”). */
function found_by_label(?int $targetId, string $label): ?array
{
    static $relays = null, $agents = null;
    if ($targetId) {
        $source = found_by_target($targetId);
        if ($source) {
            return $source;
        }
    }
    $label = trim($label);
    if ($label === '') {
        return null;
    }
    $relays ??= array_flip(db()->query('SELECT agent_id FROM relay_agents')->fetchAll(PDO::FETCH_COLUMN));
    $agents ??= array_flip(array_map('strval', db()->query('SELECT hostname FROM agent_hosts WHERE scan_target_id IS NULL AND hostname IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN)));
    if (str_starts_with($label, 'agent ') && isset($relays[substr($label, 6)])) {
        return ['kind' => 'relay', 'name' => substr($label, 6), 'via' => ''];
    }
    if (defined('DISCOVERY_PORTAL_LABEL') && $label === DISCOVERY_PORTAL_LABEL) {
        return ['kind' => 'portal', 'name' => '', 'via' => ''];
    }
    if (isset($agents[$label])) {
        return ['kind' => 'agent', 'name' => $label, 'via' => ''];
    }
    return ['kind' => 'portal', 'name' => '', 'via' => $label];
}

/** Dopisuje źródło do listy (bez powtórzeń; „przez” zbierane w jedno). */
function found_by_add(array &$list, ?array $source, string $extraVia = ''): void
{
    if (!$source) {
        return;
    }
    $key = $source['kind'] . '|' . $source['name'];
    $list[$key] ??= ['kind' => $source['kind'], 'name' => $source['name'], 'via' => []];
    foreach ([$source['via'], $extraVia] as $via) {
        if ($via !== '' && !in_array($via, $list[$key]['via'], true) && count($list[$key]['via']) < 8) {
            $list[$key]['via'][] = $via;
        }
    }
}

/** Źródła hostów wykrytych: [id hosta => [źródła]]. */
function found_by_hosts(): array
{
    static $map = null;
    if ($map !== null) {
        return $map;
    }
    $map = [];
    foreach (db()->query('SELECT discovered_host_id, scan_target_id, source_label FROM discovered_host_observations ORDER BY id')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $id = (int) $row['discovered_host_id'];
        $map[$id] ??= [];
        found_by_add($map[$id], found_by_label($row['scan_target_id'] !== null ? (int) $row['scan_target_id'] : null, (string) $row['source_label']));
    }
    foreach (db()->query('SELECT id, first_source FROM discovered_hosts WHERE first_source IS NOT NULL')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if (empty($map[(int) $row['id']])) {
            $map[(int) $row['id']] = [];
            found_by_add($map[(int) $row['id']], found_by_label(null, (string) $row['first_source']));
        }
    }
    return $map;
}

/** Wszystkie źródła elementów jednego rodzaju: [id => [źródła]]. */
function found_by_map(string $table): array
{
    static $cache = [];
    if (isset($cache[$table])) {
        return $cache[$table];
    }
    if (!in_array($table, FOUND_BY_TYPES, true)) {
        return $cache[$table] = [];
    }
    if ($table === 'discovered_hosts') {
        return $cache[$table] = found_by_hosts();
    }
    $pdo = db();
    $map = [];
    if ($table === 'networks') {
        $nets = $pdo->query('SELECT id, cidr FROM networks')->fetchAll(PDO::FETCH_KEY_PAIR);
        $v4 = array_filter(array_map('trim', $nets), fn ($cidr) => preg_match('#^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$#', $cidr) === 1);
        $hosts = found_by_hosts();
        foreach ($pdo->query('SELECT id, ip FROM discovered_hosts')->fetchAll(PDO::FETCH_KEY_PAIR) as $hostId => $ip) {
            if (empty($hosts[(int) $hostId]) || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                continue;
            }
            foreach ($v4 as $netId => $cidr) {
                if (ipv4_in_cidr((string) $ip, $cidr)) {
                    $map[$netId] ??= [];
                    foreach ($hosts[(int) $hostId] as $source) {
                        found_by_add($map[$netId], ['kind' => $source['kind'], 'name' => $source['name'], 'via' => $source['via'][0] ?? '']);
                    }
                }
            }
        }
        foreach ($pdo->query('SELECT agent_id, networks FROM relay_agents WHERE networks IS NOT NULL AND networks <> ""')->fetchAll(PDO::FETCH_KEY_PAIR) as $agentId => $list) {
            foreach (preg_split('/[\s,;]+/', (string) $list, -1, PREG_SPLIT_NO_EMPTY) as $cidr) {
                foreach (array_keys($nets, $cidr, true) as $netId) {
                    $map[$netId] ??= [];
                    found_by_add($map[$netId], ['kind' => 'relay', 'name' => (string) $agentId, 'via' => '']);
                }
            }
        }
        foreach ($pdo->query('SELECT hostname, ip_address, scan_target_id FROM agent_hosts WHERE ip_address IS NOT NULL')->fetchAll(PDO::FETCH_ASSOC) as $agent) {
            $source = $agent['scan_target_id'] ? found_by_target((int) $agent['scan_target_id']) : ['kind' => 'agent', 'name' => (string) $agent['hostname'], 'via' => ''];
            foreach (preg_split('/[\s,;]+/', (string) $agent['ip_address'], -1, PREG_SPLIT_NO_EMPTY) as $ip) {
                if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    continue;
                }
                foreach ($v4 as $netId => $cidr) {
                    if (ipv4_in_cidr($ip, $cidr)) {
                        $map[$netId] ??= [];
                        found_by_add($map[$netId], $source);
                    }
                }
            }
        }
        return $cache[$table] = $map;
    }

    $stmt = $pdo->prepare('SELECT id, linked_id FROM scan_targets WHERE linked_type = ? AND linked_id IS NOT NULL');
    $stmt->execute([$table]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $map[(int) $row['linked_id']] ??= [];
        found_by_add($map[(int) $row['linked_id']], found_by_target((int) $row['id']));
    }
    $agentField = ['virtual_machines' => 'virtual_machine_id', 'physical_servers' => 'physical_server_id'][$table] ?? null;
    if ($agentField) {
        // Agent na hoście albo skan (np. ESXi), który zapisał ten serwer / tę maszynę.
        foreach ($pdo->query("SELECT {$agentField} AS eid, hostname, scan_target_id FROM agent_hosts WHERE {$agentField} IS NOT NULL")->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $map[(int) $row['eid']] ??= [];
            found_by_add($map[(int) $row['eid']], $row['scan_target_id'] ? found_by_target((int) $row['scan_target_id']) : ['kind' => 'agent', 'name' => (string) $row['hostname'], 'via' => '']);
        }
    }
    $hosts = found_by_hosts();
    $stmt = $pdo->prepare('SELECT id, entity_id FROM discovered_hosts WHERE entity_type = ? AND entity_id IS NOT NULL');
    $stmt->execute([$table]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        foreach ($hosts[(int) $row['id']] ?? [] as $source) {
            $map[(int) $row['entity_id']] ??= [];
            found_by_add($map[(int) $row['entity_id']], ['kind' => $source['kind'], 'name' => $source['name'], 'via' => $source['via'][0] ?? '']);
        }
    }
    if ($table === 'virtual_machines') {
        $hypervisors = found_by_map('hypervisors');
        $names = $pdo->query('SELECT id, name FROM hypervisors')->fetchAll(PDO::FETCH_KEY_PAIR);
        foreach ($pdo->query('SELECT id, hypervisor_id FROM virtual_machines WHERE hypervisor_id IS NOT NULL')->fetchAll(PDO::FETCH_KEY_PAIR) as $vmId => $hvId) {
            foreach ($hypervisors[(int) $hvId] ?? [] as $source) {
                $map[(int) $vmId] ??= [];
                found_by_add($map[(int) $vmId], ['kind' => $source['kind'], 'name' => $source['name'], 'via' => t('wirtualizator') . ' ' . ($names[$hvId] ?? '#' . $hvId)]);
            }
        }
    }
    return $cache[$table] = $map;
}

/** Źródła jednego elementu. */
function found_by_of(string $table, int $id): array
{
    return array_values(found_by_map($table)[$id] ?? []);
}

/** Plakietki „Wykryte przez” (lista i karta). */
function found_by_badges(string $table, int $id): string
{
    $order = ['relay' => 0, 'probe' => 1, 'agent' => 2, 'portal' => 3];
    $sources = found_by_of($table, $id);
    usort($sources, fn ($a, $b) => [$order[$a['kind']] ?? 9, $a['name']] <=> [$order[$b['kind']] ?? 9, $b['name']]);
    $html = '';
    foreach ($sources as $source) {
        [$icon, $kind, $text] = match ($source['kind']) {
            'relay' => ['fas fa-project-diagram', t('Agent relay'), t('Relay') . ' ' . relay_agent_label($source['name'])],
            'probe' => ['fas fa-satellite-dish', t('Sonda'), t('Sonda') . ' ' . $source['name']],
            'agent' => ['fas fa-microchip', t('Agent na hoście'), t('Agent') . ' ' . $source['name']],
            default => ['fas fa-server', t('Skan z portalu'), t('Portal')],
        };
        $title = $kind . ($source['via'] ? ' · ' . t('przez') . ': ' . implode(', ', $source['via']) : '');
        $html .= '<span class="badge badge-light border mr-1 mb-1 font-weight-normal text-nowrap" title="' . e($title) . '"><i class="' . $icon . ' mr-1 text-muted"></i>' . e($text) . '</span>';
    }
    return $html;
}

/** Nagłówek karty elementu: „Wykryte przez” obok stref. */
function found_by_header(string $type, array $row): string
{
    if (!in_array($type, FOUND_BY_TYPES, true) || empty($row['id'])) {
        return '';
    }
    $badges = found_by_badges($type, (int) $row['id']);
    return $badges === '' ? '' : '<span class="ml-3"><span class="text-muted small mr-1">' . te('Wykryte przez') . ':</span>' . $badges . '</span>';
}
