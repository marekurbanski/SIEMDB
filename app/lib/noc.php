<?php

/**
 * Dane do monitora (ekran NOC): stan urządzeń, zagrożenia CVE, sieci.
 * Liczy z istniejących danych (dostępność, raporty CVE, sieci) - bez zapisu do bazy.
 */
function noc_collect(): array
{
    $pdo = db();
    $deviceTypes = [
        'physical_servers' => [t('Serwery fizyczne'), 'hostname'],
        'hypervisors' => [t('Wirtualizatory'), 'name'],
        'network_devices' => [t('Urządzenia sieciowe'), 'name'],
        'virtual_machines' => [t('Maszyny VM'), 'name'],
    ];
    // 'off' = maszyna VM świadomie wyłączona (poweredOff) - to nie awaria, więc nie liczy się do "nie odpowiada".
    $states = ['up' => 0, 'down' => 0, 'paused' => 0, 'off' => 0, 'none' => 0];
    $byType = [];
    $severity = ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0, 'LOW' => 0, 'brak oceny' => 0];
    $kev = 0;
    $cveByDevice = [];
    $cveFrequent = [];   // CVE => ile urządzeń ma to trafienie
    $downList = [];

    foreach ($deviceTypes as $type => [$label, $labelCol]) {
        $powerCol = $type === 'virtual_machines' ? ', power_state' : '';
        $rows = $pdo->query("SELECT id, `{$labelCol}` AS label{$powerCol} FROM `{$type}`")->fetchAll();
        $t = ['label' => $label, 'up' => 0, 'down' => 0, 'paused' => 0, 'off' => 0, 'none' => 0, 'total' => count($rows)];
        $names = [];
        foreach ($rows as $r) {
            $names[(int) $r['id']] = (string) $r['label'];
            $current = availability_current($type, (int) $r['id']);
            $st = (string) ($current['state'] ?? 'none');
            if ($st === 'down' && $type === 'virtual_machines'
                && (strtolower((string) ($r['power_state'] ?? '')) === 'poweredoff' || ($current['detail'] ?? '') === 'wyłączona')) {
                $st = 'off';
            }
            if (!isset($t[$st])) {
                $st = 'none';
            }
            $t[$st]++;
            $states[$st]++;
            if ($st === 'down') {
                $downList[] = ['name' => (string) $r['label'], 'type' => $label];
            }
        }
        $byType[$type] = $t;

        foreach (cve_reports($type) as $id => $report) {
            $alerts = 0;
            $seenHere = [];
            foreach ($report['components'] ?? [] as $component) {
                foreach ($component['hits'] ?? [] as $hit) {
                    if (!empty($hit['review'])) {
                        continue;
                    }
                    $sev = !empty($hit['severity']) ? strtoupper((string) $hit['severity']) : 'brak oceny';
                    if (!isset($severity[$sev])) {
                        $sev = 'brak oceny';
                    }
                    $severity[$sev]++;
                    if (!empty($hit['kev'])) {
                        $kev++;
                    }
                    if (($hit['level'] ?? '') === 'alert') {
                        $alerts++;
                    }
                    $cid = (string) ($hit['cve_id'] ?? '');
                    if ($cid !== '' && !isset($seenHere[$cid])) {
                        $seenHere[$cid] = true;
                        $cveFrequent[$cid] = [
                            'cve' => $cid,
                            'devices' => ($cveFrequent[$cid]['devices'] ?? 0) + 1,
                            'severity' => $sev,
                            'kev' => (!empty($cveFrequent[$cid]['kev'])) || !empty($hit['kev']),
                        ];
                    }
                }
            }
            if ($alerts > 0) {
                $cveByDevice[] = ['name' => $names[(int) $id] ?? ('#' . $id), 'type' => $label, 'alerts' => $alerts];
            }
        }
    }
    usort($cveByDevice, fn ($a, $b) => $b['alerts'] <=> $a['alerts']);
    $frequent = array_values($cveFrequent);
    usort($frequent, fn ($a, $b) => $b['devices'] <=> $a['devices'] ?: strcmp($a['cve'], $b['cve']));

    $networks = $pdo->query('SELECT n.id, n.name, n.cidr, (SELECT COUNT(*) FROM network_addresses a WHERE a.network_id = n.id) AS addrs FROM networks n')->fetchAll();
    usort($networks, fn ($a, $b) => (int) $b['addrs'] <=> (int) $a['addrs']);
    $addrTotal = array_sum(array_map(fn ($n) => (int) $n['addrs'], $networks));
    $vlans = (int) $pdo->query('SELECT COUNT(*) FROM vlans')->fetchColumn();

    $devicesTotal = array_sum(array_column($byType, 'total'));
    return [
        'generated' => date('Y-m-d H:i:s'),
        'devices_total' => $devicesTotal,
        'states' => $states,
        'by_type' => $byType,
        'cve_severity' => $severity,
        'cve_kev' => $kev,
        'cve_top' => array_slice($cveByDevice, 0, 8),
        'cve_frequent' => array_slice($frequent, 0, 8),
        'down' => array_slice($downList, 0, 12),
        'down_count' => $states['down'],
        'off_count' => $states['off'],
        'networks_total' => count($networks),
        'addresses_total' => $addrTotal,
        'vlans_total' => $vlans,
        'networks_top' => array_map(fn ($n) => ['name' => $n['name'], 'cidr' => $n['cidr'], 'addrs' => (int) $n['addrs']], array_slice($networks, 0, 8)),
    ];
}

/**
 * Otwarte incydenty do monitora: najważniejsze najpierw, z parametrami urządzenia (CPU, RAM, dysk) i tym,
 * kto je skanuje (agent na hoście = lokalnie; portal, sonda, agent relay = zdalnie).
 */
function noc_incidents(int $limit = 8): array
{
    if (!function_exists('siem_can_view')) {
        return ['total' => 0, 'rows' => []];
    }
    $all = array_values(array_filter(db()->query("SELECT * FROM siem_incidents WHERE status IN ('open', 'ack')
        ORDER BY FIELD(level, 'critical', 'high', 'medium', 'low'), last_seen DESC LIMIT 500")->fetchAll(), 'siem_can_view'));
    $usage = [
        'network_devices' => ['cpu_usage_percent', 'memory_usage_percent', null],
        'hypervisors' => ['cpu_usage_percent', 'memory_usage_percent', 'storage_usage_percent'],
        'virtual_machines' => ['cpu_usage_percent', 'memory_usage_percent', 'disk_usage_percent'],
        'physical_servers' => [null, null, null],
    ];
    $rows = [];
    foreach (array_slice($all, 0, $limit) as $incident) {
        $type = (string) $incident['entity_type'];
        $id = (int) $incident['entity_id'];
        $row = ['incident' => $incident, 'cpu' => null, 'ram' => null, 'disk' => null, 'local' => 0, 'remote' => 0];
        if ($id > 0 && isset($usage[$type])) {
            $cols = array_values(array_filter($usage[$type]));
            if ($cols) {
                $stmt = db()->prepare('SELECT ' . implode(', ', $cols) . " FROM {$type} WHERE id = ?");
                $stmt->execute([$id]);
                $values = $stmt->fetch() ?: [];
                [$cpu, $ram, $disk] = $usage[$type];
                $row['cpu'] = $cpu !== null && isset($values[$cpu]) ? (float) $values[$cpu] : null;
                $row['ram'] = $ram !== null && isset($values[$ram]) ? (float) $values[$ram] : null;
                $row['disk'] = $disk !== null && isset($values[$disk]) ? (float) $values[$disk] : null;
            }
            foreach (found_by_of($type, $id) as $source) {
                $source['kind'] === 'agent' ? $row['local']++ : $row['remote']++;
            }
        }
        $rows[] = $row;
    }
    return ['total' => count($all), 'rows' => $rows];
}

/** Liczba skanujących: agenty na hostach (lokalne) i skanery zdalne (urządzenia skanowane, agenty relay, sondy). */
function noc_scanners(): array
{
    $pdo = db();
    return [
        'local' => (int) $pdo->query('SELECT COUNT(*) FROM agent_hosts WHERE scan_target_id IS NULL')->fetchColumn(),
        'targets' => (int) $pdo->query('SELECT COUNT(*) FROM scan_targets WHERE enabled = 1')->fetchColumn(),
        'relays' => (int) $pdo->query('SELECT COUNT(*) FROM relay_agents')->fetchColumn(),
        'probes' => (int) $pdo->query('SELECT COUNT(*) FROM scan_probes WHERE relay_agent_id IS NULL')->fetchColumn(),
    ];
}
