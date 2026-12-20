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
