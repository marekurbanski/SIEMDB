<?php

/*
 * Usuwanie hurtem z „Wykrytych hostów” – czyste konto po zmianie adresacji. Dla zaznaczonych hostów znika:
 * - wpis wykrytego hosta (porty, obserwacje, przypisania),
 * - elementy ewidencji: powiązany i te z tym samym adresem IP (urządzenia sieciowe, serwery, wirtualizatory z ich VM, maszyny VM),
 * - dostępy skanujące (login i hasło) na te adresy i do tych elementów, dane dostępowe agentów relay dla tych adresów,
 * - raporty zainstalowanych agentów (sysmon-agent) z tych adresów i elementów,
 * - hosty wykryte wyłącznie przez usuwane urządzenia (żadne inne urządzenie ich nie widziało),
 * - adresacja: wpisy adresów IP w sieciach (IPAM) i sieci, w których po usunięciu nic nie zostaje.
 * Agent relay zainstalowany na usuwanym hoście jest tylko proponowany (domyślnie odznaczony) – bez niego nie da się skanować dalej.
 */

const DISCOVERY_PURGE_MAX = 5000;

/**
 * Elementy ewidencji, które można usunąć razem z wykrytym hostem: powiązany element oraz elementy z tym samym adresem IP
 * (maszyna VM, urządzenie sieciowe, serwer fizyczny, wirtualizator). [['type','id','label','why','can'], ...]
 */
function discovery_delete_candidates(PDO $pdo, array $host): array
{
    $types = sysmon_entity_types();
    $found = [];
    $add = function (string $type, int $id, string $why) use (&$found, $types): void {
        if ($id <= 0 || !isset($types[$type])) {
            return;
        }
        $key = $type . ':' . $id;
        if (isset($found[$key])) {
            return;
        }
        $label = row_label($id, $type, $types[$type][0], false);
        if ($label === '') {
            return;     // element już nie istnieje
        }
        $found[$key] = ['type' => $type, 'id' => $id, 'label' => $label, 'kind' => $types[$type][1], 'why' => $why, 'can' => user_can('delete', $type, $id)];
    };
    if (!empty($host['entity_type']) && !empty($host['entity_id'])) {
        $add((string) $host['entity_type'], (int) $host['entity_id'], t('powiązany z hostem'));
    }
    $ip = (string) $host['ip'];
    if (filter_var($ip, FILTER_VALIDATE_IP)) {
        $queries = [
            'network_devices' => 'SELECT id FROM network_devices WHERE management_ip = ?',
            'physical_servers' => 'SELECT id FROM physical_servers WHERE management_ip = ? UNION SELECT physical_server_id FROM physical_server_networks WHERE ip_address = ?',
            'hypervisors' => 'SELECT id FROM hypervisors WHERE management_ip = ?',
            'virtual_machines' => 'SELECT id FROM virtual_machines WHERE ip_address = ? UNION SELECT virtual_machine_id FROM virtual_machine_networks WHERE ip_address = ?',
        ];
        foreach ($queries as $type => $sql) {
            $stmt = $pdo->prepare($sql);
            $stmt->execute(array_fill(0, substr_count($sql, '?'), $ip));
            foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $id) {
                $add($type, (int) $id, t('ten sam adres IP'));
            }
        }
    }
    return array_values($found);
}

/** Adresy IP elementu ewidencji (zarządzania, karty sieciowe, interfejsy). */
function discovery_purge_element_ips(PDO $pdo, string $type, int $id): array
{
    $sql = match ($type) {
        'network_devices' => ['SELECT management_ip FROM network_devices WHERE id = ?', 'SELECT ip_address FROM network_device_interfaces WHERE network_device_id = ?'],
        'physical_servers' => ['SELECT management_ip FROM physical_servers WHERE id = ?', 'SELECT ip_address FROM physical_server_networks WHERE physical_server_id = ?'],
        'hypervisors' => ['SELECT management_ip FROM hypervisors WHERE id = ?'],
        'virtual_machines' => ['SELECT ip_address FROM virtual_machines WHERE id = ?', 'SELECT ip_address FROM virtual_machine_networks WHERE virtual_machine_id = ?'],
        default => [],
    };
    $ips = [];
    foreach ($sql as $query) {
        $stmt = $pdo->prepare($query);
        $stmt->execute([$id]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $value) {
            // interfejs może mieć adres z maską (10.0.0.1/24)
            $ip = trim(explode('/', (string) $value)[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                $ips[$ip] = true;
            }
        }
    }
    return array_keys($ips);
}

/**
 * Plan usunięcia dla zaznaczonych hostów - nic nie zmienia. Zwraca:
 * hosts [id => row], elements [key => candidate + children], targets [id => row], agents [id => row], relay_agents [id => row],
 * relay_credentials (liczba), only_via [id => row], addresses (liczba), networks [id => row + auto], ips [ip].
 */
function discovery_purge_plan(PDO $pdo, array $hostIds): array
{
    $hostIds = array_slice(array_values(array_unique(array_filter(array_map('intval', $hostIds)))), 0, DISCOVERY_PURGE_MAX);
    $plan = ['hosts' => [], 'elements' => [], 'targets' => [], 'agents' => [], 'relay_agents' => [], 'relay_credentials' => 0,
        'only_via' => [], 'addresses' => 0, 'networks' => [], 'ips' => []];
    if (!$hostIds) {
        return $plan;
    }
    $stmt = $pdo->query('SELECT * FROM discovered_hosts WHERE id IN (' . implode(',', $hostIds) . ')');
    foreach ($stmt->fetchAll() as $row) {
        $plan['hosts'][(int) $row['id']] = $row;
    }
    $ips = [];
    foreach ($plan['hosts'] as $host) {
        $ips[(string) $host['ip']] = true;
        foreach (discovery_delete_candidates($pdo, $host) as $c) {
            $key = $c['type'] . ':' . $c['id'];
            if (!isset($plan['elements'][$key])) {
                // Elementy podrzędne, które znikną razem z nim (np. VM pod wirtualizatorem).
                $c['children'] = array_values(array_filter(cleanup_tree($pdo, $c['type'], (int) $c['id']), fn ($item) => in_array($item[0], SCAN_ACCESS_ENTITY_TYPES, true)));
                $plan['elements'][$key] = $c;
            }
        }
    }
    foreach ($plan['elements'] as $c) {
        foreach (array_merge([[$c['type'], $c['id']]], $c['children']) as [$type, $id]) {
            foreach (discovery_purge_element_ips($pdo, (string) $type, (int) $id) as $ip) {
                $ips[$ip] = true;
            }
        }
    }
    $ips = array_keys($ips);
    $plan['ips'] = $ips;

    // Dostępy skanujące: na usuwane adresy albo przypięte do usuwanych elementów.
    $elementKeys = [];
    foreach ($plan['elements'] as $c) {
        $elementKeys[$c['type'] . ':' . $c['id']] = true;
        foreach ($c['children'] as [$type, $id]) {
            $elementKeys[$type . ':' . $id] = true;
        }
    }
    foreach ($pdo->query('SELECT * FROM scan_targets')->fetchAll() as $t) {
        if (in_array((string) $t['host'], $ips, true) || isset($elementKeys[$t['linked_type'] . ':' . $t['linked_id']])) {
            $plan['targets'][(int) $t['id']] = $t;
        }
    }

    // Raporty zainstalowanych agentów.
    foreach ($pdo->query('SELECT id, hostname, ip_address, virtual_machine_id, physical_server_id, scan_target_id, last_seen_at FROM agent_hosts')->fetchAll() as $a) {
        if (in_array((string) $a['ip_address'], $ips, true) || isset($plan['targets'][(int) $a['scan_target_id']])
            || isset($elementKeys['virtual_machines:' . (int) $a['virtual_machine_id']]) || isset($elementKeys['physical_servers:' . (int) $a['physical_server_id']])) {
            $plan['agents'][(int) $a['id']] = $a;
        }
    }

    // Agent relay zainstalowany na usuwanym hoście (adres agenta = adres hosta).
    foreach ($pdo->query('SELECT agent_id, address, display_name, last_seen_at FROM relay_agents')->fetchAll() as $r) {
        $address = trim(explode(':', (string) $r['address'])[0]);
        if ($address !== '' && in_array($address, $ips, true)) {
            $plan['relay_agents'][(string) $r['agent_id']] = $r;
        }
    }
    if ($ips) {
        $stmt = $pdo->prepare('SELECT COUNT(*) FROM relay_credentials WHERE ip IN (' . placeholders($ips) . ')');
        $stmt->execute($ips);
        $plan['relay_credentials'] = (int) $stmt->fetchColumn();
    }

    // Hosty wykryte wyłącznie przez usuwane urządzenia.
    if ($plan['targets']) {
        $targetIds = array_keys($plan['targets']);
        $stmt = $pdo->query('SELECT h.*, SUM(o.scan_target_id NOT IN (' . implode(',', $targetIds) . ')) AS others FROM discovered_hosts h
            JOIN discovered_host_observations o ON o.discovered_host_id = h.id
            WHERE h.id IN (SELECT discovered_host_id FROM discovered_host_observations WHERE scan_target_id IN (' . implode(',', $targetIds) . '))
            GROUP BY h.id');
        foreach ($stmt->fetchAll() as $row) {
            if ((int) $row['others'] === 0 && !isset($plan['hosts'][(int) $row['id']])) {
                unset($row['others']);
                $plan['only_via'][(int) $row['id']] = $row;
            }
        }
    }

    // Adresacja: wpisy adresów (IPAM) i sieci, w których nic nie zostaje.
    $allIps = array_values(array_unique(array_merge($ips, array_map(fn ($r) => (string) $r['ip'], $plan['only_via']))));
    if ($allIps) {
        $stmt = $pdo->prepare('SELECT COUNT(*) FROM network_addresses WHERE ip IN (' . placeholders($allIps) . ')');
        $stmt->execute($allIps);
        $plan['addresses'] = (int) $stmt->fetchColumn();
    }
    $plan['networks'] = discovery_purge_empty_networks($pdo, $plan, $allIps);
    return $plan;
}

/** Sieci (IPv4 z CIDR), w których po usunięciu nie zostanie żaden host, element ani wpis adresu. */
function discovery_purge_empty_networks(PDO $pdo, array $plan, array $removedIps): array
{
    $removedHosts = array_keys($plan['hosts'] + $plan['only_via']);
    $removed = array_flip($removedIps);
    $remaining = [];
    $rows = $pdo->query('SELECT id, ip FROM discovered_hosts')->fetchAll();
    foreach ($rows as $row) {
        if (!in_array((int) $row['id'], $removedHosts, true)) {
            $remaining[(string) $row['ip']] = true;
        }
    }
    $queries = ['SELECT management_ip FROM network_devices', 'SELECT management_ip FROM physical_servers', 'SELECT management_ip FROM hypervisors',
        'SELECT ip_address FROM virtual_machines', 'SELECT ip_address FROM virtual_machine_networks', 'SELECT ip_address FROM physical_server_networks',
        'SELECT ip_address FROM network_device_interfaces', 'SELECT ip FROM network_addresses'];
    foreach ($queries as $sql) {
        foreach ($pdo->query($sql)->fetchAll(PDO::FETCH_COLUMN) as $value) {
            $ip = trim(explode('/', (string) $value)[0]);
            if ($ip !== '' && !isset($removed[$ip])) {
                $remaining[$ip] = true;
            }
        }
    }
    $out = [];
    foreach ($pdo->query('SELECT id, name, cidr, purpose FROM networks')->fetchAll() as $net) {
        $cidr = trim((string) $net['cidr']);
        if (!preg_match('#^\d+\.\d+\.\d+\.\d+/\d+$#', $cidr)) {
            continue;
        }
        $touched = false;
        foreach ($removedIps as $ip) {
            if (ipv4_in_cidr($ip, $cidr)) {
                $touched = true;
                break;
            }
        }
        if (!$touched) {
            continue;   // sieć bez związku z usuwanymi hostami
        }
        foreach (array_keys($remaining) as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ipv4_in_cidr($ip, $cidr)) {
                continue 2;     // coś w niej zostaje
            }
        }
        $net['auto'] = (string) $net['purpose'] === 'agent-discovered';
        $out[(int) $net['id']] = $net;
    }
    return $out;
}

/**
 * Wykonanie planu. $choice: elements [type:id] i networks [id] do usunięcia (z podglądu), relay_agents [agent_id].
 * Zwraca opis wyniku.
 */
function discovery_purge_run(PDO $pdo, array $plan, array $choice): string
{
    $wantElements = array_flip(array_map('strval', (array) ($choice['elements'] ?? [])));
    $wantNetworks = array_flip(array_map('intval', (array) ($choice['networks'] ?? [])));
    $wantRelay = array_flip(array_map('strval', (array) ($choice['relay_agents'] ?? [])));
    $done = ['hosts' => 0, 'elements' => 0, 'targets' => 0, 'agents' => 0, 'relay' => 0, 'credentials' => 0, 'only_via' => 0, 'addresses' => 0, 'networks' => 0, 'skipped' => 0];
    $GLOBALS['sysmon_delete_notes'] = [];

    // 1. Dostępy skanujące (z hasłami) i dane dostępowe agentów relay dla tych adresów.
    foreach ($plan['targets'] as $id => $t) {
        // Obserwacje najpierw: zwykłe sprzątanie dostępu tylko je odpina, a tu mają zniknąć.
        $pdo->prepare('DELETE FROM discovered_host_observations WHERE scan_target_id = ?')->execute([(int) $id]);
        agent_cleanup_scan_target($pdo, (int) $id);
        $pdo->prepare('DELETE FROM scan_targets WHERE id = ?')->execute([(int) $id]);
        $done['targets']++;
    }
    if ($plan['ips']) {
        $stmt = $pdo->prepare('DELETE FROM relay_credentials WHERE ip IN (' . placeholders($plan['ips']) . ')');
        $stmt->execute($plan['ips']);
        $done['credentials'] = $stmt->rowCount();
    }

    // 2. Raporty zainstalowanych agentów (z blokadą starego agenta, żeby nie wrócił ze starą adresacją).
    foreach (array_keys($plan['agents']) as $agentId) {
        if (agent_remove($pdo, (int) $agentId, 'usunięto hurtem z wykrytych hostów')) {
            $done['agents']++;
        }
    }

    // 3. Elementy ewidencji zaznaczone w podglądzie.
    foreach ($plan['elements'] as $key => $c) {
        if (!isset($wantElements[$key])) {
            continue;
        }
        $def = entity_definition($c['type']);
        if (!$def || !user_can('delete', $c['type'], (int) $c['id'])) {
            $done['skipped']++;
            continue;
        }
        $exists = $pdo->prepare('SELECT 1 FROM ' . $def['table'] . ' WHERE id = ?');
        $exists->execute([(int) $c['id']]);
        if (!$exists->fetchColumn()) {
            continue;   // zniknął już razem z elementem nadrzędnym
        }
        delete_entity_with_dependencies($c['type'], (int) $c['id'], $def);
        $done['elements']++;
    }

    // 4. Agenci relay zaznaczeni w podglądzie.
    foreach (array_keys($plan['relay_agents']) as $agentId) {
        if (!isset($wantRelay[(string) $agentId])) {
            continue;
        }
        $pdo->prepare('DELETE FROM relay_credentials WHERE agent_id = ?')->execute([(string) $agentId]);
        $pdo->prepare('DELETE FROM device_routes WHERE agent_id = ?')->execute([(string) $agentId]);
        $pdo->prepare('DELETE FROM relay_agents WHERE agent_id = ?')->execute([(string) $agentId]);
        $done['relay']++;
    }

    // 5. Wpisy wykrytych hostów: zaznaczone i wykryte wyłącznie przez usunięte urządzenia.
    foreach (['hosts' => $plan['hosts'], 'only_via' => $plan['only_via']] as $what => $rows) {
        foreach (array_keys($rows) as $hostId) {
            $pdo->prepare('DELETE FROM discovered_host_observations WHERE discovered_host_id = ?')->execute([(int) $hostId]);
            $pdo->prepare('DELETE FROM discovered_ports WHERE source = "scan" AND discovered_host_id = ?')->execute([(int) $hostId]);
            discovery_assign_forget($pdo, (int) $hostId);
            $pdo->prepare('DELETE FROM discovered_host_aliases WHERE discovered_host_id = ?')->execute([(int) $hostId]);
            $pdo->prepare('DELETE FROM discovered_hosts WHERE id = ?')->execute([(int) $hostId]);
            $done[$what]++;
        }
    }

    // 6. Adresacja: wpisy adresów i puste sieci zaznaczone w podglądzie.
    $allIps = array_values(array_unique(array_merge($plan['ips'], array_map(fn ($r) => (string) $r['ip'], $plan['only_via']))));
    if ($allIps) {
        $stmt = $pdo->prepare('DELETE FROM network_addresses WHERE ip IN (' . placeholders($allIps) . ')');
        $stmt->execute($allIps);
        $done['addresses'] = $stmt->rowCount();
    }
    $netDef = entity_definition('networks');
    foreach (array_keys($plan['networks']) as $netId) {
        if (!isset($wantNetworks[(int) $netId]) || !$netDef) {
            continue;
        }
        if (!user_can('delete', 'networks', (int) $netId)) {
            $done['skipped']++;
            continue;
        }
        delete_entity_with_dependencies('networks', (int) $netId, $netDef);
        $done['networks']++;
    }

    log_event('inventory', 'discovery_purge', 'Usunięto hurtem z wykrytych hostów: ' . json_encode($done), 'warning', ['ips' => array_slice($allIps, 0, 200)]);
    return t('Usunięto: wykryte hosty {hosts}, hosty widziane tylko przez nie {only_via}, elementy ewidencji {elements}, dostępy skanujące {targets}, dane dostępowe agentów relay {credentials}, raporty agentów {agents}, agenci relay {relay}, wpisy adresów {addresses}, sieci {networks}.', $done)
        . ($done['skipped'] ? ' ' . t('Pominięto (brak prawa usuwania)') . ': ' . $done['skipped'] . '.' : '');
}

/** Ekran podglądu: co zniknie, z wyborem elementów, sieci i agentów relay. */
function render_discovery_purge_preview(array $plan, string $csrf): string
{
    $types = sysmon_entity_types();
    ob_start();
    ?>
    <div class="card card-outline card-danger">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-trash mr-1"></i><?= te('Usuń hosty i wszystko, co z nimi związane') ?></h3></div>
        <form method="post" action="index.php?page=discovery" class="card-body">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="purge_confirm">
            <input type="hidden" name="ids" value="<?= e(implode(',', array_keys($plan['hosts']))) ?>">
            <p><?= te('Sprawdź, co zniknie. Nic nie jest usuwane przed kliknięciem przycisku na dole. Tego nie da się cofnąć – przed dużym usuwaniem zrób kopię bazy (Ustawienia → Eksport i czyszczenie).') ?></p>

            <h6><?= te('Wykryte hosty') ?>: <?= count($plan['hosts']) ?></h6>
            <p class="small text-muted"><?= e(implode(', ', array_slice(array_map(fn ($h) => $h['ip'] . ($h['hostname'] ? ' (' . $h['hostname'] . ')' : ''), $plan['hosts']), 0, 60))) ?><?= count($plan['hosts']) > 60 ? ' …' : '' ?></p>

            <h6><?= te('Hosty wykryte wyłącznie przez usuwane urządzenia') ?>: <?= count($plan['only_via']) ?></h6>
            <p class="small text-muted"><?= $plan['only_via'] ? e(implode(', ', array_slice(array_map(fn ($h) => (string) $h['ip'], $plan['only_via']), 0, 60))) . (count($plan['only_via']) > 60 ? ' …' : '') : te('brak') ?></p>

            <h6><?= te('Elementy ewidencji') ?>: <?= count($plan['elements']) ?></h6>
            <?php if ($plan['elements']): ?>
                <table class="table table-sm">
                    <thead><tr><th style="width:2.5rem"><input type="checkbox" checked onclick="this.closest('table').querySelectorAll('tbody input:not(:disabled)').forEach(c => c.checked = this.checked)"></th><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Dlaczego na liście') ?></th><th><?= te('Zniknie razem z nim') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($plan['elements'] as $key => $c): ?>
                        <tr>
                            <td><input type="checkbox" name="elements[]" value="<?= e($key) ?>" <?= $c['can'] ? 'checked' : 'disabled' ?>></td>
                            <td><?= entity_link($c['type'], (int) $c['id'], $c['label']) ?><?= $c['can'] ? '' : ' <span class="small text-muted">(' . te('brak prawa usuwania') . ')</span>' ?></td>
                            <td><?= e($c['kind']) ?></td>
                            <td class="small text-muted"><?= e($c['why']) ?></td>
                            <td class="small"><?= $c['children'] ? e(implode(', ', array_slice(array_map(fn ($item) => ($types[$item[0]][1] ?? $item[0]) . ' ' . row_label((int) $item[1], $item[0], $types[$item[0]][0] ?? 'name', false), $c['children']), 0, 10))) . (count($c['children']) > 10 ? ' …' : '') : '' ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            <?php else: ?><p class="small text-muted"><?= te('brak') ?></p><?php endif; ?>

            <h6><?= te('Dostępy skanujące (login i hasło)') ?>: <?= count($plan['targets']) ?></h6>
            <p class="small text-muted"><?= $plan['targets'] ? e(implode(', ', array_slice(array_map(fn ($t) => ($t['name'] ?: $t['host']) . ' – ' . strtoupper((string) $t['connection_type']) . ' ' . $t['host'], $plan['targets']), 0, 40))) : te('brak') ?></p>
            <p class="small"><?= te('Dane dostępowe na agentach relay dla tych adresów') ?>: <?= (int) $plan['relay_credentials'] ?> · <?= te('Raporty zainstalowanych agentów') ?>: <?= count($plan['agents']) ?><?= $plan['agents'] ? ' <span class="text-muted">(' . e(implode(', ', array_slice(array_map(fn ($a) => $a['hostname'] . ' ' . $a['ip_address'], $plan['agents']), 0, 20))) . ')</span>' : '' ?></p>
            <?php if ($plan['agents']): ?><p class="small text-muted"><?= te('Stary agent, jeśli nadal działa na hoście, zostanie zablokowany, żeby nie wrócił ze starą adresacją. Dodanie urządzenia do skanowania na nowo zdejmuje blokadę.') ?></p><?php endif; ?>

            <?php if ($plan['relay_agents']): ?>
                <h6 class="text-danger"><?= te('Agenci relay zainstalowani na usuwanych hostach') ?></h6>
                <p class="small text-muted"><?= te('Bez agenta relay jego sieci nie będą skanowane. Zaznacz tylko wtedy, gdy ten agent też ma zniknąć – nowego zainstalujesz z „Agenty relay”.') ?></p>
                <?php foreach ($plan['relay_agents'] as $agentId => $r): ?>
                    <div class="custom-control custom-checkbox"><input class="custom-control-input" type="checkbox" name="relay_agents[]" value="<?= e((string) $agentId) ?>" id="pr-<?= e(md5((string) $agentId)) ?>"><label class="custom-control-label" for="pr-<?= e(md5((string) $agentId)) ?>"><?= e(relay_agent_label((string) $agentId) . ' (' . $r['address'] . ')') ?></label></div>
                <?php endforeach; ?>
            <?php endif; ?>

            <h6 class="mt-3"><?= te('Adresacja') ?></h6>
            <p class="small"><?= te('Wpisy adresów IP w sieciach (IPAM)') ?>: <?= (int) $plan['addresses'] ?></p>
            <?php if ($plan['networks']): ?>
                <p class="small text-muted"><?= te('Sieci, w których po usunięciu nic nie zostanie (żaden host, element ani wpis adresu):') ?></p>
                <table class="table table-sm">
                    <thead><tr><th style="width:2.5rem"><input type="checkbox" checked onclick="this.closest('table').querySelectorAll('tbody input').forEach(c => c.checked = this.checked)"></th><th><?= te('Sieć') ?></th><th>CIDR</th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($plan['networks'] as $netId => $net): ?>
                        <tr><td><input type="checkbox" name="networks[]" value="<?= (int) $netId ?>" checked></td><td><?= entity_link('networks', (int) $netId, (string) $net['name']) ?></td><td><code><?= e((string) $net['cidr']) ?></code></td><td class="small text-muted"><?= $net['auto'] ? te('utworzona automatycznie') : te('dodana ręcznie') ?></td></tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            <?php else: ?><p class="small text-muted"><?= te('Żadna sieć nie zostanie pusta.') ?></p><?php endif; ?>

            <div class="custom-control custom-checkbox mt-3 mb-3"><input class="custom-control-input" type="checkbox" id="purge-sure" name="sure" value="1" required><label class="custom-control-label" for="purge-sure"><?= te('Rozumiem, że zaznaczone dane znikną na stałe.') ?></label></div>
            <a class="btn btn-default" href="index.php?page=discovery"><?= te('Anuluj') ?></a>
            <button class="btn btn-danger"><i class="fas fa-trash mr-1"></i><?= te('Usuń na stałe') ?></button>
        </form>
    </div>
    <?php
    return (string) ob_get_clean();
}
