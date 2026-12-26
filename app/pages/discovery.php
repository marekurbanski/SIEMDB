<?php

/**
 * Wykryte hosty: wynik skanu otoczenia (ping z urządzeń, porty z portalu, zgadnięty system).
 * Tu przypuszczenia się potwierdza, a nieznane hosty zamienia w elementy ewidencji albo ignoruje.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (permission_block_restricted(t('Wykryte hosty'), 'discovery')) {
    return;
}

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}
$csrf = $_SESSION['csrf'];
$pdo = db();
$canManage = user_has('manage_inventory');
$kinds = discovery_kinds();
$elementTypes = [
    'virtual_machines' => [t('Maszyna VM'), 'name'],
    'physical_servers' => [t('Serwer fizyczny'), 'hostname'],
    'network_devices' => [t('Urządzenie sieciowe'), 'name'],
    'hypervisors' => [t('Wirtualizator'), 'name'],
];

function discovery_flash(string $class, string $text): void
{
    $_SESSION['discovery_flash'] = ['class' => $class, 'text' => $text];
}

/**
 * Pola, które skan głęboki może wpisać zamiast obecnych danych: [klucz => ['label', 'now', 'scan']] - tylko te, które się różnią.
 */
function discovery_release_fields(array $host): array
{
    $facts = json_decode((string) ($host['deep_json'] ?? ''), true) ?: [];
    $kinds = discovery_kinds();
    $candidates = [
        'os' => [t('System'), (string) $host['os_guess'], trim((string) ($host['deep_os'] ?? ''))],
        'kind' => [t('Rodzaj'), $kinds[(string) $host['device_kind']] ?? '', trim((string) ($host['deep_kind'] ?? '')) === '' ? '' : ($kinds[(string) $host['deep_kind']] ?? (string) $host['deep_kind'])],
        'vendor' => [t('Producent'), (string) ($host['device_vendor'] ?? ''), deepscan_vendor_guess($facts)],
        'hostname' => [t('Nazwa hosta (SNMP)'), (string) $host['hostname'], trim((string) ($facts['snmp']['sys_name'] ?? ''))],
    ];
    $out = [];
    foreach ($candidates as $key => [$label, $now, $scan]) {
        if ($scan !== '' && $scan !== $now) {
            $out[$key] = ['label' => $label, 'now' => $now, 'scan' => $scan];
        }
    }
    return $out;
}

/**
 * Wirtualizator, z którego pochodzi host: przez maszynę wirtualną powiązaną z hostem, a gdy hosta nikt jeszcze nie powiązał -
 * po adresie MAC albo IP karty maszyny odczytanej ze skanu wirtualizatora. Zwraca gotowy HTML (pusty, gdy to nie maszyna wirtualna).
 */
function discovery_host_hypervisor_html(PDO $pdo, array $host): string
{
    $sql = 'SELECT vm.id, vm.name, vm.hypervisor_id FROM virtual_machines vm ';
    $how = '';
    $vm = null;
    if (($host['entity_type'] ?? '') === 'virtual_machines') {
        $stmt = $pdo->prepare($sql . 'WHERE vm.id = ?');
        $stmt->execute([(int) $host['entity_id']]);
        $vm = $stmt->fetch() ?: null;
    } elseif (empty($host['entity_type'])) {
        $mac = strtolower((string) ($host['mac'] ?? ''));
        if ($mac !== '' && discovery_mac_usable($mac)) {
            $stmt = $pdo->prepare($sql . 'JOIN virtual_machine_networks n ON n.virtual_machine_id = vm.id WHERE LOWER(n.mac_address) = ? ORDER BY vm.id LIMIT 2');
            $stmt->execute([$mac]);
            $rows = $stmt->fetchAll();
            if (count($rows) === 1) {
                $vm = $rows[0];
                $how = t('po adresie MAC karty');
            }
        }
        if (!$vm) {
            $stmt = $pdo->prepare($sql . 'LEFT JOIN virtual_machine_networks n ON n.virtual_machine_id = vm.id WHERE vm.ip_address = ? OR n.ip_address = ? GROUP BY vm.id, vm.name, vm.hypervisor_id ORDER BY vm.id LIMIT 2');
            $stmt->execute([(string) $host['ip'], (string) $host['ip']]);
            $rows = $stmt->fetchAll();
            if (count($rows) === 1) {
                $vm = $rows[0];
                $how = t('po adresie IP');
            }
        }
    }
    if (!$vm || (int) $vm['hypervisor_id'] <= 0) {
        return '';
    }
    $html = entity_link('hypervisors', (int) $vm['hypervisor_id']);
    if ($how !== '') {
        $html .= ' <span class="text-muted small">– ' . tf('maszyna {id} rozpoznana {how} (host nie jest jeszcze z nią powiązany)', ['id' => entity_link('virtual_machines', (int) $vm['id']), 'how' => $how]) . '</span>';
    }
    return $html;
}


/** Tworzy element ewidencji z wykrytego hosta i zwraca jego id. */
function discovery_create_element(PDO $pdo, array $host, string $type, string $name): int
{
    $note = t('Utworzone z wykrytego hosta') . ' ' . $host['ip'] . ' (' . date('Y-m-d') . ').'
         . ($host['os_guess'] ? ' System: ' . $host['os_guess'] . ($host['os_confidence'] === 'confirmed' ? '' : ' (' . t('przypuszczenie') . ')') . '.' : '')
         . ($host['description'] ? ' ' . t('Opis w routerze') . ': ' . $host['description'] . '.' : '');
    $network = network_for_ip($host['ip']);

    if ($type === 'network_devices') {
        $devType = in_array($host['device_kind'], ['router', 'firewall'], true) ? $host['device_kind'] : 'switch';
        $pdo->prepare('INSERT INTO network_devices (rack_id, name, hostname, type, vendor, management_ip, notes) VALUES (NULL, ?, ?, ?, ?, ?, ?)')
            ->execute([$name, $host['hostname'] ?: $name, $devType, vendor_canonical($host['device_vendor'] ?? '', $host['os_guess'], $host['vendor']) ?: ($host['vendor'] ?: null), $host['ip'], $note]);
        return (int) $pdo->lastInsertId();
    }
    if ($type === 'physical_servers') {
        $pdo->prepare('INSERT INTO physical_servers (rack_id, hostname, vendor, management_ip, notes) VALUES (NULL, ?, ?, ?, ?)')
            ->execute([$name, vendor_canonical($host['device_vendor'] ?? '', $host['os_guess']) ?: ($host['vendor'] ?: null), $host['ip'], $note]);
        $id = (int) $pdo->lastInsertId();
        if ($network) {
            $pdo->prepare('INSERT INTO physical_server_networks (physical_server_id, network_id, interface_name, ip_address, mac_address, notes) VALUES (?, ?, ?, ?, ?, ?)')
                ->execute([$id, (int) $network['id'], null, $host['ip'], $host['mac'] ?: null, 'Z wykrytego hosta.']);
        }
        return $id;
    }
    if ($type === 'virtual_machines') {
        $osType = ['windows' => 'windows', 'linux' => 'linux'][$host['device_kind']] ?? (stripos((string) $host['os_guess'], 'windows') !== false ? 'windows' : (stripos((string) $host['os_guess'], 'linux') !== false ? 'linux' : 'other'));
        $pdo->prepare('INSERT INTO virtual_machines (hypervisor_id, vlan_id, name, os_type, ip_address, guest_os, notes) VALUES (?, NULL, ?, ?, ?, ?, ?)')
            ->execute([agent_default_hypervisor_id($pdo), $name, $osType, $host['ip'], $host['os_confidence'] === 'confirmed' ? ($host['os_guess'] ?: null) : null, $note . ' Zweryfikuj wirtualizator.']);
        $id = (int) $pdo->lastInsertId();
        if ($network) {
            $pdo->prepare('INSERT INTO virtual_machine_networks (virtual_machine_id, network_id, interface_name, ip_address, mac_address, notes) VALUES (?, ?, ?, ?, ?, ?)')
                ->execute([$id, (int) $network['id'], null, $host['ip'], $host['mac'] ?: null, 'Z wykrytego hosta.']);
        }
        return $id;
    }
    throw new RuntimeException(t('Nie można utworzyć elementu tego rodzaju.'));
}

/**
 * Host powiązany z maszyną wirtualną, który jest routerem / switchem / firewallem (np. MikroTik CHR na ESXi):
 * przepina hosta na urządzenie sieciowe - istniejące z tym samym adresem zarządzania albo nowe. Maszyna zostaje
 * w ewidencji (nadal działa na wirtualizatorze), oba elementy dostają w notatkach odsyłacz do siebie.
 * Zwraca [id urządzenia, czy utworzone] albo null, gdy host nie spełnia warunków.
 */
function discovery_move_to_netdev(PDO $pdo, array $host): ?array
{
    $kind = (string) $host['device_kind'];
    if (($host['entity_type'] ?? '') !== 'virtual_machines' || (int) $host['entity_id'] <= 0 || !in_array($kind, ['router', 'switch', 'firewall'], true)) {
        return null;
    }
    $vmId = (int) $host['entity_id'];
    $vmName = row_label($vmId, 'virtual_machines', 'name', false);
    $stmt = $pdo->prepare('SELECT id FROM network_devices WHERE management_ip = ? ORDER BY id LIMIT 1');
    $stmt->execute([$host['ip']]);
    $deviceId = (int) ($stmt->fetchColumn() ?: 0);
    $created = false;
    if ($deviceId === 0) {
        $deviceId = discovery_create_element($pdo, $host, 'network_devices', mb_substr($vmName !== '' ? $vmName : ((string) $host['hostname'] ?: (string) $host['ip']), 0, 190));
        $created = true;
    }
    $pdo->prepare('UPDATE network_devices SET type = ?, notes = CONCAT_WS("\n", NULLIF(notes, ""), ?) WHERE id = ?')
        ->execute([$kind, 'Działa jako maszyna wirtualna: ' . ($vmName !== '' ? $vmName : '#' . $vmId) . ' (ID ' . $vmId . ').', $deviceId]);
    $pdo->prepare('UPDATE virtual_machines SET notes = CONCAT_WS("\n", NULLIF(notes, ""), ?) WHERE id = ?')
        ->execute(['Urządzenie sieciowe w ewidencji: ' . row_label($deviceId, 'network_devices', 'name', false) . ' (ID ' . $deviceId . ').', $vmId]);
    discovery_attach_element($pdo, $host, 'network_devices', $deviceId);
    return [$deviceId, $created];
}

/** Komunikat po przeniesieniu hosta z maszyny wirtualnej do urządzeń sieciowych. */
function discovery_moved_text(array $moved): string
{
    [$deviceId, $created] = $moved;
    $name = row_label($deviceId, 'network_devices', 'name', false);
    return $created
        ? t('Utworzono urządzenie sieciowe „{name}” i powiązano z nim host. Maszyna wirtualna zostaje w ewidencji z odsyłaczem do urządzenia.', ['name' => $name])
        : t('Host powiązano z istniejącym urządzeniem sieciowym „{name}” (ten sam adres zarządzania). Maszyna wirtualna zostaje w ewidencji z odsyłaczem do urządzenia.', ['name' => $name]);
}

/* ---------- Akcje ---------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $hostId = (int) ($_POST['host_id'] ?? 0);
    $action = (string) ($_POST['action'] ?? '');
    $back = 'index.php?page=discovery' . (!empty($_POST['return_status']) ? '&status=' . rawurlencode((string) $_POST['return_status']) : '');
    $backHost = $back . (str_contains($back, '?') ? '&' : '?') . 'host=' . $hostId . '#host-form';

    if (!$canManage) {
        discovery_flash('warning', t('Nie masz uprawnienia do zarządzania wykrytymi hostami.'));
        redirect($back);
    }
    if (!hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        discovery_flash('danger', t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
        redirect($back);
    }

    $listBack = $back . ((int) ($_POST['return_source'] ?? 0) !== 0 ? '&source=' . (int) $_POST['return_source'] : '');
    // Usuwanie hurtem: najpierw podgląd (lista w sesji), potem potwierdzenie.
    if ($action === 'bulk' && ($_POST['op'] ?? '') === 'purge') {
        $ids = array_slice(array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_POST['ids'] ?? '')))))), 0, DISCOVERY_PURGE_MAX);
        if (!$ids || !user_has('manage_inventory')) {
            discovery_flash('warning', t('Zaznacz hosty do usunięcia.'));
            redirect($listBack);
        }
        $_SESSION['discovery_purge_ids'] = $ids;
        redirect('index.php?page=discovery&view=purge');
    }
    if ($action === 'purge_confirm') {
        $ids = array_slice(array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_POST['ids'] ?? '')))))), 0, DISCOVERY_PURGE_MAX);
        if (!$ids || empty($_POST['sure']) || !user_has('manage_inventory')) {
            discovery_flash('warning', t('Nic nie usunięto – zaznacz potwierdzenie na dole podglądu.'));
            redirect('index.php?page=discovery' . ($ids ? '&view=purge' : ''));
        }
        try {
            $result = discovery_purge_run($pdo, discovery_purge_plan($pdo, $ids), $_POST);
            unset($_SESSION['discovery_purge_ids']);
            discovery_flash('warning', $result);
        } catch (Throwable $e) {
            discovery_flash('danger', td($e->getMessage()));
        }
        redirect('index.php?page=discovery&status=all');
    }
    if ($action === 'bulk' && ($_POST['op'] ?? '') === 'merge') {
        $ids = array_slice(array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_POST['ids'] ?? '')))))), 0, 60);
        if (count($ids) < 2) {
            discovery_flash('warning', t('Do scalenia zaznacz przynajmniej dwa hosty.'));
            redirect($listBack);
        }
        redirect('index.php?page=hostmerge&ids=' . implode(',', $ids) . '#manual');
    }
    if ($action === 'bulk') {
        $result = discovery_assign_bulk($pdo, explode(',', (string) ($_POST['ids'] ?? '')), (string) ($_POST['op'] ?? ''), $_POST);
        if ($result['error'] !== null) {
            discovery_flash('danger', $result['error']);
        } else {
            discovery_flash('success', t('Zmiana hurtowa: {what}. Zmienione hosty', ['what' => $result['what']]) . ': ' . $result['changed']
                 . ($result['unchanged'] > 0 ? ', ' . t('bez zmian (już tak miały)') . ': ' . $result['unchanged'] : '')
                 . ($result['skipped'] > 0 ? ', ' . t('pominięte (brak prawa edycji elementu albo host już nie istnieje)') . ': ' . $result['skipped'] : '') . '.');
        }
        redirect($listBack);
    }

    // Login i hasło z karty elementu ewidencji (Przegląd → Skanowanie tego urządzenia): element trafia do „Agentów skanujących”.
    if ($action === 'entity_scan_add') {
        $type = (string) ($_POST['entity_type'] ?? '');
        $entityId = (int) ($_POST['entity_id'] ?? 0);
        $returnTo = in_array($type, SCAN_ACCESS_ENTITY_TYPES, true) ? 'index.php?page=entity&type=' . $type . '&action=edit&id=' . $entityId . '#tab-overview' : $back;
        try {
            scan_access_entity_add($pdo, $type, $entityId, $_POST);
            $_SESSION['entity_notice'] = t('Dodano dostęp do skanowania. Urządzenie jest w „Agentach skanujących”; wynik skanu pojawi się w karcie „Skanowanie tego urządzenia”.');
        } catch (Throwable $e) {
            $_SESSION['entity_error'] = td($e->getMessage());
        }
        redirect($returnTo);
    }

    // "Skanuj głęboko teraz" / znacznik z karty elementu ewidencji: adres może jeszcze nie być na liście wykrytych hostów.
    if ($action === 'deep_entity') {
        $type = (string) ($_POST['entity_type'] ?? '');
        $entityId = (int) ($_POST['entity_id'] ?? 0);
        $ip = trim((string) ($_POST['ip'] ?? ''));
        $returnTo = isset($elementTypes[$type]) ? 'index.php?page=entity&type=' . $type . '&action=edit&id=' . $entityId . '#tab-' . ($type === 'virtual_machines' ? 'vm-ports' : 'ports') : $back;
        try {
            if (!isset($elementTypes[$type]) || !in_array($ip, deepscan_entity_ips($pdo, $type, $entityId), true)) {
                throw new RuntimeException(t('Ten adres nie należy do elementu.'));
            }
            $row = deepscan_host_for_entity($pdo, $type, $entityId, $ip);
            if (!$row) {
                throw new RuntimeException(t('Skan głęboki działa tylko dla zwykłych adresów IPv4 hostów.'));
            }
            $mode = (string) ($_POST['mode'] ?? 'now');
            if ($mode === 'on' || $mode === 'off') {
                $pdo->prepare('UPDATE discovered_hosts SET deep_scan = ? WHERE id = ?')->execute([$mode === 'on' ? 1 : 0, (int) $row['id']]);
                if ($mode === 'on') {
                    deepscan_kick();
                }
            } else {
                deepscan_request($pdo, [(int) $row['id']]);
            }
        } catch (Throwable $e) {
            discovery_flash('danger', td($e->getMessage()));
            redirect($back);
        }
        redirect($returnTo);
    }

    try {
        $host = discovery_load_host($hostId);
        if (!$host) {
            throw new RuntimeException(t('Nie znaleziono hosta.'));
        }

        if ($action === 'snmp_add') {
            $targetId = deepscan_snmp_add($pdo, $host);
            discovery_flash('success', t('Dodano hosta {ip} do „Agenty skanujące” (SNMP) i zlecono pierwszy skan – wynik pojawi się tam w kolumnie „Status”, a po skanie host zostanie powiązany z urządzeniem w ewidencji.', ['ip' => $host['ip']]));
            redirect($backHost);
        }

        if ($action === 'deep_now' || $action === 'deep_on' || $action === 'deep_off') {
            if (!deepscan_possible($host)) {
                throw new RuntimeException(t('Skan głęboki wykonuje portal, więc działa tylko dla adresów IPv4 hostów widzianych przez portal.'));
            }
            if ($action === 'deep_now') {
                deepscan_request($pdo, [$hostId]);
                discovery_flash('info', t('Zlecono skan głęboki hosta {ip}. Trwa zwykle od kilkunastu sekund do kilku minut - wynik pojawi się w karcie hosta po odświeżeniu strony.', ['ip' => $host['ip']]));
            } else {
                $pdo->prepare('UPDATE discovered_hosts SET deep_scan = ? WHERE id = ?')->execute([$action === 'deep_on' ? 1 : 0, $hostId]);
                if ($action === 'deep_on') {
                    deepscan_kick();
                }
                discovery_flash('info', $action === 'deep_on' ? t('Włączono skan głęboki hosta {ip} - będzie powtarzany zgodnie z Ustawieniami.', ['ip' => $host['ip']]) : t('Wyłączono skan głęboki hosta') . ' ' . $host['ip'] . '.');
            }
            redirect(!empty($_POST['from_list']) ? $listBack : $backHost);
        }

        // Szybkie potwierdzenie z listy (dwuklik na "Rodzaj / system" albo "Pewność") - wraca na listę.
        if ($action === 'quick_confirm' || $action === 'confirm') {
            device_write_source('manual');
        }
        if ($action === 'quick_confirm') {
            $kind = (string) ($_POST['device_kind'] ?? '');
            if (!isset($kinds[$kind])) {
                throw new RuntimeException(t('Wybierz rodzaj z listy.'));
            }
            $os = trim((string) ($_POST['os_guess'] ?? ''));
            if ($kind === '' && $os === '') {
                throw new RuntimeException(t('Wybierz rodzaj albo wpisz system - nie ma czego potwierdzić.'));
            }
            // rodzaj "- nie wiem -" czyści rodzaj, zostaje sam system
            $pdo->prepare('UPDATE discovered_hosts SET device_kind = NULL WHERE id = ? AND ? = ""')->execute([$hostId, $kind]);
            $host = discovery_load_host($hostId);
            $changed = discovery_guess_confirm($pdo, $host, $kind !== '' ? $kind : null, $os);
            device_manual_save($pdo, 'discovered_hosts', $hostId, $host, discovery_load_host($hostId) ?? []);
            discovery_flash('success', $changed ? t('Potwierdzono host {ip}: {os}. Kolejne skany tego nie nadpiszą.', ['ip' => $host['ip'], 'os' => trim(($kind !== '' ? $kinds[$kind] : '') . ($os !== '' ? ' · ' . $os : ''), ' ·')]) : t('Host {ip} był już potwierdzony z tymi danymi.', ['ip' => $host['ip']]));
            redirect($listBack);
        }
        if ($action === 'quick_unconfirm') {
            discovery_guess_unconfirm($pdo, $host);
            discovery_flash('info', t('Cofnięto potwierdzenie hosta {ip} - rodzaj i system zostaną ponownie ocenione przy kolejnym skanie.', ['ip' => $host['ip']]));
            redirect($listBack);
        }

        // Dopisanie dostępu: host trafia na listę skanowanych urządzeń (skan przy najbliższym przebiegu albo od razu w tle).
        if ($action === 'add_scan') {
            $targetId = discovery_scan_add($pdo, $host, $_POST);
            if (!empty($_POST['scan_now']) && scan_scheduler_alive() && scan_queue_request($targetId)) {
                discovery_flash('success', t('Host {ip} dodany do skanowania. Skan uruchomi się w tle w ciągu kilku sekund – wynik zobaczysz w „Agenty skanujące”.', ['ip' => $host['ip']]));
            } elseif (!empty($_POST['scan_now'])) {
                $scan = scan_run_target($targetId);     // harmonogram nie działa - skan od ręki
                discovery_flash($scan['status'] === 'error' ? 'danger' : ($scan['status'] === 'warning' ? 'warning' : 'success'), t('Host {ip} dodany do skanowania i przeskanowany', ['ip' => $host['ip']]) . ': ' . $scan['message']);
            } else {
                discovery_flash('success', t('Host {ip} dodany do skanowania – zostanie przeskanowany przy najbliższym skanie wszystkich urządzeń.', ['ip' => $host['ip']]));
            }
            redirect($back . '&host=' . $hostId . '#host-scan');
        }

        if ($action === 'assign') {
            discovery_assign_save($pdo, $host, $_POST);
            discovery_flash('success', t('Zapisano przypisanie hosta') . ' ' . $host['ip'] . '.');
            redirect($backHost);
        }

        if ($action === 'confirm') {
            $kind = (string) ($_POST['device_kind'] ?? '');
            $pdo->prepare('UPDATE discovered_hosts SET hostname = ?, hostname_source = IF(? = COALESCE(hostname, ""), hostname_source, "ręcznie"), os_guess = ?, device_kind = ?, notes = ?, os_confidence = "confirmed", guess_reason = ?, confirmed_by = ?, confirmed_at = NOW() WHERE id = ?')
                ->execute([
                    trim((string) ($_POST['hostname'] ?? '')) ?: null,
                    trim((string) ($_POST['hostname'] ?? '')),
                    mb_substr(trim((string) ($_POST['os_guess'] ?? '')), 0, 120) ?: null,
                    isset($kinds[$kind]) && $kind !== '' ? $kind : null,
                    trim((string) ($_POST['notes'] ?? '')) ?: null,
                    'potwierdzone przez: ' . (current_user()['name'] ?? ''),
                    (int) (current_user()['id'] ?? 0),
                    $hostId,
                ]);
            if (!empty($host['entity_type']) && !empty($host['entity_id'])) {
                vendor_fill_empty($pdo, (string) $host['entity_type'], (int) $host['entity_id']);
            }
            $moved = discovery_move_to_netdev($pdo, discovery_load_host($hostId) ?? $host);
            // ręczna zmiana nazwy / systemu / rodzaju obowiązuje we wszystkich wpisach tego urządzenia
            device_manual_save($pdo, 'discovered_hosts', $hostId, $host, discovery_load_host($hostId) ?? []);
            discovery_flash('success', t('Potwierdzono dane hosta {ip}. Kolejne skany ich nie nadpiszą.', ['ip' => $host['ip']])
                . ($moved ? ' ' . discovery_moved_text($moved) : ''));
            redirect($backHost);
        }
        if ($action === 'move_netdev') {
            $moved = discovery_move_to_netdev($pdo, $host);
            if (!$moved) {
                throw new RuntimeException(t('Przeniesienie do urządzeń sieciowych działa tylko dla hosta powiązanego z maszyną wirtualną i oznaczonego jako router, switch albo firewall.'));
            }
            discovery_flash('success', discovery_moved_text($moved));
            redirect($backHost);
        }
        if ($action === 'release_entity' || $action === 'keep_entity') {
            if ($action === 'release_entity') {
                $facts = json_decode((string) ($host['deep_json'] ?? ''), true) ?: [];
                $chosen = array_values(array_intersect(array_map('strval', (array) ($_POST['fields'] ?? [])), ['os', 'kind', 'vendor', 'hostname']));
                $available = discovery_release_fields($host);
                $chosen = array_values(array_filter($chosen, fn ($key) => isset($available[$key])));
                if (!$chosen) {
                    discovery_flash('warning', t('Nie zaznaczono żadnego pola do nadpisania.'));
                    redirect($backHost);
                }
                $set = ["deep_override = 1", "os_confidence = 'guess'", "confirmed_by = NULL", "confirmed_at = NULL", "guess_reason = CONCAT('skan głęboki: ', COALESCE(deep_reason, ''))"];
                $params = [];
                if (in_array('os', $chosen, true)) {
                    $set[] = 'os_guess = ?';
                    $params[] = mb_substr((string) $host['deep_os'], 0, 120);
                }
                if (in_array('kind', $chosen, true)) {
                    $set[] = 'device_kind = ?';
                    $params[] = (string) $host['deep_kind'];
                }
                if (in_array('vendor', $chosen, true)) {
                    $set[] = 'device_vendor = ?';
                    $params[] = deepscan_vendor_guess($facts);
                }
                if (in_array('hostname', $chosen, true)) {
                    $set[] = "hostname = ?, hostname_source = 'SNMP (sysName)'";
                    $params[] = mb_substr((string) $facts['snmp']['sys_name'], 0, 190);
                }
                $params[] = $hostId;
                $pdo->prepare('UPDATE discovered_hosts SET ' . implode(', ', $set) . ' WHERE id = ?')->execute($params);
                discovery_flash('info', t('Nadpisano ze skanu głębokiego: {chosen}. Ewidencja nie nadpisze tych danych, dopóki nie wrócisz do danych z ewidencji.', ['chosen' => implode(', ', array_map(fn ($key) => $available[$key]['label'], $chosen))]));
            } else {
                $pdo->prepare('UPDATE discovered_hosts SET deep_override = 2, os_confidence = \'guess\', confirmed_by = NULL, confirmed_at = NULL WHERE id = ?')->execute([$hostId]);
                discovery_flash('info', t('Wrócono do danych z ewidencji dla hosta {ip} - zastosują się przy odświeżeniu strony.', ['ip' => $host['ip']]));
            }
            redirect($backHost);
        }
        if ($action === 'unconfirm') {
            $pdo->prepare('UPDATE discovered_hosts SET os_confidence = "guess", confirmed_by = NULL, confirmed_at = NULL, guess_reason = NULL WHERE id = ?')->execute([$hostId]);
            discovery_flash('info', t('Cofnięto potwierdzenie - system i rodzaj zostaną ponownie ocenione przy kolejnym skanie.'));
            redirect($backHost);
        }
        if ($action === 'ignore' || $action === 'restore') {
            $status = $action === 'ignore' ? 'ignored' : ($host['entity_type'] ? 'known' : 'new');
            $pdo->prepare('UPDATE discovered_hosts SET status = ? WHERE id = ?')->execute([$status, $hostId]);
            discovery_flash('info', $action === 'ignore' ? t('Host {ip} jest ignorowany (bez sprawdzania portów).', ['ip' => $host['ip']]) : t('Przywrócono host') . ' ' . $host['ip'] . '.');
            redirect($action === 'ignore' ? $back : $backHost);
        }
        if ($action === 'recheck_ports') {
            $pdo->prepare('UPDATE discovered_hosts SET ports_probed_at = NULL WHERE id = ?')->execute([$hostId]);
            discovery_flash('info', t('Porty hosta {ip} zostaną sprawdzone przy najbliższym skanie urządzenia, które go widzi.', ['ip' => $host['ip']]));
            redirect($backHost);
        }
        if ($action === 'link') {
            [$type, $elementId] = array_pad(explode(':', (string) ($_POST['element'] ?? ''), 2), 2, '0');
            if (!isset($elementTypes[$type]) || (int) $elementId <= 0 || row_label((int) $elementId, $type, $elementTypes[$type][1], false) === '') {
                throw new RuntimeException(t('Wybierz element z listy.'));
            }
            discovery_attach_element($pdo, $host, $type, (int) $elementId);
            discovery_flash('success', t('Powiązano host {ip} z elementem ewidencji.', ['ip' => $host['ip']]));
            redirect($backHost);
        }
        if ($action === 'unlink') {
            $pdo->prepare('UPDATE discovered_hosts SET entity_type = NULL, entity_id = NULL, status = "new" WHERE id = ?')->execute([$hostId]);
            $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = NULL, physical_server_id = NULL, hypervisor_id = NULL, network_device_id = NULL WHERE source = "scan" AND discovered_host_id = ?')->execute([$hostId]);
            discovery_flash('info', t('Usunięto powiązanie hosta {ip} z elementem (sam element zostaje w ewidencji).', ['ip' => $host['ip']]));
            redirect($backHost);
        }
        if ($action === 'create') {
            $type = (string) ($_POST['element_type'] ?? '');
            $name = mb_substr(trim((string) ($_POST['element_name'] ?? '')), 0, 190);
            if (!in_array($type, ['virtual_machines', 'physical_servers', 'network_devices'], true)) {
                throw new RuntimeException(t('Wybierz rodzaj elementu.'));
            }
            if ($name === '') {
                throw new RuntimeException(t('Podaj nazwę elementu.'));
            }
            if ($host['entity_type']) {
                throw new RuntimeException(t('Ten host jest już powiązany z elementem.'));
            }
            $elementId = discovery_create_element($pdo, $host, $type, $name);
            discovery_attach_element($pdo, $host, $type, $elementId);
            discovery_flash('success', t('Utworzono element „{name}” i powiązano go z hostem', ['name' => $name]) . ' ' . $host['ip'] . '.');
            redirect('index.php?page=discovery&status=all&host=' . $hostId . '#host-form');
        }
        if ($action === 'delete') {
            // Zaznaczone w oknie elementy ewidencji znikają razem z hostem (każdy z tym, co należy tylko do niego).
            $wanted = array_map('strval', (array) ($_POST['elements'] ?? []));
            $removed = [];
            foreach (discovery_delete_candidates($pdo, $host) as $c) {
                if (!in_array($c['type'] . ':' . $c['id'], $wanted, true) || !$c['can']) {
                    continue;
                }
                $def = entity_definition($c['type']);
                if (!$def) {
                    continue;
                }
                delete_entity_with_dependencies($c['type'], (int) $c['id'], $def);
                $removed[] = $c['kind'] . ' „' . $c['label'] . '”';
            }
            if ($removed) {
                log_event('inventory', 'host_delete', 'Usunięto wykryty host ' . $host['ip'] . ' razem z elementami: ' . implode(', ', $removed), 'warning', ['host_id' => $hostId]);
            }
            $pdo->prepare('DELETE FROM discovered_host_observations WHERE discovered_host_id = ?')->execute([$hostId]);
            $pdo->prepare('DELETE FROM discovered_ports WHERE source = "scan" AND discovered_host_id = ?')->execute([$hostId]);
            discovery_assign_forget($pdo, $hostId);
            $pdo->prepare('DELETE FROM discovered_host_aliases WHERE discovered_host_id = ?')->execute([$hostId]);
            $pdo->prepare('DELETE FROM discovered_hosts WHERE id = ?')->execute([$hostId]);
            discovery_flash('warning', t('Usunięto wpis hosta {ip} (pojawi się ponownie, jeśli urządzenie znów go zobaczy).', ['ip' => $host['ip']])
                . ($removed ? ' ' . t('Usunięto też z ewidencji: {list}.', ['list' => implode(', ', $removed)]) : ''));
            redirect($back);
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    } catch (Throwable $e) {
        discovery_flash('danger', td($e->getMessage()));
        redirect(str_starts_with($action, 'quick_') ? $listBack : ($hostId ? $backHost : $back));
    }
}

/* ---------- Dane ---------- */

// Podgląd usuwania hurtem (zaznaczone hosty z sesji).
if (($_GET['view'] ?? '') === 'purge') {
    $purgeIds = (array) ($_SESSION['discovery_purge_ids'] ?? []);
    if (!$purgeIds || !user_has('manage_inventory')) {
        redirect('index.php?page=discovery');
    }
    $purgeMessage = '';
    if (!empty($_SESSION['discovery_flash'])) {
        $purgeMessage = '<div class="alert alert-' . e($_SESSION['discovery_flash']['class']) . '">' . e($_SESSION['discovery_flash']['text']) . '</div>';
        unset($_SESSION['discovery_flash']);
    }
    render_layout(t('Wykryte hosty'), $purgeMessage . render_discovery_purge_preview(discovery_purge_plan($pdo, $purgeIds), $csrf), 'discovery');
    return;
}

$message = '';
if (!empty($_SESSION['discovery_flash'])) {
    $flash = $_SESSION['discovery_flash'];
    unset($_SESSION['discovery_flash']);
    $message = '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>';
}

// Hosty zeskanowane od ostatniego skanu otoczenia: wskazują już element, który powstał ze skanu.
try {
    discovery_link_scanned($pdo);
    discovery_sync_known($pdo);     // hosty zeskanowanych elementów: pewny system, rodzaj, producent i model; ten sam MAC = ten sam host
} catch (Throwable $e) {
    // lista działa także bez tego
}
// Znaczek CVE elementu, do którego należy wykryty host (puste, gdy typ elementu nie jest oceniany).
$cveBadge = function (?string $type, int $id): string {
    if (!$type || !function_exists('cve_reports') || !isset(versions_types()[$type])) {
        return '';
    }
    return render_cve_badge($type, $id, cve_reports($type)[$id] ?? null);
};

$statusLabels = ['all' => t('Wszystkie'), 'new' => t('Nowe (nieznane)'), 'known' => t('W ewidencji'), 'ignored' => t('Ignorowane')];
$status = (string) ($_GET['status'] ?? 'all');
if (!isset($statusLabels[$status])) {
    $status = 'all';
}
// Wejście po adresie IP (z widoku sieci): adres znany tylko z DHCP / ARP dostaje wpis na liście, żeby dało się go opisać i zeskanować.
if (isset($_GET['ip'])) {
    $wantIp = trim((string) $_GET['ip']);
    $found = discovery_scannable_ip($wantIp) ? $pdo->prepare('SELECT id FROM discovered_hosts WHERE ip = ? ORDER BY net, id LIMIT 1') : null;
    $foundId = 0;
    if ($found) {
        $found->execute([$wantIp]);
        $foundId = (int) $found->fetchColumn() ?: (int) (hostmerge_alias_map()[''][$wantIp] ?? 0);
        if (!$foundId && $canManage) {
            $wantMac = strtolower(trim((string) ($_GET['mac'] ?? '')));
            $wantMac = preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $wantMac) ? $wantMac : null;
            $element = discovery_match_element($wantIp, (string) $wantMac);
            [$macVendor] = $wantMac ? discovery_mac_vendor($wantMac) : [''];
            $nowTs = date('Y-m-d H:i:s');
            $pdo->prepare('INSERT IGNORE INTO discovered_hosts (ip, mac, vendor, entity_type, entity_id, status, first_source, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$wantIp, $wantMac, $macVendor ?: null, $element['type'] ?? null, $element['id'] ?? null, $element ? 'known' : 'new', 'widok sieci (adres z DHCP / ARP)', $nowTs, $nowTs]);
            $found->execute([$wantIp]);
            $foundId = (int) $found->fetchColumn();
        }
    }
    if ($foundId) {
        redirect('index.php?page=discovery&status=all&host=' . $foundId . '#host-form');
    }
    discovery_flash('warning', t('Adresu {want_ip} nie ma na liście wykrytych hostów.', ['want_ip' => $wantIp]));
    redirect('index.php?page=discovery&status=all');
}
$sourceId = (int) ($_GET['source'] ?? 0);
$counts = ['all' => 0, 'new' => 0, 'known' => 0, 'ignored' => 0];
foreach ($pdo->query('SELECT status, COUNT(*) AS n FROM discovered_hosts GROUP BY status') as $row) {
    $counts[$row['status']] = (int) $row['n'];
    $counts['all'] += (int) $row['n'];
}
if (scope_filter_active()) {
    // Filtr globalny: liczniki zakładek liczone z hostów pasujących do filtra.
    $scopeHosts = $pdo->query('SELECT * FROM discovered_hosts')->fetchAll();
    $scopeMap = discovery_assign_map($pdo, $scopeHosts, containers_lookup_discovered($scopeHosts));
    $counts = ['all' => 0, 'new' => 0, 'known' => 0, 'ignored' => 0];
    foreach ($scopeHosts as $scopeHost) {
        if (scope_filter_host($scopeHost, $scopeMap[(int) $scopeHost['id']] ?? [])) {
            $counts[$scopeHost['status']]++;
            $counts['all']++;
        }
    }
}
if ($counts['new'] === 0 && !isset($_GET['status'])) {
    $status = 'all';
}

$where = [];
$params = [];
if ($status !== 'all') {
    $where[] = 'h.status = ?';
    $params[] = $status;
}
if ($sourceId === -1) {
    $where[] = 'EXISTS (SELECT 1 FROM discovered_host_observations o WHERE o.discovered_host_id = h.id AND o.source_label = ?)';
    $params[] = DISCOVERY_PORTAL_LABEL;
} elseif ($sourceId > 0) {
    $where[] = 'EXISTS (SELECT 1 FROM discovered_host_observations o WHERE o.discovered_host_id = h.id AND o.scan_target_id = ?)';
    $params[] = $sourceId;
}
$stmt = $pdo->prepare('SELECT h.* FROM discovered_hosts h' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY INET_ATON(h.ip) LIMIT 2000');
$stmt->execute($params);
$hosts = $stmt->fetchAll();
discovery_assign_sync($pdo);    // hosty dopasowane przez skan do elementu oddają mu przypisania trzymane "na zapas"
// Wykryte hosty, które są kontenerami (ręcznie, po MAC z raportu agenta) albo prawdopodobnie nimi są (IP, sieć Dockera).
$containerOf = containers_lookup_discovered($hosts);
$assignMap = discovery_assign_map($pdo, $hosts, $containerOf);
$macCount = [];
$aliasesByHost = [];
foreach (hostmerge_alias_map() as $aliases) {
    foreach ($aliases as $aliasIp => $mainId) {
        $aliasesByHost[$mainId][] = (string) $aliasIp;
    }
}
// Ten sam adres w kilku sieciach: na liście widać wtedy przy każdym wpisie, która to sieć.
$sameIp = $pdo->query('SELECT ip, COUNT(*) FROM discovered_hosts GROUP BY ip HAVING COUNT(*) > 1')->fetchAll(PDO::FETCH_KEY_PAIR);
foreach ($pdo->query("SELECT LOWER(mac) AS mac, COUNT(*) AS c FROM discovered_hosts WHERE mac IS NOT NULL AND mac <> '' GROUP BY LOWER(mac) HAVING c BETWEEN 2 AND " . DISCOVERY_MAC_MAX_SIBLINGS) as $macRow) {
    if (discovery_mac_usable((string) $macRow['mac'])) {
        $macCount[(string) $macRow['mac']] = (int) $macRow['c'];
    }
}
if (scope_filter_active()) {
    $hosts = array_values(array_filter($hosts, fn ($scopeHost) => scope_filter_host($scopeHost, $assignMap[(int) $scopeHost['id']] ?? [])));
}

$portsByIp = [];
foreach ($pdo->query('SELECT ip_address, port, protocol, service_name, seen_from, state, banner, source, last_seen_at, notes, discovered_host_id, virtual_machine_id, physical_server_id, hypervisor_id, network_device_id FROM discovered_ports WHERE ip_address IS NOT NULL ORDER BY port') as $row) {
    $portsByIp[$row['ip_address']][] = $row;
}
// Porty z tego adresu, ale należące do tego hosta, a nie do hosta o takim samym adresie w innej sieci.
$portsOfHost = function (array $host) use ($portsByIp): array {
    $cols = array_filter(discovery_element_columns($host['entity_type'] ? ['type' => $host['entity_type'], 'id' => (int) $host['entity_id']] : null));
    return array_values(array_filter($portsByIp[$host['ip']] ?? [], function ($p) use ($host, $cols) {
        if ($p['discovered_host_id']) {
            return (int) $p['discovered_host_id'] === (int) $host['id'];
        }
        $column = array_key_first($cols);
        return $column !== null ? (int) $p[$column] === $cols[$column] : (string) $host['net'] === '';
    }));
};
$observations = [];
foreach ($pdo->query('SELECT * FROM discovered_host_observations ORDER BY checked_at DESC') as $row) {
    $observations[(int) $row['discovered_host_id']][] = $row;
}
$sources = $pdo->query('SELECT id, name FROM scan_targets ORDER BY name')->fetchAll();

$selected = isset($_GET['host']) ? discovery_load_host((int) $_GET['host']) : null;
/** Nazwa wyświetlana kontenera „Docker: nazwa” - tylko dla pewnego powiązania (ręcznie albo po MAC). */
function discovery_container_name(?array $container): string
{
    return $container && in_array($container['how'], ['manual', 'mac'], true) ? 'Docker: ' . $container['row']['name'] : '';
}

/** „Rodzaj · system” bez powtórzeń (rodzaj „Linux / Unix” i system „Linux / Unix”), z dopiskiem Docker dla kontenera. */
function discovery_kind_text(array $host, array $kinds, ?array $container = null): string
{
    $parts = [];
    foreach ([$kinds[(string) $host['device_kind']] ?? '', $host['os_guess'] ? td((string) $host['os_guess']) : ''] as $part) {
        if ($part !== '' && !in_array(mb_strtolower($part), array_map('mb_strtolower', $parts), true)) {
            $parts[] = $part;
        }
    }
    if ($container && in_array($container['how'], ['manual', 'mac'], true) && stripos(implode(' ', $parts), 'docker') === false) {
        $parts[] = 'Docker';
    }
    return implode(' · ', $parts);
}

if ($selected && !isset($containerOf[(int) $selected['id']])) {
    $containerOf += containers_lookup_discovered([$selected]);
}
if ($selected && user_has('manage_inventory')) {
    // diagTerm: konsola SSH/Telnet (xterm.js lokalnie, bez CDN)
    layout_add_style('assets/vendor/xterm/xterm.css');
    layout_add_script('assets/vendor/xterm/xterm.js');
    layout_add_script('assets/term.js?v=20261221-hop');
}
$baseUrl = 'index.php?page=discovery&status=' . rawurlencode($status) . ($sourceId ? '&source=' . $sourceId : '');

ob_start();
?>
<?= $message ?>

<?php if (!$selected): ?>
<div class="callout callout-info py-2">
    <p class="mb-0 small"><?= te('Lista powstaje podczas skanu urządzeń z włączoną opcją „Użyj tego urządzenia do skanowania otoczenia”') ?> (<a href="index.php?page=agents"><?= te('Agenty skanujące') ?></a>).
        <?= te('Urządzenie pinguje hosty, które samo widzi (ARP, DHCP), a portal sprawdza typowe porty TCP - najwyżej raz na') ?> <?= DISCOVERY_PORT_INTERVAL_HOURS ?> <?= th('h na host. System i rodzaj to <strong>przypuszczenie</strong> (TTL, porty, nazwa, producent karty), dopóki go nie potwierdzisz albo host nie zostanie przeskanowany agentem.') ?>

        <?php if ($canManage): ?><?= th('<strong>Kliknij dwukrotnie</strong> „przypuszczenie” (albo rodzaj / system) w wierszu, żeby je potwierdzić lub poprawić; kilka hostów naraz – zaznacz je i użyj „Zmień hurtem”.') ?><?php endif; ?></p>
</div>
<?php endif; ?>

<?php if ($selected): ?>
    <?php
    $selPorts = $portsOfHost($selected);
    $selObs = $observations[(int) $selected['id']] ?? [];
    $stmt = $pdo->prepare('SELECT id, net, hostname FROM discovered_hosts WHERE ip = ? AND id <> ? ORDER BY net');
    $stmt->execute([$selected['ip'], (int) $selected['id']]);
    $otherNets = implode(', ', array_map(fn ($o) => '<a href="' . e($baseUrl . '&host=' . (int) $o['id'] . '#host-form') . '">' . e((host_net_label((string) $o['net']) ?: t('sieć portalu')) . ($o['hostname'] ? ': ' . $o['hostname'] : '')) . '</a>', $stmt->fetchAll(PDO::FETCH_ASSOC)));
    $confirmed = $selected['os_confidence'] === 'confirmed';
    $suggestName = $selected['hostname'] ?: ($selected['description'] ?: 'host-' . str_replace('.', '-', $selected['ip']));
    $selAssigned = discovery_assign_map($pdo, [$selected], $containerOf)[(int) $selected['id']];
    $selOwn = discovery_assign_map($pdo, [$selected])[(int) $selected['id']];   // formularz zmienia tylko własne przypisania, nie dziedziczone z hosta kontenera
    $inventoryFormsHtml = '';
    ob_start();
    ?>
    <div class="card card-primary card-outline mb-0">
        <div class="card-body">
            <div class="row">
                <div class="col-lg-5 mb-3">
                    <?= render_facts([
                        t('Adres IP') => ip_link($selected['ip']) . ' ' . host_net_badge((string) $selected['net']),
                        t('Ten sam adres w innych sieciach') => $otherNets,
                        'MAC' => $selected['mac'] ? '<code>' . e($selected['mac']) . '</code>' . ($selected['vendor'] ? ' <span class="text-muted">' . e(td($selected['vendor'])) . '</span>' : '') : '',
                        t('Nazwa hosta') => (discovery_container_name($containerOf[(int) $selected['id']] ?? null) !== '' ? '<i class="fab fa-docker mr-1 text-info"></i>' . e(discovery_container_name($containerOf[(int) $selected['id']])) . ($selected['hostname'] ? '<br>' : '') : '') . ($selected['hostname'] ? e($selected['hostname']) . ' <span class="badge badge-light border font-weight-normal">' . e(td((string) $selected['hostname_source'])) . '</span>' : ''),
                        t('Opis w urządzeniu') => e((string) $selected['description']),
                        t('System / rodzaj') => e(discovery_kind_text($selected, $kinds, $containerOf[(int) $selected['id']] ?? null)) . ' ' . discovery_confidence_badge($selected),
                        t('Producent') => trim((string) ($selected['device_vendor'] ?? '')) !== '' ? e((string) $selected['device_vendor']) : '<span class="text-muted">' . te('nie wiadomo (wykryje skan głęboki albo wpisz w ewidencji)') . '</span>',
                        t('Model') => trim((string) ($selected['device_model'] ?? '')) !== '' ? e(td((string) $selected['device_model'])) : '<span class="text-muted">' . te('nie wiadomo') . '</span>',
                        t('Skąd wniosek') => e(td((string) $selected['guess_reason'])),
                        t('Adresy dodatkowe (scalone)') => implode(', ', array_map(fn ($a) => e((string) $a['ip']) . ' ' . host_net_badge((string) $a['net']), array_filter(hostmerge_aliases($pdo, (int) $selected['id']), fn ($a) => $a['ip'] !== $selected['ip'] || $a['net'] !== $selected['net']))),
                        t('Ten sam adres MAC') => implode(', ', array_map(fn ($s) => '<a href="' . e($baseUrl . '&host=' . (int) $s['id'] . '#host-form') . '">' . e($s['ip']) . '</a>', discovery_mac_siblings($pdo, $selected))),
                        'Ping' => discovery_ping_badge($selected),
                        t('Wirtualizator') => discovery_host_hypervisor_html($pdo, $selected),
                        t('Element w ewidencji') => $selected['entity_type'] ? entity_link($selected['entity_type'], (int) $selected['entity_id']) : (isset($containerOf[(int) $selected['id']]) ? containers_lookup_html($containerOf[(int) $selected['id']]) : '<span class="text-muted">' . te('brak - nieznany host') . '</span>'),
                        t('Skanowane przez') => discovery_scanners_html($pdo, $selected),
                        t('Konsola (SSH / Telnet)') => term_console_html($selected['ip'], sysmon_csrf(), 'sysmonTermOpen', null, $selected['entity_type'] ? $selected['entity_type'] . ':' . (int) $selected['entity_id'] : 'discovered_hosts:' . (int) $selected['id']),
                        t('Podatności (CVE)') => $selected['entity_type']
                            ? ($cveBadge($selected['entity_type'], (int) $selected['entity_id']) ?: '<span class="text-muted">' . te('ten rodzaj elementu nie jest oceniany') . '</span>')
                            : '<span class="text-muted">' . te('po skanie hosta (agent, SSH albo API) – sam skan otoczenia nie zna wersji oprogramowania') . '</span>',
                        t('Firma') => render_discovery_company_cell($selected, $selAssigned),
                        t('Projekty') => render_discovery_assign_cell($selAssigned),
                        t('Tagi') => render_discovery_tags_cell($selAssigned),
                        t('Strefy sieciowe') => implode('<br>', array_map(fn ($zone, $why) => zone_badge((int) $zone) . e(implode('; ', array_map('zone_reason', $why))), array_keys($selZones = zones_of('discovered_hosts', (int) $selected['id'])), $selZones)) ?: '<span class="text-muted">' . te('brak') . '</span>',
                        t('Wykryte przez') => found_by_badges('discovered_hosts', (int) $selected['id']) ?: '<span class="text-muted">–</span>',
                        t('Pierwszy raz') => e((string) $selected['first_seen_at']) . ($selected['first_source'] ? ' <span class="text-muted">' . te('przez') . ' ' . e(td($selected['first_source'])) . '</span>' : ''),
                        t('Ostatnio') => e((string) $selected['last_seen_at']),
                        t('Porty sprawdzone') => e((string) ($selected['ports_probed_at'] ?: t('jeszcze nie'))),
                    ]) ?>
                    <h6 class="mt-3"><?= te('Widoczność z poszczególnych miejsc') ?></h6>
                    <table class="table table-sm mb-0">
                        <thead><tr><th><?= te('Z urządzenia') ?></th><th><?= te('Ping') ?></th><th>TTL</th><th><?= te('Czas') ?></th><th><?= te('Interfejs') ?></th><th><?= te('Sprawdzono') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($selObs as $obs): ?>
                            <tr>
                                <td><?= e($obs['source_label']) ?></td>
                                <td><?= $obs['ping_ok'] === null ? '<span class="text-muted">' . te('nie sprawdzano') . '</span>' : ((int) $obs['ping_ok'] === 1 ? badge(t('odpowiada'), 'success') : badge(t('brak odpowiedzi'), 'secondary')) ?></td>
                                <td><?= e((string) $obs['ttl']) ?></td>
                                <td><?= $obs['rtt_ms'] !== null ? e(rtrim(rtrim(number_format((float) $obs['rtt_ms'], 1, i18n_dec(), ''), '0'), i18n_dec())) . ' ms' : '' ?></td>
                                <td><?= e((string) $obs['seen_via']) ?></td>
                                <td class="small text-muted"><?= e((string) $obs['checked_at']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$selObs): ?><tr><td colspan="6" class="text-muted"><?= te('Brak obserwacji.') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
                <div class="col-lg-7">
                    <h6><?= te('Porty') ?></h6>
                    <table class="table table-sm mb-3">
                        <thead><tr><th><?= te('Port') ?></th><th><?= te('Usługa') ?></th><th><?= te('Stan / widziany z') ?></th><th><?= te('Ostatnio') ?></th><th><?= te('Uwagi') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($selPorts as $port): ?>
                            <tr>
                                <td><strong><?= (int) $port['port'] ?></strong><span class="text-muted">/<?= e($port['protocol']) ?></span></td>
                                <td class="text-wrap"><?= e((string) $port['service_name']) ?><?= $port['banner'] ? '<br><span class="text-muted small">' . e($port['banner']) . '</span>' : '' ?></td>
                                <td>
                                    <?php if ($port['source'] === 'agent'): ?><span class="badge badge-info"><?= te('nasłuchuje lokalnie (agent)') ?></span>
                                    <?php elseif ($port['state'] === 'closed'): ?><span class="badge badge-secondary"><?= te('zamknięty z:') ?> <?= e(td((string) $port['seen_from'])) ?></span>
                                    <?php else: ?><span class="badge badge-success"><?= te('otwarty z:') ?> <?= e(td((string) ($port['seen_from'] ?: '?'))) ?></span><?php endif; ?>
                                </td>
                                <td class="small text-muted"><?= e((string) $port['last_seen_at']) ?></td>
                                <td class="small text-muted text-wrap"><?= e(td((string) $port['notes'])) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$selPorts): ?><tr><td colspan="5" class="text-muted"><?= $selected['ports_probed_at'] ? te('Żaden ze sprawdzanych portów nie jest otwarty z portalu.') : te('Porty nie były jeszcze sprawdzane.') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>

                    <?php if ($canManage): ?>
                        <form method="post" class="border rounded p-3 mb-3">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                            <input type="hidden" name="return_status" value="<?= e($status) ?>">
                            <input type="hidden" name="action" value="confirm">
                            <h6><i class="fas fa-check mr-1"></i><?= $confirmed ? te('Potwierdzone dane (możesz poprawić)') : te('Potwierdź albo popraw przypuszczenie') ?></h6>
                            <div class="form-row">
                                <div class="form-group col-md-4"><label class="small mb-1"><?= te('Nazwa hosta') ?></label><input class="form-control form-control-sm" name="hostname" value="<?= e((string) $selected['hostname']) ?>"></div>
                                <div class="form-group col-md-4"><label class="small mb-1"><?= te('Rodzaj') ?></label>
                                    <select class="form-control form-control-sm" name="device_kind">
                                        <?php foreach ($kinds as $key => $label): ?><option value="<?= e($key) ?>" <?= (string) $selected['device_kind'] === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="form-group col-md-4"><label class="small mb-1"><?= te('System') ?></label><input class="form-control form-control-sm" name="os_guess" value="<?= e((string) $selected['os_guess']) ?>" list="os-list"></div>
                            </div>
                            <datalist id="os-list"><option value="Linux"><option value="Windows"><option value="Windows Server"><option value="MikroTik RouterOS"><option value="Android"><option value="iOS"><option value="macOS"><option value="VMware ESXi"><option value="Proxmox VE"><option value="system wbudowany"></datalist>
                            <div class="form-group"><label class="small mb-1"><?= te('Notatki') ?></label><input class="form-control form-control-sm" name="notes" value="<?= e((string) $selected['notes']) ?>"></div>
                            <button class="btn btn-sm btn-success"><i class="fas fa-check mr-1"></i><?= $confirmed ? te('Zapisz') : te('Potwierdź') ?></button>
                            <span class="small text-muted ml-2"><?= te('Potwierdzone dane są zapamiętane i kolejne skany ich nie zmieniają.') ?></span>
                        </form>

                        <?= render_discovery_assign_form($selected, $selOwn, $csrf, $status) ?>
                        <?= render_discovery_scan_form($pdo, $selected, $selOwn, array_values(array_unique(array_map(fn ($p) => (int) $p['port'], array_filter($selPorts, fn ($p) => $p['state'] !== 'closed')))), $csrf, $status) ?>

                        <?php if (!$selected['entity_type']): ?>
                            <?php ob_start(); ?>
                            <div class="form-row">
                                <div class="col-md-6 mb-3">
                                    <form method="post" class="border rounded p-3 h-100">
                                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                        <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                        <input type="hidden" name="action" value="create">
                                        <h6><i class="fas fa-plus mr-1"></i><?= te('Utwórz element w ewidencji') ?></h6>
                                        <div class="form-group"><label class="small mb-1"><?= te('Rodzaj') ?></label>
                                            <select class="form-control form-control-sm" name="element_type" required>
                                                <?php $suggestType = in_array($selected['device_kind'], ['router', 'switch', 'firewall', 'access_point'], true) ? 'network_devices' : (str_contains((string) $selected['vendor'], 'VMware') || in_array($selected['vendor'], ['QEMU/KVM', 'Proxmox', 'Hyper-V', 'VirtualBox'], true) ? 'virtual_machines' : 'physical_servers'); ?>
                                                <option value="network_devices" <?= $suggestType === 'network_devices' ? 'selected' : '' ?>><?= te('Urządzenie sieciowe') ?></option>
                                                <option value="physical_servers" <?= $suggestType === 'physical_servers' ? 'selected' : '' ?>><?= te('Serwer / urządzenie fizyczne') ?></option>
                                                <option value="virtual_machines" <?= $suggestType === 'virtual_machines' ? 'selected' : '' ?>><?= te('Maszyna VM (pod technicznym wirtualizatorem - do przepięcia)') ?></option>
                                            </select>
                                        </div>
                                        <div class="form-group"><label class="small mb-1"><?= te('Nazwa') ?></label><input class="form-control form-control-sm" name="element_name" required value="<?= e($suggestName) ?>"></div>
                                        <button class="btn btn-sm btn-primary"><i class="fas fa-plus mr-1"></i><?= te('Utwórz i powiąż') ?></button>
                                    </form>
                                </div>
                                <div class="col-md-6 mb-3">
                                    <form method="post" class="border rounded p-3 h-100">
                                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                        <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                        <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                        <input type="hidden" name="action" value="link">
                                        <h6><i class="fas fa-link mr-1"></i><?= te('Powiąż z istniejącym elementem') ?></h6>
                                        <div class="form-group"><label class="small mb-1"><?= te('Element') ?></label>
                                            <select class="form-control form-control-sm" name="element" required>
                                                <option value="">-- <?= te('wybierz') ?> --</option>
                                                <?php foreach ($elementTypes as $type => [$typeLabel, $field]): ?>
                                                    <optgroup label="<?= e($typeLabel) ?>">
                                                        <?php foreach (option_rows($type, $field) as $opt): ?><option value="<?= e($type . ':' . $opt['id']) ?>"><?= e($opt['label']) ?></option><?php endforeach; ?>
                                                    </optgroup>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>
                                        <button class="btn btn-sm btn-default"><i class="fas fa-link mr-1"></i><?= te('Powiąż') ?></button>
                                    </form>
                                </div>
                            </div>
                            <?php $inventoryFormsHtml = (string) ob_get_clean(); ?>
                            <div class="alert alert-light border small mb-3"><i class="fas fa-database mr-1"></i><?= te('Host nie jest w ewidencji. Utworzenie elementu albo powiązanie z istniejącym – w zakładce „Ewidencja”.') ?></div>
                        <?php endif; ?>

                        <?= render_deepscan_snmp_offer($pdo, $selected, $csrf, $status, $canManage) ?>
                        <div class="border rounded p-3 mb-3" id="deep-scan">
                            <h6><i class="fas fa-search-location mr-1"></i><?= te('Skan głęboki') ?>

                                <span class="font-weight-normal ml-2"><?= te('powtarzany:') ?> <strong><?= !empty($selected['deep_scan']) ? te('Tak') : te('Nie') ?></strong></span></h6>
                            <?= render_deepscan_details($selected) ?>
                        </div>

                        <div class="d-flex flex-wrap">
                            <?php
                            $buttons = [];
                            if (deepscan_possible($selected)) {
                                $buttons[] = ['deep_now', 'btn-primary', 'fas fa-search-location', t('Skanuj głęboko teraz'), ''];
                                $buttons[] = !empty($selected['deep_scan']) ? ['deep_off', 'btn-default', 'fas fa-toggle-on', t('Skan głęboki: wyłącz'), ''] : ['deep_on', 'btn-default', 'fas fa-toggle-off', t('Skan głęboki: włącz na stałe'), ''];
                            }
                            if ($confirmed) {
                                $buttons[] = ['unconfirm', 'btn-default', 'fas fa-undo', t('Cofnij potwierdzenie'), ''];
                            }
                            $releaseAvailable = $selected['entity_type'] && (trim((string) $selected['deep_os']) !== '' || trim((string) $selected['deep_kind']) !== '') && (int) $selected['deep_override'] !== 1;
                            if ($selected['entity_type'] && (int) $selected['deep_override'] === 1) {
                                $buttons[] = ['keep_entity', 'btn-default', 'fas fa-database', t('Wróć do danych z ewidencji'), ''];
                            }
                            if ($selected['entity_type'] === 'virtual_machines' && in_array((string) $selected['device_kind'], ['router', 'switch', 'firewall'], true)) {
                                $buttons[] = ['move_netdev', 'btn-primary', 'fas fa-network-wired', t('Przenieś do urządzeń sieciowych'), ''];
                            }
                            if ($selected['entity_type']) {
                                $buttons[] = ['unlink', 'btn-default', 'fas fa-unlink', t('Odepnij od elementu'), ''];
                            }
                            $buttons[] = ['recheck_ports', 'btn-default', 'fas fa-door-open', t('Sprawdź porty przy najbliższym skanie'), ''];
                            $buttons[] = $selected['status'] === 'ignored' ? ['restore', 'btn-default', 'fas fa-eye', t('Przestań ignorować'), ''] : ['ignore', 'btn-default', 'fas fa-eye-slash', t('Ignoruj'), ''];
                            $deleteCandidates = discovery_delete_candidates($pdo, $selected);
                            if (!$deleteCandidates) {
                                $buttons[] = ['delete', 'btn-outline-danger', 'fas fa-trash', t('Usuń wpis'), t('Usunąć wpis hosta wraz z wykrytymi portami?')];
                            }
                            ?>
                            <?php foreach ($buttons as [$act, $class, $icon, $label, $confirm]): ?>
                                <form method="post" class="mr-2 mb-2" <?= $confirm !== '' ? 'onsubmit="return confirm(' . e((string) json_encode($confirm, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP)) . ')"' : '' ?>>
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                    <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                    <input type="hidden" name="action" value="<?= e($act) ?>">
                                    <button class="btn btn-sm <?= e($class) ?>"><i class="<?= e($icon) ?> mr-1"></i><?= e($label) ?></button>
                                </form>
                            <?php endforeach; ?>
                            <?php if ($deleteCandidates): ?>
                                <button type="button" class="btn btn-sm btn-outline-danger mr-2 mb-2" data-toggle="modal" data-target="#delete-host-modal"><i class="fas fa-trash mr-1"></i><?= te('Usuń host') ?></button>
                                <div class="modal fade" id="delete-host-modal" tabindex="-1" role="dialog" aria-hidden="true">
                                    <div class="modal-dialog modal-lg" role="document">
                                        <form method="post" class="modal-content text-left">
                                            <div class="modal-header">
                                                <h5 class="modal-title"><?= te('Usuń host {ip}', ['ip' => $selected['ip']]) ?></h5>
                                                <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                                            </div>
                                            <div class="modal-body">
                                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                                <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                                <input type="hidden" name="action" value="delete">
                                                <p><?= te('Wpis wykrytego hosta zniknie razem z wykrytymi portami. Zaznaczone elementy ewidencji zostaną usunięte na stałe, każdy z tym, co należy tylko do niego (karty sieciowe, dyski, porty, historia).') ?></p>
                                                <table class="table table-sm mb-2">
                                                    <thead><tr><th style="width:2.5rem"></th><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Dlaczego na liście') ?></th></tr></thead>
                                                    <tbody>
                                                    <?php foreach ($deleteCandidates as $c): $cid = 'del-' . $c['type'] . '-' . $c['id']; ?>
                                                        <tr>
                                                            <td><input type="checkbox" name="elements[]" value="<?= e($c['type'] . ':' . $c['id']) ?>" id="<?= e($cid) ?>" <?= $c['can'] ? 'checked' : 'disabled' ?>></td>
                                                            <td><label for="<?= e($cid) ?>" class="mb-0"><?= entity_link($c['type'], (int) $c['id'], $c['label']) ?></label><?= $c['can'] ? '' : ' <span class="small text-muted">(' . te('brak prawa usuwania') . ')</span>' ?></td>
                                                            <td><?= e($c['kind']) ?></td>
                                                            <td class="small text-muted"><?= e($c['why']) ?></td>
                                                        </tr>
                                                    <?php endforeach; ?>
                                                    </tbody>
                                                </table>
                                                <p class="small text-muted mb-0"><?= te('Odznacz elementy, które mają zostać. Maszyna wirtualna wróci przy następnym skanie wirtualizatora, jeśli nadal na nim jest, a host - gdy urządzenie znów go zobaczy.') ?></p>
                                            </div>
                                            <div class="modal-footer">
                                                <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                                                <button class="btn btn-danger" onclick="return confirm(<?= e((string) json_encode(t('Usunąć host i zaznaczone elementy ewidencji? Tego nie da się cofnąć.'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP)) ?>)"><i class="fas fa-trash mr-1"></i><?= te('Usuń host i zaznaczone elementy') ?></button>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            <?php endif; ?>
                            <?php if ($releaseAvailable): $releaseFields = discovery_release_fields($selected); ?>
                                <button type="button" class="btn btn-sm btn-warning mr-2 mb-2" data-toggle="modal" data-target="#release-modal"><i class="fas fa-sync-alt mr-1"></i><?= te('Nadpisz danymi ze skanu głębokiego') ?></button>
                                <div class="modal fade" id="release-modal" tabindex="-1" role="dialog" aria-hidden="true">
                                    <div class="modal-dialog modal-lg" role="document">
                                        <form method="post" class="modal-content text-left">
                                            <div class="modal-header">
                                                <h5 class="modal-title"><?= te('Nadpisz danymi ze skanu głębokiego') ?></h5>
                                                <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                                            </div>
                                            <div class="modal-body">
                                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                                <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                                <input type="hidden" name="action" value="release_entity">
                                                <?php if (!$releaseFields): ?>
                                                    <p class="mb-0"><?= te('Wynik skanu głębokiego zgadza się już z obecnymi danymi - nie ma czego nadpisywać.') ?></p>
                                                <?php else: ?>
                                                    <p class="small text-muted"><?= te('Zaznaczone pola dostaną wartości ze skanu zamiast obecnych. Niezaznaczone zostają bez zmian. Ewidencja nie będzie ich już cofać, dopóki nie wrócisz do danych z ewidencji.') ?></p>
                                                    <table class="table table-sm mb-0">
                                                        <thead><tr><th style="width:2.5rem"></th><th><?= te('Pole') ?></th><th><?= te('Teraz') ?></th><th><?= te('Ze skanu') ?></th></tr></thead>
                                                        <tbody>
                                                        <?php foreach ($releaseFields as $key => $field): ?>
                                                            <tr>
                                                                <td><input type="checkbox" name="fields[]" value="<?= e($key) ?>" id="rf-<?= e($key) ?>"></td>
                                                                <td><label class="mb-0" for="rf-<?= e($key) ?>"><?= e($field['label']) ?></label></td>
                                                                <td class="text-muted"><?= $field['now'] !== '' ? e($field['now']) : '<em>' . te('brak') . '</em>' ?></td>
                                                                <td><strong><?= e($field['scan']) ?></strong></td>
                                                            </tr>
                                                        <?php endforeach; ?>
                                                        </tbody>
                                                    </table>
                                                <?php endif; ?>
                                            </div>
                                            <div class="modal-footer">
                                                <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                                                <?php if ($releaseFields): ?>
                                                    <button class="btn btn-warning"><i class="fas fa-sync-alt mr-1"></i><?= te('Nadpisz zaznaczone pola') ?></button>
                                                <?php endif; ?>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            <?php endif; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
    <?php
    $hostTabHtml = (string) ob_get_clean();
    // Kontener: powiązanie i podpowiedzi na górze karty, a samo ręczne przypisanie - na dole.
    $ctHtml = containers_discovered_html($selected, $canManage);
    $hostTabHtml = isset($containerOf[(int) $selected['id']]) || containers_mac_hint((string) $selected['mac']) === 'docker' ? $ctHtml . $hostTabHtml : $hostTabHtml . $ctHtml;
    echo render_discovery_host_page($selected, $hostTabHtml, $inventoryFormsHtml, $baseUrl);
    ?>
<?php endif; ?>

<?php if (!$selected): ?>
<div class="card">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-broadcast-tower mr-1"></i><?= te('Wykryte hosty') ?></h3>
        <div class="card-tools">
            <form method="get" class="form-inline">
                <input type="hidden" name="page" value="discovery">
                <input type="hidden" name="status" value="<?= e($status) ?>">
                <label class="small mr-1" for="disc-source"><?= te('Widziane przez') ?></label>
                <select class="form-control form-control-sm" id="disc-source" name="source" onchange="this.form.submit()">
                    <option value="0"><?= te('wszystkie urządzenia') ?></option>
                    <?php if ($sourceId === -1 || portal_scan_state()): ?><option value="-1" <?= $sourceId === -1 ? 'selected' : '' ?>><?= e(DISCOVERY_PORTAL_LABEL) ?></option><?php endif; ?>
                    <?php foreach ($sources as $src): ?><option value="<?= (int) $src['id'] ?>" <?= $sourceId === (int) $src['id'] ? 'selected' : '' ?>><?= e($src['name']) ?></option><?php endforeach; ?>
                </select>
            </form>
        </div>
    </div>
    <div class="card-body pb-0">
        <ul class="nav nav-pills mb-3">
            <?php foreach ($statusLabels as $key => $label): ?>
                <li class="nav-item"><a class="nav-link py-1 <?= $status === $key ? 'active' : '' ?>" href="index.php?page=discovery&status=<?= e($key) ?><?= $sourceId ? '&source=' . $sourceId : '' ?>"><?= e($label) ?> <span class="badge badge-light"><?= (int) $counts[$key] ?></span></a></li>
            <?php endforeach; ?>
        </ul>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="discovery" data-title="<?= te('Wykryte hosty') ?>"<?= $canManage ? ' data-bulk="#bulk-modal"' : '' ?> <?= $canManage ? ' data-rce="discovered_hosts"' : '' ?>>
            <thead><tr><th><?= te('Adres IP') ?></th><th><?= te('Nazwa hosta') ?></th><th data-col="company"><?= te('Firma') ?></th><th data-col="assign"><?= te('Projekty') ?></th><th data-col="tags"><?= te('Tagi') ?></th><th><?= te('Strefy sieciowe') ?></th><th data-col="found_by"><?= te('Wykryte przez') ?></th><th><?= te('Opis') ?></th><th><?= te('Rodzaj / system') ?></th><th><?= te('Producent') ?></th><th><?= te('Pewność') ?></th><th><?= te('Ping') ?></th><th><?= te('Otwarte porty') ?></th><th>MAC</th><th><?= te('Element') ?></th><th data-col="cve">CVE</th><th data-col="deep" title="<?= te('Skan głęboki: dokładne rozpoznanie usług i systemu, powtarzane dla hostów z „Tak”') ?>"><?= te('Skan głęboki') ?></th><th><?= te('Ostatnio') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php availability_preload('discovered_hosts', array_column($hosts, 'id')); ?>
            <?php foreach ($hosts as $host): ?>
                <?php
                $open = array_filter($portsOfHost($host), fn ($p) => $p['state'] !== 'closed');
                $obsList = $observations[(int) $host['id']] ?? [];
                $detailUrl = $baseUrl . '&host=' . (int) $host['id'] . '#host-form';
                ?>
                <?php $assigned = $assignMap[(int) $host['id']] ?? []; ?>
                <?php $guessAttr = $canManage ? ' class="text-wrap js-guess-edit" title="' . te('Kliknij dwukrotnie, żeby potwierdzić albo poprawić') . '"' : ' class="text-wrap"'; ?>
                <tr data-id="<?= (int) $host['id'] ?>" data-host="<?= e($host['ip'] . ($host['hostname'] ? ' · ' . $host['hostname'] : '')) ?>" data-kind="<?= e((string) $host['device_kind']) ?>" data-os="<?= e((string) $host['os_guess']) ?>" data-confirmed="<?= $host['os_confidence'] === 'confirmed' ? 1 : 0 ?>" data-reason="<?= e((string) $host['guess_reason']) ?>" class="<?= $selected && (int) $selected['id'] === (int) $host['id'] ? 'table-active' : '' ?>">
                    <td><?= ip_link($host['ip'], false) ?><?php if ($host['net'] !== '' || isset($sameIp[$host['ip']])): ?><div><?= host_net_badge((string) $host['net']) ?: '<span class="badge badge-light border font-weight-normal">' . te('sieć portalu') . '</span>' ?></div><?php endif; ?><?php foreach (array_diff($aliasesByHost[(int) $host['id']] ?? [], [(string) $host['ip']]) as $aliasIp): ?><div class="small text-muted" title="<?= te('Adres dodatkowy - scalony z tym wpisem') ?>">+ <?= e($aliasIp) ?></div><?php endforeach; ?></td>
                    <?php $ctName = discovery_container_name($containerOf[(int) $host['id']] ?? null); ?>
                    <td class="text-wrap" data-order="<?= e($ctName !== '' ? $ctName : (string) $host['hostname']) ?>"><?php if ($ctName !== ''): ?><a href="<?= e($detailUrl) ?>"><i class="fab fa-docker mr-1 text-info"></i><?= e($ctName) ?></a><?php if ($host['hostname'] && $host['hostname'] !== $ctName): ?><div class="small text-muted"><?= e($host['hostname']) ?></div><?php endif; ?><?php elseif ($host['hostname']): ?><a href="<?= e($detailUrl) ?>"><?= e($host['hostname']) ?></a> <span class="badge badge-light border font-weight-normal"><?= e(td((string) $host['hostname_source'])) ?></span><?php else: ?><a class="text-muted" href="<?= e($detailUrl) ?>"><?= te('brak nazwy') ?></a><?php endif; ?></td>
                    <td class="text-wrap"><?= render_discovery_company_cell($host, $assigned) ?></td>
                    <td class="text-wrap"><?= render_discovery_assign_cell($assigned) ?></td>
                    <td class="text-wrap"><?= render_discovery_tags_cell($assigned) ?></td>
                    <td class="text-wrap"><?= zones_badges('discovered_hosts', (int) $host['id']) ?></td>
                    <td class="text-wrap"><?= found_by_badges('discovered_hosts', (int) $host['id']) ?></td>
                    <td class="text-wrap small"><?= e((string) $host['description']) ?></td>
                    <td<?= $guessAttr ?>><?= e(discovery_kind_text($host, $kinds, $containerOf[(int) $host['id']] ?? null)) ?></td>
                    <td><?= trim((string) ($host['device_vendor'] ?? '')) !== '' ? e((string) $host['device_vendor']) : '<span class="text-muted">–</span>' ?><?= trim((string) ($host['device_model'] ?? '')) !== '' ? '<br><span class="small text-muted">' . e(td((string) $host['device_model'])) . '</span>' : '' ?></td>
                    <td<?= $guessAttr ?>><?= discovery_confidence_badge($host) ?: ($canManage ? '<span class="badge badge-light border font-weight-normal">' . te('nie wiem') . '</span>' : '') ?></td>
                    <td class="text-nowrap">
                        <?= discovery_ping_badge($host) ?>
                        <?php if (availability_spans_24h('discovered_hosts', (int) $host['id'])): ?><span class="ml-1 align-middle"><?= render_availability_strip('discovered_hosts', (int) $host['id'], 72, 12) ?></span><?php endif; ?>
                        <?php if (count($obsList) > 1): ?><br><span class="small text-muted"><?= e(implode(', ', array_map(fn ($o) => $o['source_label'] . ': ' . ($o['ping_ok'] === null ? '?' : ((int) $o['ping_ok'] === 1 ? t('tak') : t('nie'))), $obsList))) ?></span><?php endif; ?>
                    </td>
                    <td class="text-wrap" style="max-width: 260px">
                        <?php foreach ($open as $port): ?>
                            <span class="badge badge-<?= $port['source'] === 'agent' ? 'info' : 'success' ?> font-weight-normal" title="<?= e($port['source'] === 'agent' ? t('nasłuchuje lokalnie (agent)') : t('otwarty z') . ': ' . td($port['seen_from'])) ?>"><?= (int) $port['port'] ?><?= $port['service_name'] ? ' ' . e(mb_strimwidth((string) $port['service_name'], 0, 14, '…')) : '' ?></span>
                        <?php endforeach; ?>
                        <?php if (!$open && $host['ports_probed_at']): ?><span class="text-muted small"><?= te('żaden') ?></span><?php elseif (!$open): ?><span class="text-muted small"><?= te('nie sprawdzano') ?></span><?php endif; ?>
                    </td>
                    <td><code><?= e((string) $host['mac']) ?></code><?= $host['vendor'] ? '<br><span class="small text-muted">' . e(td($host['vendor'])) . '</span>' : '' ?><?php if (($macCount[strtolower((string) $host['mac'])] ?? 0) > 1): ?><br><span class="badge badge-light border font-weight-normal" title="<?= te('Ten sam adres MAC ma jeszcze') ?> <?= (int) $macCount[strtolower((string) $host['mac'])] - 1 ?> <?= te('inny wpis - to ten sam host pod innym adresem IP. Scalisz je w Sieć → Scalanie hostów') ?>"><a href="index.php?page=hostmerge" class="text-reset"><?= te('ten sam host ×') ?><?= (int) $macCount[strtolower((string) $host['mac'])] ?></a></span><?php endif; ?></td>
                    <td><?php $ct = $containerOf[(int) $host['id']] ?? null; ?><?= $host['entity_type'] ? entity_link($host['entity_type'], (int) $host['entity_id']) : ($ct ? '' : '<span class="badge badge-light border">' . te('nieznany') . '</span>') ?><?= $ct ? containers_lookup_html($ct) : (containers_mac_hint((string) $host['mac']) === 'docker' ? '<div class="small text-info"><i class="fab fa-docker mr-1"></i>' . te('prawdopodobnie kontener') . '</div>' : '') ?></td>
                    <td class="text-nowrap"><?= $cveBadge($host['entity_type'], (int) $host['entity_id']) ?></td>
                    <td class="text-nowrap" data-order="<?= !empty($host['deep_scan']) ? 1 : 0 ?>">
                        <?php if ($canManage && deepscan_possible($host)): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                <input type="hidden" name="return_source" value="<?= (int) $sourceId ?>">
                                <input type="hidden" name="from_list" value="1">
                                <input type="hidden" name="action" value="<?= !empty($host['deep_scan']) ? 'deep_off' : 'deep_on' ?>">
                                <input type="checkbox" class="align-middle mr-1" <?= !empty($host['deep_scan']) ? 'checked' : '' ?> onchange="this.form.submit()" title="<?= te('Skanuj głęboko:') ?> <?= !empty($host['deep_scan']) ? te('Tak - kliknij, żeby wyłączyć') : te('Nie - kliknij, żeby włączyć') ?>" aria-label="<?= te('Skanuj głęboko') ?>">
                            </form>
                        <?php endif; ?>
                        <?= deepscan_badge($host) ?>
                        <?php if (($snmpOffer = deepscan_snmp_offer($pdo, $host)) && $snmpOffer['blocked'] === null): ?>
                            <a class="badge badge-warning" href="<?= e($baseUrl . '&host=' . (int) $host['id'] . '#snmp-offer') ?>" title="<?= te('Odpowiada na SNMP z community') ?> <?= te('„') ?><?= e($snmpOffer['community']) ?><?= te('”') ?> – <?= te('kliknij, żeby zdecydować o dodaniu do skanowania') ?>"><?= te('SNMP?') ?></a>
                        <?php endif; ?>
                    </td>
                    <td class="small text-muted text-nowrap"><?= e(substr((string) $host['last_seen_at'], 0, 16)) ?></td>
                    <td class="text-right text-nowrap">
                        <a class="btn btn-xs btn-default" href="<?= e($detailUrl) ?>" data-toggle="tooltip" title="<?= te('Szczegóły, potwierdzenie, utworzenie elementu') ?>"><i class="fas fa-search-plus"></i></a>
                        <?php if ($canManage && deepscan_possible($host)): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                <input type="hidden" name="return_source" value="<?= (int) $sourceId ?>">
                                <input type="hidden" name="from_list" value="1">
                                <input type="hidden" name="action" value="deep_now">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="<?= te('Skanuj głęboko teraz') ?>"><i class="fas fa-search-location"></i></button>
                            </form>
                        <?php endif; ?>
                        <?php if ($canManage && $host['status'] !== 'ignored'): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                <input type="hidden" name="action" value="ignore">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="<?= te('Ignoruj') ?>"><i class="fas fa-eye-slash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$hosts): ?><tr><td colspan="18" class="text-muted"><?= te('Brak hostów w tym widoku. Lista wypełnia się po skanie urządzenia z włączonym skanowaniem otoczenia.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>
<?= $canManage ? render_discovery_bulk_modal($csrf, $status, $sourceId) . render_discovery_guess_modal($csrf, $status, $sourceId) : '' ?>
<?php
render_layout(t('Wykryte hosty'), ob_get_clean(), 'discovery');
