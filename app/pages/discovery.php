<?php

/**
 * Wykryte hosty: wynik skanu otoczenia (ping z urządzeń, porty z portalu, zgadnięty system).
 * Tu przypuszczenia się potwierdza, a nieznane hosty zamienia w elementy ewidencji albo ignoruje.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (permission_block_restricted('Wykryte hosty', 'discovery')) {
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
    'virtual_machines' => ['Maszyna VM', 'name'],
    'physical_servers' => ['Serwer fizyczny', 'hostname'],
    'network_devices' => ['Urządzenie sieciowe', 'name'],
    'hypervisors' => ['Wirtualizator', 'name'],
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
        'os' => ['System', (string) $host['os_guess'], trim((string) ($host['deep_os'] ?? ''))],
        'kind' => ['Rodzaj', $kinds[(string) $host['device_kind']] ?? '', trim((string) ($host['deep_kind'] ?? '')) === '' ? '' : ($kinds[(string) $host['deep_kind']] ?? (string) $host['deep_kind'])],
        'vendor' => ['Producent', (string) ($host['device_vendor'] ?? ''), deepscan_vendor_guess($facts)],
        'hostname' => ['Nazwa hosta (SNMP)', (string) $host['hostname'], trim((string) ($facts['snmp']['sys_name'] ?? ''))],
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
                $how = 'po adresie MAC karty';
            }
        }
        if (!$vm) {
            $stmt = $pdo->prepare($sql . 'LEFT JOIN virtual_machine_networks n ON n.virtual_machine_id = vm.id WHERE vm.ip_address = ? OR n.ip_address = ? GROUP BY vm.id, vm.name, vm.hypervisor_id ORDER BY vm.id LIMIT 2');
            $stmt->execute([(string) $host['ip'], (string) $host['ip']]);
            $rows = $stmt->fetchAll();
            if (count($rows) === 1) {
                $vm = $rows[0];
                $how = 'po adresie IP';
            }
        }
    }
    if (!$vm || (int) $vm['hypervisor_id'] <= 0) {
        return '';
    }
    $html = entity_link('hypervisors', (int) $vm['hypervisor_id']);
    if ($how !== '') {
        $html .= ' <span class="text-muted small">– maszyna ' . entity_link('virtual_machines', (int) $vm['id']) . ' rozpoznana ' . $how . ' (host nie jest jeszcze z nią powiązany)</span>';
    }
    return $html;
}

function discovery_load_host(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}

/** Przypina porty i status hosta do elementu ewidencji. */
function discovery_attach_element(PDO $pdo, array $host, string $type, int $id): void
{
    $cols = discovery_element_columns(['type' => $type, 'id' => $id]);
    $pdo->prepare('UPDATE discovered_hosts SET entity_type = ?, entity_id = ?, status = "known" WHERE id = ?')->execute([$type, $id, (int) $host['id']]);
    $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = ?, physical_server_id = ?, hypervisor_id = ?, network_device_id = ? WHERE source = "scan" AND (discovered_host_id = ? OR ip_address = ?)')
        ->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], (int) $host['id'], $host['ip']]);
    // Firma zostaje przy hoście; projekty i tagi przypisane "na zapas" przechodzą na element.
    discovery_assign_transfer($pdo, (int) $host['id'], $type, $id);
}

/** Tworzy element ewidencji z wykrytego hosta i zwraca jego id. */
function discovery_create_element(PDO $pdo, array $host, string $type, string $name): int
{
    $note = 'Utworzone z wykrytego hosta ' . $host['ip'] . ' (' . date('Y-m-d') . ').'
        . ($host['os_guess'] ? ' System: ' . $host['os_guess'] . ($host['os_confidence'] === 'confirmed' ? '' : ' (przypuszczenie)') . '.' : '')
        . ($host['description'] ? ' Opis w routerze: ' . $host['description'] . '.' : '');
    $network = network_for_ip($host['ip']);

    if ($type === 'network_devices') {
        $devType = in_array($host['device_kind'], ['router', 'firewall'], true) ? $host['device_kind'] : 'switch';
        $pdo->prepare('INSERT INTO network_devices (rack_id, name, hostname, type, vendor, management_ip, notes) VALUES (NULL, ?, ?, ?, ?, ?, ?)')
            ->execute([$name, $host['hostname'] ?: $name, $devType, $host['vendor'] ?: null, $host['ip'], $note]);
        return (int) $pdo->lastInsertId();
    }
    if ($type === 'physical_servers') {
        $pdo->prepare('INSERT INTO physical_servers (rack_id, hostname, vendor, management_ip, notes) VALUES (NULL, ?, ?, ?, ?)')
            ->execute([$name, $host['vendor'] ?: null, $host['ip'], $note]);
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
    throw new RuntimeException('Nie można utworzyć elementu tego rodzaju.');
}

/* ---------- Akcje ---------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $hostId = (int) ($_POST['host_id'] ?? 0);
    $action = (string) ($_POST['action'] ?? '');
    $back = 'index.php?page=discovery' . (!empty($_POST['return_status']) ? '&status=' . rawurlencode((string) $_POST['return_status']) : '');
    $backHost = $back . (str_contains($back, '?') ? '&' : '?') . 'host=' . $hostId . '#host-form';

    if (!$canManage) {
        discovery_flash('warning', 'Nie masz uprawnienia do zarządzania wykrytymi hostami.');
        redirect($back);
    }
    if (!hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        discovery_flash('danger', 'Formularz wygasł - odśwież stronę i spróbuj ponownie.');
        redirect($back);
    }

    $listBack = $back . ((int) ($_POST['return_source'] ?? 0) > 0 ? '&source=' . (int) $_POST['return_source'] : '');
    if ($action === 'bulk') {
        $result = discovery_assign_bulk($pdo, explode(',', (string) ($_POST['ids'] ?? '')), (string) ($_POST['op'] ?? ''), $_POST);
        if ($result['error'] !== null) {
            discovery_flash('danger', $result['error']);
        } else {
            discovery_flash('success', 'Zmiana hurtowa: ' . $result['what'] . '. Zmienione hosty: ' . $result['changed']
                . ($result['unchanged'] > 0 ? ', bez zmian (już tak miały): ' . $result['unchanged'] : '')
                . ($result['skipped'] > 0 ? ', pominięte (brak prawa edycji elementu albo host już nie istnieje): ' . $result['skipped'] : '') . '.');
        }
        redirect($listBack);
    }

    // "Skanuj głęboko teraz" / znacznik z karty elementu ewidencji: adres może jeszcze nie być na liście wykrytych hostów.
    if ($action === 'deep_entity') {
        $type = (string) ($_POST['entity_type'] ?? '');
        $entityId = (int) ($_POST['entity_id'] ?? 0);
        $ip = trim((string) ($_POST['ip'] ?? ''));
        $returnTo = isset($elementTypes[$type]) ? 'index.php?page=entity&type=' . $type . '&action=edit&id=' . $entityId . '#tab-' . ($type === 'virtual_machines' ? 'vm-ports' : 'ports') : $back;
        try {
            if (!isset($elementTypes[$type]) || !in_array($ip, deepscan_entity_ips($pdo, $type, $entityId), true)) {
                throw new RuntimeException('Ten adres nie należy do elementu.');
            }
            $row = deepscan_host_for_entity($pdo, $type, $entityId, $ip);
            if (!$row) {
                throw new RuntimeException('Skan głęboki działa tylko dla prywatnych adresów IPv4.');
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
            discovery_flash('danger', $e->getMessage());
            redirect($back);
        }
        redirect($returnTo);
    }

    try {
        $host = discovery_load_host($hostId);
        if (!$host) {
            throw new RuntimeException('Nie znaleziono hosta.');
        }

        if ($action === 'snmp_add') {
            $targetId = deepscan_snmp_add($pdo, $host);
            discovery_flash('success', 'Dodano hosta ' . $host['ip'] . ' do „Agenty skanujące” (SNMP) i zlecono pierwszy skan – wynik pojawi się tam w kolumnie „Status”, a po skanie host zostanie powiązany z urządzeniem w ewidencji.');
            redirect($backHost);
        }

        if ($action === 'deep_now' || $action === 'deep_on' || $action === 'deep_off') {
            if (!discovery_scannable_ip((string) $host['ip'])) {
                throw new RuntimeException('Skan głęboki działa tylko dla prywatnych adresów IPv4.');
            }
            if ($action === 'deep_now') {
                deepscan_request($pdo, [$hostId]);
                discovery_flash('info', 'Zlecono skan głęboki hosta ' . $host['ip'] . '. Trwa zwykle od kilkunastu sekund do kilku minut - wynik pojawi się w karcie hosta po odświeżeniu strony.');
            } else {
                $pdo->prepare('UPDATE discovered_hosts SET deep_scan = ? WHERE id = ?')->execute([$action === 'deep_on' ? 1 : 0, $hostId]);
                if ($action === 'deep_on') {
                    deepscan_kick();
                }
                discovery_flash('info', $action === 'deep_on' ? 'Włączono skan głęboki hosta ' . $host['ip'] . ' - będzie powtarzany zgodnie z Ustawieniami.' : 'Wyłączono skan głęboki hosta ' . $host['ip'] . '.');
            }
            redirect(!empty($_POST['from_list']) ? $listBack : $backHost);
        }

        // Szybkie potwierdzenie z listy (dwuklik na "Rodzaj / system" albo "Pewność") - wraca na listę.
        if ($action === 'quick_confirm') {
            $kind = (string) ($_POST['device_kind'] ?? '');
            if (!isset($kinds[$kind])) {
                throw new RuntimeException('Wybierz rodzaj z listy.');
            }
            $os = trim((string) ($_POST['os_guess'] ?? ''));
            if ($kind === '' && $os === '') {
                throw new RuntimeException('Wybierz rodzaj albo wpisz system - nie ma czego potwierdzić.');
            }
            // rodzaj "- nie wiem -" czyści rodzaj, zostaje sam system
            $pdo->prepare('UPDATE discovered_hosts SET device_kind = NULL WHERE id = ? AND ? = ""')->execute([$hostId, $kind]);
            $host = discovery_load_host($hostId);
            $changed = discovery_guess_confirm($pdo, $host, $kind !== '' ? $kind : null, $os);
            discovery_flash('success', $changed ? 'Potwierdzono host ' . $host['ip'] . ': ' . trim(($kind !== '' ? $kinds[$kind] : '') . ($os !== '' ? ' · ' . $os : ''), ' ·') . '. Kolejne skany tego nie nadpiszą.' : 'Host ' . $host['ip'] . ' był już potwierdzony z tymi danymi.');
            redirect($listBack);
        }
        if ($action === 'quick_unconfirm') {
            discovery_guess_unconfirm($pdo, $host);
            discovery_flash('info', 'Cofnięto potwierdzenie hosta ' . $host['ip'] . ' - rodzaj i system zostaną ponownie ocenione przy kolejnym skanie.');
            redirect($listBack);
        }

        // Dopisanie dostępu: host trafia na listę skanowanych urządzeń (skan przy najbliższym przebiegu albo od razu w tle).
        if ($action === 'add_scan') {
            $targetId = discovery_scan_add($pdo, $host, $_POST);
            if (!empty($_POST['scan_now']) && scan_scheduler_alive() && scan_queue_request($targetId)) {
                discovery_flash('success', 'Host ' . $host['ip'] . ' dodany do skanowania. Skan uruchomi się w tle w ciągu kilku sekund – wynik zobaczysz w „Agenty skanujące”.');
            } elseif (!empty($_POST['scan_now'])) {
                $scan = scan_run_target($targetId);     // harmonogram nie działa - skan od ręki
                discovery_flash($scan['status'] === 'error' ? 'danger' : ($scan['status'] === 'warning' ? 'warning' : 'success'), 'Host ' . $host['ip'] . ' dodany do skanowania i przeskanowany: ' . $scan['message']);
            } else {
                discovery_flash('success', 'Host ' . $host['ip'] . ' dodany do skanowania – zostanie przeskanowany przy najbliższym skanie wszystkich urządzeń.');
            }
            redirect($back . '&host=' . $hostId . '#host-scan');
        }

        if ($action === 'assign') {
            discovery_assign_save($pdo, $host, $_POST);
            discovery_flash('success', 'Zapisano przypisanie hosta ' . $host['ip'] . '.');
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
            discovery_flash('success', 'Potwierdzono dane hosta ' . $host['ip'] . '. Kolejne skany ich nie nadpiszą.');
            redirect($backHost);
        }
        if ($action === 'release_entity' || $action === 'keep_entity') {
            if ($action === 'release_entity') {
                $facts = json_decode((string) ($host['deep_json'] ?? ''), true) ?: [];
                $chosen = array_values(array_intersect(array_map('strval', (array) ($_POST['fields'] ?? [])), ['os', 'kind', 'vendor', 'hostname']));
                $available = discovery_release_fields($host);
                $chosen = array_values(array_filter($chosen, fn ($key) => isset($available[$key])));
                if (!$chosen) {
                    discovery_flash('warning', 'Nie zaznaczono żadnego pola do nadpisania.');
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
                discovery_flash('info', 'Nadpisano ze skanu głębokiego: ' . implode(', ', array_map(fn ($key) => $available[$key]['label'], $chosen)) . '. Ewidencja nie nadpisze tych danych, dopóki nie wrócisz do danych z ewidencji.');
            } else {
                $pdo->prepare('UPDATE discovered_hosts SET deep_override = 2, os_confidence = \'guess\', confirmed_by = NULL, confirmed_at = NULL WHERE id = ?')->execute([$hostId]);
                discovery_flash('info', 'Wrócono do danych z ewidencji dla hosta ' . $host['ip'] . ' - zastosują się przy odświeżeniu strony.');
            }
            redirect($backHost);
        }
        if ($action === 'unconfirm') {
            $pdo->prepare('UPDATE discovered_hosts SET os_confidence = "guess", confirmed_by = NULL, confirmed_at = NULL, guess_reason = NULL WHERE id = ?')->execute([$hostId]);
            discovery_flash('info', 'Cofnięto potwierdzenie - system i rodzaj zostaną ponownie ocenione przy kolejnym skanie.');
            redirect($backHost);
        }
        if ($action === 'ignore' || $action === 'restore') {
            $status = $action === 'ignore' ? 'ignored' : ($host['entity_type'] ? 'known' : 'new');
            $pdo->prepare('UPDATE discovered_hosts SET status = ? WHERE id = ?')->execute([$status, $hostId]);
            discovery_flash('info', $action === 'ignore' ? 'Host ' . $host['ip'] . ' jest ignorowany (bez sprawdzania portów).' : 'Przywrócono host ' . $host['ip'] . '.');
            redirect($action === 'ignore' ? $back : $backHost);
        }
        if ($action === 'recheck_ports') {
            $pdo->prepare('UPDATE discovered_hosts SET ports_probed_at = NULL WHERE id = ?')->execute([$hostId]);
            discovery_flash('info', 'Porty hosta ' . $host['ip'] . ' zostaną sprawdzone przy najbliższym skanie urządzenia, które go widzi.');
            redirect($backHost);
        }
        if ($action === 'link') {
            [$type, $elementId] = array_pad(explode(':', (string) ($_POST['element'] ?? ''), 2), 2, '0');
            if (!isset($elementTypes[$type]) || (int) $elementId <= 0 || row_label((int) $elementId, $type, $elementTypes[$type][1], false) === '') {
                throw new RuntimeException('Wybierz element z listy.');
            }
            discovery_attach_element($pdo, $host, $type, (int) $elementId);
            discovery_flash('success', 'Powiązano host ' . $host['ip'] . ' z elementem ewidencji.');
            redirect($backHost);
        }
        if ($action === 'unlink') {
            $pdo->prepare('UPDATE discovered_hosts SET entity_type = NULL, entity_id = NULL, status = "new" WHERE id = ?')->execute([$hostId]);
            $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = NULL, physical_server_id = NULL, hypervisor_id = NULL, network_device_id = NULL WHERE source = "scan" AND discovered_host_id = ?')->execute([$hostId]);
            discovery_flash('info', 'Usunięto powiązanie hosta ' . $host['ip'] . ' z elementem (sam element zostaje w ewidencji).');
            redirect($backHost);
        }
        if ($action === 'create') {
            $type = (string) ($_POST['element_type'] ?? '');
            $name = mb_substr(trim((string) ($_POST['element_name'] ?? '')), 0, 190);
            if (!in_array($type, ['virtual_machines', 'physical_servers', 'network_devices'], true)) {
                throw new RuntimeException('Wybierz rodzaj elementu.');
            }
            if ($name === '') {
                throw new RuntimeException('Podaj nazwę elementu.');
            }
            if ($host['entity_type']) {
                throw new RuntimeException('Ten host jest już powiązany z elementem.');
            }
            $elementId = discovery_create_element($pdo, $host, $type, $name);
            discovery_attach_element($pdo, $host, $type, $elementId);
            discovery_flash('success', 'Utworzono element „' . $name . '” i powiązano go z hostem ' . $host['ip'] . '.');
            redirect(entity_url($type, $elementId));
        }
        if ($action === 'delete') {
            $pdo->prepare('DELETE FROM discovered_host_observations WHERE discovered_host_id = ?')->execute([$hostId]);
            $pdo->prepare('DELETE FROM discovered_ports WHERE source = "scan" AND discovered_host_id = ?')->execute([$hostId]);
            discovery_assign_forget($pdo, $hostId);
            $pdo->prepare('DELETE FROM discovered_host_aliases WHERE discovered_host_id = ?')->execute([$hostId]);
            $pdo->prepare('DELETE FROM discovered_hosts WHERE id = ?')->execute([$hostId]);
            discovery_flash('warning', 'Usunięto wpis hosta ' . $host['ip'] . ' (pojawi się ponownie, jeśli urządzenie znów go zobaczy).');
            redirect($back);
        }
        throw new RuntimeException('Nieznana akcja.');
    } catch (Throwable $e) {
        discovery_flash('danger', $e->getMessage());
        redirect(str_starts_with($action, 'quick_') ? $listBack : ($hostId ? $backHost : $back));
    }
}

/* ---------- Dane ---------- */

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

$statusLabels = ['all' => 'Wszystkie', 'new' => 'Nowe (nieznane)', 'known' => 'W ewidencji', 'ignored' => 'Ignorowane'];
$status = (string) ($_GET['status'] ?? 'all');
if (!isset($statusLabels[$status])) {
    $status = 'all';
}
// Wejście po adresie IP (z widoku sieci): adres znany tylko z DHCP / ARP dostaje wpis na liście, żeby dało się go opisać i zeskanować.
if (isset($_GET['ip'])) {
    $wantIp = trim((string) $_GET['ip']);
    $found = discovery_scannable_ip($wantIp) ? $pdo->prepare('SELECT id FROM discovered_hosts WHERE ip = ?') : null;
    $foundId = 0;
    if ($found) {
        $found->execute([$wantIp]);
        $foundId = (int) $found->fetchColumn() ?: (int) (hostmerge_alias_map()[$wantIp] ?? 0);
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
    discovery_flash('warning', 'Adresu ' . $wantIp . ' nie ma na liście wykrytych hostów.');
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
    $scopeMap = discovery_assign_map($pdo, $scopeHosts);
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
if ($sourceId > 0) {
    $where[] = 'EXISTS (SELECT 1 FROM discovered_host_observations o WHERE o.discovered_host_id = h.id AND o.scan_target_id = ?)';
    $params[] = $sourceId;
}
$stmt = $pdo->prepare('SELECT h.* FROM discovered_hosts h' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY INET_ATON(h.ip) LIMIT 2000');
$stmt->execute($params);
$hosts = $stmt->fetchAll();
discovery_assign_sync($pdo);    // hosty dopasowane przez skan do elementu oddają mu przypisania trzymane "na zapas"
$assignMap = discovery_assign_map($pdo, $hosts);
$macCount = [];
$aliasesByHost = [];
foreach (hostmerge_alias_map() as $aliasIp => $mainId) {
    $aliasesByHost[$mainId][] = $aliasIp;
}
foreach ($pdo->query("SELECT LOWER(mac) AS mac, COUNT(*) AS c FROM discovered_hosts WHERE mac IS NOT NULL AND mac <> '' GROUP BY LOWER(mac) HAVING c BETWEEN 2 AND " . DISCOVERY_MAC_MAX_SIBLINGS) as $macRow) {
    if (discovery_mac_usable((string) $macRow['mac'])) {
        $macCount[(string) $macRow['mac']] = (int) $macRow['c'];
    }
}
if (scope_filter_active()) {
    $hosts = array_values(array_filter($hosts, fn ($scopeHost) => scope_filter_host($scopeHost, $assignMap[(int) $scopeHost['id']] ?? [])));
}

$portsByIp = [];
foreach ($pdo->query('SELECT ip_address, port, protocol, service_name, seen_from, state, banner, source, last_seen_at, notes FROM discovered_ports WHERE ip_address IS NOT NULL ORDER BY port') as $row) {
    $portsByIp[$row['ip_address']][] = $row;
}
$observations = [];
foreach ($pdo->query('SELECT * FROM discovered_host_observations ORDER BY checked_at DESC') as $row) {
    $observations[(int) $row['discovered_host_id']][] = $row;
}
$sources = $pdo->query('SELECT id, name FROM scan_targets ORDER BY name')->fetchAll();

$selected = isset($_GET['host']) ? discovery_load_host((int) $_GET['host']) : null;
if ($selected && user_has('manage_inventory')) {
    // diagTerm: konsola SSH/Telnet (xterm.js lokalnie, bez CDN)
    layout_add_style('assets/vendor/xterm/xterm.css');
    layout_add_script('assets/vendor/xterm/xterm.js');
    layout_add_script('assets/term.js?v=2');
}
$baseUrl = 'index.php?page=discovery&status=' . rawurlencode($status) . ($sourceId ? '&source=' . $sourceId : '');

ob_start();
?>
<?= $message ?>

<div class="callout callout-info py-2">
    <p class="mb-0 small">Lista powstaje podczas skanu urządzeń z włączoną opcją „Użyj tego urządzenia do skanowania otoczenia” (<a href="index.php?page=agents">Agenty skanujące</a>).
        Urządzenie pinguje hosty, które samo widzi (ARP, DHCP), a portal sprawdza typowe porty TCP - najwyżej raz na <?= DISCOVERY_PORT_INTERVAL_HOURS ?> h na host.
        System i rodzaj to <strong>przypuszczenie</strong> (TTL, porty, nazwa, producent karty), dopóki go nie potwierdzisz albo host nie zostanie przeskanowany agentem.
        <?php if ($canManage): ?><strong>Kliknij dwukrotnie</strong> „przypuszczenie” (albo rodzaj / system) w wierszu, żeby je potwierdzić lub poprawić; kilka hostów naraz – zaznacz je i użyj „Zmień hurtem”.<?php endif; ?></p>
</div>

<?php if ($selected): ?>
    <?php
    $selPorts = $portsByIp[$selected['ip']] ?? [];
    $selObs = $observations[(int) $selected['id']] ?? [];
    $confirmed = $selected['os_confidence'] === 'confirmed';
    $suggestName = $selected['hostname'] ?: ($selected['description'] ?: 'host-' . str_replace('.', '-', $selected['ip']));
    $selAssigned = discovery_assign_map($pdo, [$selected])[(int) $selected['id']];
    ?>
    <div class="card card-primary card-outline" id="host-form">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-search-plus mr-1"></i>Host <?= e($selected['ip']) ?><?= $selected['hostname'] ? ' · ' . e($selected['hostname']) : '' ?></h3>
            <div class="card-tools"><a class="btn btn-tool" href="<?= e($baseUrl) ?>" title="Zamknij"><i class="fas fa-times"></i></a></div>
        </div>
        <div class="card-body">
            <div class="row">
                <div class="col-lg-5 mb-3">
                    <?= render_facts([
                        'Adres IP' => ip_link($selected['ip']),
                        'MAC' => $selected['mac'] ? '<code>' . e($selected['mac']) . '</code>' . ($selected['vendor'] ? ' <span class="text-muted">' . e($selected['vendor']) . '</span>' : '') : '',
                        'Nazwa hosta' => $selected['hostname'] ? e($selected['hostname']) . ' <span class="badge badge-light border font-weight-normal">' . e((string) $selected['hostname_source']) . '</span>' : '',
                        'Opis w urządzeniu' => e((string) $selected['description']),
                        'System / rodzaj' => e(trim(($kinds[(string) $selected['device_kind']] ?? '') . ($selected['os_guess'] ? ' · ' . $selected['os_guess'] : ''), ' ·')) . ' ' . discovery_confidence_badge($selected),
                        'Producent' => trim((string) ($selected['device_vendor'] ?? '')) !== '' ? e((string) $selected['device_vendor']) : '<span class="text-muted">nie wiadomo (wykryje skan głęboki albo wpisz w ewidencji)</span>',
                        'Model' => trim((string) ($selected['device_model'] ?? '')) !== '' ? e((string) $selected['device_model']) : '<span class="text-muted">nie wiadomo</span>',
                        'Skąd wniosek' => e((string) $selected['guess_reason']),
                        'Adresy dodatkowe (scalone)' => implode(', ', array_map(fn ($a) => e((string) $a['ip']), hostmerge_aliases($pdo, (int) $selected['id']))),
                        'Ten sam adres MAC' => implode(', ', array_map(fn ($s) => '<a href="' . e($baseUrl . '&host=' . (int) $s['id'] . '#host-form') . '">' . e($s['ip']) . '</a>', discovery_mac_siblings($pdo, $selected))),
                        'Ping' => discovery_ping_badge($selected),
                        'Wirtualizator' => discovery_host_hypervisor_html($pdo, $selected),
                        'Element w ewidencji' => $selected['entity_type'] ? entity_link($selected['entity_type'], (int) $selected['entity_id']) : '<span class="text-muted">brak - nieznany host</span>',
                        'Skanowane przez' => discovery_scanners_html($pdo, $selected),
                        'Konsola (SSH / Telnet)' => term_console_html($selected['ip'], sysmon_csrf()),
                        'Podatności (CVE)' => $selected['entity_type']
                            ? ($cveBadge($selected['entity_type'], (int) $selected['entity_id']) ?: '<span class="text-muted">ten rodzaj elementu nie jest oceniany</span>')
                            : '<span class="text-muted">po skanie hosta (agent, SSH albo API) – sam skan otoczenia nie zna wersji oprogramowania</span>',
                        'Firma' => render_discovery_company_cell($selected, $selAssigned),
                        'Projekty' => render_discovery_assign_cell($selAssigned),
                        'Tagi' => render_discovery_tags_cell($selAssigned),
                        'Pierwszy raz' => e((string) $selected['first_seen_at']) . ($selected['first_source'] ? ' <span class="text-muted">przez ' . e($selected['first_source']) . '</span>' : ''),
                        'Ostatnio' => e((string) $selected['last_seen_at']),
                        'Porty sprawdzone' => e((string) ($selected['ports_probed_at'] ?: 'jeszcze nie')),
                    ]) ?>
                    <h6 class="mt-3">Widoczność z poszczególnych miejsc</h6>
                    <table class="table table-sm mb-0">
                        <thead><tr><th>Z urządzenia</th><th>Ping</th><th>TTL</th><th>Czas</th><th>Interfejs</th><th>Sprawdzono</th></tr></thead>
                        <tbody>
                        <?php foreach ($selObs as $obs): ?>
                            <tr>
                                <td><?= e($obs['source_label']) ?></td>
                                <td><?= $obs['ping_ok'] === null ? '<span class="text-muted">nie sprawdzano</span>' : ((int) $obs['ping_ok'] === 1 ? badge('odpowiada', 'success') : badge('brak odpowiedzi', 'secondary')) ?></td>
                                <td><?= e((string) $obs['ttl']) ?></td>
                                <td><?= $obs['rtt_ms'] !== null ? e(rtrim(rtrim(number_format((float) $obs['rtt_ms'], 1, ',', ''), '0'), ',')) . ' ms' : '' ?></td>
                                <td><?= e((string) $obs['seen_via']) ?></td>
                                <td class="small text-muted"><?= e((string) $obs['checked_at']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$selObs): ?><tr><td colspan="6" class="text-muted">Brak obserwacji.</td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
                <div class="col-lg-7">
                    <h6>Porty</h6>
                    <table class="table table-sm mb-3">
                        <thead><tr><th>Port</th><th>Usługa</th><th>Stan / widziany z</th><th>Ostatnio</th><th>Uwagi</th></tr></thead>
                        <tbody>
                        <?php foreach ($selPorts as $port): ?>
                            <tr>
                                <td><strong><?= (int) $port['port'] ?></strong><span class="text-muted">/<?= e($port['protocol']) ?></span></td>
                                <td class="text-wrap"><?= e((string) $port['service_name']) ?><?= $port['banner'] ? '<br><span class="text-muted small">' . e($port['banner']) . '</span>' : '' ?></td>
                                <td>
                                    <?php if ($port['source'] === 'agent'): ?><span class="badge badge-info">nasłuchuje lokalnie (agent)</span>
                                    <?php elseif ($port['state'] === 'closed'): ?><span class="badge badge-secondary">zamknięty z: <?= e((string) $port['seen_from']) ?></span>
                                    <?php else: ?><span class="badge badge-success">otwarty z: <?= e((string) ($port['seen_from'] ?: '?')) ?></span><?php endif; ?>
                                </td>
                                <td class="small text-muted"><?= e((string) $port['last_seen_at']) ?></td>
                                <td class="small text-muted text-wrap"><?= e((string) $port['notes']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$selPorts): ?><tr><td colspan="5" class="text-muted"><?= $selected['ports_probed_at'] ? 'Żaden ze sprawdzanych portów nie jest otwarty z portalu.' : 'Porty nie były jeszcze sprawdzane.' ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>

                    <?php if ($canManage): ?>
                        <form method="post" class="border rounded p-3 mb-3">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                            <input type="hidden" name="return_status" value="<?= e($status) ?>">
                            <input type="hidden" name="action" value="confirm">
                            <h6><i class="fas fa-check mr-1"></i><?= $confirmed ? 'Potwierdzone dane (możesz poprawić)' : 'Potwierdź albo popraw przypuszczenie' ?></h6>
                            <div class="form-row">
                                <div class="form-group col-md-4"><label class="small mb-1">Nazwa hosta</label><input class="form-control form-control-sm" name="hostname" value="<?= e((string) $selected['hostname']) ?>"></div>
                                <div class="form-group col-md-4"><label class="small mb-1">Rodzaj</label>
                                    <select class="form-control form-control-sm" name="device_kind">
                                        <?php foreach ($kinds as $key => $label): ?><option value="<?= e($key) ?>" <?= (string) $selected['device_kind'] === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="form-group col-md-4"><label class="small mb-1">System</label><input class="form-control form-control-sm" name="os_guess" value="<?= e((string) $selected['os_guess']) ?>" list="os-list"></div>
                            </div>
                            <datalist id="os-list"><option value="Linux"><option value="Windows"><option value="Windows Server"><option value="MikroTik RouterOS"><option value="Android"><option value="iOS"><option value="macOS"><option value="VMware ESXi"><option value="Proxmox VE"><option value="system wbudowany"></datalist>
                            <div class="form-group"><label class="small mb-1">Notatki</label><input class="form-control form-control-sm" name="notes" value="<?= e((string) $selected['notes']) ?>"></div>
                            <button class="btn btn-sm btn-success"><i class="fas fa-check mr-1"></i><?= $confirmed ? 'Zapisz' : 'Potwierdź' ?></button>
                            <span class="small text-muted ml-2">Potwierdzone dane są zapamiętane i kolejne skany ich nie zmieniają.</span>
                        </form>

                        <?= render_discovery_assign_form($selected, $selAssigned, $csrf, $status) ?>
                        <?= render_discovery_scan_form($pdo, $selected, $selAssigned, array_values(array_unique(array_map(fn ($p) => (int) $p['port'], array_filter($selPorts, fn ($p) => $p['state'] !== 'closed')))), $csrf, $status) ?>

                        <?php if (!$selected['entity_type']): ?>
                            <div class="form-row">
                                <div class="col-md-6 mb-3">
                                    <form method="post" class="border rounded p-3 h-100">
                                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                        <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                        <input type="hidden" name="action" value="create">
                                        <h6><i class="fas fa-plus mr-1"></i>Utwórz element w ewidencji</h6>
                                        <div class="form-group"><label class="small mb-1">Rodzaj</label>
                                            <select class="form-control form-control-sm" name="element_type" required>
                                                <?php $suggestType = in_array($selected['device_kind'], ['router', 'switch', 'firewall', 'access_point'], true) ? 'network_devices' : (str_contains((string) $selected['vendor'], 'VMware') || in_array($selected['vendor'], ['QEMU/KVM', 'Proxmox', 'Hyper-V', 'VirtualBox'], true) ? 'virtual_machines' : 'physical_servers'); ?>
                                                <option value="network_devices" <?= $suggestType === 'network_devices' ? 'selected' : '' ?>>Urządzenie sieciowe</option>
                                                <option value="physical_servers" <?= $suggestType === 'physical_servers' ? 'selected' : '' ?>>Serwer / urządzenie fizyczne</option>
                                                <option value="virtual_machines" <?= $suggestType === 'virtual_machines' ? 'selected' : '' ?>>Maszyna VM (pod technicznym wirtualizatorem - do przepięcia)</option>
                                            </select>
                                        </div>
                                        <div class="form-group"><label class="small mb-1">Nazwa</label><input class="form-control form-control-sm" name="element_name" required value="<?= e($suggestName) ?>"></div>
                                        <button class="btn btn-sm btn-primary"><i class="fas fa-plus mr-1"></i>Utwórz i powiąż</button>
                                    </form>
                                </div>
                                <div class="col-md-6 mb-3">
                                    <form method="post" class="border rounded p-3 h-100">
                                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                        <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                        <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                        <input type="hidden" name="action" value="link">
                                        <h6><i class="fas fa-link mr-1"></i>Powiąż z istniejącym elementem</h6>
                                        <div class="form-group"><label class="small mb-1">Element</label>
                                            <select class="form-control form-control-sm" name="element" required>
                                                <option value="">-- wybierz --</option>
                                                <?php foreach ($elementTypes as $type => [$typeLabel, $field]): ?>
                                                    <optgroup label="<?= e($typeLabel) ?>">
                                                        <?php foreach (option_rows($type, $field) as $opt): ?><option value="<?= e($type . ':' . $opt['id']) ?>"><?= e($opt['label']) ?></option><?php endforeach; ?>
                                                    </optgroup>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>
                                        <button class="btn btn-sm btn-default"><i class="fas fa-link mr-1"></i>Powiąż</button>
                                    </form>
                                </div>
                            </div>
                        <?php endif; ?>

                        <?= render_deepscan_snmp_offer($pdo, $selected, $csrf, $status, $canManage) ?>
                        <div class="border rounded p-3 mb-3" id="deep-scan">
                            <h6><i class="fas fa-search-location mr-1"></i>Skan głęboki
                                <span class="font-weight-normal ml-2">powtarzany: <strong><?= !empty($selected['deep_scan']) ? 'Tak' : 'Nie' ?></strong></span></h6>
                            <?= render_deepscan_details($selected) ?>
                        </div>

                        <div class="d-flex flex-wrap">
                            <?php
                            $buttons = [];
                            if (discovery_scannable_ip((string) $selected['ip'])) {
                                $buttons[] = ['deep_now', 'btn-primary', 'fas fa-search-location', 'Skanuj głęboko teraz', ''];
                                $buttons[] = !empty($selected['deep_scan']) ? ['deep_off', 'btn-default', 'fas fa-toggle-on', 'Skan głęboki: wyłącz', ''] : ['deep_on', 'btn-default', 'fas fa-toggle-off', 'Skan głęboki: włącz na stałe', ''];
                            }
                            if ($confirmed) {
                                $buttons[] = ['unconfirm', 'btn-default', 'fas fa-undo', 'Cofnij potwierdzenie', ''];
                            }
                            $releaseAvailable = $selected['entity_type'] && (trim((string) $selected['deep_os']) !== '' || trim((string) $selected['deep_kind']) !== '') && (int) $selected['deep_override'] !== 1;
                            if ($selected['entity_type'] && (int) $selected['deep_override'] === 1) {
                                $buttons[] = ['keep_entity', 'btn-default', 'fas fa-database', 'Wróć do danych z ewidencji', ''];
                            }
                            if ($selected['entity_type']) {
                                $buttons[] = ['unlink', 'btn-default', 'fas fa-unlink', 'Odepnij od elementu', ''];
                            }
                            $buttons[] = ['recheck_ports', 'btn-default', 'fas fa-door-open', 'Sprawdź porty przy najbliższym skanie', ''];
                            $buttons[] = $selected['status'] === 'ignored' ? ['restore', 'btn-default', 'fas fa-eye', 'Przestań ignorować', ''] : ['ignore', 'btn-default', 'fas fa-eye-slash', 'Ignoruj', ''];
                            $buttons[] = ['delete', 'btn-outline-danger', 'fas fa-trash', 'Usuń wpis', 'Usunąć wpis hosta wraz z wykrytymi portami?'];
                            ?>
                            <?php foreach ($buttons as [$act, $class, $icon, $label, $confirm]): ?>
                                <form method="post" class="mr-2 mb-2" <?= $confirm !== '' ? 'onsubmit="return confirm(\'' . e($confirm) . '\')"' : '' ?>>
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                    <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                    <input type="hidden" name="action" value="<?= e($act) ?>">
                                    <button class="btn btn-sm <?= e($class) ?>"><i class="<?= e($icon) ?> mr-1"></i><?= e($label) ?></button>
                                </form>
                            <?php endforeach; ?>
                            <?php if ($releaseAvailable): $releaseFields = discovery_release_fields($selected); ?>
                                <button type="button" class="btn btn-sm btn-warning mr-2 mb-2" data-toggle="modal" data-target="#release-modal"><i class="fas fa-sync-alt mr-1"></i>Nadpisz danymi ze skanu głębokiego</button>
                                <div class="modal fade" id="release-modal" tabindex="-1" role="dialog" aria-hidden="true">
                                    <div class="modal-dialog modal-lg" role="document">
                                        <form method="post" class="modal-content text-left">
                                            <div class="modal-header">
                                                <h5 class="modal-title">Nadpisz danymi ze skanu głębokiego</h5>
                                                <button type="button" class="close" data-dismiss="modal" aria-label="Zamknij"><span aria-hidden="true">&times;</span></button>
                                            </div>
                                            <div class="modal-body">
                                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                                <input type="hidden" name="host_id" value="<?= (int) $selected['id'] ?>">
                                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                                <input type="hidden" name="action" value="release_entity">
                                                <?php if (!$releaseFields): ?>
                                                    <p class="mb-0">Wynik skanu głębokiego zgadza się już z obecnymi danymi - nie ma czego nadpisywać.</p>
                                                <?php else: ?>
                                                    <p class="small text-muted">Zaznaczone pola dostaną wartości ze skanu zamiast obecnych. Niezaznaczone zostają bez zmian. Ewidencja nie będzie ich już cofać, dopóki nie wrócisz do danych z ewidencji.</p>
                                                    <table class="table table-sm mb-0">
                                                        <thead><tr><th style="width:2.5rem"></th><th>Pole</th><th>Teraz</th><th>Ze skanu</th></tr></thead>
                                                        <tbody>
                                                        <?php foreach ($releaseFields as $key => $field): ?>
                                                            <tr>
                                                                <td><input type="checkbox" name="fields[]" value="<?= e($key) ?>" id="rf-<?= e($key) ?>"></td>
                                                                <td><label class="mb-0" for="rf-<?= e($key) ?>"><?= e($field['label']) ?></label></td>
                                                                <td class="text-muted"><?= $field['now'] !== '' ? e($field['now']) : '<em>brak</em>' ?></td>
                                                                <td><strong><?= e($field['scan']) ?></strong></td>
                                                            </tr>
                                                        <?php endforeach; ?>
                                                        </tbody>
                                                    </table>
                                                <?php endif; ?>
                                            </div>
                                            <div class="modal-footer">
                                                <button type="button" class="btn btn-default" data-dismiss="modal">Anuluj</button>
                                                <?php if ($releaseFields): ?>
                                                    <button class="btn btn-warning"><i class="fas fa-sync-alt mr-1"></i>Nadpisz zaznaczone pola</button>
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
<?php endif; ?>

<div class="card">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-broadcast-tower mr-1"></i>Wykryte hosty</h3>
        <div class="card-tools">
            <form method="get" class="form-inline">
                <input type="hidden" name="page" value="discovery">
                <input type="hidden" name="status" value="<?= e($status) ?>">
                <label class="small mr-1" for="disc-source">Widziane przez</label>
                <select class="form-control form-control-sm" id="disc-source" name="source" onchange="this.form.submit()">
                    <option value="0">wszystkie urządzenia</option>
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
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="discovery" data-title="Wykryte hosty"<?= $canManage ? ' data-bulk="#bulk-modal"' : '' ?> <?= $canManage ? ' data-rce="discovered_hosts"' : '' ?>>
            <thead><tr><th>Adres IP</th><th>Nazwa hosta</th><th data-col="company">Firma</th><th data-col="assign">Projekty</th><th data-col="tags">Tagi</th><th>Opis</th><th>Rodzaj / system</th><th>Producent</th><th>Pewność</th><th>Ping</th><th>Otwarte porty</th><th>MAC</th><th>Element</th><th data-col="cve">CVE</th><th data-col="deep" title="Skan głęboki: dokładne rozpoznanie usług i systemu, powtarzane dla hostów z „Tak”">Skan głęboki</th><th>Ostatnio</th><th class="text-right">Akcje</th></tr></thead>
            <tbody>
            <?php availability_preload('discovered_hosts', array_column($hosts, 'id')); ?>
            <?php foreach ($hosts as $host): ?>
                <?php
                $open = array_filter($portsByIp[$host['ip']] ?? [], fn ($p) => $p['state'] !== 'closed');
                $obsList = $observations[(int) $host['id']] ?? [];
                $detailUrl = $baseUrl . '&host=' . (int) $host['id'] . '#host-form';
                ?>
                <?php $assigned = $assignMap[(int) $host['id']] ?? []; ?>
                <?php $guessAttr = $canManage ? ' class="text-wrap js-guess-edit" title="Kliknij dwukrotnie, żeby potwierdzić albo poprawić"' : ' class="text-wrap"'; ?>
                <tr data-id="<?= (int) $host['id'] ?>" data-host="<?= e($host['ip'] . ($host['hostname'] ? ' · ' . $host['hostname'] : '')) ?>" data-kind="<?= e((string) $host['device_kind']) ?>" data-os="<?= e((string) $host['os_guess']) ?>" data-confirmed="<?= $host['os_confidence'] === 'confirmed' ? 1 : 0 ?>" data-reason="<?= e((string) $host['guess_reason']) ?>" class="<?= $selected && (int) $selected['id'] === (int) $host['id'] ? 'table-active' : '' ?>">
                    <td><?= ip_link($host['ip'], false) ?><?php foreach ($aliasesByHost[(int) $host['id']] ?? [] as $aliasIp): ?><div class="small text-muted" title="Adres dodatkowy - scalony z tym wpisem">+ <?= e($aliasIp) ?></div><?php endforeach; ?></td>
                    <td class="text-wrap" data-order="<?= e((string) $host['hostname']) ?>"><?php if ($host['hostname']): ?><a href="<?= e($detailUrl) ?>"><?= e($host['hostname']) ?></a> <span class="badge badge-light border font-weight-normal"><?= e((string) $host['hostname_source']) ?></span><?php else: ?><a class="text-muted" href="<?= e($detailUrl) ?>">brak nazwy</a><?php endif; ?></td>
                    <td class="text-wrap"><?= render_discovery_company_cell($host, $assigned) ?></td>
                    <td class="text-wrap"><?= render_discovery_assign_cell($assigned) ?></td>
                    <td class="text-wrap"><?= render_discovery_tags_cell($assigned) ?></td>
                    <td class="text-wrap small"><?= e((string) $host['description']) ?></td>
                    <td<?= $guessAttr ?>><?= e(trim(($kinds[(string) $host['device_kind']] ?? '') . ($host['os_guess'] ? ' · ' . $host['os_guess'] : ''), ' ·')) ?></td>
                    <td><?= trim((string) ($host['device_vendor'] ?? '')) !== '' ? e((string) $host['device_vendor']) : '<span class="text-muted">–</span>' ?><?= trim((string) ($host['device_model'] ?? '')) !== '' ? '<br><span class="small text-muted">' . e((string) $host['device_model']) . '</span>' : '' ?></td>
                    <td<?= $guessAttr ?>><?= discovery_confidence_badge($host) ?: ($canManage ? '<span class="badge badge-light border font-weight-normal">nie wiem</span>' : '') ?></td>
                    <td class="text-nowrap">
                        <?= discovery_ping_badge($host) ?>
                        <?php if (availability_spans_24h('discovered_hosts', (int) $host['id'])): ?><span class="ml-1 align-middle"><?= render_availability_strip('discovered_hosts', (int) $host['id'], 72, 12) ?></span><?php endif; ?>
                        <?php if (count($obsList) > 1): ?><br><span class="small text-muted"><?= e(implode(', ', array_map(fn ($o) => $o['source_label'] . ': ' . ($o['ping_ok'] === null ? '?' : ((int) $o['ping_ok'] === 1 ? 'tak' : 'nie')), $obsList))) ?></span><?php endif; ?>
                    </td>
                    <td class="text-wrap" style="max-width: 260px">
                        <?php foreach ($open as $port): ?>
                            <span class="badge badge-<?= $port['source'] === 'agent' ? 'info' : 'success' ?> font-weight-normal" title="<?= e($port['source'] === 'agent' ? 'nasłuchuje lokalnie (agent)' : 'otwarty z: ' . $port['seen_from']) ?>"><?= (int) $port['port'] ?><?= $port['service_name'] ? ' ' . e(mb_strimwidth((string) $port['service_name'], 0, 14, '…')) : '' ?></span>
                        <?php endforeach; ?>
                        <?php if (!$open && $host['ports_probed_at']): ?><span class="text-muted small">żaden</span><?php elseif (!$open): ?><span class="text-muted small">nie sprawdzano</span><?php endif; ?>
                    </td>
                    <td><code><?= e((string) $host['mac']) ?></code><?= $host['vendor'] ? '<br><span class="small text-muted">' . e($host['vendor']) . '</span>' : '' ?><?php if (($macCount[strtolower((string) $host['mac'])] ?? 0) > 1): ?><br><span class="badge badge-light border font-weight-normal" title="Ten sam adres MAC ma jeszcze <?= (int) $macCount[strtolower((string) $host['mac'])] - 1 ?> inny wpis - to ten sam host pod innym adresem IP. Scalisz je w Sieć → Scalanie hostów"><a href="index.php?page=hostmerge" class="text-reset">ten sam host ×<?= (int) $macCount[strtolower((string) $host['mac'])] ?></a></span><?php endif; ?></td>
                    <td><?= $host['entity_type'] ? entity_link($host['entity_type'], (int) $host['entity_id']) : '<span class="badge badge-light border">nieznany</span>' ?></td>
                    <td class="text-nowrap"><?= $cveBadge($host['entity_type'], (int) $host['entity_id']) ?></td>
                    <td class="text-nowrap" data-order="<?= !empty($host['deep_scan']) ? 1 : 0 ?>">
                        <?php if ($canManage && discovery_scannable_ip((string) $host['ip'])): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                <input type="hidden" name="return_source" value="<?= (int) $sourceId ?>">
                                <input type="hidden" name="from_list" value="1">
                                <input type="hidden" name="action" value="<?= !empty($host['deep_scan']) ? 'deep_off' : 'deep_on' ?>">
                                <input type="checkbox" class="align-middle mr-1" <?= !empty($host['deep_scan']) ? 'checked' : '' ?> onchange="this.form.submit()" title="Skanuj głęboko: <?= !empty($host['deep_scan']) ? 'Tak - kliknij, żeby wyłączyć' : 'Nie - kliknij, żeby włączyć' ?>" aria-label="Skanuj głęboko">
                            </form>
                        <?php endif; ?>
                        <?= deepscan_badge($host) ?>
                        <?php if (($snmpOffer = deepscan_snmp_offer($pdo, $host)) && $snmpOffer['blocked'] === null): ?>
                            <a class="badge badge-warning" href="<?= e($baseUrl . '&host=' . (int) $host['id'] . '#snmp-offer') ?>" title="Odpowiada na SNMP z community „<?= e($snmpOffer['community']) ?>” – kliknij, żeby zdecydować o dodaniu do skanowania">SNMP?</a>
                        <?php endif; ?>
                    </td>
                    <td class="small text-muted text-nowrap"><?= e(substr((string) $host['last_seen_at'], 0, 16)) ?></td>
                    <td class="text-right text-nowrap">
                        <a class="btn btn-xs btn-default" href="<?= e($detailUrl) ?>" data-toggle="tooltip" title="Szczegóły, potwierdzenie, utworzenie elementu"><i class="fas fa-search-plus"></i></a>
                        <?php if ($canManage && discovery_scannable_ip((string) $host['ip'])): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                <input type="hidden" name="return_source" value="<?= (int) $sourceId ?>">
                                <input type="hidden" name="from_list" value="1">
                                <input type="hidden" name="action" value="deep_now">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="Skanuj głęboko teraz"><i class="fas fa-search-location"></i></button>
                            </form>
                        <?php endif; ?>
                        <?php if ($canManage && $host['status'] !== 'ignored'): ?>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
                                <input type="hidden" name="return_status" value="<?= e($status) ?>">
                                <input type="hidden" name="action" value="ignore">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="Ignoruj"><i class="fas fa-eye-slash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$hosts): ?><tr><td colspan="16" class="text-muted">Brak hostów w tym widoku. Lista wypełnia się po skanie urządzenia z włączonym skanowaniem otoczenia.</td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?= $canManage ? render_discovery_bulk_modal($csrf, $status, $sourceId) . render_discovery_guess_modal($csrf, $status, $sourceId) : '' ?>
<?php
render_layout('Wykryte hosty', ob_get_clean(), 'discovery');
